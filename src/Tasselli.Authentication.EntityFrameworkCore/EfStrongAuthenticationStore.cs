using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.EntityFrameworkCore;

public sealed partial class EfStrongAuthenticationStore<TContext>(
    IDbContextFactory<TContext> factory,
    IAuthenticationStateProtector protector
)
    : IStrongAuthenticationStore,
        IInteractiveSessionStore,
        IAccountCommitStore,
        IMarkedAccountReader,
        ISessionShortcuts
    where TContext : DbContext
{
    private const string DeviceKeyIndexPrefix = "device-key:";

    private static readonly CompiledQuery<
        TContext,
        Func<
            TContext,
            string,
            CancellationToken,
            Task<AuthenticationAccountRecord?>
        >
    > AccountQuery = new(() =>
        EF.CompileAsyncQuery(
            (
                TContext context,
                string key,
                CancellationToken cancellationToken
            ) =>
                context
                    .Set<AuthenticationAccountRecord>()
                    .AsNoTracking()
                    .SingleOrDefault(value => value.Key == key)
        )
    );

    private bool? _sessionsMapped;

    /// <summary>True when TContext maps the interactive sessions, so a password change or a factor commit can revoke the subject's other sessions.</summary>
    public bool SupportsRevokeOthers
    {
        get
        {
            if (_sessionsMapped is { } known)
            {
                return known;
            }
            using TContext context = factory.CreateDbContext();
            return SessionsMapped(context);
        }
    }

    object IAccountSource.AccountSource => factory;

    public async Task<AuthenticationAccount?> ReadAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    ) =>
        (
            await ((IMarkedAccountReader)this).ReadMarkedAsync(
                subject,
                cancellationToken
            )
        ).Account;

    async Task<(
        AuthenticationAccount? Account,
        bool PasswordChangeRequired
    )> IMarkedAccountReader.ReadMarkedAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        AuthenticationAccountRecord? row = await AccountQuery.For(context)(
            context,
            AuthenticationRules.SubjectKey(subject),
            cancellationToken
        );
        if (row is null)
        {
            return (null, false);
        }

        AuthenticationAccount account = DecodeAccount(row);
        if (account.Subject != subject)
        {
            throw InvalidState();
        }

        return (account, row.PasswordChangeRequiredUtcTicks is not null);
    }

    public async Task<bool> HoldsDeviceKeyAsync(
        string authority,
        string keyId,
        CancellationToken cancellationToken
    )
    {
        string realm = AuthenticationRules.Hash(
            AuthenticationRules.Text(authority, 128)
        );
        string credential = DeviceKeyIndexHash(
            AuthenticationRules.Text(keyId, 64)
        );
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        return await context
            .Set<AuthenticationCredentialRecord>()
            .AsNoTracking()
            .AnyAsync(
                row =>
                    row.AuthorityHash == realm
                    && row.CredentialHash == credential,
                cancellationToken
            );
    }

    public async Task<AuthenticationAccount?> FindByPasskeyAsync(
        string authority,
        string credentialId,
        CancellationToken cancellationToken
    )
    {
        string realm = AuthenticationRules.Hash(
            AuthenticationRules.Text(authority, 128)
        );
        string credential = AuthenticationRules.Hash(
            AuthenticationRules.Text(credentialId, 2048)
        );
        // Device key index rows share this table under a prefix a commit
        // refuses in a passkey id, so a caller's value cannot reach one.
        if (
            credentialId.StartsWith(
                DeviceKeyIndexPrefix,
                StringComparison.Ordinal
            )
        )
        {
            return null;
        }
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        AuthenticationAccountRecord? row = await (
            from index in context.Set<AuthenticationCredentialRecord>()
            join owner in context.Set<AuthenticationAccountRecord>()
                on index.AccountKey equals owner.Key
            where
                index.AuthorityHash == realm
                && index.CredentialHash == credential
            select owner
        )
            .AsNoTracking()
            .SingleOrDefaultAsync(cancellationToken);
        if (row is null)
        {
            return null;
        }

        AuthenticationAccount account = DecodeAccount(row);
        if (
            account.Subject.Authority != authority
            || !account.Passkeys.Any(passkey => passkey.Id == credentialId)
        )
        {
            throw InvalidState();
        }

        return account;
    }

    public async Task CreateChallengeAsync(
        AuthenticationChallenge challenge,
        CancellationToken cancellationToken
    )
    {
        string key = AuthenticationRules.Hash(
            AuthenticationRules.Text(challenge.Id, 128)
        );
        if (
            challenge.Version != 0
            || challenge.Attempts != 0
            || challenge.ExpiresAt <= challenge.CreatedAt
        )
        {
            throw InvalidState();
        }

        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        context.Add(
            new AuthenticationChallengeRecord
            {
                Key = key,
                Version = 0,
                Attempts = 0,
                CreatedUtcTicks = challenge.CreatedAt.UtcTicks,
                ExpiresUtcTicks = challenge.ExpiresAt.UtcTicks,
                ProtectedPayload = Protect("challenge:" + key, challenge),
            }
        );
        await context.SaveChangesAsync(cancellationToken);
    }

    public async Task<AuthenticationChallenge?> ReadChallengeAsync(
        string challengeId,
        CancellationToken cancellationToken
    )
    {
        string key = AuthenticationRules.Hash(
            AuthenticationRules.Text(challengeId, 128)
        );
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        AuthenticationChallengeRecord? row = await context
            .Set<AuthenticationChallengeRecord>()
            .AsNoTracking()
            .SingleOrDefaultAsync(
                value =>
                    value.Key == key
                    && value.ConsumedUtcTicks == null
                    && value.ClaimHash == null,
                cancellationToken
            );
        if (row is null)
        {
            return null;
        }

        AuthenticationChallenge challenge = Unprotect<AuthenticationChallenge>(
            "challenge:" + key,
            row.ProtectedPayload
        );
        if (
            challenge.Id != challengeId
            || challenge.CreatedAt.UtcTicks != row.CreatedUtcTicks
            || challenge.ExpiresAt.UtcTicks != row.ExpiresUtcTicks
        )
        {
            throw InvalidState();
        }

        return challenge with
        {
            Version = row.Version,
            Attempts = row.Attempts,
        };
    }

    public async Task<AuthenticationChallenge?> TryReserveAttemptAsync(
        AuthenticationChallenge challenge,
        DateTimeOffset now,
        int maximumAttempts,
        CancellationToken cancellationToken
    )
    {
        string key = AuthenticationRules.Hash(challenge.Id);
        string claim = AuthenticationRules.Token();
        string hash = AuthenticationRules.Hash(claim);
        long ticks = now.UtcTicks;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        int changed = await context
            .Set<AuthenticationChallengeRecord>()
            .Where(row =>
                row.Key == key
                && row.Version == challenge.Version
                && row.ConsumedUtcTicks == null
                && row.ClaimHash == null
                && row.CreatedUtcTicks <= ticks
                && row.ExpiresUtcTicks > ticks
                && row.Attempts < maximumAttempts
            )
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(
                            row => row.Attempts,
                            row => row.Attempts + 1
                        )
                        .SetProperty(row => row.Version, row => row.Version + 1)
                        .SetProperty(row => row.ClaimHash, hash),
                cancellationToken
            );
        return changed == 1
            ? challenge with
            {
                Version = checked(challenge.Version + 1),
                Attempts = challenge.Attempts + 1,
                ClaimToken = claim,
            }
            : null;
    }

    public Task<bool> TryCommitAsync(
        AuthenticationCommit commit,
        CancellationToken cancellationToken
    ) => TryCommitAsync(commit, false, cancellationToken);

    Task<bool> IAccountCommitStore.TryCommitAsync(
        AuthenticationCommit commit,
        bool credentialsUnchanged,
        CancellationToken cancellationToken
    ) => TryCommitAsync(commit, credentialsUnchanged, cancellationToken);

    public async Task RegisterFailureAsync(
        AuthenticationChallenge challenge,
        DateTimeOffset now,
        int maximumAttempts,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        await context
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(() =>
                RegisterFailureCoreAsync(
                    challenge,
                    now,
                    maximumAttempts,
                    cancellationToken
                )
            );
    }

    public async Task<bool> UpdateChallengeAsync(
        AuthenticationChallenge challenge,
        long expectedVersion,
        DateTimeOffset now,
        string? eventCode,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(challenge);
        AuthenticationRules.Text(challenge.Id, 128);
        if (eventCode is not null)
        {
            AuthenticationRules.Text(eventCode, 100);
        }
        if (
            expectedVersion < -1
            || challenge.Attempts < 0
            || challenge.ExpiresAt <= challenge.CreatedAt
            || challenge.ClaimToken is not null
        )
        {
            throw InvalidState();
        }
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        return await context
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(() =>
                UpdateChallengeCoreAsync(
                    challenge,
                    expectedVersion,
                    now,
                    eventCode,
                    cancellationToken
                )
            );
    }

    private bool SessionsMapped(TContext context) =>
        _sessionsMapped ??=
            context.Model.FindEntityType(typeof(InteractiveSessionRecord))
                is not null;

    private async Task<bool> TryCommitAsync(
        AuthenticationCommit commit,
        bool credentialsUnchanged,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        return await context
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(() =>
                TryCommitCoreAsync(
                    commit,
                    credentialsUnchanged,
                    cancellationToken
                )
            );
    }

    private async Task<bool> TryCommitCoreAsync(
        AuthenticationCommit commit,
        bool credentialsUnchanged,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(commit);
        AuthenticationRules.Text(commit.EventCode, 100);
        if (commit.ActorKey is { } actor)
        {
            AuthenticationRules.ActorKey(actor);
        }
        string key = AuthenticationRules.SubjectKey(commit.Account.Subject);
        // A passkey id with the device key prefix, which a custom
        // IPasskeyVerifier could return, would take a device key's index row.
        if (
            commit.Account.Passkeys.Any(passkey =>
                passkey.Id.StartsWith(
                    DeviceKeyIndexPrefix,
                    StringComparison.Ordinal
                )
            )
        )
        {
            throw InvalidState();
        }
        AuthenticationAccount changed = commit.Account with
        {
            Version = checked(commit.ExpectedAccountVersion + 1),
        };
        string payload = Protect("account:" + key, changed);
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        // A failed SaveChanges rolls the whole transaction back below.
        context.Database.AutoSavepointsEnabled = false;
        await using IDbContextTransaction transaction =
            await context.Database.BeginTransactionAsync(cancellationToken);
        try
        {
            if (commit.ExpectedAccountVersion == -1)
            {
                var created = new AuthenticationAccountRecord
                {
                    Key = key,
                    Version = 0,
                    SecurityVersion = changed.SecurityVersion,
                    SessionVersion = changed.SessionVersion,
                    ProtectedPayload = payload,
                };
                Summarize(created, changed);
                context.Add(created);
                await context.SaveChangesAsync(cancellationToken);
            }
            else
            {
                bool? hasTotp = changed.Totp is not null;
                int? passkeyCount = changed.Passkeys.Length;
                bool? hasRecovery = !changed.RecoveryHashes.IsEmpty;
                int? deviceKeyCount = changed.DeviceKeys.Length;
                int claimed = await context
                    .Set<AuthenticationAccountRecord>()
                    .Where(row =>
                        row.Key == key
                        && row.Version == commit.ExpectedAccountVersion
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(
                                    row => row.Version,
                                    changed.Version
                                )
                                .SetProperty(
                                    row => row.SecurityVersion,
                                    changed.SecurityVersion
                                )
                                .SetProperty(
                                    row => row.SessionVersion,
                                    changed.SessionVersion
                                )
                                .SetProperty(
                                    row => row.ProtectedPayload,
                                    payload
                                )
                                .SetProperty(row => row.HasTotp, hasTotp)
                                .SetProperty(
                                    row => row.PasskeyCount,
                                    passkeyCount
                                )
                                .SetProperty(
                                    row => row.HasRecovery,
                                    hasRecovery
                                )
                                .SetProperty(
                                    row => row.DeviceKeyCount,
                                    deviceKeyCount
                                )
                                .SetProperty(
                                    row => row.CredentialVersion,
                                    (long?)changed.CredentialVersion
                                ),
                        cancellationToken
                    );
                if (claimed == 0)
                {
                    return false;
                }
            }
            if (commit.Challenge is { } challenge)
            {
                if (
                    challenge.Authority != changed.Subject.Authority
                    || challenge.Subject is not null
                        && challenge.Subject != changed.Subject
                )
                {
                    throw InvalidState();
                }

                string challengeKey = AuthenticationRules.Hash(challenge.Id);
                string claimHash = AuthenticationRules.Hash(
                    challenge.ClaimToken ?? ""
                );
                long now = commit.Now.UtcTicks;
                int consumed = await context
                    .Set<AuthenticationChallengeRecord>()
                    .Where(row =>
                        row.Key == challengeKey
                        && row.Version == challenge.Version
                        && row.ConsumedUtcTicks == null
                        && row.CreatedUtcTicks <= now
                        && row.ExpiresUtcTicks > now
                        && row.Attempts <= commit.MaximumAttempts
                        && row.ClaimHash == claimHash
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(row => row.ConsumedUtcTicks, now)
                                .SetProperty(
                                    row => row.Version,
                                    row => row.Version + 1
                                )
                                .SetProperty(
                                    row => row.ClaimHash,
                                    (string?)null
                                ),
                        cancellationToken
                    );
                if (consumed == 0)
                {
                    return false;
                }
            }
            if (commit.KeepSessionId is { } keep)
            {
                // As a password change with RevokeOthers: in this
                // transaction, after the account row update, so a session
                // started meanwhile is either revoked or waits.
                if (
                    commit.ExpectedAccountVersion == -1
                    || !SessionsMapped(context)
                )
                {
                    throw InvalidState();
                }
                long revokedAt = commit.Now.UtcTicks;
                IQueryable<InteractiveSessionRecord> others = context
                    .Set<InteractiveSessionRecord>()
                    .Where(session =>
                        session.AccountKey == key
                        && session.RevokedUtcTicks == null
                        && session.Id != keep
                    );
                List<EndedImpersonation> ended = [];
                await EndImpersonationsAsync(
                    context,
                    others,
                    changed.Subject.Authority,
                    commit.Now,
                    ended,
                    cancellationToken
                );
                await others.ExecuteUpdateAsync(
                    update =>
                        update.SetProperty(
                            session => session.RevokedUtcTicks,
                            revokedAt
                        ),
                    cancellationToken
                );
                await EndImpersonationsByAsync(
                    context,
                    changed.Subject,
                    commit.Now,
                    ended,
                    cancellationToken
                );
            }
            // Under the version CAS above, unchanged ids mean the rows
            // already match the account this commit replaced.
            if (!credentialsUnchanged || commit.ExpectedAccountVersion == -1)
            {
                await SynchronizeIndexAsync(
                    context,
                    key,
                    changed,
                    cancellationToken
                );
            }
            await AddAuditAsync(
                context,
                Audit(
                    changed.Subject.Authority,
                    key,
                    commit.EventCode,
                    commit.Now,
                    commit.ActorKey
                ),
                cancellationToken: cancellationToken
            );
            foreach (string followed in commit.FollowedBy)
            {
                await AddAuditAsync(
                    context,
                    Audit(
                        changed.Subject.Authority,
                        key,
                        AuthenticationRules.Text(followed, 100),
                        commit.Now,
                        commit.ActorKey
                    ),
                    cancellationToken: cancellationToken
                );
            }
            await context.SaveChangesAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);
            await NotifyAccessAsync(context, cancellationToken);
            return true;
        }
        catch (DbUpdateException)
        {
            await transaction.RollbackAsync(cancellationToken);
            // Distinguish an actual competing owner/insert from storage failures.
            await using TContext read = await factory.CreateDbContextAsync(
                cancellationToken
            );
            bool competingInsert =
                commit.ExpectedAccountVersion == -1
                && await read.Set<AuthenticationAccountRecord>()
                    .AnyAsync(row => row.Key == key, cancellationToken);
            string realm = AuthenticationRules.Hash(changed.Subject.Authority);
            string[] credentials =
            [
                .. changed.Passkeys.Select(passkey =>
                    AuthenticationRules.Hash(passkey.Id)
                ),
            ];
            string[] deviceKeys =
            [
                .. changed.DeviceKeys.Select(deviceKey =>
                    DeviceKeyIndexHash(deviceKey.Id)
                ),
            ];
            // A public key enrolled on another account is a refusal of its
            // own, as the service's check of this account's keys is.
            if (
                !competingInsert
                && deviceKeys.Length > 0
                && await read.Set<AuthenticationCredentialRecord>()
                    .AnyAsync(
                        row =>
                            row.AuthorityHash == realm
                            && row.AccountKey != key
                            && deviceKeys.Contains(row.CredentialHash),
                        cancellationToken
                    )
            )
            {
                throw new StrongAuthenticationException(
                    "Authentication.FactorAlreadyExists"
                );
            }
            bool competingCredential =
                await read.Set<AuthenticationCredentialRecord>()
                    .AnyAsync(
                        row =>
                            row.AuthorityHash == realm
                            && row.AccountKey != key
                            && credentials.Contains(row.CredentialHash),
                        cancellationToken
                    );
            if (competingInsert || competingCredential)
            {
                return false;
            }

            throw;
        }
    }

    private async Task<bool> UpdateChallengeCoreAsync(
        AuthenticationChallenge challenge,
        long expectedVersion,
        DateTimeOffset now,
        string? eventCode,
        CancellationToken cancellationToken
    )
    {
        string key = AuthenticationRules.Hash(challenge.Id);
        string payload = Protect("challenge:" + key, challenge);
        long created = challenge.CreatedAt.UtcTicks;
        long expires = challenge.ExpiresAt.UtcTicks;
        long ticks = now.UtcTicks;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        context.Database.AutoSavepointsEnabled = false;
        await using IDbContextTransaction transaction =
            await context.Database.BeginTransactionAsync(cancellationToken);
        IQueryable<AuthenticationChallengeRecord> rows = context
            .Set<AuthenticationChallengeRecord>()
            .Where(row => row.Key == key);
        rows =
            expectedVersion == -1
                ? rows.Where(row => row.ExpiresUtcTicks <= ticks)
                : rows.Where(row =>
                    row.Version == expectedVersion
                    && row.ConsumedUtcTicks == null
                    && row.ClaimHash == null
                    && row.CreatedUtcTicks == created
                    && row.ExpiresUtcTicks > ticks
                );
        int changed = await rows.ExecuteUpdateAsync(
            update =>
                update
                    .SetProperty(row => row.Version, row => row.Version + 1)
                    .SetProperty(row => row.CreatedUtcTicks, created)
                    .SetProperty(row => row.ExpiresUtcTicks, expires)
                    .SetProperty(row => row.ConsumedUtcTicks, (long?)null)
                    .SetProperty(row => row.ClaimHash, (string?)null)
                    .SetProperty(row => row.Attempts, challenge.Attempts)
                    .SetProperty(row => row.ProtectedPayload, payload),
            cancellationToken
        );
        if (changed == 0)
        {
            if (expectedVersion != -1)
            {
                return false;
            }
            context.Add(
                new AuthenticationChallengeRecord
                {
                    Key = key,
                    Version = 0,
                    Attempts = challenge.Attempts,
                    CreatedUtcTicks = created,
                    ExpiresUtcTicks = expires,
                    ProtectedPayload = payload,
                }
            );
            try
            {
                await context.SaveChangesAsync(cancellationToken);
            }
            catch (DbUpdateException)
            {
                await transaction.RollbackAsync(cancellationToken);
                // A live row of this id is the loss; anything else a failure.
                await using TContext read = await factory.CreateDbContextAsync(
                    cancellationToken
                );
                if (
                    await read.Set<AuthenticationChallengeRecord>()
                        .AnyAsync(row => row.Key == key, cancellationToken)
                )
                {
                    return false;
                }
                throw;
            }
        }
        if (eventCode is not null)
        {
            await AddAuditAsync(
                context,
                Audit(
                    challenge.Authority,
                    challenge.Subject is null
                        ? null
                        : AuthenticationRules.SubjectKey(challenge.Subject),
                    eventCode,
                    now
                ),
                cancellationToken: cancellationToken
            );
            await context.SaveChangesAsync(cancellationToken);
        }
        await transaction.CommitAsync(cancellationToken);
        await NotifyAccessAsync(context, cancellationToken);
        return true;
    }

    private async Task RegisterFailureCoreAsync(
        AuthenticationChallenge challenge,
        DateTimeOffset now,
        int maximumAttempts,
        CancellationToken cancellationToken
    )
    {
        string key = AuthenticationRules.Hash(challenge.Id);
        string claimHash = AuthenticationRules.Hash(challenge.ClaimToken ?? "");
        long ticks = now.UtcTicks;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        context.Database.AutoSavepointsEnabled = false;
        await using IDbContextTransaction transaction =
            await context.Database.BeginTransactionAsync(cancellationToken);
        int changed = await context
            .Set<AuthenticationChallengeRecord>()
            .Where(row =>
                row.Key == key
                && row.Version == challenge.Version
                && row.ConsumedUtcTicks == null
                && row.CreatedUtcTicks <= ticks
                && row.ExpiresUtcTicks > ticks
                && row.Attempts <= maximumAttempts
                && row.ClaimHash == claimHash
            )
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(row => row.ClaimHash, (string?)null)
                        .SetProperty(
                            row => row.Version,
                            row => row.Version + 1
                        ),
                cancellationToken
            );
        if (changed > 0)
        {
            await AddAuditAsync(
                context,
                Audit(
                    challenge.Authority,
                    challenge.Subject is null
                        ? null
                        : AuthenticationRules.SubjectKey(challenge.Subject),
                    "Authentication.VerificationRejected",
                    now
                ),
                cancellationToken: cancellationToken
            );
            await context.SaveChangesAsync(cancellationToken);
        }
        await transaction.CommitAsync(cancellationToken);
        await NotifyAccessAsync(context, cancellationToken);
    }

    private async Task SynchronizeIndexAsync(
        TContext context,
        string key,
        AuthenticationAccount account,
        CancellationToken token
    )
    {
        string realm = AuthenticationRules.Hash(account.Subject.Authority);
        string[] hashes =
        [
            .. account.Passkeys.Select(passkey =>
                AuthenticationRules.Hash(passkey.Id)
            ),
            .. account.DeviceKeys.Select(deviceKey =>
                DeviceKeyIndexHash(deviceKey.Id)
            ),
        ];
        await context
            .Set<AuthenticationCredentialRecord>()
            .Where(row =>
                row.AccountKey == key && !hashes.Contains(row.CredentialHash)
            )
            .ExecuteDeleteAsync(token);
        string[] existing = await context
            .Set<AuthenticationCredentialRecord>()
            .Where(row => row.AccountKey == key)
            .Select(row => row.CredentialHash)
            .ToArrayAsync(token);
        foreach (string hash in hashes.Except(existing, StringComparer.Ordinal))
        {
            context.Add(
                new AuthenticationCredentialRecord
                {
                    AuthorityHash = realm,
                    CredentialHash = hash,
                    AccountKey = key,
                }
            );
        }
    }

    private AuthenticationAccount DecodeAccount(AuthenticationAccountRecord row)
    {
        AuthenticationAccount account = Unprotect<AuthenticationAccount>(
            "account:" + row.Key,
            row.ProtectedPayload
        );
        if (
            AuthenticationRules.SubjectKey(account.Subject) != row.Key
            || account.SecurityVersion != row.SecurityVersion
            || account.SessionVersion != row.SessionVersion
            || account.Version != row.Version
        )
        {
            throw InvalidState();
        }

        return account;
    }

    private static void Summarize(
        AuthenticationAccountRecord row,
        AuthenticationAccount account
    )
    {
        row.HasTotp = account.Totp is not null;
        row.PasskeyCount = account.Passkeys.Length;
        row.HasRecovery = !account.RecoveryHashes.IsEmpty;
        row.DeviceKeyCount = account.DeviceKeys.Length;
        row.CredentialVersion = account.CredentialVersion;
    }

    private string Protect<T>(string purpose, T value)
    {
        string json = JsonSerializer.Serialize(value);
        if (json.Length > 524288)
        {
            throw InvalidState();
        }

        return protector.Protect(purpose, json);
    }

    private T Unprotect<T>(string purpose, string value) =>
        JsonSerializer.Deserialize<T>(protector.Unprotect(purpose, value))
        ?? throw InvalidState();

    private static string DeviceKeyIndexHash(string id) =>
        AuthenticationRules.Hash(DeviceKeyIndexPrefix + id);

    private static AuthenticationAuditRecord Audit(
        string authority,
        string? key,
        string code,
        DateTimeOffset now,
        string? actorKey = null
    ) =>
        new()
        {
            Id = Guid.NewGuid(),
            AuthorityHash = AuthenticationRules.Hash(authority),
            AccountKey = key,
            EventCode = code,
            OccurredUtcTicks = now.UtcTicks,
            ActorKey = actorKey,
        };

    private static InvalidOperationException InvalidState() =>
        new("Authentication state is invalid.");
}

public static class AuthenticationStoreRegistration
{
    public static IServiceCollection AddStrongAuthenticationStore<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddScoped<
            IStrongAuthenticationStore,
            EfStrongAuthenticationStore<TContext>
        >();
        services.TryAddScoped<
            IInteractiveSessionStore,
            EfStrongAuthenticationStore<TContext>
        >();
        services.AddAccountRecovery<TContext>();
        return services;
    }
}
