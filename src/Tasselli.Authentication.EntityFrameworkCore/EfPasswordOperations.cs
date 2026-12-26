using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.EntityFrameworkCore;

public sealed partial class EfStrongAuthenticationStore<TContext>
    : IPasswordCredentialStore,
        IPasswordPresence
    where TContext : DbContext
{
    private const int MaximumHashLength = 512;
    private const string PasswordResetIssued =
        "Authentication.PasswordResetIssued";

    private static readonly CompiledQuery<
        TContext,
        Func<
            TContext,
            string,
            CancellationToken,
            Task<AuthenticationPasswordRecord?>
        >
    > PasswordQuery = new(() =>
        EF.CompileAsyncQuery(
            (
                TContext context,
                string key,
                CancellationToken cancellationToken
            ) =>
                context
                    .Set<AuthenticationPasswordRecord>()
                    .AsNoTracking()
                    .SingleOrDefault(value => value.AccountKey == key)
        )
    );

    private readonly IPasswordWriteParticipant<TContext>[] _passwordParticipants =
    [];

    async Task<PasswordCredential?> IPasswordCredentialStore.ReadAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    )
    {
        string key = AuthenticationRules.SubjectKey(subject);
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        AuthenticationPasswordRecord? row = await PasswordQuery.For(context)(
            context,
            key,
            cancellationToken
        );
        return row is null
            ? null
            : new(
                subject,
                UnprotectHash(row),
                row.Version,
                Instant(row.UpdatedUtcTicks)
            );
    }

    async Task<bool> IPasswordPresence.HasPasswordAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    )
    {
        string key = AuthenticationRules.SubjectKey(subject);
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        return await context
            .Set<AuthenticationPasswordRecord>()
            .AnyAsync(value => value.AccountKey == key, cancellationToken);
    }

    public async Task<PasswordWriteStatus> WriteAsync(
        PasswordWrite write,
        CancellationToken cancellationToken
    ) => (await WriteReportingAsync(write, cancellationToken)).Status;

    public async Task<PasswordWriteReport> WriteReportingAsync(
        PasswordWrite write,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(write);
        string key = AuthenticationRules.SubjectKey(write.Subject);
        AuthenticationRules.Text(write.Hash, MaximumHashLength);
        if (write.ActorKey is { } actor)
        {
            AuthenticationRules.ActorKey(actor);
        }
        if (
            !Enum.IsDefined(write.Kind)
            || !Enum.IsDefined(write.SessionEffect)
            || write.Kind == PasswordWriteKind.Rehash
                && (
                    write.ExpectedPasswordVersion is null
                    || write.ExpectedHash is null
                )
            // Only a set names the session that stays.
            || write.SessionEffect == FactorChangeSessionEffect.RevokeOthers
                && (
                    write.Kind != PasswordWriteKind.Set
                    || write.KeepSessionId is null
                )
        )
        {
            throw new ArgumentException(
                "Invalid password write.",
                nameof(write)
            );
        }
        if (write.Kind != PasswordWriteKind.Rehash)
        {
            // The password row needs its account row; a rehash implies one.
            await EnsureAccountAsync(write, cancellationToken);
        }
        // The participant exception of the last attempt: it leaves the
        // execution strategy unwrapped, so a transient one is retried, and
        // is wrapped only after.
        Exception? refusal = null;
        try
        {
            return await WritePasswordAsync(
                write,
                key,
                error => refusal = error,
                cancellationToken
            );
        }
        catch (Exception error)
            when (refusal is not null
                && refusal is not OperationCanceledException
                && (error == refusal || error.InnerException == refusal)
            )
        {
            throw new StrongAuthenticationException(
                "Authentication.PasswordWriteRefused",
                refusal
            );
        }
    }

    public Task<bool> MarkComplianceAsync(
        AuthenticationSubject subject,
        long expectedCredentialVersion,
        bool compliant,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        string key = AuthenticationRules.SubjectKey(subject);
        // Judged on the decoded account, so legacy rows without summary
        // columns are covered; a set, reset or changing import that commits
        // first bumps the credential version, and the marker is not written.
        return SessionTransactionAsync(
            async context =>
            {
                AuthenticationAccountRecord row;
                try
                {
                    row = await LockAccountAsync(
                        context,
                        key,
                        cancellationToken
                    );
                }
                catch (StrongAuthenticationException)
                {
                    return false;
                }
                if (
                    DecodeAccount(row).CredentialVersion
                    != expectedCredentialVersion
                )
                {
                    return false;
                }
                long? marker = compliant ? null : now.UtcTicks;
                if (
                    row.PasswordChangeRequiredUtcTicks is null
                    != marker is null
                )
                {
                    row.PasswordChangeRequiredUtcTicks = marker;
                    await context.SaveChangesAsync(cancellationToken);
                }
                return true;
            },
            cancellationToken
        );
    }

    public async Task RecordRejectionAsync(
        string authority,
        AuthenticationSubject? subject,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        AuthenticationRules.Text(authority, 128);
        string? key = subject is null
            ? null
            : AuthenticationRules.SubjectKey(subject);
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        await AddAuditAsync(
            context,
            Audit(authority, key, "Authentication.PasswordRejected", now),
            cancellationToken: cancellationToken
        );
        await context.SaveChangesAsync(cancellationToken);
        await NotifyAccessAsync(context, cancellationToken);
    }

    public async Task RecordLoginBlockedAsync(
        string authority,
        AuthenticationSubject subject,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        AuthenticationRules.Text(authority, 128);
        string key = AuthenticationRules.SubjectKey(subject);
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        await AddAuditAsync(
            context,
            Audit(authority, key, "Authentication.LoginBlocked", now),
            cancellationToken: cancellationToken
        );
        await context.SaveChangesAsync(cancellationToken);
        await NotifyAccessAsync(context, cancellationToken);
    }

    public async Task RecordEventAsync(
        AuthenticationSubject subject,
        string eventCode,
        string? actorKey,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        string key = AuthenticationRules.SubjectKey(subject);
        AuthenticationRules.Text(eventCode, 100);
        if (actorKey is not null)
        {
            AuthenticationRules.ActorKey(actorKey);
        }
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        await AddAuditAsync(
            context,
            Audit(subject.Authority, key, eventCode, now, actorKey),
            cancellationToken: cancellationToken
        );
        await context.SaveChangesAsync(cancellationToken);
        await NotifyAccessAsync(context, cancellationToken);
    }

    public async Task<string?> FindResetIssuerAsync(
        AuthenticationSubject subject,
        string actorDigest,
        CancellationToken cancellationToken
    )
    {
        string key = AuthenticationRules.SubjectKey(subject);
        if (actorDigest is not { Length: 32 })
        {
            return null;
        }
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        // Few staff reset one subject, so the digest is matched here rather
        // than in SQL, which has no portable SHA-256.
        List<string?> actors = await context
            .Set<AuthenticationAuditRecord>()
            .AsNoTracking()
            .Where(row =>
                row.AccountKey == key
                && row.EventCode == PasswordResetIssued
                && row.ActorKey != null
            )
            .Select(row => row.ActorKey)
            .Distinct()
            .ToListAsync(cancellationToken);
        return actors.FirstOrDefault(actor =>
            AuthenticationRules
                .Hash(actor!)
                .StartsWith(actorDigest, StringComparison.Ordinal)
        );
    }

    private Task<PasswordWriteReport> WritePasswordAsync(
        PasswordWrite write,
        string key,
        Action<Exception> refused,
        CancellationToken cancellationToken
    ) =>
        SessionTransactionAsync<PasswordWriteReport>(
            async context =>
            {
                AuthenticationAccountRecord row = await LockAccountAsync(
                    context,
                    key,
                    cancellationToken
                );
                AuthenticationAccount account = DecodeAccount(row);
                if (
                    write.ExpectedCredentialVersion is { } expected
                    && expected != account.CredentialVersion
                )
                {
                    return new(PasswordWriteStatus.Conflict, []);
                }
                AuthenticationPasswordRecord? password = await context
                    .Set<AuthenticationPasswordRecord>()
                    .SingleOrDefaultAsync(
                        value => value.AccountKey == key,
                        cancellationToken
                    );
                string? current = password is null
                    ? null
                    : UnprotectHash(password);
                bool changesCredential;
                string eventCode;
                switch (write.Kind)
                {
                    case PasswordWriteKind.Rehash:
                        if (
                            password is null
                            || password.Version != write.ExpectedPasswordVersion
                            || current != write.ExpectedHash
                        )
                        {
                            return new(PasswordWriteStatus.Conflict, []);
                        }
                        changesCredential = false;
                        eventCode = "Authentication.PasswordRehashed";
                        break;
                    case PasswordWriteKind.Import:
                        if (current == write.Hash)
                        {
                            return new(PasswordWriteStatus.Unchanged, []);
                        }
                        if (current is not null && write.OnlyIfAbsent)
                        {
                            return new(PasswordWriteStatus.Present, []);
                        }
                        // Filling an empty slot leaves outstanding proofs,
                        // elevations and reset links valid.
                        changesCredential = current is not null;
                        eventCode = "Authentication.PasswordImported";
                        break;
                    case PasswordWriteKind.Reset:
                        changesCredential = true;
                        eventCode = "Authentication.PasswordReset";
                        break;
                    default:
                        changesCredential = true;
                        eventCode = write.SelfService
                            ? "Authentication.PasswordChanged"
                            : "Authentication.PasswordSet";
                        break;
                }
                if (password is null)
                {
                    password = new() { AccountKey = key, Version = 0 };
                    context.Add(password);
                }
                else
                {
                    password.Version = checked(password.Version + 1);
                }
                password.ProtectedHash = protector.Protect(
                    "password:" + key,
                    write.Hash
                );
                password.UpdatedUtcTicks = write.Now.UtcTicks;
                if (changesCredential)
                {
                    // A new password is judged at its own next login.
                    row.PasswordChangeRequiredUtcTicks = null;
                    WriteAccount(
                        row,
                        account with
                        {
                            CredentialVersion = checked(
                                account.CredentialVersion + 1
                            ),
                            SecurityVersion =
                                write.SessionEffect
                                == FactorChangeSessionEffect.RevokeAll
                                    ? checked(account.SecurityVersion + 1)
                                    : account.SecurityVersion,
                            Completions = [],
                        }
                    );
                }
                List<EndedImpersonation> ended = [];
                if (
                    write.SessionEffect
                    == FactorChangeSessionEffect.RevokeOthers
                )
                {
                    // In this transaction and after the account lock, so a
                    // session started meanwhile is either revoked or waits.
                    Guid keep = write.KeepSessionId!.Value;
                    long now = write.Now.UtcTicks;
                    IQueryable<InteractiveSessionRecord> others = context
                        .Set<InteractiveSessionRecord>()
                        .Where(session =>
                            session.AccountKey == key
                            && session.RevokedUtcTicks == null
                            && session.Id != keep
                        );
                    // Impersonations of this subject end with the rows a
                    // revoke-others writes.
                    await EndImpersonationsAsync(
                        context,
                        others,
                        write.Subject.Authority,
                        write.Now,
                        ended,
                        cancellationToken
                    );
                    await others.ExecuteUpdateAsync(
                        update =>
                            update.SetProperty(
                                session => session.RevokedUtcTicks,
                                now
                            ),
                        cancellationToken
                    );
                }
                // Whatever the session effect, a new password ends every
                // impersonation this subject started as staff.
                if (
                    changesCredential
                    || write.SessionEffect
                        == FactorChangeSessionEffect.RevokeOthers
                )
                {
                    await EndImpersonationsByAsync(
                        context,
                        write.Subject,
                        write.Now,
                        ended,
                        cancellationToken
                    );
                }
                await AddAuditAsync(
                    context,
                    Audit(
                        write.Subject.Authority,
                        key,
                        eventCode,
                        write.Now,
                        write.ActorKey
                    ),
                    cancellationToken: cancellationToken
                );
                // The store's own entities, so a save failure on a row a
                // participant added or changed counts as its refusal.
                HashSet<object>? own = null;
                if (
                    write.Kind != PasswordWriteKind.Rehash
                    && _passwordParticipants.Length > 0
                )
                {
                    own = new(
                        context
                            .ChangeTracker.Entries()
                            .Select(entry => entry.Entity),
                        ReferenceEqualityComparer.Instance
                    );
                    var notice = new PasswordWriteNotice(
                        write.Subject,
                        write.Kind,
                        write.Now
                    )
                    {
                        ActorKey = write.ActorKey,
                        CredentialVersion = changesCredential
                            ? checked(account.CredentialVersion + 1)
                            : account.CredentialVersion,
                        ChangesCredential = changesCredential,
                    };
                    foreach (
                        IPasswordWriteParticipant<TContext> participant in _passwordParticipants
                    )
                    {
                        try
                        {
                            await participant.OnWritingAsync(
                                context,
                                notice,
                                cancellationToken
                            );
                        }
                        catch (Exception error)
                        {
                            refused(error);
                            throw;
                        }
                    }
                }
                try
                {
                    await context.SaveChangesAsync(cancellationToken);
                }
                catch (DbUpdateException error)
                    when (own is not null
                        && error.Entries.Any(entry =>
                            !own.Contains(entry.Entity)
                        )
                    )
                {
                    refused(error);
                    throw;
                }
                return new(PasswordWriteStatus.Written, ended);
            },
            cancellationToken,
            savepoints: _passwordParticipants.Length > 0
        );

    private async Task EnsureAccountAsync(
        PasswordWrite write,
        CancellationToken cancellationToken
    )
    {
        // A competing insert makes the commit return false; the row exists
        // either way.
        if (await ReadAsync(write.Subject, cancellationToken) is null)
        {
            await TryCommitAsync(
                new(
                    AuthenticationRules.Empty(write.Subject),
                    -1,
                    null,
                    write.Now,
                    1,
                    "Authentication.SubjectInitialized"
                )
                {
                    ActorKey = write.ActorKey,
                },
                cancellationToken
            );
        }
    }

    private string UnprotectHash(AuthenticationPasswordRecord row) =>
        protector.Unprotect("password:" + row.AccountKey, row.ProtectedHash);
}

public static class PasswordStoreRegistration
{
    /// <summary>
    /// The password store on the strong authentication tables, plus an
    /// attempt limiter that commits in its own transaction and the login
    /// continuation store (AddTasselliLoginContinuationStore). Apply
    /// AuthenticationPasswordConfiguration and ActionLimitConfiguration to
    /// TContext, and call AddTasselliActionLimiter for the partition key;
    /// the Tasselli login flow also needs LoginContinuationConfiguration.
    /// </summary>
    public static IServiceCollection AddTasselliPasswordStore<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddScoped<
            IPasswordCredentialStore,
            EfStrongAuthenticationStore<TContext>
        >();
        services.TryAddScoped<IAuthenticationAttemptLimiter>(
            provider => new EfAuthenticationAttemptLimiter<TContext>(
                provider.GetRequiredService<IDbContextFactory<TContext>>(),
                provider
                    .GetRequiredService<IOptions<ActionLimiterOptions>>()
                    .Value
            )
        );
        services.AddTasselliLoginContinuationStore<TContext>();
        services.AddPasswordRecovery<TContext>();
        return services;
    }
}
