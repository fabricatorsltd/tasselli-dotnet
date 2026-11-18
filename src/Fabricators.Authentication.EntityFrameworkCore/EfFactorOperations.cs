using System.Security.Cryptography;
using System.Text;
using Fabricators.Application.Security.StrongAuthentication;
using Microsoft.EntityFrameworkCore;

namespace Fabricators.Authentication.EntityFrameworkCore;

public sealed partial class EfStrongAuthenticationStore<TContext>
    where TContext : DbContext
{
    private const string FactorsResetEvent = "Authentication.FactorsReset";

    public async Task<bool> ResetFactorsAsync(
        AuthenticationFactorReset reset,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(reset);
        if (reset.EventId == Guid.Empty)
        {
            throw new ArgumentException(
                "A stable security-event ID is required.",
                nameof(reset)
            );
        }
        if (
            reset.Scope == FactorResetScope.None
            || (reset.Scope & ~FactorResetScope.All) != 0
        )
        {
            throw new ArgumentOutOfRangeException(nameof(reset));
        }
        AuthenticationRules.ActorKey(reset.ActorKey);
        string key = AuthenticationRules.SubjectKey(reset.Subject);
        if (await ReadAsync(reset.Subject, cancellationToken) is null)
        {
            await TryCommitAsync(
                new(
                    AuthenticationRules.Empty(reset.Subject),
                    -1,
                    null,
                    reset.Now,
                    1,
                    "Authentication.SubjectInitialized"
                )
                {
                    ActorKey = reset.ActorKey,
                },
                cancellationToken
            );
        }
        // Separate from the raw event ID so the same security event can also
        // drive InvalidateSubjectAsync, which keys its audit row on it.
        Guid auditId = new(
            SHA256
                .HashData(
                    Encoding.UTF8.GetBytes(
                        "factors-reset\0" + reset.EventId.ToString("N")
                    )
                )
                .AsSpan(0, 16)
        );
        return await SessionTransactionAsync(
            async context =>
            {
                AuthenticationAccountRecord row = await LockAccountAsync(
                    context,
                    key,
                    cancellationToken
                );
                AuthenticationAccount account = DecodeAccount(row);
                AuthenticationAuditRecord? existing = await context
                    .Set<AuthenticationAuditRecord>()
                    .AsNoTracking()
                    .SingleOrDefaultAsync(
                        value => value.Id == auditId,
                        cancellationToken
                    );
                if (existing is not null)
                {
                    if (
                        existing.AccountKey != key
                        || existing.EventCode != FactorsResetEvent
                    )
                    {
                        throw InvalidState();
                    }
                    return false;
                }
                AuthenticationAccount changed = account with
                {
                    Totp = reset.Scope.HasFlag(FactorResetScope.Totp)
                        ? null
                        : account.Totp,
                    Passkeys = reset.Scope.HasFlag(FactorResetScope.Passkeys)
                        ? []
                        : account.Passkeys,
                    RecoveryHashes = reset.Scope.HasFlag(
                        FactorResetScope.Recovery
                    )
                        ? []
                        : account.RecoveryHashes,
                    CredentialVersion = checked(account.CredentialVersion + 1),
                    SecurityVersion = checked(account.SecurityVersion + 1),
                    Completions = [],
                };
                if (changed.Totp is null && changed.Passkeys.IsEmpty)
                {
                    changed = changed with { RecoveryHashes = [] };
                }
                WriteAccount(row, changed);
                await SynchronizeIndexAsync(
                    context,
                    key,
                    changed,
                    cancellationToken
                );
                AuthenticationAuditRecord audit = Audit(
                    reset.Subject.Authority,
                    key,
                    FactorsResetEvent,
                    reset.Now,
                    reset.ActorKey
                );
                audit.Id = auditId;
                context.Add(audit);
                await context.SaveChangesAsync(cancellationToken);
                return true;
            },
            cancellationToken
        );
    }

    public async Task<
        IReadOnlyList<AuthenticationFactorSummary>
    > ReadFactorSummariesAsync(
        string authority,
        IReadOnlyCollection<string> userIds,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(userIds);
        AuthenticationRules.Text(authority, 128);
        string[] users = [.. userIds.Distinct(StringComparer.Ordinal)];
        if (users.Length > AuthenticationFactorSummary.MaximumBatchSize)
        {
            throw new ArgumentOutOfRangeException(nameof(userIds));
        }
        Dictionary<string, string> keys = users.ToDictionary(
            user => AuthenticationRules.SubjectKey(new(authority, user)),
            user => user,
            StringComparer.Ordinal
        );
        if (keys.Count == 0)
        {
            return [];
        }
        string[] requested = [.. keys.Keys];
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        var rows = await context
            .Set<AuthenticationAccountRecord>()
            .AsNoTracking()
            .Where(row => requested.Contains(row.Key))
            .Select(row => new
            {
                row.Key,
                row.HasTotp,
                row.PasskeyCount,
                row.HasRecovery,
                row.CredentialVersion,
            })
            .ToArrayAsync(cancellationToken);
        var found = new Dictionary<string, AuthenticationFactorSummary>(
            StringComparer.Ordinal
        );
        foreach (var row in rows)
        {
            if (
                row is
                {
                    HasTotp: { } totp,
                    PasskeyCount: { } count,
                    HasRecovery: { } recovery,
                    CredentialVersion: { } version,
                }
            )
            {
                found[row.Key] = new(
                    keys[row.Key],
                    totp,
                    count,
                    recovery,
                    version
                );
            }
        }
        string[] legacy =
        [
            .. rows.Select(row => row.Key)
                .Where(key => !found.ContainsKey(key)),
        ];
        if (legacy.Length > 0)
        {
            // Rows untouched since 0.21.x have no summary until
            // BackfillFactorSummariesAsync or their next write.
            foreach (
                AuthenticationAccountRecord row in await context
                    .Set<AuthenticationAccountRecord>()
                    .AsNoTracking()
                    .Where(row => legacy.Contains(row.Key))
                    .ToArrayAsync(cancellationToken)
            )
            {
                AuthenticationAccount account = DecodeAccount(row);
                found[row.Key] = Summary(keys[row.Key], account);
            }
        }
        return
        [
            .. keys.Select(pair =>
                found.TryGetValue(
                    pair.Key,
                    out AuthenticationFactorSummary? value
                )
                    ? value
                    : new(pair.Value, false, 0, false, 0)
            ),
        ];
    }

    /// <summary>Fills factor summary columns on rows last written by 0.21.x or earlier; returns the number of rows updated, zero when none remain.</summary>
    public async Task<int> BackfillFactorSummariesAsync(
        int batchSize,
        CancellationToken cancellationToken
    )
    {
        if (batchSize is < 1 or > 1000)
        {
            throw new ArgumentOutOfRangeException(nameof(batchSize));
        }
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        AuthenticationAccountRecord[] rows = await context
            .Set<AuthenticationAccountRecord>()
            .AsNoTracking()
            .Where(row => row.HasTotp == null)
            .OrderBy(row => row.Key)
            .Take(batchSize)
            .ToArrayAsync(cancellationToken);
        int updated = 0;
        foreach (AuthenticationAccountRecord row in rows)
        {
            AuthenticationAccount account = DecodeAccount(row);
            bool? hasTotp = account.Totp is not null;
            int? passkeyCount = account.Passkeys.Length;
            bool? hasRecovery = !account.RecoveryHashes.IsEmpty;
            long? credentialVersion = account.CredentialVersion;
            long version = row.Version;
            updated += await context
                .Set<AuthenticationAccountRecord>()
                .Where(value =>
                    value.Key == row.Key
                    && value.Version == version
                    && value.HasTotp == null
                )
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(value => value.HasTotp, hasTotp)
                            .SetProperty(
                                value => value.PasskeyCount,
                                passkeyCount
                            )
                            .SetProperty(
                                value => value.HasRecovery,
                                hasRecovery
                            )
                            .SetProperty(
                                value => value.CredentialVersion,
                                credentialVersion
                            ),
                    cancellationToken
                );
        }
        return updated;
    }

    private static AuthenticationFactorSummary Summary(
        string userId,
        AuthenticationAccount account
    ) =>
        new(
            userId,
            account.Totp is not null,
            account.Passkeys.Length,
            !account.RecoveryHashes.IsEmpty,
            account.CredentialVersion
        );
}
