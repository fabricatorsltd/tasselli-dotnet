using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.EntityFrameworkCore;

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
        // A subject without state has no factors; a mistyped id must not create one.
        if (await ReadAsync(reset.Subject, cancellationToken) is null)
        {
            return false;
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
                    DeviceKeys = reset.Scope.HasFlag(
                        FactorResetScope.DeviceKeys
                    )
                        ? []
                        : account.DeviceKeys,
                    RecoveryHashes = reset.Scope.HasFlag(
                        FactorResetScope.Recovery
                    )
                        ? []
                        : account.RecoveryHashes,
                    CredentialVersion = checked(account.CredentialVersion + 1),
                    SecurityVersion = checked(account.SecurityVersion + 1),
                    Completions = [],
                };
                if (
                    changed.Totp is null
                    && changed.Passkeys.IsEmpty
                    && changed.DeviceKeys.IsEmpty
                )
                {
                    changed = changed with { RecoveryHashes = [] };
                }
                if (changed.RecoveryHashes.IsEmpty)
                {
                    // No codes, no provenance (RFC 0010).
                    changed = changed with
                    {
                        RecoveryIssuedAt = null,
                        RecoveryIssueAssurance = null,
                        RecoveryCooldownStartsAt = null,
                    };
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
                await AddAuditAsync(
                    context,
                    audit,
                    cancellationToken: cancellationToken
                );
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
        IReadOnlyCollection<Guid> userIds,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(userIds);
        AuthenticationRules.Text(authority, 128);
        Guid[] users = [.. userIds.Distinct()];
        if (users.Length > AuthenticationFactorSummary.MaximumBatchSize)
        {
            throw new ArgumentOutOfRangeException(nameof(userIds));
        }
        Dictionary<string, Guid> keys = users.ToDictionary(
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
                row.DeviceKeyCount,
                row.PasswordChangeRequiredUtcTicks,
            })
            .ToArrayAsync(cancellationToken);
        var found = new Dictionary<string, AuthenticationFactorSummary>(
            StringComparer.Ordinal
        );
        foreach (var row in rows)
        {
            if (
                StoredSummary(
                    keys[row.Key],
                    row.HasTotp,
                    row.PasskeyCount,
                    row.HasRecovery,
                    row.CredentialVersion,
                    row.DeviceKeyCount,
                    row.PasswordChangeRequiredUtcTicks
                ) is
                { } summary
            )
            {
                found[row.Key] = summary;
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
                found[row.Key] = Summary(keys[row.Key], account) with
                {
                    PasswordChangeRequired =
                        row.PasswordChangeRequiredUtcTicks is not null,
                };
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

    /// <summary>Fills factor summary columns on one batch of rows that lack them; returns the rows updated in this batch. A batch can return 0 while rows remain, for example when concurrent writes win every row, so confirm with CountPendingFactorSummariesAsync.</summary>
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
            .Where(row =>
                row.HasTotp == null
                || row.PasskeyCount == null
                || row.HasRecovery == null
                || row.CredentialVersion == null
            )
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
            int? deviceKeyCount = account.DeviceKeys.Length;
            long version = row.Version;
            updated += await context
                .Set<AuthenticationAccountRecord>()
                .Where(value =>
                    value.Key == row.Key
                    && value.Version == version
                    && (
                        value.HasTotp == null
                        || value.PasskeyCount == null
                        || value.HasRecovery == null
                        || value.CredentialVersion == null
                    )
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
                                value => value.DeviceKeyCount,
                                deviceKeyCount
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

    /// <summary>Decrypts the protected payloads of the first sampleSize account rows in key order, as the backfill does, and reports how many were sampled and how many failed. Run it before ClearFactorSummariesAsync: a failure means this key ring cannot read the accounts, so the backfill could not recompute a cleared summary. Sampled is 0 when no account row exists.</summary>
    public async Task<FactorKeyRingProbe> ProbeKeyRingAsync(
        int sampleSize,
        CancellationToken cancellationToken
    )
    {
        if (sampleSize is < 1 or > 1000)
        {
            throw new ArgumentOutOfRangeException(nameof(sampleSize));
        }
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        (string[] keys, int failed) = await ProbeAsync(
            context
                .Set<AuthenticationAccountRecord>()
                .OrderBy(row => row.Key)
                .Take(sampleSize),
            cancellationToken
        );
        return new(keys.Length, failed);
    }

    /// <summary>Empties the factor summary columns of the next batchSize rows after afterKey, in key order, so the backfill recomputes them, including stale summaries; returns the last key of the batch to pass as afterKey next, or null when no row remains. Run it from a null key until it returns null, once; reads decrypt the emptied rows until they are filled again. Each batch first decrypts its rows and throws InvalidOperationException, clearing nothing, when any of them fails, so a wrong key ring cannot empty summaries the backfill cannot recompute.</summary>
    public async Task<string?> ClearFactorSummariesAsync(
        string? afterKey,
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
        IQueryable<AuthenticationAccountRecord> rows =
            context.Set<AuthenticationAccountRecord>();
        if (afterKey is not null)
        {
            rows = rows.Where(row => row.Key.CompareTo(afterKey) > 0);
        }
        (string[] keys, int failed) = await ProbeAsync(
            rows.OrderBy(row => row.Key).Take(batchSize),
            cancellationToken
        );
        if (keys.Length == 0)
        {
            return null;
        }
        // The backfill recomputes a summary only from a payload this key ring
        // decrypts, so a wrong key directory must not empty any summary.
        if (failed > 0)
        {
            throw new InvalidOperationException(
                $"The data-protection key ring cannot decrypt {failed} of {keys.Length} account payloads in this batch; no factor summary was cleared."
            );
        }
        await context
            .Set<AuthenticationAccountRecord>()
            .Where(row => keys.Contains(row.Key))
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(value => value.HasTotp, (bool?)null)
                        .SetProperty(value => value.PasskeyCount, (int?)null)
                        .SetProperty(value => value.HasRecovery, (bool?)null)
                        .SetProperty(value => value.DeviceKeyCount, (int?)null)
                        .SetProperty(
                            value => value.CredentialVersion,
                            (long?)null
                        ),
                cancellationToken
            );
        return keys[^1];
    }

    /// <summary>Counts rows with an empty factor summary column, such as rows inserted after a backfill batch; zero means no row lacks a summary, not that every summary is current.</summary>
    public async Task<int> CountPendingFactorSummariesAsync(
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        return await context
            .Set<AuthenticationAccountRecord>()
            .CountAsync(
                row =>
                    row.HasTotp == null
                    || row.PasskeyCount == null
                    || row.HasRecovery == null
                    || row.CredentialVersion == null,
                cancellationToken
            );
    }

    // Streams the rows so one protected payload is in memory at a time,
    // whatever the batch size; returns the keys read in order.
    private async Task<(string[] Keys, int Failed)> ProbeAsync(
        IQueryable<AuthenticationAccountRecord> rows,
        CancellationToken cancellationToken
    )
    {
        List<string> keys = [];
        int failed = 0;
        await foreach (
            var row in rows.AsNoTracking()
                .Select(row => new
                {
                    row.Key,
                    row.Version,
                    row.SecurityVersion,
                    row.SessionVersion,
                    row.ProtectedPayload,
                })
                .AsAsyncEnumerable()
                .WithCancellation(cancellationToken)
        )
        {
            keys.Add(row.Key);
            try
            {
                DecodeAccount(
                    new()
                    {
                        Key = row.Key,
                        Version = row.Version,
                        SecurityVersion = row.SecurityVersion,
                        SessionVersion = row.SessionVersion,
                        ProtectedPayload = row.ProtectedPayload,
                    }
                );
            }
            // FormatException: the payload is not valid base64url.
            catch (Exception exception)
                when (exception
                        is CryptographicException
                            or FormatException
                            or JsonException
                            or InvalidOperationException
                )
            {
                failed++;
            }
        }
        return ([.. keys], failed);
    }

    // Null for a row without a stored summary, whose payload is decoded.
    private static AuthenticationFactorSummary? StoredSummary(
        Guid userId,
        bool? hasTotp,
        int? passkeyCount,
        bool? hasRecovery,
        long? credentialVersion,
        int? deviceKeyCount,
        long? passwordChangeRequiredUtcTicks
    ) =>
        hasTotp is { } totp
        && passkeyCount is { } count
        && hasRecovery is { } recovery
        && credentialVersion is { } version
            ? new(userId, totp, count, recovery, version)
            {
                PasswordChangeRequired =
                    passwordChangeRequiredUtcTicks is not null,
                DeviceKeyCount = deviceKeyCount ?? 0,
            }
            : null;

    private static AuthenticationFactorSummary Summary(
        Guid userId,
        AuthenticationAccount account
    ) =>
        new(
            userId,
            account.Totp is not null,
            account.Passkeys.Length,
            !account.RecoveryHashes.IsEmpty,
            account.CredentialVersion
        )
        {
            DeviceKeyCount = account.DeviceKeys.Length,
        };
}

/// <summary>Result of EfStrongAuthenticationStore.ProbeKeyRingAsync: Sampled is the number of account payloads it tried to decrypt and Failed the number that did not decrypt; Sampled is 0 when no account row exists.</summary>
public sealed record FactorKeyRingProbe(int Sampled, int Failed)
{
    /// <summary>True when every sampled payload decrypted, including when no row was sampled.</summary>
    public bool Succeeded => Failed == 0;
}
