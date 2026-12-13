using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing;
using Tasselli.Authentication.Access;

namespace Tasselli.Authentication.EntityFrameworkCore;

// IRememberedFactorStore on authentication_remembered_factors.
//
// The store judges nothing: the login flow compares versions, zone and
// expiry. It keeps three promises.
//   1. The cap. Issuing and revoking all take the account's claim, a no-op
//      update of its authentication_accounts row that holds the row lock
//      until the commit, so two issues of one account run one after the
//      other and each counts what the last one wrote.
//   2. A revocation that commits first wins. Recording a use takes the
//      grant row the same way, with the live conditions in its predicate, so
//      a use that finds the grant revoked writes nothing and answers false.
//   3. Every write and its audit row (Authentication.RememberedFactorIssued,
//      Used, Rejected, Revoked, with an authentication_audit_access detail
//      row) commit in one transaction, chained when the access chain is
//      mapped. A subject erasure deletes the rows; the audit rows stay.
// Only the SHA-256 of a device secret reaches this class; nothing here
// logs a hash.
internal sealed class EfRememberedFactorStore<TContext>
    : IRememberedFactorStore,
        IRememberedFactorPurge
    where TContext : DbContext
{
    internal static readonly TimeSpan Retention = TimeSpan.FromDays(30);

    private readonly IDbContextFactory<TContext> _factory;
    private readonly EfStrongAuthenticationStore<TContext> _audit;

    internal int BatchSize { get; init; } = 500;

    internal EfRememberedFactorStore(
        IDbContextFactory<TContext> factory,
        IAuthenticationStateProtector protector,
        IAccessContextAccessor? accessContext = null,
        IOptions<AccessContextOptions>? accessContextOptions = null,
        IEnumerable<IAccessContextObserver>? accessObservers = null,
        TimeProvider? time = null,
        IAuditPartitionResolver? partitionResolver = null,
        IOptions<AccessChainOptions>? accessChainOptions = null
    )
    {
        ArgumentNullException.ThrowIfNull(factory);
        ArgumentNullException.ThrowIfNull(protector);
        _factory = factory;
        _audit = new EfStrongAuthenticationStore<TContext>(
            factory,
            protector,
            accessContext,
            accessContextOptions,
            accessObservers,
            time ?? TimeProvider.System,
            partitionResolver,
            accessChainOptions
        );
    }

    public Task<RememberedFactorGrant> IssueAsync(
        RememberedFactorIssue issue,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(issue);
        string key = AuthenticationRules.SubjectKey(issue.Subject);
        if (
            !IsHash(issue.SecretHash)
            || issue.ZoneId is null != issue.ZoneFingerprint is null
            || issue.ZoneFingerprint is not null
                && !IsHash(issue.ZoneFingerprint)
            || issue.Method
                is not (
                    StrongAuthenticationMethods.Totp
                    or StrongAuthenticationMethods.Passkey
                )
            || issue.MaximumPerSubject < 1
            || issue.ExpiresAt <= now
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );
        }
        string? zone = issue.ZoneId is null
            ? null
            : AuthenticationRules.Text(issue.ZoneId, 64);
        return _audit.AccessPolicyTransactionAsync(
            async context =>
            {
                if (!await ClaimAccountAsync(context, key, cancellationToken))
                {
                    throw new StrongAuthenticationException(
                        "Authentication.InvalidSession"
                    );
                }
                // The oldest live grants go, so the new one is the
                // MaximumPerSubject-th at most, each audited as revoked with
                // its zone. Expired and revoked rows do not count; the purge
                // takes them.
                long ticks = now.UtcTicks;
                var live = await context
                    .Set<RememberedFactorRecord>()
                    .AsNoTracking()
                    .Where(row =>
                        row.AccountKey == key
                        && row.RevokedUtcTicks == null
                        && row.ExpiresUtcTicks > ticks
                    )
                    .OrderBy(row => row.CreatedUtcTicks)
                    .ThenBy(row => row.Id)
                    .Select(row => new { row.Id, row.ZoneId })
                    .ToListAsync(cancellationToken);
                int surplus = live.Count - issue.MaximumPerSubject + 1;
                if (surplus > 0)
                {
                    Guid[] oldest =
                    [
                        .. live.Take(surplus).Select(row => row.Id),
                    ];
                    await context
                        .Set<RememberedFactorRecord>()
                        .Where(row => oldest.Contains(row.Id))
                        .ExecuteDeleteAsync(cancellationToken);
                    foreach (var evicted in live.Take(surplus))
                    {
                        await AuditAsync(
                            context,
                            issue.Subject,
                            key,
                            now,
                            AccessAuditKinds.RememberedRevoked,
                            null,
                            evicted.ZoneId,
                            null,
                            cancellationToken
                        );
                    }
                }
                var row = new RememberedFactorRecord
                {
                    Id = Guid.NewGuid(),
                    Authority = issue.Subject.Authority,
                    UserId = issue.Subject.UserId,
                    AccountKey = key,
                    SecretHash = issue.SecretHash,
                    ZoneId = zone,
                    ZoneFingerprint = issue.ZoneFingerprint,
                    Method = (int)issue.Method,
                    FactorVerifiedUtcTicks = issue.FactorVerifiedAt.UtcTicks,
                    ExpiresUtcTicks = issue.ExpiresAt.UtcTicks,
                    SecurityVersion = issue.SecurityVersion,
                    CredentialVersion = issue.CredentialVersion,
                    CreatedUtcTicks = ticks,
                };
                context.Add(row);
                await AuditAsync(
                    context,
                    issue.Subject,
                    key,
                    now,
                    AccessAuditKinds.RememberedIssued,
                    null,
                    zone,
                    null,
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return Grant(row);
            },
            cancellationToken
        );
    }

    public async Task<RememberedFactorGrant?> FindAsync(
        string secretHash,
        CancellationToken cancellationToken = default
    )
    {
        if (!IsHash(secretHash))
        {
            return null;
        }
        await using TContext context = await _factory.CreateDbContextAsync(
            cancellationToken
        );
        RememberedFactorRecord? row = await context
            .Set<RememberedFactorRecord>()
            .AsNoTracking()
            .SingleOrDefaultAsync(
                value => value.SecretHash == secretHash,
                cancellationToken
            );
        return row is null ? null : Grant(row);
    }

    public async Task<RememberedFactorGrant?> FindByIdAsync(
        Guid id,
        CancellationToken cancellationToken = default
    )
    {
        await using TContext context = await _factory.CreateDbContextAsync(
            cancellationToken
        );
        RememberedFactorRecord? row = await context
            .Set<RememberedFactorRecord>()
            .AsNoTracking()
            .SingleOrDefaultAsync(value => value.Id == id, cancellationToken);
        return row is null ? null : Grant(row);
    }

    public Task<bool> RecordUsedAsync(
        RememberedFactorGrant grant,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(grant);
        string key = AuthenticationRules.SubjectKey(grant.Subject);
        Guid id = grant.Id;
        long ticks = now.UtcTicks;
        return _audit.AccessPolicyTransactionAsync(
            async context =>
            {
                // A no-op update that holds the grant row until the commit.
                // Its predicate is the live condition, so a revocation that
                // committed first leaves nothing to hold.
                int held = await context
                    .Set<RememberedFactorRecord>()
                    .Where(row =>
                        row.Id == id
                        && row.AccountKey == key
                        && row.RevokedUtcTicks == null
                        && row.ExpiresUtcTicks > ticks
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update.SetProperty(
                                row => row.ExpiresUtcTicks,
                                row => row.ExpiresUtcTicks
                            ),
                        cancellationToken
                    );
                if (held != 1)
                {
                    return false;
                }
                await AuditAsync(
                    context,
                    grant.Subject,
                    key,
                    now,
                    AccessAuditKinds.RememberedUsed,
                    null,
                    grant.ZoneId,
                    null,
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return true;
            },
            cancellationToken
        );
    }

    public Task RecordRejectedAsync(
        RememberedFactorGrant grant,
        RememberedFactorRejection reason,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(grant);
        string text = reason switch
        {
            RememberedFactorRejection.Expired => "expired",
            RememberedFactorRejection.Version => "version",
            RememberedFactorRejection.OutsideZone => "outsideZone",
            RememberedFactorRejection.Policy => "policy",
            _ => throw new ArgumentOutOfRangeException(nameof(reason)),
        };
        string key = AuthenticationRules.SubjectKey(grant.Subject);
        return _audit.AccessPolicyTransactionAsync(
            async context =>
            {
                await AuditAsync(
                    context,
                    grant.Subject,
                    key,
                    now,
                    AccessAuditKinds.RememberedRejected,
                    text,
                    grant.ZoneId,
                    null,
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return true;
            },
            cancellationToken
        );
    }

    public Task<bool> RevokeAsync(
        RememberedFactorGrant grant,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(grant);
        string key = AuthenticationRules.SubjectKey(grant.Subject);
        Guid id = grant.Id;
        long ticks = now.UtcTicks;
        return _audit.AccessPolicyTransactionAsync(
            async context =>
            {
                int revoked = await context
                    .Set<RememberedFactorRecord>()
                    .Where(row =>
                        row.Id == id
                        && row.AccountKey == key
                        && row.RevokedUtcTicks == null
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update.SetProperty(
                                row => row.RevokedUtcTicks,
                                (long?)ticks
                            ),
                        cancellationToken
                    );
                if (revoked != 1)
                {
                    return false;
                }
                await AuditAsync(
                    context,
                    grant.Subject,
                    key,
                    now,
                    AccessAuditKinds.RememberedRevoked,
                    null,
                    grant.ZoneId,
                    null,
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return true;
            },
            cancellationToken
        );
    }

    public Task<int> RevokeAllAsync(
        AuthenticationSubject subject,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        string key = AuthenticationRules.SubjectKey(subject);
        long ticks = now.UtcTicks;
        return _audit.AccessPolicyTransactionAsync(
            async context =>
            {
                // Under the claim of issuing, so a grant issued at the same
                // moment is either counted here or issued after.
                if (!await ClaimAccountAsync(context, key, cancellationToken))
                {
                    return 0;
                }
                int revoked = await context
                    .Set<RememberedFactorRecord>()
                    .Where(row =>
                        row.AccountKey == key
                        && row.RevokedUtcTicks == null
                        && row.ExpiresUtcTicks > ticks
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update.SetProperty(
                                row => row.RevokedUtcTicks,
                                (long?)ticks
                            ),
                        cancellationToken
                    );
                if (revoked == 0)
                {
                    return 0;
                }
                await AuditAsync(
                    context,
                    subject,
                    key,
                    now,
                    AccessAuditKinds.RememberedRevoked,
                    null,
                    null,
                    new Dictionary<string, object?>
                    {
                        ["count"] = revoked.ToString(
                            CultureInfo.InvariantCulture
                        ),
                    },
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return revoked;
            },
            cancellationToken
        );
    }

    public async Task<int> PurgeAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        // A row goes 30 days after the earlier of its expiry and its
        // revocation.
        long cutoff = (now - Retention).UtcTicks;
        int total = 0;
        await using (
            TContext probe = await _factory.CreateDbContextAsync(
                cancellationToken
            )
        )
        {
            // A host without RememberedFactor need not map the table.
            if (
                probe.Model.FindEntityType(typeof(RememberedFactorRecord))
                is null
            )
            {
                return 0;
            }
        }
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            await using TContext context = await _factory.CreateDbContextAsync(
                cancellationToken
            );
            Guid[] keys = await context
                .Set<RememberedFactorRecord>()
                .Where(row =>
                    row.ExpiresUtcTicks <= cutoff
                    || row.RevokedUtcTicks != null
                        && row.RevokedUtcTicks <= cutoff
                )
                .OrderBy(row => row.ExpiresUtcTicks)
                .Select(row => row.Id)
                .Take(BatchSize)
                .ToArrayAsync(cancellationToken);
            if (keys.Length == 0)
            {
                return total;
            }
            total += await context
                .Set<RememberedFactorRecord>()
                .Where(row => keys.Contains(row.Id))
                .ExecuteDeleteAsync(cancellationToken);
            if (keys.Length < BatchSize)
            {
                return total;
            }
        }
    }

    // A no-op update of the account row locks it until the commit; false
    // when the account does not exist.
    private static async Task<bool> ClaimAccountAsync(
        TContext context,
        string key,
        CancellationToken cancellationToken
    ) =>
        await context
            .Set<AuthenticationAccountRecord>()
            .Where(value => value.Key == key)
            .ExecuteUpdateAsync(
                update =>
                    update.SetProperty(
                        value => value.Version,
                        value => value.Version
                    ),
                cancellationToken
            ) == 1;

    // The detail row carries the zone id and, for a rejection, the reason;
    // a revocation of every grant carries the count as a string, since a
    // change holds no numbers.
    private async Task AuditAsync(
        TContext context,
        AuthenticationSubject subject,
        string key,
        DateTimeOffset now,
        string kind,
        string? reason,
        string? zoneId,
        IReadOnlyDictionary<string, object?>? change,
        CancellationToken cancellationToken
    ) =>
        await _audit.AddAccessAuditAsync(
            context,
            AuthenticationRules.Hash(subject.Authority),
            key,
            now,
            null,
            null,
            null,
            true,
            new AccessPolicyDetails(
                kind,
                null,
                null,
                reason,
                null,
                zoneId,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null
            ),
            change,
            cancellationToken
        );

    private static RememberedFactorGrant Grant(RememberedFactorRecord row) =>
        new(
            row.Id,
            new AuthenticationSubject(row.Authority, row.UserId),
            row.ZoneId,
            row.ZoneFingerprint,
            (StrongAuthenticationMethods)row.Method,
            new DateTimeOffset(row.FactorVerifiedUtcTicks, TimeSpan.Zero),
            new DateTimeOffset(row.ExpiresUtcTicks, TimeSpan.Zero),
            row.SecurityVersion,
            row.CredentialVersion,
            new DateTimeOffset(row.CreatedUtcTicks, TimeSpan.Zero)
        )
        {
            RevokedAt = row.RevokedUtcTicks is { } revoked
                ? new DateTimeOffset(revoked, TimeSpan.Zero)
                : null,
        };

    // 64 lowercase hex characters: a SHA-256 as AuthenticationRules.Hash
    // writes it, so a case-insensitive collation never widens a match.
    private static bool IsHash(string? value) =>
        value is { Length: 64 }
        && value.All(character =>
            character is >= '0' and <= '9' or >= 'a' and <= 'f'
        );
}
