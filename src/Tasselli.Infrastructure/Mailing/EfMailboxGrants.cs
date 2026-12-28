using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.Secrets;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Mailing;

// One database with consents. Index is null on a host without tenant
// databases.
internal sealed record MailboxGrantDatabase(
    short? Index,
    Func<CancellationToken, ValueTask<DbContext>> Open
)
{
    public async Task<bool> IsMappedAsync(CancellationToken cancellationToken)
    {
        await using DbContext context = await Open(cancellationToken);
        return IsMapped(context);
    }

    // One transaction in the execution strategy, rolled back when write
    // answers false. The second argument of write is true when an earlier try
    // may have been committed without an answer: what is already as wanted is
    // then a success. The savepoints of the host stay, because an observer
    // gets the context.
    public async Task<bool> TransactAsync(
        Func<DbContext, bool, Task<bool>> write,
        CancellationToken cancellationToken
    )
    {
        int tries = 0;
        await using DbContext strategy = await Open(cancellationToken);
        return await strategy
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(async () =>
            {
                bool again = tries++ > 0;
                await using DbContext context = await Open(cancellationToken);
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync(
                        cancellationToken
                    );
                if (!await write(context, again))
                {
                    return false;
                }
                await context.SaveChangesAsync(cancellationToken);
                await transaction.CommitAsync(cancellationToken);
                return true;
            });
    }

    public override string ToString() => "[mailbox grant database]";

    internal static bool IsMapped(DbContext context) =>
        context.Model.FindEntityType(typeof(MailboxGrantRecord)) is not null
        && context.Model.FindEntityType(typeof(MailboxRevocationRecord))
            is not null;
}

// The databases of the host: those of the router, or the one of the context
// factory. An index the host does not have is an error and not a missing
// consent, which would let any account connect.
internal sealed class MailboxGrantDatabases(
    ITenantDatabaseRouter? router,
    Func<CancellationToken, ValueTask<DbContext>> single
)
{
    public ITenantDatabaseRouter? Router => router;

    public MailboxGrantDatabase Single { get; } = new(null, single);

    // For the recovery, which refuses a host with several databases.
    public MailboxGrantDatabase Account =>
        router is null ? Single : Of(router.AccountDatabase);

    public MailboxGrantDatabase Of(TenantDatabase database) =>
        new(database.Index, token =>
            router!.OpenAsync(database, TenantDatabaseAccess.Application, token)
        );

    public async Task<MailboxGrantDatabase> FindAsync(
        short? index,
        CancellationToken cancellationToken
    )
    {
        if (router is null)
        {
            return index is null
                ? Single
                : throw new InvalidOperationException(
                    "A mailbox names a tenant database on a host without them."
                );
        }
        return
            index is { } known
            && await router.ForIndexAsync(known, cancellationToken)
                is { } database
            ? Of(database)
            : throw new InvalidOperationException(
                "The tenant database router does not know the database of the mailbox. With a router, name the index of the database."
            );
    }

    public async Task<short?> IndexOfAsync(
        DbContext context,
        CancellationToken cancellationToken
    ) =>
        router is null
            ? null
            : await router.IndexOfAsync(context, cancellationToken)
                ?? throw new InvalidOperationException(
                    "The tenant database router does not know this context."
                );

    // Runs work that calls code of the host in the frame of its tenant.
    public async Task<bool> RunAsync(
        short? index,
        Func<MailboxGrantDatabase, CancellationToken, Task<bool>> work,
        CancellationToken cancellationToken
    )
    {
        MailboxGrantDatabase database = await FindAsync(
            index,
            cancellationToken
        );
        return router is null
            ? await work(database, cancellationToken)
            : await router.RunAsync(
                new TenantDatabase(database.Index!.Value),
                async (_, token) => await work(database, token),
                cancellationToken
            );
    }
}

// The store of the token source and of the flow. Every write asks for the
// version that was read, which no other consent of the connection ever has.
internal sealed class EfMailboxGrantStore(
    MailboxGrantDatabases databases,
    IServiceScopeFactory scopes
) : IMailboxGrantStore
{
    public async Task<MailboxGrant?> FindAsync(
        string connectionId,
        short? databaseIndex,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(connectionId);
        MailboxGrantDatabase database = await databases.FindAsync(
            databaseIndex,
            cancellationToken
        );
        string key = MailboxGrantKey.OfConnection(connectionId);
        await using DbContext context = await database.Open(cancellationToken);
        return
            await context
                .Set<MailboxGrantRecord>()
                .AsNoTracking()
                .SingleOrDefaultAsync(
                    row => row.KeyHash == key,
                    cancellationToken
                )
                is { } row
            ? Read(row, databaseIndex)
            : null;
    }

    public async Task<bool> TryRenewAsync(
        MailboxGrant grant,
        string protectedPayload,
        DateTimeOffset renewedAt,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(grant);
        if (
            string.IsNullOrEmpty(protectedPayload)
            || protectedPayload.Length > MailboxGrant.MaximumPayloadLength
        )
        {
            throw new ArgumentException(
                "Invalid mailbox grant payload.",
                nameof(protectedPayload)
            );
        }
        MailboxGrantDatabase database = await databases.FindAsync(
            grant.DatabaseIndex,
            cancellationToken
        );
        string key = MailboxGrantKey.OfConnection(grant.ConnectionId);
        long version = grant.Version;
        long renewed = renewedAt.UtcTicks;
        return await database.TransactAsync(
            async (context, again) =>
            {
                DbSet<MailboxGrantRecord> rows =
                    context.Set<MailboxGrantRecord>();
                return await rows.Where(row =>
                            row.KeyHash == key
                            && row.Version == version
                            && row.EndedUtcTicks == null
                        )
                        .ExecuteUpdateAsync(
                            update =>
                                update
                                    .SetProperty(
                                        row => row.ProtectedPayload,
                                        protectedPayload
                                    )
                                    .SetProperty(
                                        row => row.RenewedUtcTicks,
                                        renewed
                                    )
                                    .SetProperty(
                                        row => row.Version,
                                        version + 1
                                    ),
                            cancellationToken
                        ) == 1
                    || again
                        && await rows.AnyAsync(
                            row =>
                                row.KeyHash == key
                                && row.Version == version + 1
                                && row.RenewedUtcTicks == renewed
                                && row.ProtectedPayload == protectedPayload,
                            cancellationToken
                        );
            },
            cancellationToken
        );
    }

    public async Task<bool> TryEndAsync(
        MailboxGrant grant,
        DateTimeOffset endedAt,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(grant);
        string key = MailboxGrantKey.OfConnection(grant.ConnectionId);
        long version = grant.Version;
        long ended = endedAt.UtcTicks;
        return await databases.RunAsync(
            grant.DatabaseIndex,
            (database, token) =>
                database.TransactAsync(
                    async (context, again) =>
                    {
                        DbSet<MailboxGrantRecord> rows =
                            context.Set<MailboxGrantRecord>();
                        if (
                            await rows.Where(row =>
                                    row.KeyHash == key
                                    && row.Version == version
                                    && row.EndedUtcTicks == null
                                )
                                .ExecuteUpdateAsync(
                                    update =>
                                        update
                                            .SetProperty(
                                                row => row.EndedUtcTicks,
                                                ended
                                            )
                                            .SetProperty(
                                                row => row.Version,
                                                version + 1
                                            ),
                                    token
                                ) != 1
                        )
                        {
                            return again
                                && await rows.AnyAsync(
                                    row =>
                                        row.KeyHash == key
                                        && row.Version == version + 1
                                        && row.EndedUtcTicks == ended,
                                    token
                                );
                        }
                        await scopes.ReportAsync(
                            new(
                                grant.ConnectionId,
                                grant.DatabaseIndex,
                                grant.ProviderId,
                                MailboxGrantOutcome.Ended
                            ),
                            context,
                            token
                        );
                        return true;
                    },
                    token
                ),
            cancellationToken
        );
    }

    public override string ToString() => "[mailbox grant store]";

    internal static MailboxGrant Read(MailboxGrantRecord row, short? index) =>
        new(
            row.ConnectionId,
            index,
            row.Version,
            row.ProviderId,
            row.SubjectKey,
            row.Capabilities,
            row.LargeMessages,
            new(row.RenewedUtcTicks, TimeSpan.Zero),
            row.EndedUtcTicks is { } ended ? new(ended, TimeSpan.Zero) : null,
            row.ProtectedPayload
        );
}

internal static class MailboxGrantObservers
{
    // In a scope of its own, so that a try of the execution strategy meets no
    // state of the one before it.
    public static async Task ReportAsync(
        this IServiceScopeFactory scopes,
        MailboxGrantChange change,
        DbContext context,
        CancellationToken cancellationToken
    )
    {
        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        if (
            scope.ServiceProvider.GetService<IMailboxGrantObserver>() is
            { } observer
        )
        {
            await observer.OnChangedAsync(change, context, cancellationToken);
        }
    }
}

// Tracks its changes in the context of the host and never saves.
internal sealed class EfMailboxGrantWriter(
    MailboxGrantDatabases databases,
    MailboxGrantKey keys,
    ISecretProtector protector,
    IServiceScopeFactory scopes,
    TimeProvider clock,
    ILogger<EfMailboxGrantWriter> logger
) : IMailboxGrantWriter
{
    public async Task SaveAsync(
        MailboxConsent consent,
        DbContext context,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(consent);
        ArgumentNullException.ThrowIfNull(context);
        // The erasure finds the consent by the key of the person.
        if (
            !consent.IsValid()
            || consent.Grant.SubjectKey
                != InboxRealtimeGroups.SubjectKey(consent.Subject)
        )
        {
            throw new ArgumentException(
                "Invalid mailbox consent.",
                nameof(consent)
            );
        }
        short? index = await databases.IndexOfAsync(context, cancellationToken);
        if (consent.DatabaseIndex != index)
        {
            throw new InvalidOperationException(
                "The consent belongs to another database than the context. With a tenant database router, name its index in the request."
            );
        }
        byte[] key = await keys.FindAsync(context, index, cancellationToken)
            ?? await keys.CreateAsync(
                await databases.FindAsync(index, cancellationToken),
                cancellationToken
            );
        string account = MailboxGrantKey.OfAccount(key, consent.Account);
        MailboxGrantRecord? row = await RowAsync(
            context,
            consent.ConnectionId,
            cancellationToken
        );
        // The flow has compared them already. Two flows for one mailbox can
        // both find it without a consent, though, and the token of the first
        // would be lost here without a revocation.
        if (
            row?.AccountHash is { } known
            && known != account
            && context.Entry(row).State != EntityState.Deleted
        )
        {
            throw new InvalidOperationException(
                "The mailbox has a consent of another account; disconnect it first."
            );
        }
        if (
            row?.ProtectedPayload is { } stored
            && context.Entry(row).State != EntityState.Deleted
            && !IsSameMailbox(stored, consent.Grant)
        )
        {
            throw new InvalidOperationException(
                "The connection has a consent for another mailbox, or one that cannot be read; disconnect it first."
            );
        }
        // Microsoft revokes nothing, so its rows are left to the pass.
        if (!MailboxRevocations.IsMicrosoft(consent.Account))
        {
            await TakeBackAsync(
                context,
                account,
                consent.StartedAt.UtcTicks,
                cancellationToken
            );
        }
        MailboxGrant grant = consent.Grant;
        // Above the stored version also when a renewal raised it since the
        // flow read it.
        long version = Math.Max(grant.Version, (row?.Version ?? 0) + 1);
        row ??= new()
        {
            KeyHash = MailboxGrantKey.OfConnection(consent.ConnectionId),
            ConnectionId = consent.ConnectionId,
        };
        row.Version = version;
        row.ProviderId = grant.ProviderId;
        row.AccountHash = account;
        row.SubjectKey = grant.SubjectKey;
        row.Capabilities = grant.Capabilities;
        row.LargeMessages = grant.LargeMessages;
        row.RenewedUtcTicks = grant.RenewedAt.UtcTicks;
        row.EndedUtcTicks = null;
        row.ProtectedPayload = grant.ProtectedPayload;
        EntityEntry<MailboxGrantRecord> entry = context.Entry(row);
        // A disconnect in the same context left it deleted. The state is set
        // by hand for a host that turned the detection of changes off.
        entry.State = entry.State is EntityState.Detached or EntityState.Added
            ? EntityState.Added
            : EntityState.Modified;
    }

    public async Task<bool> DisconnectAsync(
        string connectionId,
        DbContext context,
        bool revokeAtProvider = true,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(connectionId);
        ArgumentNullException.ThrowIfNull(context);
        short? index = await databases.IndexOfAsync(context, cancellationToken);
        MailboxGrantRecord? row = await RowAsync(
            context,
            connectionId,
            cancellationToken
        );
        if (row is null || context.Entry(row).State == EntityState.Deleted)
        {
            return false;
        }
        bool unreadable = false;
        MailboxRevocationRecord? waiting = revokeAtProvider
            ? MailboxRevocations.Create(
                protector,
                row,
                index,
                clock.GetUtcNow(),
                out unreadable
            )
            : null;
        if (unreadable)
        {
            // First, so that a throw leaves the consent in the context.
            await scopes.ReportAsync(
                new(
                    row.ConnectionId,
                    index,
                    row.ProviderId,
                    MailboxGrantOutcome.RevocationAbandoned
                ),
                context,
                cancellationToken
            );
            MailboxRevocationTelemetry.Unreadable(logger, row.ProviderId);
        }
        context.Remove(row);
        if (waiting is not null)
        {
            context.Add(waiting);
        }
        return true;
    }

    public override string ToString() => "[mailbox grant writer]";

    // Own and shared, or two shared ones: the account is the same.
    private bool IsSameMailbox(string stored, MailboxGrant grant)
    {
        SecretProtectionScope seal = MailboxGrantSeal.Grant(
            grant.ConnectionId,
            grant.DatabaseIndex
        );
        return MailboxGrantSeal.Open(protector, seal, stored) is { } before
            && MailboxGrantSeal.Open(protector, seal, grant.ProtectedPayload!)
                is { } after
            && before.IsSameMailbox(after.SharedMailbox);
    }

    // The waiting revocations of the account would end the new consent. Each
    // of them is written here, so one that a node claims before the host saves
    // has another version and fails the save. A revocation written after this
    // read waits longer than any flow lasts, and the pass then finds the
    // consent.
    private async Task TakeBackAsync(
        DbContext context,
        string account,
        long started,
        CancellationToken cancellationToken
    )
    {
        long now = clock.GetUtcNow().UtcTicks;
        List<MailboxRevocationRecord> rows = await context
            .Set<MailboxRevocationRecord>()
            .AsTracking()
            .Where(row => row.AccountHash == account)
            .ToListAsync(cancellationToken);
        if (
            rows.Any(row =>
                row.ClaimedUntilUtcTicks > now
                || MailboxRevocations.CalledAt(row) >= started
            )
        )
        {
            throw new MailboxConsentConflictException();
        }
        foreach (
            MailboxRevocationRecord row in rows.Where(row =>
                row.FinishedUtcTicks is null
            )
        )
        {
            if (MailboxRevocations.CalledAt(row) is not { } called)
            {
                context.Remove(row);
                continue;
            }
            // A flow begun before that call must still find it.
            row.LastCallUtcTicks = called;
            row.ClaimedUntilUtcTicks = null;
            row.FinishedUtcTicks = now;
            row.SubjectKey = null;
            row.ProtectedPayload = null;
            row.Version++;
            context.Entry(row).State = EntityState.Modified;
        }
    }

    private static async Task<MailboxGrantRecord?> RowAsync(
        DbContext context,
        string connectionId,
        CancellationToken cancellationToken
    )
    {
        string key = MailboxGrantKey.OfConnection(connectionId);
        // One that the host added and did not save yet is in no database.
        return context
            .ChangeTracker.Entries<MailboxGrantRecord>()
            .FirstOrDefault(entry => entry.Entity.KeyHash == key)
            ?.Entity
            ?? await context
                .Set<MailboxGrantRecord>()
                .AsTracking()
                .SingleOrDefaultAsync(
                    row => row.KeyHash == key,
                    cancellationToken
                );
    }
}

internal static class MailboxRevocations
{
    // Longer than a flow: 10 minutes for its state and 5 for the cookie of the
    // finish.
    internal static readonly TimeSpan Wait = TimeSpan.FromMinutes(15);
    private const string Microsoft = "https://login.microsoftonline.com/";

    // The revocation of a grant, tracked by nobody: the seal is opened and
    // closed again for the id of the new row. Null when there is no token to
    // revoke, or when it can never be read, which the caller then tells. An
    // outage of the protector throws.
    internal static MailboxRevocationRecord? Create(
        ISecretProtector protector,
        MailboxGrantRecord row,
        short? database,
        DateTimeOffset now,
        out bool unreadable,
        bool keysLost = false
    )
    {
        unreadable = false;
        if (row.ProtectedPayload is not { } payload)
        {
            return null;
        }
        if (
            MailboxGrantSeal.Open(
                protector,
                MailboxGrantSeal.Grant(row.ConnectionId, database),
                payload,
                keysLost
            )
            is not { } secret
        )
        {
            unreadable = true;
            return null;
        }
        var id = Guid.NewGuid();
        return new()
        {
            Id = id,
            ConnectionId = row.ConnectionId,
            ProviderId = row.ProviderId,
            AccountHash = row.AccountHash,
            SubjectKey = row.SubjectKey,
            CreatedUtcTicks = now.UtcTicks,
            NextAttemptUtcTicks = (
                IsMicrosoft(secret.Account) ? now : now + Wait
            ).UtcTicks,
            Version = 1,
            ProtectedPayload = MailboxGrantSeal.Protect(
                protector,
                MailboxGrantSeal.Revocation(id, database),
                secret
            ),
        };
    }

    // The last moment a call for this row can have reached the provider: the
    // end of the claim of a node that died counts as one. Null before any.
    internal static long? CalledAt(MailboxRevocationRecord row) =>
        row.ClaimedUntilUtcTicks is { } claimed
            ? Math.Max(claimed, row.LastCallUtcTicks ?? 0)
            : row.LastCallUtcTicks;

    internal static bool IsMicrosoft(
        Application.Security.OpenIdConnect.ProviderAccountKey account
    ) => account.Issuer.StartsWith(Microsoft, StringComparison.Ordinal);
}
