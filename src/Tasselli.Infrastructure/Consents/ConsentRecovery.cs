using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Infrastructure.Consents;

// The consents after a restore. In Production the ones that the
// history names end as at a disconnect, each with its row for the pass, which
// revokes it after the start. All others stay, and without a history that is
// every one of them: nothing is written then, only counted. What a feature
// keeps beside its consents stays too, as at a disconnect. A copy deletes all
// the tables without a call to a provider and without opening a seal,
// because a row that stayed would let a test host end the consents of
// production.
internal sealed class ConsentRecovery<TGrant, TRevocation>(
    ConsentStorage<TGrant, TRevocation> storage,
    ConsentDatabases<TGrant, TRevocation> databases,
    Func<ISecretProtector> secrets,
    TimeProvider clock,
    ILogger logger
) : IRecoveryStep, IRecoveryTables
    where TGrant : ConsentGrantRecord, new()
    where TRevocation : ConsentRevocationRecord, new()
{
    public string Name => storage.Names.Store;

    public RecoveryStage Stage => RecoveryStage.Outgoing;

    public ValueTask<bool> AppliesAsync(CancellationToken cancellationToken) =>
        new(storage.IsMappedAsync(databases.Account, cancellationToken));

    public ValueTask<string[]> TablesAsync(
        CancellationToken cancellationToken
    ) => TablesAsync(databases.Account, storage.MoreRecords, cancellationToken);

    public async Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        ConsentDatabase database = databases.Account;
        await using DbContext rows = await database.Open(cancellationToken);
        return context.Request.Purpose == RecoveryPurpose.Copy
            ? await DeleteAsync(context, rows, cancellationToken)
            : await EndAsync(context, database, rows, cancellationToken);
    }

    // Both steps of the consents work on the two tables, and this one on what
    // the feature keeps beside them.
    internal static async ValueTask<string[]> TablesAsync(
        ConsentDatabase database,
        ImmutableArray<Type> more,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await database.Open(cancellationToken);
        return
        [
            .. more.Prepend(typeof(TRevocation))
                .Prepend(typeof(TGrant))
                .Select(type =>
                    context
                        .Model.FindEntityType(type)
                        ?.GetSchemaQualifiedTableName()
                )
                .OfType<string>(),
        ];
    }

    private async Task<RecoveryStepResult> EndAsync(
        RecoveryContext context,
        ConsentDatabase database,
        DbContext rows,
        CancellationToken cancellationToken
    )
    {
        ISecretProtector protector = secrets();
        // An operator who accepted lost keys has the named consents end also
        // when the key ring has no key left; without that, such a failure
        // stops the step before it writes anything.
        bool keysLost = context.Request.AcceptUnreadableKeys;
        HashSet<string> named = await NamedAsync(context, cancellationToken);
        // Before anything changes, so a dry run has the same numbers.
        ImmutableArray<(string Name, long Count)> counts = await CountAsync(
            context,
            rows,
            database.Index,
            protector,
            keysLost,
            named,
            cancellationToken
        );
        long ended = 0;
        foreach (string[] keys in named.Chunk(RecoveryWork.PageSize))
        {
            IQueryable<TGrant> left = rows.Set<TGrant>()
                .Where(row => keys.Contains(row.KeyHash));
            ended += await RecoveryWork.PagesAsync(
                context,
                token => left.LongCountAsync(token),
                (size, token) =>
                    left.OrderBy(row => row.KeyHash)
                        .Select(row => row.KeyHash)
                        .Take(size)
                        .ToArrayAsync(token),
                (page, token) =>
                    EndAsync(database, protector, keysLost, page, token),
                cancellationToken
            );
        }
        return RecoveryWork.Result(context, [("ended", ended), .. counts]);
    }

    // A page is one transaction: a grant is never deleted without the row that
    // revokes it. One whose commit lost its answer is not there any more when
    // the page runs again. A token that nobody can read is told in the log and
    // counted in the report, not to the observer: what a product writes here
    // is for the steps of the recovery that come after.
    private async Task EndAsync(
        ConsentDatabase database,
        ISecretProtector protector,
        bool keysLost,
        string[] keys,
        CancellationToken cancellationToken
    )
    {
        Dictionary<string, string> unreadable = [];
        await database.TransactAsync(
            async (context, _) =>
            {
                DateTimeOffset now = clock.GetUtcNow();
                foreach (
                    TGrant row in await context
                        .Set<TGrant>()
                        .AsTracking()
                        .Where(row => keys.Contains(row.KeyHash))
                        .ToArrayAsync(cancellationToken)
                )
                {
                    if (
                        ConsentRevocations.Create(
                            storage,
                            protector,
                            row,
                            database.Index,
                            now,
                            out bool lost,
                            keysLost
                        ) is
                        { } waiting
                    )
                    {
                        context.Add(waiting);
                    }
                    if (lost)
                    {
                        unreadable[row.KeyHash] = row.ProviderId;
                    }
                    context.Remove(row);
                }
                return true;
            },
            cancellationToken
        );
        foreach (string provider in unreadable.Values)
        {
            storage.Log.Unreadable(logger, provider);
        }
    }

    // The keys of the consents that the history names. An event can come twice.
    private async Task<HashSet<string>> NamedAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        await context.ContinueAsync(cancellationToken);
        var keys = new HashSet<string>(StringComparer.Ordinal);
        await foreach (
            RecoveryEvent item in context.HistoryAsync(cancellationToken)
        )
        {
            if (storage.Disconnected(item) is { } connection)
            {
                keys.Add(ConsentKeys.OfConnection(connection));
            }
        }
        return keys;
    }

    // Opens every consent that stays or has to end. A protector that does not
    // answer throws, which fails the step before it wrote anything.
    private async Task<ImmutableArray<(string Name, long Count)>> CountAsync(
        RecoveryContext context,
        DbContext rows,
        short? index,
        ISecretProtector protector,
        bool keysLost,
        HashSet<string> named,
        CancellationToken cancellationToken
    )
    {
        var kept = new SortedDictionary<string, long>(StringComparer.Ordinal);
        long before = 0;
        long unreadable = 0;
        long found = 0;
        long waiting = await rows.Set<TRevocation>()
            .LongCountAsync(
                row => row.FinishedUtcTicks == null,
                cancellationToken
            );
        string after = "";
        TGrant[] page;
        do
        {
            await context.ContinueAsync(cancellationToken);
            page = await rows.Set<TGrant>()
                .AsNoTracking()
                .Where(row =>
                    row.KeyHash != ConsentKeys.RowKey
                    && row.KeyHash.CompareTo(after) > 0
                )
                .OrderBy(row => row.KeyHash)
                .Take(RecoveryWork.PageSize)
                .ToArrayAsync(cancellationToken);
            foreach (TGrant row in page)
            {
                after = row.KeyHash;
                bool ends = named.Contains(row.KeyHash);
                if (!ends && row.EndedUtcTicks is not null)
                {
                    before++;
                    continue;
                }
                bool opens =
                    row.ProtectedPayload is { } payload
                    && storage.Seal.Open(
                        protector,
                        storage.Seal.Grant(row.ConnectionId, index),
                        payload,
                        keysLost
                    )
                        is not null;
                // An erasure left the others without a token.
                if (!opens && row.ProtectedPayload is not null)
                {
                    unreadable++;
                }
                if (ends)
                {
                    found++;
                    waiting += opens ? 1 : 0;
                }
                else
                {
                    kept[row.ProviderId] =
                        kept.GetValueOrDefault(row.ProviderId) + 1;
                }
            }
        } while (page.Length == RecoveryWork.PageSize);
        return
        [
            .. kept.Select(item => ("kept " + item.Key, item.Value)),
            ("ended before", before),
            ("unreadable", unreadable),
            ("waiting for revocation", waiting),
            ("unknown", named.Count - found),
        ];
    }

    // The key of the account hashes goes last, so that no row stays without it.
    private async Task<RecoveryStepResult> DeleteAsync(
        RecoveryContext context,
        DbContext rows,
        CancellationToken cancellationToken
    )
    {
        long more = await storage.DeleteMoreAsync(
            context,
            rows,
            cancellationToken
        );
        DbSet<TRevocation> waiting = rows.Set<TRevocation>();
        long revocations = await RecoveryWork.PagesAsync(
            context,
            token => waiting.LongCountAsync(token),
            (size, token) =>
                waiting
                    .OrderBy(row => row.Id)
                    .Select(row => row.Id)
                    .Take(size)
                    .ToArrayAsync(token),
            (ids, token) =>
                waiting
                    .Where(row => ids.Contains(row.Id))
                    .ExecuteDeleteAsync(token),
            cancellationToken
        );
        DbSet<TGrant> grants = rows.Set<TGrant>();
        long deleted = await DeleteAsync(
            context,
            grants.Where(row => row.KeyHash != ConsentKeys.RowKey),
            cancellationToken
        );
        await DeleteAsync(
            context,
            grants.Where(row => row.KeyHash == ConsentKeys.RowKey),
            cancellationToken
        );
        return RecoveryWork.Result(
            context,
            [
                ("deleted", deleted),
                ("deleted revocations", revocations),
                .. storage.MoreRecords.IsEmpty
                    ? ((string, long)[])[]
                    : [("deleted " + storage.MoreTable, more)],
            ]
        );
    }

    private static Task<long> DeleteAsync(
        RecoveryContext context,
        IQueryable<TGrant> rows,
        CancellationToken cancellationToken
    ) =>
        RecoveryWork.PagesAsync(
            context,
            token => rows.LongCountAsync(token),
            (size, token) =>
                rows.OrderBy(row => row.KeyHash)
                    .Select(row => row.KeyHash)
                    .Take(size)
                    .ToArrayAsync(token),
            (keys, token) =>
                rows.Where(row => keys.Contains(row.KeyHash))
                    .ExecuteDeleteAsync(token),
            cancellationToken
        );
}
