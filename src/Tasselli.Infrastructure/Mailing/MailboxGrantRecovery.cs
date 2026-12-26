using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Mailing;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Infrastructure.Mailing;

// The consents of mailboxes after a restore. In Production the ones that the
// history names end as at a disconnect, each with its row for the pass, which
// revokes it after the start. All others stay, and without a history that is
// every one of them: nothing is written then, only counted. A copy deletes
// both tables without a call to a provider and without opening a seal,
// because a row that stayed would let a test host end the consents of
// production.
internal sealed class MailboxGrantRecovery(
    MailboxGrantDatabases databases,
    Func<ISecretProtector> secrets,
    TimeProvider clock,
    ILogger logger
) : IRecoveryStep, IRecoveryTables
{
    public string Name => "tasselli.mailbox-grants";

    public RecoveryStage Stage => RecoveryStage.Outgoing;

    public ValueTask<bool> AppliesAsync(CancellationToken cancellationToken) =>
        new(databases.Account.IsMappedAsync(cancellationToken));

    public ValueTask<string[]> TablesAsync(
        CancellationToken cancellationToken
    ) => TablesAsync(databases.Account, cancellationToken);

    public async Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        MailboxGrantDatabase database = databases.Account;
        await using DbContext rows = await database.Open(cancellationToken);
        return context.Request.Purpose == RecoveryPurpose.Copy
            ? await DeleteAsync(context, rows, cancellationToken)
            : await EndAsync(context, database, rows, cancellationToken);
    }

    // Both steps of the consents work on the two tables.
    internal static async ValueTask<string[]> TablesAsync(
        MailboxGrantDatabase database,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await database.Open(cancellationToken);
        return
        [
            .. new[]
            {
                typeof(MailboxGrantRecord),
                typeof(MailboxRevocationRecord),
            }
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
        MailboxGrantDatabase database,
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
            IQueryable<MailboxGrantRecord> left = rows.Set<MailboxGrantRecord>()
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
        MailboxGrantDatabase database,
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
                    MailboxGrantRecord row in await context
                        .Set<MailboxGrantRecord>()
                        .AsTracking()
                        .Where(row => keys.Contains(row.KeyHash))
                        .ToArrayAsync(cancellationToken)
                )
                {
                    if (
                        MailboxRevocations.Create(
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
            MailboxRevocationTelemetry.Unreadable(logger, provider);
        }
    }

    // The keys of the consents that the history names. An event can come twice.
    private static async Task<HashSet<string>> NamedAsync(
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
            if (item is MailboxDisconnected disconnected)
            {
                keys.Add(
                    MailboxGrantKey.OfConnection(disconnected.ConnectionId)
                );
            }
        }
        return keys;
    }

    // Opens every consent that stays or has to end. A protector that does not
    // answer throws, which fails the step before it wrote anything.
    private static async Task<
        ImmutableArray<(string Name, long Count)>
    > CountAsync(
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
        long waiting = await rows.Set<MailboxRevocationRecord>()
            .LongCountAsync(
                row => row.FinishedUtcTicks == null,
                cancellationToken
            );
        string after = "";
        MailboxGrantRecord[] page;
        do
        {
            await context.ContinueAsync(cancellationToken);
            page = await rows.Set<MailboxGrantRecord>()
                .AsNoTracking()
                .Where(row =>
                    row.KeyHash != MailboxGrantKey.RowKey
                    && row.KeyHash.CompareTo(after) > 0
                )
                .OrderBy(row => row.KeyHash)
                .Take(RecoveryWork.PageSize)
                .ToArrayAsync(cancellationToken);
            foreach (MailboxGrantRecord row in page)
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
                    && MailboxGrantSeal.Open(
                        protector,
                        MailboxGrantSeal.Grant(row.ConnectionId, index),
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
    private static async Task<RecoveryStepResult> DeleteAsync(
        RecoveryContext context,
        DbContext rows,
        CancellationToken cancellationToken
    )
    {
        DbSet<MailboxRevocationRecord> waiting =
            rows.Set<MailboxRevocationRecord>();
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
        DbSet<MailboxGrantRecord> grants = rows.Set<MailboxGrantRecord>();
        long deleted = await DeleteAsync(
            context,
            grants.Where(row => row.KeyHash != MailboxGrantKey.RowKey),
            cancellationToken
        );
        await DeleteAsync(
            context,
            grants.Where(row => row.KeyHash == MailboxGrantKey.RowKey),
            cancellationToken
        );
        return RecoveryWork.Result(
            context,
            ("deleted", deleted),
            ("deleted revocations", revocations)
        );
    }

    private static Task<long> DeleteAsync(
        RecoveryContext context,
        IQueryable<MailboxGrantRecord> rows,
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
