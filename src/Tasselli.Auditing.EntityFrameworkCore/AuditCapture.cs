using System.Collections.Concurrent;
using System.Data.Common;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Transactions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Tenancy;

namespace Tasselli.Auditing.EntityFrameworkCore;

/// <summary>
/// Records a capture switch: a Tasselli entry (entity type
/// tasselli.audit-capture, key the pattern, field enabled with its old and new
/// value) in the partition's own chain, so the chain shows when capture
/// stopped and started. Write it in the transaction that changes the
/// product's setting.
/// </summary>
public interface IAuditCaptureSwitch
{
    /// <summary>
    /// Adds the switch entry to context; it commits with the next
    /// SaveChanges and bypasses the capture policy. entityTypePattern is an
    /// entity type key, a prefix ending in '.', or "*". The partition passes
    /// the database guard and, for a User actor, the context match.
    /// </summary>
    ValueTask RecordAsync(
        DbContext context,
        string partition,
        string entityTypePattern,
        bool enabled,
        AuditReason reason,
        CancellationToken cancellationToken
    );
}

public sealed class AuditCapturePolicyOptions
{
    /// <summary>How long a node keeps a partition's switches; another node sees a switch at most this late.</summary>
    public TimeSpan CacheDuration { get; set; } = TimeSpan.FromSeconds(30);

    public bool IsValid() =>
        CacheDuration > TimeSpan.Zero && CacheDuration <= TimeSpan.FromHours(1);
}

/// <summary>
/// The built-in capture policy: the latest switch entry decides. For an entity
/// type the most specific pattern with an entry wins (the exact key, then the
/// longest prefix ending in '.', then "*"); no entry means enabled. A switch
/// row that is not payload format 1, whose content hash does not match, that is
/// dated more than two minutes ahead, that cannot be read, or that turns
/// capture off without a pending or seal row (or whose seal is older than the
/// row less the skew), is ignored and counted. An "off" written up to two
/// minutes before an "on" of the same pattern loses to it. Only "on" answers
/// are cached (CacheDuration); an "off" is read again before an entry is
/// skipped, and a switch saved on this node clears the cache after its commit.
/// </summary>
public sealed class ChainAuditCapturePolicy : IAuditCapturePolicy
{
    internal static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(2);

    private readonly ITenantDatabaseRouter _router;
    private readonly AuditCaptureCache _cache;
    private readonly TimeProvider _clock;
    private readonly AuditCapturePolicyOptions _options;
    private readonly IOptions<AuditPartitionOptions> _partitions;

    internal ChainAuditCapturePolicy(
        ITenantDatabaseRouter router,
        AuditCaptureCache cache,
        TimeProvider clock,
        IOptions<AuditCapturePolicyOptions> options,
        IOptions<AuditPartitionOptions> partitions
    )
    {
        _router = router;
        _cache = cache;
        _clock = clock;
        _options = options.Value;
        _partitions = partitions;
    }

    public async ValueTask<bool> IsEnabledAsync(
        string partition,
        string entityType,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(entityType);
        AuditChains.RequirePartition(partition);
        long now = _clock.GetUtcNow().UtcTicks;
        if (Cached(partition, entityType, now))
        {
            return true;
        }
        long generation = _cache.Generation(partition);
        TenantDatabase database = await DatabaseAsync(
            partition,
            cancellationToken
        );
        IReadOnlyDictionary<string, bool> switches;
        // A connection of its own sees committed switches only, and must not
        // enlist in the caller's ambient transaction.
        using (
            new TransactionScope(
                TransactionScopeOption.Suppress,
                TransactionScopeAsyncFlowOption.Enabled
            )
        )
        {
            await using DbContext context = await _router.OpenAsync(
                database,
                TenantDatabaseAccess.Application,
                cancellationToken
            );
            switches = await ReadAsync(
                context,
                partition,
                now,
                false,
                cancellationToken
            );
        }
        return Answer(partition, entityType, switches, generation, now, true);
    }

    /// <summary>
    /// The writer's question, read through the saving context: its own
    /// connection and transaction, so a read never waits on locks of the
    /// caller's uncommitted rows. A read inside a transaction is not cached;
    /// a synchronous save reads synchronously.
    /// </summary>
    internal async ValueTask<bool> IsEnabledAsync(
        DbContext context,
        string partition,
        string entityType,
        bool sync,
        CancellationToken cancellationToken
    )
    {
        long now = _clock.GetUtcNow().UtcTicks;
        if (Cached(partition, entityType, now))
        {
            return true;
        }
        long generation = _cache.Generation(partition);
        IReadOnlyDictionary<string, bool> switches = await ReadAsync(
            context,
            partition,
            now,
            sync,
            cancellationToken
        );
        return Answer(
            partition,
            entityType,
            switches,
            generation,
            now,
            context.Database.CurrentTransaction is null
                && Transaction.Current is null
        );
    }

    // The switch rows of the chain the policy trusts, dated at most latest,
    // with their parsed pattern and value, and the count of the others.
    // Retention reads them too, so it keeps the switch the policy uses.
    internal static async Task<(
        List<(string Pattern, bool Enabled, AuditEntryRecord Row)> Usable,
        int Ignored
    )> UsableAsync(
        DbContext context,
        string chainId,
        long latest,
        bool sync,
        CancellationToken cancellationToken
    )
    {
        IQueryable<AuditEntryRecord> query = context
            .Set<AuditEntryRecord>()
            .AsNoTracking()
            .Where(row =>
                row.ChainId == chainId
                && row.EntityType == AuditCaptureSwitches.EntityType
            );
#pragma warning disable CA1849 // The synchronous save must stay synchronous.
        List<AuditEntryRecord> rows = sync
            ? [.. query]
            : await query.ToListAsync(cancellationToken);
#pragma warning restore CA1849
        var usable =
            new List<(string Pattern, bool Enabled, AuditEntryRecord Row)>();
        int ignored = 0;
        foreach (AuditEntryRecord row in rows)
        {
            if (
                row.RecordedUtcTicks <= latest
                && row.PayloadVersion
                    == AuditRecordContent.CurrentPayloadVersion
                && AuditCaptureSwitches.TryPatternOf(row.EntityKey)
                    is { } pattern
                && AuditCaptureSwitches.EnabledOf(row.Payload) is { } enabled
                && Hashes(row)
            )
            {
                usable.Add((pattern, enabled, row));
            }
            else
            {
                ignored++;
            }
        }
        Guid[] offs =
        [
            .. usable.Where(item => !item.Enabled).Select(item => item.Row.Id),
        ];
        HashSet<Guid> kept =
            offs.Length == 0
                ? []
                : await BookkeptAsync(
                    context,
                    chainId,
                    usable
                        .Where(item => !item.Enabled)
                        .ToDictionary(
                            item => item.Row.Id,
                            item => item.Row.RecordedUtcTicks
                        ),
                    sync,
                    cancellationToken
                );
        ignored += usable.RemoveAll(item =>
            !item.Enabled && !kept.Contains(item.Row.Id)
        );
        return (usable, ignored);
    }

    // Reads every switch row of the partition and keeps the latest usable
    // one per pattern; rows that cannot be trusted count as absent.
    private static async Task<IReadOnlyDictionary<string, bool>> ReadAsync(
        DbContext context,
        string partition,
        long now,
        bool sync,
        CancellationToken cancellationToken
    )
    {
        (
            List<(string Pattern, bool Enabled, AuditEntryRecord Row)> usable,
            int ignored
        ) = await UsableAsync(
            context,
            AuditChains.ChainId(AuditStream.Records, partition),
            now + ClockSkew.Ticks,
            sync,
            cancellationToken
        );
        if (ignored > 0)
        {
            AuditMetrics.CaptureSwitchesIgnored.Add(ignored);
        }
        var switches = new Dictionary<string, bool>(StringComparer.Ordinal);
        foreach (
            IGrouping<
                string,
                (string Pattern, bool Enabled, AuditEntryRecord Row)
            > group in usable.GroupBy(
                item => item.Pattern,
                StringComparer.Ordinal
            )
        )
        {
            (string _, bool enabled, AuditEntryRecord last) = group
                .OrderBy(item => item.Row.RecordedUtcTicks)
                .ThenBy(item => item.Row.Id)
                .Last();
            // Clocks of two nodes can disagree: an "on" close to the latest
            // "off" wins, so a skewed clock never hides changes.
            switches[group.Key] =
                enabled
                || group.Any(item =>
                    item.Enabled
                    && item.Row.RecordedUtcTicks
                        >= last.RecordedUtcTicks - ClockSkew.Ticks
                );
        }
        return switches;
    }

    // An "off" is honoured only for a row the writer wrote: one with a pending
    // row, or a seal no earlier than the row's own time less the skew. One
    // read answers both.
    private static async Task<HashSet<Guid>> BookkeptAsync(
        DbContext context,
        string chainId,
        Dictionary<Guid, long> recorded,
        bool sync,
        CancellationToken cancellationToken
    )
    {
        Guid[] ids = [.. recorded.Keys];
        IQueryable<AuditPendingRecord> pending = context
            .Set<AuditPendingRecord>()
            .AsNoTracking();
        IQueryable<AuditSealRecord> seals = context
            .Set<AuditSealRecord>()
            .AsNoTracking();
        IQueryable<Bookkeeping> books = context
            .Set<AuditEntryRecord>()
            .AsNoTracking()
            .Where(entry => entry.ChainId == chainId && ids.Contains(entry.Id))
            .Select(entry => new Bookkeeping(
                entry.Id,
                pending.Any(row =>
                    row.ChainId == chainId && row.EntryId == entry.Id
                ),
                seals
                    .Where(row =>
                        row.ChainId == chainId && row.EntryId == entry.Id
                    )
                    .Max(row => (long?)row.SealedUtcTicks)
            ));
#pragma warning disable CA1849 // The synchronous save must stay synchronous.
        List<Bookkeeping> found = sync
            ? [.. books]
            : await books.ToListAsync(cancellationToken);
#pragma warning restore CA1849
        HashSet<Guid> kept = [];
        foreach (Bookkeeping book in found)
        {
            // A row dated after its own seal was not written at that time.
            if (
                book.Pending
                || book.SealedUtcTicks is { } sealedAt
                    && recorded[book.EntryId] <= sealedAt + ClockSkew.Ticks
            )
            {
                kept.Add(book.EntryId);
            }
        }
        return kept;
    }

    private static bool Hashes(AuditEntryRecord row)
    {
        try
        {
            return string.Equals(
                row.ToContent().ComputeHash(),
                row.ContentHash,
                StringComparison.Ordinal
            );
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            // An unknown payload version or a corrupt column: not a switch
            // the writer wrote.
            return false;
        }
    }

    // Only an "on" comes from the cache; an "off" is always read again.
    private bool Cached(string partition, string entityType, long now) =>
        _cache.Find(partition, now) is { } switches
        && AuditCaptureSwitches.Decide(switches, entityType);

    private bool Answer(
        string partition,
        string entityType,
        IReadOnlyDictionary<string, bool> switches,
        long generation,
        long now,
        bool cacheable
    )
    {
        if (cacheable)
        {
            _cache.Store(
                partition,
                generation,
                switches,
                now + _options.CacheDuration.Ticks
            );
        }
        return AuditCaptureSwitches.Decide(switches, entityType);
    }

    // The database the partition names; the guard has already refused a
    // partition that names no database in a multi-database host.
    private async ValueTask<TenantDatabase> DatabaseAsync(
        string partition,
        CancellationToken cancellationToken
    )
    {
        if (
            AuditPartitions.TryParse(
                partition,
                out AuditCompanyPartition company
            )
        )
        {
            return await _router.ForIndexAsync(company.Index, cancellationToken)
                ?? throw new AuditException(AuditErrorCodes.InvalidPartition);
        }
        return !AuditEntryWriter.IsMultiDatabase(_router, _partitions)
            ? _router.AccountDatabase
            : throw new AuditException(AuditErrorCodes.InvalidPartition);
    }

    private sealed record Bookkeeping(
        Guid EntryId,
        bool Pending,
        long? SealedUtcTicks
    );
}

internal static class AuditCaptureSwitches
{
    public const string EntityType = "tasselli.audit-capture";
    public const string Field = "enabled";
    public const string AllPattern = "*";

    public static bool IsPattern(string? pattern) =>
        pattern == AllPattern
        || pattern is { Length: >= 1 and <= 200 }
            && AuditCanonicalWriter.IsValid(pattern)
            && !pattern.StartsWith('.')
            && pattern != ".";

    public static string KeyOf(string pattern) =>
        JsonSerializer.Serialize(new[] { pattern });

    public static string? TryPatternOf(string key)
    {
        try
        {
            return
                JsonSerializer.Deserialize<string[]>(key) is [{ } pattern]
                && IsPattern(pattern)
                ? pattern
                : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public static bool? EnabledOf(string payload)
    {
        try
        {
            using var document = JsonDocument.Parse(payload);
            if (document.RootElement.ValueKind != JsonValueKind.Array)
            {
                return null;
            }
            foreach (JsonElement field in document.RootElement.EnumerateArray())
            {
                if (
                    field.ValueKind == JsonValueKind.Object
                    && field.TryGetProperty("name", out JsonElement name)
                    && name.ValueEquals(Field)
                    && field.TryGetProperty("new", out JsonElement value)
                    && value.ValueKind
                        is JsonValueKind.True
                            or JsonValueKind.False
                )
                {
                    return value.GetBoolean();
                }
            }
            return null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    // Exact key, then the longest prefix ending in '.', then "*"; no entry
    // means enabled.
    public static bool Decide(
        IReadOnlyDictionary<string, bool> switches,
        string entityType
    )
    {
        if (switches.TryGetValue(entityType, out bool exact))
        {
            return exact;
        }
        string? best = null;
        foreach (string pattern in switches.Keys)
        {
            if (
                pattern.EndsWith('.')
                && entityType.StartsWith(pattern, StringComparison.Ordinal)
                && (best is null || pattern.Length > best.Length)
            )
            {
                best = pattern;
            }
        }
        return best is not null
            ? switches[best]
            : !switches.TryGetValue(AllPattern, out bool all) || all;
    }
}

internal sealed class EfAuditCaptureSwitch(
    AuditEntryWriter writer,
    AuditCaptureCache cache
) : IAuditCaptureSwitch
{
    public async ValueTask RecordAsync(
        DbContext context,
        string partition,
        string entityTypePattern,
        bool enabled,
        AuditReason reason,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(reason);
        AuditChains.RequirePartition(partition);
        if (!AuditCaptureSwitches.IsPattern(entityTypePattern))
        {
            throw new AuditException(AuditErrorCodes.InvalidValue);
        }
        AuditScopeState? scope = writer.Scope.Current;
        if (
            scope?.Partition is { } scoped
            && scoped != partition
            && !scope.CrossPartition
        )
        {
            throw new AuditException(AuditErrorCodes.InvalidPartition);
        }
        // Turning capture off is privileged: the entry names the decision.
        string authority = writer.Authority(null)
            ?? throw new InvalidOperationException(
                "A capture switch needs an authority: open Begin(authority: ...) or BeginPartition first."
            );
        await writer.GuardAsync(context, partition, cancellationToken);
        AuditActor actor = await writer.ActorAsync(cancellationToken);
        await writer.MatchContextAsync(actor, partition, cancellationToken);
        string chainId = AuditChains.ChainId(AuditStream.Records, partition);
        string key = AuditCaptureSwitches.KeyOf(entityTypePattern);
        string? previous = await context
            .Set<AuditEntryRecord>()
            .AsNoTracking()
            .Where(row =>
                row.ChainId == chainId
                && row.EntityType == AuditCaptureSwitches.EntityType
                && row.EntityKey == key
            )
            .OrderByDescending(row => row.RecordedUtcTicks)
            .ThenByDescending(row => row.Id)
            .Select(row => row.Payload)
            .FirstOrDefaultAsync(cancellationToken);
        bool? old = previous is null
            ? null
            : AuditCaptureSwitches.EnabledOf(previous);
        (AuditEntryRecord entry, AuditPendingRecord pending) = writer.Create(
            Guid.CreateVersion7(),
            writer.Now(),
            partition,
            actor,
            previous is null ? AuditAction.Created : AuditAction.Modified,
            AuditCaptureSwitches.EntityType,
            key,
            reason,
            authority,
            null,
            [
                new AuditPayloadField(
                    AuditCaptureSwitches.Field,
                    AuditFieldCapture.Plain,
                    old is null
                        ? null
                        : JsonSerializer.SerializeToElement(old.Value),
                    JsonSerializer.SerializeToElement(enabled)
                ),
            ]
        );
        context.Add(entry);
        context.Add(pending);
        cache.Track(context, partition);
    }
}

/// <summary>
/// The built-in policy's cache, and the interceptor that clears a partition
/// on this node once a switch for it commits: after SaveChanges without a
/// transaction, else at the commit (cleared at the save too, so a read
/// between save and commit is cleared again). A generation per partition
/// keeps a read that started before the clear from storing stale switches.
/// A pending switch belongs to one lease of a pooled context: the next lease
/// drops it, and clears its partition once more in case a transaction EF Core
/// did not commit itself has committed it since.
/// </summary>
internal sealed class AuditCaptureCache
    : SaveChangesInterceptor,
        IDbTransactionInterceptor
{
    private readonly ConcurrentDictionary<string, Entry> _entries = new(
        StringComparer.Ordinal
    );
    private readonly ConcurrentDictionary<string, long> _generations = new(
        StringComparer.Ordinal
    );
    private readonly ConditionalWeakTable<DbContext, Pending> _pending = [];

    public IReadOnlyDictionary<string, bool>? Find(
        string partition,
        long now
    ) =>
        _entries.TryGetValue(partition, out Entry? entry)
        && entry.ExpiresUtcTicks > now
            ? entry.Switches
            : null;

    public long Generation(string partition) =>
        _generations.GetValueOrDefault(partition);

    public void Store(
        string partition,
        long generation,
        IReadOnlyDictionary<string, bool> switches,
        long expiresUtcTicks
    )
    {
        var entry = new Entry(generation, switches, expiresUtcTicks);
        _entries[partition] = entry;
        // A clear that ran during the read wins.
        if (Generation(partition) != generation)
        {
            _entries.TryRemove(KeyValuePair.Create(partition, entry));
        }
    }

    /// <summary>True while context holds an uncommitted switch for partition.</summary>
    public bool HasPending(DbContext context, string partition)
    {
        if (!_pending.TryGetValue(context, out Pending? pending))
        {
            return false;
        }
        lock (pending)
        {
            Renew(context, pending);
            return pending.Partitions.Contains(partition);
        }
    }

    public void Track(DbContext context, string partition)
    {
        Pending pending = _pending.GetOrCreateValue(context);
        lock (pending)
        {
            Renew(context, pending);
            pending.Partitions.Add(partition);
        }
        Clear(partition);
    }

    public override int SavedChanges(
        SaveChangesCompletedEventData eventData,
        int result
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        Saved(eventData.Context);
        return result;
    }

    public override ValueTask<int> SavedChangesAsync(
        SaveChangesCompletedEventData eventData,
        int result,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        Saved(eventData.Context);
        return ValueTask.FromResult(result);
    }

    public void TransactionCommitted(
        DbTransaction transaction,
        TransactionEndEventData eventData
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        Ended(eventData.Context);
    }

    public Task TransactionCommittedAsync(
        DbTransaction transaction,
        TransactionEndEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        Ended(eventData.Context);
        return Task.CompletedTask;
    }

    public void TransactionRolledBack(
        DbTransaction transaction,
        TransactionEndEventData eventData
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        Ended(eventData.Context);
    }

    public Task TransactionRolledBackAsync(
        DbTransaction transaction,
        TransactionEndEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        Ended(eventData.Context);
        return Task.CompletedTask;
    }

    private void Saved(DbContext? context)
    {
        if (context is null || !_pending.TryGetValue(context, out _))
        {
            return;
        }
        if (context.Database.CurrentTransaction is null)
        {
            Ended(context);
            return;
        }
        foreach (string partition in Snapshot(context, false))
        {
            Clear(partition);
        }
    }

    private void Ended(DbContext? context)
    {
        if (context is null)
        {
            return;
        }
        foreach (string partition in Snapshot(context, true))
        {
            Clear(partition);
        }
    }

    private string[] Snapshot(DbContext context, bool forget)
    {
        if (!_pending.TryGetValue(context, out Pending? pending))
        {
            return [];
        }
        lock (pending)
        {
            Renew(context, pending);
            string[] partitions = [.. pending.Partitions];
            if (forget)
            {
                pending.Partitions.Clear();
            }
            return partitions;
        }
    }

    private void Renew(DbContext context, Pending pending)
    {
        if (pending.Lease == context.ContextId)
        {
            return;
        }
        foreach (string partition in pending.Partitions)
        {
            Clear(partition);
        }
        pending.Partitions.Clear();
        pending.Lease = context.ContextId;
    }

    private void Clear(string partition)
    {
        _generations.AddOrUpdate(partition, 1, (_, value) => value + 1);
        _entries.TryRemove(partition, out _);
    }

    private sealed class Pending
    {
        public DbContextId Lease { get; set; }

        public HashSet<string> Partitions { get; } =
            new(StringComparer.Ordinal);
    }

    private sealed record Entry(
        long Generation,
        IReadOnlyDictionary<string, bool> Switches,
        long ExpiresUtcTicks
    );
}
