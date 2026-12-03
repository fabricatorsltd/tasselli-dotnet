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
/// The built-in capture policy: the latest switch entry decides. For an
/// entity type the most specific pattern with an entry wins (the exact key,
/// then the longest prefix ending in '.', then "*"); no entry means enabled.
/// It reads the partition's database through the tenant database router as
/// the application principal and caches each partition for CacheDuration; a
/// switch saved on this node clears the cache after its commit.
/// </summary>
public sealed class ChainAuditCapturePolicy : IAuditCapturePolicy
{
    private readonly ITenantDatabaseRouter _router;
    private readonly AuditCaptureCache _cache;
    private readonly TimeProvider _clock;
    private readonly AuditCapturePolicyOptions _options;

    internal ChainAuditCapturePolicy(
        ITenantDatabaseRouter router,
        AuditCaptureCache cache,
        TimeProvider clock,
        IOptions<AuditCapturePolicyOptions> options
    )
    {
        _router = router;
        _cache = cache;
        _clock = clock;
        _options = options.Value;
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
        IReadOnlyDictionary<string, bool>? switches = _cache.Find(
            partition,
            now
        );
        if (switches is null)
        {
            long generation = _cache.Generation(partition);
            TenantDatabase database = await DatabaseAsync(
                partition,
                cancellationToken
            );
            // A connection of its own sees committed switches only, and must
            // not enlist in the caller's ambient transaction.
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
                    cancellationToken
                );
            }
            Store(partition, generation, switches, now);
        }
        return AuditCaptureSwitches.Decide(switches, entityType);
    }

    /// <summary>
    /// The writer's question, read through the saving context: its own
    /// connection and transaction, so a read never waits on locks of the
    /// caller's uncommitted rows. A read inside a transaction is not cached.
    /// </summary>
    internal async ValueTask<bool> IsEnabledAsync(
        DbContext context,
        string partition,
        string entityType,
        CancellationToken cancellationToken
    )
    {
        long now = _clock.GetUtcNow().UtcTicks;
        IReadOnlyDictionary<string, bool>? switches = _cache.Find(
            partition,
            now
        );
        if (switches is null)
        {
            long generation = _cache.Generation(partition);
            switches = await ReadAsync(context, partition, cancellationToken);
            if (
                context.Database.CurrentTransaction is null
                && Transaction.Current is null
            )
            {
                Store(partition, generation, switches, now);
            }
        }
        return AuditCaptureSwitches.Decide(switches, entityType);
    }

    private static async Task<IReadOnlyDictionary<string, bool>> ReadAsync(
        DbContext context,
        string partition,
        CancellationToken cancellationToken
    )
    {
        string chainId = AuditChains.ChainId(AuditStream.Records, partition);
        List<SwitchRow> rows = await context
            .Set<AuditEntryRecord>()
            .AsNoTracking()
            .Where(row =>
                row.ChainId == chainId
                && row.EntityType == AuditCaptureSwitches.EntityType
            )
            .Select(row => new SwitchRow(
                row.EntityKey,
                row.RecordedUtcTicks,
                row.Id,
                row.Payload
            ))
            .ToListAsync(cancellationToken);
        var latest = new Dictionary<string, SwitchRow>(StringComparer.Ordinal);
        foreach (SwitchRow row in rows)
        {
            if (
                !latest.TryGetValue(row.EntityKey, out SwitchRow? seen)
                || row.RecordedUtcTicks > seen.RecordedUtcTicks
                || row.RecordedUtcTicks == seen.RecordedUtcTicks
                    && row.Id.CompareTo(seen.Id) > 0
            )
            {
                latest[row.EntityKey] = row;
            }
        }
        var switches = new Dictionary<string, bool>(StringComparer.Ordinal);
        foreach (SwitchRow row in latest.Values)
        {
            switches[AuditCaptureSwitches.PatternOf(row.EntityKey)] =
                AuditCaptureSwitches.EnabledOf(row.Payload)
                ?? throw new InvalidOperationException(
                    "A capture switch entry has no enabled value."
                );
        }
        return switches;
    }

    private void Store(
        string partition,
        long generation,
        IReadOnlyDictionary<string, bool> switches,
        long now
    ) =>
        _cache.Store(
            partition,
            generation,
            switches,
            now + _options.CacheDuration.Ticks
        );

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
        return
            !AuditEntryWriter.IsMultiDatabase(_router)
            && !AuditPartitions.IsPrefixed(partition)
            ? _router.AccountDatabase
            : throw new AuditException(AuditErrorCodes.InvalidPartition);
    }

    private sealed record SwitchRow(
        string EntityKey,
        long RecordedUtcTicks,
        Guid Id,
        string Payload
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

    public static string PatternOf(string key)
    {
        string[]? parts = JsonSerializer.Deserialize<string[]>(key);
        return parts is [{ } pattern] && IsPattern(pattern)
            ? pattern
            : throw new InvalidOperationException(
                "A capture switch entry has an invalid key."
            );
    }

    public static bool? EnabledOf(string payload)
    {
        using var document = JsonDocument.Parse(payload);
        foreach (JsonElement field in document.RootElement.EnumerateArray())
        {
            if (
                field.TryGetProperty("name", out JsonElement name)
                && name.ValueEquals(Field)
                && field.TryGetProperty("new", out JsonElement value)
                && value.ValueKind is JsonValueKind.True or JsonValueKind.False
            )
            {
                return value.GetBoolean();
            }
        }
        return null;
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
            writer.Authority(null),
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
    private readonly ConditionalWeakTable<
        DbContext,
        HashSet<string>
    > _pending = [];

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
        if (!_pending.TryGetValue(context, out HashSet<string>? pending))
        {
            return false;
        }
        lock (pending)
        {
            return pending.Contains(partition);
        }
    }

    public void Track(DbContext context, string partition)
    {
        HashSet<string> pending = _pending.GetOrCreateValue(context);
        lock (pending)
        {
            pending.Add(partition);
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
        if (!_pending.TryGetValue(context, out HashSet<string>? pending))
        {
            return [];
        }
        lock (pending)
        {
            string[] partitions = [.. pending];
            if (forget)
            {
                pending.Clear();
            }
            return partitions;
        }
    }

    private void Clear(string partition)
    {
        _generations.AddOrUpdate(partition, 1, (_, value) => value + 1);
        _entries.TryRemove(partition, out _);
    }

    private sealed record Entry(
        long Generation,
        IReadOnlyDictionary<string, bool> Switches,
        long ExpiresUtcTicks
    );
}
