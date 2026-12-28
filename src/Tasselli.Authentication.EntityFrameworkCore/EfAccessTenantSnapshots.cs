using System.Collections.Concurrent;
using System.Collections.Immutable;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;

namespace Tasselli.Authentication.EntityFrameworkCore;

// The tenant policy the evaluator reads, cached per tenant.
//
// A snapshot is good for 30 seconds. After that the next caller reloads it.
// A write of the tenant's policy through this node's store ends it when the
// write does, a failed one included, since its commit may have landed; a load
// that began before then is not kept. Other nodes wait for the 30 seconds.
// A failed read of the Tasselli store fails the tenant closed at once (null)
// and is remembered for two seconds, so the callers of a database that is down
// do not wait one after another, unless the caller that read had left: a
// cancelled command can fail as any other. A stored policy that does not validate, such
// as a rule that names a zone that no longer resolves, fails it closed too. With an IAccessZoneSource the zones come
// from the source, one second per call, and a failed refresh (an exception,
// a timeout, a null or default answer, an invalid snapshot) keeps the last
// good snapshot for 5 minutes; with no good snapshot yet the tenant fails
// closed. A failed source read is remembered for a few seconds, so a source
// that is down does not cost every request its full budget. A source
// snapshot is audited once per change across nodes by RecordSourceSnapshot.
internal sealed class EfAccessTenantSnapshots<TContext> : IAccessTenantSnapshots
    where TContext : Microsoft.EntityFrameworkCore.DbContext
{
    internal static readonly TimeSpan RefreshAfter = TimeSpan.FromSeconds(30);
    internal static readonly TimeSpan SourceKeepsFor = TimeSpan.FromMinutes(5);
    internal static readonly TimeSpan SourceRetryAfter = TimeSpan.FromSeconds(
        5
    );
    internal static readonly TimeSpan StoreRetryAfter = TimeSpan.FromSeconds(2);
    private const int PruneAbove = 1024;
    private static readonly TimeSpan IdleFor = TimeSpan.FromMinutes(10);

    private readonly EfAccessPolicyStore<TContext> _store;
    private readonly AccessPolicySnapshot _host;
    private readonly bool _hasResolver;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private readonly ISecuritySignalWriter? _signals;
    private readonly ConcurrentDictionary<string, Entry> _entries = new(
        StringComparer.Ordinal
    );

    // The hour (UTC ticks) of the last tasselli.access.zone.dangling signal of
    // each tenant, so it fires once per tenant and hour on this node.
    private readonly ConcurrentDictionary<string, long> _dangling = new(
        StringComparer.Ordinal
    );

    internal EfAccessTenantSnapshots(
        EfAccessPolicyStore<TContext> store,
        AccessPolicySnapshot host,
        ICountryResolver? resolver = null,
        TimeProvider? time = null,
        ILogger? logger = null,
        ISecuritySignalWriter? signals = null
    )
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(host);
        _store = store;
        _host = host;
        _hasResolver = resolver is not null;
        _time = time ?? TimeProvider.System;
        _logger = logger ?? NullLogger.Instance;
        _signals = signals;
        store.TenantWritten += Evict;
    }

    public async ValueTask<AccessTenantSnapshot?> GetAsync(
        string tenantId,
        CancellationToken cancellationToken
    )
    {
        try
        {
            AccessPolicyValidator.ValidateTenantId(tenantId);
        }
        catch (StrongAuthenticationException)
        {
            return null;
        }
        Entry entry = _entries.GetOrAdd(tenantId, static _ => new Entry());
        DateTimeOffset now = _time.GetUtcNow();
        if (entry.Current(now) is { } fresh)
        {
            return fresh.Snapshot;
        }
        await entry.Gate.WaitAsync(cancellationToken);
        try
        {
            now = _time.GetUtcNow();
            if (entry.Current(now) is { } loaded)
            {
                return loaded.Snapshot;
            }
            Prune(now);
            // Read before the load, so a write that commits during it leaves
            // the result behind the entry's generation.
            long generation = entry.Generation;
            Result result = await LoadAsync(
                tenantId,
                entry,
                now,
                cancellationToken
            ) with
            {
                Generation = generation,
            };
            // Only a failure has a retry instant. When this caller left, its
            // own cancellation can be the failure, whatever the driver throws
            // for it, so the next caller reads for itself.
            if (
                result.RetryAt is null
                || !cancellationToken.IsCancellationRequested
            )
            {
                entry.Last = result;
            }
            entry.Touched = now;
            return result.Snapshot;
        }
        finally
        {
            entry.Gate.Release();
        }
    }

    // As if the 30 seconds had passed: the last result stays only as the
    // good snapshot a failing zone source falls back to. A write of one id
    // also ends the entries of the ids that differ from it only in case, which
    // costs each of them one read.
    private void Evict(string tenantId)
    {
        foreach (KeyValuePair<string, Entry> pair in _entries)
        {
            if (
                string.Equals(
                    pair.Key,
                    tenantId,
                    StringComparison.OrdinalIgnoreCase
                )
            )
            {
                pair.Value.Advance();
            }
        }
    }

    private async Task<Result> LoadAsync(
        string tenantId,
        Entry entry,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        AccessTenantPolicy policy;
        try
        {
            // The rows are read one query after another, so a writer between
            // them can show a rule before its zone; one more read settles it.
            policy = await ReadAsync(tenantId, cancellationToken);
            if (!_store.HasSource && !Validates(tenantId, policy, out _))
            {
                policy = await ReadAsync(tenantId, cancellationToken);
            }
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            AccessTelemetry.ZoneStoreError();
            _logger.LogError(
                "The access policy of tenant {TenantId} could not be read ({ErrorType}); the tenant fails closed.",
                tenantId,
                error.GetType().Name
            );
            // From the end of the read, which can last as long as a command
            // timeout: the callers that waited for it do not each try again.
            return new Result(
                null,
                now,
                null,
                _time.GetUtcNow() + StoreRetryAfter
            );
        }
        if (
            policy.Countries is { } countries
            && !_hasResolver
            && (
                !countries.DenyCountries.IsDefaultOrEmpty
                || !countries.AllowOnlyCountries.IsDefaultOrEmpty
            )
        )
        {
            _logger.LogError(
                "Tenant {TenantId} has country lists but no ICountryResolver is registered; the tenant fails closed.",
                tenantId
            );
            return new Result(null, now);
        }
        if (!_store.HasSource)
        {
            if (Validates(tenantId, policy, out AccessTenantSnapshot? snapshot))
            {
                return new Result(snapshot, now, now);
            }
            _logger.LogError(
                "The access policy of tenant {TenantId} is not valid, for example a rule names a zone that no longer resolves; the tenant fails closed.",
                tenantId
            );
            SignalDangling(tenantId, policy, now);
            return new Result(null, now);
        }
        return await LoadWithSourceAsync(
            tenantId,
            entry,
            policy,
            now,
            cancellationToken
        );
    }

    private async Task<Result> LoadWithSourceAsync(
        string tenantId,
        Entry entry,
        AccessTenantPolicy stored,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        string? failure = null;
        ImmutableArray<TenantNetworkZone> zones = [];
        try
        {
            ImmutableArray<TenantNetworkZone>? read =
                await _store.ReadSourceAsync(tenantId, cancellationToken);
            if (read is not { IsDefault: false } value)
            {
                failure = "the source answered null or default";
            }
            else
            {
                zones = value;
            }
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            failure = "the source failed with " + error.GetType().Name;
        }
        AccessTenantSnapshot? snapshot = null;
        if (failure is null)
        {
            AccessTenantPolicy policy = stored with { Zones = zones };
            if (Validates(tenantId, policy, out snapshot))
            {
                await AuditAsync(tenantId, zones, cancellationToken);
                return new Result(snapshot, now, now);
            }
            failure = "the snapshot is not valid";
            SignalDangling(tenantId, policy, now);
        }
        AccessTelemetry.ZoneStoreError();
        Result? last = entry.Last;
        if (
            last is { Snapshot: not null, GoodAt: { } goodAt }
            && now - goodAt <= SourceKeepsFor
        )
        {
            _logger.LogWarning(
                "The zone source of tenant {TenantId} failed ({Reason}); the last good snapshot stays in force.",
                tenantId,
                failure
            );
            return last with { RetryAt = now + RefreshAfter };
        }
        _logger.LogError(
            "The zone source of tenant {TenantId} failed ({Reason}) and no good snapshot is in force; the tenant fails closed.",
            tenantId,
            failure
        );
        return new Result(null, now, null, now + SourceRetryAfter);
    }

    private async Task AuditAsync(
        string tenantId,
        ImmutableArray<TenantNetworkZone> zones,
        CancellationToken cancellationToken
    )
    {
        try
        {
            await _store.RecordSourceSnapshotAsync(
                tenantId,
                zones,
                AccessPolicyJson.SnapshotHash(zones),
                cancellationToken
            );
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            // The snapshot still applies; the hash differs from the stored
            // one, so the next refresh tries again.
            _logger.LogError(
                "The change of the zone source of tenant {TenantId} could not be audited ({ErrorType}); it is retried at the next refresh.",
                tenantId,
                error.GetType().Name
            );
        }
    }

    // tasselli.access.zone.dangling (High), once per tenant and hour on this
    // node, only when a rule's zone reference is what fails.
    private void SignalDangling(
        string tenantId,
        AccessTenantPolicy policy,
        DateTimeOffset now
    )
    {
        if (
            _signals is null
            || !AccessPolicyValidator.HasDanglingReference(
                tenantId,
                policy.Rules,
                policy.Zones,
                _host.HostZones
            )
        )
        {
            return;
        }
        long hour = now.UtcTicks - now.UtcTicks % TimeSpan.TicksPerHour;
        if (_dangling.TryGetValue(tenantId, out long last) && last == hour)
        {
            return;
        }
        if (_dangling.Count > PruneAbove)
        {
            foreach (KeyValuePair<string, long> pair in _dangling)
            {
                if (pair.Value != hour)
                {
                    _dangling.TryRemove(pair.Key, out _);
                }
            }
        }
        _dangling[tenantId] = hour;
        try
        {
            if (
                !_signals.TryWrite(
                    new SecuritySignal(
                        Guid.NewGuid(),
                        SecurityRules.AccessZoneDangling,
                        SecuritySeverity.High,
                        now
                    )
                    {
                        PlacementKey = "t:" + tenantId,
                        Detail =
                            "A tenant rule references a zone that no longer resolves.",
                    }
                )
            )
            {
                _dangling.TryRemove(tenantId, out _);
            }
        }
#pragma warning disable CA1031 // A broken writer never changes the answer; the writer counts what it refuses.
        catch (Exception)
#pragma warning restore CA1031
        {
            _dangling.TryRemove(tenantId, out _);
        }
    }

    private Task<AccessTenantPolicy> ReadAsync(
        string tenantId,
        CancellationToken cancellationToken
    ) => _store.GetTenantPolicyAsync(tenantId, cancellationToken);

    private bool Validates(
        string tenantId,
        AccessTenantPolicy policy,
        out AccessTenantSnapshot? snapshot
    )
    {
        try
        {
            snapshot = AccessTenantSnapshot.Create(tenantId, policy, _host);
            return true;
        }
        catch (Exception error)
            when (error is StrongAuthenticationException or ArgumentException)
        {
            snapshot = null;
            return false;
        }
    }

    private void Prune(DateTimeOffset now)
    {
        if (_entries.Count <= PruneAbove)
        {
            return;
        }
        foreach (KeyValuePair<string, Entry> pair in _entries)
        {
            if (
                now - pair.Value.Touched > IdleFor
                && pair.Value.Gate.CurrentCount == 1
            )
            {
                _entries.TryRemove(pair.Key, out _);
            }
        }
    }

    private sealed record Result(
        AccessTenantSnapshot? Snapshot,
        DateTimeOffset LoadedAt,
        DateTimeOffset? GoodAt = null,
        DateTimeOffset? RetryAt = null,
        long Generation = 0
    );

    private sealed class Entry
    {
        private long _generation;

        public long Generation => Interlocked.Read(ref _generation);

        public SemaphoreSlim Gate { get; } = new(1, 1);

        public Result? Last { get; set; }

        public DateTimeOffset Touched { get; set; }

        public void Advance() => Interlocked.Increment(ref _generation);

        // The last result while it still answers: a good snapshot for 30
        // seconds, a remembered failure until its retry instant.
        public Result? Current(DateTimeOffset now)
        {
            Result? last = Last;
            if (last is null || last.Generation != Generation)
            {
                return null;
            }
            if (last.RetryAt is { } retryAt)
            {
                // A kept snapshot does not outlive its 5 minutes.
                bool kept =
                    last.Snapshot is null
                    || last.GoodAt is { } goodAt
                        && now - goodAt <= SourceKeepsFor;
                return now < retryAt && kept ? last : null;
            }
            return
                last.Snapshot is not null && now - last.LoadedAt < RefreshAfter
                ? last
                : null;
        }
    }
}
