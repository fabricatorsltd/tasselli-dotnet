using System.Collections.Immutable;
using System.Text;
using Tasselli.Application.Security.Detection;

namespace Tasselli.Authentication.Access;

// The count, build time and list hash of the standing blocks.
internal sealed record StandingSnapshot(
    int Count,
    TimeSpan BuildTime,
    string Hash
);

// What the access hosted work needs from the store, which AddTasselliAccessStore
// registers and the AspNetCore hosted service drives. Internal: only the two
// packages that ship with this assembly use it.
internal interface IAccessHostedStore
{
    // True when the access context captures client addresses, so the hourly
    // refusal rows get their source partition side rows.
    bool CapturesSources { get; }

    // True when the access context truncates addresses (IPv4 /24, IPv6 /48).
    bool TruncatesSources { get; }

    // One hourly refusal row with its side rows, in one transaction. A row
    // whose AuditId is already stored is not written again.
    Task WriteRefusedHourAsync(
        RefusedHour hour,
        DateTimeOffset now,
        CancellationToken cancellationToken
    );

    Task WriteStandingSnapshotAsync(
        StandingSnapshot snapshot,
        DateTimeOffset now,
        CancellationToken cancellationToken
    );

    // Deletes the runtime blocks that expired more than 30 days ago, each
    // with a block-removed event; returns how many.
    Task<int> PurgeExpiredBlocksAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken
    );

    // Deletes up to batchSize side rows past their expiry; returns how many.
    Task<int> PruneSourcesAsync(
        DateTimeOffset now,
        int batchSize,
        CancellationToken cancellationToken
    );

    Task<ImmutableArray<string>> ListPermanentBlockIdsAsync(
        CancellationToken cancellationToken
    );

    // The first tenant rules that name a host zone that is gone or is not
    // marked TenantReferable.
    Task<
        ImmutableArray<(string TenantId, string RuleId)>
    > ListUnreferableHostReferencesAsync(CancellationToken cancellationToken);
}

// The work that the access hosted service does on a one-minute tick:
// hourly refusal rows when an hour closes (and the open hour on stop), the
// standing block snapshot at start and every 24 hours, the weekly list of
// permanent blocks, the purge of long-expired runtime blocks, the pruning
// of expired side rows and the purge of remembered factors that expired or
// were revoked 30 days ago. A failed write is counted on
// tasselli.access.audit.errors and reported to onError, never thrown; the
// hourly rows of a failed write are kept for the next tick. A row that fails
// while another row of the same flush is written fails for itself: after MaximumAttempts
// such flushes it is dropped and counted on tasselli.access.refusals.dropped
// (reason attempts), so it never holds back the others. A flush stops after
// MaximumFailures failures in a row, as a store that is down fails them all.
internal sealed class AccessHostedWork : IDisposable
{
    internal static readonly TimeSpan TickInterval = TimeSpan.FromMinutes(1);
    internal static readonly TimeSpan StandingEvery = TimeSpan.FromHours(24);
    internal static readonly TimeSpan PermanentEvery = TimeSpan.FromDays(7);
    internal static readonly TimeSpan MaintenanceEvery = TimeSpan.FromMinutes(
        10
    );
    internal const int SourceBatch = 500;
    internal const int MaximumAttempts = 3;
    internal const int MaximumFailures = 3;
    private const int SourceBatches = 20;
    private const int DetailBytes = 380;

    private readonly AccessRefusals _refusals;
    private readonly IAccessHostedStore _store;
    private readonly AccessPolicySnapshot _snapshot;
    private readonly Func<ISecuritySignalWriter?> _signals;
    private readonly TimeProvider _time;
    private readonly Action<string, Exception>? _onError;
    private readonly Action<
        ImmutableArray<(string TenantId, string RuleId)>
    >? _onUnreferable;
    private readonly AccessAddressWatch? _watch;
    private readonly IRememberedFactorPurge? _remembered;
    private readonly SemaphoreSlim _running = new(1, 1);
    private DateTimeOffset _nextStanding = DateTimeOffset.MinValue;
    private DateTimeOffset _nextPermanent = DateTimeOffset.MinValue;
    private DateTimeOffset _nextMaintenance = DateTimeOffset.MinValue;
    private bool _referencesRead;

    internal AccessHostedWork(
        AccessRefusals refusals,
        IAccessHostedStore store,
        AccessPolicySnapshot snapshot,
        Func<ISecuritySignalWriter?> signals,
        TimeProvider time,
        Action<string, Exception>? onError = null,
        Action<
            ImmutableArray<(string TenantId, string RuleId)>
        >? onUnreferable = null,
        AccessAddressWatch? watch = null,
        IRememberedFactorPurge? remembered = null
    )
    {
        ArgumentNullException.ThrowIfNull(refusals);
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(signals);
        ArgumentNullException.ThrowIfNull(time);
        _refusals = refusals;
        _store = store;
        _snapshot = snapshot;
        _signals = signals;
        _time = time;
        _onError = onError;
        _onUnreferable = onUnreferable;
        _watch = watch;
        _remembered = remembered;
    }

    public void Dispose() => _running.Dispose();

    // Learns whether and how source partitions are kept and writes the
    // standing snapshot; everything else waits for the first tick, so a slow
    // store delays the host start by one write at most. A cancelled token
    // can still end it with OperationCanceledException.
    internal async Task StartAsync(CancellationToken cancellationToken)
    {
        _refusals.CaptureSources = _store.CapturesSources;
        _refusals.TruncateSources = _store.TruncatesSources;
        await _running.WaitAsync(cancellationToken);
        try
        {
            DateTimeOffset now = _time.GetUtcNow();
            if (await StandingAsync(now, cancellationToken))
            {
                _nextStanding = now + StandingEvery;
            }
        }
        finally
        {
            _running.Release();
        }
    }

    // One round; a round that finds the previous one still running is
    // skipped.
    internal async Task TickAsync(CancellationToken cancellationToken)
    {
        if (!await _running.WaitAsync(0, CancellationToken.None))
        {
            return;
        }
        try
        {
            DateTimeOffset now = _time.GetUtcNow();
            _watch?.Tick(now);
            if (!_referencesRead)
            {
                _referencesRead = await ReferencesAsync(cancellationToken);
            }
            await FlushAsync(_refusals.TakeClosed(now), cancellationToken);
            if (now >= _nextMaintenance)
            {
                _nextMaintenance = now + MaintenanceEvery;
                await MaintainAsync(now, cancellationToken);
            }
            if (
                now >= _nextStanding
                && await StandingAsync(now, cancellationToken)
            )
            {
                _nextStanding = now + StandingEvery;
            }
            if (
                now >= _nextPermanent
                && await PermanentAsync(cancellationToken)
            )
            {
                _nextPermanent = now + PermanentEvery;
            }
        }
        finally
        {
            _running.Release();
        }
    }

    // The flush of the host stopping: every row, the open hour included
    // with this instant as its end. Waits for a running tick, within the
    // token.
    internal async Task StopAsync(CancellationToken cancellationToken)
    {
        try
        {
            await _running.WaitAsync(cancellationToken);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        try
        {
            await FlushAsync(
                _refusals.TakeAll(_time.GetUtcNow()),
                cancellationToken
            );
        }
        finally
        {
            _running.Release();
        }
    }

    // The tenant rules that name a host zone tenants cannot reference, read
    // once; false when the read failed and is tried again at the next tick.
    private async Task<bool> ReferencesAsync(
        CancellationToken cancellationToken
    )
    {
        try
        {
            ImmutableArray<(string TenantId, string RuleId)> faults =
                await _store.ListUnreferableHostReferencesAsync(
                    cancellationToken
                );
            if (!faults.IsDefaultOrEmpty)
            {
                _onUnreferable?.Invoke(faults);
            }
            return true;
        }
        catch (Exception error) when (Reportable(error, cancellationToken))
        {
            Failed("references", error);
            return false;
        }
    }

    // Writes the rows in order. A failed row is skipped and the next one
    // tried; rows that were not written go back, the failed ones with one
    // more attempt when another row was written in this flush.
    private async Task FlushAsync(
        IReadOnlyList<RefusedHour> rows,
        CancellationToken cancellationToken
    )
    {
        List<RefusedHour> kept = [];
        List<int> failed = [];
        int failures = 0;
        bool written = false;
        foreach (RefusedHour row in rows)
        {
            if (
                failures >= MaximumFailures
                || cancellationToken.IsCancellationRequested
            )
            {
                kept.Add(row);
                continue;
            }
            try
            {
                await _store.WriteRefusedHourAsync(
                    row,
                    _time.GetUtcNow(),
                    cancellationToken
                );
                failures = 0;
                written = true;
            }
            catch (Exception error) when (Reportable(error, cancellationToken))
            {
                Failed("refused_hours", error);
                failures++;
                failed.Add(kept.Count);
                kept.Add(row);
            }
            catch (OperationCanceledException)
            {
                kept.Add(row);
            }
        }
        long dropped = 0;
        if (written)
        {
            // Another row was written, so these fail for themselves.
            foreach (int index in failed)
            {
                kept[index] = kept[index] with
                {
                    Attempts = kept[index].Attempts + 1,
                };
            }
            dropped = kept.RemoveAll(row => row.Attempts >= MaximumAttempts);
        }
        if (dropped > 0)
        {
            AccessTelemetry.RefusalDropped("attempts", dropped);
        }
        if (kept.Count > 0)
        {
            _refusals.Restore(kept);
        }
    }

    private async Task MaintainAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        try
        {
            await _store.PurgeExpiredBlocksAsync(now, cancellationToken);
        }
        catch (Exception error) when (Reportable(error, cancellationToken))
        {
            Failed("purge", error);
        }
        if (_remembered is not null)
        {
            try
            {
                await _remembered.PurgeAsync(now, cancellationToken);
            }
            catch (Exception error) when (Reportable(error, cancellationToken))
            {
                Failed("purge_remembered", error);
            }
        }
        try
        {
            for (int batch = 0; batch < SourceBatches; batch++)
            {
                if (
                    await _store.PruneSourcesAsync(
                        now,
                        SourceBatch,
                        cancellationToken
                    ) < SourceBatch
                )
                {
                    break;
                }
            }
        }
        catch (Exception error) when (Reportable(error, cancellationToken))
        {
            Failed("prune", error);
        }
    }

    private async Task<bool> StandingAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        StandingBlockSet standing = _snapshot.Blocks.Standing;
        StandingSnapshot snapshot = new(
            standing.Count,
            standing.BuildTime,
            standing.Hash
        );
        try
        {
            await _store.WriteStandingSnapshotAsync(
                snapshot,
                now,
                cancellationToken
            );
        }
        catch (Exception error) when (Reportable(error, cancellationToken))
        {
            Failed("standing_snapshot", error);
            return false;
        }
        Signal(
            SecurityRules.AccessBlockStanding,
            "count="
                + snapshot.Count.ToString(
                    System.Globalization.CultureInfo.InvariantCulture
                )
                + " hash="
                + snapshot.Hash
        );
        return true;
    }

    private async Task<bool> PermanentAsync(CancellationToken cancellationToken)
    {
        ImmutableArray<string> ids;
        try
        {
            ids = await _store.ListPermanentBlockIdsAsync(cancellationToken);
        }
        catch (Exception error) when (Reportable(error, cancellationToken))
        {
            Failed("permanent", error);
            return false;
        }
        if (!ids.IsDefaultOrEmpty)
        {
            Signal(SecurityRules.AccessBlockPermanent, Ids(ids));
        }
        return true;
    }

    // The ids, in order, as far as the detail limit allows; a cut list ends
    // with "+N".
    private static string Ids(ImmutableArray<string> ids)
    {
        StringBuilder text = new();
        for (int index = 0; index < ids.Length; index++)
        {
            string part = (index == 0 ? "" : ",") + ids[index];
            if (Encoding.UTF8.GetByteCount(text + part) + 8 > DetailBytes)
            {
                text.Append(index == 0 ? "+" : ",+").Append(ids.Length - index);
                break;
            }
            text.Append(part);
        }
        return text.ToString();
    }

    private void Signal(string rule, string detail)
    {
        try
        {
            _signals()
                ?.TryWrite(
                    new SecuritySignal(
                        Guid.NewGuid(),
                        rule,
                        SecuritySeverity.Low,
                        _time.GetUtcNow()
                    )
                    {
                        Detail = detail,
                    }
                );
        }
#pragma warning disable CA1031 // A broken writer never stops the hosted work; the writer counts what it refuses.
        catch (Exception)
#pragma warning restore CA1031
        { }
    }

    private static bool Reportable(
        Exception error,
        CancellationToken cancellationToken
    ) =>
        error is not OperationCanceledException
        || !cancellationToken.IsCancellationRequested;

    private void Failed(string operation, Exception error)
    {
        AccessTelemetry.AuditError(operation);
        try
        {
            _onError?.Invoke(operation, error);
        }
#pragma warning disable CA1031 // The reporter never stops the hosted work.
        catch (Exception)
#pragma warning restore CA1031
        { }
    }
}
