using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing.EntityFrameworkCore;

// Reports how long the oldest entry has waited for its seal, for each target
// of one sealer. The passes set the time of that entry; the age is computed
// when a reader asks, so it also grows while no pass ends.
internal sealed class OldestPendingAge : IDisposable
{
    private static readonly TimeSpan ShortestFreshness = TimeSpan.FromMinutes(
        5
    );

    private readonly ConcurrentDictionary<
        (int Database, AuditStream Stream),
        (long At, long? Oldest)
    > _samples = new();
    private readonly TimeProvider _clock;
    private readonly TimeSpan _freshness;

    // Its own meter, not the static one: the gauge ends with the sealer.
    internal Meter Meter { get; } = new("Tasselli.Auditing");

    public OldestPendingAge(TimeProvider clock, TimeSpan idleInterval)
    {
        _clock = clock;
        _freshness =
            idleInterval < ShortestFreshness / 3
                ? ShortestFreshness
                : idleInterval * 3;
        Meter.CreateObservableGauge(
            "tasselli.audit.oldest_pending_age",
            Measure,
            "s",
            "Age of the oldest audit entry waiting for its seal; 0 when none is."
        );
    }

    public void Dispose() => Meter.Dispose();

    // Oldest: null when nothing waits.
    public void Set(int database, AuditStream stream, long? oldest) =>
        _samples[(database, stream)] = (_clock.GetUtcNow().UtcTicks, oldest);

    // Tenant databases by index; the registered targets, which have negative
    // numbers, by stream only. A target where nothing waited at a pass long
    // ago is not known to be idle now, and then nothing is reported for it.
    private IEnumerable<Measurement<double>> Measure()
    {
        long now = _clock.GetUtcNow().UtcTicks;
        foreach (
            IGrouping<
                (int Database, AuditStream Stream),
                KeyValuePair<
                    (int Database, AuditStream Stream),
                    (long At, long? Oldest)
                >
            > target in _samples.GroupBy(item =>
                (Database: Math.Max(-1, item.Key.Database), item.Key.Stream)
            )
        )
        {
            long? oldest = target.Min(item => item.Value.Oldest);
            if (
                oldest is null
                && target.Any(item =>
                    Math.Abs(now - item.Value.At) > _freshness.Ticks
                )
            )
            {
                continue;
            }
            double age = oldest is { } since
                ? TimeSpan.FromTicks(Math.Max(0, now - since)).TotalSeconds
                : 0;
            var stream = new KeyValuePair<string, object?>(
                "tasselli.audit.stream",
                AuditChains.Name(target.Key.Stream)
            );
            yield return target.Key.Database < 0
                ? new(age, stream)
                : new(
                    age,
                    stream,
                    new("tasselli.database", (short)target.Key.Database)
                );
        }
    }
}
