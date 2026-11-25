using System.Collections.Immutable;
using System.Diagnostics;

namespace Fabricators.Observability;

public enum TimingComponent
{
    Database,
    Cache,
}

public sealed record TimingSnapshot(
    double DatabaseMilliseconds,
    long DatabaseCount,
    double CacheMilliseconds,
    long CacheCount
)
{
    public ImmutableArray<TimingPhase> Phases { get; init; } = [];
    public double TotalMilliseconds { get; init; }
    public double EndpointMilliseconds { get; init; }
}

public sealed record TimingPhase(string Name, double Milliseconds, long Count);

public sealed class RequestMeasurements
{
    private static readonly AsyncLocal<RequestMeasurements?> Ambient = new();
    private long _databaseTicks;
    private long _databaseCount;
    private long _cacheTicks;
    private long _cacheCount;
    private readonly Lock _phaseLock = new();
    private readonly Dictionary<string, (long Ticks, long Count)> _phases = new(
        StringComparer.Ordinal
    );
    private readonly long _startedAt = Stopwatch.GetTimestamp();
    private long _lastCheckpoint;

    public static RequestMeasurements? Current => Ambient.Value;

    public TimingSnapshot Snapshot
    {
        get
        {
            lock (_phaseLock)
            {
                long capturedAt = Stopwatch.GetTimestamp();
                return new(
                    TimeSpan
                        .FromTicks(Interlocked.Read(ref _databaseTicks))
                        .TotalMilliseconds,
                    Interlocked.Read(ref _databaseCount),
                    TimeSpan
                        .FromTicks(Interlocked.Read(ref _cacheTicks))
                        .TotalMilliseconds,
                    Interlocked.Read(ref _cacheCount)
                )
                {
                    TotalMilliseconds = Stopwatch
                        .GetElapsedTime(_startedAt, capturedAt)
                        .TotalMilliseconds,
                    Phases =
                    [
                        .. _phases
                            .OrderBy(pair => pair.Key, StringComparer.Ordinal)
                            .Select(pair => new TimingPhase(
                                pair.Key,
                                TimeSpan
                                    .FromTicks(pair.Value.Ticks)
                                    .TotalMilliseconds,
                                pair.Value.Count
                            )),
                    ],
                    EndpointMilliseconds = Stopwatch
                        .GetElapsedTime(_lastCheckpoint, capturedAt)
                        .TotalMilliseconds,
                };
            }
        }
    }

    public RequestMeasurements() => _lastCheckpoint = _startedAt;

    public IDisposable Activate()
    {
        RequestMeasurements? previous = Ambient.Value;
        Ambient.Value = this;
        return new Restore(previous);
    }

    public IDisposable Measure(TimingComponent component) =>
        new Measurement(this, component);

    public IDisposable MeasurePhase(string name)
    {
        ValidatePhaseName(name);
        return new PhaseMeasurement(this, name);
    }

    /// <summary>Records a forward-pipeline checkpoint since the preceding checkpoint.</summary>
    public void CompletePhase(string name)
    {
        ValidatePhaseName(name);
        lock (_phaseLock)
        {
            long now = Stopwatch.GetTimestamp();
            AddPhase(name, Stopwatch.GetElapsedTime(_lastCheckpoint, now));
            _lastCheckpoint = now;
        }
    }

    public void RecordPhase(string name, TimeSpan duration)
    {
        ValidatePhaseName(name);
        ArgumentOutOfRangeException.ThrowIfLessThan(duration, TimeSpan.Zero);
        lock (_phaseLock)
        {
            AddPhase(name, duration);
        }
    }

    public static void ValidatePhaseName(string name)
    {
        if (
            string.IsNullOrEmpty(name)
            || name.Length > 32
            || name[0] is < 'a' or > 'z'
            || name.Any(character =>
                character
                    is not (>= 'a' and <= 'z')
                        and not (>= '0' and <= '9')
                        and not '-'
                        and not '_'
            )
            || name is "backend" or "total" or "endpoint" or "db" or "cache"
        )
        {
            throw new ArgumentException(
                "Invalid timing phase name.",
                nameof(name)
            );
        }
    }

    public void Record(TimingComponent component, TimeSpan duration)
    {
        if (duration < TimeSpan.Zero || !Enum.IsDefined(component))
        {
            throw new ArgumentOutOfRangeException(nameof(duration));
        }
        if (component == TimingComponent.Database)
        {
            Interlocked.Add(ref _databaseTicks, duration.Ticks);
            Interlocked.Increment(ref _databaseCount);
        }
        else
        {
            Interlocked.Add(ref _cacheTicks, duration.Ticks);
            Interlocked.Increment(ref _cacheCount);
        }
    }

    private void AddPhase(string name, TimeSpan duration)
    {
        if (
            !_phases.TryGetValue(name, out (long Ticks, long Count) current)
            && _phases.Count >= 32
        )
        {
            throw new InvalidOperationException("Timing phase limit exceeded.");
        }
        _phases[name] = (
            checked(current.Ticks + duration.Ticks),
            checked(current.Count + 1)
        );
    }

    private sealed class Restore(RequestMeasurements? previous) : IDisposable
    {
        public void Dispose() => Ambient.Value = previous;
    }

    private sealed class PhaseMeasurement(
        RequestMeasurements owner,
        string name
    ) : IDisposable
    {
        private readonly long _start = Stopwatch.GetTimestamp();
        private int _finished;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _finished, 1) == 0)
            {
                owner.RecordPhase(name, Stopwatch.GetElapsedTime(_start));
            }
        }
    }

    private sealed class Measurement(
        RequestMeasurements owner,
        TimingComponent component
    ) : IDisposable
    {
        private readonly long _start = Stopwatch.GetTimestamp();
        private int _finished;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _finished, 1) == 0)
            {
                owner.Record(component, Stopwatch.GetElapsedTime(_start));
            }
        }
    }
}
