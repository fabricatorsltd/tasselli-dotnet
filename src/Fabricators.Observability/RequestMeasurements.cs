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
);

public sealed class RequestMeasurements
{
    private static readonly AsyncLocal<RequestMeasurements?> Ambient = new();
    private long _databaseTicks;
    private long _databaseCount;
    private long _cacheTicks;
    private long _cacheCount;

    public static RequestMeasurements? Current => Ambient.Value;

    public TimingSnapshot Snapshot =>
        new(
            TimeSpan
                .FromTicks(Interlocked.Read(ref _databaseTicks))
                .TotalMilliseconds,
            Interlocked.Read(ref _databaseCount),
            TimeSpan
                .FromTicks(Interlocked.Read(ref _cacheTicks))
                .TotalMilliseconds,
            Interlocked.Read(ref _cacheCount)
        );

    public IDisposable Activate()
    {
        RequestMeasurements? previous = Ambient.Value;
        Ambient.Value = this;
        return new Restore(previous);
    }

    public IDisposable Measure(TimingComponent component) =>
        new Measurement(this, component);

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

    private sealed class Restore(RequestMeasurements? previous) : IDisposable
    {
        public void Dispose() => Ambient.Value = previous;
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
