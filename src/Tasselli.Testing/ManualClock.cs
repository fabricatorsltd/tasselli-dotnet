namespace Tasselli.Testing;

/// <summary>A clock that moves only when a test moves it. It controls GetUtcNow alone: timers, delays and timestamps still follow the real time.</summary>
public sealed class ManualClock : TimeProvider
{
    private long _ticks;

    /// <summary>The current instant, always in UTC. A test can set it to any instant, also an earlier one.</summary>
    public DateTimeOffset Now
    {
        get => new(Interlocked.Read(ref _ticks), TimeSpan.Zero);
        set => Interlocked.Exchange(ref _ticks, value.UtcTicks);
    }

    /// <summary>Starts at 2026-11-18 12:00 UTC, the same instant in every run.</summary>
    public ManualClock()
        : this(new(2026, 11, 18, 12, 0, 0, TimeSpan.Zero)) { }

    /// <summary>Starts at the given instant.</summary>
    public ManualClock(DateTimeOffset start) => _ticks = start.UtcTicks;

    /// <inheritdoc />
    public override DateTimeOffset GetUtcNow() => Now;

    /// <summary>Moves the clock by the given time. A negative time moves it back.</summary>
    public void Advance(TimeSpan by) => Interlocked.Add(ref _ticks, by.Ticks);
}
