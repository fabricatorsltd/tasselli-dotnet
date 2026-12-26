namespace Tasselli.Integrations.Tests;

// Timestamps and timers move only when a test moves them, and the timers that
// are due then end. GetUtcNow stays the time of the system.
internal sealed class StepClock : TimeProvider
{
    private readonly Lock _gate = new();
    private readonly List<Step> _steps = [];
    private TimeSpan _now;
    private int _restarts;

    public int Timers
    {
        get
        {
            lock (_gate)
            {
                return _steps.Count;
            }
        }
    }

    // How often a timer was given a new time.
    public int Restarts => Volatile.Read(ref _restarts);

    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    public override long GetTimestamp()
    {
        lock (_gate)
        {
            return _now.Ticks;
        }
    }

    public void Advance(TimeSpan by)
    {
        Step[] due;
        lock (_gate)
        {
            _now += by;
            due = [.. _steps.Where(step => step.At <= _now)];
            _steps.RemoveAll(step => step.At <= _now);
        }
        foreach (Step step in due)
        {
            step.End();
        }
    }

    public override ITimer CreateTimer(
        TimerCallback callback,
        object? state,
        TimeSpan dueTime,
        TimeSpan period
    )
    {
        if (period != Timeout.InfiniteTimeSpan)
        {
            throw new NotSupportedException();
        }
        lock (_gate)
        {
            var step = new Step(this, At(dueTime), () => callback(state));
            _steps.Add(step);
            return step;
        }
    }

    private TimeSpan At(TimeSpan dueTime) =>
        dueTime == Timeout.InfiniteTimeSpan
            ? TimeSpan.MaxValue
            : _now + dueTime;

    // False for one that has ended, which then starts again.
    private bool Move(Step step, TimeSpan dueTime)
    {
        lock (_gate)
        {
            bool waiting = _steps.Remove(step);
            step.At = At(dueTime);
            _steps.Add(step);
            _restarts++;
            return waiting;
        }
    }

    private void Remove(Step step)
    {
        lock (_gate)
        {
            _steps.Remove(step);
        }
    }

    private sealed class Step(StepClock clock, TimeSpan at, Action end) : ITimer
    {
        public TimeSpan At { get; set; } = at;

        public void End() => end();

        public bool Change(TimeSpan dueTime, TimeSpan period) =>
            period == Timeout.InfiniteTimeSpan
                ? clock.Move(this, dueTime)
                : throw new NotSupportedException();

        public void Dispose() => clock.Remove(this);

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
