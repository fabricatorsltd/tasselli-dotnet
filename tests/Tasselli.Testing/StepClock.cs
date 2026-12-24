namespace Tasselli.Integrations.Tests;

// Timestamps and timers move only when a test moves them, and the timers that
// are due then end. GetUtcNow stays the time of the system.
internal sealed class StepClock : TimeProvider
{
    private readonly Lock _gate = new();
    private readonly List<Step> _steps = [];
    private TimeSpan _now;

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
            TimeSpan at =
                dueTime == Timeout.InfiniteTimeSpan
                    ? TimeSpan.MaxValue
                    : _now + dueTime;
            var step = new Step(this, at, () => callback(state));
            _steps.Add(step);
            return step;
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
        public TimeSpan At => at;

        public void End() => end();

        public bool Change(TimeSpan dueTime, TimeSpan period) =>
            throw new NotSupportedException();

        public void Dispose() => clock.Remove(this);

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
