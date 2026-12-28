using Tasselli.Testing;

namespace Tasselli.Integrations.Tests;

// GetUtcNow and the timers move together, and only when a test moves them.
internal sealed class WaitClock : TimeProvider, IDisposable
{
    private readonly ManualClock _now = new();
    private readonly StepClock _timers = new();
    private readonly SemaphoreSlim _waits = new(0);

    public override DateTimeOffset GetUtcNow() => _now.GetUtcNow();

    public override ITimer CreateTimer(
        TimerCallback callback,
        object? state,
        TimeSpan dueTime,
        TimeSpan period
    )
    {
        ITimer timer = _timers.CreateTimer(callback, state, dueTime, period);
        _waits.Release();
        return timer;
    }

    public void Advance(TimeSpan by)
    {
        _now.Advance(by);
        _timers.Advance(by);
    }

    /// <summary>Waits until one more timer runs.</summary>
    public async Task WaitedAsync(TimeSpan guard) =>
        Assert.True(await _waits.WaitAsync(guard));

    public void Dispose() => _waits.Dispose();
}
