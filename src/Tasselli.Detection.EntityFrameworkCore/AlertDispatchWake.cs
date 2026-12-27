namespace Tasselli.Detection.EntityFrameworkCore;

// Wakes the alert dispatcher of this process when a flush commits deliveries,
// so its idle wait never delays an alert this node wrote. A node that did not
// write the rows finds them at the end of its wait.
internal sealed class AlertDispatchWake
{
    private readonly Lock _gate = new();
    private readonly List<AlertDispatchWake> _branches = [];
    private TaskCompletionSource _signal = Fresh();

    public void Signal()
    {
        lock (_gate)
        {
            _signal.TrySetResult();
            foreach (AlertDispatchWake branch in _branches)
            {
                branch.Signal();
            }
        }
    }

    // A wake of its own for one more waiter: a wait takes the signal, so two
    // loops never share one.
    public AlertDispatchWake Branch()
    {
        var branch = new AlertDispatchWake();
        lock (_gate)
        {
            _branches.Add(branch);
        }
        return branch;
    }

    // Waits for a signal or the delay; true when a signal came. A signal that
    // came before the call ends the wait at once.
    public async Task<bool> WaitAsync(
        TimeSpan delay,
        TimeProvider clock,
        CancellationToken cancellationToken
    )
    {
        Task signalled;
        lock (_gate)
        {
            signalled = _signal.Task;
        }
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        var timeout = Task.Delay(delay, clock, stop.Token);
        Task done = await Task.WhenAny(signalled, timeout);
        await stop.CancelAsync();
        if (done != signalled)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return false;
        }
        lock (_gate)
        {
            if (_signal.Task == signalled)
            {
                _signal = Fresh();
            }
        }
        return true;
    }

    private static TaskCompletionSource Fresh() =>
        new(TaskCreationOptions.RunContinuationsAsynchronously);
}
