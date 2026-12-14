namespace Tasselli.Application.Mailing;

// A node-wide budget for referenced bytes. An item reserves its whole length
// at once, so it never holds part of the budget while it waits for the rest.
// A reservation that does not fit queues, and no later one is granted until
// the queued ones fit, in order. A zero-byte reservation is always granted.
internal sealed class MailAttachmentBudget(
    long maximumBytes,
    TimeProvider clock
)
{
    private const int RememberedItems = 1024;

    private readonly Lock _gate = new();
    private readonly LinkedList<Waiter> _queue = new();
    private readonly HashSet<Guid> _released = [];
    private readonly Queue<Guid> _releasedOrder = new();
    private long _used;

    public long Maximum { get; } = maximumBytes;

    // Waits up to maxWait. On expiry the item id is remembered, so its next
    // reservation goes to the head of the queue, and null is returned.
    public async Task<Reservation?> ReserveAsync(
        long bytes,
        TimeSpan maxWait,
        Guid? itemId,
        CancellationToken cancellationToken
    )
    {
        ArgumentOutOfRangeException.ThrowIfNegative(bytes);
        if (bytes == 0)
        {
            return new(this, 0);
        }
        if (bytes > Maximum)
        {
            throw new MailAttachmentException(MailAttachmentFailure.TooLarge);
        }
        Waiter waiter;
        LinkedListNode<Waiter> node;
        lock (_gate)
        {
            if (_queue.Count == 0 && _used + bytes <= Maximum)
            {
                _used += bytes;
                return new(this, bytes);
            }
            waiter = new(bytes);
            bool priority = itemId is { } id && _released.Remove(id);
            node = priority ? _queue.AddFirst(waiter) : _queue.AddLast(waiter);
        }
        try
        {
            await waiter
                .Granted.Task.WaitAsync(maxWait, clock, cancellationToken)
                .ConfigureAwait(false);
            return new(this, bytes);
        }
        catch (Exception error)
            when (error is TimeoutException or OperationCanceledException)
        {
            bool granted;
            lock (_gate)
            {
                granted = waiter.Granted.Task.IsCompletedSuccessfully;
                if (!granted)
                {
                    _queue.Remove(node);
                    if (error is TimeoutException && itemId is { } remembered)
                    {
                        Remember(remembered);
                    }
                    Grant();
                }
            }
            if (granted)
            {
                // Granted in the same instant the wait ended: give it back.
                Release(bytes);
            }
            return error is TimeoutException
                ? null
                : throw new OperationCanceledException(cancellationToken);
        }
    }

    private void Release(long bytes)
    {
        lock (_gate)
        {
            _used -= bytes;
            Grant();
        }
    }

    // Callers hold the gate.
    private void Grant()
    {
        while (
            _queue.First is { Value: var head } first
            && _used + head.Bytes <= Maximum
        )
        {
            _queue.Remove(first);
            _used += head.Bytes;
            head.Granted.TrySetResult();
        }
    }

    private void Remember(Guid itemId)
    {
        if (_released.Add(itemId))
        {
            _releasedOrder.Enqueue(itemId);
            while (_releasedOrder.Count > RememberedItems)
            {
                _released.Remove(_releasedOrder.Dequeue());
            }
        }
    }

    internal sealed class Reservation(MailAttachmentBudget budget, long bytes)
        : IDisposable
    {
        private long _bytes = bytes;

        public void Dispose()
        {
            long held = Interlocked.Exchange(ref _bytes, 0);
            if (held > 0)
            {
                budget.Release(held);
            }
        }
    }

    private sealed class Waiter(long bytes)
    {
        public long Bytes { get; } = bytes;

        public TaskCompletionSource Granted { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
    }
}
