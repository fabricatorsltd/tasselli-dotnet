using Tasselli.Application.Mailing;

namespace Tasselli.Mailing;

// The access tokens of this node for one source, one for each connection and
// revision. A higher revision drops the token of the lower one. The request
// serves every caller, so it must not see the context of the one that started
// it: see Detached.
internal sealed class ConnectionTokenCache(
    Func<MailConnection, DateTimeOffset, Task<MailAccessToken>> request,
    TimeProvider clock,
    int maximumConnections,
    TimeSpan refreshBeforeExpiry
)
{
    private readonly Lock _sync = new();
    private readonly Dictionary<Key, LinkedListNode<Entry>> _entries = [];

    // Most recently used first.
    private readonly LinkedList<Entry> _usage = new();

    public override string ToString() => "[connection token cache]";

    // A request in progress fails and stores nothing.
    internal void Forget(short? databaseIndex, string connectionId)
    {
        lock (_sync)
        {
            if (
                _entries.TryGetValue(
                    new(databaseIndex, connectionId),
                    out LinkedListNode<Entry>? node
                )
            )
            {
                Remove(node);
            }
        }
    }

    internal async Task<MailAccessToken> GetAsync(
        MailConnection connection,
        CancellationToken cancellationToken
    )
    {
        Entry entry = Enter(connection);
        try
        {
            MailAccessToken token = await entry.Tokens.GetAsync(
                cancellationToken
            );
            lock (_sync)
            {
                if (!entry.Removed)
                {
                    return token;
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Nothing was sent; the outbox reads a cancellation as unknown.
        }
        catch (MailSubmissionException) when (IsRemoved(entry))
        {
            // The failure belongs to a revision or a mailbox that is gone.
        }
        finally
        {
            lock (_sync)
            {
                entry.Callers--;
            }
        }
        throw new MailSubmissionException(MailFailure.Unavailable);
    }

    /// <summary>Requests a token without the cache; on success the next send asks for a new one too.</summary>
    internal async Task CheckAsync(
        MailConnection connection,
        CancellationToken cancellationToken
    )
    {
        Task<MailAccessToken> check = RequestAsync(
            connection,
            clock.GetUtcNow()
        );
        Detached.Observe(check);
        await check.WaitAsync(cancellationToken);
        Find(connection.DatabaseIndex, connection.Id)?.Tokens.Clear();
    }

    /// <summary>Drops the cached token only when it is still the given instance.</summary>
    internal void Invalidate(MailAccessToken token) =>
        Find(token.DatabaseIndex, token.ConnectionId)?.Tokens.Invalidate(token);

    private bool IsRemoved(Entry entry)
    {
        lock (_sync)
        {
            return entry.Removed;
        }
    }

    private Entry? Find(short? databaseIndex, string connectionId)
    {
        lock (_sync)
        {
            return _entries
                .GetValueOrDefault(new(databaseIndex, connectionId))
                ?.Value;
        }
    }

    private Entry Enter(MailConnection connection)
    {
        var key = new Key(connection.DatabaseIndex, connection.Id);
        lock (_sync)
        {
            if (_entries.TryGetValue(key, out LinkedListNode<Entry>? node))
            {
                if (node.Value.Revision > connection.Revision)
                {
                    // The caller's snapshot is out of date.
                    throw new MailSubmissionException(
                        MailFailure.InvalidConfiguration
                    );
                }
                if (node.Value.Revision == connection.Revision)
                {
                    _usage.Remove(node);
                    _usage.AddFirst(node);
                    node.Value.Callers++;
                    return node.Value;
                }
                Remove(node);
            }
            else if (
                _entries.Count >= maximumConnections
                && !RemoveLeastRecent()
            )
            {
                throw new MailSubmissionException(MailFailure.Throttled);
            }
            var entry = new Entry(
                key,
                connection.Revision,
                new(
                    now => RequestAsync(connection, now),
                    token => token.ExpiresAt,
                    clock,
                    refreshBeforeExpiry
                )
            )
            {
                Callers = 1,
            };
            _entries.Add(key, _usage.AddFirst(entry));
            return entry;
        }
    }

    private bool RemoveLeastRecent()
    {
        for (
            LinkedListNode<Entry>? node = _usage.Last;
            node is not null;
            node = node.Previous
        )
        {
            if (node.Value.Callers == 0 && !node.Value.Tokens.IsRequesting)
            {
                Remove(node);
                return true;
            }
        }
        return false;
    }

    private void Remove(LinkedListNode<Entry> node)
    {
        node.Value.Removed = true;
        _entries.Remove(node.Value.Key);
        _usage.Remove(node);
    }

    private async Task<MailAccessToken> RequestAsync(
        MailConnection connection,
        DateTimeOffset now
    )
    {
        try
        {
            return await request(connection, now);
        }
        catch (Exception error) when (error is not MailSubmissionException)
        {
            // Nothing was sent; the outbox reads any other error as unknown.
            throw new MailSubmissionException(MailFailure.Unavailable)
            {
                HostErrorType = error.GetType().Name,
            };
        }
    }

    private readonly record struct Key(
        short? DatabaseIndex,
        string ConnectionId
    );

    // Callers and Removed are guarded by the cache's lock.
    private sealed class Entry(
        Key key,
        long revision,
        MailTokenCache<MailAccessToken> tokens
    )
    {
        public Key Key { get; } = key;
        public long Revision { get; } = revision;
        public MailTokenCache<MailAccessToken> Tokens { get; } = tokens;
        public int Callers { get; set; }
        public bool Removed { get; set; }
    }
}

// Work that serves every caller of a cache: it runs without the ambient user
// or tenant of the one that started it.
internal static class Detached
{
    internal static Task<T> Run<T>(Func<Task<T>> work)
    {
        using AsyncFlowControl? flow = ExecutionContext.IsFlowSuppressed()
            ? null
            : ExecutionContext.SuppressFlow();
        return Task.Run(work, CancellationToken.None);
    }

    // For a task that may fail after everyone stopped waiting.
    internal static void Observe(Task task) =>
        task.ContinueWith(
            static failed => _ = failed.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted
                | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default
        );
}
