using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MicrosoftGraph;

/// <summary>Host settings of the app-only Graph tokens of connections.</summary>
public sealed class GraphConnectionTokenOptions
{
    public Uri Authority { get; set; } =
        new("https://login.microsoftonline.com/");
    public bool AllowUnencryptedLoopback { get; set; }

    /// <summary>Connections held in memory, from 1 to 100,000; the least recently used leaves first.</summary>
    public int MaximumConnections { get; set; } = 1000;

    /// <summary>One deadline for opening the credential and requesting the token.</summary>
    public int TimeoutMilliseconds { get; set; } = 10000;

    /// <summary>Refresh this long before expiry; at most half of the token lifetime is used.</summary>
    public TimeSpan RefreshBeforeExpiry { get; set; } = TimeSpan.FromMinutes(5);

    public bool IsValid() =>
        GraphApplicationTokenOptions.IsAuthority(
            Authority,
            AllowUnencryptedLoopback
        )
        && MaximumConnections is >= 1 and <= 100_000
        && TimeoutMilliseconds is >= 1000 and <= 60000
        && RefreshBeforeExpiry >= TimeSpan.FromMinutes(1)
        && RefreshBeforeExpiry <= TimeSpan.FromMinutes(30);
}

/// <summary>
/// The Graph tokens of this node, one for each connection and revision. A
/// higher revision drops the token of the lower one.
/// </summary>
public sealed class GraphConnectionTokenCache : IDisposable
{
    private readonly IServiceScopeFactory _scopes;
    private readonly TimeProvider _clock;
    private readonly GraphConnectionTokenOptions _options;
    private readonly HttpClient _http;
    private readonly Lock _sync = new();
    private readonly Dictionary<Key, LinkedListNode<Entry>> _entries = [];

    // Most recently used first.
    private readonly LinkedList<Entry> _usage = new();
    private bool _disposed;

    internal GraphConnectionTokenCache(
        IServiceScopeFactory scopes,
        IOptions<GraphConnectionTokenOptions> options,
        TimeProvider clock
    )
    {
        _scopes = scopes;
        _clock = clock;
        _options = options.Value;
        _http = new HttpClient(GraphSendMail.Handler, disposeHandler: false)
        {
            Timeout = TimeSpan.FromMilliseconds(_options.TimeoutMilliseconds),
        };
    }

    /// <summary>
    /// Drops the token of a disconnected mailbox on this node; a request in
    /// progress fails and stores nothing. Other nodes keep theirs until expiry.
    /// </summary>
    public void Forget(short? databaseIndex, string connectionId)
    {
        ArgumentNullException.ThrowIfNull(connectionId);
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

    public void Dispose()
    {
        _disposed = true;
        _http.Dispose();
    }

    public override string ToString() => "[Graph connection token cache]";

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
        Task<MailAccessToken> request = RequestAsync(
            connection,
            _clock.GetUtcNow()
        );
        Observe(request);
        await request.WaitAsync(cancellationToken);
        Find(connection.DatabaseIndex, connection.Id)?.Tokens.Clear();
    }

    /// <summary>Drops the cached token only when it is still the given instance.</summary>
    internal void Invalidate(MailAccessToken token) =>
        Find(token.DatabaseIndex, token.ConnectionId)?.Tokens.Invalidate(token);

    private static void Observe(Task task) =>
        task.ContinueWith(
            static failed => _ = failed.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted
                | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default
        );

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
                _entries.Count >= _options.MaximumConnections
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
                    _clock,
                    _options.RefreshBeforeExpiry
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
            return await RequestCoreAsync(connection, now);
        }
        catch (Exception error) when (error is not MailSubmissionException)
        {
            // Nothing was sent; the outbox reads any other error as unknown.
            throw new MailSubmissionException(MailFailure.Unavailable);
        }
    }

    private async Task<MailAccessToken> RequestCoreAsync(
        MailConnection connection,
        DateTimeOffset now
    )
    {
        using var deadline = new CancellationTokenSource(
            _options.TimeoutMilliseconds
        );
        using GraphApplicationCredential credential = await OpenAsync(
            connection,
            deadline.Token
        )
            ?? throw new MailSubmissionException(
                MailFailure.AuthenticationRequired
            );
        GraphApplicationTokenOptions options = credential.ToOptions(_options);
        if (!options.IsValid())
        {
            throw new MailSubmissionException(MailFailure.InvalidConfiguration)
            {
                Diagnostics = new(MailTransportCause.Configuration),
            };
        }
        GraphApplicationToken token = await GraphTokenRequest.SendAsync(
            _http,
            options,
            _clock,
            now,
            () => _disposed,
            deadline.Token
        );
        return new(
            connection.Id,
            connection.DatabaseIndex,
            connection.Revision,
            MailTokenAudience.MicrosoftGraph,
            token.ExpiresAt,
            token.Reveal()
        );
    }

    private async Task<GraphApplicationCredential?> OpenAsync(
        MailConnection connection,
        CancellationToken deadline
    )
    {
        Task<GraphApplicationCredential?> open = StartOpen(
            connection,
            deadline
        );
        try
        {
            return await open.WaitAsync(deadline);
        }
        catch (Exception)
        {
            // The port may still answer after the deadline.
            _ = open.ContinueWith(
                static late =>
                {
                    if (late.IsCompletedSuccessfully)
                    {
                        late.Result?.Dispose();
                    }
                    else
                    {
                        _ = late.Exception;
                    }
                },
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default
            );
            // Never the port's own error: it could claim an unknown outcome.
            throw new MailSubmissionException(MailFailure.Unavailable)
            {
                Diagnostics = new(
                    deadline.IsCancellationRequested
                        ? MailTransportCause.Timeout
                        : MailTransportCause.Configuration
                ),
            };
        }
    }

    private Task<GraphApplicationCredential?> StartOpen(
        MailConnection connection,
        CancellationToken deadline
    )
    {
        // The request serves every caller, so the port must not see the
        // ambient user or tenant of the one that started it.
        using AsyncFlowControl? flow = ExecutionContext.IsFlowSuppressed()
            ? null
            : ExecutionContext.SuppressFlow();
        return Task.Run(
            () => OpenInScopeAsync(connection, deadline),
            CancellationToken.None
        );
    }

    private async Task<GraphApplicationCredential?> OpenInScopeAsync(
        MailConnection connection,
        CancellationToken deadline
    )
    {
        await using AsyncServiceScope scope = _scopes.CreateAsyncScope();
        return await scope
            .ServiceProvider.GetRequiredService<IGraphConnectionCredentials>()
            .OpenAsync(connection, deadline);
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
