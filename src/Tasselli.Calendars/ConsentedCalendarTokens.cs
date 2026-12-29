using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Calendars;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Calendars;

/// <summary>
/// The access tokens of consented calendars on this node. Each is held for one
/// connection, revision, provider and account, so a change of any of them asks
/// for a new one. The grant is read only then: a consent that ended elsewhere
/// goes on here until the token expires, and the authority of the host still
/// decides at every call.
/// </summary>
internal sealed class ConsentedCalendarTokens(
    IServiceScopeFactory scopes,
    IOptions<CalendarTokenOptions> options,
    TimeProvider clock
) : ICalendarTokenSource
{
    private static readonly TimeSpan UsableMargin = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan MaximumBlock = TimeSpan.FromMinutes(10);

    private readonly CalendarTokenOptions _options = options.Value;

    // Guards everything below, the entries included.
    private readonly Lock _sync = new();
    private readonly Dictionary<Key, LinkedListNode<Entry>> _entries = [];

    // Most recently used first.
    private readonly LinkedList<Entry> _usage = new();

    public async Task<CalendarAccessToken> GetAsync(
        CalendarConnection connection,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(connection);
        cancellationToken.ThrowIfCancellationRequested();
        if (string.IsNullOrEmpty(connection.AccountId))
        {
            throw new CalendarException(CalendarFailure.InvalidConfiguration);
        }
        Entry entry;
        Task<CalendarAccessToken> pending;
        lock (_sync)
        {
            entry = Enter(connection);
            DateTimeOffset now = clock.GetUtcNow();
            if (entry.Held is { } held && now < held.RefreshAt)
            {
                return held.Token;
            }
            bool blocked = now < entry.BlockedUntil;
            if (!blocked)
            {
                Start(entry);
            }
            if (entry.Held is { } early && now < early.ExpiresAt - UsableMargin)
            {
                return early.Token;
            }
            if (blocked)
            {
                throw new CalendarException(
                    entry.Refusal!.Failure,
                    entry.BlockedUntil - now,
                    entry.Refusal.StatusCode
                );
            }
            pending = entry.Pending!;
            entry.Callers++;
        }
        try
        {
            CalendarAccessToken token = await pending.WaitAsync(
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
        catch (CalendarException) when (IsRemoved(entry))
        {
            // The failure belongs to a connection that has changed since.
        }
        finally
        {
            lock (_sync)
            {
                entry.Callers--;
            }
        }
        throw new CalendarException(CalendarFailure.Unavailable);
    }

    // Only when it is still the given instance.
    public void Invalidate(CalendarAccessToken token)
    {
        ArgumentNullException.ThrowIfNull(token);
        lock (_sync)
        {
            if (
                _entries.TryGetValue(
                    new(token.DatabaseIndex, token.ConnectionId),
                    out LinkedListNode<Entry>? node
                ) && ReferenceEquals(node.Value.Held?.Token, token)
            )
            {
                node.Value.Held = null;
            }
        }
    }

    public override string ToString() => "[calendar tokens]";

    private static async Task<CalendarGrant?> FindAsync(
        IServiceProvider services,
        CalendarConnection connection,
        CancellationToken deadline
    )
    {
        CalendarGrant? grant;
        try
        {
            grant = await services
                .GetRequiredService<ICalendarGrantStore>()
                .FindAsync(connection.Id, connection.DatabaseIndex, deadline);
        }
        catch (Exception)
        {
            // Never the store's own error, also when it is a CalendarException:
            // nothing is known about the consent.
            throw new CalendarException(CalendarFailure.Unavailable);
        }
        return
            grant is null
            || grant.IsFor(connection.Id, connection.DatabaseIndex)
                && grant.IsValid()
            ? grant
            : throw new CalendarException(CalendarFailure.Unavailable);
    }

    private static async Task<CalendarRenewal> RenewAsync(
        IServiceProvider services,
        CalendarConnection connection,
        CancellationToken deadline
    )
    {
        if (
            await FindAsync(services, connection, deadline)
            is not { EndedAt: null } grant
        )
        {
            throw new CalendarException(CalendarFailure.AuthenticationRequired);
        }
        try
        {
            return await services
                .GetRequiredService<ICalendarGrantRenewal>()
                .RenewAsync(grant, deadline);
        }
        catch (CalendarException error)
            when (error.Failure == CalendarFailure.AuthenticationRequired)
        {
            // Connected again in the meantime: the next call uses that consent.
            throw await FindAsync(services, connection, deadline)
                is { EndedAt: null }
                ? new CalendarException(CalendarFailure.Unavailable)
                : new CalendarException(CalendarFailure.AuthenticationRequired);
        }
    }

    private bool IsRemoved(Entry entry)
    {
        lock (_sync)
        {
            return entry.Removed;
        }
    }

    private Entry Enter(CalendarConnection connection)
    {
        var key = new Key(connection.DatabaseIndex, connection.Id);
        if (_entries.TryGetValue(key, out LinkedListNode<Entry>? node))
        {
            CalendarConnection known = node.Value.Connection;
            if (known.Revision > connection.Revision)
            {
                // The caller's snapshot is out of date: the next call has the
                // new one.
                throw new CalendarException(CalendarFailure.Unavailable);
            }
            // A host can change the account and forget to raise the revision.
            if (
                known.Revision == connection.Revision
                && known.Provider == connection.Provider
                && string.Equals(
                    known.AccountId,
                    connection.AccountId,
                    StringComparison.Ordinal
                )
            )
            {
                _usage.Remove(node);
                _usage.AddFirst(node);
                return node.Value;
            }
            Remove(node);
        }
        else if (
            _entries.Count >= _options.MaximumConnections
            && !RemoveLeastRecent()
        )
        {
            throw new CalendarException(CalendarFailure.Throttled);
        }
        var entry = new Entry(key, connection);
        _entries.Add(key, _usage.AddFirst(entry));
        return entry;
    }

    private bool RemoveLeastRecent()
    {
        for (
            LinkedListNode<Entry>? node = _usage.Last;
            node is not null;
            node = node.Previous
        )
        {
            if (node.Value is { Callers: 0, Pending: null })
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

    // One request serves every caller, so it runs without the ambient user or
    // tenant of the one that started it.
    private void Start(Entry entry)
    {
        if (entry.Pending is not null)
        {
            return;
        }
        using AsyncFlowControl? flow = ExecutionContext.IsFlowSuppressed()
            ? null
            : ExecutionContext.SuppressFlow();
        entry.Pending = Task.Run(
            () => RefreshAsync(entry),
            CancellationToken.None
        );
        Observe(entry.Pending);
    }

    private async Task<CalendarAccessToken> RefreshAsync(Entry entry)
    {
        DateTimeOffset now = clock.GetUtcNow();
        try
        {
            CalendarConnection connection = entry.Connection;
            CalendarRenewal renewal = await RequestAsync(connection);
            // The token must not reach the other provider, nor read the
            // calendars of an account the host does not name.
            if (
                renewal.Provider != connection.Provider
                || !string.Equals(
                    renewal.AccountId,
                    connection.AccountId,
                    StringComparison.Ordinal
                )
            )
            {
                throw new CalendarException(
                    CalendarFailure.InvalidConfiguration
                );
            }
            var token = new CalendarAccessToken(
                renewal.RevealAccessToken(),
                connection.Id,
                connection.DatabaseIndex,
                connection.Revision,
                renewal.Provider,
                renewal.Capabilities
            );
            TimeSpan half = (renewal.ExpiresAt - now) / 2;
            TimeSpan early =
                _options.RefreshBeforeExpiry < half
                    ? _options.RefreshBeforeExpiry
                    : half;
            lock (_sync)
            {
                entry.Held = new(
                    token,
                    renewal.ExpiresAt,
                    renewal.ExpiresAt - early
                );
                entry.Refusal = null;
                entry.BlockedUntil = DateTimeOffset.MinValue;
                entry.Pending = null;
            }
            return token;
        }
        catch (CalendarException error)
        {
            lock (_sync)
            {
                entry.Pending = null;
                if (
                    error.Failure
                    is not (
                        CalendarFailure.Throttled
                        or CalendarFailure.Unavailable
                    )
                )
                {
                    // The consent ended or is of another account: a token that
                    // has not expired yet is not used either.
                    entry.Held = null;
                }
                else if (error.RetryAfter is { } after && after > TimeSpan.Zero)
                {
                    entry.Refusal = error;
                    entry.BlockedUntil =
                        now + (after < MaximumBlock ? after : MaximumBlock);
                }
            }
            throw;
        }
    }

    // One scope and one deadline for everything. A port that ignores the
    // deadline is left behind. Throws CalendarException only.
    private async Task<CalendarRenewal> RequestAsync(
        CalendarConnection connection
    )
    {
        using var deadline = new CancellationTokenSource(
            TimeSpan.FromMilliseconds(_options.TimeoutMilliseconds),
            clock
        );
        CancellationToken token = deadline.Token;
        try
        {
            Task<CalendarRenewal> running = InScopeAsync();
            Observe(running);
            return await running.WaitAsync(token);
        }
        catch (Exception error) when (error is not CalendarException)
        {
            throw new CalendarException(CalendarFailure.Unavailable);
        }

        async Task<CalendarRenewal> InScopeAsync()
        {
            await using AsyncServiceScope scope = scopes.CreateAsyncScope();
            return await RenewAsync(scope.ServiceProvider, connection, token);
        }
    }

    // For a task that may fail after everyone stopped waiting.
    private static void Observe(Task task) =>
        task.ContinueWith(
            static failed => _ = failed.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted
                | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default
        );

    private readonly record struct Key(
        short? DatabaseIndex,
        string ConnectionId
    );

    private sealed record HeldToken(
        CalendarAccessToken Token,
        DateTimeOffset ExpiresAt,
        DateTimeOffset RefreshAt
    );

    private sealed class Entry(Key key, CalendarConnection connection)
    {
        public Key Key { get; } = key;

        // The snapshot it was made for.
        public CalendarConnection Connection { get; } = connection;
        public HeldToken? Held { get; set; }
        public Task<CalendarAccessToken>? Pending { get; set; }

        // The last failure that asked to wait.
        public CalendarException? Refusal { get; set; }
        public DateTimeOffset BlockedUntil { get; set; } =
            DateTimeOffset.MinValue;
        public int Callers { get; set; }
        public bool Removed { get; set; }
    }
}
