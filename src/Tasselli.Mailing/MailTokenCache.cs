using Tasselli.Application.Mailing;

namespace Tasselli.Mailing;

/// <summary>Caches one application token, refreshes it single-flight before expiry and honours Retry-After.</summary>
public sealed class MailTokenCache<TToken>
    where TToken : class
{
    private static readonly TimeSpan UsableMargin = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan MaximumBlock = TimeSpan.FromMinutes(10);
    private readonly Func<DateTimeOffset, Task<TToken>> _request;
    private readonly Func<TToken, DateTimeOffset> _expiresAt;
    private readonly TimeProvider _clock;
    private readonly TimeSpan _refreshBeforeExpiry;
    private readonly Lock _sync = new();
    private Cached? _current;
    private Task<TToken>? _pending;
    private Blocked? _blocked;

    /// <summary>True from the call that starts a request until its outcome is stored.</summary>
    internal bool IsRequesting
    {
        get
        {
            lock (_sync)
            {
                return _pending is not null;
            }
        }
    }

    /// <summary>The request receives its start time and reports failures as MailSubmissionException.</summary>
    public MailTokenCache(
        Func<DateTimeOffset, Task<TToken>> request,
        Func<TToken, DateTimeOffset> expiresAt,
        TimeProvider clock,
        TimeSpan refreshBeforeExpiry
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(expiresAt);
        ArgumentNullException.ThrowIfNull(clock);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(
            refreshBeforeExpiry,
            TimeSpan.Zero
        );
        _request = request;
        _expiresAt = expiresAt;
        _clock = clock;
        _refreshBeforeExpiry = refreshBeforeExpiry;
    }

    /// <summary>Waiters share one request and its outcome; cancellation only stops the caller's wait.</summary>
    public Task<TToken> GetAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Task<TToken> pending;
        lock (_sync)
        {
            DateTimeOffset now = _clock.GetUtcNow();
            Cached? current = _current;
            if (current is not null && now < current.RefreshAt)
            {
                return Task.FromResult(current.Token);
            }
            bool blocked = _blocked is { } block && now < block.Until;
            if (!blocked)
            {
                Start();
            }
            if (Usable(current, now) is { } early)
            {
                return Task.FromResult(early);
            }
            if (blocked)
            {
                return Task.FromException<TToken>(_blocked!.Exception(now));
            }
            pending = _pending!;
        }
        return pending.WaitAsync(cancellationToken);
    }

    /// <summary>Drops the cached token only when it is still the given instance.</summary>
    public void Invalidate(TToken token)
    {
        lock (_sync)
        {
            if (ReferenceEquals(_current?.Token, token))
            {
                _current = null;
            }
        }
    }

    public override string ToString() => "[mail token cache]";

    /// <summary>
    /// Drops the cached token and the wait after a Retry-After; a request in
    /// progress still stores its own.
    /// </summary>
    internal void Clear()
    {
        lock (_sync)
        {
            _current = null;
            _blocked = null;
        }
    }

    private static TToken? Usable(Cached? current, DateTimeOffset now) =>
        current is not null && now < current.ExpiresAt - UsableMargin
            ? current.Token
            : null;

    private void Start()
    {
        if (_pending is not null)
        {
            return;
        }
        _pending = RefreshAsync();
        // Observe failures that every waiter abandoned or never awaited.
        _pending.ContinueWith(
            task => _ = task.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted
                | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default
        );
    }

    private async Task<TToken> RefreshAsync()
    {
        // Leave the caller's lock before any work so _pending is published first.
        await Task.CompletedTask.ConfigureAwait(
            ConfigureAwaitOptions.ForceYielding
        );
        DateTimeOffset now = _clock.GetUtcNow();
        try
        {
            TToken token = await _request(now);
            DateTimeOffset expiresAt = _expiresAt(token);
            TimeSpan lifetime = expiresAt - now;
            TimeSpan skew =
                _refreshBeforeExpiry < lifetime / 2
                    ? _refreshBeforeExpiry
                    : lifetime / 2;
            lock (_sync)
            {
                _current = new Cached(token, expiresAt, expiresAt - skew);
                _blocked = null;
                _pending = null;
            }
            return token;
        }
        catch (MailSubmissionException error)
        {
            lock (_sync)
            {
                _pending = null;
                if (
                    error.Failure
                        is MailFailure.Throttled
                            or MailFailure.Unavailable
                    && error.RetryAfter is { } after
                    && after > TimeSpan.Zero
                )
                {
                    _blocked = new Blocked(
                        now + (after < MaximumBlock ? after : MaximumBlock),
                        error
                    );
                }
                if (Usable(_current, _clock.GetUtcNow()) is { } fallback)
                {
                    return fallback;
                }
            }
            throw;
        }
        catch
        {
            lock (_sync)
            {
                _pending = null;
            }
            throw;
        }
    }

    private sealed record Cached(
        TToken Token,
        DateTimeOffset ExpiresAt,
        DateTimeOffset RefreshAt
    );

    private sealed record Blocked(
        DateTimeOffset Until,
        MailSubmissionException Source
    )
    {
        public MailSubmissionException Exception(DateTimeOffset now) =>
            new(Source.Failure, Until - now, Source.StatusCode)
            {
                Diagnostics = Source.Diagnostics,
                ProviderErrorCode = Source.ProviderErrorCode,
                Hold = Source.Hold,
                HostErrorType = Source.HostErrorType,
            };
    }
}
