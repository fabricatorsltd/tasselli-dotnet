using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Tasselli.Push.EntityFrameworkCore;

/// <summary>What one push counts against.</summary>
/// <param name="HandleHash">SHA-256 of the handle, in hexadecimal.</param>
/// <param name="PhoneId">The phone.</param>
/// <param name="Group">The group the caller named, if any.</param>
public sealed record PushLimitSubject(
    string HandleHash,
    string PhoneId,
    string? Group
)
{
    /// <summary>Redacted.</summary>
    public override string ToString() => "[push limit subject]";
}

/// <summary>
/// Says whether a push to a handle may go. Register one before
/// AddTasselliPushPhones to replace the built-in one, which counts in memory.
/// </summary>
public interface IPushLimiter
{
    /// <summary>Counts one push against every limit, or against none.</summary>
    /// <param name="subject">What the push counts against.</param>
    /// <param name="cancellationToken">Stops the call.</param>
    /// <returns>Null when it may go, else how long to wait.</returns>
    ValueTask<TimeSpan?> TryTakeAsync(
        PushLimitSubject subject,
        CancellationToken cancellationToken = default
    );
}

// Fixed windows in memory, so that no database remembers when a phone was woken.
internal sealed partial class InMemoryPushLimiter(
    IOptions<PushPhoneOptions> options,
    TimeProvider clock,
    ILogger<InMemoryPushLimiter> log
) : IPushLimiter
{
    private readonly PushPhoneOptions _options = options.Value;
    private readonly Lock _gate = new();
    private readonly Dictionary<Key, (long Ends, int Count)> _windows = [];

    // One entry for each window, by its end.
    private readonly PriorityQueue<Key, long> _ends = new();
    private bool _warned;

    internal int Windows
    {
        get
        {
            lock (_gate)
            {
                return _windows.Count;
            }
        }
    }

    public ValueTask<TimeSpan?> TryTakeAsync(
        PushLimitSubject subject,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        (Key Key, PushLimit Limit)[] asked =
        [
            .. Keys('h', _options.HandleLimits, subject.HandleHash, null),
            // By group, so that one group cannot use up the phone of another.
            .. Keys('p', _options.PhoneLimits, subject.PhoneId, subject.Group),
            .. subject.Group is { } group
                ? Keys('g', _options.GroupLimits, group, null)
                : [],
        ];
        lock (_gate)
        {
            return ValueTask.FromResult(Take(asked));
        }
    }

    [LoggerMessage(
        LogLevel.Warning,
        "The push limiter is full at {Windows} windows and forgets the ones that end soonest. Raise LimiterWindows."
    )]
    private static partial void LogFull(ILogger logger, int windows);

    private static IEnumerable<(Key, PushLimit)> Keys(
        char scope,
        IReadOnlyList<PushLimit> limits,
        string name,
        string? group
    ) =>
        limits.Select(
            (limit, rule) => (new Key(scope, rule, name, group), limit)
        );

    private TimeSpan? Take((Key Key, PushLimit Limit)[] asked)
    {
        long now = clock.GetUtcNow().UtcTicks;
        while (_ends.TryPeek(out Key over, out long ended) && ended <= now)
        {
            _ends.Dequeue();
            _windows.Remove(over);
        }
        long wait = 0;
        foreach ((Key key, PushLimit limit) in asked)
        {
            if (
                _windows.TryGetValue(key, out (long Ends, int Count) window)
                && window.Count >= limit.Count
            )
            {
                wait = Math.Max(wait, window.Ends - now);
            }
        }
        if (wait > 0)
        {
            return TimeSpan.FromTicks(wait);
        }
        foreach ((Key key, PushLimit limit) in asked)
        {
            if (_windows.TryGetValue(key, out (long Ends, int Count) window))
            {
                _windows[key] = (window.Ends, window.Count + 1);
            }
            else
            {
                long ends = now + limit.Window.Ticks;
                _windows.Add(key, (ends, 1));
                _ends.Enqueue(key, ends);
            }
        }
        Trim(asked);
        return null;
    }

    // Past the cap the window that ends soonest is forgotten, never one of this push.
    private void Trim((Key Key, PushLimit Limit)[] asked)
    {
        if (_windows.Count > _options.LimiterWindows && !_warned)
        {
            _warned = true;
            LogFull(log, _options.LimiterWindows);
        }
        List<(Key, long)>? kept = null;
        while (
            _windows.Count > _options.LimiterWindows
            && _ends.TryDequeue(out Key key, out long ends)
        )
        {
            if (asked.Any(item => item.Key == key))
            {
                (kept ??= []).Add((key, ends));
            }
            else
            {
                _windows.Remove(key);
            }
        }
        foreach ((Key key, long ends) in kept ?? [])
        {
            _ends.Enqueue(key, ends);
        }
    }

    private readonly record struct Key(
        char Scope,
        int Rule,
        string Name,
        string? Group
    );
}
