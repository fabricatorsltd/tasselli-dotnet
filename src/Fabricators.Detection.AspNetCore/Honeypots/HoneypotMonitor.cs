using System.Collections.Immutable;
using System.Text;
using System.Threading.Channels;
using Fabricators.Application.Security.ActionLimits;
using Fabricators.Application.Security.Detection;
using Fabricators.Application.Security.Passwords;
using Fabricators.Authentication;
using Fabricators.Detection.Drill;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Fabricators.Detection.AspNetCore.Honeypots;

// Counts honeypot hits in memory (no I/O on the request thread), flags a
// source that reaches the threshold within the window, and hands the budget
// spending of a flagged source to a background loop.
internal sealed class HoneypotMonitor : IDisposable
{
    private const int QueueCapacity = 1_024;
    private const int MaxDetailBytes = 400;

    private readonly HoneypotOptions _options;
    private readonly TimeProvider _time;
    private readonly ISecuritySignalWriter _signals;
    private readonly IServiceScopeFactory? _scopes;
    private readonly ILogger _logger;
    private readonly HashSet<string> _ignored;

    private readonly object _gate = new();
    private readonly Dictionary<string, LinkedListNode<Source>> _byKey = new(
        StringComparer.Ordinal
    );
    private readonly LinkedList<Source> _lru = new();
    private readonly Source _global;

    private readonly Channel<string> _jobs = Channel.CreateBounded<string>(
        new BoundedChannelOptions(QueueCapacity)
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = true,
        }
    );
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _budgetLoop;
    private readonly Task _summaryLoop;

    private long _dropped;
    private long _lastDropWarning = long.MinValue;
    private volatile bool _stopping;
    private long _summaryHits;
    private long _summaryFlagged;

    public HoneypotMonitor(
        HoneypotOptions options,
        TimeProvider time,
        ISecuritySignalWriter signals,
        IServiceScopeFactory? scopes,
        ILogger logger
    )
    {
        _options = options;
        _time = time;
        _signals = signals;
        _scopes = scopes;
        _logger = logger;
        _ignored = new HashSet<string>(
            options.IgnoredSources.IsDefault ? [] : options.IgnoredSources,
            StringComparer.Ordinal
        );
        _global = new Source(options.Threshold);
        // The loops never inherit the ambient drill run of whatever call
        // created the monitor.
        using (ExecutionContext.SuppressFlow())
        {
            _budgetLoop = Task.Run(() => RunBudgetsAsync(_stop.Token));
            _summaryLoop = Task.Run(() => RunSummaryAsync(_stop.Token));
        }
    }

    // Whether source partitions are trusted, so hits count per source and
    // may spend budgets.
    public bool Trusted => _options.TrustedClientAddress;

    // The sources currently tracked, for tests.
    internal int TrackedSources
    {
        get
        {
            lock (_gate)
            {
                return _byKey.Count;
            }
        }
    }

    // Budget jobs refused because the queue was full, for tests.
    internal long DroppedJobs => Interlocked.Read(ref _dropped);

    // Records one hit. partition is null for the global aggregate; an
    // anonymous partition is treated the same way.
    public void Record(string path, string? partition)
    {
        if (partition is "anonymous")
        {
            partition = null;
        }
        if (partition is not null && _ignored.Contains(partition))
        {
            return;
        }
        DetectionTelemetry.HoneypotHits.Add(1);
        DateTimeOffset now = _time.GetUtcNow();
        bool signal;
        bool dropped = false;
        // A drill hit never feeds the hourly global summary: that alert
        // belongs to no run, so cleanup could not remove it.
        bool drill = DrillRunScope.Current is not null;
        lock (_gate)
        {
            if (!drill)
            {
                _summaryHits++;
            }
            Source source = partition is null ? _global : Touch(partition);
            if (!source.Hit(now.UtcTicks, _options.Window.Ticks))
            {
                return;
            }
            signal = source.SignalDue(
                now.UtcTicks,
                _options.AggregateWindow.Ticks
            );
            if (signal && !drill)
            {
                _summaryFlagged++;
            }
            if (
                partition is not null
                && source.BudgetDue(now.UtcTicks, _options.Window.Ticks)
            )
            {
                // A full queue refuses the job; the source is not stamped, so
                // its next hit tries again.
                if (_jobs.Writer.TryWrite(partition))
                {
                    source.BudgetQueued(now.UtcTicks);
                }
                else
                {
                    dropped = true;
                }
            }
        }
        if (dropped)
        {
            Interlocked.Increment(ref _dropped);
            // One Warning per Window; none while shutting down.
            long last = Interlocked.Read(ref _lastDropWarning);
            if (
                !_stopping
                && (
                    last == long.MinValue
                    || now.UtcTicks - last >= _options.Window.Ticks
                )
                && Interlocked.CompareExchange(
                    ref _lastDropWarning,
                    now.UtcTicks,
                    last
                ) == last
            )
            {
                _logger.LogWarning(
                    "A honeypot budget job was dropped because the queue is full; further drops in this window are only counted."
                );
            }
        }
        if (signal)
        {
            Write(
                SecurityRules.HoneypotHits,
                now,
                partition,
                $"path={path} hits={_options.Threshold} window={(long)_options.Window.TotalSeconds}s"
            );
        }
    }

    public void Dispose()
    {
        _stopping = true;
        _stop.Cancel();
        _jobs.Writer.TryComplete();
        try
        {
            Task.WaitAll([_budgetLoop, _summaryLoop], TimeSpan.FromSeconds(5));
        }
        catch (AggregateException)
        {
            // Both loops swallow their own failures; cancellation is expected.
        }
        _stop.Dispose();
    }

    private Source Touch(string partition)
    {
        if (_byKey.TryGetValue(partition, out LinkedListNode<Source>? node))
        {
            _lru.Remove(node);
            _lru.AddFirst(node);
            return node.Value;
        }
        var source = new Source(_options.Threshold) { Key = partition };
        node = _lru.AddFirst(source);
        _byKey[partition] = node;
        while (_byKey.Count > _options.MaxTrackedSources)
        {
            LinkedListNode<Source> oldest = _lru.Last!;
            _lru.RemoveLast();
            _byKey.Remove(oldest.Value.Key!);
        }
        return source;
    }

    private void Write(
        string rule,
        DateTimeOffset now,
        string? partition,
        string detail
    )
    {
        while (Encoding.UTF8.GetByteCount(detail) > MaxDetailBytes)
        {
            // Drop a whole character: both halves of a surrogate pair.
            detail = detail[..^(char.IsLowSurrogate(detail[^1]) ? 2 : 1)];
        }
        _signals.TryWrite(
            new SecuritySignal(Guid.NewGuid(), rule, SecuritySeverity.Low, now)
            {
                SourcePartition = partition,
                Detail = detail,
            }
        );
    }

    private async Task RunBudgetsAsync(CancellationToken stopping)
    {
        try
        {
            await foreach (
                string partition in _jobs.Reader.ReadAllAsync(stopping)
            )
            {
                try
                {
                    await SpendAsync(partition, stopping);
                }
                catch (OperationCanceledException)
                    when (stopping.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception exception)
                {
                    _logger.LogWarning(
                        exception,
                        "A honeypot budget acquisition failed."
                    );
                }
            }
        }
        catch (OperationCanceledException)
            when (stopping.IsCancellationRequested)
        {
            // Shutting down.
        }
    }

    private async Task SpendAsync(string partition, CancellationToken stopping)
    {
        if (_scopes is null)
        {
            return;
        }
        await using AsyncServiceScope scope = _scopes.CreateAsyncScope();
        LoginNetworkKeys? keys =
            scope.ServiceProvider.GetService<LoginNetworkKeys>();
        IAuthenticationAttemptLimiter? limiter =
            scope.ServiceProvider.GetService<IAuthenticationAttemptLimiter>();
        ImmutableArray<ActionLimitKey> list = keys?.For(partition) ?? [];
        if (limiter is null || list.IsDefaultOrEmpty)
        {
            return;
        }
        // A full key answers with a retry-after error; the source is already
        // limited, so the result is not used.
        await limiter.TryAcquireAsync(list, _time.GetUtcNow(), stopping);
    }

    private async Task RunSummaryAsync(CancellationToken stopping)
    {
        using var timer = new PeriodicTimer(_options.AggregateWindow, _time);
        try
        {
            while (await timer.WaitForNextTickAsync(stopping))
            {
                long hits;
                long flagged;
                lock (_gate)
                {
                    hits = _summaryHits;
                    flagged = _summaryFlagged;
                    _summaryHits = 0;
                    _summaryFlagged = 0;
                }
                if (hits > 0)
                {
                    Write(
                        SecurityRules.HoneypotSummary,
                        _time.GetUtcNow(),
                        null,
                        $"hits={hits} flagged={flagged} window={(long)_options.AggregateWindow.TotalSeconds}s"
                    );
                }
            }
        }
        catch (OperationCanceledException)
            when (stopping.IsCancellationRequested)
        {
            // Shutting down.
        }
    }

    // The last Threshold hit instants of one source, plus when it last queued
    // a budget job and last emitted honeypot.hits.
    private sealed class Source(int threshold)
    {
        private readonly long[] _hits = new long[threshold];
        private int _count;
        private int _next;
        private long? _budgetAt;
        private long? _signalAt;

        public string? Key { get; init; }

        // True when this hit is the Threshold-th within window ticks.
        public bool Hit(long now, long window)
        {
            _hits[_next] = now;
            _next = (_next + 1) % _hits.Length;
            if (_count < _hits.Length)
            {
                _count++;
            }
            // _next now points at the oldest of the retained hits.
            return _count == _hits.Length && now - _hits[_next] <= window;
        }

        public bool SignalDue(long now, long window)
        {
            if (_signalAt is { } at && now - at < window)
            {
                return false;
            }
            _signalAt = now;
            return true;
        }

        public bool BudgetDue(long now, long window) =>
            _budgetAt is not { } at || now - at >= window;

        public void BudgetQueued(long now) => _budgetAt = now;
    }
}
