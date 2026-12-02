using Microsoft.Extensions.Logging;

namespace Tasselli.Tenancy;

/// <summary>Timing of TenantDatabasePasses.</summary>
public sealed class TenantDatabasePassesOptions
{
    /// <summary>Databases passed at the same time; 1 to 256, default 4.</summary>
    public int Parallelism { get; set; } = 4;

    /// <summary>Interval of a database whose last pass found work, or after a hint; default 1 second.</summary>
    public TimeSpan MinimumInterval { get; set; } = TimeSpan.FromSeconds(1);

    /// <summary>Ceiling of the doubling interval of an idle database; default 30 seconds.</summary>
    public TimeSpan IdleInterval { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>A database whose pass failed is skipped this long; default 30 seconds.</summary>
    public TimeSpan FailureDelay { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>How often the router's database list is read again; default 1 minute.</summary>
    public TimeSpan RefreshInterval { get; set; } = TimeSpan.FromMinutes(1);

    internal void Validate()
    {
        if (
            Parallelism is < 1 or > 256
            || MinimumInterval <= TimeSpan.Zero
            || IdleInterval < MinimumInterval
            || FailureDelay <= TimeSpan.Zero
            || RefreshInterval <= TimeSpan.Zero
        )
        {
            throw new ArgumentException(
                "Invalid tenant database pass options.",
                nameof(TenantDatabasePassesOptions)
            );
        }
    }
}

/// <summary>
/// Runs one pass per database of the router, at most Parallelism at a time.
/// A pass returns whether it found work: a database without work doubles its
/// interval up to IdleInterval, one with work is passed again at once, one
/// whose pass throws is skipped for FailureDelay. Hint resets a database to
/// MinimumInterval and passes it at once. The owner calls RunAsync.
/// </summary>
public sealed class TenantDatabasePasses
{
    private readonly Lock _gate = new();
    private readonly Dictionary<short, Slot> _slots = [];
    private readonly HashSet<Task> _running = [];
    private readonly ITenantDatabaseRouter _router;
    private readonly TenantDatabasePassesOptions _options;
    private readonly Func<
        TenantDatabase,
        CancellationToken,
        ValueTask<bool>
    > _pass;
    private readonly ILogger _logger;
    private readonly TimeProvider _time;
    private int _active;
    private DateTimeOffset _refreshDue = DateTimeOffset.MinValue;
    private DateTimeOffset _refreshed = DateTimeOffset.MinValue;
    private TaskCompletionSource _wake = NewWake();

    /// <summary>Creates the passes; pass answers whether it found work.</summary>
    public TenantDatabasePasses(
        ITenantDatabaseRouter router,
        TenantDatabasePassesOptions options,
        Func<TenantDatabase, CancellationToken, ValueTask<bool>> pass,
        ILogger logger,
        TimeProvider? timeProvider = null
    )
    {
        ArgumentNullException.ThrowIfNull(router);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(pass);
        ArgumentNullException.ThrowIfNull(logger);
        options.Validate();
        _router = router;
        _options = options;
        _pass = pass;
        _logger = logger;
        _time = timeProvider ?? TimeProvider.System;
    }

    /// <summary>
    /// Work was committed on the database with this index: pass it at once.
    /// An index not seen yet makes the next round read the router again.
    /// </summary>
    public void Hint(short index)
    {
        lock (_gate)
        {
            if (_slots.TryGetValue(index, out Slot? slot))
            {
                slot.Interval = _options.MinimumInterval;
                if (slot.Running)
                {
                    slot.Hinted = true;
                }
                else
                {
                    slot.Due = _time.GetUtcNow();
                }
            }
            else
            {
                // Bounded so an unknown index cannot turn into a router read per save.
                _refreshDue = Min(
                    _refreshDue,
                    _refreshed + _options.MinimumInterval
                );
            }
            _wake.TrySetResult();
        }
    }

    /// <summary>Runs passes until cancellationToken is cancelled, then waits for the running ones.</summary>
    public async Task RunAsync(CancellationToken cancellationToken)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                TaskCompletionSource wake;
                lock (_gate)
                {
                    wake = _wake = NewWake();
                }
                await StartDueAsync(cancellationToken);
                TimeSpan wait = NextWait();
                using var delay =
                    CancellationTokenSource.CreateLinkedTokenSource(
                        cancellationToken
                    );
                await Task.WhenAny(
                    wake.Task,
                    Task.Delay(wait, _time, delay.Token)
                );
                await delay.CancelAsync();
            }
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            // Normal host shutdown.
        }
        finally
        {
            Task[] running;
            lock (_gate)
            {
                running = [.. _running];
            }
            await Task.WhenAll(running);
        }
    }

    // One round: read the router when due, then start the due databases up
    // to Parallelism. Returns the started passes (tests await them).
    internal async Task<IReadOnlyList<Task>> StartDueAsync(
        CancellationToken cancellationToken
    )
    {
        DateTimeOffset now = _time.GetUtcNow();
        bool refresh;
        lock (_gate)
        {
            refresh = now >= _refreshDue;
        }
        if (refresh)
        {
            await RefreshAsync(now, cancellationToken);
        }
        var started = new List<Task>();
        lock (_gate)
        {
            now = _time.GetUtcNow();
            _running.RemoveWhere(task => task.IsCompleted);
            foreach (
                Slot slot in _slots
                    .Values.Where(slot => !slot.Running && slot.Due <= now)
                    .OrderBy(slot => slot.Due)
                    .ThenBy(slot => slot.Database.Index)
                    .Take(Math.Max(0, _options.Parallelism - _active))
                    .ToList()
            )
            {
                slot.Running = true;
                _active++;
                var task = Task.Run(
                    () => PassAsync(slot, cancellationToken),
                    CancellationToken.None
                );
                _running.Add(task);
                started.Add(task);
            }
        }
        return started;
    }

    internal void LogHintFailure(Exception error) =>
        _logger.LogWarning(
            "A tenant database work hint failed with {ErrorType}.",
            error.GetType().Name
        );

    private async Task PassAsync(Slot slot, CancellationToken cancellationToken)
    {
        bool found = false;
        bool failed = false;
        try
        {
            found = await _pass(slot.Database, cancellationToken);
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            // Shutdown, not a failure of the database.
        }
        catch (Exception error)
        {
            failed = true;
            // Error types only: messages can carry connection details.
            _logger.LogError(
                "A pass of tenant database {Index} failed with {ErrorType}.",
                slot.Database.Index,
                error.GetType().Name
            );
        }
        lock (_gate)
        {
            DateTimeOffset now = _time.GetUtcNow();
            slot.Running = false;
            _active--;
            if (failed)
            {
                slot.Interval = _options.MinimumInterval;
                slot.Due = now + _options.FailureDelay;
            }
            else if (found || slot.Hinted)
            {
                slot.Interval = _options.MinimumInterval;
                slot.Due = now;
            }
            else
            {
                slot.Interval = Min(slot.Interval * 2, _options.IdleInterval);
                slot.Due = now + slot.Interval;
            }
            slot.Hinted = false;
            _wake.TrySetResult();
        }
    }

    private async Task RefreshAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        var listed = new List<TenantDatabase>();
        string? invalid = null;
        try
        {
            var indexes = new HashSet<short>();
            await foreach (
                TenantDatabase? database in _router.AllAsync(cancellationToken)
            )
            {
                if (database is null || database.Index < 0)
                {
                    invalid = "a null or negative index";
                    break;
                }
                if (!indexes.Add(database.Index))
                {
                    invalid = "a duplicate index";
                    break;
                }
                listed.Add(database);
            }
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error)
        {
            invalid = error.GetType().Name;
        }
        lock (_gate)
        {
            _refreshed = now;
            if (invalid is not null)
            {
                // Keep the previous list: passing an ambiguous index could
                // act on the wrong tenant's database.
                _refreshDue = now + _options.FailureDelay;
                _logger.LogError(
                    "Reading the tenant databases failed with {Reason}; the previous list is kept.",
                    invalid
                );
                return;
            }
            _refreshDue = now + _options.RefreshInterval;
            var keep = listed.Select(database => database.Index).ToHashSet();
            foreach (
                short gone in _slots
                    .Keys.Where(key => !keep.Contains(key))
                    .ToList()
            )
            {
                _slots.Remove(gone);
            }
            foreach (TenantDatabase database in listed)
            {
                if (!_slots.ContainsKey(database.Index))
                {
                    _slots[database.Index] = new Slot(database)
                    {
                        Interval = _options.MinimumInterval,
                        Due = now,
                    };
                }
            }
        }
    }

    private TimeSpan NextWait()
    {
        lock (_gate)
        {
            DateTimeOffset now = _time.GetUtcNow();
            DateTimeOffset next = _refreshDue;
            if (_active < _options.Parallelism)
            {
                foreach (
                    Slot slot in _slots.Values.Where(slot => !slot.Running)
                )
                {
                    next = Min(next, slot.Due);
                }
            }
            TimeSpan wait = next - now;
            return wait <= TimeSpan.Zero ? TimeSpan.Zero
                : wait > _options.RefreshInterval ? _options.RefreshInterval
                : wait;
        }
    }

    private static TaskCompletionSource NewWake() =>
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    private static T Min<T>(T left, T right)
        where T : IComparable<T> => left.CompareTo(right) <= 0 ? left : right;

    private sealed class Slot(TenantDatabase database)
    {
        public TenantDatabase Database { get; } = database;

        public TimeSpan Interval { get; set; }

        public DateTimeOffset Due { get; set; }

        public bool Running { get; set; }

        public bool Hinted { get; set; }
    }
}
