using System.Collections.Concurrent;
using System.Diagnostics.Metrics;

namespace Tasselli.Recovery;

// What outlives a run of the health check: the reads in progress and the last
// instants each backup reported, for the gauges. The ages are computed when a
// reader asks, so they also grow while no check runs or the source fails.
internal sealed class BackupMonitor : IDisposable
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(5);

    private readonly Lock _gate = new();
    private readonly Dictionary<string, Read> _reads = [];
    private readonly ConcurrentDictionary<
        string,
        (DateTimeOffset? Success, DateTimeOffset? RestoreTest)
    > _last = new();

    public TimeProvider Clock { get; }

    // Its own meter, not a static one: the gauges end with the container.
    internal Meter Meter { get; } = new("Tasselli.Recovery");

    public BackupMonitor(TimeProvider clock)
    {
        Clock = clock;
        Meter.CreateObservableGauge(
            "tasselli.backup.age",
            () => Ages(last => last.Success),
            "s",
            "Time since the last successful backup that the health check read."
        );
        Meter.CreateObservableGauge(
            "tasselli.backup.restore_test_age",
            () => Ages(last => last.RestoreTest),
            "s",
            "Time since the last restore test that the health check read."
        );
    }

    public void Dispose() => Meter.Dispose();

    // Checks share the read in progress of a name, so a source that hangs holds
    // one call and not one more per probe. Throws TimeoutException once the
    // time of that call is over.
    public async Task<BackupStatus?> ReadAsync(
        IBackupStatusSource source,
        string name,
        CancellationToken cancellationToken
    )
    {
        Read read = Start(source, name);
        using var wait = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken,
            read.Deadline
        );
        try
        {
            return await read.Status.WaitAsync(wait.Token);
        }
        catch (Exception)
            when (read.Deadline.IsCancellationRequested
                && !cancellationToken.IsCancellationRequested
            )
        {
            throw new TimeoutException();
        }
    }

    public void Note(string name, BackupStatus? status) =>
        _last[name] = (status?.LastSuccess, status?.LastRestoreTest);

    // An instant that is missing or in the future gives no age: 0 would look
    // like a backup that has just ended.
    private IEnumerable<Measurement<double>> Ages(
        Func<
            (DateTimeOffset? Success, DateTimeOffset? RestoreTest),
            DateTimeOffset?
        > instant
    )
    {
        DateTimeOffset now = Clock.GetUtcNow();
        foreach (
            (
                string name,
                (DateTimeOffset? Success, DateTimeOffset? RestoreTest) last
            ) in _last
        )
        {
            if (instant(last) is { } at && at <= now)
            {
                yield return new(
                    (now - at).TotalSeconds,
                    new KeyValuePair<string, object?>(
                        "tasselli.backup.name",
                        name
                    )
                );
            }
        }
    }

    private Read Start(IBackupStatusSource source, string name)
    {
        lock (_gate)
        {
            if (
                _reads.TryGetValue(name, out Read? running)
                && !running.Status.IsCompleted
            )
            {
                return running;
            }
            var budget = new CancellationTokenSource(Limit, Clock);
            CancellationToken deadline = budget.Token;
            return _reads[name] = new(
                CallAsync(source, name, budget),
                deadline
            );
        }
    }

    // On the pool: a source can block before it returns its task.
    private static async Task<BackupStatus?> CallAsync(
        IBackupStatusSource source,
        string name,
        CancellationTokenSource budget
    )
    {
        using (budget)
        {
            CancellationToken deadline = budget.Token;
            return await Task.Run(() =>
                source.ReadAsync(name, deadline).AsTask()
            );
        }
    }

    private sealed record Read(
        Task<BackupStatus?> Status,
        CancellationToken Deadline
    );
}
