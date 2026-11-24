using Fabricators.Application.Security.Detection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Fabricators.Detection.Signals;

// The database side of the signal path, implemented over the detection
// context by Fabricators.Detection.EntityFrameworkCore.
internal interface ISignalStore
{
    // Seals and stores the batch with its admission in one transaction.
    // Throws when the database refuses it; the caller keeps the batch and
    // tries again.
    Task WriteAsync(
        IReadOnlyList<SecuritySignal> batch,
        CancellationToken cancellationToken
    );

    // Creates the update alerts of closed windows; returns how many.
    Task<int> CloseWindowsAsync(CancellationToken cancellationToken);
}

// Flushes the signal queues every FlushInterval or at 500 queued signals
// (design 7.2), highest severity first, and closes alert windows. A batch the
// database refuses is kept and retried, never dropped; the queues behind it
// fill and then refuse, which TryWrite counts. A graceful stop drains what is
// queued within a short budget; a crash loses what has not been flushed.
internal sealed class SignalFlushService(
    SecuritySignalWriter writer,
    ISignalStore store,
    IOptions<DetectionOptions> options,
    TimeProvider clock,
    IEnumerable<ISecurityAlertSink> sinks,
    ILogger<SignalFlushService> logger
) : BackgroundService
{
    private static readonly TimeSpan WindowInterval = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan StopBudget = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan MaxBackoff = TimeSpan.FromSeconds(30);

    private readonly List<SecuritySignal> _held = [];
    private DateTimeOffset _nextWindows = DateTimeOffset.MinValue;

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken);
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        budget.CancelAfter(StopBudget);
        try
        {
            while (await FlushOnceAsync(budget.Token) > 0) { }
        }
        catch (Exception error)
        {
            logger.LogError(
                "Queued security signals were lost at shutdown ({ErrorType}).",
                error.GetType().Name
            );
        }
    }

    /// <summary>Flushes one batch; returns the signals written. The loop calls it; tests call it directly.</summary>
    internal async Task<int> FlushOnceAsync(
        CancellationToken cancellationToken = default
    )
    {
        if (_held.Count == 0)
        {
            writer.Drain(_held, SecuritySignalWriter.FlushThreshold);
        }
        if (_held.Count == 0)
        {
            return 0;
        }
        await store.WriteAsync(_held, cancellationToken);
        int written = _held.Count;
        _held.Clear();
        return written;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!sinks.Any())
        {
            logger.LogWarning(
                "No security alert sink is registered; alerts are stored but never delivered."
            );
        }
        int failures = 0;
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                await WaitAsync(stoppingToken);
                try
                {
                    while (
                        await FlushOnceAsync(stoppingToken)
                        >= SecuritySignalWriter.FlushThreshold
                    ) { }
                    if (clock.GetUtcNow() >= _nextWindows)
                    {
                        await store.CloseWindowsAsync(stoppingToken);
                        _nextWindows = clock.GetUtcNow() + WindowInterval;
                    }
                    failures = 0;
                }
                catch (Exception error)
                    when (error is not OperationCanceledException
                        || !stoppingToken.IsCancellationRequested
                    )
                {
                    failures++;
                    logger.LogError(
                        "Signal flush failed with {ErrorType}; retrying.",
                        error.GetType().Name
                    );
                    var delay = TimeSpan.FromSeconds(
                        Math.Min(MaxBackoff.TotalSeconds, failures)
                    );
                    await Task.Delay(delay, clock, stoppingToken);
                }
            }
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested)
        {
            // Normal host shutdown.
        }
    }

    // Returns at the flush interval, or at once when 500 are queued.
    private async Task WaitAsync(CancellationToken stoppingToken)
    {
        if (writer.Pending < SecuritySignalWriter.FlushThreshold)
        {
            using var timeout = new CancellationTokenSource(
                options.Value.FlushInterval,
                clock
            );
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(
                stoppingToken,
                timeout.Token
            );
            try
            {
                await writer.Wake.WaitToReadAsync(linked.Token);
            }
            catch (OperationCanceledException)
                when (!stoppingToken.IsCancellationRequested) { }
        }
        while (writer.Wake.TryRead(out _)) { }
    }
}
