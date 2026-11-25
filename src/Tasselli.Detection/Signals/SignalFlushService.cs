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
// fill and then refuse, which TryWrite counts. A batch that fails for any
// other reason three times in a row is written one signal at a time and the
// signal that still fails is dropped (counted, reason poison), so one
// unwritable signal cannot hold the rest back. A graceful stop drains what is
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

    private const int PoisonAfter = 3;

    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly List<SecuritySignal> _held = [];
    private int _poisonFailures;
    private int _poisonPasses;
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

    public override void Dispose()
    {
        _gate.Dispose();
        base.Dispose();
    }

    /// <summary>Flushes one batch; returns the signals written. The loop calls it; tests call it directly.</summary>
    internal async Task<int> FlushOnceAsync(
        CancellationToken cancellationToken = default
    )
    {
        // The stop drain and the loop never flush the held batch at once.
        await _gate.WaitAsync(cancellationToken);
        try
        {
            // Topped up, so a stuck signal at the end of the held batch is
            // followed by newer ones that can show it alone is unwritable.
            writer.Drain(_held, SecuritySignalWriter.FlushThreshold);
            if (_held.Count == 0)
            {
                return 0;
            }
            try
            {
                await store.WriteAsync(_held, cancellationToken);
            }
            catch (Exception error)
                when (IsPoison(error) && ++_poisonFailures >= PoisonAfter)
            {
                logger.LogError(
                    "A signal batch failed {Count} times with {ErrorType}; writing it one by one.",
                    _poisonFailures,
                    error.GetType().Name
                );
                return await WriteSeparatelyAsync(cancellationToken);
            }
            _poisonFailures = 0;
            int written = _held.Count;
            _held.Clear();
            return written;
        }
        finally
        {
            _gate.Release();
        }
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
                await CloseWindowsAsync(stoppingToken);
            }
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested)
        {
            // Normal host shutdown.
        }
    }

    // Closing windows has its own failure handling: a database that cannot
    // close them must not slow the flush down.
    private async Task CloseWindowsAsync(CancellationToken stoppingToken)
    {
        if (clock.GetUtcNow() < _nextWindows)
        {
            return;
        }
        _nextWindows = clock.GetUtcNow() + WindowInterval;
        try
        {
            await store.CloseWindowsAsync(stoppingToken);
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !stoppingToken.IsCancellationRequested
            )
        {
            logger.LogError(
                "Closing alert windows failed with {ErrorType}.",
                error.GetType().Name
            );
        }
    }

    // Only an error that names the signal itself counts as poison: a field
    // the codec refuses, malformed text, a seal that fails. Every other
    // error (a pool timeout, a concurrency conflict, a driver fault) is
    // treated as the database's trouble and never costs a signal.
    private static bool IsPoison(Exception error) =>
        error
            is ArgumentException
                or FormatException
                or System.Security.Cryptography.CryptographicException;

    // Writes the held signals one at a time. A signal that fails as poison
    // becomes a suspect; once any later signal is written, which shows the
    // database works, every pending suspect is dropped and counted. A
    // non-poison error puts the suspects and the rest back and rethrows.
    // Suspects with nothing written after them are put back; when a whole
    // pass writes nothing and every signal failed as poison, three such
    // passes in a row drop them, so a batch of only poison cannot block the
    // flush for ever.
    private async Task<int> WriteSeparatelyAsync(
        CancellationToken cancellationToken
    )
    {
        SecuritySignal[] batch = [.. _held];
        _held.Clear();
        int written = 0;
        List<int> suspects = [];
        for (int i = 0; i < batch.Length; i++)
        {
            try
            {
                await store.WriteAsync([batch[i]], cancellationToken);
            }
            catch (Exception error) when (IsPoison(error))
            {
                suspects.Add(i);
                continue;
            }
            catch
            {
                _held.AddRange(
                    batch.Where(
                        (_, index) => index >= i || suspects.Contains(index)
                    )
                );
                throw;
            }
            written++;
            Drop(suspects.Count);
            suspects.Clear();
        }
        if (suspects.Count == 0)
        {
            _poisonFailures = 0;
            _poisonPasses = 0;
            return written;
        }
        if (written > 0)
        {
            _poisonPasses = 0;
        }
        else if (++_poisonPasses >= PoisonAfter)
        {
            Drop(suspects.Count);
            _poisonFailures = 0;
            _poisonPasses = 0;
            return 0;
        }
        _held.AddRange(suspects.Select(index => batch[index]));
        return written;
    }

    private void Drop(int count)
    {
        if (count == 0)
        {
            return;
        }
        DetectionTelemetry.SignalsDropped.Add(
            count,
            new KeyValuePair<string, object?>("reason", "poison")
        );
        logger.LogError(
            "{Count} security signals were dropped as unwritable.",
            count
        );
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
