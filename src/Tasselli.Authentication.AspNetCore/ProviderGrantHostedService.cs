using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Tasselli.Authentication.AspNetCore;

// Drives the provider grant pruner (RFC 0009) on a five-second tick that runs
// a pass every five minutes or after a revocation was queued (see
// ProviderGrantHostedWork). Registered by AddTasselliIdentity and started only
// when AddTasselliProviderGrantStore registered the store: a host without it
// has no timer. StopAsync cancels a running pass and waits for it.
internal sealed class ProviderGrantHostedService(IServiceProvider services)
    : IHostedService,
        IDisposable
{
    private readonly CancellationTokenSource _stopping = new();
    private readonly Lock _gate = new();
    private ProviderGrantHostedWork? _work;
    private ITimer? _timer;
    private Task _tick = Task.CompletedTask;
    private bool _stopped;
    private bool _disposed;

    public Task StartAsync(CancellationToken cancellationToken)
    {
        if (
            services.GetService<IProviderGrantHostedStore>() is not { } store
            || services.GetService<ProviderGrantWake>() is not { } wake
        )
        {
            return Task.CompletedTask;
        }
        ILogger? logger = services
            .GetService<ILoggerFactory>()
            ?.CreateLogger("Tasselli.Authentication.ProviderGrants");
        TimeProvider time = services.GetService<TimeProvider>()
            ?? TimeProvider.System;
        _work = new ProviderGrantHostedWork(
            store,
            services.GetRequiredService<IServiceScopeFactory>(),
            wake,
            time,
            logger is null
                ? null
                : (operation, error) =>
                    ProviderGrantHostedLog.Failed(
                        logger,
                        operation,
                        error.GetType().Name
                    )
        );
        _timer = time.CreateTimer(
            _ => Tick(),
            null,
            TimeSpan.Zero,
            ProviderGrantHostedWork.TickInterval
        );
        return Task.CompletedTask;
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        Task tick;
        lock (_gate)
        {
            if (_stopped)
            {
                return;
            }
            _stopped = true;
            _timer?.Dispose();
            _timer = null;
            tick = _tick;
        }
        await _stopping.CancelAsync();
        try
        {
            await tick.WaitAsync(cancellationToken);
        }
        catch (OperationCanceledException) { }
    }

    public void Dispose()
    {
        Task tick;
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            _stopped = true;
            _timer?.Dispose();
            _timer = null;
            tick = _tick;
        }
        _stopping.Cancel();
        _ = tick.ContinueWith(
            _ => _stopping.Dispose(),
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default
        );
    }

    // One pass at a time: a tick that finds the last one running is skipped.
    private void Tick()
    {
        lock (_gate)
        {
            if (_stopped || !_tick.IsCompleted)
            {
                return;
            }
            _tick = TickAsync(_stopping.Token);
        }
    }

    private async Task TickAsync(CancellationToken cancellationToken)
    {
        try
        {
            await Task.Yield();
            await _work!.TickAsync(cancellationToken);
        }
#pragma warning disable CA1031 // A tick never ends the process; the work reports its own failures.
        catch (Exception)
#pragma warning restore CA1031
        { }
    }
}

internal static partial class ProviderGrantHostedLog
{
    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The provider grant pruner failed at {Operation} ({ErrorType}); it is tried again at the next pass."
    )]
    internal static partial void Failed(
        ILogger logger,
        string operation,
        string errorType
    );
}
