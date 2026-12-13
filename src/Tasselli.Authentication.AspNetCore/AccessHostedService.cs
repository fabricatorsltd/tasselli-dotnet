using System.Collections.Immutable;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.Detection;
using Tasselli.Authentication.Access;

namespace Tasselli.Authentication.AspNetCore;

// Drives the access hosted work on a one-minute tick: the hourly refusal
// rows, the standing block snapshot, the purge of long-expired runtime
// blocks, the pruning of expired side rows and the purge of remembered
// factors (see AccessHostedWork).
// StartAsync writes only the standing snapshot; the first tick, which runs
// at once on the timer, does the rest, so a slow store does not hold the
// host start. A startup token that is cancelled can still end StartAsync
// with OperationCanceledException. StopAsync cancels a running tick, which
// hands its rows back, and flushes the open hour. The store is the internal
// port that AddTasselliAccessStore registers; a host without it has no
// hosted work, and one with another IAccessPolicyStore logs a warning.
internal sealed class AccessHostedService(IServiceProvider services)
    : IHostedService,
        IDisposable
{
    private readonly CancellationTokenSource _stopping = new();
    private readonly Lock _gate = new();
    private AccessHostedWork? _work;
    private ITimer? _timer;
    private Task _tick = Task.CompletedTask;
    private bool _stopped;
    private bool _disposed;

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        ILogger? logger = services
            .GetService<ILoggerFactory>()
            ?.CreateLogger("Tasselli.Authentication.Access");
        if (services.GetService<IAccessHostedStore>() is not { } store)
        {
            if (
                logger is not null
                && services
                    .GetService<IServiceProviderIsService>()
                    ?.IsService(typeof(IAccessPolicyStore)) == true
            )
            {
                AccessHostedLog.NoHostedStore(logger);
            }
            return;
        }
        TimeProvider time = services.GetService<TimeProvider>()
            ?? TimeProvider.System;
        _work = new AccessHostedWork(
            services.GetRequiredService<AccessRefusals>(),
            store,
            services.GetRequiredService<AccessPolicySnapshot>(),
            () => services.GetService<ISecuritySignalWriter>(),
            time,
            logger is null
                ? null
                : (operation, error) =>
                    AccessHostedLog.Failed(
                        logger,
                        operation,
                        error.GetType().Name
                    ),
            logger is null ? null : faults => ReportFaults(logger, faults),
            services.GetService<AccessAddressWatch>(),
            services.GetService<IRememberedFactorPurge>()
        );
        await _work.StartAsync(cancellationToken);
        _timer = time.CreateTimer(
            _ => Tick(),
            null,
            TimeSpan.Zero,
            AccessHostedWork.TickInterval
        );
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
        if (_work is null)
        {
            return;
        }
        try
        {
            await tick.WaitAsync(cancellationToken);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        await _work.StopAsync(cancellationToken);
    }

    // The work is disposed only once no tick can still use it.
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
        if (_work is { } work)
        {
            _ = tick.ContinueWith(
                _ => work.Dispose(),
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default
            );
        }
        _ = tick.ContinueWith(
            _ => _stopping.Dispose(),
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default
        );
    }

    // One tick at a time: a tick that finds the last one running is
    // skipped, as the work would skip it.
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
#pragma warning disable CA1031 // A tick never ends the process; the work counts its own failures.
        catch (Exception)
#pragma warning restore CA1031
        { }
    }

    private static void ReportFaults(
        ILogger logger,
        ImmutableArray<(string TenantId, string RuleId)> faults
    )
    {
        foreach ((string tenantId, string ruleId) in faults)
        {
            AccessHostedLog.Unreferable(logger, tenantId, ruleId);
        }
    }
}

internal static partial class AccessHostedLog
{
    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The access hosted work failed at {Operation} ({ErrorType}); it is tried again at the next tick."
    )]
    internal static partial void Failed(
        ILogger logger,
        string operation,
        string errorType
    );

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "An IAccessPolicyStore is registered without the hosted store of AddTasselliAccessStore, so no hourly refusal rows, standing block snapshots or expired block purges are written."
    )]
    internal static partial void NoHostedStore(ILogger logger);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "A remembered factor write failed at {Operation} ({ErrorType}); the login went on without it."
    )]
    internal static partial void RememberedWriteFailed(
        ILogger logger,
        string operation,
        string errorType
    );

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Rule {RuleId} of tenant {TenantId} names a host zone that is gone or not marked TenantReferable, so the tenant answers 503 Authentication.AccessPolicyUnavailable until the rule or the zone is fixed."
    )]
    internal static partial void Unreferable(
        ILogger logger,
        string tenantId,
        string ruleId
    );
}
