using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.AspNetCore;

// Hands the queued wake-ups over, a few at a time. Whatever the waker of the
// host does ends here: no begin waits for it, and none of it stops the others.
internal sealed partial class ApprovalWakeService(
    ApprovalWakeQueue queue,
    IServiceScopeFactory scopes,
    TimeProvider clock,
    ILogger<ApprovalWakeService> logger
) : BackgroundService
{
    private const int Parallel = 4;

    // Less than this is not enough to unlock a phone and answer.
    private static readonly TimeSpan Shortest = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan Pause = TimeSpan.FromSeconds(1);

    protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
        Task.WhenAll(
            Enumerable.Range(0, Parallel).Select(_ => WorkAsync(stoppingToken))
        );

    private async Task WorkAsync(CancellationToken stopping)
    {
        try
        {
            await foreach (ApprovalWake wake in queue.ReadAllAsync(stopping))
            {
                DeviceKeyApprovalTelemetry.Woken(
                    await WakeAsync(wake, stopping)
                );
            }
        }
#pragma warning disable CA1031 // Whatever a stopped call throws, a driver's own error too.
        catch (Exception) when (stopping.IsCancellationRequested)
#pragma warning restore CA1031
        {
            // Normal host shutdown.
        }
    }

    private async Task<string> WakeAsync(
        ApprovalWake wake,
        CancellationToken stopping
    )
    {
        for (int attempt = 1; ; attempt++)
        {
            var left = TimeSpan.FromSeconds(
                Math.Floor((wake.ExpiresAt - clock.GetUtcNow()).TotalSeconds)
            );
            if (left < Shortest)
            {
                return DeviceKeyApprovalTelemetry.Expired;
            }
            switch (await AskAsync(wake, left, stopping))
            {
                case WakeOutcome.Sent:
                    return DeviceKeyApprovalTelemetry.Sent;
                case WakeOutcome.Asleep:
                    return DeviceKeyApprovalTelemetry.Asleep;
                case WakeOutcome.Limited:
                    return DeviceKeyApprovalTelemetry.Limited;
                case WakeOutcome.Forget:
                    await ForgetAsync(wake, stopping);
                    return DeviceKeyApprovalTelemetry.Forgotten;
                case null:
                    return DeviceKeyApprovalTelemetry.Withdrawn;
                default:
                    if (attempt == 2)
                    {
                        return DeviceKeyApprovalTelemetry.Failed;
                    }
                    await Task.Delay(Pause, clock, stopping);
                    break;
            }
        }
    }

    // On the pool and never awaited past the timeout, since a waker may block
    // or ignore its token. Its scope lasts as long as it does.
    private async Task<WakeOutcome?> AskAsync(
        ApprovalWake wake,
        TimeSpan left,
        CancellationToken stopping
    )
    {
        var stop = new CancellationTokenSource();
        CancellationToken stopped = stop.Token;
        Task<WakeOutcome?> asked = Task.Run(
            () => RunAsync(wake, left, stopped),
            CancellationToken.None
        );
        try
        {
            return await asked.WaitAsync(Timeout, clock, stopping);
        }
        catch (Exception) when (stopping.IsCancellationRequested)
        {
            throw;
        }
#pragma warning disable CA1031 // A waker that fails is a failed wake-up.
        catch (Exception error)
#pragma warning restore CA1031
        {
            // The message could name the handle; the type and status cannot.
            LogFailed(
                logger,
                error.GetType().FullName,
                (error as HttpRequestException)?.StatusCode
            );
            return WakeOutcome.Failed;
        }
        finally
        {
            _ = EndAsync(asked, stop);
        }
    }

    // The waker of the host or, without one, the relay. Null when the handle
    // was taken away or the person paused the wake-ups since it was queued.
    private async Task<WakeOutcome?> RunAsync(
        ApprovalWake wake,
        TimeSpan left,
        CancellationToken stopped
    )
    {
        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        IServiceProvider services = scope.ServiceProvider;
        AuthenticationAccount? account = await services
            .GetRequiredService<IStrongAuthenticationStore>()
            .ReadAsync(wake.Subject, stopped);
        if (
            account is null
            || account.PushPausedUntil > clock.GetUtcNow()
            || !account.DeviceKeys.Any(key => key.PushHandle == wake.Handle)
        )
        {
            return null;
        }
        IApprovalWaker waker = services.GetService<IApprovalWaker>()
            ?? services.GetRequiredService<RelayApprovalWaker>();
        return await waker.WakeAsync(wake.Handle, left, stopped);
    }

    private async Task ForgetAsync(
        ApprovalWake wake,
        CancellationToken stopping
    )
    {
        try
        {
            await using AsyncServiceScope scope = scopes.CreateAsyncScope();
            await scope
                .ServiceProvider.GetRequiredService<StrongAuthenticationService>()
                .ForgetPushHandleAsync(wake.Subject, wake.Handle, stopping);
        }
#pragma warning disable CA1031 // The next wake-up forgets it.
        catch (Exception error) when (!stopping.IsCancellationRequested)
#pragma warning restore CA1031
        {
            LogKept(logger, error.GetType().FullName);
        }
    }

    // What a waker nobody waits for any more throws or blocks ends here.
    private static async Task EndAsync(Task asked, CancellationTokenSource stop)
    {
        if (!asked.IsCompleted)
        {
            await stop.CancelAsync()
                .ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
        await asked.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        stop.Dispose();
    }

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "The wake-up of a phone for a device key approval failed with {ErrorType}, HTTP status {Status}. The approval still works with its QR code."
    )]
    private static partial void LogFailed(
        ILogger logger,
        string? errorType,
        HttpStatusCode? status
    );

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "A push handle that wakes nobody was not removed ({ErrorType}); the next wake-up tries again."
    )]
    private static partial void LogKept(ILogger logger, string? errorType);
}
