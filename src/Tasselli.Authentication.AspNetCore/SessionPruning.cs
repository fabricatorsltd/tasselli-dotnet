using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>Registers the background session pruning.</summary>
public static class SessionPruningRegistration
{
    /// <summary>
    /// Prunes expired sessions, tokens and strong-authentication challenges in
    /// the background through the registered IInteractiveSessionStore. Several
    /// instances can run it at once. A host that does not call it schedules
    /// PruneSessionsAsync itself.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Sets the pace and size.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddTasselliSessionPruning(
        this IServiceCollection services,
        Action<SessionPruningOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<SessionPruningOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid session pruning configuration."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<SessionPruningWork>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, SessionPruner>()
        );
        return services;
    }
}

internal sealed partial class SessionPruner(
    SessionPruningWork work,
    IServiceProviderIsService services,
    IOptions<SessionPruningOptions> options,
    TimeProvider clock,
    ILogger<SessionPruner> logger
) : BackgroundService
{
    public override Task StartAsync(CancellationToken cancellationToken) =>
        services.IsService(typeof(IInteractiveSessionStore))
            ? base.StartAsync(cancellationToken)
            : throw new InvalidOperationException(
                "AddTasselliSessionPruning needs an IInteractiveSessionStore."
            );

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        TimeSpan interval = options.Value.Interval;
        while (!stoppingToken.IsCancellationRequested)
        {
            var offset = TimeSpan.FromMilliseconds(
                RandomNumberGenerator.GetInt32(
                    (int)(interval.TotalMilliseconds / 4) + 1
                )
            );
            try
            {
                await Task.Delay(interval + offset, clock, stoppingToken)
                    .ConfigureAwait(false);
                await work.PruneOnceAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
                when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception error)
            {
                // The message may carry connection details; log its type only.
                LogFailed(logger, error.GetType().FullName);
            }
        }
    }

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "The session pruning failed with {ErrorType}; the next run tries again."
    )]
    private static partial void LogFailed(ILogger logger, string? errorType);
}
