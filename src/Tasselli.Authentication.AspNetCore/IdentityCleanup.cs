using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>Registers the background cleanup of expired identity rows.</summary>
public static class IdentityCleanupRegistration
{
    /// <summary>
    /// Deletes expired login continuations, one-time intents, provider login
    /// intents and action limits in the background, from the stores the host
    /// registered. A one-time intent goes after its retention, one day by
    /// default, the others once they expired. Several instances can run it at
    /// once. A host that does not call it schedules the PurgeAsync methods
    /// itself.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Sets the pace and the retention.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddTasselliIdentityCleanup(
        this IServiceCollection services,
        Action<IdentityCleanupOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<IdentityCleanupOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid identity cleanup configuration."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IdentityCleanupWork>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, IdentityCleaner>()
        );
        return services;
    }
}

internal sealed class IdentityCleaner(
    IdentityCleanupWork work,
    IOptions<IdentityCleanupOptions> options,
    TimeProvider clock
) : BackgroundService
{
    public override Task StartAsync(CancellationToken cancellationToken) =>
        work.HasStore
            ? base.StartAsync(cancellationToken)
            : throw new InvalidOperationException(
                "AddTasselliIdentityCleanup needs a store to clean, for example AddTasselliLoginContinuationStore or AddTasselliOneTimeIntentStore."
            );

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        TimeSpan interval = options.Value.Interval;
        try
        {
            while (true)
            {
                var offset = TimeSpan.FromMilliseconds(
                    RandomNumberGenerator.GetInt32(
                        (int)(interval.TotalMilliseconds / 4) + 1
                    )
                );
                await Task.Delay(interval + offset, clock, stoppingToken)
                    .ConfigureAwait(false);
                // A store that fails is counted and logged there.
                await work.CleanOnceAsync(stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested)
        {
            // Normal host shutdown.
        }
    }
}
