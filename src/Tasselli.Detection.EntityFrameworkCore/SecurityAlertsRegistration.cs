using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Detection.Crypto;
using Tasselli.Detection.Drill;
using Tasselli.Detection.Signals;

namespace Tasselli.Detection.EntityFrameworkCore;

/// <summary>Registers signals and alerts.</summary>
public static class SecurityAlertsRegistration
{
    /// <summary>
    /// Registers ISecuritySignalWriter, ISecuritySignalEraser, admission, the
    /// alert dispatcher, the default ISecurityAlertRouter and the retention
    /// purge over TContext, which maps AddTasselliSecurityAlertTables.
    /// Requires the detection key and an IDbContextFactory of TContext;
    /// sinks are added through sinks. The options are checked here and on
    /// start: the key, the bucket size, and a MaxDeliveryAge of at least
    /// BucketSize. Caps for source, placement and decoy count per severity, so
    /// one source can raise up to five times MaxAlertsPerSourcePerHour across
    /// the severities; caps are exact per node and soft across nodes. The
    /// ISecurityAlertRouter runs inside the flush transaction and must do no
    /// I/O and not block. The host must set HostOptions.ShutdownTimeout to at
    /// least 90 seconds: the sink timeout (up to 60 seconds) plus 30 seconds for
    /// the delivery marks.
    /// </summary>
    public static IServiceCollection AddTasselliSecurityAlerts<TContext>(
        this IServiceCollection services,
        Action<DetectionOptions> configure,
        Action<SecurityAlertsBuilder>? sinks = null
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        var probe = new DetectionOptions();
        configure(probe);
        if (DetectionOptionsRules.Check(probe) is { } problem)
        {
            throw new InvalidOperationException(
                problem == DetectionErrors.KeyMissing
                    ? problem
                    : "Invalid detection options: " + problem
            );
        }
        var state = DetectionRegistrationState.For(services);
        if (
            state.DetectionContext is { } existing
            && existing != typeof(TContext)
        )
        {
            throw new InvalidOperationException(
                "Security alerts are already registered over another context."
            );
        }
        state.DetectionContext = typeof(TContext);
        services
            .AddOptions<DetectionOptions>()
            .Configure(configure)
            .Validate(
                options => DetectionOptionsRules.Check(options) is null,
                "Invalid detection options."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IDetectionCrypto>(provider =>
        {
            DetectionOptions settings = provider
                .GetRequiredService<IOptions<DetectionOptions>>()
                .Value;
            return new DetectionCrypto(settings.Key, settings.BucketSize);
        });
        services.TryAddSingleton<ISignalPlaintextCodec, SignalPlaintextCodec>();
        services.TryAddSingleton<IAlertPlaintextCodec, AlertPlaintextCodec>();
        services.TryAddSingleton<ISecurityAlertRouter, DefaultAlertRouter>();
        services.TryAddSingleton<SecuritySignalWriter>();
        services.TryAddSingleton<ISecuritySignalWriter>(provider =>
            provider.GetRequiredService<SecuritySignalWriter>()
        );
        services.TryAddSingleton<AlertAdmission>();
        services.TryAddSingleton<AlertDispatchWake>();
        services.TryAddSingleton<ISignalStore, EfSignalStore<TContext>>();
        services.TryAddSingleton<IDrillStore, EfDrillStore<TContext>>();
        services.TryAddSingleton<
            ISecuritySignalEraser,
            EfSecuritySignalEraser<TContext>
        >();
        if (
            !services.Any(descriptor =>
                descriptor.ServiceType == typeof(SignalFlushService)
            )
        )
        {
            services.AddSingleton<SignalFlushService>();
            services.AddSingleton<IHostedService>(provider =>
                provider.GetRequiredService<SignalFlushService>()
            );
            services.AddSingleton<SignalRetentionService<TContext>>();
            services.AddSingleton<IHostedService>(provider =>
                provider.GetRequiredService<SignalRetentionService<TContext>>()
            );
        }
        sinks?.Invoke(new SecurityAlertsBuilder(services));
        DispatcherRegistration.Add(services, state);
        SecurityAlertRecovery.Add<TContext>(services);
        return services;
    }
}
