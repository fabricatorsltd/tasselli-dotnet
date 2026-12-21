using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Security.Detection;
using Tasselli.Detection.AspNetCore.Drill;
using Tasselli.Detection.Drill;

namespace Tasselli.Detection.AspNetCore;

/// <summary>Registers and maps the security drill for test environments.</summary>
public static class SecurityDrillRegistration
{
    /// <summary>The path of the drill route: POST with the run id in the body and a drill token.</summary>
    public const string RoutePath = "/security/drill";

    /// <summary>
    /// Registers ISecurityDrill and the drill startup filter, inside the gate
    /// only: DrillOptions.Enabled and Development or an allowed environment.
    /// Outside the gate nothing is registered and nothing throws, except that
    /// Production in AllowedEnvironments is always an error. Call it after
    /// AddTasselliSecurityAlerts (the drill wraps its signal writer) and
    /// before building the host. The host may also register an
    /// IDrillStaffSessionSource for the impersonation step.
    /// </summary>
    /// <remarks>
    /// A run raises about DetectionOptions.MaxDrillAlertsPerRun alerts, each
    /// to every sink, so a mail sink sends that many [DRILL] mails per run.
    /// </remarks>
    public static IServiceCollection AddTasselliSecurityDrill(
        this IServiceCollection services,
        Action<DrillOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        var probe = new DrillOptions();
        configure(probe);
        if (DrillGate.Check(probe) is { } problem)
        {
            throw new InvalidOperationException(
                problem == DetectionErrors.KeyMissing
                    ? problem
                    : "Invalid drill options: " + problem
            );
        }
        if (
            DrillGate.EnvironmentName(services) is { } environment
            && !DrillGate.IsOpen(probe, environment)
        )
        {
            return services;
        }
        if (services.Any(item => item.ServiceType == typeof(ISecurityDrill)))
        {
            throw new InvalidOperationException(
                "AddTasselliSecurityDrill is already registered."
            );
        }
        ServiceDescriptor writer = services.LastOrDefault(item =>
            item.ServiceType == typeof(ISecuritySignalWriter)
        )
            ?? throw new InvalidOperationException(
                "AddTasselliSecurityDrill requires AddTasselliSecurityAlerts to be registered first."
            );
        services
            .AddOptions<DrillOptions>()
            .Configure(configure)
            .Validate(
                options => DrillGate.Check(options) is null,
                "Invalid drill options."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<DrillGateState>();
        services.TryAddSingleton<DrillPresence>();
        services.TryAddSingleton<DrillReplayMemory>();
        services.TryAddSingleton<DrillNetwork>();
        services.TryAddSingleton<DrillHoneypotProbe>();
        services.TryAddSingleton(new DrillLoopback());
        services.AddSingleton<ISecuritySignalWriter>(
            provider => new DrillSignalWriter(Inner(provider, writer))
        );
        services.AddSingleton<SecurityDrill>();
        services.AddSingleton<ISecurityDrill>(provider =>
            provider.GetRequiredService<SecurityDrill>()
        );
        services.AddSingleton<IStartupFilter, DrillStartupFilter>();
        services.AddSingleton<DrillJanitor>();
        services.AddSingleton<Microsoft.Extensions.Hosting.IHostedService>(
            provider => provider.GetRequiredService<DrillJanitor>()
        );
        return services;
    }

    /// <summary>Maps the drill route; throws outside the drill's environment gate.</summary>
    public static IEndpointRouteBuilder MapTasselliSecurityDrill(
        this IEndpointRouteBuilder endpoints
    )
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        DrillGateState? gate =
            endpoints.ServiceProvider.GetService<DrillGateState>();
        if (gate is null || !gate.IsOpen)
        {
            throw DrillGate.Refused();
        }
        // The request delegate generator treats an unregistered service as the
        // request body and fails on each request, not at start.
        IServiceProviderIsService services =
            endpoints.ServiceProvider.GetRequiredService<IServiceProviderIsService>();
        if (
            !services.IsService(typeof(ISecurityDrill))
            || !services.IsService(typeof(DrillLoopback))
        )
        {
            throw new InvalidOperationException(
                "MapTasselliSecurityDrill requires AddTasselliSecurityDrill."
            );
        }
        endpoints
            .MapPost(RoutePath, DrillRoute.RunAsync)
            .AllowAnonymous()
            .ExcludeFromDescription();
        return endpoints;
    }

    // The writer the drill wraps: the registration it replaced, built the
    // way the container would have built it.
    private static ISecuritySignalWriter Inner(
        IServiceProvider provider,
        ServiceDescriptor descriptor
    ) =>
        (ISecuritySignalWriter)(
            descriptor.ImplementationInstance
            ?? descriptor.ImplementationFactory?.Invoke(provider)
            ?? ActivatorUtilities.CreateInstance(
                provider,
                descriptor.ImplementationType
                    ?? throw new InvalidOperationException(
                        "The signal writer registration cannot be wrapped."
                    )
            )
        );
}
