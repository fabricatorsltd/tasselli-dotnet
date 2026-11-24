using System.Collections.Immutable;
using Fabricators.Application.Security.Detection;
using Fabricators.Authentication;
using Fabricators.Detection.AspNetCore.Honeypots;
using Fabricators.Detection.Drill;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Fabricators.Detection.AspNetCore;

/// <summary>Adds the honeypot middleware.</summary>
public static class HoneypotRegistration
{
    private const string GlobalRouteBuilder = "__GlobalEndpointRouteBuilder";

    /// <summary>
    /// Records requests to honeypot paths and passes them on unchanged.
    /// Requires AddFoundationSecurityAlerts, and LoginNetworkKeys (from
    /// AddFoundationIdentity) to spend login budgets.
    /// </summary>
    public static IApplicationBuilder UseFoundationHoneypots(
        this IApplicationBuilder app,
        Action<HoneypotOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(app);
        var options = new HoneypotOptions();
        configure?.Invoke(options);
        Validate(options);

        IServiceProvider services = app.ApplicationServices;
        ISecuritySignalWriter signals =
            services.GetService<ISecuritySignalWriter>()
            ?? throw new InvalidOperationException(
                "UseFoundationHoneypots requires AddFoundationSecurityAlerts."
            );
        if (
            options.TrustedClientAddress
            && services.GetService<LoginNetworkKeys>() is null
        )
        {
            throw new InvalidOperationException(
                "Spending login budgets (TrustedClientAddress) requires AddFoundationIdentity, which registers LoginNetworkKeys."
            );
        }

        var paths = new HoneypotPaths(options.Paths);
        if (paths.IsEmpty)
        {
            return app;
        }
        // Tells the drill, when one is registered, how to reach this
        // middleware.
        services
            .GetService<DrillHoneypotProbe>()
            ?.Attach(
                options.TrustedClientAddress,
                options.Threshold,
                DrillSamplePath(options.Paths)
            );
        Func<IEnumerable<EndpointDataSource>> sources = () => DataSources(app);
        IInlineConstraintResolver? constraints =
            services.GetService<IInlineConstraintResolver>();
        ILogger logger = services
            .GetRequiredService<ILoggerFactory>()
            .CreateLogger("Fabricators.Detection.Honeypots");
        paths.EnsureNoMappedEndpoint(sources(), constraints);

        var monitor = new HoneypotMonitor(
            options,
            services.GetService<TimeProvider>() ?? TimeProvider.System,
            signals,
            services.GetService<IServiceScopeFactory>(),
            logger
        );
        // Endpoints mapped after this call are checked once every endpoint
        // exists; a conflict fails every request.
        var guard = new HoneypotGuard(paths, sources, constraints, logger);
        IHostApplicationLifetime? lifetime =
            services.GetService<IHostApplicationLifetime>();
        lifetime?.ApplicationStarted.Register(guard.Verify);
        lifetime?.ApplicationStopping.Register(monitor.Dispose);

        return app.UseMiddleware<HoneypotMiddleware>(paths, monitor, guard);
    }

    // A path the middleware matches: an exact entry, else a prefix entry
    // extended by one segment.
    private static string DrillSamplePath(ImmutableArray<string> entries)
    {
        string? exact = entries.FirstOrDefault(entry =>
            !string.IsNullOrWhiteSpace(entry) && !entry.EndsWith('*')
        );
        if (exact is not null)
        {
            return exact.StartsWith('/') ? exact : "/" + exact;
        }
        string prefix = entries
            .First(entry => !string.IsNullOrWhiteSpace(entry))
            .TrimEnd('*');
        return (prefix.StartsWith('/') ? prefix : "/" + prefix) + "/drill";
    }

    private static IEnumerable<EndpointDataSource> DataSources(
        IApplicationBuilder app
    )
    {
        if (
            app.Properties.TryGetValue(GlobalRouteBuilder, out object? value)
            && value is IEndpointRouteBuilder global
        )
        {
            return global.DataSources;
        }
        return app is IEndpointRouteBuilder routes ? routes.DataSources : [];
    }

    private static void Validate(HoneypotOptions options)
    {
        if (options.Threshold is < 1 or > 1_000)
        {
            throw new ArgumentException(
                "Threshold must be between 1 and 1000.",
                nameof(options)
            );
        }
        if (options.MaxTrackedSources < 1)
        {
            throw new ArgumentException(
                "MaxTrackedSources must be at least 1.",
                nameof(options)
            );
        }
        if (
            options.Window <= TimeSpan.Zero
            || options.AggregateWindow <= TimeSpan.Zero
            || options.AggregateWindow > TimeSpan.FromHours(24)
        )
        {
            throw new ArgumentException(
                "Window must be positive and AggregateWindow between zero and 24 hours.",
                nameof(options)
            );
        }
    }
}
