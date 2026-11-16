using Fabricators.Kernel.AspNetCore;
using Fabricators.Kernel.Security.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Fabricators.Observability.AspNetCore;

/// <summary>
/// Explicit host enablement; Development alone never permits disclosure.
/// </summary>
public sealed class DiagnosticDisclosureOptions
{
    public bool Enabled { get; set; }
    public string[] AllowedEnvironments { get; set; } = [];
}

/// <summary>
/// Environment and current permission must both allow response timing.
/// </summary>
public static class FoundationDiagnosticDisclosure
{
    public const string Policy = "FoundationDiagnosticsDisclosure";

    /// <summary>
    /// Register after AddFoundationAuthorization. Products supply current binding,
    /// grants and any additional assurance/ownership restrictions in their adapters.
    /// </summary>
    public static IServiceCollection AddFoundationDiagnosticDisclosure(
        this IServiceCollection services,
        Action<DiagnosticDisclosureOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        var options = new DiagnosticDisclosureOptions();
        configure?.Invoke(options);
        if (
            options.AllowedEnvironments is null
            || options.AllowedEnvironments.Length > 32
            || options.AllowedEnvironments.Any(value =>
                string.IsNullOrWhiteSpace(value)
                || value.Length > 128
                || value.Any(char.IsControl)
            )
        )
        {
            throw new ArgumentException("Invalid diagnostic environments.");
        }
        bool enabled = options.Enabled;
        HashSet<string> environments = options.AllowedEnvironments.ToHashSet(
            StringComparer.Ordinal
        );
        services
            .AddAuthorizationBuilder()
            .AddPolicy(Policy, policy => policy
                    .RequireAuthenticatedUser()
                    .AddRequirements(
                        new FoundationPermissionRequirement(
                            FoundationPermissions.DiagnosticsRead
                        )
                    )
                    .RequireAssertion(context =>
                    {
                        if (
                            !enabled || context.Resource is not HttpContext http
                        )
                        {
                            return false;
                        }
                        IHostEnvironment environment =
                            http.RequestServices.GetRequiredService<IHostEnvironment>();
                        return environments.Contains(
                            environment.EnvironmentName
                        );
                    }));
        return services;
    }

    /// <summary>
    /// Use the public permission policy with no Development bypass. Timing JSON
    /// customization is allowed; the disclosure policy cannot be overridden here.
    /// </summary>
    public static IApplicationBuilder UseFoundationRequestDiagnostics(
        this IApplicationBuilder app,
        Action<RequestDiagnosticsOptions>? configure = null
    ) =>
        app.UseFabricatorsRequestDiagnostics(options =>
        {
            configure?.Invoke(options);
            options.ExposeInDevelopment = false;
            options.DisclosurePolicy = Policy;
        });
}
