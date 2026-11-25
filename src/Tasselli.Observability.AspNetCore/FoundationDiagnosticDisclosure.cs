using Fabricators.Kernel.AspNetCore;
using Fabricators.Kernel.Security.Authorization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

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
        services.AddSingleton(new DisclosureGate(enabled, environments));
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
    /// Check current product permissions quietly, with no Development bypass.
    /// Missing optional disclosure is not an endpoint authorization failure.
    /// Additional requirements on the named policy still apply.
    /// </summary>
    public static IApplicationBuilder UseFoundationRequestDiagnostics(
        this IApplicationBuilder app,
        Action<RequestDiagnosticsOptions>? configure = null
    ) =>
        app.UseFoundationRequestDiagnosticsWithPolicy(options =>
        {
            configure?.Invoke(options);
            options.ExposeInDevelopment = false;
            options.DisclosurePolicy = null;
            options.DisclosurePredicate = (http, ct) =>
                http
                    .RequestServices.GetRequiredService<DisclosureGate>()
                    .AllowsAsync(http, ct);
        });

    private sealed class DisclosureGate(
        bool enabled,
        HashSet<string> environments
    )
    {
        public async Task<bool> AllowsAsync(
            HttpContext http,
            CancellationToken cancellationToken
        )
        {
            if (
                !enabled
                || !environments.Contains(
                    http.RequestServices.GetRequiredService<IHostEnvironment>().EnvironmentName
                )
                || !http.User.Identities.Any(identity =>
                    identity.IsAuthenticated
                )
            )
            {
                return false;
            }
            cancellationToken.ThrowIfCancellationRequested();
            IServiceProvider services = http.RequestServices;
            IAuthorizationPolicyProvider policies =
                services.GetRequiredService<IAuthorizationPolicyProvider>();
            AuthorizationPolicy? policy = await policies.GetPolicyAsync(Policy);
            if (policy is null)
            {
                return false;
            }
            AuthorizationHandlerContext context = services
                .GetRequiredService<IAuthorizationHandlerContextFactory>()
                .CreateContext(policy.Requirements, http.User, http);
            IEnumerable<IAuthorizationHandler> handlers = await services
                .GetRequiredService<IAuthorizationHandlerProvider>()
                .GetHandlersAsync(context);
            bool invokeAfterFailure = services
                .GetRequiredService<IOptions<AuthorizationOptions>>()
                .Value.InvokeHandlersAfterFailure;
            // Optional enrichment uses the same requirements/handlers/evaluator
            // without DefaultAuthorizationService's expected-denial log.
            foreach (IAuthorizationHandler handler in handlers)
            {
                await handler.HandleAsync(context);
                if (!invokeAfterFailure && context.HasFailed)
                {
                    break;
                }
            }
            return services
                .GetRequiredService<IAuthorizationEvaluator>()
                .Evaluate(context)
                .Succeeded;
        }
    }
}
