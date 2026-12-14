using System.Diagnostics;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Tasselli.Mcp.AspNetCore;

// The transport outcomes, as tag values.
internal static class McpTransportOutcome
{
    public const string Allowed = "allowed";
    public const string Unauthenticated = "unauthenticated";
    public const string Forbidden = "forbidden";
    public const string BodyTooLarge = "body_too_large";
}

// The transport logs: a refusal with its outcome, and the start check.
internal static class McpTransportLog
{
    public static readonly string Category =
        typeof(McpHttpRegistration).FullName!;

    public static void Refused(HttpContext context, string outcome)
    {
        ILogger? logger = context
            .RequestServices.GetService<ILoggerFactory>()
            ?.CreateLogger(Category);
        if (logger?.IsEnabled(LogLevel.Warning) == true)
        {
            logger.LogWarning(
                "MCP transport request refused with {Reason}",
                outcome
            );
        }
    }
}

// Endpoint metadata that marks the endpoints MapTasselliMcp maps.
internal sealed class McpEndpointMarker
{
    public static readonly McpEndpointMarker Instance = new();
}

// Present in the service collection once the decorator is registered.
internal sealed class McpPolicyEvaluatorRegistered;

// UseAuthorization answers a denial before the endpoint runs, so the endpoint
// wrapper never sees it. The middleware asks the IPolicyEvaluator for the
// decision, so this decorator sees every denial of an MCP endpoint whatever
// IAuthorizationMiddlewareResultHandler the host registered, in any order.
// It records and then returns the inner decision unchanged.
internal sealed class McpPolicyEvaluator(IPolicyEvaluator inner)
    : IPolicyEvaluator
{
    // Set by the endpoint wrapper, which records its own decision.
    public const string WrapperKey = "Tasselli.Mcp.TransportWrapper";

    public static void Decorate(IServiceCollection services)
    {
        if (
            services.Any(x =>
                x.ServiceType == typeof(McpPolicyEvaluatorRegistered)
            )
        )
        {
            return;
        }
        services.AddSingleton<McpPolicyEvaluatorRegistered>();
        ServiceDescriptor? existing = services.LastOrDefault(x =>
            x.ServiceType == typeof(IPolicyEvaluator) && !x.IsKeyedService
        );
        Func<IServiceProvider, IPolicyEvaluator> create = existing switch
        {
            null => provider =>
                ActivatorUtilities.CreateInstance<PolicyEvaluator>(provider),
            { ImplementationInstance: { } instance } => _ =>
                (IPolicyEvaluator)instance,
            { ImplementationFactory: { } factory } => provider =>
                (IPolicyEvaluator)factory(provider),
            _ => provider =>
                (IPolicyEvaluator)
                    ActivatorUtilities.CreateInstance(
                        provider,
                        existing.ImplementationType!
                    ),
        };
        if (existing is not null)
        {
            services.Remove(existing);
        }
        var decorator = new ServiceDescriptor(
            typeof(IPolicyEvaluator),
            provider => new McpPolicyEvaluator(create(provider)),
            existing?.Lifetime ?? ServiceLifetime.Transient
        );
        services.Add(decorator);
        services.AddSingleton<IHostedService>(provider => new StartCheck(
            provider.GetRequiredService<ILoggerFactory>(),
            () =>
                services.LastOrDefault(x =>
                    x.ServiceType == typeof(IPolicyEvaluator)
                    && !x.IsKeyedService
                ) == decorator
        ));
    }

    public Task<AuthenticateResult> AuthenticateAsync(
        AuthorizationPolicy policy,
        HttpContext context
    ) => inner.AuthenticateAsync(policy, context);

    public async Task<PolicyAuthorizationResult> AuthorizeAsync(
        AuthorizationPolicy policy,
        AuthenticateResult authenticationResult,
        HttpContext context,
        object? resource
    )
    {
        PolicyAuthorizationResult result = await inner.AuthorizeAsync(
            policy,
            authenticationResult,
            context,
            resource
        );
        if (
            (result.Challenged || result.Forbidden)
            && !context.Items.ContainsKey(WrapperKey)
            && context.GetEndpoint()?.Metadata.GetMetadata<McpEndpointMarker>()
                is not null
        )
        {
            string outcome = result.Challenged
                ? McpTransportOutcome.Unauthenticated
                : McpTransportOutcome.Forbidden;
            // Inner authentication sets context.User, so a caller that is
            // authenticated but not allowed keeps its kind on a 403.
            string kind = McpCallerKind.Of(
                authenticationResult.Succeeded
                    ? authenticationResult.Principal
                    : null
            );
            using Activity? activity = McpTelemetry.Activities.StartActivity(
                "tasselli.mcp.transport"
            );
            activity?.SetStatus(ActivityStatusCode.Error);
            activity?.SetTag(McpTelemetry.ErrorTag, outcome);
            activity?.SetTag(McpTelemetry.CallerKindTag, kind);
            activity?.SetTag(McpTelemetry.TransportOutcomeTag, outcome);
            McpTelemetry.RecordTransport(kind, outcome, refused: true);
            McpTransportLog.Refused(context, outcome);
        }
        return result;
    }

    // A host IPolicyEvaluator registered after AddTasselliMcpHttp replaces
    // the decorator: its answers stand, but the denials UseAuthorization
    // answers for the MCP endpoint are no longer recorded.
    private sealed class StartCheck(
        ILoggerFactory loggerFactory,
        Func<bool> decorated
    ) : IHostedService
    {
        public Task StartAsync(CancellationToken cancellationToken)
        {
            ILogger logger = loggerFactory.CreateLogger(
                McpTransportLog.Category
            );
            if (!decorated() && logger.IsEnabled(LogLevel.Warning))
            {
                logger.LogWarning(
                    "An IPolicyEvaluator registered after AddTasselliMcpHttp replaces the Tasselli decorator; MCP authorization denials are not recorded"
                );
            }
            return Task.CompletedTask;
        }

        public Task StopAsync(CancellationToken cancellationToken) =>
            Task.CompletedTask;
    }
}
