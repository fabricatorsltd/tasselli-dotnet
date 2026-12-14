using System.Diagnostics;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol.AspNetCore;

namespace Tasselli.Mcp.AspNetCore;

public static class McpHttpRegistration
{
    private const string Allowed = "allowed";
    private const string Unauthenticated = "unauthenticated";
    private const string Forbidden = "forbidden";
    private const string BodyTooLarge = "body_too_large";

    public static IMcpServerBuilder AddTasselliMcpHttp(
        this IServiceCollection services,
        McpToolCatalog catalog
    ) =>
        services
            .AddTasselliMcp(catalog)
            .WithHttpTransport(options =>
                options.SessionMode = HttpServerSessionMode.Stateless
            );

    public static IEndpointConventionBuilder MapTasselliMcp(
        this IEndpointRouteBuilder endpoints,
        string route,
        string authorizationPolicy
    )
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentException.ThrowIfNullOrWhiteSpace(route);
        ArgumentException.ThrowIfNullOrWhiteSpace(authorizationPolicy);
        IEndpointConventionBuilder builder = endpoints
            .MapMcp(route)
            .RequireAuthorization(authorizationPolicy);
        builder.Finally(endpoint =>
        {
            RequestDelegate handler = endpoint.RequestDelegate!;
            endpoint.RequestDelegate = async context =>
            {
                // One span for the decision about the request. The SDK's own
                // spans start inside the handler and nest under it.
                using Activity? activity =
                    McpTelemetry.Activities.StartActivity(
                        "tasselli.mcp.transport"
                    );
                string outcome = McpTelemetry.Failed;
                string kind = McpCallerKind.Anonymous;
                string? errorType = null;
                async Task LimitedRequest(HttpContext limited)
                {
                    const long maximum = 262144;
                    if (limited.Request.ContentLength > maximum)
                    {
                        limited.Response.StatusCode =
                            StatusCodes.Status413PayloadTooLarge;
                        outcome = BodyTooLarge;
                        return;
                    }
                    IHttpMaxRequestBodySizeFeature? feature =
                        limited.Features.Get<IHttpMaxRequestBodySizeFeature>();
                    if (feature is { IsReadOnly: false })
                    {
                        feature.MaxRequestBodySize = maximum;
                    }
                    outcome = Allowed;
                    await handler(limited);
                }
                try
                {
                    IAuthorizationPolicyProvider policies =
                        context.RequestServices.GetRequiredService<IAuthorizationPolicyProvider>();
                    AuthorizationPolicy policy = await policies.GetPolicyAsync(
                        authorizationPolicy
                    )
                        ?? throw new InvalidOperationException(
                            "The MCP transport policy is not registered."
                        );
                    IPolicyEvaluator evaluator =
                        context.RequestServices.GetRequiredService<IPolicyEvaluator>();
                    AuthenticateResult authenticated =
                        await evaluator.AuthenticateAsync(policy, context);
                    kind = authenticated.Succeeded
                        ? McpCallerKind.Of(authenticated.Principal)
                        : McpCallerKind.Anonymous;
                    PolicyAuthorizationResult decision =
                        await evaluator.AuthorizeAsync(
                            policy,
                            authenticated,
                            context,
                            context
                        );
                    if (decision.Challenged)
                    {
                        outcome = Unauthenticated;
                    }
                    else if (decision.Forbidden)
                    {
                        outcome = Forbidden;
                    }
                    IAuthorizationMiddlewareResultHandler results =
                        context.RequestServices.GetRequiredService<IAuthorizationMiddlewareResultHandler>();
                    await results.HandleAsync(
                        LimitedRequest,
                        context,
                        policy,
                        decision
                    );
                }
                catch (BadHttpRequestException ex)
                    when (ex.StatusCode == StatusCodes.Status413PayloadTooLarge)
                {
                    // The body outgrew the limit while the SDK read it.
                    outcome = BodyTooLarge;
                    throw;
                }
                catch (Exception ex)
                {
                    outcome = McpTelemetry.Failed;
                    errorType = McpTelemetry.ErrorType(ex);
                    throw;
                }
                finally
                {
                    bool refused =
                        outcome is Unauthenticated or Forbidden or BodyTooLarge;
                    if (refused)
                    {
                        errorType = outcome;
                    }
                    if (refused || errorType is not null)
                    {
                        activity?.SetStatus(ActivityStatusCode.Error);
                        activity?.SetTag(McpTelemetry.ErrorTag, errorType);
                    }
                    activity?.SetTag(McpTelemetry.CallerKindTag, kind);
                    activity?.SetTag(McpTelemetry.TransportOutcomeTag, outcome);
                    McpTelemetry.RecordTransport(kind, outcome, refused);
                }
            };
        });
        return builder;
    }
}
