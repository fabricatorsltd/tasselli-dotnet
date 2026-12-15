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
    private const string Allowed = McpTransportOutcome.Allowed;
    private const string Unauthenticated = McpTransportOutcome.Unauthenticated;
    private const string Forbidden = McpTransportOutcome.Forbidden;
    private const string BodyTooLarge = McpTransportOutcome.BodyTooLarge;

    public static IMcpServerBuilder AddTasselliMcpHttp(
        this IServiceCollection services,
        McpToolCatalog catalog
    )
    {
        McpPolicyEvaluator.Decorate(services);
        return services
            .AddTasselliMcp(catalog)
            .WithHttpTransport(options =>
                options.SessionMode = HttpServerSessionMode.Stateless
            );
    }

    public static IEndpointConventionBuilder MapTasselliMcp(
        this IEndpointRouteBuilder endpoints,
        string route,
        string authorizationPolicy
    ) => MapTasselliMcp(endpoints, route, authorizationPolicy, false);

    /// <summary>
    /// Maps the MCP endpoint. Unless trustCallerTraceContext is true, the
    /// trace context fields of params._meta (traceparent, tracestate, baggage)
    /// are removed before the MCP SDK reads them, so a caller cannot join,
    /// sample or tag the server's traces through params._meta; HTTP headers
    /// follow the request correlation trust policy when the host registers it
    /// (AddTasselliRequestCorrelation or AddTasselliHttpDiagnostics), and
    /// otherwise the ASP.NET Core default propagator, which accepts the
    /// caller's traceparent and baggage.
    /// </summary>
    public static IEndpointConventionBuilder MapTasselliMcp(
        this IEndpointRouteBuilder endpoints,
        string route,
        string authorizationPolicy,
        bool trustCallerTraceContext
    )
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentException.ThrowIfNullOrWhiteSpace(route);
        ArgumentException.ThrowIfNullOrWhiteSpace(authorizationPolicy);
        IEndpointConventionBuilder builder = endpoints
            .MapMcp(route)
            .RequireAuthorization(authorizationPolicy)
            .WithMetadata(McpEndpointMarker.Instance);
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
                // The wrapper records its own decision; the policy evaluator
                // decorator must not count the same one again.
                context.Items[McpPolicyEvaluator.WrapperKey] = true;
                string outcome = McpTelemetry.Failed;
                string kind = McpCallerKind.Anonymous;
                string? errorType = null;
                async Task LimitedRequest(HttpContext limited)
                {
                    const int maximum = 262144;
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
                    if (
                        !trustCallerTraceContext
                        && !await McpCallerTraceContext.RemoveAsync(
                            limited,
                            maximum
                        )
                    )
                    {
                        limited.Response.StatusCode =
                            StatusCodes.Status413PayloadTooLarge;
                        outcome = BodyTooLarge;
                        return;
                    }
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
                    if (decision.Challenged || decision.Forbidden)
                    {
                        outcome = decision.Challenged
                            ? Unauthenticated
                            : Forbidden;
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
                catch (Exception)
                    when (context.RequestAborted.IsCancellationRequested)
                {
                    // The client went away: not a failure of the endpoint.
                    outcome = McpTelemetry.Cancelled;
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
                    // The SDK may end quietly when the client goes away.
                    if (
                        outcome == Allowed
                        && context.RequestAborted.IsCancellationRequested
                    )
                    {
                        outcome = McpTelemetry.Cancelled;
                    }
                    bool refused =
                        outcome is Unauthenticated or Forbidden or BodyTooLarge;
                    if (refused)
                    {
                        errorType = outcome;
                        McpTransportLog.Refused(context, outcome);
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
