using Fabricators.Mcp;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol.AspNetCore;

namespace Fabricators.Mcp.AspNetCore;

public static class McpHttpRegistration
{
    public static IMcpServerBuilder AddFabricatorsMcpHttp(
        this IServiceCollection services,
        McpToolCatalog catalog
    ) =>
        services
            .AddFabricatorsMcp(catalog)
            .WithHttpTransport(options =>
                options.SessionMode = HttpServerSessionMode.Stateless
            );

    public static IEndpointConventionBuilder MapFabricatorsMcp(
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
                IAuthorizationPolicyProvider policies =
                    context.RequestServices.GetRequiredService<IAuthorizationPolicyProvider>();
                AuthorizationPolicy policy =
                    await policies.GetPolicyAsync(authorizationPolicy)
                    ?? throw new InvalidOperationException(
                        "The MCP transport policy is not registered."
                    );
                IPolicyEvaluator evaluator =
                    context.RequestServices.GetRequiredService<IPolicyEvaluator>();
                AuthenticateResult authenticated =
                    await evaluator.AuthenticateAsync(policy, context);
                PolicyAuthorizationResult decision =
                    await evaluator.AuthorizeAsync(
                        policy,
                        authenticated,
                        context,
                        context
                    );
                IAuthorizationMiddlewareResultHandler results =
                    context.RequestServices.GetRequiredService<IAuthorizationMiddlewareResultHandler>();
                await results.HandleAsync(
                    LimitedRequest,
                    context,
                    policy,
                    decision
                );
            };
            async Task LimitedRequest(HttpContext context)
            {
                const long maximum = 262144;
                if (context.Request.ContentLength > maximum)
                {
                    context.Response.StatusCode =
                        StatusCodes.Status413PayloadTooLarge;
                    return;
                }
                IHttpMaxRequestBodySizeFeature? feature =
                    context.Features.Get<IHttpMaxRequestBodySizeFeature>();
                if (feature is { IsReadOnly: false })
                {
                    feature.MaxRequestBodySize = maximum;
                }
                await handler(context);
            }
            ;
        });
        return builder;
    }
}
