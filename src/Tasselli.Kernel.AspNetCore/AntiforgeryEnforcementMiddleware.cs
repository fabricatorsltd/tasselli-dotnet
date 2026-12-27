using System.Text.Json;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Tasselli.Kernel.Common;

namespace Tasselli.Kernel.AspNetCore;

/// <summary>
/// Enforces token validation for unsafe authorized endpoints and explicitly protected anonymous endpoints.
/// Register after authorization and before any step-up or application side effects.
/// </summary>
public sealed partial class AntiforgeryEnforcementMiddleware(
    RequestDelegate next,
    ILogger<AntiforgeryEnforcementMiddleware> logger)
{
    /// <summary>Stable error code a BFF may use to re-mint the token pair and retry once.</summary>
    public const string ErrorCode = "Antiforgery.Invalid";

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    /// <summary>Rejects invalid tokens before invoking the next middleware or endpoint.</summary>
    public async Task InvokeAsync(HttpContext context, IAntiforgery antiforgery,
        IAuthorizationPolicyProvider authorizationPolicies)
    {
        Endpoint? endpoint = context.GetEndpoint();
        if (endpoint is null || !await RequiresValidationAsync(endpoint, context.Request.Method, authorizationPolicies))
        {
            await next(context);
            return;
        }

        try
        {
            // A positive framework feature may describe an origin check, not token validation.
            // Always validate the actual cookie/header pair for protected endpoints.
            if (context.Features.Get<IAntiforgeryValidationFeature>() is { IsValid: false })
            {
                await RejectAsync(context);
                return;
            }

            await antiforgery.ValidateRequestAsync(context);
        }
        catch (AntiforgeryValidationException)
        {
            await RejectAsync(context);
            return;
        }

        await next(context);
    }

    private static async Task<bool> RequiresValidationAsync(Endpoint endpoint, string method,
        IAuthorizationPolicyProvider authorizationPolicies)
    {
        if (HttpMethods.IsGet(method) || HttpMethods.IsHead(method)
            || HttpMethods.IsOptions(method) || HttpMethods.IsTrace(method))
        {
            return false;
        }

        if (endpoint.Metadata.GetMetadata<IAntiforgeryMetadata>() is { } metadata)
        {
            return metadata.RequiresValidation;
        }

        if (endpoint.Metadata.GetMetadata<IAllowAnonymous>() is not null)
        {
            return false;
        }

        return endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>().Count > 0
            || endpoint.Metadata.GetOrderedMetadata<AuthorizationPolicy>().Count > 0
            || endpoint.Metadata.GetOrderedMetadata<IAuthorizationRequirementData>().Count > 0
            || await authorizationPolicies.GetFallbackPolicyAsync() is not null;
    }

    private async Task RejectAsync(HttpContext context)
    {
        LogInvalid(logger, context.Request.Method);
        var envelope = new ResultEnvelope<object>(false, null,
            Error.Validation(ErrorCode, "The antiforgery token is missing or invalid."))
        {
            TraceId = TasselliTraceId.Get(context),
        };
        context.Response.StatusCode = StatusCodes.Status400BadRequest;
        context.Response.Headers.CacheControl = "no-store";
        await context.Response.WriteAsJsonAsync(envelope, JsonOptions, context.RequestAborted);
    }

    // Paths can contain capability tokens; do not log paths, headers or validation exceptions.
    [LoggerMessage(Level = LogLevel.Warning, Message = "Refused {Method} with an invalid antiforgery token pair.")]
    private static partial void LogInvalid(ILogger logger, string method);
}
