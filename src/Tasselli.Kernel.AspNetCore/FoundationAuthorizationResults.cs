using System.Text.Json;
using Fabricators.Kernel.Common;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Kernel.AspNetCore;

/// <summary>
/// A failure reason that carries the error an opted-in endpoint answers with, at the status ErrorHttpStatus resolves.
/// </summary>
public sealed class FoundationAuthorizationFailureReason(
    IAuthorizationHandler handler,
    Error error
) : AuthorizationFailureReason(handler, error.Code)
{
    public Error Error { get; } = error;
}

/// <summary>
/// Set by an authentication scheme that rejected the request. An opted-in endpoint answers its challenge with this
/// code and status instead of Authentication.Unauthorized, but only when its policy evaluated that scheme.
/// </summary>
public interface IFoundationAuthenticationFailureFeature
{
    string Scheme { get; }
    string Code { get; }
    int Status { get; }
}

/// <summary>Marks an endpoint whose authorization denials are written as a ResultEnvelope.</summary>
public sealed class FoundationDenialMetadata;

/// <summary>
/// Writes challenges and forbids of endpoints carrying FoundationDenialMetadata as a ResultEnvelope and passes every
/// other result to the handler it wraps unchanged.
/// </summary>
public sealed class FoundationAuthorizationResultHandler(
    IAuthorizationMiddlewareResultHandler inner
) : IAuthorizationMiddlewareResultHandler
{
    public async Task HandleAsync(
        RequestDelegate next,
        HttpContext context,
        AuthorizationPolicy policy,
        PolicyAuthorizationResult authorizeResult
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(authorizeResult);
        if (
            authorizeResult.Succeeded
            || !(authorizeResult.Challenged || authorizeResult.Forbidden)
            || context.GetEndpoint()?.Metadata.GetMetadata<FoundationDenialMetadata>()
                is null
        )
        {
            await inner.HandleAsync(next, context, policy, authorizeResult);
            return;
        }
        (Error error, int status) = authorizeResult.Challenged
            ? Challenge(await FailureAsync(context, policy))
            : Forbid(authorizeResult.AuthorizationFailure);
        await FoundationDenials.WriteAsync(context, error, status);
    }

    // A failure of a scheme this policy did not evaluate, for example a stale
    // session cookie on an API-key endpoint, is not the reason for the challenge.
    private static async Task<IFoundationAuthenticationFailureFeature?> FailureAsync(
        HttpContext context,
        AuthorizationPolicy policy
    )
    {
        if (
            context.Features.Get<IFoundationAuthenticationFailureFeature>()
            is not { } failure
        )
        {
            return null;
        }
        if (policy.AuthenticationSchemes.Count > 0)
        {
            return policy.AuthenticationSchemes.Contains(
                failure.Scheme,
                StringComparer.Ordinal
            )
                ? failure
                : null;
        }
        AuthenticationScheme? fallback = await context
            .RequestServices.GetRequiredService<IAuthenticationSchemeProvider>()
            .GetDefaultAuthenticateSchemeAsync();
        return fallback?.Name == failure.Scheme ? failure : null;
    }

    private static (Error, int) Challenge(
        IFoundationAuthenticationFailureFeature? failure
    ) =>
        failure switch
        {
            { Status: StatusCodes.Status403Forbidden } => (
                Error.Forbidden(failure.Code, Describe(failure.Code)),
                StatusCodes.Status403Forbidden
            ),
            not null => (
                Error.Unauthorized(failure.Code, Describe(failure.Code)),
                StatusCodes.Status401Unauthorized
            ),
            null => (
                Error.Unauthorized(
                    "Authentication.Unauthorized",
                    "Authentication is required."
                ),
                StatusCodes.Status401Unauthorized
            ),
        };

    private static (Error, int) Forbid(AuthorizationFailure? failure) =>
        failure
            ?.FailureReasons.OfType<FoundationAuthorizationFailureReason>()
            .FirstOrDefault()
        is { } reason
            ? (reason.Error, ErrorHttpStatus.Resolve(reason.Error))
            : (
                Error.Forbidden(
                    "Authorization.Forbidden",
                    "The request is not allowed."
                ),
                StatusCodes.Status403Forbidden
            );

    private static string Describe(string code) =>
        code switch
        {
            "Authentication.InvalidSession" =>
                "The session is missing, expired or revoked.",
            "Authentication.SessionRestricted" =>
                "The session is restricted.",
            _ => "Authentication failed.",
        };
}

public static class FoundationAuthorizationResults
{
    /// <summary>
    /// Wraps the IAuthorizationMiddlewareResultHandler registered at this point, or the framework default when there
    /// is none, so endpoints marked WithFoundationDenials answer with a ResultEnvelope. Register a host handler before
    /// this call; one registered later fails at start.
    /// </summary>
    public static IServiceCollection AddFoundationAuthorizationResults(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        if (services.Any(item => item.ServiceType == typeof(ResultsCheck)))
        {
            return services;
        }
        services.AddSingleton(new ResultsCheck());
        ServiceDescriptor? wrapped = services.LastOrDefault(IsResultHandler);
        var decorator = ServiceDescriptor.Describe(
            typeof(IAuthorizationMiddlewareResultHandler),
            provider => new FoundationAuthorizationResultHandler(
                Inner(provider, wrapped)
            ),
            wrapped?.Lifetime ?? ServiceLifetime.Singleton
        );
        services.Add(decorator);
        services
            .AddOptions<ResultsCheck>()
            .Validate(
                _ => services.LastOrDefault(IsResultHandler) == decorator,
                "Register your IAuthorizationMiddlewareResultHandler before AddFoundationAuthorizationResults; Foundation wraps it."
            )
            .ValidateOnStart();
        return services;
    }

    /// <summary>
    /// Answers authorization challenges and forbids of these endpoints with a ResultEnvelope:
    /// Authentication.InvalidSession or SessionRestricted from a rejecting scheme, Authentication.Unauthorized
    /// otherwise, the error of a FoundationAuthorizationFailureReason, or Authorization.Forbidden. Schemes are not
    /// challenged or forbidden, so no WWW-Authenticate header is sent. Requires AddFoundationAuthorizationResults.
    /// </summary>
    public static TBuilder WithFoundationDenials<TBuilder>(
        this TBuilder builder
    )
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        var metadata = new FoundationDenialMetadata();
        builder.Add(endpoint => endpoint.Metadata.Add(metadata));
        return builder;
    }

    private static IAuthorizationMiddlewareResultHandler Inner(
        IServiceProvider provider,
        ServiceDescriptor? wrapped
    ) =>
        (IAuthorizationMiddlewareResultHandler)(
            wrapped switch
            {
                null => new AuthorizationMiddlewareResultHandler(),
                { ImplementationInstance: { } instance } => instance,
                { ImplementationFactory: { } factory } => factory(provider),
                _ => ActivatorUtilities.CreateInstance(
                    provider,
                    wrapped.ImplementationType!
                ),
            }
        );

    private static bool IsResultHandler(ServiceDescriptor item) =>
        item.ServiceType == typeof(IAuthorizationMiddlewareResultHandler)
        && !item.IsKeyedService;

    private sealed class ResultsCheck;
}

/// <summary>The ResultEnvelope denial body shared by the denial handler and the assurance wrapper.</summary>
internal static class FoundationDenials
{
    private static readonly JsonSerializerOptions Json = new(
        JsonSerializerDefaults.Web
    );

    public static Task WriteAsync(HttpContext context, Error error, int status)
    {
        context.Response.StatusCode = status;
        context.Response.Headers.CacheControl = "no-store";
        return context.Response.WriteAsJsonAsync(
            new ResultEnvelope<object>(false, null, error)
            {
                TraceId = FoundationTraceId.Get(context),
            },
            Json,
            context.RequestAborted
        );
    }
}
