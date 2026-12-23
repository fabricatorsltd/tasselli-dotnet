using System.Globalization;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Kernel.Common;

namespace Tasselli.Kernel.AspNetCore;

/// <summary>
/// A failure reason that carries the error an opted-in endpoint answers with, at the status ErrorHttpStatus resolves.
/// </summary>
public sealed class TasselliAuthorizationFailureReason(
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
public interface ITasselliAuthenticationFailureFeature
{
    string Scheme { get; }
    string Code { get; }
    int Status { get; }
}

/// <summary>Marks an endpoint whose authorization denials are written as a ResultEnvelope.</summary>
public sealed class TasselliDenialMetadata;

/// <summary>
/// Writes challenges and forbids of endpoints carrying TasselliDenialMetadata as a ResultEnvelope and passes every
/// other result to the handler it wraps unchanged.
/// </summary>
public sealed class TasselliAuthorizationResultHandler(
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
            || context.GetEndpoint()?.Metadata.GetMetadata<TasselliDenialMetadata>()
                is null
        )
        {
            await inner.HandleAsync(next, context, policy, authorizeResult);
            return;
        }
        if (await UnavailableAsync(context, policy) is { } unavailable)
        {
            context.Response.Headers.RetryAfter =
                unavailable.RetryAfterSeconds.ToString(
                    CultureInfo.InvariantCulture
                );
            await TasselliDenials.WriteAsync(
                context,
                unavailable,
                StatusCodes.Status503ServiceUnavailable
            );
            return;
        }
        (Error error, int status) = authorizeResult.Challenged
            ? Challenge(await FailureAsync(context, policy))
            : Forbid(authorizeResult.AuthorizationFailure);
        await TasselliDenials.WriteAsync(context, error, status);
    }

    // An API key this policy evaluated and whose admission check could not be
    // made. The result is asked for again, not taken from the feature, so a
    // scheme that forwards to the API key scheme counts and one outside the
    // policy does not; the handlers answer from what they already evaluated.
    private static async Task<RetryAfterError?> UnavailableAsync(
        HttpContext context,
        AuthorizationPolicy policy
    )
    {
        if (context.Features.Get<ApiKeyUnavailableResult>() is null)
        {
            return null;
        }
        IReadOnlyList<string> schemes = policy.AuthenticationSchemes;
        if (schemes.Count == 0)
        {
            AuthenticationScheme? fallback = await context
                .RequestServices.GetRequiredService<IAuthenticationSchemeProvider>()
                .GetDefaultAuthenticateSchemeAsync();
            schemes = fallback is null ? [] : [fallback.Name];
        }
        foreach (string scheme in schemes)
        {
            if (
                await context.AuthenticateAsync(scheme)
                is ApiKeyUnavailableResult unavailable
            )
            {
                return unavailable.Error;
            }
        }
        return null;
    }

    // A failure of a scheme this policy did not evaluate, for example a stale
    // session cookie on an API-key endpoint, is not the reason for the challenge.
    private static async Task<ITasselliAuthenticationFailureFeature?> FailureAsync(
        HttpContext context,
        AuthorizationPolicy policy
    )
    {
        if (
            context.Features.Get<ITasselliAuthenticationFailureFeature>()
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
        ITasselliAuthenticationFailureFeature? failure
    ) =>
        failure switch
        {
            { Code: AccessPolicyUnavailableError.DefaultCode } => (
                new AccessPolicyUnavailableError(),
                StatusCodes.Status503ServiceUnavailable
            ),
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
            ?.FailureReasons.OfType<TasselliAuthorizationFailureReason>()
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
            "Authentication.AccessDenied" => "The request is not allowed.",
            _ => "Authentication failed.",
        };
}

public static class TasselliAuthorizationResults
{
    /// <summary>
    /// Wraps the IAuthorizationMiddlewareResultHandler registered at this point, or the framework default when there
    /// is none, so endpoints marked WithTasselliDenials answer with a ResultEnvelope. Register a host handler before
    /// this call; one registered later fails at start.
    /// </summary>
    public static IServiceCollection AddTasselliAuthorizationResults(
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
            provider => new TasselliAuthorizationResultHandler(
                Inner(provider, wrapped)
            ),
            wrapped?.Lifetime ?? ServiceLifetime.Singleton
        );
        services.Add(decorator);
        services
            .AddOptions<ResultsCheck>()
            .Validate(
                _ => services.LastOrDefault(IsResultHandler) == decorator,
                "Register your IAuthorizationMiddlewareResultHandler before AddTasselliAuthorizationResults; Tasselli wraps it."
            )
            .ValidateOnStart();
        return services;
    }

    /// <summary>
    /// Answers authorization challenges and forbids of these endpoints with a ResultEnvelope:
    /// Authentication.InvalidSession, SessionRestricted, AccessDenied or AccessPolicyUnavailable (503) from a
    /// rejecting scheme, Authentication.Unauthorized otherwise, the error of a
    /// TasselliAuthorizationFailureReason, or Authorization.Forbidden. An API key whose admission check is
    /// unavailable answers 503 with Retry-After instead of any of them. Schemes are not
    /// challenged or forbidden, so no WWW-Authenticate header is sent. Requires AddTasselliAuthorizationResults.
    /// </summary>
    public static TBuilder WithTasselliDenials<TBuilder>(
        this TBuilder builder
    )
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        var metadata = new TasselliDenialMetadata();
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
internal static class TasselliDenials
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
                TraceId = TasselliTraceId.Get(context),
            },
            Json,
            context.RequestAborted
        );
    }
}
