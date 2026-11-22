using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Kernel.AspNetCore;
using Fabricators.Kernel.Common;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;

namespace Fabricators.Authentication.AspNetCore;

public sealed class FoundationAssuranceOptions
{
    /// <summary>Request header that carries a step-up proof for one request.</summary>
    public string StepUpHeader { get; set; } = "X-Fabricators-Step-Up";

    /// <summary>A second accepted header name for older clients, for example "X-Identity-Step-Up"; null (the default) ignores it.</summary>
    public string? LegacyStepUpHeader { get; set; }

    /// <summary>Writes a denial (error, status); null writes the Foundation ResultEnvelope.</summary>
    public Func<HttpContext, Error, int, Task>? WriteDenial { get; set; }

    public bool IsValid() =>
        ValidHeader(StepUpHeader)
        && (
            LegacyStepUpHeader is null
            || ValidHeader(LegacyStepUpHeader)
                && !string.Equals(
                    LegacyStepUpHeader,
                    StepUpHeader,
                    StringComparison.OrdinalIgnoreCase
                )
        );

    private static bool ValidHeader(string value) =>
        !string.IsNullOrEmpty(value)
        && value.Length <= 64
        && value.All(item => char.IsAsciiLetterOrDigit(item) || item == '-');
}

/// <summary>
/// Endpoint assurance added by RequireFoundationAssurance (Requirement set) or
/// AcceptFoundationStepUp (Requirement null). Several entries on one endpoint
/// fold into the strictest level, the shortest age and elevation only when
/// every entry allows it.
/// </summary>
public sealed class FoundationAssuranceMetadata
{
    public AssuranceRequirement? Requirement { get; }
    public bool AllowElevation { get; }

    // Only the conventions create it, so the metadata never appears without
    // the wrapper that enforces it.
    internal FoundationAssuranceMetadata(
        AssuranceRequirement? requirement,
        bool allowElevation
    )
    {
        Requirement = requirement;
        AllowElevation = allowElevation;
    }
}

public static class FoundationAssurance
{
    /// <summary>
    /// Registers the step-up header wrapper used by RequireFoundationAssurance
    /// and AcceptFoundationStepUp. Requires AddStrongAuthentication and
    /// AddFoundationSessionHttp.
    /// </summary>
    public static IServiceCollection AddFoundationAssurance(
        this IServiceCollection services,
        Action<FoundationAssuranceOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<FoundationAssuranceOptions>()
            .Configure(configure ?? (_ => { }))
            .Validate(
                options => options.IsValid(),
                "Invalid Foundation assurance configuration."
            )
            .ValidateOnStart();
        services.TryAddScoped<AuthenticationActorScope>();
        services.TryAddSingleton<AssuranceRegistration>();
        return services;
    }

    /// <summary>
    /// Requires a FoundationSession whose authentication, or a step-up proof
    /// sent in the step-up header, meets level within maximumAge and the host
    /// step-up policy. The proof is redeemed only after authorization admitted
    /// the request. allowElevation also accepts the session's elevation window.
    /// Composes with RequireFoundationPermission and AllowRestrictedSession.
    /// </summary>
    public static TBuilder RequireFoundationAssurance<TBuilder>(
        this TBuilder builder,
        AuthenticationAssurance level,
        TimeSpan maximumAge,
        bool allowElevation = false
    )
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        return Protect(
            builder,
            new(new AssuranceRequirement(level, maximumAge), allowElevation)
        );
    }

    /// <summary>
    /// Redeems a step-up proof sent in the step-up header for this request
    /// without requiring one; downstream StrongAuthenticationService calls see
    /// its assurance.
    /// </summary>
    public static TBuilder AcceptFoundationStepUp<TBuilder>(
        this TBuilder builder
    )
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        return Protect(builder, new(null, false));
    }

    /// <summary>
    /// Enforces the tenant MFA rule for the request's FoundationSession with
    /// AuthenticationPolicyEvaluator.RequireTenantMfaAsync; requires
    /// AddFoundationIdentity. Throws StrongAuthenticationException:
    /// Authentication.Unauthorized (401) without a session,
    /// Authentication.AccessDenied (403) for an unknown or denied tenant,
    /// Authentication.MfaSetupRequired (403) or
    /// Authentication.MfaLoginRequired (401).
    /// </summary>
    public static Task RequireFoundationTenantMfaAsync(
        this HttpContext http,
        string tenantId
    )
    {
        ArgumentNullException.ThrowIfNull(http);
        SessionHttpIdentityFeature feature =
            http.Features.Get<SessionHttpIdentityFeature>()
            ?? throw new StrongAuthenticationException(
                "Authentication.Unauthorized"
            )
            {
                MappedError = Error.Unauthorized(
                    "Authentication.Unauthorized",
                    "A Foundation session is required."
                ),
            };
        return http
            .RequestServices.GetRequiredService<AuthenticationPolicyEvaluator>()
            .RequireTenantMfaAsync(
                feature.Identity,
                tenantId,
                http.RequestAborted
            );
    }

    /// <summary>The actor of the request's FoundationSession: its login, the request's session binding and its elevation.</summary>
    internal static AuthenticationActor SessionActor(
        SessionHttpIdentityFeature feature
    )
    {
        SessionState session = feature.Identity.Session;
        SessionAuthentication login = session.Authentication;
        return new(
            login.Subject,
            feature.Client.Binding,
            login.AuthenticatedAt,
            login.Assurance,
            login.SecurityVersion
        )
        {
            Elevation = session.Elevation,
        };
    }

    // Built here rather than resolved, so the seam applies even when the host
    // registered its own StrongAuthenticationService.
    internal static StrongAuthenticationService Service(
        IServiceProvider services,
        IPasskeyVerifier? passkeys
    ) =>
        new(
            services.GetRequiredService<IStrongAuthenticationStore>(),
            services.GetRequiredService<IStrongAuthenticationAuthority>(),
            services.GetRequiredService<
                IOptions<StrongAuthenticationOptions>
            >(),
            services.GetRequiredService<TimeProvider>(),
            services.GetRequiredService<AuthenticationActorScope>(),
            passkeys
        );

    private static TBuilder Protect<TBuilder>(
        TBuilder builder,
        FoundationAssuranceMetadata metadata
    )
        where TBuilder : IEndpointConventionBuilder
    {
        builder.RequireAuthorization(policy =>
            policy
                .AddAuthenticationSchemes(InteractiveSessionDefaults.Scheme)
                .RequireAuthenticatedUser()
        );
        builder.Add(endpoint => endpoint.Metadata.Add(metadata));
        // Once per endpoint, whether the convention sits on a group, on the
        // endpoint or on both.
        builder.Finally(endpoint =>
        {
            if (endpoint.Metadata.OfType<WrapperMarker>().Any())
            {
                return;
            }
            endpoint.Metadata.Add(WrapperMarker.Instance);
            RequestDelegate next = endpoint.RequestDelegate
                ?? throw new InvalidOperationException(
                    "The endpoint has no request delegate to protect."
                );
            endpoint.RequestDelegate = context => InvokeAsync(context, next);
        });
        return builder;
    }

    private static async Task InvokeAsync(
        HttpContext context,
        RequestDelegate next
    )
    {
        IServiceProvider services = context.RequestServices;
        if (services.GetService<AssuranceRegistration>() is null)
        {
            throw new InvalidOperationException(
                "Call AddFoundationAssurance to use RequireFoundationAssurance or AcceptFoundationStepUp."
            );
        }
        FoundationAssuranceOptions options = services
            .GetRequiredService<IOptions<FoundationAssuranceOptions>>()
            .Value;
        (AssuranceRequirement? requirement, bool allowElevation) = Fold(
            context
                .GetEndpoint()
                ?.Metadata.GetOrderedMetadata<FoundationAssuranceMetadata>()
                ?? []
        );
        if (
            context.Features.Get<SessionHttpIdentityFeature>()
            is not { } feature
        )
        {
            await DenyAsync(
                context,
                options,
                Error.Unauthorized(
                    "Authentication.Unauthorized",
                    "A Foundation session is required."
                ),
                StatusCodes.Status401Unauthorized
            );
            return;
        }
        StringValues current = context.Request.Headers[options.StepUpHeader];
        StringValues legacy = options.LegacyStepUpHeader is { } name
            ? context.Request.Headers[name]
            : StringValues.Empty;
        if (current.Count + legacy.Count > 1)
        {
            await DenyAsync(
                context,
                options,
                Error.Failure(
                    "Authentication.InvalidInput",
                    "Send at most one step-up proof."
                ),
                StatusCodes.Status400BadRequest
            );
            return;
        }
        string? token =
            current.Count == 1 ? current[0]
            : legacy.Count == 1 ? legacy[0]
            : null;

        SessionAuthentication login = feature.Identity.Session.Authentication;
        AuthenticationActor actor = SessionActor(feature);
        AuthenticationActorScope scope =
            services.GetRequiredService<AuthenticationActorScope>();
        StrongAuthenticationService authentication = Service(services, null);
        CancellationToken cancellationToken = context.RequestAborted;
        if (token is { } proof)
        {
            VerifiedAuthentication verified;
            try
            {
                // Accept-only endpoints hold the proof to the host policy.
                verified = await scope.RunAsAsync(actor, () =>
                    authentication.RedeemStepUpAsync(
                        proof,
                        login.Subject,
                        requirement,
                        login.Assurance,
                        cancellationToken
                    )
                );
            }
            catch (StrongAuthenticationException error)
                when (error.Code == "Authentication.AccessDenied")
            {
                await AccessDeniedAsync(context, options);
                return;
            }
            catch (StrongAuthenticationException error)
                when (error.Code
                        is "Authentication.InvalidInput"
                            or "Authentication.InvalidProof"
                            or "Authentication.MethodUnavailable"
                            or "Authentication.Conflict"
                )
            {
                await DenyAsync(
                    context,
                    options,
                    error.Code switch
                    {
                        "Authentication.InvalidInput" => Error.Failure(
                            error.Code,
                            "The step-up proof is malformed."
                        ),
                        "Authentication.Conflict" => Error.Conflict(
                            error.Code,
                            "The account changed during the request; retry."
                        ),
                        _ => Error.Failure(
                            "Authentication.InvalidProof",
                            "The step-up proof is invalid, insufficient or expired."
                        ),
                    },
                    error.Code == "Authentication.Conflict"
                        ? StatusCodes.Status409Conflict
                        : StatusCodes.Status400BadRequest
                );
                return;
            }
            scope.SetStepUp(verified, login.Assurance, feature.Client.Binding);
        }
        if (requirement is not null)
        {
            try
            {
                await scope.RunAsAsync(actor, () =>
                    authentication.RequireCurrentAssuranceAsync(
                        requirement,
                        allowElevation,
                        cancellationToken
                    )
                );
            }
            catch (StrongAuthenticationException error)
                when (error.Code == "Authentication.AccessDenied")
            {
                await AccessDeniedAsync(context, options);
                return;
            }
            catch (StrongAuthenticationException error)
                when (error.Code
                        is "Authentication.StepUpRequired"
                            or "Authentication.ReauthenticationRequired"
                )
            {
                await DenyAsync(
                    context,
                    options,
                    Error.Unauthorized(
                        error.Code,
                        "A stronger or more recent authentication is required."
                    ),
                    StatusCodes.Status401Unauthorized
                );
                return;
            }
        }
        await next(context);
    }

    private static (AssuranceRequirement?, bool) Fold(
        IReadOnlyList<FoundationAssuranceMetadata> metadata
    )
    {
        FoundationAssuranceMetadata[] required =
        [
            .. metadata.Where(item => item.Requirement is not null),
        ];
        if (required.Length == 0)
        {
            return (null, false);
        }
        return (
            new(
                required.Select(item => item.Requirement!.Level).MaxBy(Rank),
                required.Min(item => item.Requirement!.MaximumAge)
            ),
            required.All(item => item.AllowElevation)
        );
    }

    // AssuranceRequirement admits only these three, which Meets orders.
    private static int Rank(AuthenticationAssurance level) =>
        level switch
        {
            AuthenticationAssurance.Primary => 1,
            AuthenticationAssurance.MultiFactor => 2,
            _ => 3,
        };

    private static Task DenyAsync(
        HttpContext context,
        FoundationAssuranceOptions options,
        Error error,
        int status
    ) =>
        options.WriteDenial is { } write
            ? write(context, error, status)
            : FoundationDenials.WriteAsync(context, error, status);

    // A host authority that denies the actor or subject. ClientError keeps
    // this 0.24 code unmapped (500), so the wrapper maps it itself.
    private static Task AccessDeniedAsync(
        HttpContext context,
        FoundationAssuranceOptions options
    ) =>
        DenyAsync(
            context,
            options,
            Error.Forbidden(
                "Authentication.AccessDenied",
                "The request is not allowed."
            ),
            StatusCodes.Status403Forbidden
        );

    private sealed class AssuranceRegistration;

    private sealed class WrapperMarker
    {
        public static WrapperMarker Instance { get; } = new();
    }
}
