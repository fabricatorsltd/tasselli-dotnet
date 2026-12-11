using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.AspNetCore;

public sealed class TasselliAssuranceOptions
{
    /// <summary>Request header that carries a step-up proof for one request.</summary>
    public string StepUpHeader { get; set; } = "X-Tasselli-Step-Up";

    /// <summary>Writes a denial (error, status); null writes the Tasselli ResultEnvelope.</summary>
    public Func<HttpContext, Error, int, Task>? WriteDenial { get; set; }

    public bool IsValid() => ValidHeader(StepUpHeader);

    private static bool ValidHeader(string value) =>
        !string.IsNullOrEmpty(value)
        && value.Length <= 64
        && value.All(item => char.IsAsciiLetterOrDigit(item) || item == '-');
}

/// <summary>
/// Endpoint assurance added by RequireTasselliAssurance (Requirement set) or
/// AcceptTasselliStepUp (Requirement null). Several entries on one endpoint
/// fold into the strictest level, the shortest age and elevation only when
/// every entry allows it.
/// </summary>
public sealed class TasselliAssuranceMetadata : IAssuranceRequirementMetadata
{
    public AssuranceRequirement? Requirement { get; }
    public bool AllowElevation { get; }

    // Only the conventions create it, so the metadata never appears without
    // the wrapper that enforces it.
    internal TasselliAssuranceMetadata(
        AssuranceRequirement? requirement,
        bool allowElevation
    )
    {
        Requirement = requirement;
        AllowElevation = allowElevation;
    }
}

public static class TasselliAssurance
{
    /// <summary>
    /// Registers the step-up header wrapper used by RequireTasselliAssurance
    /// and AcceptTasselliStepUp. Requires AddStrongAuthentication and
    /// AddTasselliSessionHttp.
    /// </summary>
    public static IServiceCollection AddTasselliAssurance(
        this IServiceCollection services,
        Action<TasselliAssuranceOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<TasselliAssuranceOptions>()
            .Configure(configure ?? (_ => { }))
            .Validate(
                options => options.IsValid(),
                "Invalid Tasselli assurance configuration."
            )
            .ValidateOnStart();
        services.TryAddScoped<AuthenticationActorScope>();
        services.TryAddSingleton<AssuranceRegistration>();
        return services;
    }

    /// <summary>
    /// Requires a TasselliSession whose authentication, or a step-up proof
    /// sent in the step-up header, meets level within maximumAge and the host
    /// step-up policy. The proof is redeemed only after authorization admitted
    /// the request. allowElevation also accepts the session's elevation window.
    /// Composes with RequireTasselliPermission and AllowRestrictedSession.
    /// </summary>
    public static TBuilder RequireTasselliAssurance<TBuilder>(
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
    public static TBuilder AcceptTasselliStepUp<TBuilder>(this TBuilder builder)
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        return Protect(builder, new(null, false));
    }

    /// <summary>
    /// Lets an impersonation session through this endpoint's assurance
    /// checks (RequireTasselliAssurance and the service-level
    /// RequireCurrentAssuranceAsync): they then compare the staff's copied
    /// authentication normally. Without it every assurance check answers 409
    /// Impersonation.ActorRefused inside impersonation. A step-up proof is
    /// never accepted there.
    /// </summary>
    public static TBuilder AllowImpersonation<TBuilder>(this TBuilder builder)
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.Add(endpoint =>
            endpoint.Metadata.Add(AllowImpersonationMetadata.Instance)
        );
        return builder;
    }

    /// <summary>
    /// Enforces the tenant MFA rule for the request's TasselliSession with
    /// AuthenticationPolicyEvaluator.RequireTenantMfaAsync; requires
    /// AddTasselliIdentity. Throws StrongAuthenticationException:
    /// Authentication.Unauthorized (401) without a session,
    /// Authentication.AccessDenied (403) for an unknown or denied tenant,
    /// Authentication.MfaSetupRequired (403) or
    /// Authentication.MfaLoginRequired (401).
    /// </summary>
    public static Task RequireTasselliTenantMfaAsync(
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
                    "A Tasselli session is required."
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

    /// <summary>The actor of the request's TasselliSession: its login, the request's session binding, its elevation and, in an impersonation session, the staff actor with the endpoint's AllowImpersonation().</summary>
    internal static AuthenticationActor SessionActor(
        SessionHttpIdentityFeature feature,
        HttpContext? http = null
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
            Impersonator = session.Actor,
            ImpersonationAllowed = ImpersonationAllowed(http),
            SessionId = session.Id,
        };
    }

    internal static bool ImpersonationAllowed(HttpContext? http) =>
        http?.GetEndpoint()?.Metadata.GetMetadata<AllowImpersonationMetadata>()
            is not null;

    // Built here rather than resolved, so the seam applies even when the host
    // registered its own StrongAuthenticationService.
    internal static StrongAuthenticationService Service(
        IServiceProvider services,
        IPasskeyVerifier? passkeys
    ) =>
        Service(
            services,
            passkeys,
            services.GetRequiredService<AuthenticationActorScope>()
        );

    internal static StrongAuthenticationService Service(
        IServiceProvider services,
        IPasskeyVerifier? passkeys,
        AuthenticationActorScope scope
    ) =>
        new(
            services.GetRequiredService<IStrongAuthenticationStore>(),
            services.GetRequiredService<IStrongAuthenticationAuthority>(),
            services.GetRequiredService<
                IOptions<StrongAuthenticationOptions>
            >(),
            services.GetRequiredService<TimeProvider>(),
            scope,
            services.GetServices<ISecurityEventObserver>(),
            services.GetService<IAccountDisplayNameSource>(),
            passkeys
        );

    internal static (AssuranceRequirement?, bool) Fold(
        IReadOnlyList<TasselliAssuranceMetadata> metadata
    ) =>
        AssuranceFold.Fold(
            metadata.Select(item => (item.Requirement, item.AllowElevation))
        );

    /// <summary>
    /// What an action endpoint holds a request to: the action policy's
    /// requirement folded with every RequireTasselliAssurance entry on the
    /// endpoint and its groups and with the host step-up policy; null when
    /// none of them asks for a fresh authentication. Elevation is allowed
    /// only when every entry allows it.
    /// </summary>
    internal static (AssuranceRequirement?, bool) EffectiveRequirement(
        Endpoint endpoint,
        AuthenticationPolicy host
    )
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        return AssuranceFold.Effective(Declared(endpoint), host);
    }

    /// <summary>
    /// EffectiveRequirement for the request's endpoint and session, with the
    /// host step-up policy read from the authority as
    /// StrongAuthenticationService.RequireCurrentAssuranceAsync reads it. The
    /// policy is returned too, for the methods a challenge lists. Without a
    /// declared requirement the authority is not consulted and Host is null.
    /// </summary>
    internal static async Task<(
        AssuranceRequirement? Requirement,
        bool AllowElevation,
        AuthenticationPolicy? Host
    )> EffectiveRequirementAsync(
        HttpContext context,
        SessionHttpIdentityFeature feature
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(feature);
        Endpoint endpoint = context.GetEndpoint()
            ?? throw new InvalidOperationException(
                "The request has no endpoint."
            );
        (AssuranceRequirement? Requirement, bool AllowElevation)[] declared =
            Declared(endpoint);
        if (declared.All(item => item.Requirement is null))
        {
            return (null, false, null);
        }
        AuthenticationPolicy host = await context
            .RequestServices.GetRequiredService<IStrongAuthenticationAuthority>()
            .AuthorizeAsync(
                SessionActor(feature, context),
                feature.Identity.Session.Authentication.Subject,
                AuthenticationOperation.StepUp,
                context.RequestAborted
            );
        (AssuranceRequirement? requirement, bool allowElevation) =
            AssuranceFold.Effective(declared, host);
        return (requirement, allowElevation, host);
    }

    // The action policy's entry and every RequireTasselliAssurance entry on
    // the endpoint and its groups.
    private static (
        AssuranceRequirement? Requirement,
        bool AllowElevation
    )[] Declared(Endpoint endpoint)
    {
        TasselliActionConfirmationMetadata action =
            endpoint.Metadata.GetMetadata<TasselliActionConfirmationMetadata>()
            ?? throw new InvalidOperationException(
                "The endpoint declares no action to confirm."
            );
        return
        [
            (action.Enforced.Assurance, action.Enforced.AllowElevation),
            .. endpoint
                .Metadata.GetOrderedMetadata<TasselliAssuranceMetadata>()
                .Select(item => (item.Requirement, item.AllowElevation)),
        ];
    }

    private static TBuilder Protect<TBuilder>(
        TBuilder builder,
        TasselliAssuranceMetadata metadata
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
                "Call AddTasselliAssurance to use RequireTasselliAssurance or AcceptTasselliStepUp."
            );
        }
        // The action confirmation filter owns enforcement, the step-up header
        // and the impersonation refusal on its endpoints.
        if (
            context
                .GetEndpoint()
                ?.Metadata.GetMetadata<TasselliActionConfirmationMetadata>()
            is not null
        )
        {
            await next(context);
            return;
        }
        TasselliAssuranceOptions options = services
            .GetRequiredService<IOptions<TasselliAssuranceOptions>>()
            .Value;
        (AssuranceRequirement? requirement, bool allowElevation) = Fold(
            context
                .GetEndpoint()
                ?.Metadata.GetOrderedMetadata<TasselliAssuranceMetadata>()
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
                    "A Tasselli session is required."
                ),
                StatusCodes.Status401Unauthorized
            );
            return;
        }
        StringValues current = context.Request.Headers[options.StepUpHeader];
        if (current.Count > 1)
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
        string? token = current.Count == 1 ? current[0] : null;
        // Inside impersonation, before any proof is redeemed: no step-up, and
        // no assurance gate unless the endpoint opted in.
        if (
            feature.Identity.Session.Actor is not null
            && (
                token is not null
                || requirement is not null && !ImpersonationAllowed(context)
            )
        )
        {
            await DenyAsync(
                context,
                options,
                new ImpersonationRefusedError(
                    ImpersonationActions.StepUp,
                    null
                ),
                StatusCodes.Status409Conflict
            );
            return;
        }

        SessionAuthentication login = feature.Identity.Session.Authentication;
        AuthenticationActor actor = SessionActor(feature, context);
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
                when (error.Code == ImpersonationRefusedError.DefaultCode)
            {
                // A host may raise it without a client error.
                await DenyAsync(
                    context,
                    options,
                    error.ClientError
                        ?? new ImpersonationRefusedError(
                            ImpersonationActions.StepUp,
                            null
                        ),
                    StatusCodes.Status409Conflict
                );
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
            // Only now: what this request met, for packages that check the
            // enforced requirement instead of the declared metadata.
            context.Features.Set<IAssuranceVerifiedFeature>(
                new VerifiedAssurance(requirement)
            );
        }
        try
        {
            await next(context);
        }
        finally
        {
            // Only for this endpoint: an error handler or status code page
            // re-executes the pipeline on the same features.
            context.Features.Set<IAssuranceVerifiedFeature>(null);
        }
    }

    private static Task DenyAsync(
        HttpContext context,
        TasselliAssuranceOptions options,
        Error error,
        int status
    ) =>
        options.WriteDenial is { } write
            ? write(context, error, status)
            : TasselliDenials.WriteAsync(context, error, status);

    // A host authority that denies the actor or subject. ClientError keeps
    // this 0.24 code unmapped (500), so the wrapper maps it itself.
    private static Task AccessDeniedAsync(
        HttpContext context,
        TasselliAssuranceOptions options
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

    internal sealed class AssuranceRegistration;

    private sealed class VerifiedAssurance(AssuranceRequirement requirement)
        : IAssuranceVerifiedFeature
    {
        public AssuranceRequirement Requirement { get; } = requirement;
    }

    private sealed class AllowImpersonationMetadata
    {
        public static AllowImpersonationMetadata Instance { get; } = new();
    }

    private sealed class WrapperMarker
    {
        public static WrapperMarker Instance { get; } = new();
    }
}
