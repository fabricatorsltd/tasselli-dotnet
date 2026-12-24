using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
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
        services.TryAddScoped(AccountChangeRegistration.Scope);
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
    /// RequireTasselliAssurance for an endpoint that knows its tenant: with
    /// access policy registered, the wrapper evaluates that tenant's
    /// TenantEntry and StepUp rules, whichever context the session has
    /// selected, before it redeems a proof. tenant reads the tenant id from
    /// the request (a route value, a query string) exactly as the handler
    /// reads it, so both name the same tenant, and returns null to fall back
    /// to the selected context; an empty id is 400
    /// Authentication.InvalidInput. The subject must belong to the tenant
    /// (IAuthenticationFactsSource.GetTenantAsync), else the answer is 403
    /// Authentication.AccessDenied before any tenant policy is read. A
    /// RequireTasselliTenantMfaAsync for the same tenant on the request reuses
    /// these decisions. The endpoints fail to build when more than one tenant
    /// delegate applies to an endpoint, from the endpoint or its groups, and
    /// with AddTasselliAccess but without AddTasselliIdentity. Without
    /// AddTasselliAccess the delegate is never called and this is
    /// RequireTasselliAssurance.
    /// </summary>
    public static TBuilder RequireTasselliAssurance<TBuilder>(
        this TBuilder builder,
        AuthenticationAssurance level,
        TimeSpan maximumAge,
        bool allowElevation,
        Func<HttpContext, string?> tenant
    )
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(tenant);
        return RequireTasselliAssurance(
            builder,
            level,
            maximumAge,
            allowElevation,
            new TasselliAssuranceTenant(tenant, null)
        );
    }

    /// <summary>
    /// Redeems a step-up proof sent in the step-up header for this request
    /// without requiring one; downstream StrongAuthenticationService calls see
    /// its assurance. With AddTasselliAccess the endpoint is a StepUp point,
    /// with or without a proof: a Deny is 403 Authentication.AccessDenied and
    /// an unreadable policy 503 before anything is redeemed, and the level
    /// and age a factor rule asks hold the proof and every assurance check of
    /// the request, factor management included once the subject has a
    /// factor.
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
    /// AddTasselliIdentity. With AddTasselliAccess it then evaluates the
    /// tenant's TenantEntry and StepUp rules (and the host's) for the session:
    /// a Deny is 403 Authentication.AccessDenied, a factor the session's own
    /// login does not meet at entry is 401 Authentication.MfaLoginRequired, and
    /// a StepUp rule's level or age that the request's assurance does not meet
    /// is 401 Authentication.StepUpRequired; on an endpoint whose tenant
    /// delegate named the same tenant, the wrapper's decisions stand. On an
    /// endpoint that has not redeemed a step-up proof (no
    /// RequireTasselliAssurance or AcceptTasselliStepUp), a proof in the
    /// step-up header is redeemed here, once per request and only when such a
    /// StepUp rule matched; one that is invalid answers 400
    /// Authentication.InvalidProof and an unreadable policy 503
    /// Authentication.AccessPolicyUnavailable. Throws
    /// StrongAuthenticationException: Authentication.Unauthorized (401)
    /// without a session, Authentication.AccessDenied (403) for an unknown or
    /// denied tenant, Authentication.MfaSetupRequired (403) or
    /// Authentication.MfaLoginRequired (401).
    /// </summary>
    public static async Task RequireTasselliTenantMfaAsync(
        this HttpContext http,
        string tenantId
    )
    {
        ArgumentNullException.ThrowIfNull(http);
        SessionHttpIdentityFeature feature =
            http.Features.Get<SessionHttpIdentityFeature>()
            ?? throw SessionRequired();
        // Membership and the product's own rule first: a tenant the subject
        // does not belong to answers before any gate or tenant store work.
        AuthenticationTenantFacts tenant = await http
            .RequestServices.GetRequiredService<AuthenticationPolicyEvaluator>()
            .RequireTenantFactsAsync(
                feature.Identity,
                tenantId,
                http.RequestAborted
            );
        await StepUpAccess.RequireTenantAsync(http, feature, tenantId, tenant);
    }

    /// <summary>Authentication.Unauthorized answered as 401: the request has no Tasselli session.</summary>
    internal static StrongAuthenticationException SessionRequired() =>
        new("Authentication.Unauthorized")
        {
            MappedError = Error.Unauthorized(
                "Authentication.Unauthorized",
                "A Tasselli session is required."
            ),
        };

    // The overload of this package's own routes: the tenant's membership may
    // be the host's own predicate (the access admin routes ask
    // AuthorizeTenantAdmin) instead of the product's tenant facts.
    internal static TBuilder RequireTasselliAssurance<TBuilder>(
        this TBuilder builder,
        AuthenticationAssurance level,
        TimeSpan maximumAge,
        bool allowElevation,
        TasselliAssuranceTenant tenant
    )
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.Add(endpoint => endpoint.Metadata.Add(tenant));
        return Protect(
            builder,
            new(new AssuranceRequirement(level, maximumAge), allowElevation)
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
            ClientId = NativeClientId(feature.Client),
        };
    }

    // The client a device key counts for: a native session's, never a
    // browser's.
    internal static string? NativeClientId(SessionClient client) =>
        client.Profile == SessionProfile.Native ? client.ClientId : null;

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
        )
        {
            DeviceKeys = DeviceKeySupport.From(services),
            AccountChanges = AccountChangeSupport.From(services),
            StepUpLimit = new(() => StepUpLimit.From(services)),
        };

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
            // One tenant delegate per endpoint, from the endpoint or its
            // groups: there is no fold of two tenants to define.
            if (endpoint.Metadata.OfType<TasselliAssuranceTenant>().Count() > 1)
            {
                throw new InvalidOperationException(
                    "More than one RequireTasselliAssurance tenant delegate applies to "
                        + endpoint.DisplayName
                        + ". Declare one."
                );
            }
            // With access, the tenant delegate's membership is read through
            // the identity services; without them every request would fail,
            // so the endpoint fails to build instead.
            if (
                endpoint
                    .Metadata.OfType<TasselliAssuranceTenant>()
                    .SingleOrDefault()
                    is { ReadsFacts: true }
                && endpoint.ApplicationServices.GetService<IServiceProviderIsService>()
                    is { } known
                && known.IsService(typeof(AccessGateState))
                && !known.IsService(typeof(AuthenticationPolicyEvaluator))
            )
            {
                throw new InvalidOperationException(
                    "RequireTasselliAssurance with a tenant delegate needs AddTasselliIdentity when AddTasselliAccess is registered, to read the subject's tenant membership: "
                        + endpoint.DisplayName
                        + "."
                );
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

        // The StepUp point, before any proof is redeemed and on every
        // endpoint, an accept-only one with or without a proof included: a
        // Deny or an unreadable policy leaves the proof unspent, and a factor
        // or an age the rule asks joins the requirement the proof and an
        // elevation window are both held to, and the floor every later
        // assurance check of the request is held to.
        ZoneStepUpAge? longer;
        try
        {
            (requirement, allowElevation, longer) =
                await StepUpAccess.RequireAsync(
                    context,
                    feature,
                    requirement,
                    allowElevation,
                    token is not null
                );
        }
        catch (StrongAuthenticationException error)
            when (error.Code == "Authentication.AccessDenied")
        {
            await AccessDeniedAsync(context, options);
            return;
        }
        catch (StrongAuthenticationException error)
            when (error.Code == "Authentication.MfaLoginRequired")
        {
            // The entry rules of the tenant the endpoint names.
            await DenyAsync(
                context,
                options,
                Error.Unauthorized(
                    error.Code,
                    "A multi-factor login is required for this tenant."
                ),
                StatusCodes.Status401Unauthorized
            );
            return;
        }
        catch (StrongAuthenticationException error)
            when (error.Code == AccessPolicyUnavailableError.DefaultCode)
        {
            await DenyAsync(
                context,
                options,
                new AccessPolicyUnavailableError(),
                StatusCodes.Status503ServiceUnavailable
            );
            return;
        }
        catch (StrongAuthenticationException error)
            when (error.Code == "Authentication.InvalidInput")
        {
            // A tenant delegate that refuses the request's tenant id.
            await DenyAsync(
                context,
                options,
                Error.Failure(error.Code, "The request is malformed."),
                StatusCodes.Status400BadRequest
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
            VerifiedAuthentication? verified = null;
            scope.StepUpHeaderRedeemed = true;
            try
            {
                // An account change route in FreshFactor mode (RFC 0010)
                // takes only an account change proof, which raises no actor;
                // its checks read it from the scope.
                if (
                    context
                        .GetEndpoint()
                        ?.Metadata.GetMetadata<AccountChangeRouteMetadata>()
                        is not null
                    && await authentication.AccountChangeRuleAsync(
                        login.Subject,
                        cancellationToken
                    )
                        is { FreshFactor: true }
                )
                {
                    scope.SetAccountChange(
                        await scope.RunAsAsync(actor, () =>
                            authentication.RedeemAccountChangeAsync(
                                proof,
                                login.Subject,
                                cancellationToken
                            )
                        )
                    );
                }
                else
                {
                    // Accept-only endpoints hold the proof to the host policy
                    // and to the floor a StepUp access rule raised.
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
            // Null: an authentic proof below the level, spent; the request
            // goes on as one without a proof and gets its answer.
            if (verified is not null)
            {
                scope.SetStepUp(
                    verified,
                    login.Assurance,
                    feature.Client.Binding
                );
            }
        }
        TenantAdmitted? marked = TenantAccess.Marked(context);
        if (requirement is not null || marked is not null)
        {
            try
            {
                // The check passed only because of the longer age: its row
                // is written before the request goes on, else it is refused.
                if (
                    requirement is not null
                    && await scope.RunAsAsync(actor, () =>
                        authentication.RequireCurrentAssuranceAsync(
                            requirement,
                            allowElevation,
                            longer,
                            cancellationToken
                        )
                    )
                    && !await ZoneStepUpAccess.UsedAsync(
                        context,
                        feature.Identity.Session,
                        longer!
                    )
                )
                {
                    throw AccessGateExtensions.Unavailable();
                }
                // The StepUp rules of the tenant the endpoint runs in, which
                // an accept-only endpoint is held to as well and an elevation
                // window never meets: the decisions above, not new ones.
                if (marked is not null)
                {
                    await StepUpAccess.RequireTenantAsync(
                        context,
                        feature,
                        marked.TenantId,
                        marked.Facts
                    );
                }
            }
            catch (StrongAuthenticationException error)
                when (error.Code == "Authentication.AccessDenied")
            {
                await AccessDeniedAsync(context, options);
                return;
            }
            catch (StrongAuthenticationException error)
                when (error.Code == AccessPolicyUnavailableError.DefaultCode)
            {
                await DenyAsync(
                    context,
                    options,
                    new AccessPolicyUnavailableError(),
                    StatusCodes.Status503ServiceUnavailable
                );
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
        }
        if (requirement is not null)
        {
            // Only now: what this request met, for packages that check the
            // enforced requirement instead of the declared metadata.
            context.Features.Set<IAssuranceVerifiedFeature>(
                new VerifiedAssurance(requirement)
            );
        }
        TenantAccess.Checked(context);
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

/// <summary>
/// The tenant an endpoint's assurance check evaluates (RequireTasselliAssurance
/// with a tenant delegate). Select returns the tenant id of the request or null
/// to fall back to the selected context, and may throw
/// Authentication.InvalidInput for a malformed one. Authorize, when set, is
/// the caller's own membership check, asked before any tenant policy is read;
/// it may hold the caller to the host rules alone. HostAdmin, when set, holds
/// a caller it admits to the host rules alone on a request that names no
/// tenant, so no selected context applies there.
/// </summary>
internal sealed class TasselliAssuranceTenant(
    Func<HttpContext, string?> select,
    Func<
        HttpContext,
        string,
        CancellationToken,
        ValueTask<TenantAdmission>
    >? authorize,
    Func<HttpContext, CancellationToken, ValueTask<bool>>? hostAdmin = null
)
{
    internal Func<
        HttpContext,
        CancellationToken,
        ValueTask<bool>
    >? HostAdmin { get; } = hostAdmin;

    internal Func<HttpContext, string?> Select { get; } = select;

    internal Func<
        HttpContext,
        string,
        CancellationToken,
        ValueTask<TenantAdmission>
    >? Authorize { get; } = authorize;

    // The public overload: the subject's membership is the product's tenant
    // facts, read through the identity services.
    internal bool ReadsFacts => Authorize is null && HostAdmin is null;
}
