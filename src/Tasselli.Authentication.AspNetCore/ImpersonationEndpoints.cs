using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.AspNetCore;

public static partial class IdentityEndpoints
{
    /// <summary>
    /// Maps POST /impersonation/{browser|native} under prefix: a staff session
    /// with a fresh MultiFactor authentication (StartFreshness; a step-up
    /// proof in the step-up header or the elevation counts) starts a session
    /// as body userId for reasonCode. The grant replaces the caller's
    /// credentials (browser cookies) and the staff session is revoked; ending
    /// or expiry leaves the client signed out. Refusals: nested 409
    /// Impersonation.ActorRefused, staff MFA setup pending 403
    /// Authentication.MfaSetupRequired, product denial or an unknown target
    /// 403 Authentication.AccessDenied, the actor as target 400
    /// Authentication.InvalidInput. With AddTasselliAccess the StepUp point is
    /// evaluated again once the target is known, before the authorizer or any
    /// session: a Deny is 403 Authentication.AccessDenied, a factor the staff
    /// authentication does not meet 401 Authentication.StepUpRequired, and an
    /// unreadable policy or an access row that cannot be written 503
    /// Authentication.AccessPolicyUnavailable. Maps also POST
    /// /impersonation/{browser|native}/end, without a body: it ends the
    /// impersonation of the calling session, clears its browser cookies and
    /// answers signInRequired, because the staff session is never given back;
    /// any other session gets 409 Impersonation.NotActive and stays. Same
    /// group conventions as MapTasselliIdentity. Requires AddTasselliIdentity,
    /// TasselliIdentityOptions.Impersonation.Enabled and an
    /// IImpersonationAuthorizer; otherwise throws InvalidOperationException
    /// here.
    /// </summary>
    public static RouteGroupBuilder MapTasselliImpersonation(
        this IEndpointRouteBuilder endpoints,
        string prefix = "/auth/identity"
    )
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        IServiceProvider services = endpoints.ServiceProvider;
        if (services.GetService<IdentityRegistration>() is null)
        {
            throw new InvalidOperationException(
                "Call AddTasselliIdentity before MapTasselliImpersonation."
            );
        }
        TasselliImpersonationOptions options = services
            .GetRequiredService<IOptions<TasselliIdentityOptions>>()
            .Value.Impersonation;
        if (!options.Enabled)
        {
            throw new InvalidOperationException(
                "MapTasselliImpersonation needs TasselliIdentityOptions.Impersonation.Enabled; enable it once every node runs 0.26."
            );
        }
        if (
            !services
                .GetRequiredService<IServiceProviderIsService>()
                .IsService(typeof(IImpersonationAuthorizer))
        )
        {
            throw new InvalidOperationException(
                "MapTasselliImpersonation needs an IImpersonationAuthorizer."
            );
        }
        RouteServices.Require(
            endpoints,
            nameof(MapTasselliImpersonation),
            typeof(InteractiveSessionService),
            typeof(SessionHttpTransport)
        );
        RouteGroupBuilder group = endpoints
            .MapGroup(prefix)
            .RequireCors(InteractiveSessionDefaults.IdentityCors)
            .WithTasselliDenials();
        foreach (
            (string path, SessionProfile profile) in new[]
            {
                ("browser", SessionProfile.Browser),
                ("native", SessionProfile.Native),
            }
        )
        {
            group
                .MapPost(
                    "/impersonation/" + path,
                    (
                        HttpContext http,
                        InteractiveSessionService sessions,
                        SessionHttpTransport transport
                    ) =>
                        HandleAsync(http, () =>
                            StartImpersonationAsync(
                                http,
                                sessions,
                                transport,
                                profile
                            )
                        )
                )
                .RequireAuthorization(SessionScheme)
                .RequireTasselliAssurance(
                    AuthenticationAssurance.MultiFactor,
                    options.StartFreshness,
                    allowElevation: true
                )
                // So a nested start reaches its own refusal below.
                .AllowImpersonation()
                // The start asks a fresh authentication: never the longer
                // step-up age of a zone.
                .WithMetadata(NoZoneStepUp.Instance);
            group
                .MapPost(
                    "/impersonation/" + path + "/end",
                    (
                        HttpContext http,
                        InteractiveSessionService sessions,
                        SessionHttpTransport transport
                    ) =>
                        HandleAsync(http, () =>
                            EndImpersonationAsync(
                                http,
                                sessions,
                                transport,
                                profile
                            )
                        )
                )
                .RequireAuthorization(SessionScheme)
                // A product restriction of the target applies inside the
                // impersonation and must not close the exit.
                .AllowRestrictedSession();
        }
        return group;
    }

    private static async Task<IResult> StartImpersonationAsync(
        HttpContext http,
        InteractiveSessionService sessions,
        SessionHttpTransport transport,
        SessionProfile profile
    )
    {
        SessionHttpIdentityFeature feature = Feature(http);
        SessionState session = feature.Identity.Session;
        if (session.Actor is not null)
        {
            throw StrongAuthenticationException.ImpersonationRefused(
                ImpersonationActions.Nested
            );
        }
        if (feature.Client.Profile != profile)
        {
            throw new StrongAuthenticationException(
                "Authentication.ClientRejected"
            );
        }
        ImpersonationInput input =
            await SessionEndpoints.ReadAsync<ImpersonationInput>(http);
        AuthenticationSubject staff = session.Authentication.Subject;
        var target = new AuthenticationSubject(
            staff.Authority,
            AuthenticationRules.ParseUserId(input.UserId)
        );
        if (
            target == staff
            || !ImpersonationActions.ValidReason(input.ReasonCode)
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );
        }
        IServiceProvider services = http.RequestServices;
        CancellationToken cancellationToken = http.RequestAborted;
        TasselliImpersonationOptions options = services
            .GetRequiredService<IOptions<TasselliIdentityOptions>>()
            .Value.Impersonation;
        // The staff member's own MFA policy must be met to start.
        AuthenticationPolicyEvaluator evaluator =
            services.GetRequiredService<AuthenticationPolicyEvaluator>();
        string? clientId = TasselliAssurance.NativeClientId(feature.Client);
        AuthenticationRequirements requirements =
            await evaluator.RequirementsAsync(
                staff,
                false,
                session.Authentication.Assurance,
                clientId,
                cancellationToken
            ) ?? throw AuthenticationPolicyEvaluator.Denied();
        if (requirements.SetupRequired)
        {
            throw StrongAuthenticationException.MfaSetupRequired(
                await evaluator.FactorElsewhereAsync(
                    staff,
                    clientId,
                    cancellationToken
                )
            );
        }
        ISessionPrincipalSource principals =
            services.GetRequiredService<ISessionPrincipalSource>();
        string applicationId = session.ApplicationId;
        SessionPrincipal staffPrincipal = await principals.ResolveAsync(
            staff,
            applicationId,
            cancellationToken
        ) ?? throw AuthenticationPolicyEvaluator.Denied();
        SessionPrincipal targetPrincipal = await principals.ResolveAsync(
            target,
            applicationId,
            cancellationToken
        ) ?? throw AuthenticationPolicyEvaluator.Denied();
        // The policy of the network and the roles of both people, before the
        // product's authorizer or any session.
        await ImpersonationAccess.RequireStartAsync(
            http,
            session,
            staffPrincipal,
            targetPrincipal,
            StaffAuthentication(http, session)
        );
        ImpersonationGrant grant = await services
            .GetRequiredService<IImpersonationAuthorizer>()
            .AuthorizeAsync(
                new(staff, target, applicationId, input.ReasonCode)
                {
                    ActorRoles = staffPrincipal.Roles,
                    TargetRoles = targetPrincipal.Roles,
                },
                cancellationToken
            )
            ?? throw AuthenticationPolicyEvaluator.Denied();
        TimeSpan maximum = options.MaximumLifetime;
        TimeSpan lifetime =
            grant.MaximumLifetime < TimeSpan.FromMinutes(1)
                ? TimeSpan.FromMinutes(1)
            : grant.MaximumLifetime > maximum ? maximum
            : grant.MaximumLifetime;
        SessionGrant started = await sessions.StartImpersonationAsync(
            new(
                session with
                {
                    Authentication = StaffAuthentication(http, session),
                },
                feature.Identity.Roles
            ),
            target,
            input.ReasonCode,
            input.RequestId,
            feature.Client,
            new(lifetime),
            cancellationToken
        );
        return Ok(await SessionEndpoints.GrantAsync(http, transport, started));
    }

    // The exit of an impersonation. The staff session was revoked at the start
    // and published as ended, and nothing inside an impersonation can prove
    // the staff member again, so the client is signed out: a credential that
    // may only act as the target never becomes a staff session.
    private static async Task<IResult> EndImpersonationAsync(
        HttpContext http,
        InteractiveSessionService sessions,
        SessionHttpTransport transport,
        SessionProfile profile
    )
    {
        SessionHttpIdentityFeature feature = Feature(http);
        if (feature.Client.Profile != profile)
        {
            throw new StrongAuthenticationException(
                "Authentication.ClientRejected"
            );
        }
        // Checked before the revoke, which would end an ordinary session.
        if (feature.Identity.Session.Actor is null)
        {
            return Failure(
                http,
                Error.Conflict(
                    "Impersonation.NotActive",
                    "The session is not an impersonation."
                )
            );
        }
        await sessions.RevokeAsync(
            transport.AccessToken(http, feature.Client),
            feature.Client,
            cancellationToken: http.RequestAborted
        );
        if (profile == SessionProfile.Browser)
        {
            SessionEndpoints.ClearBrowser(http, transport);
        }
        return Ok(new { signInRequired = true });
    }

    // The staff authentication the impersonation copies: the step-up proof
    // redeemed for this request, else a current elevation that is stronger,
    // else the session's own login.
    private static SessionAuthentication StaffAuthentication(
        HttpContext http,
        SessionState session
    )
    {
        SessionAuthentication login = session.Authentication;
        if (
            Scope(http).StepUp is { } proof
            && proof.Subject == login.Subject
            && AuthenticationRules.Meets(proof.Assurance, login.Assurance)
        )
        {
            return login with
            {
                Assurance = proof.Assurance,
                AuthenticatedAt = proof.AuthenticatedAt,
            };
        }
        DateTimeOffset now = http
            .RequestServices.GetRequiredService<TimeProvider>()
            .GetUtcNow();
        return
            session.Elevation is { } elevation
            && elevation.ExpiresAt > now
            && !AuthenticationRules.Meets(login.Assurance, elevation.Assurance)
            ? login with
            {
                Method = elevation.Method,
                Assurance = elevation.Assurance,
                AuthenticatedAt = elevation.AuthenticatedAt,
            }
            : login;
    }

    private sealed record ImpersonationInput(
        string UserId,
        string ReasonCode,
        string RequestId
    );
}
