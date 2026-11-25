using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Kernel.AspNetCore;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Fabricators.Authentication.AspNetCore;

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
    /// Authentication.InvalidInput. Same group conventions as
    /// MapFoundationIdentity. Requires AddFoundationIdentity,
    /// FoundationIdentityOptions.Impersonation.Enabled and an
    /// IImpersonationAuthorizer; otherwise throws InvalidOperationException
    /// here.
    /// </summary>
    public static RouteGroupBuilder MapFoundationImpersonation(
        this IEndpointRouteBuilder endpoints,
        string prefix = "/auth/identity"
    )
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        IServiceProvider services = endpoints.ServiceProvider;
        if (services.GetService<IdentityRegistration>() is null)
        {
            throw new InvalidOperationException(
                "Call AddFoundationIdentity before MapFoundationImpersonation."
            );
        }
        FoundationImpersonationOptions options = services
            .GetRequiredService<IOptions<FoundationIdentityOptions>>()
            .Value.Impersonation;
        if (!options.Enabled)
        {
            throw new InvalidOperationException(
                "MapFoundationImpersonation needs FoundationIdentityOptions.Impersonation.Enabled; enable it once every node runs 0.26."
            );
        }
        if (
            !services
                .GetRequiredService<IServiceProviderIsService>()
                .IsService(typeof(IImpersonationAuthorizer))
        )
        {
            throw new InvalidOperationException(
                "MapFoundationImpersonation needs an IImpersonationAuthorizer."
            );
        }
        RouteGroupBuilder group = endpoints
            .MapGroup(prefix)
            .RequireCors(InteractiveSessionDefaults.IdentityCors)
            .WithFoundationDenials();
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
                .RequireFoundationAssurance(
                    AuthenticationAssurance.MultiFactor,
                    options.StartFreshness,
                    allowElevation: true
                )
                // So a nested start reaches its own refusal below.
                .AllowImpersonation();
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
            AuthenticationRules.Text(input.UserId, 256)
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
        // The staff member's own MFA policy must be met to start.
        AuthenticationRequirements requirements = await services
            .GetRequiredService<AuthenticationPolicyEvaluator>()
            .RequirementsAsync(
                staff,
                false,
                session.Authentication.Assurance,
                cancellationToken
            )
            ?? throw AuthenticationPolicyEvaluator.Denied();
        if (requirements.SetupRequired)
        {
            throw new StrongAuthenticationException(
                "Authentication.MfaSetupRequired"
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
        TimeSpan maximum = services
            .GetRequiredService<IOptions<FoundationIdentityOptions>>()
            .Value.Impersonation.MaximumLifetime;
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
