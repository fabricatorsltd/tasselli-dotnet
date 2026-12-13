using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;

namespace Tasselli.Authentication.AspNetCore;

// The routes of the remembered factor (RFC 0002): the user forgets the device
// they sit at, or every device they remembered.
public static partial class IdentityEndpoints
{
    // Mapped by MapTasselliIdentity only with RememberedFactor. Forgetting
    // the device the request presents only removes a privilege: possession of
    // its secret and a session of the same account are enough, so it asks for
    // no fresh factor and is not a StepUp point. Forgetting every device asks
    // a MultiFactor authentication no older than 5 minutes, a live factor for
    // a session a remembered factor admitted (its time is backdated), and is
    // held to the host's access rules alone, so a tenant rule never keeps a
    // user from it. An impersonation session is refused on both with the
    // access administration action, as the other access routes.
    private static void MapRememberedFactors(RouteGroupBuilder group)
    {
        group
            .MapDelete(
                "/remembered-factors",
                (Func<HttpContext, Task<IResult>>)(
                    http =>
                        HandleAccessAsync(http, () => ForgetAsync(http, false))
                )
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.AccessAdministration);
        group
            .MapDelete(
                "/remembered-factors/all",
                (Func<HttpContext, Task<IResult>>)(
                    http =>
                        HandleAccessAsync(http, () => ForgetAsync(http, true))
                )
            )
            .RequireAuthorization(SessionScheme)
            .RequireTasselliAssurance(
                AuthenticationAssurance.MultiFactor,
                AccessAdminFreshness,
                false,
                new TasselliAssuranceTenant(
                    _ => null,
                    null,
                    (_, _) => ValueTask.FromResult(true)
                )
            )
            .AllowImpersonation()
            .RefuseImpersonation(ImpersonationActions.AccessAdministration);
    }

    // The grant this device presents (all: false), or every grant of the
    // signed-in subject (all: true). A device that presents no grant, or the
    // grant of another account, revokes nothing and answers the same shape,
    // so the route tells nothing about a secret it was not given for this
    // account. The cookie of this browser goes either way.
    private static async Task<IResult> ForgetAsync(HttpContext http, bool all)
    {
        AuthenticationSubject subject = Feature(
            http
        ).Identity.Session.Authentication.Subject;
        IServiceProvider services = http.RequestServices;
        IRememberedFactorStore store =
            services.GetRequiredService<IRememberedFactorStore>();
        SessionHttpTransport transport =
            services.GetRequiredService<SessionHttpTransport>();
        DateTimeOffset now = Now(http);
        int revoked = await StoreAsync(async () =>
        {
            if (all)
            {
                return await store.RevokeAllAsync(
                    subject,
                    now,
                    http.RequestAborted
                );
            }
            return
                transport.ReadRememberedFactor(http) is { } secret
                && await store.FindAsync(
                    RememberedFactorAccess.Hash(secret),
                    http.RequestAborted
                )
                    is { } grant
                && grant.Subject == subject
                && await store.RevokeAsync(grant, now, http.RequestAborted)
                ? 1
                : 0;
        });
        for (int index = 0; index < revoked; index++)
        {
            AccessTelemetry.Relaxation(
                AccessRelaxation.RememberedFactor,
                RelaxationResult.Revoked
            );
        }
        if (transport.HasRememberedFactorCookie(http))
        {
            transport.ClearRememberedFactor(http);
        }
        return Ok(new { revoked });
    }
}
