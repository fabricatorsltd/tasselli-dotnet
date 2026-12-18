using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.AspNetCore;

// Set by Tasselli on its own account change routes: in FreshFactor mode the
// step-up header there is redeemed as an account change proof, which raises
// no actor, and every other proof is refused unspent.
internal sealed class AccountChangeRouteMetadata
{
    internal static AccountChangeRouteMetadata Instance { get; } = new();
}

// RFC 0010 on the routes the assurance wrapper does not cover.
internal static class AccountChangeAccess
{
    internal const string Purpose = "accountChange";

    // POST /password: in FreshFactor mode the step-up header holds the
    // account change proof of the change; in Session mode the header is left
    // alone, as before.
    internal static async Task RedeemAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature
    )
    {
        IServiceProvider services = http.RequestServices;
        string header = services
            .GetService<IOptions<TasselliAssuranceOptions>>()
            ?.Value.StepUpHeader
            ?? new TasselliAssuranceOptions().StepUpHeader;
        StringValues values = http.Request.Headers[header];
        AuthenticationActorScope scope =
            services.GetRequiredService<AuthenticationActorScope>();
        if (values.Count == 0 || scope.StepUpHeaderRedeemed)
        {
            return;
        }
        StrongAuthenticationService authentication = TasselliAssurance.Service(
            services,
            null,
            scope
        );
        AuthenticationSubject subject = feature
            .Identity
            .Session
            .Authentication
            .Subject;
        if (
            await authentication.AccountChangeRuleAsync(
                subject,
                http.RequestAborted
            )
            is not { FreshFactor: true }
        )
        {
            return;
        }
        if (values.Count > 1)
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );
        }
        scope.StepUpHeaderRedeemed = true;
        scope.SetAccountChange(
            await scope.RunAsAsync(
                TasselliAssurance.SessionActor(feature, http),
                () =>
                    authentication.RedeemAccountChangeAsync(
                        values[0]!,
                        subject,
                        http.RequestAborted
                    )
            )
        );
    }

    // The purpose of a step-up or reauthentication: null or accountChange;
    // anything else is Authentication.InvalidInput.
    internal static bool Requested(string? purpose) =>
        purpose switch
        {
            null => false,
            Purpose => true,
            _ => throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            ),
        };

    // A PasswordChangeRequired session reaches the step-up routes only for an
    // account change proof in FreshFactor mode (decision 5); anything else is
    // Authentication.SessionRestricted (403). Other sessions, and a kind the
    // host admits there itself, pass.
    internal static async Task RequireRestrictedPurposeAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        TasselliIdentityRouteOptions routes,
        Func<Task<bool>> accountChange
    )
    {
        if (
            feature.Identity.Session.Restriction
                is not { Kind: SessionRestrictionKind.PasswordChangeRequired }
            || routes.SetupKinds.Contains(
                SessionRestrictionKind.PasswordChangeRequired
            )
        )
        {
            return;
        }
        if (
            !await accountChange()
            || await TasselliAssurance
                .Service(http.RequestServices, null)
                .AccountChangeRuleAsync(
                    feature.Identity.Session.Authentication.Subject,
                    http.RequestAborted
                )
                is not { FreshFactor: true }
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.SessionRestricted"
            );
        }
    }

    // The kinds a step-up route admits: the configured ones and, when the
    // identity routes let PasswordChangeRequired sessions repair, that kind,
    // which RequireRestrictedPurposeAsync holds to the account change purpose.
    // An empty configured set still admits no restricted session.
    internal static SessionRestrictionKind[] StepUpKinds(
        TasselliIdentityRouteOptions routes
    ) =>
        routes.SetupKinds.Count > 0
        && routes.RepairKinds.Contains(
            SessionRestrictionKind.PasswordChangeRequired
        )
        && !routes.SetupKinds.Contains(
            SessionRestrictionKind.PasswordChangeRequired
        )
            ?
            [
                .. routes.SetupKinds,
                SessionRestrictionKind.PasswordChangeRequired,
            ]
            : [.. routes.SetupKinds];
}
