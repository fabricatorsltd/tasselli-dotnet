using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.OpenIdConnect;

internal static class OidcImpersonation
{
    internal const string LinkAction = "foundation.login-provider-link";

    // Linking a provider inside an impersonation session would attach a
    // staff-controlled identity to the target: 409 Impersonation.ActorRefused.
    // Without an authority, or an actor it can resolve, the product's own
    // linking authorization applies as before.
    internal static async Task RefuseLinkAsync(
        HttpContext http,
        OidcLoginContext context
    )
    {
        if (
            context.Purpose != OidcLoginPurpose.Link
            || http.RequestServices.GetService<IStrongAuthenticationAuthority>()
                is not { } authority
        )
        {
            return;
        }
        AuthenticationActor actor;
        try
        {
            actor = await authority.GetActorAsync(http.RequestAborted);
        }
        catch (StrongAuthenticationException)
        {
            return;
        }
        if (actor.Impersonator is not null)
        {
            throw StrongAuthenticationException.ImpersonationRefused(
                LinkAction
            );
        }
    }
}
