using System.Globalization;
using System.Security.Claims;
using Tasselli.Application.Presence;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.Security;

namespace Tasselli.Presence.AspNetCore;

// The presence caller of a Tasselli session, read from the identity the
// session scheme wrote. An API key principal or another scheme carries no
// session id and yields no caller, and so does a restricted session, which a
// host route group with AllowRestrictedSession() would otherwise let through.
internal static class PresenceCallers
{
    // The claims InteractiveSessionHandler writes; frozen, a test compares
    // them with InteractiveSessionDefaults.
    internal const string SessionScheme = "TasselliSession";
    internal const string AuthorityClaim = "tasselli:authority";
    internal const string SessionIdClaim = "tasselli:session_id";
    internal const string ActorKeyClaim = "tasselli:actor_key";
    internal const string RestrictionClaim = "tasselli:session_restriction";

    public static PresenceCaller? From(ClaimsPrincipal? user)
    {
        ClaimsIdentity? identity = user?.Identities.FirstOrDefault(identity =>
            identity.IsAuthenticated
            && string.Equals(
                identity.AuthenticationType,
                SessionScheme,
                StringComparison.Ordinal
            )
        );
        if (
            identity?.FindFirst(AuthorityClaim)?.Value is not { } authority
            || identity.HasClaim(claim => claim.Type == RestrictionClaim)
            || !Guid.TryParse(
                identity.FindFirst(TasselliClaimTypes.UserId)?.Value,
                CultureInfo.InvariantCulture,
                out Guid userId
            )
            || !Guid.TryParseExact(
                identity.FindFirst(SessionIdClaim)?.Value,
                "N",
                out Guid sessionId
            )
        )
        {
            return null;
        }
        PresenceCaller caller = new(
            new AuthenticationSubject(authority, userId),
            sessionId
        )
        {
            Impersonated = identity.FindFirst(ActorKeyClaim) is not null,
        };
        return PresenceKeys.IsCaller(caller) ? caller : null;
    }
}
