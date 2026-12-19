using System.Security.Claims;
using Tasselli.Application.Usage;

namespace Tasselli.Search.AspNetCore;

/// <summary>The usage caller of a Tasselli session.</summary>
public static class UsageCallers
{
    /// <summary>
    /// The caller of the Tasselli session behind the principal, with
    /// Impersonated set from tasselli:actor_key. A product that calls
    /// IUsageMemory.RecordAsync from its own code builds the caller with this
    /// method: a caller built by hand would miss the flag, and staff would
    /// write into the person's memory. Null for any other principal.
    /// </summary>
    public static UsageCaller? From(ClaimsPrincipal? user)
    {
        if (SessionPrincipal.Read(user) is not { } session)
        {
            return null;
        }
        UsageCaller caller = new(session.Subject, session.SessionId)
        {
            Impersonated = session.Impersonated,
        };
        return UsageKeys.IsCaller(caller) ? caller : null;
    }
}
