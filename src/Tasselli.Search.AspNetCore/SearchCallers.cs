using System.Security.Claims;
using Tasselli.Application.Search;
using Tasselli.Kernel.AspNetCore;

namespace Tasselli.Search.AspNetCore;

/// <summary>The search caller of a Tasselli session.</summary>
public static class SearchCallers
{
    /// <summary>
    /// The caller of the Tasselli session behind the principal, with the
    /// permission binding the product's binder gave it, and Impersonated set
    /// from tasselli:actor_key. Null for any other principal (an API key, for
    /// one), for a null binding or for an invalid subject.
    /// </summary>
    public static SearchCaller? From(
        ClaimsPrincipal? user,
        PermissionBinding? binding
    )
    {
        if (binding is null || SessionPrincipal.Read(user) is not { } session)
        {
            return null;
        }
        SearchCaller caller = new(
            session.Subject,
            session.SessionId,
            binding.Actor,
            binding.Resource
        )
        {
            Impersonated = session.Impersonated,
        };
        return SearchKeys.IsCaller(caller) ? caller : null;
    }
}
