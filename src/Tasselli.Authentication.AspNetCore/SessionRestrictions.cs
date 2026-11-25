using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>Endpoint opt-in that admits restricted sessions of the listed kinds, or of any kind when none is listed.</summary>
public interface IAllowRestrictedSessionMetadata
{
    IReadOnlyList<SessionRestrictionKind> Kinds { get; }
}

[AttributeUsage(
    AttributeTargets.Class | AttributeTargets.Method,
    AllowMultiple = false
)]
public sealed class AllowRestrictedSessionAttribute
    : Attribute,
        IAllowRestrictedSessionMetadata
{
    public IReadOnlyList<SessionRestrictionKind> Kinds { get; }

    public AllowRestrictedSessionAttribute(
        params SessionRestrictionKind[] kinds
    )
    {
        ArgumentNullException.ThrowIfNull(kinds);
        if (kinds.Any(kind => !Enum.IsDefined(kind)))
        {
            throw new ArgumentOutOfRangeException(nameof(kinds));
        }
        Kinds = [.. kinds.Distinct()];
    }
}

/// <summary>Succeeds only for an authenticated TasselliSession without a restriction.</summary>
public sealed class UnrestrictedSessionRequirement : IAuthorizationRequirement;

public sealed class UnrestrictedSessionHandler
    : AuthorizationHandler<UnrestrictedSessionRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        UnrestrictedSessionRequirement requirement
    )
    {
        SessionHttpIdentityFeature? feature = (
            context.Resource as HttpContext
        )?.Features.Get<SessionHttpIdentityFeature>();
        if (feature is { Identity.Session.Restriction: null })
        {
            context.Succeed(requirement);
        }
        else if (feature is not null)
        {
            context.Fail(
                new TasselliAuthorizationFailureReason(
                    this,
                    Error.Forbidden(
                        "Authentication.SessionRestricted",
                        "The session is restricted."
                    )
                )
            );
        }
        else
        {
            context.Fail();
        }
        return Task.CompletedTask;
    }
}

public static class SessionRestrictionExtensions
{
    /// <summary>Admits restricted TasselliSession requests on these endpoints; every other endpoint rejects them during authentication.</summary>
    public static TBuilder AllowRestrictedSession<TBuilder>(
        this TBuilder builder,
        params SessionRestrictionKind[] kinds
    )
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        var metadata = new AllowRestrictedSessionAttribute(kinds);
        builder.Add(endpoint => endpoint.Metadata.Add(metadata));
        return builder;
    }

    /// <summary>Adds a TasselliSession requirement that denies restricted sessions even where AllowRestrictedSession applies.</summary>
    public static TBuilder RequireUnrestrictedSession<TBuilder>(
        this TBuilder builder
    )
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.RequireAuthorization(policy =>
            policy.RequireUnrestrictedSession()
        );
    }

    public static AuthorizationPolicyBuilder RequireUnrestrictedSession(
        this AuthorizationPolicyBuilder policy
    )
    {
        ArgumentNullException.ThrowIfNull(policy);
        return policy
            .AddAuthenticationSchemes(InteractiveSessionDefaults.Scheme)
            .RequireAuthenticatedUser()
            .AddRequirements(new UnrestrictedSessionRequirement());
    }

    // AllowRestrictedSession() with no kinds admits every kind; an empty
    // configured set must refuse them all, even under an outer
    // AllowRestrictedSession() on a parent group, so it adds the sentinel.
    internal static TBuilder AllowRestrictedSessionKinds<TBuilder>(
        this TBuilder builder,
        IList<SessionRestrictionKind> kinds
    )
        where TBuilder : IEndpointConventionBuilder
    {
        if (kinds.Count > 0)
        {
            return builder.AllowRestrictedSession([.. kinds]);
        }
        builder.Add(endpoint =>
            endpoint.Metadata.Add(RefuseRestrictedSessionMetadata.Instance)
        );
        return builder;
    }
}

// The most specific restriction opt-in of an endpoint whose configured set is
// empty: InteractiveSessionHandler admits no restricted session under it.
internal sealed class RefuseRestrictedSessionMetadata
    : IAllowRestrictedSessionMetadata
{
    public static readonly RefuseRestrictedSessionMetadata Instance = new();

    public IReadOnlyList<SessionRestrictionKind> Kinds => [];
}
