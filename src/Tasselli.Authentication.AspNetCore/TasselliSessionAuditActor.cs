using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>
/// The audit actor of the current request's Tasselli session, read from
/// the session the FoundationSession handler authenticated
/// (SessionHttpIdentityFeature). In an impersonation session the staff
/// subject is the actor and the impersonated subject is OnBehalfOfKey, so
/// the entry names the human present. SessionId is the session that carried
/// the request (the impersonation session, not the staff member's own one).
/// Null outside an authenticated session request: background work uses
/// IAuditScope.RunAs.
/// </summary>
public sealed class TasselliSessionAuditActorSource(IHttpContextAccessor http)
    : IAuditActorSource
{
    public ValueTask<AuditActor?> GetCurrentAsync(
        CancellationToken cancellationToken
    )
    {
        if (
            http.HttpContext?.Features.Get<SessionHttpIdentityFeature>()
            is not { } feature
        )
        {
            return ValueTask.FromResult<AuditActor?>(null);
        }
        SessionState session = feature.Identity.Session;
        AuthenticationSubject owner = session.Authentication.Subject;
        AuthenticationSubject present = session.Actor?.Subject ?? owner;
        return ValueTask.FromResult<AuditActor?>(
            new AuditActor(
                AuthenticationRules.SubjectKey(present),
                AuditActorKind.User
            )
            {
                OnBehalfOfKey = session.Actor is null
                    ? null
                    : AuthenticationRules.SubjectKey(owner),
                SessionId = session.Id,
                ContextKey = session.ContextId,
            }
        );
    }
}

public static class TasselliSessionAuditActorRegistration
{
    /// <summary>
    /// Makes the Tasselli session the audit actor source. Replaces an
    /// IAuditActorSource registered before; AddTasselliAuditTrail adds its
    /// RunAs-only source only when none exists, so the two calls work in
    /// either order. IAuditScope.RunAs still wins over the session.
    /// </summary>
    public static IServiceCollection AddTasselliAuditSessionActor(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddHttpContextAccessor();
        services.RemoveAll<IAuditActorSource>();
        services.AddSingleton<
            IAuditActorSource,
            TasselliSessionAuditActorSource
        >();
        return services;
    }
}
