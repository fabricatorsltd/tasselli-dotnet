using System.Collections.Immutable;

namespace Fabricators.Application.Security.StrongAuthentication;

/// <summary>A staff subject asking to act as Target. ReasonCode is a product code, 1 to 64 of [A-Za-z0-9._-].</summary>
public sealed record ImpersonationRequest(
    AuthenticationSubject Actor,
    AuthenticationSubject Target,
    string ApplicationId,
    string ReasonCode
)
{
    /// <summary>The staff subject's resolved principal roles.</summary>
    public ImmutableArray<string> ActorRoles { get; init; } = [];

    /// <summary>The target's resolved principal roles, so the product can refuse a more privileged target.</summary>
    public ImmutableArray<string> TargetRoles { get; init; } = [];
}

/// <summary>A product grant; MaximumLifetime is clamped to 1 minute and FoundationImpersonationOptions.MaximumLifetime.</summary>
public sealed record ImpersonationGrant(TimeSpan MaximumLifetime);

/// <summary>
/// Product authorization of an impersonation. Null denies (403
/// AccessDenied). Record the reason in product audit. Deny staff-to-staff by
/// default. Called at start and again at every refresh; null at refresh ends
/// the session.
/// </summary>
public interface IImpersonationAuthorizer
{
    Task<ImpersonationGrant?> AuthorizeAsync(
        ImpersonationRequest request,
        CancellationToken cancellationToken
    );
}

/// <summary>An impersonation session a store revoked in a cascade (staff revoke-all or revoke-others, a password write, a subject invalidation, a revocation by the target), reported once after the commit.</summary>
public sealed record EndedImpersonation(
    AuthenticationSubject Staff,
    AuthenticationSubject Target,
    Guid SessionId
)
{
    /// <summary>The product reason code given at start.</summary>
    public string? ReasonCode { get; init; }
}

/// <summary>The staff subject of an impersonation session and the staff session it replaced (revoked at start).</summary>
public sealed record SessionActor(AuthenticationSubject Subject, Guid SessionId)
{
    /// <summary>The product reason code given at start.</summary>
    public string? ReasonCode { get; init; }
}

/// <summary>
/// Store request for IInteractiveSessionStore.StartImpersonationAsync.
/// ActorSession carries the staff authentication to copy (its session, its
/// elevation or the step-up proof redeemed for the request).
/// </summary>
public sealed record ImpersonationStart(
    SessionState ActorSession,
    AuthenticationSubject Target,
    string ApplicationId,
    SessionClient Client,
    string RequestHash,
    SessionCredentials Credentials,
    SessionPolicy TargetPolicy,
    DateTimeOffset Now,
    TimeSpan AccessLifetime,
    TimeSpan AbsoluteLifetime,
    TimeSpan RetryWindow
)
{
    /// <summary>The product reason code, stored with the session for the authorizer at refresh.</summary>
    public string ReasonCode { get; init; } = "";

    public override string ToString() => "[impersonation start]";
}
