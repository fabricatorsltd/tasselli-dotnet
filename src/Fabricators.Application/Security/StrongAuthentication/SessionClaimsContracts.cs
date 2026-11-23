using System.Text.Json;

namespace Fabricators.Application.Security.StrongAuthentication;

/// <summary>The session a session assertion is issued for.</summary>
public sealed record SessionClaimsRequest(
    AuthenticationSubject Subject,
    string ApplicationId,
    Guid SessionId
)
{
    /// <summary>The selected product context (team); null when none.</summary>
    public string? ContextId { get; init; }

    /// <summary>The staff subject in an impersonation session.</summary>
    public AuthenticationSubject? Actor { get; init; }
}

/// <summary>Opaque product claims, 2 KB or less serialized. Foundation never reads them.</summary>
public sealed record SessionClaims(JsonElement? Product);

/// <summary>
/// Product port for session assertions. Null from GetAsync omits product
/// claims; it never ends the session (that is the facts port's job).
/// </summary>
public interface ISessionClaimsSource
{
    Task<SessionClaims?> GetAsync(
        SessionClaimsRequest request,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Whether the subject may select this context (team) id; false gives
    /// 403 AccessDenied at selection and clears the selection at refresh.
    /// actor is set in an impersonation session.
    /// </summary>
    Task<bool> CanSelectContextAsync(
        AuthenticationSubject subject,
        string applicationId,
        string contextId,
        AuthenticationSubject? actor,
        CancellationToken cancellationToken
    );
}
