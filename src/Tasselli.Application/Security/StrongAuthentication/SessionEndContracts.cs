using System.Security.Cryptography;
using System.Text;

namespace Tasselli.Application.Security.StrongAuthentication;

/// <summary>
/// One or more sessions that a committed write ended. SessionId names one
/// session of Subject; null ends every session of Subject except
/// KeepSessionId. Reason is one of the SessionEndReasons values.
/// </summary>
public sealed record SessionEnd(
    AuthenticationSubject Subject,
    Guid? SessionId,
    Guid? KeepSessionId,
    DateTimeOffset EndedAt,
    string Reason
)
{
    public override string ToString() => "[session end]";
}

/// <summary>The SessionEnd.Reason values Tasselli publishes.</summary>
public static class SessionEndReasons
{
    public const string Logout = "Logout";
    public const string Revoked = "Revoked";
    public const string RevokedOthers = "RevokedOthers";
    public const string Invalidated = "Invalidated";
    public const string Impersonation = "Impersonation";
    public const string Replay = "Replay";
    public const string Password = "Password";
    public const string Factors = "Factors";
    public const string Erased = "Erased";

    /// <summary>The session was raised to MultiFactor after a factor enrollment and its earlier credentials ended; the session itself lives on.</summary>
    public const string Raised = "Raised";

    /// <summary>The session was ended by an access policy decision at refresh: a host Deny or a host RequireMultiFactor on a session below MultiFactor.</summary>
    public const string AccessPolicy = "AccessPolicy";
}

/// <summary>
/// Receives every SessionEnd after its write committed, awaited with a 2
/// second limit. Failures and timeouts are counted and swallowed, so a channel
/// never fails or stalls a revocation.
/// </summary>
public interface ISessionEndChannel
{
    Task PublishAsync(SessionEnd end, CancellationToken cancellationToken);
}

/// <summary>
/// A session end channel that removes stored data of the ended sessions and
/// closes no hub connection. The realtime start check ignores it when it looks
/// for a channel that reaches every hub process.
/// </summary>
public interface ISessionEndCleanup : ISessionEndChannel;

// The account key K of a subject, the same text AuthenticationRules.SubjectKey
// returns, for packages that match it without the authentication package.
internal static class SessionSubjectKeys
{
    internal static string Of(AuthenticationSubject subject) =>
        Convert.ToHexStringLower(
            SHA256.HashData(
                Encoding.UTF8.GetBytes(
                    subject.Authority + "\0" + subject.UserId.ToString("D")
                )
            )
        );
}

// Set by the realtime registry on the request it builds to authenticate a
// hub connection again; StoreOnly skips the principal source.
internal sealed class SessionReauthenticationFeature(bool storeOnly)
{
    internal bool StoreOnly { get; } = storeOnly;
}
