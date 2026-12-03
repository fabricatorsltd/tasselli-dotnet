using System.Security.Cryptography;
using System.Text;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Notifications;

/// <summary>
/// The SignalR group names of the notification hub. The hub joins them and
/// the realtime channel sends to them; they never reach a client.
/// </summary>
public static class InboxRealtimeGroups
{
    public const string Prefix = "tasselli-inbox:";

    /// <summary>
    /// Prefix and the lowercase hex SHA-256 of authority, scope, kind
    /// ("subject" or "group") and key joined by "\n". Authority is
    /// NotificationOptions.CatalogAuthority; key is the audience key the store
    /// keeps: SubjectKey for a subject, the group key for a group.
    /// </summary>
    public static string Name(
        string authority,
        string scope,
        InboxAudienceKind kind,
        string key
    )
    {
        ArgumentNullException.ThrowIfNull(authority);
        ArgumentException.ThrowIfNullOrEmpty(scope);
        ArgumentException.ThrowIfNullOrEmpty(key);
        string name = kind switch
        {
            InboxAudienceKind.Subject => "subject",
            InboxAudienceKind.Group => "group",
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };
        return Prefix
            + Convert.ToHexStringLower(
                SHA256.HashData(
                    Encoding.UTF8.GetBytes(
                        authority + "\n" + scope + "\n" + name + "\n" + key
                    )
                )
            );
    }

    /// <summary>
    /// The audience key the store keeps for a subject: the lowercase hex
    /// SHA-256 of the authority, a 0x00 byte and the "D" text of the user id.
    /// Throws ArgumentException unless NotificationKeys.IsSubject accepts
    /// subject.
    /// </summary>
    public static string SubjectKey(AuthenticationSubject subject)
    {
        if (!NotificationKeys.IsSubject(subject))
        {
            throw new ArgumentException("Invalid subject.", nameof(subject));
        }
        return Convert.ToHexStringLower(
            SHA256.HashData(
                Encoding.UTF8.GetBytes(
                    subject.Authority + "\0" + subject.UserId.ToString("D")
                )
            )
        );
    }
}
