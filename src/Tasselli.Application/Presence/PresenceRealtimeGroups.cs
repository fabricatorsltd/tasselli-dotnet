using System.Security.Cryptography;
using System.Text;

namespace Tasselli.Application.Presence;

/// <summary>
/// The SignalR group names of presence notices. The presence hub joins them
/// and the hub notice channel sends to them; a product hub that relays
/// presence notices uses the same names. They never reach a client.
/// </summary>
public static class PresenceRealtimeGroups
{
    public const string Prefix = "tasselli-presence:";

    /// <summary>
    /// Prefix and the lowercase hex SHA-256 of the resource key and the
    /// presence group joined by "\n". Throws ArgumentException for a key that
    /// is not 64 lowercase hex characters or an invalid group.
    /// </summary>
    public static string Name(string resourceKey, string group)
    {
        if (
            resourceKey is not { Length: PresenceKeys.ResourceKeyLength }
            || !resourceKey.All(char.IsAsciiHexDigitLower)
        )
        {
            throw new ArgumentException(
                "Invalid resource key.",
                nameof(resourceKey)
            );
        }
        if (!PresenceKeys.IsGroup(group))
        {
            throw new ArgumentException("Invalid group.", nameof(group));
        }
        return Prefix
            + Convert.ToHexStringLower(
                SHA256.HashData(
                    Encoding.UTF8.GetBytes(resourceKey + "\n" + group)
                )
            );
    }

    /// <summary>The group name of a resource: Name(PresenceKeys.ResourceKey(resource), group).</summary>
    public static string Name(PresenceResource resource, string group) =>
        Name(PresenceKeys.ResourceKey(resource), group);
}
