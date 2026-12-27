using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Tasselli.Application.Notifications;

namespace Tasselli.Application.Presence;

/// <summary>Grammar and caps of presence resources, client ids and groups, and the resource key.</summary>
public static partial class PresenceKeys
{
    /// <summary>Tenant, company and app: the CacheScope segment cap.</summary>
    public const int MaximumScopeLength = 200;

    public const int MaximumResourceTypeLength = 64;
    public const int MaximumResourceIdLength = 128;
    public const int MinimumClientIdLength = 16;
    public const int MaximumClientIdLength = 64;
    public const int MaximumGroupLength = 32;
    public const int MaximumVisibleGroups = 16;

    // The entries of one subject a store reads for one resource. Two: when one
    // is the caller's own client, the other still says what the subject does.
    internal const int EntriesPerSubject = 2;

    /// <summary>The length of a resource key: 64 lowercase hex characters.</summary>
    public const int ResourceKeyLength = 64;

    /// <summary>
    /// Tenant, company and app of 1 to 200 characters, not blank, without
    /// control characters; a resource type of 1 to 64 of [a-z0-9.-] starting
    /// with a letter or digit; a resource id of 1 to 128 of [A-Za-z0-9._:-].
    /// </summary>
    public static bool IsResource(PresenceResource? resource) =>
        resource is not null
        && IsScopeSegment(resource.Tenant)
        && IsScopeSegment(resource.Company)
        && IsScopeSegment(resource.App)
        && resource.ResourceType
            is { Length: > 0 and <= MaximumResourceTypeLength }
        && ResourceTypeFormat().IsMatch(resource.ResourceType)
        && resource.ResourceId is { Length: > 0 and <= MaximumResourceIdLength }
        && ResourceIdFormat().IsMatch(resource.ResourceId);

    /// <summary>16 to 64 of [A-Za-z0-9_-].</summary>
    public static bool IsClientId(string? value) =>
        value
            is { Length: >= MinimumClientIdLength and <= MaximumClientIdLength }
        && ClientIdFormat().IsMatch(value);

    /// <summary>A defined PresenceState.</summary>
    public static bool IsState(PresenceState state) =>
        state is PresenceState.Viewing or PresenceState.Editing;

    /// <summary>1 to 32 of [a-z0-9.-].</summary>
    public static bool IsGroup(string? value) =>
        value is { Length: > 0 and <= MaximumGroupLength }
        && GroupFormat().IsMatch(value);

    /// <summary>
    /// Not null; when allowed, a valid group and at most 16 valid visible
    /// groups. A denied answer is not checked further.
    /// </summary>
    public static bool IsAccess(PresenceAccess? access) =>
        access is not null
        && (
            !access.Allowed
            || IsGroup(access.Group)
                && access.VisibleGroups is { Count: <= MaximumVisibleGroups }
                && access.VisibleGroups.All(IsGroup)
        );

    /// <summary>A valid notification subject and a non-empty session id.</summary>
    public static bool IsCaller(PresenceCaller? caller) =>
        caller is not null
        && NotificationKeys.IsSubject(caller.Subject)
        && caller.SessionId != Guid.Empty;

    /// <summary>
    /// The lowercase hex SHA-256 of "presence", tenant, company, app, resource
    /// type and resource id, each prefixed by its UTF-8 byte length as four
    /// big-endian bytes. Throws ArgumentException unless IsResource accepts
    /// resource.
    /// </summary>
    public static string ResourceKey(PresenceResource resource)
    {
        if (!IsResource(resource))
        {
            throw new ArgumentException("Invalid resource.", nameof(resource));
        }
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Span<byte> length = stackalloc byte[4];
        foreach (
            string segment in (string[])
                [
                    "presence",
                    resource.Tenant,
                    resource.Company,
                    resource.App,
                    resource.ResourceType,
                    resource.ResourceId,
                ]
        )
        {
            byte[] bytes = Encoding.UTF8.GetBytes(segment);
            BinaryPrimitives.WriteInt32BigEndian(length, bytes.Length);
            hash.AppendData(length);
            hash.AppendData(bytes);
        }
        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    // The CacheScope.Key segment rules, so a scope that passes here also
    // passes there.
    private static bool IsScopeSegment(string? value) =>
        value is { Length: > 0 and <= MaximumScopeLength }
        && !string.IsNullOrWhiteSpace(value)
        && !value.Any(char.IsControl);

    [GeneratedRegex("^[a-z0-9][a-z0-9.-]*\\z")]
    private static partial Regex ResourceTypeFormat();

    [GeneratedRegex("^[A-Za-z0-9._:-]+\\z")]
    private static partial Regex ResourceIdFormat();

    [GeneratedRegex("^[A-Za-z0-9_-]+\\z")]
    private static partial Regex ClientIdFormat();

    [GeneratedRegex("^[a-z0-9.-]+\\z")]
    private static partial Regex GroupFormat();
}
