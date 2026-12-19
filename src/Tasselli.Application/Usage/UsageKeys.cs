using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Tasselli.Application.Notifications;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Usage;

/// <summary>Grammar and caps of usage keys, and the subject, scope and tenant keys of the rows.</summary>
public static partial class UsageKeys
{
    public const int MaximumIdLength = 200;

    /// <summary>The length of a subject, scope or tenant key: 64 lowercase hex characters.</summary>
    public const int HashLength = 64;

    /// <summary>A defined kind and an id of 1 to 200 of [A-Za-z0-9._:-].</summary>
    public static bool IsKey(UsageKey key) =>
        Enum.IsDefined(key.Kind)
        && key.Id is { Length: > 0 and <= MaximumIdLength }
        && IdFormat().IsMatch(key.Id);

    /// <summary>A valid notification subject and a non-empty session id.</summary>
    public static bool IsCaller(UsageCaller? caller) =>
        caller is not null
        && NotificationKeys.IsSubject(caller.Subject)
        && caller.SessionId != Guid.Empty;

    /// <summary>
    /// The usage key of a search result: kind Record and the id
    /// "{type}:{id}", at most 193 characters. Throws ArgumentException for a
    /// type or id that breaks the hit grammar.
    /// </summary>
    public static UsageKey ForResult(string type, string id)
    {
        if (
            !Search.SearchKeys.IsHitType(type) || !Search.SearchKeys.IsHitId(id)
        )
        {
            throw new ArgumentException("Invalid result.", nameof(type));
        }
        return new UsageKey(UsageKind.Record, type + ":" + id);
    }

    /// <summary>The account key of the subject: the key of the subject erasure and of InboxRealtimeGroups.SubjectKey.</summary>
    public static string SubjectKey(AuthenticationSubject subject) =>
        InboxRealtimeGroups.SubjectKey(subject);

    /// <summary>
    /// The lowercase hex SHA-256 of "usage", tenant, company and app, each
    /// prefixed by its UTF-8 byte length as four big-endian bytes. Throws
    /// ArgumentException for an invalid scope.
    /// </summary>
    public static string ScopeKey(WorkScope scope)
    {
        if (!WorkScopes.IsValid(scope))
        {
            throw new ArgumentException("Invalid scope.", nameof(scope));
        }
        return Hash("usage", scope.Tenant, scope.Company, scope.App);
    }

    /// <summary>
    /// The lowercase hex SHA-256 of "usage-tenant" and the tenant, each
    /// prefixed by its UTF-8 byte length. Throws ArgumentException for an
    /// invalid tenant.
    /// </summary>
    public static string TenantKey(string tenant)
    {
        if (!WorkScopes.IsSegment(tenant))
        {
            throw new ArgumentException("Invalid tenant.", nameof(tenant));
        }
        return Hash("usage-tenant", tenant);
    }

    private static string Hash(params string[] segments)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Span<byte> length = stackalloc byte[4];
        foreach (string segment in segments)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(segment);
            BinaryPrimitives.WriteInt32BigEndian(length, bytes.Length);
            hash.AppendData(length);
            hash.AppendData(bytes);
        }
        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    [GeneratedRegex("^[A-Za-z0-9._:-]+\\z")]
    private static partial Regex IdFormat();
}
