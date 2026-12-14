using System.Collections.Immutable;
using System.Security.Claims;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Presence;

/// <summary>
/// What people have open, named by the product. Tasselli never interprets it:
/// it only validates it and hashes it into the resource key.
/// </summary>
public sealed record PresenceResource(
    string Tenant,
    string Company,
    string App,
    string ResourceType,
    string ResourceId
)
{
    public override string ToString() => "[presence resource]";
}

/// <summary>The caller's tenant, company and app, from trusted server-side context.</summary>
public sealed record PresenceScope(string Tenant, string Company, string App)
{
    public override string ToString() => "[presence scope]";
}

/// <summary>Viewing, or Editing with unsaved changes.</summary>
public enum PresenceState
{
    Viewing = 0,
    Editing = 1,
}

/// <summary>The authenticated subject and session of a presence call.</summary>
public sealed record PresenceCaller(
    AuthenticationSubject Subject,
    Guid SessionId
)
{
    /// <summary>True in an impersonation session: the caller reads presence and never writes entries.</summary>
    public bool Impersonated { get; init; }

    public override string ToString() => "[presence caller]";
}

/// <summary>One client on one resource, as the store keeps it.</summary>
public sealed record PresenceEntry(
    AuthenticationSubject Subject,
    Guid SessionId,
    string ClientId,
    PresenceState State,
    string Group,
    DateTimeOffset JoinedAt,
    DateTimeOffset SeenAt,
    DateTimeOffset ExpiresAt
)
{
    public override string ToString() => "[presence entry]";
}

/// <summary>
/// One subject present on the resource. State is Editing when any live entry
/// of the subject is Editing; Self marks the caller's own subject in another
/// client, and is false in an impersonation session.
/// </summary>
public sealed record PresenceViewer(
    AuthenticationSubject Subject,
    PresenceState State,
    bool Self
)
{
    public override string ToString() => "[presence viewer]";
}

/// <summary>
/// The subjects present on a resource, ordered by authority, then user id;
/// Truncated when rows or viewers were cut; BeatInterval tells the page when
/// to beat again.
/// </summary>
public sealed record PresenceSnapshot(
    ImmutableArray<PresenceViewer> Viewers,
    bool Truncated,
    TimeSpan BeatInterval
);

/// <summary>
/// Document presence: beats, leaves and reads of one caller. Failures throw
/// PresenceException.
/// </summary>
public interface IPresence
{
    /// <summary>Joins or refreshes the caller's client on the resource and returns the snapshot.</summary>
    Task<PresenceSnapshot> BeatAsync(
        PresenceCaller caller,
        PresenceResource resource,
        string clientId,
        PresenceState state,
        CancellationToken cancellationToken = default
    );

    /// <summary>Removes the caller's client from the resource; answers the same whether it was present or not.</summary>
    Task LeaveAsync(
        PresenceCaller caller,
        PresenceResource resource,
        string clientId,
        CancellationToken cancellationToken = default
    );

    /// <summary>Returns the snapshot without writing; without a client id every entry of the caller's subject counts as Self.</summary>
    Task<PresenceSnapshot> ReadAsync(
        PresenceCaller caller,
        PresenceResource resource,
        string? clientId,
        CancellationToken cancellationToken = default
    );
}

/// <summary>
/// The authorizer's answer: whether the subject may see the resource, the
/// presence group of its entries and the groups it may see. VisibleGroups
/// need not contain Group.
/// </summary>
public sealed record PresenceAccess(
    bool Allowed,
    string Group,
    IReadOnlySet<string> VisibleGroups
)
{
    /// <summary>The group of PresenceAccess.Shared, "shared".</summary>
    public const string DefaultGroup = "shared";

    /// <summary>Refused: an unknown resource as well as a forbidden one.</summary>
    public static PresenceAccess Denied { get; } =
        new(false, "", ImmutableHashSet<string>.Empty);

    /// <summary>Everyone in the group "shared", seeing "shared".</summary>
    public static PresenceAccess Shared { get; } =
        new(
            true,
            DefaultGroup,
            ImmutableHashSet.Create(StringComparer.Ordinal, DefaultGroup)
        );
}

/// <summary>The product's decision on who may see a resource, and in which presence group.</summary>
public interface IPresenceAuthorizer
{
    /// <summary>Denied for an unknown resource as well as a forbidden one. Called once per request, never per entry.</summary>
    ValueTask<PresenceAccess> AuthorizeAsync(
        AuthenticationSubject subject,
        PresenceResource resource,
        CancellationToken cancellationToken
    );
}

/// <summary>The caller's tenant, company and app from trusted context, never from the request body.</summary>
public interface IPresenceScopeSource
{
    /// <summary>The scope of the caller; null refuses.</summary>
    ValueTask<PresenceScope?> ResolveAsync(
        ClaimsPrincipal user,
        CancellationToken cancellationToken
    );
}

/// <summary>
/// Sends a content-free presence.changed notice to the watchers of one
/// presence group of one resource. The resource key is
/// PresenceKeys.ResourceKey; PresenceRealtimeGroups.Name names the hub group.
/// </summary>
public interface IPresenceNoticeChannel
{
    Task SendAsync(
        string resourceKey,
        string group,
        RealtimeNotice notice,
        CancellationToken cancellationToken
    );
}
