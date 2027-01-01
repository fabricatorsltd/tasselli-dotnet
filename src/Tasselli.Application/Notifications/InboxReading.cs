using System.Collections.Immutable;
using System.Security.Claims;

namespace Tasselli.Application.Notifications;

/// <summary>One visible notification in the reader's language; Locale names the stored text it uses.</summary>
public sealed record InboxItem(
    Guid Id,
    string Type,
    InboxTone Tone,
    string Title,
    string Text,
    string? Link,
    string Locale,
    DateTimeOffset CreatedAt,
    bool Read
)
{
    public override string ToString() => "[inbox item " + Type + "]";
}

/// <summary>
/// A page of the merged list, newest first. Unread is capped at 999 with
/// UnreadCapped set; NextAfter is the opaque cursor of the next page, null
/// on the last one.
/// </summary>
public sealed record InboxPage(
    ImmutableArray<InboxItem> Items,
    int Unread,
    bool UnreadCapped,
    string? NextAfter
)
{
    public override string ToString() => "[inbox page]";
}

/// <summary>The unread count, at most 999; Capped is true when more are unread.</summary>
public sealed record InboxUnread(int Unread, bool Capped);

/// <summary>Digest switch, hour (0 to 23) and ISO weekday (1 is Monday, 7 is Sunday) of one scope.</summary>
public sealed record InboxDigestSettings(bool Enabled, int Hour, int Weekday)
{
    /// <summary>The settings of a subject without a stored row: enabled, 08:00, Monday.</summary>
    public static InboxDigestSettings Default { get; } = new(true, 8, 1);

    public bool IsValid() => Hour is >= 0 and <= 23 && Weekday is >= 1 and <= 7;
}

/// <summary>The effective settings of one type; a channel the type does not allow is Off.</summary>
public sealed record InboxTypePreference(
    string Type,
    string? Category,
    bool Mandatory,
    InboxSetting InApp,
    InboxSetting Mail
)
{
    /// <summary>The setting of the push, null for a type that does not allow it.</summary>
    public InboxSetting? Push { get; init; }
}

/// <summary>The digest settings and the visible types of one scope.</summary>
public sealed record InboxPreferences(
    InboxDigestSettings Digest,
    ImmutableArray<InboxTypePreference> Types
)
{
    public override string ToString() => "[inbox preferences]";
}

/// <summary>
/// The caller's inbox in one product scope, merged with the account scope.
/// Every call resolves the reader through IInboxAccess before any database
/// opens. A scope that is malformed or under "tasselli:", a null reader, a
/// scope without a database, an unknown or invisible notification or type
/// throw Notifications.NotFound; a malformed cursor, limit or setting throws
/// Notifications.InvalidSetting; a preference write on a mandatory type and
/// the removal of an unread mandatory notification throw
/// Notifications.Mandatory.
/// </summary>
public interface INotificationInbox
{
    /// <summary>One page, newest first; limit is 1 to 50 and after is the previous page's NextAfter.</summary>
    Task<InboxPage> ListAsync(
        ClaimsPrincipal principal,
        string scope,
        string? after,
        int limit,
        CancellationToken cancellationToken = default
    );

    Task<InboxUnread> UnreadAsync(
        ClaimsPrincipal principal,
        string scope,
        CancellationToken cancellationToken = default
    );

    /// <summary>Marks one visible notification read in the database that holds it; idempotent.</summary>
    Task MarkReadAsync(
        ClaimsPrincipal principal,
        string scope,
        Guid id,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// Removes one visible notification from the inbox of the caller only, for
    /// good: the others of a group keep it. Removing it again changes nothing.
    /// A mandatory one that was not read yet throws Notifications.Mandatory.
    /// </summary>
    /// <param name="principal">The caller.</param>
    /// <param name="scope">The product scope.</param>
    /// <param name="id">The notification.</param>
    /// <param name="cancellationToken">Stops the call.</param>
    /// <returns>A task that ends once it is removed.</returns>
    Task RemoveAsync(
        ClaimsPrincipal principal,
        string scope,
        Guid id,
        CancellationToken cancellationToken = default
    ) => throw new NotSupportedException();

    /// <summary>
    /// Marks everything visible now as read: a watermark at the newest
    /// visible row in the scope and one in the account scope. A row committed
    /// later with an older creation instant counts as read.
    /// </summary>
    Task ReadAllAsync(
        ClaimsPrincipal principal,
        string scope,
        CancellationToken cancellationToken = default
    );

    /// <summary>The digest settings and the registered types the reader may see in the scope.</summary>
    Task<InboxPreferences> PreferencesAsync(
        ClaimsPrincipal principal,
        string scope,
        CancellationToken cancellationToken = default
    );

    /// <summary>Stores the reader's setting for one type and channel in the scope.</summary>
    Task SetPreferenceAsync(
        ClaimsPrincipal principal,
        string scope,
        string type,
        InboxChannel channel,
        InboxSetting setting,
        CancellationToken cancellationToken = default
    );

    /// <summary>Stores the reader's digest settings in the scope.</summary>
    Task SetDigestAsync(
        ClaimsPrincipal principal,
        string scope,
        InboxDigestSettings settings,
        CancellationToken cancellationToken = default
    );
}
