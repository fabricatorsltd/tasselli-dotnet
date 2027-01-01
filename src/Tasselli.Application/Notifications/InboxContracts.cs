using System.Collections.Immutable;
using System.Text.Json;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Notifications;

/// <summary>A product group the reader belongs to, and the instant the reader joined it.</summary>
public sealed record InboxGroup(string Key, DateTimeOffset JoinedAt);

/// <summary>The caller as the product sees it in one scope: subject, current groups and locale.</summary>
public sealed record InboxReader(
    AuthenticationSubject Subject,
    ImmutableArray<InboxGroup> Groups,
    string? Locale
)
{
    public override string ToString() => "[inbox reader]";
}

public enum InboxAudienceKind
{
    Subject = 0,
    Group = 1,
}

/// <summary>One subject, or one product group inside the publication's scope.</summary>
public sealed record InboxAudience
{
    public InboxAudienceKind Kind =>
        Subject is null ? InboxAudienceKind.Group : InboxAudienceKind.Subject;

    /// <summary>Set when Kind is Subject.</summary>
    public AuthenticationSubject? Subject { get; }

    /// <summary>Set when Kind is Group.</summary>
    public string? Group { get; }

    private InboxAudience(AuthenticationSubject? subject, string? group)
    {
        Subject = subject;
        Group = group;
    }

    public static InboxAudience ForSubject(AuthenticationSubject subject)
    {
        ArgumentNullException.ThrowIfNull(subject);
        if (
            string.IsNullOrWhiteSpace(subject.Authority)
            || subject.UserId == Guid.Empty
        )
        {
            throw new ArgumentException(
                "Invalid audience subject.",
                nameof(subject)
            );
        }
        return new(subject, null);
    }

    /// <summary>Throws unless NotificationKeys.IsKey accepts the group key.</summary>
    public static InboxAudience ForGroup(string key) =>
        NotificationKeys.IsKey(key)
            ? new(null, key)
            : throw new ArgumentException(
                "Invalid audience group key.",
                nameof(key)
            );

    public override string ToString() => "[inbox audience " + Kind + "]";
}

/// <summary>One page of a group's members; a null NextCursor ends the expansion.</summary>
public sealed record InboxGroupPage(
    ImmutableArray<AuthenticationSubject> Subjects,
    string? NextCursor
)
{
    public override string ToString() => "[inbox group page]";
}

/// <summary>A scope the caller may select, with its display label.</summary>
public sealed record InboxScopeChoice(string Scope, string Label);

/// <summary>Address (null: no mail), locale and IANA time zone of one subject.</summary>
public sealed record InboxRecipient(
    AuthenticationSubject Subject,
    string? Address,
    string? Locale,
    string? TimeZone
)
{
    public override string ToString() => "[inbox recipient]";
}

public enum InboxTone
{
    Info = 0,
    Success = 1,
    Warning = 2,
    Error = 3,
}

public enum InboxChannel
{
    InApp = 0,
    Mail = 1,

    /// <summary>A push to each device of the person, for the types that allow it.</summary>
    Push = 2,
}

/// <summary>On and Off apply to InApp and Push; Immediate, Daily, Weekly and Off apply to Mail.</summary>
public enum InboxSetting
{
    Off = 0,
    On = 1,
    Immediate = 2,
    Daily = 3,
    Weekly = 4,
}

/// <summary>The title and text of one publication in one locale, as plain text: no placeholder is replaced.</summary>
public sealed record InboxPublicationText(
    string Locale,
    string Title,
    string Text
)
{
    public override string ToString() => "[inbox publication text]";
}

/// <summary>
/// One notification to publish. SourceKey is unique per scope and publisher
/// app, so a replayed publication is a duplicate. Params holds at most 20
/// string or safe integer values in 2048 bytes. The actor is left out of the
/// audience.
/// </summary>
public sealed record InboxPublication(
    string Scope,
    string PublisherApp,
    string Type,
    InboxAudience Audience,
    string SourceKey
)
{
    public InboxTone Tone { get; init; } = InboxTone.Info;
    public JsonElement Params { get; init; }

    /// <summary>
    /// The texts of a type registered with PublisherTexts, one for each
    /// locale: each locale is one of NotificationOptions.Locales and the
    /// default one is required. A title is cut at 160 characters and a text at
    /// 1000. Empty for a type with a catalog.
    /// </summary>
    public ImmutableArray<InboxPublicationText> Texts { get; init; } = [];
    public string? Link { get; init; }
    public AuthenticationSubject? Actor { get; init; }
    public ImmutableArray<AuthenticationSubject> Mentions { get; init; } = [];

    /// <summary>
    /// What the notification is about, such as an order, so that the publisher
    /// can withdraw all of them at once: 1 to 200 characters, the same for as
    /// many publications as it likes. It needs
    /// ApplyTasselliNotificationWithdrawal. Null: it cannot be withdrawn.
    /// </summary>
    public string? WithdrawalKey { get; init; }

    /// <summary>Null uses NotificationOptions.DefaultLifetime.</summary>
    public TimeSpan? Lifetime { get; init; }

    public override string ToString() => "[inbox publication " + Type + "]";
}

/// <summary>Duplicate is true when the source key was already published; NotificationId is then the stored one.</summary>
public sealed record InboxPublishResult(Guid NotificationId, bool Duplicate);

/// <summary>
/// Context-free publication. Hosts that publish inside their own transaction
/// use the notification writer of Tasselli.Infrastructure instead.
/// </summary>
public interface IInboxPublisher
{
    /// <summary>Saves the publication in its own context; a source key race returns Duplicate.</summary>
    Task<InboxPublishResult> PublishAndSaveAsync(
        InboxPublication publication,
        CancellationToken cancellationToken = default
    );
}
