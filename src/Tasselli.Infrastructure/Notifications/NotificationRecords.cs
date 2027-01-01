using Tasselli.Application.Notifications;

namespace Tasselli.Infrastructure.Notifications;

/// <summary>
/// One notification. AudienceKey is the subject key for a Subject audience
/// and the group key for a Group; ActorKey is the author's subject key.
/// Params is the publication's raw JSON text.
/// </summary>
public sealed class NotificationRecord
{
    public Guid Id { get; set; }
    public string Scope { get; set; } = "";
    public string PublisherApp { get; set; } = "";
    public string Type { get; set; } = "";
    public InboxTone Tone { get; set; }
    public InboxAudienceKind AudienceKind { get; set; }
    public string AudienceKey { get; set; } = "";
    public string? ActorKey { get; set; }
    public string SourceKey { get; set; } = "";
    public string? Params { get; set; }
    public string? Link { get; set; }
    public bool Mandatory { get; set; }
    public long CreatedUtcTicks { get; set; }
    public long ExpiresUtcTicks { get; set; }

    public override string ToString() => "[notification record]";
}

/// <summary>The title and text of a notification in one locale.</summary>
public sealed class NotificationTextRecord
{
    public Guid NotificationId { get; set; }
    public string Locale { get; set; } = "";
    public string Title { get; set; } = "";
    public string Text { get; set; } = "";

    /// <summary>The revision of the catalog snapshot the patterns came from.</summary>
    public string? CatalogRevision { get; set; }

    public override string ToString() => "[notification text record]";
}

/// <summary>A subject mentioned by a notification.</summary>
public sealed class NotificationMentionRecord
{
    public Guid NotificationId { get; set; }
    public string SubjectKey { get; set; } = "";

    public override string ToString() => "[notification mention record]";
}

/// <summary>One notification a subject has read, or has removed from its inbox.</summary>
public sealed class NotificationReadRecord
{
    /// <summary>The ReadUtcTicks of a notification the subject removed: no read has this instant.</summary>
    // The last instant there is: a host can map the ticks to a date, and a row
    // without an instant is a read.
    public const long Removed = 3_155_378_975_999_999_999;

    public string SubjectKey { get; set; } = "";
    public Guid NotificationId { get; set; }
    public long ReadUtcTicks { get; set; }

    public override string ToString() => "[notification read record]";
}

/// <summary>
/// A subject's read-all watermark in one scope: every notification of the
/// scope at or before (ReadBeforeUtcTicks, ReadBeforeId) is read.
/// </summary>
public sealed class NotificationReadMarkRecord
{
    public string SubjectKey { get; set; } = "";
    public string Scope { get; set; } = "";
    public long ReadBeforeUtcTicks { get; set; }
    public Guid ReadBeforeId { get; set; }

    public override string ToString() => "[notification read mark record]";
}

public enum NotificationDeliveryChannel
{
    Realtime = 0,
    Mail = 1,
    Push = 2,
}

public enum NotificationDeliveryState
{
    Pending = 0,
    Leased = 1,
    Done = 2,
    Dropped = 3,
    Failed = 4,
}

/// <summary>One channel's delivery of a notification, claimed by the dispatcher.</summary>
public sealed class NotificationDeliveryRecord
{
    public Guid Id { get; set; }
    public Guid NotificationId { get; set; }
    public NotificationDeliveryChannel Channel { get; set; }
    public NotificationDeliveryState State { get; set; }
    public Guid? LeaseToken { get; set; }
    public long? LeaseExpiresUtcTicks { get; set; }

    /// <summary>The fan-out position, opaque to the store.</summary>
    public string? Cursor { get; set; }
    public int Attempts { get; set; }
    public long DueUtcTicks { get; set; }

    /// <summary>An error code, never a message.</summary>
    public string? LastError { get; set; }

    /// <summary>The address of a Tasselli security notification, cleared when the delivery ends.</summary>
    public string? SnapshotAddress { get; set; }

    public override string ToString() => "[notification delivery record]";
}

public enum NotificationRecipientMode
{
    Immediate = 0,
    Digest = 1,
}

public enum NotificationRecipientState
{
    Pending = 0,
    Done = 1,
    Skipped = 2,
}

/// <summary>One subject of a mail delivery; Id is the mail deduplication key.</summary>
public sealed class NotificationRecipientRecord
{
    public Guid Id { get; set; }
    public Guid DeliveryId { get; set; }
    public string SubjectKey { get; set; } = "";
    public NotificationRecipientMode Mode { get; set; }
    public NotificationRecipientState State { get; set; }
    public Guid? MailItemId { get; set; }
    public Guid? DigestId { get; set; }

    public override string ToString() => "[notification recipient record]";
}

public enum NotificationDigestState
{
    Pending = 0,
    Leased = 1,
    Done = 2,
    Skipped = 3,
    Failed = 4,
}

/// <summary>One digest mail of a subject in a scope for one period.</summary>
public sealed class NotificationDigestRecord
{
    public Guid Id { get; set; }
    public string SubjectKey { get; set; } = "";
    public string Scope { get; set; } = "";
    public string PeriodKey { get; set; } = "";
    public long DueUtcTicks { get; set; }
    public NotificationDigestState State { get; set; }
    public int ItemCount { get; set; }
    public Guid? LeaseToken { get; set; }
    public long? LeaseExpiresUtcTicks { get; set; }
    public int Attempts { get; set; }
    public Guid? MailItemId { get; set; }

    /// <summary>An error code, never a message.</summary>
    public string? LastError { get; set; }

    /// <summary>
    /// The authority and user id of the subject, which the send passes to the
    /// product ports (the key is a hash); cleared when the digest ends.
    /// </summary>
    public string? SubjectAuthority { get; set; }

    /// <summary>The user id of the subject, kept and cleared with SubjectAuthority.</summary>
    public Guid? SubjectUserId { get; set; }

    public override string ToString() => "[notification digest record]";
}

/// <summary>A subject's stored setting for one type and channel in one scope.</summary>
public sealed class NotificationPreferenceRecord
{
    public string SubjectKey { get; set; } = "";
    public string Scope { get; set; } = "";
    public string Type { get; set; } = "";
    public InboxChannel Channel { get; set; }
    public InboxSetting Setting { get; set; }
    public long UpdatedUtcTicks { get; set; }

    public override string ToString() => "[notification preference record]";
}

/// <summary>
/// A subject's digest settings in one scope; without a row the digest is
/// enabled at 08:00 on Monday. EnabledChangedUtcTicks is written only when
/// Enabled changes.
/// </summary>
public sealed class NotificationDigestSettingRecord
{
    public string SubjectKey { get; set; } = "";
    public string Scope { get; set; } = "";
    public bool Enabled { get; set; }
    public int Hour { get; set; }

    /// <summary>ISO 8601: 1 is Monday, 7 is Sunday.</summary>
    public int Weekday { get; set; }
    public long? EnabledChangedUtcTicks { get; set; }
    public long UpdatedUtcTicks { get; set; }

    public override string ToString() => "[notification digest setting record]";
}

public enum NotificationPushState
{
    Pending = 0,
    Leased = 1,
    Sent = 2,

    /// <summary>Read or turned off before the send, or the device is no longer the person's.</summary>
    Skipped = 3,

    /// <summary>Too old to be of use.</summary>
    Dropped = 4,
    Gone = 5,
    Refused = 6,
    Failed = 7,

    /// <summary>Sent, and waits to be taken off the device.</summary>
    Removing = 8,
    RemovalLeased = 9,

    /// <summary>The removal is on its way to the device.</summary>
    Removed = 10,

    /// <summary>Pending, of a type that is PushUrgent: claimed apart from the others.</summary>
    PendingUrgent = 11,
}

/// <summary>One push of a delivery to one device of a subject, in the table of ApplyTasselliNotificationPush.</summary>
public sealed class NotificationPushRecord
{
    public Guid Id { get; set; }
    public Guid DeliveryId { get; set; }
    public Guid NotificationId { get; set; }
    public string SubjectKey { get; set; } = "";

    /// <summary>The SHA-256 of the device reference of the host, in hexadecimal; the reference itself is not stored.</summary>
    public string DeviceHash { get; set; } = "";

    /// <summary>The locale of the person, or null.</summary>
    public string? Locale { get; set; }
    public NotificationPushState State { get; set; }
    public int Attempts { get; set; }
    public long DueUtcTicks { get; set; }

    /// <summary>The push is not sent from this instant on; once it is sent, it is not taken off the device from this instant on.</summary>
    public long ExpiresUtcTicks { get; set; }

    /// <summary>The notification was withdrawn or removed while the push was being sent: once sent, it is taken off the device.</summary>
    public bool RemovalRequested { get; set; }
    public Guid? LeaseToken { get; set; }
    public long? LeaseExpiresUtcTicks { get; set; }

    /// <summary>
    /// The authority of the subject, which the send passes to the device port
    /// (the key is a hash); cleared when the push ends, or when it can no
    /// longer be taken off the device.
    /// </summary>
    public string? SubjectAuthority { get; set; }

    /// <summary>The user id of the subject, kept and cleared with SubjectAuthority.</summary>
    public Guid? SubjectUserId { get; set; }

    public override string ToString() => "[notification push record]";
}

public enum NotificationUnsubscribeKind
{
    Type = 0,
    Digest = 1,
}

/// <summary>
/// The target an unsubscribe token names. Type is empty, never null, for a
/// Digest target, so the unique index holds on every provider.
/// </summary>
public sealed class NotificationUnsubscribeTargetRecord
{
    public Guid Id { get; set; }
    public string SubjectKey { get; set; } = "";
    public string Scope { get; set; } = "";
    public NotificationUnsubscribeKind Kind { get; set; }
    public string Type { get; set; } = "";
    public long ExpiresUtcTicks { get; set; }

    public override string ToString() =>
        "[notification unsubscribe target record]";
}
