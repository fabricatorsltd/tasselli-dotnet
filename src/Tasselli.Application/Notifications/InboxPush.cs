using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Notifications;

/// <summary>A device of a subject. Device is the reference the host gives it, opaque to Tasselli and the same at every call.</summary>
public sealed record InboxPushDevice(
    AuthenticationSubject Subject,
    string Device
)
{
    public override string ToString() => "[inbox push device]";
}

/// <summary>
/// The devices of the host. The dispatcher stores a hash of each reference and
/// asks again before every send, so a device that is no longer answered gets
/// nothing more.
/// </summary>
public interface IInboxPushDevices
{
    /// <summary>The devices of these subjects in the scope; a subject without a device is left out.</summary>
    ValueTask<IReadOnlyList<InboxPushDevice>> FindAsync(
        string scope,
        IReadOnlyList<AuthenticationSubject> subjects,
        CancellationToken cancellationToken
    );

    /// <summary>The sender answered Gone for this device: forget it. It is not called again for the same push.</summary>
    ValueTask ForgetAsync(
        string scope,
        InboxPushDevice device,
        CancellationToken cancellationToken
    );
}

/// <summary>One notification for one device, in the language of the person.</summary>
public sealed record InboxPush(
    string Scope,
    string Device,
    Guid NotificationId,
    string Type,
    string Title
)
{
    /// <summary>Null when the type shows the title only.</summary>
    public string? Text { get; init; }

    /// <summary>The link as it was published, a path or an https address.</summary>
    public string? Link { get; init; }

    /// <summary>The type is PushUrgent: the push asks to pass a Focus.</summary>
    public bool Urgent { get; init; }

    /// <summary>After this instant the push is worthless.</summary>
    public DateTimeOffset ExpiresAt { get; init; }

    /// <summary>The same for every push of this notification, so that a repeated one replaces the first: 32 characters.</summary>
    public string CollapseId => NotificationId.ToString("N");

    public override string ToString() => "[inbox push " + Type + "]";
}

/// <summary>Takes one notification off a device that got its push. It shows nothing, so it has no title and no text.</summary>
public sealed record InboxPushRemoval(
    string Scope,
    string Device,
    Guid NotificationId,
    string Type
)
{
    /// <summary>After this instant the removal is not sent.</summary>
    public DateTimeOffset ExpiresAt { get; init; }

    /// <summary>The CollapseId of the push that showed the notification.</summary>
    public string CollapseId => NotificationId.ToString("N");

    public override string ToString() => "[inbox push removal " + Type + "]";
}

public enum InboxPushOutcome
{
    /// <summary>The push is on its way.</summary>
    Sent = 0,

    /// <summary>The device is no longer there: the host is told to forget it.</summary>
    Gone = 1,

    /// <summary>Not sent now: it is tried again later.</summary>
    Retry = 2,

    /// <summary>This push is not sent and not tried again; the device stays.</summary>
    Refused = 3,
}

/// <summary>How a send ended. RetryAfter, with Retry, is the shortest wait before the next one.</summary>
public sealed record InboxPushResult(
    InboxPushOutcome Outcome,
    TimeSpan? RetryAfter = null
);

/// <summary>Sends one push to one device. Calls run at the same time, each in a service scope of its own; an exception counts as Retry.</summary>
public interface IInboxPushSender
{
    Task<InboxPushResult> SendAsync(
        InboxPush push,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Takes a notification that was withdrawn, or that the person removed, off
    /// a device that got its push. Without it the sender refuses, and what the
    /// device shows stays.
    /// </summary>
    Task<InboxPushResult> RemoveAsync(
        InboxPushRemoval removal,
        CancellationToken cancellationToken
    ) => Task.FromResult(new InboxPushResult(InboxPushOutcome.Refused));
}
