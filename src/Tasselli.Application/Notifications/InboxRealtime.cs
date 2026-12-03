namespace Tasselli.Application.Notifications;

/// <summary>
/// One realtime notice for the audience of a notification: the scope, the
/// audience kind and its stored key (the subject key or the group key). V is
/// a fresh random value per notice and the only field the client receives.
/// </summary>
public sealed record InboxNotice(
    string Scope,
    InboxAudienceKind AudienceKind,
    string AudienceKey,
    long V
)
{
    public override string ToString() => "[inbox notice]";
}

/// <summary>
/// Sends realtime notices to the watchers of an audience. The dispatcher
/// calls it at most once per notification, after the delivery is marked
/// done, and bounds each call with its PublishTimeout; a failure is counted
/// and never retried.
/// </summary>
public interface IInboxRealtimeChannel
{
    /// <summary>Sends the notice; only V reaches the client.</summary>
    Task SendAsync(InboxNotice notice, CancellationToken cancellationToken);
}
