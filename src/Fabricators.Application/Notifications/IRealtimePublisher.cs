namespace Fabricators.Application.Notifications;

public sealed record NotificationAudience(
    string Tenant,
    string Company,
    string App,
    string Channel
);

public sealed record RealtimeNotice(string EventId, string Type, long Revision);

public interface IRealtimePublisher
{
    Task PublishAsync(
        NotificationAudience audience,
        RealtimeNotice notice,
        CancellationToken cancellationToken = default
    );
}
