using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.Options;
using Tasselli.Application.Notifications;

namespace Tasselli.Notifications.AspNetCore;

// Sends the dispatcher's notices to the hub group Watch joins: "inbox" with
// { v } only. The dispatcher bounds each call with PublishTimeout and never
// retries it. Without a backplane, a send reaches the connections of this
// node only.
internal sealed class HubInboxRealtimeChannel(
    IHubContext<TasselliNotificationHub> hub,
    IOptions<NotificationOptions> options
) : IInboxRealtimeChannel
{
    public Task SendAsync(
        InboxNotice notice,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(notice);
        return hub
            .Clients.Group(
                InboxRealtimeGroups.Name(
                    options.Value.CatalogAuthority,
                    notice.Scope,
                    notice.AudienceKind,
                    notice.AudienceKey
                )
            )
            .SendAsync("inbox", new { v = notice.V }, cancellationToken);
    }
}
