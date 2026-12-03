using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Notifications;

namespace Tasselli.Notifications.AspNetCore;

/// <summary>
/// The notification hub. A connection joins nothing until it calls
/// Watch(scope). The client receives the HubException messages
/// Notifications.Denied (stop) and Notifications.Unavailable (retry with
/// jitter) as the end of the invocation error, also with detailed errors off.
/// </summary>
public sealed partial class TasselliNotificationHub(
    IInboxAccess access,
    IOptions<NotificationOptions> options,
    TimeProvider clock,
    ILogger<TasselliNotificationHub> logger
) : Hub
{
    /// <summary>The fewest time between two Watch calls of one connection.</summary>
    public static readonly TimeSpan WatchInterval = TimeSpan.FromSeconds(2);

    /// <summary>How long IInboxAccess.ResolveReaderAsync may take before Watch answers Notifications.Unavailable.</summary>
    public static readonly TimeSpan ReaderTimeout = TimeSpan.FromSeconds(5);

    private static readonly object LastWatchKey = new();
    private static readonly object GroupsKey = new();

    /// <summary>
    /// Leaves the groups of the previous Watch and joins the caller's subject
    /// group in scope and in the account scope, and the groups of the
    /// reader. A malformed or tasselli: scope or a null reader throws
    /// Notifications.Denied; a second call within WatchInterval, or a reader
    /// port that fails or exceeds ReaderTimeout, throws
    /// Notifications.Unavailable. Both leave the previous groups.
    /// </summary>
    public async Task Watch(string scope)
    {
        if (
            !NotificationKeys.IsScope(scope)
            || NotificationKeys.IsReservedScope(scope)
        )
        {
            await LeaveAsync();
            throw new HubException(NotificationErrors.Denied);
        }
        DateTimeOffset now = clock.GetUtcNow();
        if (
            Context.Items.TryGetValue(LastWatchKey, out object? last)
            && last is DateTimeOffset previous
            && now - previous < WatchInterval
        )
        {
            await LeaveAsync();
            throw new HubException(NotificationErrors.Unavailable);
        }
        Context.Items[LastWatchKey] = now;
        InboxReader? reader;
        using (
            var timeout = CancellationTokenSource.CreateLinkedTokenSource(
                Context.ConnectionAborted
            )
        )
        {
            timeout.CancelAfter(ReaderTimeout);
            try
            {
                reader = await access.ResolveReaderAsync(
                    Context.User!,
                    scope,
                    timeout.Token
                );
            }
            catch (Exception error)
                when (!Context.ConnectionAborted.IsCancellationRequested)
            {
                // The type only: a port message may carry product data.
                ReaderFailed(logger, error.GetType().Name);
                await LeaveAsync();
                throw new HubException(NotificationErrors.Unavailable);
            }
        }
        if (reader is null)
        {
            await LeaveAsync();
            throw new HubException(NotificationErrors.Denied);
        }
        if (
            !NotificationKeys.IsSubject(reader.Subject)
            || reader.Groups.IsDefault
            || reader.Groups.Length > NotificationKeys.MaximumGroupsPerReader
            || reader.Groups.Any(group =>
                group is null || !NotificationKeys.IsKey(group.Key)
            )
        )
        {
            await LeaveAsync();
            Context.Abort();
            throw new InvalidOperationException(
                "IInboxAccess answered a reader without a valid subject, or with more than 256 groups or an invalid group key."
            );
        }
        string authority = options.Value.CatalogAuthority;
        string subject = InboxRealtimeGroups.SubjectKey(reader.Subject);
        string[] groups =
        [
            InboxRealtimeGroups.Name(
                authority,
                scope,
                InboxAudienceKind.Subject,
                subject
            ),
            InboxRealtimeGroups.Name(
                authority,
                NotificationKeys.AccountScope,
                InboxAudienceKind.Subject,
                subject
            ),
            .. reader.Groups.Select(group =>
                InboxRealtimeGroups.Name(
                    authority,
                    scope,
                    InboxAudienceKind.Group,
                    group.Key
                )
            ),
        ];
        await LeaveAsync();
        Context.Items[GroupsKey] = groups;
        foreach (string group in groups)
        {
            await Groups.AddToGroupAsync(
                Context.ConnectionId,
                group,
                Context.ConnectionAborted
            );
        }
    }

    private async Task LeaveAsync()
    {
        if (
            Context.Items.Remove(GroupsKey, out object? joined)
            && joined is string[] groups
        )
        {
            foreach (string group in groups)
            {
                await Groups.RemoveFromGroupAsync(Context.ConnectionId, group);
            }
        }
    }

    [LoggerMessage(
        EventId = 1,
        Level = LogLevel.Warning,
        Message = "Watch answered Notifications.Unavailable: IInboxAccess.ResolveReaderAsync failed with {ErrorType}."
    )]
    private static partial void ReaderFailed(ILogger logger, string errorType);
}
