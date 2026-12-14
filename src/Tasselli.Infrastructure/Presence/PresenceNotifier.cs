using System.Globalization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Notifications;
using Tasselli.Application.Presence;

namespace Tasselli.Infrastructure.Presence;

// Sends the content-free presence.changed notice of one (resource key, group)
// pair, bounded by NoticeTimeout. A failed or late notice is counted and
// logged, never thrown: the next beat answers the current snapshot anyway.
internal sealed class PresenceNotifier(
    IPresenceNoticeChannel channel,
    IOptions<PresenceOptions> options,
    TimeProvider clock,
    ILogger<PresenceNotifier> logger
)
{
    public const string ChangedType = "presence.changed";

    public async Task SendAsync(
        string resourceKey,
        string group,
        CancellationToken cancellationToken
    )
    {
        RealtimeNotice notice = new(
            Guid.NewGuid().ToString("D", CultureInfo.InvariantCulture),
            ChangedType,
            clock.GetUtcNow().ToUnixTimeMilliseconds()
        );
        TimeSpan timeout = options.Value.NoticeTimeout;
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        limit.CancelAfter(timeout);
        try
        {
            await channel
                .SendAsync(resourceKey, group, notice, limit.Token)
                .WaitAsync(timeout, clock, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error)
            when (error is TimeoutException or OperationCanceledException)
        {
            PresenceTelemetry.NoticeFailures.Add(1);
            PresenceTelemetry.PartTimedOut(logger, "notice channel");
        }
        catch (Exception error)
        {
            PresenceTelemetry.NoticeFailures.Add(1);
            PresenceTelemetry.PartFailed(
                logger,
                "notice channel",
                error.GetType().Name
            );
        }
    }

    public async Task SendAsync(
        IEnumerable<PresenceGroupKey> pairs,
        CancellationToken cancellationToken
    )
    {
        foreach (PresenceGroupKey pair in pairs)
        {
            await SendAsync(pair.ResourceKey, pair.Group, cancellationToken)
                .ConfigureAwait(false);
        }
    }
}
