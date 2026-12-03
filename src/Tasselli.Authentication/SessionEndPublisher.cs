using System.Diagnostics.Metrics;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication;

// Hands each committed session end to the registered ISessionEndChannel
// instances. The write has committed before this runs, so the request's
// token is not used: a cancelled request must still close the sockets.
internal static class SessionEndPublisher
{
    internal static readonly TimeSpan Timeout = TimeSpan.FromSeconds(2);

    // The Authentication package has no logging dependency; operators read
    // these through the "Tasselli.Authentication" meter.
    private static readonly Meter Telemetry = new("Tasselli.Authentication");

    private static readonly Counter<long> Failures =
        Telemetry.CreateCounter<long>(
            "tasselli.session_end.channel_failures",
            description: "Session end channels that threw; the revocation still succeeded."
        );

    private static readonly Counter<long> Timeouts =
        Telemetry.CreateCounter<long>(
            "tasselli.session_end.channel_timeouts",
            description: "Session end channels that did not finish within 2 seconds; the revocation still succeeded."
        );

    internal static Task PublishAsync(
        ISessionEndChannel[] channels,
        SessionEnd end
    ) =>
        channels.Length == 0
            ? Task.CompletedTask
            : Task.WhenAll(channels.Select(channel => OneAsync(channel, end)));

    // Every end at once, so a slow channel costs one 2 second limit, not
    // one per ended session.
    internal static Task PublishAsync(
        ISessionEndChannel[] channels,
        IEnumerable<SessionEnd> ends
    ) =>
        Task.WhenAll(
            ends.SelectMany(end =>
                channels.Select(channel => OneAsync(channel, end))
            )
        );

    // The ended impersonation sessions of a store cascade, each by its id:
    // their subject is the target, never the account that was revoked.
    internal static Task PublishEndedAsync(
        ISessionEndChannel[] channels,
        IReadOnlyList<EndedImpersonation> ended,
        DateTimeOffset now
    ) =>
        channels.Length == 0 || ended.Count == 0
            ? Task.CompletedTask
            : PublishAsync(
                channels,
                ended.Select(item => new SessionEnd(
                    item.Target,
                    item.SessionId,
                    null,
                    now,
                    SessionEndReasons.Impersonation
                ))
            );

    // The session effect of a committed password write: RevokeAll ends the
    // subject, RevokeOthers the subject except the kept session.
    internal static async Task PublishPasswordAsync(
        ISessionEndChannel[] channels,
        AuthenticationSubject subject,
        FactorChangeSessionEffect effect,
        Guid? keepSessionId,
        IReadOnlyList<EndedImpersonation> ended,
        DateTimeOffset now
    )
    {
        if (effect != FactorChangeSessionEffect.Preserve)
        {
            await PublishAsync(
                channels,
                new SessionEnd(
                    subject,
                    null,
                    effect == FactorChangeSessionEffect.RevokeOthers
                        ? keepSessionId
                        : null,
                    now,
                    SessionEndReasons.Password
                )
            );
        }
        await PublishEndedAsync(channels, ended, now);
    }

    private static async Task OneAsync(
        ISessionEndChannel channel,
        SessionEnd end
    )
    {
        using var limit = new CancellationTokenSource(Timeout);
        try
        {
            // WaitAsync also bounds a channel that ignores the token.
            await channel.PublishAsync(end, limit.Token).WaitAsync(Timeout);
        }
        catch (TimeoutException)
        {
            Timeouts.Add(1);
        }
        catch (OperationCanceledException) when (limit.IsCancellationRequested)
        {
            Timeouts.Add(1);
        }
        catch (Exception)
        {
            Failures.Add(1);
        }
    }
}
