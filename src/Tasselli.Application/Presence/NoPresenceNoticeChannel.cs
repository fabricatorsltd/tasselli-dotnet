using Tasselli.Application.Notifications;

namespace Tasselli.Application.Presence;

// The channel AddTasselliPresence adds for a host without the presence hub:
// beats and reads only. AddTasselliPresenceHub replaces it, and only it.
internal sealed class NoPresenceNoticeChannel : IPresenceNoticeChannel
{
    public Task SendAsync(
        string resourceKey,
        string group,
        RealtimeNotice notice,
        CancellationToken cancellationToken
    ) => Task.CompletedTask;
}
