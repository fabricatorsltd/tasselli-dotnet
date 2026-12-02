using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Realtime.SignalR;

/// <summary>Applies each SessionEnd to this process's RealtimeConnectionRegistry; it sees only revocations that run in the hub's own process.</summary>
public sealed class LocalSessionEndChannel(RealtimeConnectionRegistry registry)
    : ISessionEndChannel
{
    public Task PublishAsync(
        SessionEnd end,
        CancellationToken cancellationToken
    )
    {
        registry.Apply(end);
        return Task.CompletedTask;
    }
}
