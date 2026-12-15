using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Presence;

namespace Tasselli.Presence.AspNetCore;

/// <summary>
/// The presence hub. A connection hears nothing until it calls
/// Watch(resourceType, resourceId); watching never makes the caller present.
/// The client receives "changed" with { eventId, type, revision } on every
/// change of a visible group, and "denied" when the periodic check drops the
/// watch. Invocation errors end with Presence.Denied (stop) or
/// Presence.Unavailable (retry with jitter), also with detailed errors off.
/// </summary>
public sealed class TasselliPresenceHub(
    PresenceWatches watches,
    IServiceProvider services,
    TimeProvider clock,
    ILogger<TasselliPresenceHub> logger
) : Hub
{
    /// <summary>The least time between two Watch calls of one connection.</summary>
    public static readonly TimeSpan WatchInterval = TimeSpan.FromSeconds(2);

    private static readonly object LastWatchKey = new();

    /// <summary>
    /// Leaves the hub groups of the previous watch, resolves the scope,
    /// authorizes and joins one hub group per visible presence group of the
    /// resource. One resource per connection. A refusal, a malformed resource,
    /// no scope or no Tasselli session throws Presence.Denied; a scope source
    /// or authorizer failure, a second call within WatchInterval, or a session
    /// that already watches on MaximumResourcesPerSession connections, throws
    /// Presence.Unavailable. Both leave the previous hub groups.
    /// </summary>
    public async Task Watch(string resourceType, string resourceId)
    {
        DateTimeOffset now = clock.GetUtcNow();
        if (
            Context.Items.TryGetValue(LastWatchKey, out object? last)
            && last is DateTimeOffset previous
            && now - previous < WatchInterval
        )
        {
            await watches.UnwatchAsync(Context.ConnectionId, Groups);
            throw new HubException(PresenceErrors.Unavailable);
        }
        Context.Items[LastWatchKey] = now;
        await watches.UnwatchAsync(Context.ConnectionId, Groups);
        if (PresenceCallers.From(Context.User) is not { } caller)
        {
            throw new HubException(PresenceErrors.Denied);
        }
        // Counted before the scope source and the authorizer run, so the
        // connections of one session cannot multiply their calls.
        if (
            watches.Claim(Context.ConnectionId, caller.SessionId)
            is not { } ticket
        )
        {
            throw new HubException(PresenceErrors.Unavailable);
        }
        bool watching = false;
        try
        {
            PresenceScope? scope;
            try
            {
                scope = await PresenceEndpoints.ResolveScopeAsync(
                    services,
                    Context.User!,
                    logger,
                    Context.ConnectionAborted
                );
            }
            catch (PresenceException)
            {
                throw new HubException(PresenceErrors.Unavailable);
            }
            PresenceResource resource = new(
                scope?.Tenant ?? "",
                scope?.Company ?? "",
                scope?.App ?? "",
                resourceType ?? "",
                resourceId ?? ""
            );
            if (scope is null || !PresenceKeys.IsResource(resource))
            {
                throw new HubException(PresenceErrors.Denied);
            }
            string? refusal = await watches.WatchAsync(
                Context.ConnectionId,
                caller.Subject,
                resource,
                Groups,
                Context.ConnectionAborted
            );
            if (refusal is not null)
            {
                throw new HubException(refusal);
            }
            watching = true;
        }
        finally
        {
            if (!watching)
            {
                watches.Release(Context.ConnectionId, ticket);
            }
        }
    }

    /// <summary>Leaves the hub groups of the watch.</summary>
    public Task Unwatch() => watches.UnwatchAsync(Context.ConnectionId, Groups);

    public override async Task OnDisconnectedAsync(Exception? exception)
    {
        await watches.DisconnectAsync(Context.ConnectionId);
        await base.OnDisconnectedAsync(exception);
    }
}
