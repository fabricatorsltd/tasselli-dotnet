using System.Collections.Concurrent;
using System.Security.Cryptography;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Presence;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Presence.AspNetCore;

/// <summary>
/// The watches of the presence hub connections of this process: per
/// connection, the resource resolved at Watch, the subject and the hub groups
/// joined. Watch, Unwatch and the periodic check of one connection never
/// interleave, so a check that answers after a re-watch changes nothing.
/// </summary>
public sealed partial class PresenceWatches(
    IServiceScopeFactory scopes,
    IOptions<PresenceOptions> options,
    TimeProvider clock,
    ILogger<PresenceWatches> logger
)
{
    private const int Slices = 20;
    private const int Parallelism = 8;
    private const int FailuresToDrop = 3;

    private readonly ConcurrentDictionary<string, Slot> _slots = new(
        StringComparer.Ordinal
    );

    // The session and ticket of each counted connection, and the count per
    // session.
    private readonly Dictionary<string, (Guid Session, long Ticket)> _claims =
        new(StringComparer.Ordinal);
    private readonly Dictionary<Guid, int> _sessions = [];
    private long _tickets;

    /// <summary>The connections with a watch.</summary>
    public int Count => _slots.Count(slot => slot.Value.Current is not null);

    // Counts the connection against its session and returns a ticket that
    // only the newest claim of the connection holds; null when the session
    // already counts MaximumResourcesPerSession connections.
    internal long? Claim(string connectionId, Guid sessionId)
    {
        lock (_claims)
        {
            long ticket = ++_tickets;
            if (
                _claims.TryGetValue(
                    connectionId,
                    out (Guid Session, long Ticket) claim
                )
            )
            {
                _claims[connectionId] = (claim.Session, ticket);
                return ticket;
            }
            int count = _sessions.GetValueOrDefault(sessionId);
            if (count >= options.Value.MaximumResourcesPerSession)
            {
                return null;
            }
            _claims[connectionId] = (sessionId, ticket);
            _sessions[sessionId] = count + 1;
            return ticket;
        }
    }

    internal void Release(string connectionId)
    {
        lock (_claims)
        {
            if (
                _claims.Remove(
                    connectionId,
                    out (Guid Session, long Ticket) claim
                )
                && --_sessions[claim.Session] == 0
            )
            {
                _sessions.Remove(claim.Session);
            }
        }
    }

    // Releases the claim only while ticket is still its newest, so an older
    // invocation of the connection never releases a newer claim.
    internal void Release(string connectionId, long ticket)
    {
        lock (_claims)
        {
            if (
                _claims.TryGetValue(
                    connectionId,
                    out (Guid Session, long Ticket) claim
                )
                && claim.Ticket == ticket
            )
            {
                Release(connectionId);
            }
        }
    }

    internal async Task<string?> WatchAsync(
        string connectionId,
        AuthenticationSubject subject,
        PresenceResource resource,
        IGroupManager groups,
        CancellationToken cancellationToken
    )
    {
        PresenceAccess? access;
        try
        {
            access = await AuthorizeAsync(subject, resource, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception error)
            when (!cancellationToken.IsCancellationRequested)
        {
            AuthorizerFailed(logger, error.GetType().Name);
            return PresenceErrors.Unavailable;
        }
        if (access is null)
        {
            return PresenceErrors.Unavailable;
        }
        if (!access.Allowed)
        {
            return PresenceErrors.Denied;
        }
        string key = PresenceKeys.ResourceKey(resource);
        Slot slot = _slots.GetOrAdd(connectionId, _ => new Slot());
        try
        {
            await slot.Gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                await LeaveAsync(slot, connectionId, groups)
                    .ConfigureAwait(false);
                // Recorded before the joins, so a join that fails half way
                // leaves nothing joined that a leave or the check misses.
                Watch watch = new(subject, resource, key, Names(key, access));
                slot.Current = watch;
                try
                {
                    foreach (string group in watch.Groups)
                    {
                        await groups
                            .AddToGroupAsync(
                                connectionId,
                                group,
                                cancellationToken
                            )
                            .ConfigureAwait(false);
                    }
                }
                catch
                {
                    await LeaveAsync(slot, connectionId, groups)
                        .ConfigureAwait(false);
                    throw;
                }
                return null;
            }
            finally
            {
                slot.Gate.Release();
            }
        }
        finally
        {
            // A connection that closed during the watch keeps no slot.
            if (cancellationToken.IsCancellationRequested)
            {
                Release(connectionId);
                _slots.TryRemove(connectionId, out _);
            }
        }
    }

    internal async Task UnwatchAsync(string connectionId, IGroupManager groups)
    {
        Release(connectionId);
        if (!_slots.TryGetValue(connectionId, out Slot? slot))
        {
            return;
        }
        await slot.Gate.WaitAsync().ConfigureAwait(false);
        try
        {
            await LeaveAsync(slot, connectionId, groups).ConfigureAwait(false);
        }
        finally
        {
            slot.Gate.Release();
        }
    }

    // SignalR drops a closed connection from its groups itself.
    internal Task DisconnectAsync(string connectionId)
    {
        Release(connectionId);
        _slots.TryRemove(connectionId, out _);
        return Task.CompletedTask;
    }

    /// <summary>
    /// Runs AuthorizeAsync again for each watch: leaves hub groups no longer
    /// visible and joins newly visible ones; a refusal drops the watch and
    /// sends "denied" to the connection. An authorizer that fails, times out
    /// or answers an invalid access keeps the watch until FailuresToDrop
    /// passes in a row, which drop it as a refusal does. With a positive
    /// spread the checks are spaced across it.
    /// </summary>
    internal async Task CheckAsync(
        IHubContext<TasselliPresenceHub> hub,
        TimeSpan spread,
        CancellationToken cancellationToken
    )
    {
        KeyValuePair<string, Slot>[] slots =
        [
            .. _slots.Where(slot => slot.Value.Current is not null),
        ];
        // Shuffled, so a watch that keeps failing never starves the same
        // others pass after pass.
        RandomNumberGenerator.Shuffle(slots.AsSpan());
        int slices = spread > TimeSpan.Zero ? Slices : 1;
        TimeSpan pause = spread / slices;
        for (int index = 0; index < slices; index++)
        {
            long started = clock.GetTimestamp();
            await Parallel
                .ForEachAsync(
                    slots[
                        (slots.Length * index / slices)..(
                            slots.Length * (index + 1) / slices
                        )
                    ],
                    new ParallelOptions
                    {
                        MaxDegreeOfParallelism = Parallelism,
                        CancellationToken = cancellationToken,
                    },
                    async (slot, token) =>
                        await CheckOneAsync(hub, slot.Key, slot.Value, token)
                            .ConfigureAwait(false)
                )
                .ConfigureAwait(false);
            TimeSpan left = pause - clock.GetElapsedTime(started);
            if (left > TimeSpan.Zero)
            {
                await Task.Delay(left, clock, cancellationToken)
                    .ConfigureAwait(false);
            }
        }
    }

    private static string[] Names(string key, PresenceAccess access) =>
        [
            .. access
                .VisibleGroups.Order(StringComparer.Ordinal)
                .Select(group => PresenceRealtimeGroups.Name(key, group)),
        ];

    private async Task CheckOneAsync(
        IHubContext<TasselliPresenceHub> hub,
        string connectionId,
        Slot slot,
        CancellationToken cancellationToken
    )
    {
        if (slot.Current is not { } watch)
        {
            return;
        }
        try
        {
            PresenceAccess? access;
            try
            {
                access = await AuthorizeAsync(
                        watch.Subject,
                        watch.Resource,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
            }
            catch (Exception error)
                when (!cancellationToken.IsCancellationRequested)
            {
                AuthorizerFailed(logger, error.GetType().Name);
                access = null;
            }
            await ApplyAsync(
                    hub,
                    connectionId,
                    slot,
                    watch,
                    access,
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (Exception error)
            when (!cancellationToken.IsCancellationRequested)
        {
            // A hub group failure keeps the watch until the next pass, and
            // never stops the pass for the other watches.
            AuthorizerFailed(logger, error.GetType().Name);
        }
    }

    private static async Task LeaveAsync(
        Slot slot,
        string connectionId,
        IGroupManager groups
    )
    {
        if (slot.Current is not { } watch)
        {
            return;
        }
        slot.Current = null;
        foreach (string group in watch.Groups)
        {
            await groups
                .RemoveFromGroupAsync(connectionId, group)
                .ConfigureAwait(false);
        }
    }

    private async Task ApplyAsync(
        IHubContext<TasselliPresenceHub> hub,
        string connectionId,
        Slot slot,
        Watch watch,
        PresenceAccess? access,
        CancellationToken cancellationToken
    )
    {
        await slot.Gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            // A re-watch or an unwatch since the check started wins.
            if (!ReferenceEquals(slot.Current, watch))
            {
                return;
            }
            // No answer counts as a refusal only after FailuresToDrop in a row.
            if (access is null && watch.Failures + 1 < FailuresToDrop)
            {
                slot.Current = watch with { Failures = watch.Failures + 1 };
                return;
            }
            if (access is not { Allowed: true })
            {
                Release(connectionId);
                try
                {
                    await LeaveAsync(slot, connectionId, hub.Groups)
                        .ConfigureAwait(false);
                }
                finally
                {
                    await hub
                        .Clients.Client(connectionId)
                        .SendAsync("denied", cancellationToken)
                        .ConfigureAwait(false);
                }
                return;
            }
            string[] visible = Names(watch.Key, access);
            // Nothing to join, leave or reset: both are in ordinal order.
            if (
                watch.Failures == 0
                && watch.Groups.AsSpan().SequenceEqual(visible)
            )
            {
                return;
            }
            // Both sets recorded first, so a failure half way leaves no
            // joined group unrecorded.
            slot.Current = watch with
            {
                Groups =
                [
                    .. watch.Groups.Union(visible, StringComparer.Ordinal),
                ],
                Failures = 0,
            };
            foreach (
                string group in watch.Groups.Except(
                    visible,
                    StringComparer.Ordinal
                )
            )
            {
                await hub
                    .Groups.RemoveFromGroupAsync(
                        connectionId,
                        group,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
            }
            foreach (
                string group in visible.Except(
                    watch.Groups,
                    StringComparer.Ordinal
                )
            )
            {
                await hub
                    .Groups.AddToGroupAsync(
                        connectionId,
                        group,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
            }
            slot.Current = watch with { Groups = visible, Failures = 0 };
        }
        finally
        {
            slot.Gate.Release();
        }
    }

    // The access, or null for an answer that is not valid; throws when the
    // authorizer fails or exceeds AuthorizerTimeout. The authorizer comes
    // from a scope of its own, so a scoped authorizer works outside a request.
    private async Task<PresenceAccess?> AuthorizeAsync(
        AuthenticationSubject subject,
        PresenceResource resource,
        CancellationToken cancellationToken
    )
    {
        TimeSpan timeout = options.Value.AuthorizerTimeout;
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        limit.CancelAfter(timeout);
        PresenceAccess access;
        AsyncServiceScope scope = scopes.CreateAsyncScope();
        await using (scope.ConfigureAwait(false))
        {
            access = await scope
                .ServiceProvider.GetRequiredService<IPresenceAuthorizer>()
                .AuthorizeAsync(subject, resource, limit.Token)
                .AsTask()
                .WaitAsync(timeout, clock, cancellationToken)
                .ConfigureAwait(false);
        }
        if (PresenceKeys.IsAccess(access))
        {
            return access;
        }
        InvalidAccess(logger);
        return null;
    }

    [LoggerMessage(
        EventId = 1,
        Level = LogLevel.Warning,
        Message = "A presence watch answered Presence.Unavailable or was kept: the authorizer or a hub group call failed with {ErrorType}."
    )]
    private static partial void AuthorizerFailed(
        ILogger logger,
        string errorType
    );

    [LoggerMessage(
        EventId = 2,
        Level = LogLevel.Warning,
        Message = "A presence watch answered Presence.Unavailable or was kept: the authorizer answered an invalid access."
    )]
    private static partial void InvalidAccess(ILogger logger);

    private sealed record Watch(
        AuthenticationSubject Subject,
        PresenceResource Resource,
        string Key,
        string[] Groups
    )
    {
        // The checks in a row that got no valid answer.
        public int Failures { get; init; }
    }

    private sealed class Slot
    {
        public SemaphoreSlim Gate { get; } = new(1, 1);

        public Watch? Current { get; set; }
    }
}
