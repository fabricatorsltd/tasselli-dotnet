using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Presence;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Infrastructure.Presence;

// Beats, leaves and reads of one caller over the registered store. Every
// write is filtered by the caller's session id; the authorizer is called once
// per request and decides the group the caller writes and the groups it
// reads.
internal sealed class PresenceService(
    IPresenceStore store,
    IPresenceAuthorizer authorizer,
    PresenceNotifier notifier,
    IOptions<PresenceOptions> options,
    TimeProvider clock,
    ILogger<PresenceService> logger
) : IPresence
{
    public async Task<PresenceSnapshot> BeatAsync(
        PresenceCaller caller,
        PresenceResource resource,
        string clientId,
        PresenceState state,
        CancellationToken cancellationToken = default
    )
    {
        RequireCaller(caller);
        string key = ResourceKey(resource);
        if (!PresenceKeys.IsClientId(clientId) || !PresenceKeys.IsState(state))
        {
            throw Refuse(PresenceErrors.InvalidInput, "invalid");
        }
        PresenceAccess access = await AuthorizeAsync(
                caller,
                resource,
                key,
                clientId,
                cancellationToken
            )
            .ConfigureAwait(false);
        if (!caller.Impersonated)
        {
            await WriteAsync(
                    caller,
                    key,
                    clientId,
                    state,
                    access,
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        return await SnapshotAsync(
                caller,
                key,
                clientId,
                access,
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    public async Task LeaveAsync(
        PresenceCaller caller,
        PresenceResource resource,
        string clientId,
        CancellationToken cancellationToken = default
    )
    {
        RequireCaller(caller);
        if (!PresenceKeys.IsClientId(clientId))
        {
            throw Refuse(PresenceErrors.InvalidInput, "invalid");
        }
        // A malformed resource holds no entry: the leave answers as any other.
        if (!PresenceKeys.IsResource(resource))
        {
            return;
        }
        await RemoveAsync(
                PresenceKeys.ResourceKey(resource),
                caller.SessionId,
                clientId,
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    public async Task<PresenceSnapshot> ReadAsync(
        PresenceCaller caller,
        PresenceResource resource,
        string? clientId,
        CancellationToken cancellationToken = default
    )
    {
        RequireCaller(caller);
        string key = ResourceKey(resource);
        if (clientId is not null && !PresenceKeys.IsClientId(clientId))
        {
            throw Refuse(PresenceErrors.InvalidInput, "invalid");
        }
        PresenceAccess access = await AuthorizeAsync(
                caller,
                resource,
                key,
                clientId,
                cancellationToken
            )
            .ConfigureAwait(false);
        return await SnapshotAsync(
                caller,
                key,
                clientId,
                access,
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    private static void RequireCaller(PresenceCaller caller)
    {
        if (!PresenceKeys.IsCaller(caller))
        {
            throw new ArgumentException(
                "Invalid presence caller.",
                nameof(caller)
            );
        }
    }

    private static string ResourceKey(PresenceResource resource) =>
        PresenceKeys.IsResource(resource)
            ? PresenceKeys.ResourceKey(resource)
            : throw Refuse(PresenceErrors.NotFound, "invalid");

    private static PresenceException Refuse(string code, string reason)
    {
        PresenceTelemetry.Refused(reason);
        return new PresenceException(code);
    }

    private PresenceException Unavailable(string part, Exception error)
    {
        PresenceTelemetry.PartFailed(logger, part, error.GetType().Name);
        return Refuse(PresenceErrors.Unavailable, "unavailable");
    }

    // Denied removes the caller's own entry of this client, so a lost right
    // drops the caller from every snapshot at its next beat or read.
    private async Task<PresenceAccess> AuthorizeAsync(
        PresenceCaller caller,
        PresenceResource resource,
        string key,
        string? clientId,
        CancellationToken cancellationToken
    )
    {
        TimeSpan timeout = options.Value.AuthorizerTimeout;
        PresenceAccess access;
        using (
            var limit = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken
            )
        )
        {
            limit.CancelAfter(timeout);
            try
            {
                access = await authorizer
                    .AuthorizeAsync(caller.Subject, resource, limit.Token)
                    .AsTask()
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
                PresenceTelemetry.PartTimedOut(logger, "authorizer");
                throw Refuse(PresenceErrors.Unavailable, "unavailable");
            }
            catch (Exception error)
            {
                throw Unavailable("authorizer", error);
            }
        }
        if (!PresenceKeys.IsAccess(access))
        {
            PresenceTelemetry.InvalidAccess(logger);
            throw Refuse(PresenceErrors.Unavailable, "unavailable");
        }
        if (!access.Allowed)
        {
            if (clientId is not null)
            {
                await RemoveAsync(
                        key,
                        caller.SessionId,
                        clientId,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
            }
            throw Refuse(PresenceErrors.NotFound, "forbidden");
        }
        return access;
    }

    private async Task RemoveAsync(
        string key,
        Guid sessionId,
        string clientId,
        CancellationToken cancellationToken
    )
    {
        string? group;
        try
        {
            group = await store
                .RemoveAsync(key, sessionId, clientId, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception error)
            when (!cancellationToken.IsCancellationRequested)
        {
            throw Unavailable("store", error);
        }
        if (group is not null)
        {
            PresenceTelemetry.Leaves.Add(1);
            await notifier
                .SendAsync(key, group, cancellationToken)
                .ConfigureAwait(false);
        }
    }

    private async Task WriteAsync(
        PresenceCaller caller,
        string key,
        string clientId,
        PresenceState state,
        PresenceAccess access,
        CancellationToken cancellationToken
    )
    {
        PresenceOptions settings = options.Value;
        DateTimeOffset now = clock.GetUtcNow();
        DateTimeOffset expires =
            now
            + (
                state == PresenceState.Editing
                    ? settings.EditingEntryLifetime
                    : settings.EntryLifetime
            );
        DateTimeOffset seen = now - settings.MinimumWriteInterval;
        try
        {
            PresenceUpdateResult updated = await store
                .UpdateAsync(
                    key,
                    caller.SessionId,
                    clientId,
                    access.Group,
                    state,
                    now,
                    expires,
                    seen,
                    cancellationToken
                )
                .ConfigureAwait(false);
            if (updated != PresenceUpdateResult.None)
            {
                await UpdatedAsync(
                        key,
                        access.Group,
                        updated,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
                return;
            }
            IReadOnlyList<PresenceEntry> mine = await store
                .ReadSubjectAsync(key, caller.Subject, now, cancellationToken)
                .ConfigureAwait(false);
            string[] moved =
            [
                .. mine.Select(entry => entry.Group)
                    .Where(group =>
                        !string.Equals(
                            group,
                            access.Group,
                            StringComparison.Ordinal
                        )
                    )
                    .Distinct(StringComparer.Ordinal),
            ];
            if (moved.Length > 0)
            {
                // A group change moves every tab of the subject at once,
                // whatever the write interval, and both groups hear of it.
                await store
                    .RegroupAsync(
                        key,
                        caller.Subject,
                        access.Group,
                        now,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
                foreach (string group in moved.Append(access.Group))
                {
                    await notifier
                        .SendAsync(key, group, cancellationToken)
                        .ConfigureAwait(false);
                }
                updated = await store
                    .UpdateAsync(
                        key,
                        caller.SessionId,
                        clientId,
                        access.Group,
                        state,
                        now,
                        expires,
                        seen,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
                if (updated != PresenceUpdateResult.None)
                {
                    PresenceTelemetry.Beat(
                        updated == PresenceUpdateResult.Changed
                            ? "changed"
                            : "refreshed"
                    );
                    return;
                }
            }
            if (
                mine.Any(entry =>
                    entry.SessionId == caller.SessionId
                    && string.Equals(
                        entry.ClientId,
                        clientId,
                        StringComparison.Ordinal
                    )
                )
            )
            {
                // Written within the interval: the latest state wins at the
                // next allowed write.
                PresenceTelemetry.Beat("coalesced");
                return;
            }
            await JoinAsync(
                    caller,
                    key,
                    new PresenceEntry(
                        caller.Subject,
                        caller.SessionId,
                        clientId,
                        state,
                        access.Group,
                        now,
                        now,
                        expires
                    ),
                    now,
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (Exception error)
            when (error is not PresenceException
                && !cancellationToken.IsCancellationRequested
            )
        {
            throw Unavailable("store", error);
        }
    }

    private async Task UpdatedAsync(
        string key,
        string group,
        PresenceUpdateResult updated,
        CancellationToken cancellationToken
    )
    {
        if (updated == PresenceUpdateResult.Changed)
        {
            PresenceTelemetry.Beat("changed");
            await notifier
                .SendAsync(key, group, cancellationToken)
                .ConfigureAwait(false);
        }
        else
        {
            PresenceTelemetry.Beat("refreshed");
        }
    }

    private async Task JoinAsync(
        PresenceCaller caller,
        string key,
        PresenceEntry entry,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        PresenceJoinResult joined = await store
            .JoinAsync(
                key,
                entry,
                options.Value.MaximumResourcesPerSession,
                now,
                cancellationToken
            )
            .ConfigureAwait(false);
        switch (joined)
        {
            case PresenceJoinResult.LimitReached:
                throw Refuse(PresenceErrors.TooManyResources, "limit");
            case PresenceJoinResult.Coalesced:
                PresenceTelemetry.Beat("coalesced");
                return;
            default:
                PresenceTelemetry.Beat("joined");
                PresenceTelemetry.Joins.Add(1);
                await notifier
                    .SendAsync(key, entry.Group, cancellationToken)
                    .ConfigureAwait(false);
                return;
        }
    }

    // One viewer per subject: Editing wins, the caller's own client is never
    // listed, and the caller's subject is Self outside impersonation.
    private async Task<PresenceSnapshot> SnapshotAsync(
        PresenceCaller caller,
        string key,
        string? clientId,
        PresenceAccess access,
        CancellationToken cancellationToken
    )
    {
        PresenceOptions settings = options.Value;
        int rows = 4 * settings.MaximumViewers;
        AuthenticationSubject? self = caller.Impersonated
            ? null
            : caller.Subject;
        IReadOnlyList<PresenceEntry> entries;
        try
        {
            entries = await store
                .ReadAsync(
                    key,
                    access.VisibleGroups,
                    self,
                    clock.GetUtcNow(),
                    rows + 1,
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (Exception error)
            when (!cancellationToken.IsCancellationRequested)
        {
            throw Unavailable("store", error);
        }
        bool truncated = entries.Count > rows;
        PresenceViewer[] viewers =
        [
            .. entries
                .Take(rows)
                // The store filters too; a replaced store cannot widen this.
                .Where(entry =>
                    access.VisibleGroups.Contains(entry.Group)
                    || self is not null && entry.Subject == self
                )
                .Where(entry =>
                    !(
                        entry.SessionId == caller.SessionId
                        && string.Equals(
                            entry.ClientId,
                            clientId,
                            StringComparison.Ordinal
                        )
                    )
                )
                .GroupBy(entry => entry.Subject)
                .Select(subject => new PresenceViewer(
                    subject.Key,
                    subject.Any(entry => entry.State == PresenceState.Editing)
                        ? PresenceState.Editing
                        : PresenceState.Viewing,
                    self is not null && subject.Key == self
                ))
                .OrderBy(
                    viewer => viewer.Subject.Authority,
                    StringComparer.Ordinal
                )
                .ThenBy(viewer => viewer.Subject.UserId),
        ];
        return new PresenceSnapshot(
            [.. viewers.Take(settings.MaximumViewers)],
            truncated || viewers.Length > settings.MaximumViewers,
            settings.BeatInterval
        );
    }
}
