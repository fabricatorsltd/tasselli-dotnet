# RFC 0003: Document presence

- Status: Implemented
- Target version: 0.35.0
- Created: 2026-12-13
- Discussion: [#4](https://github.com/fabricatorsltd/tasselli-dotnet/discussions/4)
- Tracking issue: [#8](https://github.com/fabricatorsltd/tasselli-dotnet/issues/8)
- Supersedes: None
- Superseded by: None

## Summary

Tasselli 0.35.0 adds a presence primitive: who else has a record open, and
whether they have unsaved changes. A client beats every 20 seconds for an
opaque resource (tenant, company, app, resource type and id); entries live in
a shared store with a 60-second expiry (3 minutes while editing), are
removed when their session ends,
and are read back as a list of subjects that the product's authorizer allows
the caller to see, filtered on the server by presence group when some
participants must not see others. Every change sends a content-free `presence.changed`
notice to the watchers of that resource through a small presence hub. The
transport is HTTP for beats and reads, so a BFF that bridges the hub to the
browser as one-way server-sent events works. The Kit side, BFF routes, a
presence stream and a browser helper, targets the Kit minor after 0.5.0.

## Motivation

In a multi-tenant business application several people of one tenant often
open the same record in an editor: an order, a customer, a contract.
Writes are already safe when the product checks a version on save, but the
second person learns of the first only from a conflict after the work is
done. A header that says "Anna is viewing this" or "Anna has unsaved
changes" warns people before they collide. Shared online editors have
taught users to expect it.

Every product that wants this builds the same parts: a membership table with
expiry, idempotent beats from several instances, removal when a session ends,
an authorization check on every read, limits against a client bug, and a
change notice. Each part touches sessions, tenancy or multi-instance state,
which Tasselli already owns, and each is easy to get wrong in ways that leak
who is looking at what.

Tasselli has the parts around it but not presence: `IRealtimePublisher`
sends to a tenant, company, app and channel with no resource, and nothing
in Tasselli joins a connection to those groups; `RealtimeConnectionRegistry`
is an in-process list of hub connections, not a shared registry. With the
Kit's server-sent event stream the browser never talks to the hub, so every
browser-to-server signal must be an HTTP route.

## Guide-level explanation

### Terms

- **Resource:** what people have open, named by the product:
  `PresenceResource(Tenant, Company, App, ResourceType, ResourceId)`, for
  example `("t-42", "c-7", "crm", "order", "8812")`. Tasselli never
  interprets it.
- **Client:** one open editor, usually a tab, named by a random `ClientId`
  the page mints. Two tabs of one subject are two entries.
- **Entry:** one client on one resource, `Viewing` or `Editing` (unsaved
  changes), with an expiry. A **beat** joins or refreshes it.
- **Snapshot:** one item per subject present, with the combined state.
- **Presence group:** a short label the authorizer gives each caller's
  entries, and the set of labels the caller may see. Entries outside that
  set never leave the server, and their changes never notify the caller.
- **Watch:** a hub subscription to the resource's `presence.changed`
  notices; it does not make the caller present.

### Register it

```csharp
builder.Services.AddTasselliPresence(options =>
{
    options.EntryLifetime = TimeSpan.FromSeconds(60);
    options.MaximumResourcesPerSession = 20;
});
builder.Services.AddTasselliPresenceStore<AppDbContext>(); // or AddTasselliPresenceMemoryStore()
builder.Services.AddSingleton<IPresenceAuthorizer, OrderPresenceAuthorizer>();
builder.Services.AddSingleton<IPresenceScopeSource, CompanyPresenceScope>();
builder.Services.AddTasselliPresenceHub();
// OnModelCreating: modelBuilder.ApplyConfiguration(new PresenceEntryConfiguration("app"));

app.MapTasselliPresence("/presence", "app-user", "presence"); // a policy partitioned per session
app.MapTasselliPresenceHub("/hubs/presence", "app-user");
```

The product decides two things. The scope source says which tenant, company
and app the caller is working in, from trusted server-side context, never
from the request body. The authorizer says whether a subject may see a
resource, and in which presence group; it denies an unknown id, so an
unknown and a forbidden record look the same.

```csharp
sealed class OrderPresenceAuthorizer(AppDb db) : IPresenceAuthorizer
{
    public async ValueTask<PresenceAccess> AuthorizeAsync(
        AuthenticationSubject subject, PresenceResource resource, CancellationToken ct) =>
        resource.ResourceType == "order"
        && await Orders.CanReadAsync(db, subject, resource.Tenant, resource.Company, resource.ResourceId, ct)
            ? PresenceAccess.Shared   // everyone in group "shared", seeing "shared"
            : PresenceAccess.Denied;
}
```

A helpdesk is asymmetric: agents see other agents and the customer, the
customer sees nobody but itself.

```csharp
return await Tickets.IsAgentAsync(db, subject, resource.ResourceId, ct)
    ? new PresenceAccess(true, "agent", new HashSet<string> { "agent", "customer" })
    : await Tickets.IsRequesterAsync(db, subject, resource.ResourceId, ct)
        ? new PresenceAccess(true, "customer", new HashSet<string>())
        : PresenceAccess.Denied;
```

Agents see "the customer is drafting a reply" from the customer's `Editing`
beats. The customer's snapshots and notices never include an agent: the
server filters the rows and sends agent changes only to the agent group.

### What the person sees

Anna opens order 8812 and beats with `Viewing`; the list is empty. Marco
opens it; his first beat adds an entry and notifies the watchers, so Anna's
page reads again and shows his initials. He types; his page beats
`Editing`, and Anna reads "Marco has unsaved changes". He closes the tab;
the leave clears Anna's header at once. Had his laptop slept, the entry
would expire and the sweep would notify then. If he loses the right to the
order, his next beat answers 404 and removes his entry. The product's
version check on save stays the safety net.

## Reference-level explanation

Not implemented: everything below is new unless a path is cited as
existing. Out of scope: field-level presence, cursors, live co-editing,
typing indicators, chat and conflict resolution (see [Future
possibilities](#future-possibilities)).

### Current source boundaries

- Realtime (`src/Tasselli.Realtime.SignalR/`): `RealtimeHubs.Add<THub>`
  adds the session filter, `LocalSessionEndChannel` and the periodic
  re-authentication (`ReauthenticationInterval`, 60 seconds).
  `RealtimeSessionSweep.StartAsync` (`RealtimeSessionChecks.cs`) fails the
  start under `RequireDistributedChannel`, or logs a warning, when every
  `ISessionEndChannel` is a `LocalSessionEndChannel`.
- The notification hub (`src/Tasselli.Notifications.AspNetCore/`) is the
  precedent: `TasselliNotificationHub.Watch(scope)` authorizes through a
  port and joins hashed groups, and the dispatcher sends through
  `IInboxRealtimeChannel` over `IHubContext`. Without a SignalR backplane a
  send reaches the sending node only.
- Session ends: every Tasselli write that ends sessions publishes a
  `SessionEnd(Subject, SessionId, KeepSessionId, EndedAt, Reason)`
  (`SessionEndContracts.cs`) to each channel after its commit, with a
  2-second limit, swallowing failures (`SessionEndPublisher`). An erasure
  publishes one with the reason `Erased`.
- Session claims: `InteractiveSessionHandler` writes `tasselli:authority`,
  `tasselli:session_id` and, in impersonation, `tasselli:actor_key`. A
  restricted session is rejected during authentication on every endpoint
  that does not call `AllowRestrictedSession` (`SessionRestrictions.cs`).
- Errors: `ToApiResult` and `UseTasselliExceptionHandler` take the status
  from `ErrorHttpStatus.Resolve`, whose only 503 is the RFC 0002 subtype
  `AccessPolicyUnavailableError`; `ErrorType.Failure` maps to 400.
- Persistence: EF Core only, no SQL text, no shipped migrations
  ([persistence rules](../engineering/persistence-rules.md)).
  `EfActionLimiter.LockAsync` and `EfOneTimeIntentStore` resolve concurrent
  inserts by catching `DbUpdateException` and trying again; both wrap the
  insert in a savepoint because both run in a transaction.

### Public API

Records, ports and the error codes live in `Tasselli.Application`,
namespace `Tasselli.Application.Presence`, with no ASP.NET dependency. The
service, the stores, the sweep and the session end channel live in
`Tasselli.Infrastructure`. The routes and the hub live in a new package,
`Tasselli.Presence.AspNetCore`, which references `Tasselli.Application`,
`Tasselli.Kernel.AspNetCore` and `Tasselli.Realtime.SignalR`, as
`Tasselli.Notifications.AspNetCore` does; `Tasselli.Realtime.SignalR` adds
it to its `InternalsVisibleTo` list for `RealtimeHubs.Add` and gains no new
reference.

```csharp
public sealed record PresenceResource(
    string Tenant, string Company, string App, string ResourceType, string ResourceId);

public sealed record PresenceScope(string Tenant, string Company, string App);

public enum PresenceState { Viewing = 0, Editing = 1 }

public sealed record PresenceCaller(AuthenticationSubject Subject, Guid SessionId)
{
    public bool Impersonated { get; init; }
}

// One client on one resource, as the store keeps it.
public sealed record PresenceEntry(
    AuthenticationSubject Subject,
    Guid SessionId,
    string ClientId,
    PresenceState State,
    string Group,
    DateTimeOffset JoinedAt,
    DateTimeOffset SeenAt,
    DateTimeOffset ExpiresAt);

// One subject present on the resource.
public sealed record PresenceViewer(
    AuthenticationSubject Subject,
    PresenceState State,    // Editing when any live entry of the subject is Editing
    bool Self);             // the caller's own subject, in another client

public sealed record PresenceSnapshot(
    ImmutableArray<PresenceViewer> Viewers, // ordered by authority, then user id
    bool Truncated,
    TimeSpan BeatInterval);

public interface IPresence
{
    Task<PresenceSnapshot> BeatAsync(
        PresenceCaller caller, PresenceResource resource, string clientId,
        PresenceState state, CancellationToken cancellationToken = default);

    Task LeaveAsync(
        PresenceCaller caller, PresenceResource resource, string clientId,
        CancellationToken cancellationToken = default);

    Task<PresenceSnapshot> ReadAsync(
        PresenceCaller caller, PresenceResource resource, string? clientId,
        CancellationToken cancellationToken = default);
}

public sealed record PresenceAccess(bool Allowed, string Group, IReadOnlySet<string> VisibleGroups)
{
    public const string DefaultGroup = "shared";
    public static PresenceAccess Denied { get; }   // (false, "", empty set)
    public static PresenceAccess Shared { get; }   // DefaultGroup, seeing { DefaultGroup }
}

public interface IPresenceAuthorizer
{
    // Denied for an unknown resource as well as a forbidden one.
    ValueTask<PresenceAccess> AuthorizeAsync(
        AuthenticationSubject subject, PresenceResource resource, CancellationToken cancellationToken);
}

public interface IPresenceScopeSource
{
    // The caller's tenant, company and app from trusted context; null refuses.
    ValueTask<PresenceScope?> ResolveAsync(ClaimsPrincipal user, CancellationToken cancellationToken);
}

public interface IPresenceNoticeChannel
{
    Task SendAsync(string resourceKey, string group, RealtimeNotice notice, CancellationToken cancellationToken);
}

public static class PresenceRealtimeGroups
{
    // "tasselli-presence:" + lowercase hex SHA-256 of resource key + "\n" + group
    public static string Name(string resourceKey, string group);
    public static string Name(PresenceResource resource, string group);
}
```

Failures throw `PresenceException`, which implements `IClientErrorException`
and carries one of the errors below. `IPresenceStore`, the store port, is
public so a host can supply another shared store; its operations are named
under [Persistence](#persistence). The caller's own client is never listed;
another tab or device of the same subject is, with `Self`, so the page can
say "you have unsaved changes in another tab". The caller's own entries are
always visible to it, whatever their group: they reveal nothing the caller
does not already know. In an impersonation session `Self` is false on every
viewer and that exemption does not apply, so staff see exactly what the
customer's `VisibleGroups` allow. The authorizer is called once per request,
never per entry.

### Validation

| Value | Rule | Failure |
| --- | --- | --- |
| `Tenant`, `Company`, `App` | The `CacheScope.Key` segment rules: 1 to 200 characters, not blank, no control characters | `Presence.NotFound` |
| `ResourceType` | 1 to 64 of `[a-z0-9.-]`, starting with a letter or digit | `Presence.NotFound` |
| `ResourceId` | 1 to 128 of `[A-Za-z0-9._:-]` | `Presence.NotFound` |
| `ClientId` | 16 to 64 of `[A-Za-z0-9_-]` | `Presence.InvalidInput` |
| `State` | a defined `PresenceState` | `Presence.InvalidInput` |
| `PresenceAccess` | When `Allowed`: `Group` and each visible group 1 to 32 of `[a-z0-9.-]`, at most 16 visible groups, not null; `VisibleGroups` need not contain `Group`. Not checked when denied | `Presence.Unavailable` (fail closed) |
| Caller | `NotificationKeys.IsSubject` (authority 1 to 128 characters), a non-empty session id | `ArgumentException` (a programming error) |

A malformed resource answers as an unknown one, as a malformed notification
id does. The resource id alphabet keeps ids safe in a path segment and makes
the canonical key unambiguous; a product whose ids hold other characters
encodes them first.

The resource key is the lowercase hex SHA-256 of `presence`, tenant,
company, app, resource type and resource id, each prefixed by its UTF-8 byte
length as four big-endian bytes. Length prefixes keep two resources from
sharing a key whatever the segments contain. The digest gives a fixed-length
key and keeps raw ids out of indexes and group names; it is not
confidentiality, since an unkeyed hash of a guessable id can be found by
enumeration.

### Options

```csharp
public sealed class PresenceOptions
{
    public TimeSpan EntryLifetime { get; set; } = TimeSpan.FromSeconds(60);       // 15 s to 10 min
    public TimeSpan EditingEntryLifetime { get; set; } = TimeSpan.FromMinutes(3); // EntryLifetime to 5 min
    public TimeSpan BeatInterval { get; set; } = TimeSpan.FromSeconds(20);        // 5 s to EntryLifetime / 2
    public TimeSpan MinimumWriteInterval { get; set; } = TimeSpan.FromSeconds(5); // 1 s to BeatInterval
    public int MaximumResourcesPerSession { get; set; } = 20;                     // 1 to 200, entries and watching hub connections
    public int MaximumViewers { get; set; } = 50;                                 // per snapshot, 1 to 200
    public TimeSpan SweepInterval { get; set; } = TimeSpan.FromSeconds(10);       // 1 s to 5 min
    public TimeSpan AuthorizerTimeout { get; set; } = TimeSpan.FromSeconds(5);    // 1 s to 30 s
    public TimeSpan NoticeTimeout { get; set; } = TimeSpan.FromSeconds(2);        // 100 ms to 10 s
}
```

`EditingEntryLifetime` deliberately departs from a single 60-second
lifetime: hidden tabs are throttled, and an `Editing` entry is the one that
must not vanish while its owner looks elsewhere. The cost is that a crashed
editor shows "unsaved changes" for up to 3 minutes.

`AddTasselliPresence` validates the options at start (`ValidateOnStart`),
registers `IPresence`, the session end channel and the sweep, adds
`TimeProvider.System` unless one is registered, and adds an internal no-op
`IPresenceNoticeChannel` with `TryAdd`, so a host without the hub runs with
beats and reads only. `AddTasselliPresenceHub` replaces that descriptor when
it is the no-op type and keeps any channel the host registered, so either
registration order gives the hub channel. The start fails without an
`IPresenceStore` or an `IPresenceAuthorizer`. `MapTasselliPresence` and
`MapTasselliPresenceHub` also need an `IPresenceScopeSource`, and throw
`InvalidOperationException` when it is missing, as `MapTasselliNotifications`
does for `IInboxAccess`.

### Beat

`BeatAsync` runs, in order:

1. Validate.
2. Authorize: `AuthorizeAsync` bounded by `AuthorizerTimeout`. `Denied`
   removes the caller's entry for this client, notifies the removed row's
   group, and throws `Presence.NotFound`. An exception, a timeout or an
   invalid outcome throws `Presence.Unavailable` and writes nothing.
3. Write, with `now` from `TimeProvider` and `expires = now +
   EntryLifetime` (`EditingEntryLifetime` for `Editing`), unless the caller
   is in an impersonation session: then nothing is written, so staff see
   who is present but never appear as the customer.
   - **Group change:** when the caller's live entries on this resource
     key carry another group, one `ExecuteUpdateAsync` sets the new group on
     every live row of that subject on that key (all its tabs), whatever
     `MinimumWriteInterval`, and the old and new groups are notified.
   - **Refresh or change:** update the live entry (`expires > now`) seen at
     or before `now - MinimumWriteInterval`, setting state, seen and
     expiry. One row is done; a different state notifies the entry's group.
   - **Coalesce:** when the update touched no row, the entry is read; a
     live entry with the same group, seen within `MinimumWriteInterval`, is
     left as it is (a differing group never coalesces, see above); the
     latest state wins at the next allowed write. The page sends it at once when that window ends; until
     then (up to 5 seconds) the snapshot answered to the beat, and every
     other reader, still shows the previous state.
   - **Join** (`JoinAsync`): count the session's live entries; at
     `MaximumResourcesPerSession` throw `Presence.TooManyResources`.
     Otherwise delete an expired row with the same key, if any, and insert;
     the insert notifies its group. Any `DbUpdateException` on the insert may be
     a duplicate, so the row is read again: a live row means a concurrent
     beat of the same client won, and the beat is coalesced. No row means
     another failure, tried again at most three times, then
     `Presence.Unavailable`.
4. Read the snapshot (below) and return it.

Each statement is a single EF `ExecuteUpdateAsync`, `ExecuteDeleteAsync`,
query or `SaveChangesAsync` with no ambient transaction, so the retry is the
limiter's pattern without its savepoint, and a failed insert aborts nothing
on PostgreSQL. A `DbException` from any statement, a SQL Server deadlock or
a SQLite busy database included, answers `Presence.Unavailable`. The
resource cap is checked before the insert, not under a lock: concurrent
joins of one session on several instances can exceed it by the number of
racing requests. A steady beat costs one update and one read.

### Leave and read

`LeaveAsync` validates, resolves nothing else and deletes the entry with the
caller's resource key, session id and client id. A removed row notifies
its group. It answers the same whether a row existed or not, so it reveals
nothing. It does not call the authorizer: it only shrinks what is stored,
and only the caller's own rows. At the route, a null scope or a malformed
resource also answers 204.

`ReadAsync` validates and authorizes as a beat does, writes nothing, and
returns the snapshot. `clientId` is optional; without it every entry of the
caller's subject counts as `Self` (never in impersonation).

The snapshot query filters in the database on the caller's visible groups
(or the caller's own subject, outside impersonation) and then reads at most
`4 * MaximumViewers` live rows, so `Truncated` never counts a hidden row;
the service folds them into one viewer per subject, drops the
caller's own client, and sets `Truncated` when rows or viewers were cut.

### Expiry and the sweep

Reads compare `expires_utc_ticks` with the reading instance's clock, so an
expired entry disappears from every answer at once; clock skew between
instances of a few seconds is small against the 60-second lifetime. Rows
are deleted by `PresenceSweep`, a hosted service registered by
`AddTasselliPresence` on every instance. Every `SweepInterval`, with a
random offset of up to a quarter interval, it:

1. selects up to 256 distinct (resource key, group) pairs with expired
   rows;
2. for each pair, runs a conditional delete with `expires <= now`;
3. notifies each pair whose delete removed at least one row.

Two instances that sweep at once delete each row once: the database decides
which delete removes it, and the other affects zero rows and sends nothing.
When the two remove different rows of one resource, the resource gets two
notices; a notice carries nothing and the client folds them into one read.
A swept expiry reaches watchers at most `EntryLifetime + SweepInterval`
after the last beat, 70 seconds by default (3 minutes 10 seconds for an
`Editing` entry). A failed sweep is logged and
counted and runs again at the next interval.

### Session end

`AddTasselliPresence` registers `PresenceSessionEndChannel`. For a
`SessionEnd` with a `SessionId` it removes that session's entries; without
one, every entry of the subject except those of `KeepSessionId`. It deletes
and notifies per (resource key, group) pair, inside the publisher's 2-second
limit; what it does not finish expires. The store is shared, so the
instance that commits the revocation removes the entries for all.

The channel implements a new marker in `Tasselli.Application`,
`ISessionEndCleanup : ISessionEndChannel`: a channel that removes stored
data and closes no hub connection. The realtime start check becomes "every
channel that is not an `ISessionEndCleanup` is a `LocalSessionEndChannel`",
so presence never silences `RequireDistributedChannel` or the local-only
warning.

Gaps, bounded by the lifetime plus `SweepInterval`: a beat already past
authentication can insert after the delete; a process that ends sessions
without presence registered removes nothing; and an idle or absolute
session expiry publishes no `SessionEnd`. The last is a deliberate gap
against "removed at once on session end": closing it would need a timer per
session or a session-store join on every read.

### Errors

| Code | Status | When |
| --- | --- | --- |
| `Presence.NotFound` | 404 | Malformed resource, null scope, authorizer answered `Denied` (`ErrorType.NotFound`) |
| `Presence.InvalidInput` | 400 | Malformed client id, state or body (`ErrorType.Failure`) |
| `Presence.TooManyResources` | 409 | The session holds `MaximumResourcesPerSession` live entries (`ErrorType.Conflict`) |
| `Presence.Unavailable` | 503 | Scope source, authorizer or store threw or timed out |
| `Presence.Denied` | none | Hub only: the `HubException` message of a refused `Watch` |

Following RFC 0002, the Kernel gains `PresenceUnavailableError`
(`ErrorType.Failure`), a `JsonDerivedType` on `Error` mapped to 503 in
`ErrorHttpStatus` next to `AccessPolicyUnavailableError`, so the status is
the same through `ToApiResult` and `UseTasselliExceptionHandler`. The host's
rate limiting policy answers 429 before any of them.

### HTTP routes

`MapTasselliPresence(prefix, authorizationPolicy, rateLimitPolicy)` returns
the `RouteGroupBuilder` and requires both named policies. The rate limit
policy must be partitioned per session (or per subject): a partition by
tenant, resource or address would let one participant's beats exhaust
another's bucket, and the 429 would reveal hidden activity. It reads
`tasselli:authority`, `TasselliClaimTypes.UserId` (`tasselli:user_id`),
`tasselli:session_id` and `tasselli:actor_key` from the identity whose
`AuthenticationType` is the `TasselliSession` scheme, as
`RealtimeConnection.From` does; `ClaimTypes.NameIdentifier` holds the
subject key hash and is not used. A principal without that identity answers
404: an API key carries `tasselli:credential_authority` and no session id
(`CredentialHttp.cs`). A restricted session never reaches the routes: under
the `TasselliSession` scheme the session handler rejects it during
authentication, since the routes do not call `AllowRestrictedSession`. The
resource comes from `IPresenceScopeSource` and the path. Bodies are JSON of
at most 1 KiB; answers use the result envelope with the trace id and
`Cache-Control: no-store`. The session handler checks `X-Session-CSRF` on
browser writes.

| Route | Body | Answer |
| --- | --- | --- |
| `POST {prefix}/{type}/{id}/beat` | `{ clientId, state }`, state `viewing` or `editing` | 200 snapshot |
| `POST {prefix}/{type}/{id}/leave` | `{ clientId }` | 204 |
| `GET {prefix}/{type}/{id}?clientId=` | | 200 snapshot |

```json
{
  "viewers": [
    {
      "subject": { "authority": "https://id.example", "userId": "1f0c5c1e-6a43-4a8e-9c1b-2d4b0f3c9a10" },
      "state": "editing",
      "self": false
    }
  ],
  "truncated": false,
  "beatIntervalSeconds": 20
}
```

The page beats at `beatIntervalSeconds`, set by the host.

### Presence hub

`AddTasselliPresenceHub()` registers `TasselliPresenceHub` through
`RealtimeHubs.Add`, so its connections get the immediate close on session
end and the periodic re-authentication, and registers the hub
`IPresenceNoticeChannel` as described under [Options](#options).
`MapTasselliPresenceHub(route, authorizationPolicy)` maps it as
`MapTasselliNotificationHub` maps the notification hub.

- `Watch(string resourceType, string resourceId)` leaves the hub groups of
  the previous watch, resolves the scope, authorizes and joins one hub
  group per presence group in `VisibleGroups`, named
  `PresenceRealtimeGroups.Name(resourceKey, group)`. The default notice
  channel and a product hub that relays presence notices use that same
  name, which hashes the resource key and the group whole, so the name
  is unambiguous and carries no resource or group. One resource per connection: an editor page opens one stream. A
  refusal throws `HubException` with `Presence.Denied`; a scope source or
  authorizer failure, a second call within 2 seconds, or a session that
  already watches on `MaximumResourcesPerSession` connections, checked
  before the scope source and the authorizer run, throws
  `Presence.Unavailable`. Both leave the previous hub groups. A watcher
  with no visible group joins none and receives no notices; there is no
  hub group per subject, so even its own other tabs show up only at its
  next beat or read. This is a deliberate limit.
- `Unwatch()` leaves the hub groups.
- `denied` (no arguments) tells the client a watch was dropped by the
  periodic check.
- The client receives `changed` with
  `{ eventId, type: "presence.changed", revision }`; `eventId` is a random
  Guid and `revision` the change's Unix time in milliseconds.

The hub keeps each connection's watch in process: the `PresenceResource`
resolved at `Watch`, the subject and a generation number, dropped in
`OnDisconnectedAsync`. Every `ReauthenticationInterval` (60 seconds) a
hosted check runs only `AuthorizeAsync` again for each watch, spread across
the interval; it has no `HttpContext`, so the stored resource is reused. It
leaves hub groups no longer visible and joins newly visible ones. A
refusal removes the hub groups only when that watch's generation is still
current, so a concurrent re-watch survives, and sends `denied` to the
connection so the Kit stream ends with `event: denied` instead of sitting
idle. An authorizer that throws, times out or answers an invalid access
keeps the watch; the third such check in a row drops it as a refusal
does, and a valid answer resets the count. Without a SignalR backplane a notice reaches
the watchers on the instance that made the change; others see it at their
next beat. A host with several instances adds a backplane.

### Persistence

`PresenceEntryConfiguration(string? schema)` maps one table,
`presence_entries`; the host applies it and generates its own migration.

| Column | Type | Notes |
| --- | --- | --- |
| `resource_key` | 64 ASCII | Hex SHA-256 of the canonical resource |
| `session_id` | Guid | |
| `client_id` | 64 ASCII | |
| `subject_authority` | 128 | |
| `subject_user_id` | Guid | |
| `state` | int | 0 Viewing, 1 Editing |
| `presence_group` | 32 ASCII | From the authorizer at the last write |
| `joined_utc_ticks` | long | |
| `seen_utc_ticks` | long | |
| `expires_utc_ticks` | long | |

The primary key is (`resource_key`, `session_id`, `client_id`). Indexes:
`expires_utc_ticks` for the sweep, `session_id` for a session end, and
(`subject_user_id`, `subject_authority`) for a subject-wide end. None is
filtered, and the group needs none: reads already narrow to one resource
key through the primary key, and the sweep reads the group from rows it
found by expiry. The table holds no tenant, company, app or resource id in clear.

`IPresenceStore` operations: `UpdateAsync` (refresh or change),
`JoinAsync` (returns joined, coalesced or limit reached), `RemoveAsync`,
`ReadAsync` (takes the visible groups), `RemoveSessionAsync` and
`SweepAsync` (both return the (resource key, group) pairs whose deletes
removed rows). `AddTasselliPresenceStore<TContext>`
uses `IDbContextFactory<TContext>` and opens a context per operation, so it
never joins the caller's transaction. `AddTasselliPresenceMemoryStore`
keeps the same contract in one process and is documented as single-instance
only. A tenant database router is out of scope: entries live in the
database of the registered context.

### Observability

A static meter `Tasselli.Presence` with the counters
`tasselli.presence.beats` (tag `result`: `refreshed`, `changed`, `joined`,
`coalesced`), `.joins`, `.leaves`, `.expiries`, `.session_removals`,
`.refusals` (tag `reason`: `forbidden`, `limit`, `invalid`, `unavailable`)
and `.notice_failures`. `[LoggerMessage]` warnings name the failing part
and the exception type only. No log line, tag or notice carries a
resource, subject, session or client id.

### Subject erasure

An erasure's `Erased` session end removes the subject's entries through the
channel above; anything missed is swept within the lifetime. Presence adds
no erasure participant (see [Unresolved questions](#unresolved-questions)).

### Kit side

Targets the Kit minor after 0.5.0, once Tasselli 0.35.0 is published.

- **BFF routes.** `@tasselli/sveltekit-bff/presence` exports
  `presenceRoutes(upstream = '/presence')` for `createBff` and
  `createPresence(bff, options)` with the handlers `beat`, `leave`, `read`
  and `stream`, as `createNotifications` does. Each opens the browser's
  context, checks type, id, client id and state before any upstream call
  (400 `Bff.InvalidInput`), calls the backend with the sealed session and
  rebuilds the answer from checked fields; `Presence.*` codes pass through.
- **Stream.** A GET answering `text/event-stream` with the notification
  stream's admission checks, caps, lifetime and `retry`/`denied` rules: one
  hub connection to `TasselliPresenceHub`, `Watch(type, id)`, and
  `event: presence` with `data: {}` per `changed`. Off by default. The hub
  client (`src/internal/hub-protocol.ts` on kit-0.5.0) hard-codes `Watch`
  with one argument, the `inbox` target and the `Notifications.Denied`
  refusal, and knows no pushed invocation but `inbox`; it is generalized to
  take the method, arguments, pushed target and denied code, and to end the
  stream with `event: denied` on a pushed `denied` invocation, with tests
  for both hubs.
- **Relay.** A product on the realtime relay calls `Watch` directly.
- **Browser helper.** `@tasselli/sveltekit-presentation/presence-client`
  exports `trackPresence(client, { type, id, editing, onChange })`. It
  mints the client id with `crypto.randomUUID()` in memory per page (a
  duplicated tab copies `sessionStorage`); beats at the answered interval
  while visible, at once on `visibilitychange` to visible and when
  `editing()` changes (or when `MinimumWriteInterval` allows), and while
  hidden only when editing. In Chrome, chained timers in a tab hidden 5
  minutes or more wake at most once a minute; `EditingEntryLifetime` (3
  minutes) keeps an `Editing` entry alive through that, while a hidden
  `Viewing` tab drops out after 60 seconds and returns on its first visible
  beat. A frozen or discarded tab stops beating altogether; the lifetime
  removes its entry. It
  leaves on `pagehide` with `fetch` and `keepalive`, reads on each event
  at most once a second, stops on 404 and backs off with jitter on 409, 429
  and 503. It renders nothing.
- **Compatibility.** A host before 0.35.0 answers 404; the helper stops.

### Test plan

- Unit: validation, resource keys that would collide without length
  prefixes, the snapshot fold (`Editing` wins, `Self` excluding the calling
  client and false in impersonation, `Truncated`), option bounds.
- Service over the memory store with `ManualClock`
  (`tests/Tasselli.Testing/`): join, refresh, change, a change inside
  `MinimumWriteInterval` written at the next beat, expiry at
  `EntryLifetime` and `EditingEntryLifetime`, the sweep's one notice per
  (resource, group), leave twice, no writes in impersonation, the no-op channel.
- Authorization and isolation: a refused beat removes the entry and
  notifies; an authorizer that throws or times out writes nothing and
  answers 503; a null scope; two tenants, companies or apps with the same
  type and id never meet; another session's entry is out of reach.
- Limits: the 21st resource refused, expired entries not counted.
- Groups: a customer never sees agent entries nor receives a notice caused
  by an agent's beat, state change, leave, expiry or session end, while an
  agent sees both groups; a group change between beats moves both tabs of
  a two-tab subject in one update and notifies both groups; a re-check after `VisibleGroups` shrinks leaves the hub group;
  own entries in a hidden group stay visible as `Self`, but not in
  impersonation; `Truncated` unaffected by hidden rows; an invalid outcome
  answers 503; `PresenceAccess.Shared` behaves as a single group.
- Session end: one session, a subject, all but `KeepSessionId`, `Erased`,
  a slow channel; with presence registered, `RequireDistributedChannel`
  and only the local channel otherwise still fail the start, and the
  warning still logs without it.
- EF store on SQLite, PostgreSQL 16 and live SQL Server 2022: every
  operation; concurrent beats of one client from two store instances (one
  row, one notice, the loser coalesced after its re-read); a SQL Server
  deadlock victim and a busy SQLite database answering 503; concurrent
  joins at the cap; two sweeps on one store; DDL without filtered indexes.
- HTTP and hub: golden route shapes, `no-store`, CSRF, body size, API key
  principal, envelope and trace id, 503 through both error paths with no
  `Retry-After` header, as for `AccessPolicyUnavailableError`; the hub
  channel winning in both registration orders and a host channel kept;
  `denied` after a refusal, a re-watch surviving a stale refusal; watch,
  rewatch, refusal, a watch dropped at the next pass after the authorizer
  starts refusing.
- Logs and metrics: no resource, subject, session or client id (test sink).
- Kit: input checks before upstream, stream paths, the generalized hub
  client on both hubs, the helper's timing, visibility, leave and back-off,
  contract tests against a real 0.35.0 host.

### Delivery plan

Tasselli 0.35.0, one commit per slice:

1. Contracts: records, ports, errors, validation, resource key and their
   unit tests.
2. Service, options, memory store, sweep, session end channel, meter and
   logging, tested over the memory store.
3. EF store and mapping, with the provider tests and a row in the
   persistence rules table.
4. `PresenceUnavailableError`, the `ISessionEndCleanup` marker and the
   realtime start check, with their tests.
5. `Tasselli.Presence.AspNetCore`: routes, hub and watch check, with HTTP
   and hub tests.
6. Guide `docs/content/presence.md` with its Italian copy, package and API
   reference entries, and the changelog entry naming this RFC.

Kit minor after 0.5.0: the hub client generalization, the BFF routes and
the stream, then the browser helper, then the contract tests and the guide.

## Security considerations

| Threat | Effect if unhandled | Control in this design |
| --- | --- | --- |
| Cross-tenant read | A caller sees who works on another tenant's record | Tenant, company and app come from `IPresenceScopeSource` on the server, never from the request; they are in the resource key, so another tenant's rows never match. |
| Reading a record the caller may not see | Presence reveals who works on a record, or that it exists | `AuthorizeAsync` on every beat, read and watch; `Denied`, a malformed resource and an unknown resource all answer the same 404. |
| Authorizer or scope source fails | Presence answered without a decision | Fail closed: 503 `Presence.Unavailable`, nothing written, bounded by `AuthorizerTimeout`. |
| Lost right keeps showing data | A removed member keeps watching | The next beat or read answers 404 and removes the entry; the watch check drops the watch within about two re-authentication intervals, since a pass checks the watches it found at its start, spread across the interval; an authorizer that times out stretches a pass. An authorizer that keeps failing drops it at the third failed check in a row. |
| Acting on another session's entry | A caller refreshes or removes someone else's presence | Every write and delete is filtered by the session id of the authenticated caller; the client id is not a credential. |
| Asymmetric visibility | A participant learns presence it must not see, from the snapshot or from notice timing | The snapshot is filtered by group in the database query; a change in group G notifies only the hub group of G, and a watcher joins only the hub groups of its visible groups. A customer can still infer activity from product data, such as a ticket's status changing; that is out of scope. On SQLite, agent writes can add measurable latency to the customer's beat through the database-wide write lock; this is accepted, and row-level locking makes the same inference impractical on PostgreSQL and SQL Server. |
| Shared rate limit bucket | An agent's beats exhaust the customer's bucket, and the 429 reveals them | The routes' rate limit policy is required to be partitioned per session or subject, as the guide states. |
| Impersonation | Support staff appear as the customer | Impersonation sessions read but never write entries, and see `Self` false. |
| Ghost entries after logout or revocation | A signed-out person still appears | The session end channel deletes the session's rows in the shared store; any row it misses, and every row of a session that expired, goes within `EntryLifetime + SweepInterval` (`EditingEntryLifetime` for editing). |
| Presence channel hides a missing distributed channel | Hub connections of a revoked session stay open on other instances | The realtime start check ignores `ISessionEndCleanup` channels. |
| Store flood from a client bug | Unbounded rows or writes | At most `MaximumResourcesPerSession` live entries per session (approximate under concurrent joins), one write per entry per `MinimumWriteInterval` for any change, state included, the host's required rate limit policy, and 1 KiB bodies. |
| Leaks through notices, logs and metrics | Resource or subject ids reach an operator, a browser or a log store | Notices carry a random id, a type and a time; `PresenceRealtimeGroups.Name` hashes each hub group name whole; logs and tags carry part names and exception types only. |
| Activity profiling | The snapshot reveals idle time or tab counts | One item per subject, no join or last-seen time, no session or client id. |
| Notice without a backplane | A watcher on another instance misses a change | Content-free and advisory: the next beat answers the current snapshot within `BeatInterval`. |
| Cross-site writes | A page of another origin beats or leaves for the person | Writes are POST under the session's CSRF check; the Kit adds its own origin checks. |

An unauthenticated caller learns nothing: every route and the hub need a
Tasselli session. Presence writes no audit rows: a beat every 20 seconds per
open editor would swamp the audit trail and record nothing a security
review needs. Refusals are counted in `tasselli.presence.refusals`.

## Drawbacks

- One more table, a migration per host and a sweep on every instance.
- An update and a read every 20 seconds per open editor.
- Pushes need a SignalR backplane across instances; without one, other
  instances learn of a change at their next beat.
- The resource cap is approximate under concurrent joins.
- A second hub connection per editor page for products that already use a
  hub of their own, unless they replace the notice channel.
- The product must keep its authorizer cheap: it runs on every beat and
  on every watch at each re-authentication pass.
- With the Kit stream, each editor tab holds one more event stream and the
  BFF one more backend hub socket. Over HTTP/1.1 a browser allows 6
  connections per origin, and the Kit caps streams at 6 per browser context
  (`limits.perContext`, kit-0.5.0 `notifications.ts`), shared with the
  notification stream. HTTP/2 in front of the BFF, or one shared stream per
  tab set, is future work.

## Rationale and alternatives

- **App-wide notice on `IRealtimePublisher`.** A notice to `(tenant,
  company, app, "presence")` needs no new hub, but it carries no resource,
  so every open editor of the app reads its snapshot on every change in
  any record: reads grow with the square of open editors. A notice that
  names the resource would leak it to every member of the app.
- **Per-resource groups on the product's hub.** Tasselli cannot add hub
  methods to a product hub, and the Kit stream needs a known hub and
  method. The replaceable `IPresenceNoticeChannel` and
  `PresenceRealtimeGroups.Name` keep this open for a product that wants it.
- **`JoinPresence` and `LeavePresence` hub methods with leave on
  disconnect.** The hub methods are `Watch` and `Unwatch` because they only
  subscribe, as `TasselliNotificationHub.Watch`
  does, and "join" would suggest membership. Membership on the hub would
  give two membership paths with different lifetimes, and the BFF stream
  case would still need the HTTP beat.
- **Server-minted client ids.** A round trip and state to keep, for
  nothing once every operation is filtered by session.
- **Upsert through provider SQL** (`INSERT ... ON CONFLICT`, `MERGE`). One
  statement instead of up to four on a join, but raw SQL is banned in
  `src/` (TAS0002), and EF has no portable upsert.
- **A generic `ServiceUnavailableError`** in the Kernel instead of
  `PresenceUnavailableError`. Either works; this RFC follows the
  feature-specific precedent of RFC 0002 and leaves the generic type to the
  maintainers. Both are wire compatible: `Error` serializes without a
  discriminator (`Error.cs`), and the Kit accepts any `Area.Code` code
  (`codePattern`, kit-0.5.0 `transport.ts`).
- **Lazy expiry only** leaves rows nobody reads and reports no expiry; **a
  sweeper elected by lease** adds a table and a failover path to avoid
  harmless duplicate notices.
- **A shared per-session beat counter.** One more row and write per beat
  (or `IActionLimiter`, which needs the caller's transaction); coalescing
  and the cap already bound a session to 20 writes per 5 seconds.
- **403 or an empty 200 for an unauthorized caller.** A 403 says the record
  exists; an empty 200 makes a refused beat look stored. Notifications and
  RFC 0001 answer 404 for the same case.
- **Routes and hub in `Tasselli.Realtime.SignalR`.** One package fewer,
  but the realtime package would gain a reference to the result envelope;
  a separate package mirrors `Tasselli.Notifications.AspNetCore`.
- **Asymmetric presence elsewhere.** Filtering in the client or the BFF
  still sends hidden entries and notices over the wire. A call to the
  authorizer per entry costs one product check per row on every beat. A
  separate resource per audience makes the page beat twice and merge two
  snapshots. Groups decided once per request avoid all three.
- **Other shapes of the API.** A boolean `CanSee` cannot carry the group,
  and a synchronous one cannot do a product check that needs I/O, hence
  `AuthorizeAsync` returning `PresenceAccess`. A bare user id is unique only
  within its authority, hence `AuthenticationSubject`. An ambient caller
  does not exist in `Tasselli.Application`, hence `PresenceCaller`, as the
  notification ports take the principal. A snapshot of raw entries would
  expose session and client ids, hence `PresenceViewer`.
- **"Other subjects only" snapshots.** They hide the caller's other tabs,
  which the page needs to warn about its own unsaved changes.

## Prior art

- **Phoenix Presence** tracks presences per topic, replicates them across
  nodes as a CRDT and broadcasts diffs. Here state lives in the host's
  database and notices carry no content.
- **The Yjs awareness protocol** marks a client offline after 30 seconds
  without an update; the entry lifetime plays that role.
- **SignalR groups** do not survive a reconnect, so a watch is renewed on
  every connection and presence itself lives in the store.

Sources:
[Phoenix.Presence](https://hexdocs.pm/phoenix/Phoenix.Presence.html),
[Yjs awareness](https://docs.yjs.dev/api/about-awareness),
[SignalR groups](https://learn.microsoft.com/aspnet/core/signalr/groups).

## Unresolved questions

None. Settled at acceptance:

- **Erasure participant.** None. The `Erased` session end and the sweep
  remove a subject's entries within `EntryLifetime + SweepInterval`; the
  erasure guide says so.
- **Viewing in impersonation.** Read-only, as written: an impersonation
  session reads presence and never writes entries.

## Future possibilities

- A Kit UI component that renders viewers with names from a product
  callback.
- Field-level presence, cursors or typing markers as an optional payload
  on the entry.
- A tenant database router for the store, as notifications have.
- A lease-based single sweeper, if duplicate expiry notices prove costly.
- One shared presence stream per browser for several open records, to stay
  under the per-origin and per-context connection caps.
