# Document presence

Presence tells a page who else has the same record
open and whether they have unsaved changes. A page beats every 20 seconds for
an opaque resource, Tasselli keeps one short-lived entry per open page in a
shared store, and a snapshot lists the subjects your product allows the caller
to see. Every change sends a content-free notice to the people watching that
resource. Your product decides which resources exist, who may see them and how
the header looks.

A host that does not register presence sees no change: no table, no route, no
hub and no hosted service.

This guide follows the order in which you build it, starting with
[how the parts fit together](/tasselli-dotnet/0.40.0/en/presence#how-it-fits-together) and
[the setup](/tasselli-dotnet/0.40.0/en/presence#set-up): registration, the scope source, the
authorizer and its groups, the routes and their rate limit, the hub, expiry,
session end, impersonation, persistence, metrics and erasure. It ends with the
[security notes](/tasselli-dotnet/0.40.0/en/presence#security-notes) and the
[reference](/tasselli-dotnet/0.40.0/en/presence#reference).

## How it fits together

| Term | Meaning |
| --- | --- |
| Resource | What people have open, named by your product: a tenant, a company, an app, a resource type and a resource id, for example `("t-42", "c-7", "crm", "order", "8812")`. Tasselli validates it and never interprets it |
| Client | One open page, usually a tab, named by a random client id the page mints. Two tabs of one subject are two entries |
| Entry | One client on one resource, `Viewing` or `Editing` (unsaved changes), with an expiry. A beat joins or refreshes it |
| Snapshot | One item per subject present, with the combined state |
| Presence group | A short label the authorizer gives the caller's entries, and the set of labels the caller may see. Entries outside that set never leave the server, and their changes never notify the caller |
| Watch | A hub subscription to the resource's change notices. It does not make the caller present |

A beat is an HTTP request: the page sends its client id and state, Tasselli
authorizes the caller for the resource, writes the entry and answers the
snapshot. A leave removes the entry. A read answers the snapshot without
writing. Beats and reads work without the hub, so a page that polls every beat
interval needs nothing else; the hub only makes changes arrive sooner.

| Package | Holds |
| --- | --- |
| `Tasselli.Application` | The contracts and ports in `Tasselli.Application.Presence`, the options, the error codes, the resource grammar and the resource key; no ASP.NET dependency |
| `Tasselli.Infrastructure` | The presence service, the EF and memory stores, the sweep and the session end channel |
| `Tasselli.Presence.AspNetCore` | The HTTP routes and the presence hub, on `Tasselli.Realtime.SignalR` |
| `Tasselli.Kernel` | `PresenceUnavailableError`, the 503 error `Presence.Unavailable` |

Your product keeps four things: the scope source, the authorizer, the route
policies (authorization and a rate limit partitioned per session) and the
screens. A browser that cannot hold a hub connection beats and reads over HTTP
only.

## Set up

1. Register presence, a store and your two ports
   ([Register it](/tasselli-dotnet/0.40.0/en/presence#register-it)).
2. Implement `IPresenceScopeSource` ([Scope source](/tasselli-dotnet/0.40.0/en/presence#scope-source))
   and `IPresenceAuthorizer` ([Authorizer](/tasselli-dotnet/0.40.0/en/presence#authorizer)).
3. For the EF store, apply `PresenceEntryConfiguration` in your context,
   register a context factory and generate your migration
   ([Persistence](/tasselli-dotnet/0.40.0/en/presence#persistence)).
4. Add a rate limit policy partitioned per session and map the routes
   ([HTTP routes](/tasselli-dotnet/0.40.0/en/presence#http-routes)).
5. Optional: add and map the hub
   ([Realtime hub](/tasselli-dotnet/0.40.0/en/presence#realtime-hub)). With several instances, add a
   SignalR backplane.

## Register it

```csharp
builder.Services.AddTasselliPresence(options =>
{
    options.EntryLifetime = TimeSpan.FromSeconds(60);
    options.MaximumResourcesPerSession = 20;
});
builder.Services.AddDbContextFactory<AppDbContext>(/* your provider */);
builder.Services.AddTasselliPresenceStore<AppDbContext>(); // or AddTasselliPresenceMemoryStore()
builder.Services.AddSingleton<IPresenceAuthorizer, OrderPresenceAuthorizer>();
builder.Services.AddSingleton<IPresenceScopeSource, CompanyPresenceScope>();
builder.Services.AddTasselliPresenceHub(); // optional

// In OnModelCreating:
modelBuilder.ApplyConfiguration(new PresenceEntryConfiguration("app"));

builder.Services.AddRateLimiter(options =>
    options.AddPolicy("presence", http => /* a partition per session */));
app.MapTasselliPresence("/presence", "app-user", "presence");
app.MapTasselliPresenceHub("/hubs/presence", "app-user");
```

`AddTasselliPresence` is in `Tasselli.Infrastructure`. It validates the options
at start, registers `IPresence`, the sweep and the session end channel, adds
`TimeProvider.System` unless one is registered, and adds a notice channel that
sends nothing unless one is registered, so a host without the hub runs with
beats and reads only. The start fails without an `IPresenceStore` or an
`IPresenceAuthorizer`.

`MapTasselliPresence` and `MapTasselliPresenceHub` also need an
`IPresenceScopeSource` and throw `InvalidOperationException` at mapping when it
is missing. A blank prefix, route or policy name throws `ArgumentException`.

`IPresenceAuthorizer` may be scoped. The hub's periodic check calls it outside
any request, from a service scope of its own for each call, so it can depend on
scoped services such as a `DbContext`.

### Choose a store

| Store | Use it when |
| --- | --- |
| `AddTasselliPresenceStore<TContext>()` | Your host has more than one instance, or you want entries to survive a restart. It keeps entries in the database of the registered context |
| `AddTasselliPresenceMemoryStore()` | One instance only: entries never reach another process, so a second instance would show a different list |

The EF store opens a context per operation from `IDbContextFactory<TContext>`,
so it never joins your transaction. The start fails unless the factory is
registered with `AddDbContextFactory` and `PresenceEntryConfiguration` is
applied to the context. A host may supply its own shared `IPresenceStore`
instead; its operations are documented on the interface.

## Scope source

`IPresenceScopeSource.ResolveAsync(ClaimsPrincipal, CancellationToken)` returns
the caller's `PresenceScope(Tenant, Company, App)` from trusted server-side
context, for example a claim or the tenant admitted by your middleware. It
never reads the request body. Returning `null` refuses: the route answers 404
`Presence.NotFound` and the hub refuses the watch.

Tenant, company and app are part of the resource key, so two tenants with the
same resource type and id never meet. The routes take only the resource type
and id from the path.

A scope source that throws or takes longer than `AuthorizerTimeout` answers 503
`Presence.Unavailable`.

## Authorizer

`IPresenceAuthorizer.AuthorizeAsync(subject, resource, cancellationToken)`
answers a `PresenceAccess(Allowed, Group, VisibleGroups)`. It runs once per
beat, read and watch, never per entry, so keep it cheap. Return
`PresenceAccess.Denied` for an unknown resource as well as a forbidden one, so
the two look the same.

```csharp
sealed class OrderPresenceAuthorizer(IDbContextFactory<AppDbContext> contexts)
    : IPresenceAuthorizer
{
    public async ValueTask<PresenceAccess> AuthorizeAsync(
        AuthenticationSubject subject,
        PresenceResource resource,
        CancellationToken cancellationToken)
    {
        await using AppDbContext db = await contexts.CreateDbContextAsync(cancellationToken);
        return resource.ResourceType == "order"
            && await Orders.CanReadAsync(db, subject, resource.Tenant, resource.Company, resource.ResourceId, cancellationToken)
                ? PresenceAccess.Shared   // everyone in group "shared", seeing "shared"
                : PresenceAccess.Denied;
    }
}
```

A helpdesk is asymmetric: agents see other agents and the customer, the
customer sees nobody but its own other tabs.

```csharp
return await Tickets.IsAgentAsync(db, subject, resource.ResourceId, cancellationToken)
    ? new PresenceAccess(true, "agent", new HashSet<string> { "agent", "customer" })
    : await Tickets.IsRequesterAsync(db, subject, resource.ResourceId, cancellationToken)
        ? new PresenceAccess(true, "customer", new HashSet<string>())
        : PresenceAccess.Denied;
```

Agents read "the customer is drafting a reply" from the customer's `Editing`
beats. The customer's snapshots and notices never include an agent.

The answer is checked before it is used. When `Allowed`, `Group` and each
visible group are 1 to 32 of `[a-z0-9.-]`, there are at most 16 visible groups
and the set is not null. `VisibleGroups` need not contain `Group`. An invalid
answer, a thrown exception or a timeout answers 503 `Presence.Unavailable` and
writes nothing. A `Denied` answer on a beat or read removes the caller's entry
for that client and answers 404, so a lost right drops the person from every
snapshot at the next beat.

### Presence groups

A presence group is a label on an entry. The snapshot query filters in the
database on the caller's `VisibleGroups`, so entries in other groups never
leave the server, and `Truncated` never counts a hidden row. A change in group
G notifies only the hub group of G, and a watcher joins only the hub groups of
its visible groups.

- `PresenceAccess.Shared` puts everyone in the group `shared`, seeing `shared`.
- The caller's own other entries stay visible to it whatever their group, as
  `Self`. They reveal nothing the caller does not know. This does not apply in
  an [impersonation session](/tasselli-dotnet/0.40.0/en/presence#impersonation).
- When a subject's group changes between beats, every live entry of that subject
  on the resource moves in one update, whatever `MinimumWriteInterval`, and both
  groups are notified.
- A customer can still infer activity from product data, such as a ticket's
  status changing. Presence does not hide that.

## HTTP routes

```csharp
app.MapTasselliPresence("/presence", "app-user", "presence");
```

`MapTasselliPresence(prefix, authorizationPolicy, rateLimitPolicy)` returns the
`RouteGroupBuilder` and requires both named policies. The caller is the
Tasselli session: the routes read `tasselli:authority`, `tasselli:user_id`,
`tasselli:session_id` and, in impersonation, `tasselli:actor_key` from the
identity of the `TasselliSession` scheme. A principal without that identity,
such as an API key, answers 404. So does a restricted session, even under a
group with `AllowRestrictedSession()`.
Every write passes the session handler's browser write check
(`X-Session-CSRF`) before the route runs.

| Route | Body | Answer |
| --- | --- | --- |
| `POST {prefix}/{type}/{id}/beat` | `{ "clientId": "...", "state": "viewing" }` | 200 snapshot |
| `POST {prefix}/{type}/{id}/leave` | `{ "clientId": "..." }` | 204 |
| `GET {prefix}/{type}/{id}?clientId=` | | 200 snapshot |

- `state` is `viewing` or `editing`. Other spellings and numbers answer 400.
- `clientId` is 16 to 64 characters of `[A-Za-z0-9_-]`; the page mints it, for
  example with `crypto.randomUUID()` in memory per page. A client id is not a
  credential: every write is filtered by the caller's session id.
- A write body must be a JSON object of at most 1 KiB with a JSON content type.
  A larger body, another content type, malformed JSON or a repeated query
  value answers 400 `Presence.InvalidInput`.
- On the read route `clientId` is optional. Without it, every entry of the
  caller's subject counts as `Self`.
- `type` is 1 to 64 of `[a-z0-9.-]` starting with a letter or digit, and `id`
  is 1 to 128 of `[A-Za-z0-9._:-]`. Encode any other id before it reaches the
  path. A malformed resource answers 404, as an unknown one does.
- A leave answers 204 whether or not an entry existed, and also for a null scope
  or a malformed resource. It does not call the authorizer: it only shrinks what
  is stored, and only the caller's own rows. A malformed client id answers 400.

A 200 body is the `value` of the Tasselli result envelope; a failure is the
envelope with `error.code` and `traceId`:

```json
{
  "isSuccess": true,
  "value": {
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
}
```

- `viewers` has one item per subject, ordered by authority and then user id.
  `state` is `editing` when any live entry of the subject is editing.
- The caller's own client is never listed. Another tab or device of the same
  subject is, with `self` true, so the page can say "you have unsaved changes
  in another tab".
- `truncated` is true when rows or viewers were cut at `MaximumViewers`.
- The page beats every `beatIntervalSeconds`, set by the host (at least 1).
- The snapshot carries no session id, client id, join time or last-seen time.

Answers carry `Cache-Control: no-store`. Errors are listed under
[Error codes](/tasselli-dotnet/0.40.0/en/presence#error-codes).

### What a beat does

1. Validates the resource, the client id and the state.
2. Calls the authorizer. A denial removes the caller's entry for this client,
   notifies its group and answers 404.
3. Writes the entry, unless the session is an impersonation. A new client joins,
   at most `MaximumResourcesPerSession` live entries per session (409
   `Presence.TooManyResources` beyond that; the cap is approximate under
   concurrent joins). A live entry is refreshed, and a state change notifies the
   entry's group.
4. Reads the snapshot and answers it.

One entry is written at most once per `MinimumWriteInterval`, a state change
included. A beat inside that window is coalesced: it writes nothing, and the
latest state wins at the next allowed write. Until then, up to 5 seconds by
default, every reader still sees the previous state, so a page that changes
state sends a beat again when the window ends.

### Rate limiting

The rate limit policy must be partitioned per session or per subject. A
partition by tenant, resource or address lets one participant's beats exhaust
another's bucket, and the 429 then reveals activity the authorizer hides: an
agent's beats could make a customer's requests fail.

```csharp
builder.Services.AddRateLimiter(options =>
    options.AddPolicy("presence", http =>
        http.User.FindFirst("tasselli:session_id")?.Value is { } session
            ? RateLimitPartition.GetTokenBucketLimiter(
                session,
                _ => new TokenBucketRateLimiterOptions
                {
                    TokenLimit = 20,
                    TokensPerPeriod = 20,
                    ReplenishmentPeriod = TimeSpan.FromSeconds(10),
                    QueueLimit = 0,
                })
            : RateLimitPartition.GetNoLimiter("no-session")));

app.UseAuthentication();
app.UseAuthorization();
app.UseRateLimiter();
```

Authentication must run before the rate limiter, or the policy sees no session
claim. A request without a session gets no limiter of this policy, so it never
shares a bucket with a participant; route authorization rejects it anyway.

A steady beat costs one update and one read per open page every beat interval.
The limiter answers 429 before any presence code runs.

## Realtime hub

```csharp
builder.Services.AddTasselliPresenceHub();
app.MapTasselliPresenceHub("/hubs/presence", "app-user");
```

`AddTasselliPresenceHub` uses the hub registration of `Tasselli.Realtime.SignalR`:
detailed errors off, the immediate close when a session ends and the periodic
re-authentication. It also registers the hub notice channel, replacing the
channel `AddTasselliPresence` adds in either registration order and keeping one
your host registered. A host without `AddTasselliPresenceHub`,
`AddTasselliPresence`, an `IPresenceAuthorizer` or an `IPresenceScopeSource`
throws `InvalidOperationException` at mapping.

A connection hears nothing until it calls `Watch(resourceType, resourceId)`.
`Watch` leaves the hub groups of the previous watch, resolves the scope,
authorizes and joins one hub group per visible presence group. A connection
watches one resource: an editor page opens one stream. `Unwatch()` leaves the
groups. Watching never makes the caller present; only a beat does.

The client receives:

| Message | Payload | Meaning |
| --- | --- | --- |
| `changed` | `{ eventId, type, revision }` | A visible group changed. `type` is `presence.changed`, `eventId` a random GUID and `revision` the Unix time in milliseconds. It carries no resource, subject or state: read the snapshot |
| `denied` | none | The periodic check found the watch no longer allowed and dropped it. The client stops |

| Outcome of `Watch` | Error the client reads | Client action |
| --- | --- | --- |
| Refused, malformed resource, null scope, no Tasselli session | `HubException: Presence.Denied` | Stop |
| A second `Watch` within 2 seconds, a session that already watches on `MaximumResourcesPerSession` connections, a scope source or authorizer that throws, times out or answers an invalid access | `HubException: Presence.Unavailable` | Retry with jitter |

Both refusals leave the previous hub groups. Match the code at the end of the
message.

Every realtime `ReauthenticationInterval`, or every 60 seconds when that option
is null, a hosted check runs the authorizer again for each watch on the
instance, spread across the interval. It leaves hub groups no longer visible,
joins newly visible ones and, on a refusal, removes the groups and sends
`denied`. An authorizer that throws, times out or answers an invalid access
keeps the watch; the third such check in a row drops it as a refusal does, and
a valid answer resets the count. The check has no request, so it reuses the
resource resolved at `Watch`.

A watcher with no visible group joins none and receives no notices. There is no
hub group per subject, so a watcher sees its own other tabs only at its next
beat or read.

Group names are `PresenceRealtimeGroups.Name(resourceKey, group)`:
`tasselli-presence:` and the lowercase hex SHA-256 of the resource key, a line
feed and the group. An overload takes a `PresenceResource`. The names never
reach a client. A product hub that relays presence notices joins the same names
and registers its own `IPresenceNoticeChannel` to send to them; the channel
receives the resource key and the group, because the sweep and a session end
know only the hashed key.

A send reaches the connections of the instance that made the change. With
several instances, add a SignalR backplane; without one, another instance's
watchers see the change at their next beat. A notice is advisory and
content-free, so a lost one costs at most one beat interval.

## Lifetime and the sweep

A beat sets an entry's expiry to `EntryLifetime` (60 seconds) for `Viewing` and
`EditingEntryLifetime` (3 minutes) for `Editing`. A hidden tab throttles its
timers, and an editing entry is the one that must not vanish while its owner
looks elsewhere. The cost is that a crashed editor shows "unsaved changes" for
up to 3 minutes.

Reads compare the expiry with the reading instance's clock, so an expired entry
disappears from every answer at once. Rows are deleted by a hosted sweep that
`AddTasselliPresence` registers on every instance. Every `SweepInterval` (10
seconds), plus a random offset of up to a quarter interval, it selects up to
256 distinct (resource key, group) pairs with expired rows, deletes them
conditionally and notifies each pair that lost a row. Two instances that sweep
at once delete each row once: the database decides, and the other deletes
nothing and sends nothing.

A swept expiry reaches watchers at most `EntryLifetime + SweepInterval` after
the last beat: 70 seconds by default, and `EditingEntryLifetime +
SweepInterval` (3 minutes 10 seconds) for an editing entry. A failed sweep is
logged, counted and runs again at the next interval.

## Session end

`AddTasselliPresence` registers a session end channel. When a Tasselli write
ends sessions, the channel removes the entries of the ended session or, when the
end names no session, every entry of the subject except those of the session
the end keeps. It deletes and notifies per (resource key, group) pair inside the
publisher's 2-second limit; what it does not finish expires. The store is
shared, so the instance that commits the revocation removes the entries for all.

The channel implements `ISessionEndCleanup`, a marker that extends
`ISessionEndChannel` for a channel that removes stored data and closes no hub
connection. The realtime start check now asks whether every channel is a
`LocalSessionEndChannel` or an `ISessionEndCleanup`. Registering presence
therefore never satisfies `RequireDistributedChannel` and never silences the
local-only warning.

Gaps, bounded by `EntryLifetime + SweepInterval` (`EditingEntryLifetime +
SweepInterval` for editing):

- A beat already past authentication can insert after the delete.
- A process that ends sessions without presence registered removes nothing.
- An idle or absolute session expiry publishes no session end. Closing that
  gap would need a timer per session or a session-store join on every read.

## Impersonation

An impersonation session reads presence and never writes it: the support person
sees who is present but never appears as the customer. A beat in an
impersonation session authorizes, writes nothing and answers the snapshot. In
that snapshot `self` is false on every viewer and the exemption for the caller's
own entries does not apply, so staff see exactly what the customer's
`VisibleGroups` allow.

## Persistence

`PresenceEntryConfiguration(string? schema = null)` maps one table,
`presence_entries`. Tasselli ships no migration: you generate your own with
your ORM tooling after applying the configuration.

| Column | Type | Notes |
| --- | --- | --- |
| `ResourceKey` | 64 ASCII | Lowercase hex SHA-256 of the canonical resource |
| `SessionId` | Guid | |
| `ClientId` | 64 ASCII | |
| `SubjectAuthority` | 128 | |
| `SubjectUserId` | Guid | |
| `State` | int | 0 Viewing, 1 Editing |
| `PresenceGroup` | 32 ASCII | From the authorizer at the last write |
| `JoinedUtcTicks` | long | |
| `SeenUtcTicks` | long | |
| `ExpiresUtcTicks` | long | |

The primary key is (`ResourceKey`, `SessionId`, `ClientId`). Unfiltered indexes
cover `ExpiresUtcTicks` for the sweep, `SessionId` for a session end and
(`SubjectUserId`, `SubjectAuthority`) for a subject-wide end.

The table holds no tenant, company, app or resource id in clear. The resource key is a SHA-256 over the segments,
each prefixed by its length, so two resources never share a key. It gives a
fixed-length key and keeps raw ids out of indexes and group names; it is not
confidentiality, since an unkeyed hash of a guessable id can be found by
enumeration.

The store resolves a concurrent insert of one client by reading the row again,
and answers `Presence.Unavailable` when a statement fails, a SQL Server deadlock
or a busy SQLite database included. The EF store is tested on SQLite and
PostgreSQL 16, and live on SQL Server 2022; the host mapping is checked without
filtered indexes. A tenant database router is not used: entries live in the
database of the registered context.

## Observability

The meter is `Tasselli.Presence`. Tags and log lines never carry a resource,
subject, session or client id; warnings name the failing part and the exception
type only. See [Metrics](/tasselli-dotnet/0.40.0/en/presence#metrics) for the counters.

Alert on a rise of `tasselli.presence.sweep_failures` and
`tasselli.presence.notice_failures`, and on `tasselli.presence.refusals` with
`reason=unavailable`, which means your scope source, authorizer or store is
failing.

## Subject erasure

Presence adds no erasure participant. The `Erased` session end removes a
subject's entries through the session end channel, and the sweep removes
anything missed within `EntryLifetime + SweepInterval`. See
[Erase a data subject](/tasselli-dotnet/0.40.0/en/subject-erasure).

## Security notes

| Threat | Control |
| --- | --- |
| Cross-tenant read | Tenant, company and app come from the scope source on the server, never from the request, and are part of the resource key |
| Reading a record the caller may not see | The authorizer runs on every beat, read and watch; denied, malformed and unknown resources all answer the same 404 |
| Authorizer or scope source fails | Fail closed: 503 `Presence.Unavailable`, nothing written, bounded by `AuthorizerTimeout` |
| A lost right keeps showing data | The next beat or read answers 404 and removes the entry; the hub check drops the watch within about two re-authentication intervals, since each pass checks the watches it found at its start, spread across the interval and in a random order; an authorizer that times out stretches a pass. An authorizer that keeps failing drops it at the third failed check in a row |
| Acting on another session's entry | Every write and delete is filtered by the authenticated session id; the client id is not a credential |
| Asymmetric visibility | The snapshot is filtered by group in the database query; notices go only to the hub groups of the visible groups |
| Shared rate limit bucket | The policy must be partitioned per session or subject, or the 429 reveals hidden activity |
| Impersonation | Staff read presence and never write entries; `self` is false |
| Ghost entries after logout | The session end channel deletes the session's rows; the rest expires within `EntryLifetime + SweepInterval` |
| Presence hides a missing distributed channel | The realtime start check ignores `ISessionEndCleanup` channels |
| Store flood from a client bug | A cap of `MaximumResourcesPerSession` live entries, one write per entry per `MinimumWriteInterval`, your rate limit and 1 KiB bodies |
| Leaks through notices, logs and metrics | Notices carry a random id, a type and a time; hub group names are hashed; logs and tags carry part names and exception types only |
| Activity profiling | One item per subject, with no join time, last-seen time, session id or client id |
| Cross-site writes | Writes are POSTs under the session's CSRF check |

An unauthenticated caller learns nothing: every route and the hub need a
Tasselli session. Presence writes no audit rows: a beat every 20 seconds per
open editor would swamp the audit trail and record nothing a security review
needs. Refusals are counted in `tasselli.presence.refusals`.

## Reference

Options, error codes and metrics in one place.

### Options

`AddTasselliPresence` checks every value at start and the host stops when one is
out of range.

| Option | Default | Range |
| --- | --- | --- |
| `EntryLifetime` | 60 seconds | 15 seconds to 10 minutes |
| `EditingEntryLifetime` | 3 minutes | `EntryLifetime` to 5 minutes, or to `EntryLifetime` when that is longer |
| `BeatInterval` | 20 seconds | 5 seconds to `EntryLifetime / 2`; answered to the page as `beatIntervalSeconds` |
| `MinimumWriteInterval` | 5 seconds | 1 second to `BeatInterval` |
| `MaximumResourcesPerSession` | 20 | 1 to 200 live entries per session, and as many hub connections of the session that watch |
| `MaximumViewers` | 50 | 1 to 200 per snapshot |
| `SweepInterval` | 10 seconds | 1 second to 5 minutes |
| `AuthorizerTimeout` | 5 seconds | 1 to 30 seconds, for the scope source and the authorizer |
| `NoticeTimeout` | 2 seconds | 100 ms to 10 seconds per notice send |

The resource grammar is fixed: tenant, company and app are 1 to 200 characters,
not blank, with no control characters; a resource type is 1 to 64 of
`[a-z0-9.-]`; a resource id is 1 to 128 of `[A-Za-z0-9._:-]`; a client id is 16
to 64 of `[A-Za-z0-9_-]`.

### Error codes

| Code | Status | When |
| --- | --- | --- |
| `Presence.NotFound` | 404 | A malformed resource, a null scope, no Tasselli session, or the authorizer answered `Denied` |
| `Presence.InvalidInput` | 400 | A malformed client id, state, body, content type or repeated query value |
| `Presence.TooManyResources` | 409 | The session holds `MaximumResourcesPerSession` live entries |
| `Presence.Unavailable` | 503 | The scope source, the authorizer or the store threw, timed out or answered an invalid access. Nothing was written; retry with jitter |
| `Presence.Denied` | none | Hub only: the `HubException` message of a refused `Watch` |

`PresenceException` carries the first four codes. `PresenceUnavailableError` is
a `Tasselli.Kernel` error of type `Failure` that `ToApiResult` and
`UseTasselliExceptionHandler` both map to 503, next to
`AccessPolicyUnavailableError`. The 503 carries no `Retry-After` header.

### Metrics

Every counter is on the `Tasselli.Presence` meter. Tags never carry an
identifier.

| Metric | Counts | Tags |
| --- | --- | --- |
| `tasselli.presence.beats` | Beats that wrote or coalesced | `result`: `refreshed`, `changed`, `joined`, `coalesced` |
| `tasselli.presence.joins` | Entries inserted | |
| `tasselli.presence.leaves` | Entries removed by a leave, or by a denied beat or read | |
| `tasselli.presence.expiries` | (Resource key, group) pairs whose expired entries the sweep deleted, not rows | |
| `tasselli.presence.session_removals` | (Resource key, group) pairs whose entries a session end deleted, not rows | |
| `tasselli.presence.refusals` | Refused requests | `reason`: `forbidden`, `limit`, `invalid`, `unavailable` |
| `tasselli.presence.notice_failures` | Notices that failed or timed out | |
| `tasselli.presence.sweep_failures` | Sweeps that failed and run again at the next interval | |
