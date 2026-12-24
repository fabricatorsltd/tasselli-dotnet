# RFC 0013: Outbound webhooks

- Status: Implemented
- Target version: 0.37.0
- Created: 2026-12-18
- Discussion: [#21](https://github.com/fabricatorsltd/tasselli-dotnet/discussions/21)
- Tracking issue: [#25](https://github.com/fabricatorsltd/tasselli-dotnet/issues/25)
- Supersedes: None
- Superseded by: None

## Summary

This RFC lets an application built on Tasselli send webhooks to its
tenants. The application declares event types and publishes events inside
its own database transaction. Tasselli fans each event out to the tenant's
subscriptions and delivers it through an outbox: signed in the Standard
Webhooks layout, retried with exponential backoff and jitter up to a
maximum age, paused per endpoint, logged per attempt, redeliverable,
recoverable since a date, and disabled automatically when an endpoint keeps
failing. Tenants manage their subscriptions through routes whose
authorization the host decides.

It depends on [RFC 0012](0012-webhook-signing-and-guarded-http.md) for the
signer and the guarded HTTP client. Everything is opt-in: a host that does
not register it sees no change. Three new packages hold it:
`Tasselli.Webhooks`, `Tasselli.Webhooks.EntityFrameworkCore` and
`Tasselli.Webhooks.AspNetCore`.

## Motivation

Business applications tell other systems that something happened: an
invoice was paid, a document was signed, a record changed state. Each
tenant wants those events at its own HTTPS endpoint. Every Tasselli host
that needs this writes it again, and the hard parts are the same each time:

- **Delivery.** The event must leave only if the business change committed,
  survive a crash, be retried while the receiver is down, and stop at some
  point. Sending inside the request loses events on failure; sending after
  commit loses them on a crash.
- **Untrusted destinations.** The tenant chooses the URL. Without the
  RFC 0012 guarded client, delivery is server-side request forgery by
  design, and the delivery log turns it into a read channel.
- **Fairness.** One tenant's dead endpoint or burst of events must not
  delay every other tenant.
- **Tenancy and erasure.** Subscriptions, secrets, queued payloads and the
  delivery log belong to a tenant, may hold personal data, and must follow
  the tenant database routing and subject erasure the rest of Tasselli
  follows.

Tasselli has each pattern already, in another shape: the alert outbox
(`src/Tasselli.Detection.EntityFrameworkCore/SecurityAlertDispatcher.cs`),
publication inside the caller's transaction (`INotificationWriter`,
`src/Tasselli.Infrastructure/Notifications/NotificationWriter.cs:45-77`),
per-database passes (`TenantDatabasePasses`,
`src/Tasselli.Tenancy.EntityFrameworkCore/TenantDatabasePasses.cs:56`) and
routes with host authorization (`MapTasselliNotifications`,
`src/Tasselli.Notifications.AspNetCore/NotificationEndpoints.cs:38-61`).
This RFC composes them for webhooks.

## Guide-level explanation

### Terms

- **Event type:** a key such as `invoice.paid`, declared at start, with a
  description. Same grammar as notification types
  (`NotificationKeys.IsType`,
  `src/Tasselli.Application/Notifications/NotificationKeys.cs:44-46`).
  Keys under `tasselli.` belong to Tasselli.
- **Event:** one occurrence of a type in one scope, with a JSON `data`
  object and a source key that makes publication idempotent.
- **Scope:** the tenant. The same string notifications use
  (`NotificationKeys.IsScope`, `:54-56`); scopes under `tasselli:` are
  refused. The tenant database router names the database that holds the
  scope's rows.
- **Subscription:** an endpoint URL of a scope, the event types it
  selects, one to three signing secrets, and a state.
- **Message:** what Tasselli stores for a published event. Its id is the
  `webhook-id` the receiver sees.
- **Delivery:** one message for one subscription, with its attempts.

### Declare types and publish

```csharp
builder.Services.AddTasselliWebhooks(webhooks =>
{
    webhooks.Type("invoice.paid", type => type.Describe("An invoice was paid in full."));
    webhooks.Type("invoice.voided", type => type.Describe("An invoice was voided."));
});
builder.Services.AddTasselliWebhookStore<AppDbContext>();
```

Publish inside the transaction that changes the record, as with a
notification:

```csharp
WebhookEvent paid = new(
    Scope: tenant.Scope,
    Type: "invoice.paid",
    Data: JsonSerializer.SerializeToElement(new { invoiceId = invoice.Id, amount = invoice.Total }),
    SourceKey: $"invoice:{invoice.Id}:paid");

PreparedWebhookEvent prepared = await webhookWriter.PrepareAsync(paid, ct);
await using var tx = await db.Database.BeginTransactionAsync(ct);
invoice.MarkPaid();
await webhookWriter.PublishAsync(prepared, db, ct);
await db.SaveChangesAsync(ct);
await tx.CommitAsync(ct);
```

A rollback sends nothing. The same source key published again returns
`Duplicate`.

### Let tenants manage subscriptions

```csharp
builder.Services.AddScoped<IWebhookAccess, TenantAdminWebhookAccess>();

WebhookRoutes routes = app.MapTasselliWebhooks("/webhooks", "tenant-admin", "webhooks");
routes.Create.RequireTasselliActionConfirmation("webhooks.create", Confirm); // RFC 0001
routes.Update.RequireTasselliActionConfirmation("webhooks.update", Confirm);
routes.RotateSecret.RequireTasselliActionConfirmation("webhooks.rotate-secret", Confirm);
routes.RecoverAcrossUrlChange.RequireTasselliActionConfirmation("webhooks.recover-across-url-change", Confirm);
```

`IWebhookAccess` answers whether the caller may manage the scope's
webhooks; Tasselli never decides that. `routes.Changes` holds the routes
that can send data to a new place (create, update, secret rotation and
recovery across a URL change). RFC 0001 takes one action name per
endpoint, so confirmation goes on each of those routes; a group
convention such as `RequireTasselliAssurance` can go on `Changes`.

### What the tenant administrator sees

1. They add an endpoint URL and pick event types.
2. The page shows the signing secret once, with a copy button. Losing it
   means rotating.
3. "Send test" puts a ping in the delivery log with its status code and
   duration.
4. While their endpoint is down, deliveries show "Retrying" with the next
   attempt time. After five days without a success the subscription is
   disabled and the host's observer tells them.
5. They fix the endpoint, enable the subscription and press "Recover since
   Monday": every failed or missing delivery of the selected types since
   then, within retention, is sent again.

### What the receiver gets

```http
POST /hooks/billing HTTP/1.1
Content-Type: application/json
webhook-id: msg_2c8a0d8f6e0b4a77b3b1f0c5a9e4d210
webhook-timestamp: 1797588000
webhook-signature: v1,<base64 of the HMAC-SHA256>

{"type":"invoice.paid","timestamp":"2026-12-18T10:00:00.000Z","data":{"invoiceId":"...","amount":120}}
```

Messages can arrive in any order and more than once.
[RFC 0014](0014-inbound-webhook-verification.md) gives Tasselli hosts a
receiving filter; other receivers follow the Standard Webhooks advice.

## Reference-level explanation

Not implemented. Line references are to `main` at `37a0a967`.

Out of scope:

- mixed-version fleets;
- transports other than HTTPS POST;
- a hosted fan-out service: Tasselli runs inside the host.

### Decisions

1. **Opt-in.** Nothing changes for a host that does not call
   `AddTasselliWebhooks`, `AddTasselliWebhookStore` or
   `MapTasselliWebhooks`.
2. **Standard Webhooks on the wire**, through RFC 0012's
   `StandardWebhookSigner`: headers `webhook-id`, `webhook-timestamp`,
   `webhook-signature`; payload `{type, timestamp, data}`.
3. **Transactional outbox.** The event is stored in the caller's
   transaction in the scope's database and sent after commit. Delivery is
   at least once.
4. **Fan-out in the dispatcher.** Publishing writes one message row and
   reads no subscription, so the caller's transaction stays short and
   takes no lock on subscription rows.
5. **No ordering guarantee.** Consumers deduplicate by `webhook-id` and
   order by the payload `timestamp` or by fetching current state.
6. **Every delivery goes through the guarded client**, so every connect is
   checked; no proxy, no redirects.
7. **Retry every non-2xx within the maximum age.** This differs from the
   detection sink on purpose (see
   [Retry and status classes](#retry-and-status-classes)).
8. **Secrets shown once.** Tasselli generates them, stores them sealed,
   never returns them again.
9. **Authorization belongs to the host**, through `IWebhookAccess`.
10. **One dispatcher** on `ITenantDatabaseRouter` and
    `TenantDatabasePasses`; a host with one database registers
    `AddTasselliSingleTenantDatabase<TContext>()`.
11. **A URL change ends what was addressed to the old URL.** Deliveries,
    redelivery and plain recovery never send a message created before the
    last URL change to the new URL; only an explicit recovery across the
    change, in the `Changes` group, does.

### Packages

| Package | Holds | Depends on |
| --- | --- | --- |
| `Tasselli.Webhooks` | Type registry, `WebhookEvent`, options, management, access and observer contracts, the delivery sender | `Tasselli.Application` (and through it `Tasselli.Kernel`, where RFC 0012's types live) |
| `Tasselli.Webhooks.EntityFrameworkCore` | Tables and mappings, `IWebhookWriter`, `IWebhookPublisher`, the dispatcher, the management service, retention, the erasure participant | `Tasselli.Webhooks`, `Tasselli.Tenancy.EntityFrameworkCore`, `Tasselli.Auditing.EntityFrameworkCore` (for `IAuditTrail`), EF Core |
| `Tasselli.Webhooks.AspNetCore` | `MapTasselliWebhooks` | `Tasselli.Webhooks`, `Tasselli.Kernel.AspNetCore` |

The split follows the detection packages: a worker service publishes and
dispatches without ASP.NET, and the contracts carry no EF dependency.
Webhooks stay out of `Tasselli.Infrastructure`, which already carries
mail, notifications and presence; a host that does not use them should
not carry their tables and hosted service.

### Event types and payload

```csharp
public sealed class WebhookTypeRegistryBuilder
{
    public WebhookTypeRegistryBuilder Type(string key, Action<WebhookTypeBuilder> configure); // "tasselli." refused
}

public sealed class WebhookTypeBuilder
{
    public WebhookTypeBuilder Describe(string description);   // 1 to 500 characters, no control characters
    public WebhookTypeBuilder Example(JsonElement data);      // shown in the catalog, at most 4 KiB
    public WebhookTypeBuilder Deprecated(string? replacedBy = null);
}
```

- Tasselli reserves `tasselli.webhook.ping`.
- An optional `IWebhookTypeAccess.VisibleAsync(scope, type)` hides types
  from a scope (a plan without the feature). Subscribing to a hidden type
  answers `Webhooks.UnknownType`, and fan-out skips it.

The payload, written by Tasselli:

```json
{"type":"invoice.paid","timestamp":"2026-12-18T10:00:00.000Z","data":{ }}
```

- `timestamp` is the event's `OccurredAt` (default: publish time), UTC,
  millisecond precision; the consumer's ordering hint.
- `data` is a JSON object of at most `MaximumDataBytes` (64 KiB by
  default, up to 1 MiB).
- No scope, subscription id or Tasselli version is added.

**Versioning.** A type's `data` may only gain members. A breaking change
gets a new key (`invoice.paid.v2`); the application publishes both while
the old one is `Deprecated`, and the catalog shows the replacement.

### Publishing

```csharp
public sealed record WebhookEvent(string Scope, string Type, JsonElement Data, string SourceKey)
{
    public DateTimeOffset? OccurredAt { get; init; }
    /// <summary>Account keys of the people the data is about, at most 8; used by subject erasure.</summary>
    public ImmutableArray<string> SubjectKeys { get; init; } = [];
}

public sealed record WebhookPublishResult(string MessageId, bool Duplicate);

public interface IWebhookWriter
{
    Task<PreparedWebhookEvent> PrepareAsync(WebhookEvent webhookEvent, CancellationToken cancellationToken = default);
    Task<WebhookPublishResult> PublishAsync(PreparedWebhookEvent prepared, DbContext context, CancellationToken cancellationToken = default);
    Task<WebhookPublishResult> PublishAsync(WebhookEvent webhookEvent, DbContext context, CancellationToken cancellationToken = default);
}

public interface IWebhookPublisher
{
    /// <summary>Saves in a context of its own; a source key race returns Duplicate.</summary>
    Task<WebhookPublishResult> PublishAndSaveAsync(WebhookEvent webhookEvent, CancellationToken cancellationToken = default);
}
```

- `PrepareAsync` validates the shape (scope, registered type, source key
  of 1 to 200 printable ASCII characters and not under `tasselli:`, data
  size, subject keys) and serializes the payload once. It reads nothing
  from the database.
- `PublishAsync` checks that `router.IndexOfAsync(context)` equals the
  scope's database (`ForScopeAsync`), else throws `Webhooks.WrongStore`.
  A source key already stored in the scope returns `Duplicate` with the
  stored id. Otherwise it adds one `webhook_messages` row, its
  `webhook_message_subjects` rows, and nothing is saved until the caller
  saves.
- The message id is `msg_` and a new GUID in `N` format, as detection's
  (`src/Tasselli.Detection.AspNetCore/WebhookAlertSink.cs:173-178`).
- The unique index on (scope, source key hash) leaves one row when two
  publishers race; `IWebhookPublisher` maps the loser's unique violation
  to `Duplicate`, and the writer leaves it to the caller, as notifications
  do.
- The payload is sealed with `IBinarySecretProtector` under
  `(options.ProtectionAuthority, ["message", databaseIndex, messageId])`.
  `ProtectionAuthority` comes from `WebhookOptions`, default `"webhooks"`,
  as `MailOutboxOptions.ProtectionAuthority`
  (`src/Tasselli.Application/Mailing/MailOutbox.cs:495`) feeds the mail
  envelope (`src/Tasselli.Infrastructure/Mailing/MailOutboxEnvelope.cs:24`).
  A payload copied to another row or database does not open.

### Subscriptions

```csharp
public sealed record WebhookSubscriptionRequest(Uri Url, ImmutableArray<string> Types)
{
    public bool AllTypes { get; init; }           // Types must then be empty
    public string? Description { get; init; }     // at most 200 characters
}

public sealed record WebhookSubscription(
    Guid Id, string Scope, Uri Url, ImmutableArray<string> Types, bool AllTypes,
    string? Description, WebhookSubscriptionState State, WebhookDisableReason? DisabledReason,
    DateTimeOffset CreatedAt, DateTimeOffset UrlChangedAt, DateTimeOffset? FailingSince,
    DateTimeOffset? PausedUntil, ImmutableArray<WebhookSecretInfo> Secrets, long Version);

public enum WebhookSubscriptionState { Enabled = 0, Disabled = 1 }
public enum WebhookDisableReason { Person = 0, Failing = 1, Gone = 2 }

public sealed record WebhookSecretInfo(Guid Id, DateTimeOffset CreatedAt, DateTimeOffset? ExpiresAt);
public sealed record WebhookSecretIssued(Guid SecretId, string Secret)   // shown once
{
    public override string ToString() => "[webhook secret]";
}
```

- **URL check at create and change.** RFC 0012's pre-network rules with
  the host's options (scheme, port, length, no user info or fragment, no
  single-label host, no `.localhost`, `.local`, `.internal` or
  `.home.arpa`, IP literals through the address rule), then one
  resolution whose addresses must all pass the rule. With
  `AllowedDestinations` set, the callback must admit the URL too. Every
  failure, DNS included, answers the same `Webhooks.InvalidUrl` with no
  detail. This check is a courtesy; the binding one runs at every
  connect.
- **Limits.** `MaximumSubscriptionsPerScope` 20 (1 to 100), counted and
  inserted in one serializable transaction, so concurrent creates never
  pass it (one that keeps losing answers `Webhooks.Conflict`); 100 types
  per subscription; at most 3 secrets. A description has at most 200
  characters with no control or format character.
- **Secrets.** Generated by `StandardWebhookSigner.GenerateSecret()`,
  returned once, stored through `ISecretProtector` under
  `(options.ProtectionAuthority, ["secret", databaseIndex, subscriptionId,
  secretId])`. A host may import an existing secret (a migration from
  another system) through `ImportSecretAsync`, validated by
  `TryParseSecret`.
- **Rotation.** `RotateSecretAsync(overlap)` adds a secret and sets
  `ExpiresAt = now + overlap` on every older one that has none; `overlap`
  defaults to 24 hours (zero to 7 days). Until then each delivery carries
  one signature per live secret, as the detection sink signs with several
  today. `ExpireSecretAsync(secretId)` ends one at once (a leaked secret),
  refused when it is the last live one. Maintenance deletes expired
  secrets.
- **Enable and disable.** A person disables (`Person`); maintenance
  disables (`Failing`, `Gone`). Enabling clears `FailingSince`,
  `PausedUntil` and the 410 streak.
- **URL change.** In one transaction: the URL, `UrlChangedAt = now`, the
  version, and one `ExecuteUpdate` that ends the subscription's `Pending`
  and `Leased` deliveries with `Failed` and reason `UrlChanged`. The
  dispatcher reads the subscription again after renewing a lease and ends
  a delivery whose message was created before `UrlChangedAt` the same
  way, without sending. A POST already on the wire when the change commits
  reaches the old URL, the one it was addressed to; its final mark finds
  the row no longer `Leased` and changes nothing. The change also clears
  `PausedUntil`, `FailingSince`, the failure count, the 410 streak and the
  warning flag, so the new URL gets a fresh chance; the notice flag stays.
  Changing only the types or the description writes none of these columns
  and leaves `UrlChangedAt` alone.
- **Concurrency.** Changes take `Version`; a stale one answers
  `Webhooks.Conflict`. Dispatcher writes (`FailingSince`, `PausedUntil`,
  the 410 streak) are column-level `ExecuteUpdate`s that do not bump it.
- **Removal** deletes the subscription with its secrets, deliveries and
  attempts.

### Fan-out

Messages move `Pending` to `FanningOut` to `FannedOut`, under a lease, as
the notification mail fan-out does (`ClaimMailAsync` and its claimable
predicate,
`src/Tasselli.Infrastructure/Notifications/NotificationDispatcher.cs:773-800`,
and the lease kept per database in `FanOutAsync`, `:314-373`):

1. Read up to 200 candidate ids: `Pending`, or `FanningOut` with an
   expired lease, oldest first.
2. Claim each with one conditional `ExecuteUpdate` keyed by id that
   re-checks that predicate and sets `FanningOut`, a lease token and
   `LeaseExpires = now + FanOutLease` (2 minutes). A concurrent dispatcher
   gets 0 rows.
3. For each claimed message, in one transaction: insert one delivery per
   matching subscription, then `ExecuteUpdate` the message to `FannedOut`
   where its id and lease token match. If that update changes 0 rows,
   the transaction rolls back.

A subscription matches when it:

- is `Enabled`;
- was created at or before the message (`CreatedAt <= message.Created`);
- selects the type (`AllTypes` or listed), and the type is visible to the
  scope.

Messages of a reserved `tasselli.` type are never fanned out: a ping is
created already `FannedOut` with its one delivery. The unique index on
(message id, subscription id) makes a repeat after a crash insert nothing
twice. A message with no match is `FannedOut` with no delivery and kept
until retention, so recovery can reach it.

### Delivery

Per database, one pass through `TenantDatabasePasses`:

1. Fan out one page.
2. Claim due deliveries: `Pending` with `Due <= now`, or `Leased` with an
   expired lease, whose subscription is `Enabled` and not paused (a ping's
   delivery is claimed whatever the subscription's state, but waits out its
   pause).
   - Read the scopes that have claimable rows and room under both caps
     below, counted from the live leases: at most `BatchSize` scopes, by
     name from the one after the furthest scope the last claim read, and
     around. The place is kept in memory, one for each database and process.
   - For each of those scopes, read its own earliest claimable rows, at
     most `PerScopeInFlight` (4) minus the rows of that scope already
     `Leased` with a live lease, and at most `PerSubscriptionInFlight` (2)
     per subscription, counted the same way.
   - Take the rows round-robin across scopes, one per scope per turn, the
     scopes with the fewest rows in flight first and then in the order they
     were read, until as many rows as the free sending slots allow are
     chosen. A scope passed over has rows in flight, so one with none gets
     its turn within one round. The free slots are those of the node for
     that database (`Parallelism` minus the sends still running), within the
     node's slots across every database (`DatabaseParallelism` times
     `Parallelism`, minus the sends still running). A claim never takes more
     than `BatchSize` rows.
   - Claim each with one conditional `ExecuteUpdate`, as
     `SecurityAlertDispatcher` does
     (`src/Tasselli.Detection.EntityFrameworkCore/SecurityAlertDispatcher.cs:104-135`).
     `BatchSize` 50, `Parallelism` 8. With the free slots at most
     `Parallelism` (2 to 64), `BatchSize` caps the rows of a claim only when
     set below the free slots; it always caps the scopes a claim reads.
     `PerScopeInFlight` must stay below `Parallelism`, so one scope can never
     fill every sending slot. The sends run after the pass returns; one that
     ends with at least half of `Parallelism` free hints its database, and a
     database that got fewer node slots than it asked for is woken when a
     node slot frees, in no guaranteed order.
3. For each claimed row: read the subscription's URL, `UrlChangedAt` and
   live secrets; end the delivery with `UrlChanged` if its message is older
   than `UrlChangedAt` and its `url_accepted` differs from it;
   otherwise unseal the payload, renew the lease (as `:197-227`) and count
   the attempt, sign with a fresh timestamp and the same `webhook-id`, and
   POST through a guarded client built from the host's
   options (`AnyPublic`, or `AllowList` with `AllowedDestinations`; the
   host's `RequireHttps` and `AllowedPorts`; `MaximumResponseBytes` 1 KiB,
   `Truncate`). Headers: `content-type: application/json`, the three
   `webhook-*` headers and `user-agent: Tasselli-Webhooks`; no trace
   context headers (`traceparent`, `tracestate`, `baggage`), which would
   tell a tenant about the host's traces.
4. Mark the delivery and add one `webhook_attempts` row.

The pass starts the sends of step 3 and returns without waiting for them,
so a slow endpoint holds only its own slots and never the next claim; a
send that ends hints its database, and host shutdown waits for the sends
that started. The sender keeps up to 256 connections per server, so
tenants whose endpoints share a host never queue behind each other's
slow requests within the timeout.
5. Maintenance, every `MaintenanceInterval` (5 minutes), described below.

The work hint interceptor on `webhook_messages` and `webhook_deliveries`
wakes the database's pass when a message is saved or a redelivery is
asked, as for notifications. The start fails when `ITenantDatabaseRouter`,
`ISecretProtector`, `IBinarySecretProtector` or the type registry is
missing.

A lease lasts `Timeout` plus 30 seconds and is renewed right before the
POST, so a row that waited in a batch is never sent on a lease another
node may have taken. The renewal, not the claim, counts the attempt: a row
whose lease ran out while it waited is skipped without being counted. A lease that expires while a POST still runs lets
another node send again: at least once.

#### Retry and status classes

Each attempt has one class:

| Class | Outcome | Next |
| --- | --- | --- |
| `Delivered` | 2xx | Done. Clears `FailingSince`, `PausedUntil` and the 410 streak |
| `Gone` | 410 | Retried; three consecutive `Gone` attempts spanning at least one hour disable the subscription with reason `Gone` |
| `Status` | Any other status, 3xx included | Retried |
| `Timeout` | No answer within `Timeout` | Retried |
| `Unreachable` | Any RFC 0012 refusal, a DNS, connect or TLS failure | Retried |

A delivery ends `Delivered`, or `Failed` with one reason: `Expired`,
`Disabled`, `UrlChanged`, `Attempted` (a ping whose single attempt
failed), or `Unreadable` (the payload, or every live secret, fails to open
with a cryptographic error; one secret that fails is logged and skipped
while the others sign). The log shows both the reason and the last attempt
class.

The detection sink fails a 4xx other than 408 and 429 at once
(`WebhookAlertSink.cs:238-248`). That fits an endpoint the operator runs.
A tenant's endpoint answers 401 while it rotates its secret, 404 during a
deploy, 400 after a bad release; failing those at once loses events the
tenant cannot get back.

410 is Standard Webhooks' signal to stop. One stray 410 from a
misconfigured proxy or a half-deployed receiver should not cut a tenant
off, so it takes three in a row over at least an hour; any other answer
resets the streak.

The delay after attempt `n` (1-based) is an exponential with equal
jitter, which never collapses to zero:

```text
ceiling = min(MaximumBackoff, FirstBackoff * 2^(n-1))
delay   = uniform(ceiling / 2, ceiling)
```

`FirstBackoff` 10 seconds, `MaximumBackoff` 2 hours. The wait is the longer
of this delay and the `Retry-After` of the answer, which counts for at most
one hour, as detection caps it (`WebhookAlertSink.cs:91`). A delivery whose next
attempt would come after `AgeFrom + MaximumAge` (default 72 hours, 1 hour
to 7 days) ends `Failed` with `Expired`. `AgeFrom` is the message's exact
creation time, reset by redelivery and recovery.

**Pause per subscription.** A retried failure pauses the subscription until
`PausedUntil`, unless that is already later (a conditional `ExecuteUpdate`).
Its length is the same wait, `Retry-After` included, but `n` is the number of
failures in a row of the subscription, which any 2xx ends, not the attempts of
the delivery that failed. Attempts in flight together count as one failure, so a
higher `PerSubscriptionInFlight` does not make the pause grow faster. The
subscription's other deliveries are not written: the claim reads the pause.
Deliveries already claimed when the failure lands still run, so a dead endpoint
with a thousand queued messages costs at most `PerSubscriptionInFlight`
attempts per pause window, not a thousand timeouts. The pause is stored, so
every node honors it.

Where a time is needed for a delivery that a pause held (the order of a claim,
the next due time in the log, the age in the queue gauges) it is the later of
its `Due` and `PausedUntil`. The deliveries a pause held are therefore equal:
a ping goes first, then those with the fewest attempts, then by id. An endpoint
that refuses some events and accepts the others gets the others: a refused
delivery goes behind those not tried yet, and the first 2xx ends the pause.
Neither rule works alone. By attempts, with a pause that followed the delivery,
a dead endpoint would get a first attempt of each row at the shortest delay; by
id, a few refused deliveries would keep the rest waiting until they expire. The
limit is a long run of refused events with nothing accepted among them: about a
hundred first attempts fit in 72 hours at the defaults, as for a dead endpoint.

#### Maintenance

Every `MaintenanceInterval`, per database:

1. **Auto-disable.** A subscription whose `FailingSince` is at least
   `DisableAfter` ago (default 5 days, 1 hour to 30 days) and which had at
   least 10 failures since then, counted as for the pause, is disabled with
   `Failing`; one with a complete 410 streak, with `Gone`.
2. **Disabled subscriptions.** Their `Pending` and expired `Leased`
   deliveries, pings excepted, end `Failed` with `Disabled`.
3. **Expired rows.** `Pending` and expired `Leased` deliveries past
   `AgeFrom + MaximumAge` end `Failed` with `Expired`, so a row of a
   paused or stuck subscription never waits forever.
4. **Secrets** past `ExpiresAt` are deleted.
5. **Retention.** Messages created more than `Retention` ago (default 14
   days, 1 to 90 days, at least `MaximumAge`) are deleted with their
   subjects, deliveries and attempts, in pages of 1,000, unless the
   message is not yet `FannedOut` or has a delivery that is `Pending` or
   `Leased`.

#### Failing notice

- `FailingSince` is set by the first failed attempt after a success (or
  since creation), cleared by a 2xx. Pings do not touch it.
- `IWebhookSubscriptionObserver` is called once when a subscription has
  been failing for `WarnAfter` (default 24 hours), and once when it is
  disabled for `Failing` or `Gone`:

```csharp
public interface IWebhookSubscriptionObserver
{
    Task FailingAsync(WebhookSubscriptionNotice notice, CancellationToken cancellationToken);
    Task DisabledAsync(WebhookSubscriptionNotice notice, CancellationToken cancellationToken);
}

public sealed record WebhookSubscriptionNotice(
    string Scope, Guid SubscriptionId, string UrlOrigin, WebhookDisableReason? Reason,
    DateTimeOffset FailingSince, int? LastStatusCode, WebhookAttemptClass LastClass);
```

  The observer runs after the change committed, at most once per
  transition (`warned` and `notice_sent` columns guard it), with a 10
  second budget; a failure is logged, not retried. The guide shows an
  observer that publishes an inbox notification to the scope's
  administrators through `INotificationWriter`. Without an observer,
  nothing is sent.

#### Ping

`SendTestAsync(subscriptionId)` creates, in one transaction, a message of
type `tasselli.webhook.ping` with source key `tasselli:ping:` and a new
GUID in `N` format, `data` `{"subscriptionId": "..."}`, state
`FannedOut`, and one delivery for that subscription, due now. It returns
the delivery id. The writer refuses source keys under `tasselli:`, so a
product key never collides with a ping. A ping:

- works on a disabled subscription, to test before enabling;
- is attempted once and ends `Delivered` or `Failed` with `Attempted`;
- waits out `PausedUntil` like any delivery and does not set it;
- does not touch `FailingSince`, the auto-disable count or the 410 streak;
- is refused with `Webhooks.TestPending` while another ping of the same
  subscription is pending or was created less than a minute ago, checked
  under the subscription row's lock, so a tenant cannot keep a slow
  endpoint busy with tests;
- is never fanned out, redelivered or recovered.

The route answers `202` with the delivery id; the client reads the result
from the log. No request thread waits on a tenant's endpoint.

### Delivery log, redelivery and recovery

- **Log.** `ListDeliveriesAsync(scope, subscriptionId, filter, after)`
  pages deliveries (state, end reason, type, message id, attempts, next
  due, last class and status code), newest first. `GetDeliveryAsync` adds
  the attempts: number, time, class, status code, and duration. An
  `Unreachable` attempt stores no duration, so the log does not tell a
  refused address from a slow connect by timing.
- **Response body.** Not stored by default. With
  `StoreResponseExcerpt = true`, the first 256 bytes, decoded as UTF-8
  with control characters replaced, are stored sealed with the attempt.
  Tasselli never parses them.
- **Redelivery.** `RedeliverAsync(deliveryId)` on a `Delivered` or
  `Failed` delivery sets it to `Pending`, due now, `AgeFrom = now`, same
  `webhook-id`. Refused with `Webhooks.NotRedeliverable` when the
  delivery is `Pending` or `Leased`, its message left retention, it is a
  ping, its message was created before the subscription's `UrlChangedAt`,
  the subscription is disabled, or the subscription no longer selects the
  message's type or the scope can no longer see it.
- **Recovery.** `RecoverAsync(subscriptionId, since)` takes the scope's
  messages, reserved types excepted, created at or after `since`, the
  subscription's `CreatedAt` and its `UrlChangedAt`, within retention,
  that the subscription selects. For each:
  - no delivery for this subscription: insert one, `Pending`, due now;
  - a `Failed` delivery, whatever its reason: set it to `Pending`, due
    now, `AgeFrom = now`;
  - `Delivered`, `Pending` or `Leased`: leave it, counted as skipped.

  At most 10,000 messages that need work per call; the result gives the
  counts and whether more remain. The work commits in batches of 500
  messages, each in its own transaction that locks the subscription row
  first and writes its own audit entry with that batch's counts (a call
  with nothing to do writes one entry with zeros). A call that fails half
  way keeps the batches it committed, and the next call goes on from
  there. Recovery works on an enabled subscription only; on a disabled one
  it answers `Webhooks.Conflict`.
- **Recovery across a URL change.** A tenant whose endpoint broke and who
  fixed it by moving to a new URL needs the work that failed at the old
  one. `RecoverAsync(subscriptionId, since, acrossUrlChange: true)` drops
  the `UrlChangedAt` bound (the `CreatedAt` and retention bounds stay) and
  otherwise works as above; it also resets deliveries that ended
  `UrlChanged`. Each delivery it inserts or resets records the
  subscription's current `UrlChangedAt` in `url_accepted`, and the
  dispatcher sends a message older than `UrlChangedAt` only when
  `url_accepted` equals it, so a further URL change ends those deliveries
  again. Its route is in the `Changes` group, and it writes its own audit
  code.

Because plain redelivery and recovery never reach a message older than
the last URL change, a stolen manager session that changes the URL cannot
pull the history to a new endpoint without passing whatever the host puts
on the `Changes` group; that is why plain recovery stays outside it.

### Ordering and idempotency for consumers

Tasselli guarantees neither order nor single delivery: deliveries run in
parallel on several nodes, a retry of an older message can arrive after a
newer one, and an expired lease, a redelivery or a recovery sends a
`webhook-id` again. The guide tells consumers to:

1. verify the signature and the timestamp tolerance;
2. record `webhook-id` in the same transaction as their processing, and
   only after it;
3. never rely on arrival order: compare the payload `timestamp` with the
   last one applied to the same object, or fetch the object's current
   state and treat the event as a hint;
4. answer 2xx quickly and process asynchronously when processing is slow.

### Options and registration

```csharp
public sealed class WebhookOptions
{
    public string ProtectionAuthority { get; set; } = "webhooks";
    public bool RequireHttps { get; set; } = true;
    public ImmutableArray<int> AllowedPorts { get; set; } = [443, 8443];
    /// <summary>Restricts destinations to what the callback admits, for sandboxes and isolated networks.</summary>
    public Func<WebhookDestination, CancellationToken, ValueTask<bool>>? AllowedDestinations { get; set; }
    /// <summary>Private ranges reachable; outside Development only together with AllowedDestinations.</summary>
    public bool AllowPrivateNetwork { get; set; }
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(15);          // 1 to 30 s
    public int MaximumDataBytes { get; set; } = 65_536;                         // 1 KiB to 1 MiB
    public int MaximumSubscriptionsPerScope { get; set; } = 20;                 // 1 to 100
    public int Parallelism { get; set; } = 8;                                   // 2 to 64
    public int PerScopeInFlight { get; set; } = 4;                              // 1 to Parallelism - 1
    public int PerSubscriptionInFlight { get; set; } = 2;                       // 1 to PerScopeInFlight
    public TimeSpan MaximumAge { get; set; } = TimeSpan.FromHours(72);          // 1 h to 7 d
    public TimeSpan FirstBackoff { get; set; } = TimeSpan.FromSeconds(10);      // 1 s to 5 min
    public TimeSpan MaximumBackoff { get; set; } = TimeSpan.FromHours(2);       // FirstBackoff to 24 h
    public TimeSpan WarnAfter { get; set; } = TimeSpan.FromHours(24);
    public TimeSpan DisableAfter { get; set; } = TimeSpan.FromDays(5);          // 1 h to 30 d, above WarnAfter
    public TimeSpan Retention { get; set; } = TimeSpan.FromDays(14);            // 1 to 90 d, at least MaximumAge
    public TimeSpan SecretOverlap { get; set; } = TimeSpan.FromHours(24);       // 0 to 7 d
    public bool StoreResponseExcerpt { get; set; }
}

public sealed record WebhookDestination(string Scope, Guid? SubscriptionId, Uri Url);
```

- `AllowedDestinations` set: deliveries use RFC 0012's `AllowList` mode,
  and the callback gets the scope and subscription from the request
  options. Hosts on an isolated network should list their exact endpoints
  here instead of opening private ranges.
- `AllowPrivateNetwork` maps to RFC 0012's
  `GuardedPrivateNetwork.AllowPrivate`, which still refuses 0.0.0.0/8,
  127.0.0.0/8, 169.254.0.0/16, ::/128, ::1/128 and fe80::/10. Outside
  Development (`IHostEnvironment.IsDevelopment()` false) the start fails
  unless `AllowedDestinations` is set too: a host on an isolated network
  then reaches private endpoints only through its own list, never any
  private address a tenant types.
- `AddTasselliWebhooks(configure)` registers types and options and
  validates them at start; `AddTasselliWebhookStore<TContext>(configure?)`
  registers the writer, publisher, management service, dispatcher (with
  `DatabaseParallelism` and `IdleInterval`, as RFC 0004), work hints and
  the erasure participant, and requires
  `RequireTenantDatabaseAccess(Application)`;
  `modelBuilder.ApplyTasselliWebhooks(schema?)` maps the tables.

### Management API and routes

```csharp
public interface IWebhookSubscriptions
{
    Task<IReadOnlyList<WebhookTypeInfo>> TypesAsync(string scope, CancellationToken ct);
    Task<IReadOnlyList<WebhookSubscription>> ListAsync(string scope, CancellationToken ct);
    Task<WebhookSubscription?> GetAsync(string scope, Guid id, CancellationToken ct);
    Task<(WebhookSubscription Subscription, WebhookSecretIssued Secret)> CreateAsync(string scope, WebhookSubscriptionRequest request, CancellationToken ct);
    Task<WebhookSubscription> UpdateAsync(string scope, Guid id, WebhookSubscriptionRequest request, long version, CancellationToken ct);
    Task<WebhookSubscription> SetEnabledAsync(string scope, Guid id, bool enabled, long version, CancellationToken ct);
    Task DeleteAsync(string scope, Guid id, CancellationToken ct);
    Task<WebhookSecretIssued> RotateSecretAsync(string scope, Guid id, TimeSpan? overlap, CancellationToken ct);
    Task<WebhookSecretIssued> ImportSecretAsync(string scope, Guid id, string secret, TimeSpan? overlap, CancellationToken ct);
    Task ExpireSecretAsync(string scope, Guid id, Guid secretId, CancellationToken ct);
    Task<Guid> SendTestAsync(string scope, Guid id, CancellationToken ct);
    Task<WebhookDeliveryPage> ListDeliveriesAsync(string scope, Guid id, WebhookDeliveryFilter filter, string? after, CancellationToken ct);
    Task<WebhookDeliveryDetail?> GetDeliveryAsync(string scope, Guid deliveryId, CancellationToken ct);
    Task RedeliverAsync(string scope, Guid deliveryId, CancellationToken ct);
    Task<WebhookRecovery> RecoverAsync(string scope, Guid id, DateTimeOffset since, bool acrossUrlChange, CancellationToken ct);
    Task PurgeScopeAsync(string scope, CancellationToken ct);
}

public interface IWebhookAccess
{
    ValueTask<bool> CanManageAsync(ClaimsPrincipal caller, string scope, CancellationToken cancellationToken);
}

public sealed record WebhookRoutes(
    RouteGroupBuilder Group, RouteGroupBuilder Changes,
    RouteHandlerBuilder Create, RouteHandlerBuilder Update,
    RouteHandlerBuilder RotateSecret, RouteHandlerBuilder RecoverAcrossUrlChange);

public static WebhookRoutes MapTasselliWebhooks(
    this IEndpointRouteBuilder endpoints, string prefix, string authorizationPolicy, string rateLimitPolicy);
```

Every service member takes the scope and looks rows up only in it, by the
`scope` column every table carries, so an id of another scope answers
`Webhooks.NotFound`. The service does no authorization.

| Method and path | Group | Answer |
| --- | --- | --- |
| `GET {prefix}/types?scope=` | Group | Visible types with description, example, deprecation |
| `GET {prefix}/subscriptions?scope=` | Group | Subscriptions, no secret |
| `POST {prefix}/subscriptions?scope=` | Changes | 201, the subscription and its secret, once |
| `GET {prefix}/subscriptions/{id}?scope=` | Group | The subscription |
| `PATCH {prefix}/subscriptions/{id}?scope=` | Changes | URL, types, description; body `version` |
| `POST {prefix}/subscriptions/{id}/enable?scope=` | Group | The subscription; body `version` |
| `POST {prefix}/subscriptions/{id}/disable?scope=` | Group | The subscription; body `version` |
| `DELETE {prefix}/subscriptions/{id}?scope=` | Group | 204 |
| `POST {prefix}/subscriptions/{id}/secrets?scope=` | Changes | A new secret, once |
| `DELETE {prefix}/subscriptions/{id}/secrets/{secretId}?scope=` | Group | 204 |
| `POST {prefix}/subscriptions/{id}/test?scope=` | Group | 202, the delivery id |
| `POST {prefix}/subscriptions/{id}/recover?scope=` | Group | Counts and whether more remain; body `since` |
| `POST {prefix}/subscriptions/{id}/recover-across-url-change?scope=` | Changes | The same, across the last URL change |
| `GET {prefix}/subscriptions/{id}/deliveries?scope=&state=&type=&after=` | Group | A page of deliveries |
| `GET {prefix}/deliveries/{id}?scope=` | Group | The delivery and its attempts |
| `POST {prefix}/deliveries/{id}/redeliver?scope=` | Group | 202 |

- Every route requires the named authorization and rate limiting
  policies, like `MapTasselliNotifications`, then `CanManageAsync`. A
  false answer is `404 Webhooks.NotFound`, the same body as an unknown
  id.
- Every answer carries `Cache-Control: no-store`; the create and rotate
  answers, which hold a secret, are tested for it.
- Importing a secret is a host operation, not a route.
- Bodies are JSON of at most 8 KiB in the Tasselli result envelope; the
  session handler checks the CSRF header on browser writes before any
  route runs.

Errors:

| Code | Status | When |
| --- | --- | --- |
| `Webhooks.NotFound` | 404 | Unknown, another scope, or access refused |
| `Webhooks.InvalidUrl` | 400 | Any URL refusal, with no detail |
| `Webhooks.UnknownType` | 400 | A type not registered or not visible |
| `Webhooks.LimitReached` | 409 | Subscriptions, types or secrets |
| `Webhooks.Invalid` | 400 | A malformed body, cursor, filter or overlap value |
| `Webhooks.Conflict` | 409 | Stale `version`, or recovery on a disabled subscription |
| `Webhooks.TestPending` | 409 | A ping of the subscription is pending |
| `Webhooks.NotRedeliverable` | 409 | See [redelivery](#delivery-log-redelivery-and-recovery) |
| `Webhooks.LastSecret` | 409 | Expiring the only live secret |
| `Webhooks.WrongStore` | (exception) | The writer got a context of another database |

### Persistence

Tables in the scope's database, mapped by `IEntityTypeConfiguration`
classes with an optional schema and UTC ticks; the column names follow the
property names of `WebhookRecords.cs` (`UrlChangedUtcTicks`). No
hand-written SQL, no filtered index, no check constraint, no index on the
URL; consumers generate their migrations
(`docs/engineering/persistence-rules.md`).

| Table | Columns | Indexes |
| --- | --- | --- |
| `webhook_subscriptions` | id, scope, url, types (space-separated, at most 16 KiB), all_types, description, state, disabled_reason, created, url_changed, created_by, updated_by, failing_since, failure_count, gone_streak, gone_since, gone_last, paused_until, warned, notice_sent, version | (scope) |
| `webhook_secrets` | id, subscription_id, scope, protected value, created, expires | (subscription_id) |
| `webhook_messages` | id, scope, type, source_key, source_key_hash, created, state, lease_token, lease_expires, sealed payload | unique (scope, source_key_hash); (state, created); (scope, created); (created) |
| `webhook_message_subjects` | message_id, subject_key | key (message_id, subject_key); (subject_key) |
| `webhook_deliveries` | id, message_id, subscription_id, scope, state, end_reason, attempts, created, due, age_from, url_accepted, lease_token, lease_expires, last_class, last_status, completed, ping | unique (message_id, subscription_id); (state, due); (subscription_id, created); (scope, state, due) |
| `webhook_attempts` | delivery_id, number, scope, at, class, status, duration_ms (null for `Unreachable`), sealed excerpt | key (delivery_id, number) |

- The unique key is (scope, source key hash), the hash being the lowercase
  hex SHA-256 of the source key's UTF-8 bytes, as usage memory keys its
  items: keys that differ only in case stay two keys under a
  case-insensitive collation. It is 200 `nvarchar` and 64 `varchar`
  characters, under SQL Server's 900-byte key limit.
- Every store gets a row in the table of
  `docs/engineering/persistence-rules.md` with the providers it is tested
  on.

### Tenancy and erasure

- All rows of a scope live in the database the router names for it; the
  dispatcher and the management service open contexts with
  `router.OpenAsync(database, Application)` and pass the database index
  explicitly.
- **Subject erasure.** A participant named `tasselli.webhooks`, one store
  `tasselli.webhooks`, runs at `SubjectErasureStage.Notifications` on every
  database of the router:
  - deletes the messages whose `webhook_message_subjects` rows name the
    subject, with their deliveries and attempts, delivered or not;
  - replaces `created_by` and `updated_by` with a fixed redaction marker
    where they name the subject.

  A message published without `SubjectKeys` cannot be found by subject;
  its bound is `Retention`. The guide tells publishers to set
  `SubjectKeys` whenever `data` names a person.
- **Tenant removal.** `PurgeScopeAsync(scope)` deletes every row of the
  scope; the guide puts it in the host's tenant removal procedure.

### Audit, detection and metrics

**Audit.** With `IAuditTrail` registered
(`src/Tasselli.Auditing.EntityFrameworkCore/AuditEntryWriter.cs:396-404`),
each management change appends an entry in the same transaction, entity
type `tasselli.webhook-subscription`, key the subscription id, and an
`AuditReason` code
(`src/Tasselli.Application/Auditing/AuditContracts.cs:77`):
`webhooks.subscription-created`, `webhooks.subscription-updated`,
`webhooks.url-changed`, `webhooks.subscription-enabled`,
`webhooks.subscription-disabled`, `webhooks.subscription-deleted`,
`webhooks.secret-rotated`, `webhooks.secret-imported`,
`webhooks.secret-expired`, `webhooks.test-sent`, `webhooks.redelivered`,
`webhooks.recovered`, `webhooks.recovered-across-url-change` (both one
entry per recovery batch), `webhooks.scope-purged`, and
`webhooks.subscription-auto-disabled` with a system actor. Field changes
record the URL origin (scheme, host, port), never the path or query, which
can carry a token, and never a secret. Without the audit trail nothing is
audited; the guide recommends it.

**Signals**, through `ISecuritySignalWriter` when one is registered:

| Rule | Severity | When |
| --- | --- | --- |
| `tasselli.webhook.address-refused` | Medium | A delivery's resolution returned a non-public address (RFC 0012 reason `NonPublicAddress`) for a URL that passed the check at create or change: DNS rebinding or a probe. Once per subscription and hour |
| `tasselli.webhook.url-refused` | Low | A create or change refused for its URL. Once per scope and hour |

**Counters** on a `Tasselli.Webhooks` meter:

- `tasselli.webhooks.published{outcome}`: `stored`, `duplicate`;
- `tasselli.webhooks.attempts{class}`: `delivered`, `gone`, `status`,
  `timeout`, `unreachable`;
- `tasselli.webhooks.deliveries.completed{reason}`: `delivered`,
  `expired`, `disabled`, `url-changed`, `attempted`, `unreadable`;
- `tasselli.webhooks.subscriptions.disabled{reason}`: `person`,
  `failing`, `gone`;
- `tasselli.webhooks.attempt.duration`, a histogram in seconds, for every
  class except `unreachable`.

Tags never carry a scope, URL, host, subscription id or message id. Logs
carry the delivery id, subscription id, database index, attempt number,
class and refusal reason, through `LoggerMessage`; never a URL path or
query, a secret or a response body. The .NET HTTP client meter tags
`server.address`, which would put tenant host names into metrics; the
guide tells hosts that collect `System.Net.Http` metrics to drop that tag
for the webhook client.

The guide also recommends sending webhooks from a dedicated egress IP
address that has no access to internal networks and that tenants can
allow-list.

### Kit

No change is required: a Kit without webhook support is unaffected. A Kit
slice, in the `tasselli-sveltekit` repository, adds:

- a BFF module `webhooks.ts`, built like `notifications.ts`: a required
  callback that returns the scope from the product's server-side context
  (no default; a browser value is used only when the callback admits
  it), calls to `MapTasselliWebhooks` with the sealed session, answers
  rebuilt from checked fields and `Cache-Control: no-store`. A secret
  passes through once and is never cached or logged;
- a `WebhookSubscriptions` component on `DataTable`, `Dialog`,
  `CopyValue` (the secret, once) and `ConfirmDialog`: list, create, edit,
  rotate, disable and enable, test, the delivery log with redelivery, and
  recovery. When the host puts confirmation on the routes of `Changes`,
  or step-up on the group, the component uses the Kit's confirmation and
  step-up handling.

### Migration notes

New packages and six tables; a host that adopts webhooks generates a
migration. No existing package changes.

### Test plan

- **Writer:** each shape refusal; a source key under `tasselli:`;
  `WrongStore`; a duplicate source key in one scope and the same key in
  another; a rollback leaves no message; racing publishers end with one
  row; subject rows written.
- **Fan-out:**
  - two dispatchers claim one message once; an expired `FanningOut` lease
    is reclaimed; a mark under a lost lease rolls the inserts back;
  - a crash between insert and mark repeats without duplicates;
  - a subscription created after the message, a disabled one and a
    hidden type get nothing;
  - a ping never reaches an `AllTypes` subscription.
- **Delivery:**
  - each attempt class with its next due and state; `Retry-After` under
    the delay, over it and over its cap;
  - jitter inside `[ceiling / 2, ceiling]`, and the ceiling caps;
  - `Expired` from `AgeFrom`;
  - three `Gone` over an hour disable; two, or three within an hour, do
    not; a 2xx between resets;
  - a paused subscription is not claimed, its `Pending` rows are not
    written, another subscription is claimed;
  - the pause grows with the failures of the subscription, one for the
    attempts in flight together, and a 2xx ends it; an endpoint that
    refuses some events gets the others, and a dead one with many rows
    a bounded number of requests in a day;
  - per-scope and per-subscription caps, and round-robin: with one scope
    holding 1,000 due rows and another 5, the first batch claims 4 rows
    of each, and the busy scope never holds more than 4 rows `Leased`;
  - a scope whose rows are all due later than another scope's 1,000 rows
    is still read, because scopes are read before rows;
  - more scopes than a claim reads are all served within one round, and 50
    scopes at a cap, their own or that of a subscription, take no place;
  - two dispatchers never send a delivery twice within a lease
    (PostgreSQL and SQL Server); one batch per database per pass over
    several SQLite databases;
  - two signatures during a secret overlap, one after it;
  - every RFC 0012 refusal is `Unreachable` with no duration; a rebinding
    stub raises the Medium signal.
- **URL change:** pending and leased deliveries end `UrlChanged`; a
  delivery claimed before the change and renewed after it ends
  `UrlChanged` without a POST; redelivery and plain recovery skip older
  messages; a types-only change keeps them; recovery across the URL
  change resets `UrlChanged` deliveries, they are sent to the new URL,
  and a second URL change ends them again; its route is in `Changes`.
- **Maintenance:** auto-disable at `DisableAfter` with 10 failures, not
  before; disabled subscriptions' rows end `Disabled`; stuck rows end
  `Expired`; retention keeps messages with `Pending` or `Leased`
  deliveries and deletes the rest; the observer runs once per transition
  and its failure keeps the state.
- **Ping:** on a disabled subscription; waits out a pause; once, no
  retry; no effect on `FailingSince`; `TestPending`, also within a minute
  of the last ping and under concurrent requests; never redelivered or
  recovered.
- **Recovery and redelivery:** recovery inserts missing rows, resets
  `Failed` rows of every reason (`Expired` included) with a new
  `AgeFrom`, and leaves `Delivered`, `Pending` and `Leased`; the 10,000
  cap; refused on a disabled subscription; redelivery refusals.
- **Routes:** each route with access true and false (404, same body as
  unknown); another scope's id; a stale version on update, enable and
  disable; limits; `InvalidUrl` with one body for a private literal, a
  single-label host, a `.internal` name, a name that does not resolve and
  one resolving privately; the secret appears once, with `no-store`;
  CSRF on browser writes; the `Changes` group accepts a convention.
- **Options:** `AllowPrivateNetwork` refused at start outside Development
  without `AllowedDestinations`, admitted with it, and still refusing
  loopback and link-local when on; `PerScopeInFlight` at or above
  `Parallelism` refused; `AllowedDestinations`
  refusing a URL at create and at delivery.
- **Erasure:** messages naming the subject deleted in every database,
  others kept; authors redacted; a rerun changes nothing; a failing
  database reported and the next one run.
- **Opt-in:** without the registrations, no hosted service, no table in
  the model and no route.

### Delivery plan

Each slice carries its guide changes, the Italian copies and its
`CHANGELOG.md` entry ending with "(RFC 0013)". RFC 0012 ships first.

1. **Contracts.** `Tasselli.Webhooks`: type registry, `WebhookEvent`,
   options and validation, management, access and observer contracts; the
   guide's terms, types and consumer guidance.
2. **Store and dispatcher.** Tables and mappings, writer and publisher,
   fan-out with its lease, delivery with classes, backoff, pauses, caps
   and round-robin, maintenance, retention, erasure; rows in
   `docs/engineering/persistence-rules.md`; the guide's publishing,
   delivery, tenancy and erasure sections.
3. **Management.** Subscriptions, secrets, URL change, ping, log,
   redelivery and recovery; the guide's management section.
4. **Routes, audit, signals and metrics.** `MapTasselliWebhooks`, the
   `Changes` group, audit entries, signals, the meter; the guide's routes,
   security and operations sections (egress IP, metrics tag).
5. **Kit** (separate repository, its own changelog): BFF module and
   component.

## Implementation notes

The implementation follows the RFC. These are the places where it differs or
adds to it, written when slices 1 to 4 landed; the sections above are updated
to match. The status stays Accepted until the Kit slice ships.

- **Registration.** `AddTasselliWebhooks(types, configure?)` takes the type
  builder first and the `WebhookOptions` callback second; a second call
  throws. The dispatcher options are `WebhookStoreOptions`
  (`DatabaseParallelism`, `PollInterval`, `IdleInterval`, `BatchSize`,
  `MaintenanceInterval`); the fan-out lease (2 minutes) and page (200) are
  constants.
- **`WebhookStoreOptions.Dispatch`** (default true) turns the dispatcher off in
  a process that only publishes and manages: the hosted service stays
  registered, since the value is known only when the options resolve, and
  still checks the services at start, but it runs no pass, builds no sender and
  gets no work hint.
- **Extra columns.** `webhook_deliveries.Ping`, because a test message is
  claimed whatever its subscription's state and the claim reads only the
  row, `webhook_subscriptions.GoneLastUtcTicks`, so "three 410s spanning
  at least one hour" is tested against the last 410, and
  `webhook_messages.SourceKeyHash`, the unique key in place of the source
  key, so a case-insensitive SQL Server collation does not merge two keys.
- **`Unreadable` end reason** and its `unreadable` counter value. A protector
  failure that is not cryptographic leaves the row leased, so it is retried
  after the lease.
- **Reseal.** `IWebhookSecretResealer.ResealAsync(scope)` seals the live
  signing secrets of a scope with the current protector, by compare-and-set and
  one transaction per subscription, so a host can retire a protector key. It is
  an interface of its own, since a new member on `IWebhookSubscriptions` breaks
  hosts that implement it, and has no route. Payloads and excerpts are not
  resealed; retention bounds them.
- **`Webhooks.Invalid`** (400) for malformed bodies, cursors, filters and
  overlap values. A `url` string that does not parse reaches the service as a
  relative URI and answers `Webhooks.InvalidUrl` with the `url-refused`
  signal.
- **URL change** also clears the pause, the failure state and the 410
  streak (see [Subscriptions](#subscriptions)).
- **Recovery** commits per batch of 500 with one audit entry per batch. The
  10,000 cap counts messages that still need work, so a second call goes on
  where the first stopped. A batch that hits the unique (message,
  subscription) key, a lock conflict or a deadlock, in its save, its lock or
  a reset, is rolled back and read again, up to three times. A reset repeats
  `Failed` in its update, so a delivery a send completed after the batch read
  it stays `Delivered`. Redelivery is refused on a disabled subscription.
- **Lock order.** Every secret change, delete, scope purge and recovery
  batch locks the subscription row first, with a no-op update, and touches
  deliveries second; SQL Server deadlocked in the other order. An attempt
  mark of a non-ping delivery updates the subscription row before its
  delivery row when that row changes: a failure, or a 2xx that clears a
  failure state. A ping mark, a 2xx on a healthy subscription and an end
  without an attempt touch the delivery row only. The
  secret limits (three live, never the last live one) are therefore checked by
  one writer at a time. The 20-subscription limit and the one-ping rule are
  still read then write, so two concurrent requests can pass together by one.
- **Paged ends.** Maintenance ends the rows of a disabled or paused
  subscription in pages by primary key, not with one filtered statement,
  which deadlocked on SQL Server in the notification store.
- **One row never stalls a batch.** A row that throws keeps its lease, is
  logged with ids and the exception type only, and ends `Expired` at
  `MaximumAge` if it keeps failing. Auto-disable repeats its condition in the
  update, so a 2xx between the read and the update keeps the subscription.
- **No trace headers.** `GuardedHttpOptions` gained an internal
  `SuppressActivityHeaders`, set only by the webhook sender.
- **Authors.** `created_by` and `updated_by` come from the host's
  `IAuditActorSource` when one is registered, else null; erasure writes
  `[erased]`.
- **RFC 0001 per route.** The first guide put one action name on the
  `Changes` group, which the unique-name guard refuses, and no handler spent
  the ticket. `WebhookRoutes` now also exposes `Create`, `Update`,
  `RotateSecret` and `RecoverAcrossUrlChange`, and the guide declares
  `webhooks.create`, `webhooks.update`, `webhooks.rotate-secret` and
  `webhooks.recover-across-url-change`. Each of those handlers takes a
  `WebhookWriteInput` first, bound before the endpoint filters, so `Describe`
  binds the scope and the body as sent and `Resolve` calls its `ResolveAsync`,
  which repeats the routes' scope, access and ownership checks. The handlers
  spend the ticket through `ITasselliActionTicketFeature`, a new interface in
  `Tasselli.Kernel.AspNetCore` that the confirmation filter sets, so the
  webhook package does not reference the authentication packages. They spend
  it after their own checks and before the service call; the route opens no
  transaction around it, so the consume commits its own, and a service refusal
  after it spends the ticket. Every `PATCH` needs the confirmation, also one that keeps
  the URL. Without an action on the route nothing changes.
- **Spent ticket on a service refusal.** The consume cannot share the
  service's transaction, since `EfWebhookSubscriptions` opens its own context
  through the router, so the order stays spend first, effect second: a spent
  ticket without the effect is possible, an effect without a spent ticket is
  not. After such a refusal (`Webhooks.Conflict`, `Webhooks.InvalidUrl`, an id
  removed meanwhile, a 5xx) a resend of the same body with the same ticket
  answers `409 Authentication.ActionAlreadyCompleted` although nothing changed,
  and another body with it raises `tasselli.action.ticket.replay`. The client
  starts a new confirmation; the guide says so. This is the consume without a
  transaction of RFC 0001, where a failure after the consume spends the ticket.

## Security considerations

| Threat | Scenario | Control |
| --- | --- | --- |
| SSRF to internal services | A tenant sets the URL to a metadata endpoint or a private service | RFC 0012's guarded client on every delivery; `AllowPrivateNetwork` outside Development only with `AllowedDestinations`, never opening loopback or link-local; `AllowedDestinations` for isolated networks |
| DNS rebinding | Public at creation, private at delivery | Checked at every connect on the addresses used; Medium signal |
| Redirect to an internal address | The endpoint answers 302 | Never followed; class `Status` |
| Internal network oracle | Error codes, the log or timing tell which names exist | One `InvalidUrl`; one `Unreachable` class with no duration; no response body by default |
| Port scanning | Subscriptions aimed at arbitrary ports | 443 and 8443 by default; one ping at a time; route rate limits |
| Cross-tenant access | A manager of scope A reads or changes scope B | Every call keyed by scope; `IWebhookAccess` per request; 404 outside the caller's scope |
| Cross-tenant delivery | A's event reaches B's endpoint | Fan-out within the message's scope and database; `WrongStore` |
| Secret disclosure | Through the API, logs, audit, caches, dumps | Shown once with `no-store`; sealed per database, subscription and secret; never logged or audited; rotation and immediate expiry |
| Exfiltration by URL change | A stolen session points a subscription elsewhere and pulls history | URL changes and recovery across them in `Changes` (RFC 0001 recommended); pending work for the old URL ends `UrlChanged`; redelivery and plain recovery never reach messages older than the change; audit with the new origin |
| Payload disclosure at rest | Queued payloads with personal data read from the database | Sealed per message; retention; erasure by subject |
| Starvation | One tenant's dead endpoint or burst delays others | Pause per subscription, in-flight caps per subscription and scope, round-robin by scope, one batch per database per pass |
| Stuck rows | Rows of disabled or paused subscriptions wait forever | Maintenance ends them `Disabled` or `Expired` |
| Slow or large responses | A receiver stalls or streams | Timeouts per candidate and per request; 1 KiB read |
| Forged or replayed events at consumers | Fake or captured messages | Standard Webhooks signatures with a fresh timestamp per attempt; consumer guidance |
| Fail open | Protector, router or store unavailable | Start fails when a required service is missing; a runtime failure leaves the delivery pending; nothing is sent unsigned or unchecked |

An unauthenticated caller reaches nothing: the routes need the host's
policy.

## Drawbacks

- Six tables and a hosted service per adopting host, and one row per
  published event even when few tenants subscribe.
- More requests to broken endpoints: every non-2xx is retried for up to
  72 hours, bounded by the pause per subscription.
- No ordering guarantee pushes work to consumers.
- RFC 0012's limits apply: IPv6-only hosts that reach IPv4 through NAT64
  and hosts behind a mandatory egress proxy cannot deliver.
- A URL change drops pending work for the old URL; bringing it to the new
  URL takes the recovery variant behind the `Changes` group.

## Rationale and alternatives

- **Leave webhooks to each host.** Every host repeats the outbox, the
  signing and the SSRF check.
- **Reuse the detection alert pipeline.** Its sinks are fixed operator
  endpoints, with no tenant, subscription or log.
- **Deliver through the notification dispatcher.** Notifications have
  recipients and channels per person, not endpoints per tenant.
- **Fan-out at publish time.** Longer caller transactions and locks on
  subscription rows.
- **Fail 4xx at once, like detection.** Loses events during tenant-side
  rotations and deploys.
- **Disable on the first 410.** One stray answer cuts a tenant off.
- **Pinned payload versions with transformers.** Code that converts
  events forever; a new key per breaking change is simpler.

## Prior art

- [Standard Webhooks](https://www.standardwebhooks.com): wire format,
  payload shape, retry and disable advice, consumer guidance.
- Hosted webhook services and payment platforms retry over several days,
  disable endpoints after sustained failure, show a delivery log with
  manual retry and sign with a timestamp. This design differs on purpose
  by refusing redirects, storing no response body by default, and keeping
  recovery from reaching events older than a URL change.
- [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html).

## Unresolved questions

None. The questions raised while the RFC was Proposed were settled at
acceptance:

1. **Retry classification:** every non-2xx is retried within the maximum
   age. The log data can reopen this later.
2. **410 handling:** three consecutive 410 responses over an hour
   disable the subscription, not the first one.
3. **Confirmation on `Changes`:** left to the host, since Tasselli
   features are opt-in. The guide and the Kit component recommend RFC
   0001, declared on each route of `Changes` with its own action name
   (see [Implementation notes](#implementation-notes)).
4. **Default ports:** 443 and 8443, configurable.
5. **Response excerpt:** none by default; 256 bytes, sealed, when on.
6. **Ping:** queued.

## Future possibilities

- Type filters by prefix (`invoice.*`).
- Asymmetric signatures (`v1a`) once RFC 0012 has them.
- A reserved `tasselli.webhook.subscription-disabled` event for the
  scope's other subscriptions.
- Per-subscription custom headers, with a fixed deny list.
- A bridge from domain events.
- Mutual TLS toward receivers that require it.
