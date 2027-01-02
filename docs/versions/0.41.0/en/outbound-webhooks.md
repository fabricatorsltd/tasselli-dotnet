# Send webhooks to your tenants

An application built on Tasselli can send webhooks to its tenants. The
application declares event types and publishes events inside its own database
transaction. Tasselli fans each event out to the tenant's subscriptions and
delivers it through an outbox: signed in the
[Standard Webhooks](https://www.standardwebhooks.com) layout, retried with
exponential backoff and jitter up to a maximum age, paused per endpoint, logged
per attempt, redeliverable, recoverable since a date, and disabled
automatically when an endpoint keeps failing.

Three packages hold it: `Tasselli.Webhooks` (types, options, contracts and the
delivery sender), `Tasselli.Webhooks.EntityFrameworkCore` (tables, writer,
dispatcher and management) and `Tasselli.Webhooks.AspNetCore` (the tenant
routes). It depends on the [signer](/tasselli-dotnet/0.41.0/en/webhook-signing) and the
[guarded client](/tasselli-dotnet/0.41.0/en/guarded-http). A host that does not register it sees no
change: no service, no hosted service, no table and no route. To receive
webhooks, see [Receive webhooks](/tasselli-dotnet/0.41.0/en/inbound-webhooks).

## Terms

- **Event type:** a key such as `invoice.paid`, declared at start with a
  description. Keys under `tasselli.` belong to Tasselli.
- **Event:** one occurrence of a type in one scope, with a JSON `data` object
  and a source key that makes publication idempotent.
- **Scope:** the tenant. The same string notifications use; scopes under
  `tasselli:` are refused. The tenant database router names the database that
  holds the scope's rows.
- **Subscription:** an endpoint URL of a scope, the event types it selects, one
  to three signing secrets and a state.
- **Message:** what Tasselli stores for a published event. Its id is the
  `webhook-id` the receiver sees.
- **Delivery:** one message for one subscription, with its attempts.

## Declare types

```csharp
builder.Services.AddTasselliWebhooks(webhooks =>
{
    webhooks.Type("invoice.paid", type => type.Describe("An invoice was paid in full."));
    webhooks.Type("invoice.voided", type => type.Describe("An invoice was voided."));
});
```

A description has 1 to 500 characters. `Example` shows a sample `data` object in
the catalog (at most 4 KiB) and `Deprecated("invoice.paid.v2")` names the type
that replaces this one. A type's `data` may only gain members: a breaking
change gets a new key, and the application publishes both while the old one is
deprecated.

An optional `IWebhookTypeAccess` hides types from a scope, for a plan without
the feature: subscribing to a hidden type answers `Webhooks.UnknownType` and
the fan-out skips it.

## The payload

Tasselli writes the payload and signs it with the secrets of the subscription:

```json
{"type":"invoice.paid","timestamp":"2026-12-18T10:00:00.000Z","data":{ }}
```

`timestamp` is the event's `OccurredAt` (the publish time by default), in UTC
with millisecond precision. `data` is a JSON object of at most
`MaximumDataBytes` (64 KiB by default, up to 1 MiB). The payload carries no
scope, subscription id or Tasselli version.

## What the receiver gets

```http
POST /hooks/billing HTTP/1.1
Content-Type: application/json
webhook-id: msg_2c8a0d8f6e0b4a77b3b1f0c5a9e4d210
webhook-timestamp: 1797588000
webhook-signature: v1,<base64 of the HMAC-SHA256>
```

## Add the store and publish

```csharp
builder.Services.AddTasselliSingleTenantDatabase<AppDbContext>();
builder.Services.AddTasselliWebhookStore<AppDbContext>();

// in OnModelCreating, in every database that holds a scope's webhooks
modelBuilder.ApplyTasselliWebhooks();
```

`AddTasselliWebhookStore` registers the writer, the publisher, the hosted
dispatcher, the work hint and the subject erasure. It needs an
`ITenantDatabaseRouter` (a host with one database registers
`AddTasselliSingleTenantDatabase`, one with a database per tenant
[`AddTasselliTenantDatabases`](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant) or
[`AddTasselliTenantDatabaseSource`](/tasselli-dotnet/0.41.0/en/tenant-databases#your-own-list-of-tenants)), an `ISecretProtector` and an
`IBinarySecretProtector`; start fails without them. You generate your own
migrations: Tasselli maps six tables (`webhook_subscriptions`,
`webhook_secrets`, `webhook_messages`, `webhook_message_subjects`,
`webhook_deliveries` and `webhook_attempts`) and ships none. A database created
before `VerifyEndpoints` existed needs one nullable column more,
`webhook_subscriptions.VerifiedUtcTicks`, also when the option stays off.

Publish inside the transaction that changes the record, as with a
notification:

```csharp
WebhookEvent paid = new(
    Scope: tenant.Scope,
    Type: "invoice.paid",
    Data: JsonSerializer.SerializeToElement(new { invoiceId = invoice.Id, amount = invoice.Total }),
    SourceKey: $"invoice:{invoice.Id}:paid")
{
    SubjectKeys = [account.Key],
};

PreparedWebhookEvent prepared = await webhookWriter.PrepareAsync(paid, ct);
await using var tx = await db.Database.BeginTransactionAsync(ct);
invoice.MarkPaid();
await webhookWriter.PublishAsync(prepared, db, ct);
await db.SaveChangesAsync(ct);
await tx.CommitAsync(ct);
```

A rollback sends nothing. The same source key published again in the same
scope returns `Duplicate` with the stored id; keys are compared exactly, so
`invoice:abc` and `invoice:ABC` are two messages on every database.
`PrepareAsync` checks the shape
and reads nothing from the database; a shape error throws `ArgumentException`,
and a context that is not the database of the scope throws a
`WebhookException` with `Webhooks.WrongStore`. Source keys under `tasselli:`
belong to Tasselli. `IWebhookPublisher.PublishAndSaveAsync` saves in a context
of its own, for a caller with no business transaction.

The payload is sealed in the database under the scope, the database and the
message id, so a payload copied to another row does not open, and neither does
one whose row names another scope: it is not delivered. A message
stored by 0.39 or earlier has the earlier form of the seal and still opens,
until it is deleted at the end of `Retention`. Set
`SubjectKeys` (account keys, at most 8) whenever `data` names a person: the
subject erasure finds messages by them.

## Delivery

One dispatcher per host passes every database of the router. A pass fans out
the new messages, sends the due deliveries and, every five minutes, runs the
maintenance.

- **Fan-out.** Publishing writes one message row and reads no subscription.
  The dispatcher claims the message with a lease, inserts one delivery for each
  enabled subscription of the scope that was created before the message and
  selects its type, and marks it fanned out in the same transaction. A pass
  reads the enabled subscriptions of its messages' scopes once, after it read
  the messages. A message with no match is marked fanned out by one statement
  and kept until retention, so recovery can reach it.
- **Sending.** Every delivery goes through the
  [guarded client](/tasselli-dotnet/0.41.0/en/guarded-http) built from your options: no proxy, no
  redirects, every connect checked. The request carries `webhook-id`,
  `webhook-timestamp`, `webhook-signature` (one signature per live secret) and
  `user-agent: Tasselli-Webhooks`, and no trace context or baggage header. A
  secret that does not open is skipped; a delivery with no secret that opens
  ends `Unreadable`. A lease lasts `Timeout` plus 30 seconds and is renewed
  right before the POST.
- **Fairness.** A pass claims only what the free sending slots of its database
  allow (`Parallelism`, 8) and does not wait for the sends it starts, so a slow
  endpoint holds its own slots and never the next claim. A node sends at most
  `DatabaseParallelism` times `Parallelism` (32) deliveries at once across all
  its databases, the bound it had when each pass waited for its sends, and a
  database refused for it is woken when a slot frees. A send that ends
  passes its database again once half of `Parallelism` is free, so the freed
  slots are claimed together. At most `PerScopeInFlight` (4) deliveries of a
  scope and `PerSubscriptionInFlight` (2) of a subscription are in flight, and
  the rows are taken round-robin across scopes, the scopes with the fewest
  deliveries in flight first, so a tenant with a thousand due rows or a slow
  endpoint never holds every sending slot. `BatchSize` (50) caps the scopes a
  claim reads and the rows it takes; the free slots, at most `Parallelism`,
  usually take fewer, and the claim stops reading scopes once that many have
  rows. Each claim goes on by scope name from the last scope the one before it
  read, and starts again after the last name. A scope or a subscription at its
  cap takes no place, and neither does the age of the rows. So a scope with due
  deliveries and none in flight waits one round at most: 25 claims with 200 such
  scopes and 8 free slots. The sender keeps up to 256 connections per host, so
  tenants whose endpoints share a host do not queue behind each other's slow
  requests. The caps are read from the database before each claim, so nodes
  passing one database at the same moment can each fill them: with several
  dispatcher nodes, up to the caps times the number of nodes can be in flight
  for a short while.

### Cap a group of scopes

`PerScopeInFlight` limits one scope. When one customer has many scopes, such as one
for each of its clients, four slow ones can hold all 8 places of a node. Put the
scopes of a customer in a group and cap the group:

```csharp
// in OnModelCreating, next to ApplyTasselliWebhooks: one more table
modelBuilder.ApplyTasselliWebhookGroups();

// in the process that dispatches
options.PerGroupInFlight = 5;

// when you create a client, before anyone adds a subscription to its scope
await groups.SetAsync(client.Scope, client.AccountId, ct); // IWebhookScopeGroups
```

- **The cap** is at least `PerScopeInFlight` and at most `Parallelism` - 1, so 4 to 7
  with the defaults, and is off by default. It counts every delivery in flight of the
  scopes of the group on all nodes, test messages and challenges included. One node
  never takes more than the cap, but nodes that claim at the same moment can pass it
  for a short while, like the caps of a scope and of a subscription; the next claim
  counts what they took. The places of a node that died are free again when its leases
  end. A group with scopes in several databases has the cap in each of them.
- **Turns.** A group takes one turn among the others, like a scope without a group,
  and its scopes take turns inside it. A group with thirty waiting scopes and room
  for one delivery serves each of them in turn.
- **The group** is an opaque text of 1 to 200 characters, such as an account id. Use
  one that names no person: the subject erasure does not read this table. The database
  compares it, so with a case-insensitive collation, the default of SQL Server, `ACME`
  and `acme` are one group.
- **Changes.** Another call of `SetAsync` moves the scope, and `null` takes it out:
  what is in flight counts for the new group from the next claim, and a claim that
  runs during the move may count it for either. A scope without a group keeps the
  other caps. No route and no request field sets the group, so a
  tenant cannot leave its own, and no member reads it back.
- **Size it for slow groups.** Two slow groups with a cap of 4 still fill 8 places:
  keep `Parallelism` above the cap times the slow groups to withstand. A delivery whose
  [check failed](/tasselli-dotnet/0.41.0/en/outbound-webhooks#ask-the-host-before-every-attempt) keeps its
  place, now for the whole group, so set the cap above `PerScopeInFlight`.

To add it to a running host: add the model call and its migration, deploy, call
`SetAsync` once for each scope to group, and set the option last. The cap holds once
every dispatching node has it. With the option set and the table not mapped, the pass
of that database fails and an error in the log names the missing call: nothing is
sent, disabled or deleted there until you add it.

### Ask the host before every attempt

Fan-out decides who gets a message, and an attempt can run up to `MaximumAge`
later, after the tenant was suspended or the integration revoked. Register an
`IWebhookDeliveryGate`, a singleton, to decide again right before each attempt.
It is optional: without one nothing is asked.

```csharp
builder.Services.AddSingleton<IWebhookDeliveryGate, TenantWebhookGate>();

internal sealed class TenantWebhookGate(ITenantDirectory tenants) : IWebhookDeliveryGate
{
    public async ValueTask<WebhookGateDecision> CheckAsync(
        WebhookDeliveryCheck check, CancellationToken cancellationToken)
    {
        TenantStatus status = await tenants.GetAsync(check.Scope, cancellationToken);
        return status switch
        {
            TenantStatus.Active => WebhookGateDecision.Send,
            TenantStatus.Suspended => WebhookGateDecision.Skip,
            _ => WebhookGateDecision.Disable,
        };
    }
}
```

| Answer | Delivery | Subscription |
| --- | --- | --- |
| `Send` | Goes on | Unchanged |
| `Skip` | Ends `Failed` with `Refused`, no attempt counted | Unchanged: no pause, no failure |
| `Disable` | Ends `Failed` with `Refused`, no attempt counted | Disabled with the reason `Host` |
| An exception, no answer in 5 seconds or an undefined value | Nothing is sent; it is asked about again after a wait that grows up to 10 minutes, until `MaximumAge` | Unchanged |

- **Answer `Skip` for what will not heal and throw only for a passing failure.**
  A delivery whose check fails keeps its lease and counts against the in-flight
  caps meanwhile, then goes behind the others of its subscription and scope. A
  gate that keeps failing for one event type slows the rest of that tenant, by
  hours behind a long backlog of that type.
- **The wait after a failed check belongs to the scope.** It is `Timeout` plus 30
  seconds at first and doubles each time a check of that scope fails again after
  it, up to 10 minutes. Any answer for the scope ends the growth, and the other
  scopes do not wait. After an outage of what the gate asks, a tenant's deliveries
  can therefore take up to 10 minutes to go on. A restart starts the growth again
  but does not shorten a wait that has begun.
- **Answer fast.** The gate runs for every attempt, retries, redeliveries, test
  messages and challenges included, and holds a sending slot. Answer from memory
  or with one indexed read, and take a context factory if it reads a database.
- A test message or a [challenge](/tasselli-dotnet/0.41.0/en/outbound-webhooks#verify-endpoints) whose
  check fails ends at once with `Attempted`, so the next one waits only its usual
  minute. `Disable` for either, when the subscription is not enabled, only
  refuses it.
- `Disable` applies only to the subscription as the dispatcher read it. When a
  person changed it meanwhile, nothing changes and the gate is asked again after
  the lease. A tenant can enable the subscription again; the gate is asked at
  its next delivery.
- `Refused` deliveries can be redelivered and recovered like any `Failed` one,
  and the gate is asked again before they leave.
- A request that left before a revocation is not stopped: the gate is asked
  right before the POST, not during it.

### Collapse signals

A type such as `feed.changed` only tells the receiver to read a feed. After a
night of downtime it needs one such message, not a thousand. Mark the type with
`CollapsePending()`:

```csharp
webhooks.Type("feed.changed", type => type
    .Describe("New entries are in the feed.")
    .CollapsePending());
```

When the receiver answers 2xx to the first attempt of a delivery, the other
deliveries of that type that were already waiting for the same subscription end
too, without a request: the receiver was told after all of them happened.

**Two requirements.** A type that does not meet both must not use the flag:

- **The receiver needs to know that something happened, not what.** The payloads
  of collapsed deliveries are never sent. A type whose `data` the receiver
  processes, such as `invoice.paid`, loses events with it.
- **Each consumer has one subscription for the type, or deduplicates per
  subscription.** Every subscription of a scope sends a message with the same
  `webhook-id`. A consumer that receives the type through two subscriptions and
  deduplicates across them answers 200 to an id it knows without reading the
  feed again, and that 2xx ends deliveries it was never told about: a signal is
  lost. Give such a consumer one subscription for the type, or let its receiver
  deduplicate per subscription; with
  [Tasselli's receiver](/tasselli-dotnet/0.41.0/en/inbound-webhooks), give each subscription its own
  partition.

What to expect:

- **It bounds requests, not rows.** Every message still writes one delivery for
  each subscription, kept until `Retention`. A 2xx ends at most 1,000 waiting
  deliveries, earliest due first; the next first attempt that gets a 2xx ends
  more.
- **Only a first attempt collapses.** A receiver answers 2xx to a repeated
  `webhook-id` without acting on it, so a retry, an expired lease, and the
  redelivery or recovery of a delivery attempted before end nothing. Any answer
  other than 2xx ends nothing either.
- A collapsed delivery is `Delivered` with the end reason `Collapsed` and gets
  no attempt; one that failed before keeps its attempts and its last status.
  Recovery skips it. Sent again by hand, one that was never attempted counts as
  a first attempt and collapses what waits then.
- A database failure costs a spare request, never a signal: when the waiting
  deliveries cannot be read within 2 seconds, or cannot be ended after the 2xx,
  they stay and are sent.

### Verify endpoints

A tenant can type any URL that passes the check, its own or not. Turn
`VerifyEndpoints` on to send events only to an endpoint that answered a
challenge on purpose. It is off by default.

```csharp
options.VerifyEndpoints = true;
```

A new subscription is then `Unverified`: it gets no events and no test
messages. Creation sends nothing, because the receiver does not have the secret
yet. Once the tenant has installed it, `IWebhookVerification.SendChallengeAsync`
or the `verify` route sends a signed message of the reserved type
`tasselli.webhook.challenge`:

```json
{"type":"tasselli.webhook.challenge","timestamp":"2026-12-21T09:30:00.000Z","data":{"challenge":"mXq0..."}}
```

The receiver verifies the signature as for any message and answers **200** with
the same value in a top-level `challenge`:

```csharp
// after the signature check; body is the verified request body
using JsonDocument message = JsonDocument.Parse(body);
if (message.RootElement.GetProperty("type").GetString() == "tasselli.webhook.challenge")
{
    string? challenge = message.RootElement.GetProperty("data").GetProperty("challenge").GetString();
    return Results.Json(new { challenge });
}
```

The answer must be an uncompressed JSON object of at most 1 KiB, with no
repeated member name. The content type is not checked. Another 2xx status, such
as 204, and a 200 without the exact value end the challenge `Failed` with
`Unconfirmed`; any other answer, a redirect included, ends it with `Attempted`.
The subscription stays as it was, and the tenant can send another challenge.

What each change does while the option is on:

| Change | State before | State after | `VerifiedAt` after |
| --- | --- | --- | --- |
| Create | | `Unverified` | null |
| New URL | `Enabled`, `Unverified` | `Unverified` | null |
| New URL | `Disabled` | `Disabled` | null |
| Enable | `Enabled` | `Enabled` | Unchanged |
| Enable, URL verified | `Disabled`, `Unverified` | `Enabled` | Unchanged |
| Enable, URL not verified | `Disabled`, `Unverified` | `Unverified` | null |
| Disable | Any | `Disabled` | Unchanged |
| Challenge confirmed | `Unverified` | `Enabled` | Now |
| Challenge confirmed | `Enabled`, `Disabled` | Unchanged | Now |

- **An answer counts only for the URL it came from.** When the URL changes while
  a challenge is on the wire, its answer verifies nothing. A confirmation never
  enables a subscription that a person disabled meanwhile, but its proof is
  kept: enabling it needs no other challenge.
- **Events published before the verification** add no delivery. After it,
  `RecoverAsync` sends those created since the subscription's creation and its
  last URL change.
- **One at a time.** A challenge shares the limit of a test message:
  `Webhooks.TestPending` while either waits, or less than a minute after the
  last one. It answers `Webhooks.Conflict` when the URL is already verified. It
  waits out a pause, is attempted once, is never redelivered or recovered and
  never touches the failure state; `DisableOnStatus` is not asked about it.
- **The value stays out of your data.** It is in the sealed payload only, never
  in a log, an audit entry or an answer of the routes, and the response to a
  challenge is never stored, also with `StoreResponseExcerpt` on.
- **An `Unverified` subscription gets no event data.** A test message queued
  before it became `Unverified` may still arrive; it carries only the
  subscription id.
- **No confirmation without its audit entry.** When the entry cannot be written,
  the challenge ends `Attempted` and the subscription stays as it was: send
  another one.
- It proves that whoever controls the URL answered on purpose, not that the
  receiver checks signatures.

**With existing subscriptions.** Those that are enabled stay enabled and keep
receiving when you turn the option on. Each needs a challenge at its next URL
change, or when it is enabled again after a disable. To ask all of them for a
proof, disable them first: each one can be verified while it is disabled, and
then enabled. Update a page that shows subscriptions, or the code that reads
their state, before you turn the option on, so that it knows `unverified`.

**Turned off again.** A subscription left `Unverified` still gets no events: a
person enables it, which then needs no proof. A URL change clears `VerifiedAt`
with the option off too, so an old proof never counts for a new URL.

### Retries

| Class | Outcome | Next |
| --- | --- | --- |
| `Delivered` | 2xx | Done |
| `Gone` | 410 | Retried; three in a row over at least an hour disable the subscription, or the first one when [`DisableOnStatus`](/tasselli-dotnet/0.41.0/en/outbound-webhooks#stop-on-final-answers) matches it |
| `Status` | Any other status, redirects included | Retried, unless `DisableOnStatus` matches it |
| `Timeout` | No answer within `Timeout` | Retried |
| `Unreachable` | A refused address, a DNS, connect or TLS failure | Retried |

Every non-2xx is retried until the delivery is older than `MaximumAge` (72
hours by default), then it ends `Failed` with `Expired`. The delay after
attempt `n` is `uniform(ceiling / 2, ceiling)` with `ceiling = min(MaximumBackoff,
FirstBackoff * 2^(n-1))`. A `Retry-After` answer that asks for more lengthens
it, up to one hour; one that asks for less changes nothing.

A failed attempt also pauses the subscription, in the database, so a dead
endpoint with a thousand queued messages costs a few attempts per pause window
and every node honors it. The pause is as long as that delay, `Retry-After`
included, but `n` counts the failures in a row of the subscription and not the
attempts of the delivery. Attempts in flight together are one failure, and any
2xx ends the pause and the count. The pause is stored on the subscription alone:
a failure writes the same few rows however many deliveries wait, and the
delivery log gives the end of the pause as their next due time.

When a pause ends, a test message goes first, then the deliveries with the
fewest attempts. An endpoint that refuses some events and accepts the others
therefore gets the others: a refused one goes behind those not tried yet. A
long run of refused events still delays the ones after it, because each pause
lets only `PerSubscriptionInFlight` deliveries go.

An `Unreachable` attempt stores no duration, and no response body is stored
unless `StoreResponseExcerpt` is on: then the first 256 bytes of the raw
body are kept, decoded as UTF-8 with control characters replaced, and
sealed.

The excerpt is a read channel into the destination. A tenant who manages a
subscription can aim it at any POST endpoint your egress address reaches, a
third party that allow-lists that address included, and read the start of the
answer, next to the status code the log always shows, in the delivery log that
every person `IWebhookAccess` lets manage the scope sees. Turn it on only when tenants need
it, and put the services that trust your egress address in `DeniedNetworks`.

Unlike the detection sink, a 4xx is retried too: a tenant's endpoint answers
401 while it rotates its secret and 404 during a deploy, and failing those at
once loses events the tenant cannot get back.

### Stop on final answers

When your contract with the receivers says that some statuses mean "stop", name
them with `WebhookOptions.DisableOnStatus`. It is null by default, which keeps
the retries above.

```csharp
options.DisableOnStatus = status =>
    status is >= 300 and < 400
    || status is >= 400 and < 500 and not (408 or 410 or 425 or 429);
```

The first answer it matches disables the subscription with the reason
`Rejected`, or `Gone` for a 410: the delivery ends `Failed` with `Disabled`, its
attempt is logged and `IWebhookSubscriptionObserver` is told. The other
deliveries of the subscription end at the next maintenance. It is asked for
every status other than 2xx, never for a test message, a challenge, a timeout or
an unreachable endpoint. An exception counts as false. When a person changed the
subscription while the request ran, or when the audit entry of the disable
cannot be written, the answer is an ordinary failure and is retried.

**One stray 404 is enough.** If the callback matches 404, a single one, such as
an answer during a deploy or from a misrouted proxy, disables the subscription,
and nothing reaches it until a person enables it. Match only statuses your
receivers send on purpose, and tell the tenant from the observer.

After the endpoint is fixed, the tenant enables the subscription and recovers
what it missed. Recovery selects by the creation of the message, which comes
before the failure, so start it at `FailingSince - MaximumAge`. Read
`FailingSince` before enabling, which clears it, or take it from the observer's
notice. An early start is harmless: delivered messages are skipped.

### Maintenance and retention

Every `MaintenanceInterval` per database: a subscription failing for
`DisableAfter` with at least ten failures in a row, counted as for the pause, is
disabled with `Failing`, and one with a complete 410 streak with `Gone`; the
pending deliveries of a disabled or unverified subscription end `Disabled`, and
so does one whose subscription was deleted while it was written; deliveries past
their age end `Expired` even when their subscription is paused; expired secrets
are deleted; and messages older than `Retention` (14 days) are deleted with
their subjects, deliveries and attempts, unless the message is not fanned out
yet or a delivery still waits.
`IWebhookSubscriptionObserver` is told once when a subscription has been failing
for `WarnAfter` and once when it is disabled; that includes a disable by the
gate or by a final answer. The observer runs after the change committed, with a
10 second budget, and a failure is logged, not retried. A disable is told at
most once: a crash, or a commit whose answer is lost, loses the notice, so the
audit entry `webhooks.subscription-auto-disabled` is the record.

### Manage in one process, deliver in another

When several processes of one application use the webhooks and only one may
reach the tenants' endpoints, such as a worker on an isolated network, turn the
dispatcher off in the others:

```csharp
builder.Services.AddTasselliWebhookStore<AppDbContext>(options => options.Dispatch = false);
```

That process claims, sends and maintains nothing, runs no polling query (unless
it registers the [queue gauges](/tasselli-dotnet/0.41.0/en/outbound-webhooks#watch-the-queue)) and
builds no HTTP client. Publishing, `IWebhookSubscriptions` and the subject
erasure work as before, and their rows wait for a process that dispatches.

- **Keep one dispatching process** for every database. Without one nothing is
  delivered, expired, disabled or deleted at the end of `Retention`, and the
  messages pile up. A process with `Dispatch` off logs that at start.
- **Delay.** The work hint reaches only the process that saved, so the
  dispatching process finds the rows at its next poll: up to its
  `IdleInterval`, 30 seconds by default. Lower it there if that is too long.
- **Same configuration.** Give every process the same `AddTasselliWebhooks`
  types and options and the same protection keys: a secret sealed with keys the
  dispatching process does not have ends its deliveries `Unreadable`.
- **URL check.** It runs in the process that serves the create or the change,
  so that process needs your `AllowedDestinations` callback and, unless you turn
  [name resolution off](/tasselli-dotnet/0.41.0/en/outbound-webhooks#check-urls-without-dns), DNS. The
  binding check stays at every connect of the dispatching process.
- **Start** still fails without the router, the protectors or with invalid
  options. `Dispatch` is read once, when the webhook services are first
  resolved, normally at start: a configuration reload changes nothing until the
  process restarts.

The delivery gate, `DisableOnStatus` and `CollapsePending()` act in the
dispatching process only. `VerifyEndpoints` is read by the process that serves
the management calls and the routes; the dispatching process confirms a
challenge whatever its own setting. Every process that manages subscriptions
must use the same value: an enable or a URL change through one with the option
off needs no proof. The attempt and completion counters,
`tasselli.webhook.address-refused` and the `IWebhookSubscriptionObserver` calls
come from the dispatching process, and `HostOptions.ShutdownTimeout` matters
only there.

### Check URLs without DNS

The URL check resolves the host name, so the process that creates subscriptions
needs DNS. A name without an answer after 5 seconds is refused. When that
process runs without it on purpose, leave the name to the process that delivers:

```csharp
options.ResolveNamesAtUrlCheck = false;
```

Only the resolution is skipped. The scheme, the port, the refused names such as
`.internal` and `AllowedDestinations` are checked as before, and an IP address in
the URL still has to pass the address rule, `DeniedNetworks` and `DenyAddress`. For
a name, these apply at every connect of the delivering process, which checks them
whatever the option says: a name with a private address is accepted at create and
never reached.

- **A wrong name is accepted too.** The tenant sees it later: each attempt in the
  delivery log is `Unreachable`, as for a server that is down, and after
  `DisableAfter` the subscription is disabled.
- **Turn [`VerifyEndpoints`](/tasselli-dotnet/0.41.0/en/outbound-webhooks#verify-endpoints) on with it.**
  The subscription then stays `Unverified`, its challenge ends `Attempted`, and a
  wrong name never gets an event.
- **`tasselli.webhook.address-refused`** then also comes for a name that always had a
  private address, and not only for one that changed after the check.

## Tenancy and erasure

All rows of a scope live in the database the router names for it, and the
dispatcher opens contexts only through `router.OpenAsync`. Fan-out reads the
subscriptions of the message's scope, so an event of one tenant never reaches
another tenant's endpoint. It takes up to 200 messages at a time; when more wait,
the scopes share those places, so a burst of one does not hold the others back.

The subject erasure has a participant named `tasselli.webhooks` in the
notification stage. In every database of the router it deletes the messages
whose subject rows name the account key, with their deliveries and attempts,
delivered or not, and replaces the author fields of subscriptions that name
the subject. A message published without `SubjectKeys` cannot be found by
subject; its bound is `Retention`.

### Row-level security on PostgreSQL

`IWebhookSubscriptions` already keys every statement by scope. When the scopes
share a database, row-level security adds a second check in PostgreSQL itself: a
query of your own that forgets the scope still reaches one scope only. It is
optional, and Tasselli ships no SQL: the scripts below are examples to adapt.
Tasselli's PostgreSQL tests run them as they are here.

Two database roles are needed, because the dispatcher works across scopes:

| Role | Who connects with it | Under row-level security |
| --- | --- | --- |
| `webhook_app` | The application: publishing, `IWebhookSubscriptions`, `IWebhookVerification` and `IWebhookSecretResealer` | The rows of the current scope |
| `webhook_dispatcher` | The process that delivers: fan-out, sending, maintenance and retention; also the subject erasure and the [queue gauges](/tasselli-dotnet/0.41.0/en/outbound-webhooks#watch-the-queue) | Every scope |
| The owner of the tables | Your migrations only, never a running process | `FORCE` puts it under the policies too |

The management services, the dispatcher and the erasure all open their contexts
as `TenantDatabaseAccess.Application`, so **one process cannot use both roles**.
Run two, as in "Manage in one process, deliver in another": the application with
`Dispatch` off, and a delivery process whose connection string names the other
role.

```csharp
// The application process, connected as webhook_app.
builder.Services.AddDbContextFactory<AppDbContext>(options =>
    options.UseNpgsql(appConnectionString).AddInterceptors(new WebhookScopeInterceptor()));
builder.Services.AddTasselliSingleTenantDatabase<AppDbContext>();
builder.Services.AddTasselliWebhookStore<AppDbContext>(options => options.Dispatch = false);

// after UseAuthentication: the scope your own tenant check answers, never one
// read from the route or the body
app.Use(async (http, next) =>
{
    WebhookScopeInterceptor.Scope = tenants.ScopeOf(http.User);
    await next(http);
});
```

```csharp
// The delivery process, connected as webhook_dispatcher, without the interceptor.
builder.Services.AddDbContextFactory<AppDbContext>(options => options.UseNpgsql(dispatcherConnectionString));
builder.Services.AddTasselliSingleTenantDatabase<AppDbContext>();
builder.Services.AddTasselliWebhookStore<AppDbContext>();
```

`AddTasselliWebhookStore` with `Dispatch` on and the `webhook_app` role finds no
rows, delivers nothing and logs no error. `AddTasselliWebhookQueueMetrics` under
`webhook_app` reports an empty queue, also without an error, so its alerts
never fire. Register the gauges in the delivery process. To notice that this process is
gone, use an alert on missing data, or another process whose login has the
`webhook_dispatcher` role.

**One login, one role.** PostgreSQL adds up the policies of every role a login is
a member of. A login with both roles sees every scope, with no error, and a query
that forgets the scope reaches every tenant. So:

- The application and the delivery process connect with different logins, and each
  login has exactly one of the two roles.
- Neither login owns the tables, is a superuser or has `BYPASSRLS`.
- Revoke the rights that an existing login already had on these tables, directly
  or through another role. The script does not remove them, and `TRUNCATE` is not
  subject to the policies.

**Set the scope.** The policies read the setting `app.webhook_scope`. Tasselli
reads outside a transaction in many places: the lists, the check before each
change, the delivery log and the duplicate check of a publication. A setting
local to a transaction is gone before those queries run. So set it each time a
connection opens, with an interceptor on the application's context:

```csharp
public sealed class WebhookScopeInterceptor : DbConnectionInterceptor
{
    private static readonly AsyncLocal<string?> Ambient = new();

    // The webhook scope of the current flow; null when it has none.
    public static string? Scope
    {
        get => Ambient.Value;
        set => Ambient.Value = value;
    }

    public override void ConnectionOpened(DbConnection connection, ConnectionEndEventData eventData)
    {
        using DbCommand command = SetScope(connection);
        command.ExecuteNonQuery();
    }

    public override async Task ConnectionOpenedAsync(
        DbConnection connection, ConnectionEndEventData eventData, CancellationToken cancellationToken = default)
    {
        await using DbCommand command = SetScope(connection);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    // Runs at every open, also without a scope: the empty value replaces
    // whatever an earlier use of the pooled connection left.
    private static DbCommand SetScope(DbConnection connection)
    {
        DbCommand command = connection.CreateCommand();
        command.CommandText = "SELECT set_config('app.webhook_scope', @scope, false)";
        DbParameter scope = command.CreateParameter();
        scope.ParameterName = "scope";
        scope.Value = Scope ?? "";
        command.Parameters.Add(scope);
        return command;
    }
}
```

- Connections are pooled. The interceptor writes the setting at every open, an
  empty value included, so a request never works with the scope of the previous
  one. Keep Npgsql's reset of returned connections on as well: do not set
  `No Reset On Close`.
- EF Core opens the connection for each operation, so this costs one short round
  trip per operation, or one per transaction.
- Do not use it behind a pooler in transaction mode, such as PgBouncer with
  `pool_mode = transaction`: a session setting would stay on a server connection
  that other clients share. Connect directly or in session mode. For the same
  reason do not set `Multiplexing=true` in the connection string of Npgsql.
- Without a scope nothing is visible: a list is empty, a change answers
  `Webhooks.NotFound` and an insert is refused by the policy. `CreateAsync` takes
  that refusal for a lost race and answers `Webhooks.Conflict`: when every create
  does so, check the scope first. `PurgeScopeAsync` and `ResealAsync` change
  nothing and report no error. The same happens when the scope set differs from
  the one passed to the service.

In a transaction of your own, such as a background job that publishes for a
tenant, set the scope for that transaction only. The value ends with it, and
wins over the one of the interceptor until then. Set it before `PublishAsync`,
which reads, and publish for one scope per transaction: with `SubjectKeys`, the
commit checks the subject rows under the last scope set and refuses those of
another one:

```csharp
await using var tx = await db.Database.BeginTransactionAsync(ct);
await db.Database.ExecuteSqlAsync(
    $"SELECT set_config('app.webhook_scope', {tenant.Scope}, true)", ct);
invoice.MarkPaid();
await webhookWriter.PublishAsync(prepared, db, ct);
await db.SaveChangesAsync(ct);
await tx.CommitAsync(ct);
```

With a retrying execution strategy, run this block inside
`CreateExecutionStrategy().ExecuteAsync`, as every transaction you open.

**Apply the script** as the owner of the tables, with the processes stopped. From
the moment it commits, a process that still connects with its old login, the
owner included, finds no rows: the dispatcher delivers nothing and logs no error,
an erasure reports `Done` with zero rows, and each publication is refused and
rolls back your own transaction with it. In order:

1. Prepare the two logins, with the rights each process needs on your other
   tables, and the two connection strings.
2. Stop every process that uses the webhook tables.
3. Run the script in one transaction, for example with
   `psql --single-transaction --set ON_ERROR_STOP=1`, so a failure leaves nothing
   half done.
4. Start the delivery process and the application with their new logins.
5. Publish an event and check that it arrives, and that a list without a scope is
   empty.

To go back, run `DISABLE ROW LEVEL SECURITY` on these tables as their owner, and
give the old login back the rights you revoked.

The script assumes the schema of `ApplyTasselliWebhooks("webhooks")` and the
property names as column names; adjust both if yours differ.

If you generate such scripts from annotations of your model, find the tables by
their schema or by `GetTableName()`, such as `webhook_subscriptions`. The entity
types of Tasselli are internal and their names can change; the table names are the
contract:

```csharp
modelBuilder.ApplyTasselliWebhooks("webhooks");
foreach (IMutableEntityType entity in modelBuilder.Model.GetEntityTypes()
    .Where(entity => entity.GetSchema() == "webhooks").ToArray())
{
    modelBuilder.Entity(entity.ClrType).HasAnnotation("App:Reader", "webhook_app");
}
```

PostgreSQL row-level security for the webhook
tables:

```sql
-- Give the LOGIN roles a password, or grant each role to a login of its own
-- instead. No login gets both roles: it would see every scope. Neither the
-- roles nor those logins own a table, are superusers or have BYPASSRLS.
CREATE ROLE webhook_app LOGIN;
CREATE ROLE webhook_dispatcher LOGIN;

GRANT USAGE ON SCHEMA webhooks TO webhook_app, webhook_dispatcher;

GRANT SELECT, INSERT, UPDATE, DELETE ON webhooks.webhook_subscriptions,
    webhooks.webhook_secrets, webhooks.webhook_deliveries TO webhook_app;
GRANT SELECT, INSERT, DELETE ON webhooks.webhook_messages,
    webhooks.webhook_message_subjects TO webhook_app;
GRANT SELECT, DELETE ON webhooks.webhook_attempts TO webhook_app;

GRANT SELECT, UPDATE ON webhooks.webhook_subscriptions TO webhook_dispatcher;
GRANT SELECT, DELETE ON webhooks.webhook_secrets,
    webhooks.webhook_message_subjects TO webhook_dispatcher;
GRANT SELECT, UPDATE, DELETE ON webhooks.webhook_messages TO webhook_dispatcher;
GRANT SELECT, INSERT, UPDATE, DELETE ON webhooks.webhook_deliveries TO webhook_dispatcher;
GRANT SELECT, INSERT, DELETE ON webhooks.webhook_attempts TO webhook_dispatcher;

-- The scope of the connection or transaction; null, which matches no row,
-- while none is set.
CREATE FUNCTION webhooks.current_scope() RETURNS text
    LANGUAGE sql STABLE
    AS $$ SELECT NULLIF(current_setting('app.webhook_scope', true), '') $$;
REVOKE ALL ON FUNCTION webhooks.current_scope() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION webhooks.current_scope() TO webhook_app;

ALTER TABLE webhooks.webhook_subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_subscriptions FORCE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_secrets FORCE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_messages FORCE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_message_subjects ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_message_subjects FORCE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_deliveries FORCE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_attempts FORCE ROW LEVEL SECURITY;

-- The application: the rows of the current scope only. WITH CHECK also stops
-- an update that would move a row to another scope.
CREATE POLICY scope_rows ON webhooks.webhook_subscriptions TO webhook_app
    USING ("Scope" = webhooks.current_scope())
    WITH CHECK ("Scope" = webhooks.current_scope());
CREATE POLICY scope_rows ON webhooks.webhook_secrets TO webhook_app
    USING ("Scope" = webhooks.current_scope())
    WITH CHECK ("Scope" = webhooks.current_scope());
CREATE POLICY scope_rows ON webhooks.webhook_messages TO webhook_app
    USING ("Scope" = webhooks.current_scope())
    WITH CHECK ("Scope" = webhooks.current_scope());
CREATE POLICY scope_rows ON webhooks.webhook_deliveries TO webhook_app
    USING ("Scope" = webhooks.current_scope())
    WITH CHECK ("Scope" = webhooks.current_scope());
CREATE POLICY scope_rows ON webhooks.webhook_attempts TO webhook_app
    USING ("Scope" = webhooks.current_scope())
    WITH CHECK ("Scope" = webhooks.current_scope());

-- Subject rows have no scope: the application reaches the ones whose message
-- it can see.
CREATE POLICY scope_rows ON webhooks.webhook_message_subjects
    FOR SELECT TO webhook_app
    USING (EXISTS (SELECT 1 FROM webhooks.webhook_messages AS message
        WHERE message."Id" = "MessageId"
            AND message."Scope" = webhooks.current_scope()));
CREATE POLICY scope_deletes ON webhooks.webhook_message_subjects
    FOR DELETE TO webhook_app
    USING (EXISTS (SELECT 1 FROM webhooks.webhook_messages AS message
        WHERE message."Id" = "MessageId"
            AND message."Scope" = webhooks.current_scope()));

-- EF Core inserts the subject rows before their message, so the insert policy
-- asks only for a scope and the trigger looks for the message at the commit,
-- under the policies of the application's role.
CREATE POLICY scope_inserts ON webhooks.webhook_message_subjects
    FOR INSERT TO webhook_app
    WITH CHECK (webhooks.current_scope() IS NOT NULL);
CREATE FUNCTION webhooks.require_visible_message() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM webhooks.webhook_messages AS message
        WHERE message."Id" = NEW."MessageId") THEN
        RAISE EXCEPTION 'a webhook subject row names no message of the current scope'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION webhooks.require_visible_message() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER require_visible_message
    AFTER INSERT ON webhooks.webhook_message_subjects
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION webhooks.require_visible_message();

-- Every scope for the dispatcher; its grants still limit what it may do.
CREATE POLICY every_scope ON webhooks.webhook_subscriptions
    TO webhook_dispatcher USING (true) WITH CHECK (true);
CREATE POLICY every_scope ON webhooks.webhook_secrets
    TO webhook_dispatcher USING (true) WITH CHECK (true);
CREATE POLICY every_scope ON webhooks.webhook_messages
    TO webhook_dispatcher USING (true) WITH CHECK (true);
CREATE POLICY every_scope ON webhooks.webhook_message_subjects
    TO webhook_dispatcher USING (true) WITH CHECK (true);
CREATE POLICY every_scope ON webhooks.webhook_deliveries
    TO webhook_dispatcher USING (true) WITH CHECK (true);
CREATE POLICY every_scope ON webhooks.webhook_attempts
    TO webhook_dispatcher USING (true) WITH CHECK (true);
```

With [`ApplyTasselliWebhookGroups`](/tasselli-dotnet/0.41.0/en/outbound-webhooks#cap-a-group-of-scopes) there
is one table more, which the dispatcher only reads. When a policy hides its rows from
the dispatcher, every scope counts as one without a group: the cap is off and no error
says so. Without the right to read the table every claim of the database fails, so
nothing is sent there, and the log has the type of the error.
PostgreSQL row-level security for the webhook scope groups:

```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON webhooks.webhook_scope_groups TO webhook_app;
GRANT SELECT ON webhooks.webhook_scope_groups TO webhook_dispatcher;

ALTER TABLE webhooks.webhook_scope_groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_scope_groups FORCE ROW LEVEL SECURITY;
CREATE POLICY scope_rows ON webhooks.webhook_scope_groups TO webhook_app
    USING ("Scope" = webhooks.current_scope())
    WITH CHECK ("Scope" = webhooks.current_scope());
CREATE POLICY every_scope ON webhooks.webhook_scope_groups
    FOR SELECT TO webhook_dispatcher USING (true);
```

What each table relies on:

- Subscriptions, secrets, messages, deliveries, attempts and groups carry `Scope`, and
  the policy compares it. The application never changes a message and never
  writes an attempt, so it has no right to.
- `webhook_message_subjects` has no scope. Its rows are visible through their
  message, and a commit fails when a new row names a message the role cannot see.
  Without that check one scope could attach a subject to the message of another
  and have an erasure delete it. Do not replace the trigger with a check in the
  insert policy: the message does not exist yet when its subject rows arrive, and
  every publication with `SubjectKeys` would fail.

The policies decide which rows a role reaches, not who is right about the scope:
a process that can run any SQL can also set `app.webhook_scope`. Take the value
from your own tenant check.

**Subject erasure.** It looks for an account key in every scope, so it needs the
`webhook_dispatcher` role. Under `webhook_app` it sees one scope or none, and
still reports `Done` with too few rows, or zero. Run erasures in the delivery
process, or in a process of their own whose login has the `webhook_dispatcher`
role. An erasure runs only the participants registered in its process, so that
process must register all of them, and its login needs the rights each one uses.

**Audit trail.** With `IAuditTrail` registered, both roles append audit entries:
the application for each change, the dispatcher for an automatic disable and a
confirmed challenge. Give both the application's rights on the audit tables. When
those tables have policies too (see
[row-level security of the audit trail](/tasselli-dotnet/0.41.0/en/audit-trail#row-level-security)),
set `app.tenant` in the same interceptor, and give the dispatcher a policy that
lets it write the entries of every tenant. The callbacks of the delivery process,
such as `IWebhookDeliveryGate` and `IWebhookSubscriptionObserver`, need rights on
the tables they read.

**Migrations and backups.** Policies do not affect DDL. A migration that moves
webhook rows, and `pg_dump`, need a role with `BYPASSRLS`. When an upgrade adds a
webhook table, add its grants and policies in the same step.

**Receipts.** `webhook_receipts`, of the
[inbound receivers](/tasselli-dotnet/0.41.0/en/inbound-webhooks#receipt-store), has no scope either. It
has a partition, and the hourly purge deletes across all of them, so a policy
per tenant would stop the purge without an error. Give the store a context type
and a role of its own, and the application role no rights at all:

```csharp
builder.Services.AddDbContextFactory<ReceiptsDbContext>(options => options.UseNpgsql(receiverConnectionString));
builder.Services.AddTasselliWebhookReceipts<ReceiptsDbContext>();
```

Map the table with `ApplyTasselliWebhookReceipts("webhooks")` in
`ReceiptsDbContext`, and also in the context that owns your migrations.
PostgreSQL row-level security for the webhook receipts:

```sql
CREATE ROLE webhook_receiver LOGIN;
GRANT USAGE ON SCHEMA webhooks TO webhook_receiver;
GRANT SELECT, INSERT, UPDATE, DELETE ON webhooks.webhook_receipts TO webhook_receiver;

ALTER TABLE webhooks.webhook_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY every_receipt ON webhooks.webhook_receipts
    TO webhook_receiver USING (true) WITH CHECK (true);
```

SQL Server: not covered; there is no script and no test for it.

## Manage subscriptions

`IWebhookSubscriptions` holds the operations a tenant needs. Every member takes
the scope and reads and writes rows of that scope only, so an id of another
scope answers `Webhooks.NotFound`. The service does no authorization: the
routes (or your own code) ask `IWebhookAccess` first.

```csharp
(WebhookSubscription subscription, WebhookSecretIssued secret) = await subscriptions.CreateAsync(
    tenant.Scope,
    new WebhookSubscriptionRequest(new Uri("https://hooks.example.com/billing"), ["invoice.paid"]),
    ct);
// secret.Secret is shown once; it is stored sealed and never returned again.
```

- **URL check.** Create and URL changes apply the guarded client's pre-network
  rules with your options (scheme, port, length, no user info or fragment, no
  single-label host, no `.localhost`, `.local`, `.internal` or `.home.arpa`,
  address literals through the address rule), then one resolution whose
  addresses must all pass the rule, `DeniedNetworks` and `DenyAddress`, and
  your `AllowedDestinations` callback. A process without DNS can
  [leave the resolution out](/tasselli-dotnet/0.41.0/en/outbound-webhooks#check-urls-without-dns).
  Every failure, DNS included, is the same `Webhooks.InvalidUrl` with no
  detail. The check is a courtesy: the binding one runs at every connect.
- **Limits.** 20 subscriptions per scope (`MaximumSubscriptionsPerScope`, up to
  100), 100 types per subscription and 3 live secrets: `Webhooks.LimitReached`.
  A create counts and inserts in one serializable transaction, so concurrent
  creates never pass the limit; one that keeps losing to others answers
  `Webhooks.Conflict`. A description has at most 200 characters, with no
  control or format character (such as a bidirectional override).
- **Create once.** `CreateAsync(scope, request, requestKey, ct)` is for a caller
  that may ask twice, such as a job that got no answer. The key is a text of
  yours with the grammar of a source key, the same at every try, and names no
  person or secret. While the subscription exists, the same key and content return
  it as it is now, with a null `Secret`: if the first answer was lost, its secret
  is lost too, and `RotateSecretAsync` gives a new one. Other content is refused
  with `Webhooks.Conflict`, and so is the first content once the subscription was
  changed. After a delete the key creates again, with the same id. The id of the
  subscription comes from the scope and the key, so it needs no migration.
- **Concurrency.** `UpdateAsync` and `SetEnabledAsync` take the `Version` the
  caller read; a stale one answers `Webhooks.Conflict`.
- **Secrets.** Tasselli generates them with the signer, stores them sealed per
  database, subscription and secret, and shows each once. `RotateSecretAsync`
  adds a secret and gives every older one an expiry of `overlap` (24 hours by
  default, zero to 7 days), and until then each delivery carries one signature
  per live secret. `ExpireSecretAsync` ends one at once, for a leaked secret,
  and refuses the last live one with `Webhooks.LastSecret`. A host can bring a
  secret from another system with `ImportSecretAsync`; importing is not a route.
- **Enable and disable.** A person disables (`Person`); maintenance disables
  (`Failing`, `Gone`), and so do the delivery gate (`Host`) and a final answer
  (`Rejected`, `Gone`). Enabling clears the failure state and the pause. With
  `VerifyEndpoints` on, enabling needs a
  [verified URL](/tasselli-dotnet/0.41.0/en/outbound-webhooks#verify-endpoints).
- **URL change.** In one transaction the URL changes, `UrlChangedAt` moves, the
  version goes up and the subscription's pending and leased deliveries end
  `Failed` with `UrlChanged`. A delivery claimed before the change and renewed
  after it ends the same way without a POST, and a POST already on the wire
  reaches the old URL, the one it was addressed to. The new URL gets a fresh
  chance: the pause, the failure state and the 410 streak are cleared, and so is
  `VerifiedAt`. Changing only the types or the description leaves
  `UrlChangedAt`, the pause and the failure state alone. A message is matched
  against the change by comparing its creation time, set by the node that
  published it, with the change time, set by the node that served the change:
  keep the clocks of your nodes in sync with NTP, since a message published
  within the skew of the change can fall on either side of it.
- **Delete** removes the subscription with its secrets, deliveries and
  attempts. `PurgeScopeAsync(scope)` deletes every row of a scope, its group
  included: call it from the host's tenant removal procedure.

### Test, log, redelivery and recovery

`SendTestAsync` queues a message of the reserved type `tasselli.webhook.ping`
and returns the delivery id; it works on a disabled subscription, waits out the
subscription's pause like any delivery, is attempted once, never touches the
failure state and is refused with `Webhooks.TestPending` while another one waits
or less than a minute after the last one, so a tenant cannot keep a slow
endpoint busy with tests. With `VerifyEndpoints` on, a subscription that is
neither verified nor enabled answers `Webhooks.NotVerified`: send it a
challenge. Nothing waits on the tenant's endpoint: read the result from the log.

`ListDeliveriesAsync` pages the log newest first (state, end reason, type,
message id, attempts, next due, last class and status code) and
`GetDeliveryAsync` adds the attempts: number, time, class, status and
duration.

`RedeliverAsync` sends a `Delivered` or `Failed` delivery again with the same
`webhook-id`, due now, with a new age. It is refused with
`Webhooks.NotRedeliverable` for a pending or leased delivery, a test message, a
challenge, a message past retention, a subscription that is not enabled, a
message created before the subscription's last URL change, or a message whose
type the subscription no longer selects or the scope can no longer see.

`RecoverAsync(subscriptionId, since)` takes the scope's messages created at or
after `since`, the subscription's creation and its last URL change, within
retention, that the subscription selects. It creates the delivery a message
never got, sends a `Failed` one again, whatever its reason, and leaves
`Delivered`, `Pending` and `Leased` ones. It handles at most 10,000 messages a
call and says whether more remain; call it again. It commits every 500
messages with its own audit entry, so a call that fails half way keeps what it
did and the next call goes on from there. It works on an enabled subscription
only.

A tenant that fixed a broken endpoint by moving to a new URL needs the work that
failed at the old one: `RecoverAsync(..., acrossUrlChange: true)` drops the
last-URL-change bound and also sends again the deliveries that ended
`UrlChanged`. Plain redelivery and recovery never reach a message older than the
last URL change, so a stolen manager session that changes the URL cannot pull
the history to a new endpoint without passing whatever you put on the routes of
the `Changes` group (see [the routes](/tasselli-dotnet/0.41.0/en/outbound-webhooks#routes)).

### Find the webhooks of a request

A delivery runs later, outside the trace of the request that published the event. One
more model call keeps the trace id of the request on each message:

```csharp
modelBuilder.ApplyTasselliWebhooks("webhooks");
modelBuilder.ApplyTasselliWebhookTraceId();
```

Generate the migration: it adds the nullable column `TraceId` (32 characters) and its
index to `webhook_messages`, and needs no further grant. Apply it before you deploy the
code with the call, in every database that holds webhooks, and build the index online on
a large table. The `X-Tasselli-TraceId` that a user quotes then leads to the deliveries:

```csharp
IReadOnlyList<WebhookTraceMatch> found =
    await traces.FindAsync(scope, traceId, ct); // IWebhookTraceReader
```

- **The answer** has one item for each delivery, newest message first, at most 100. Take
  its `DeliveryId` to `GetDeliveryAsync`. A message without a delivery gives one item
  with null ids: it is not fanned out yet, or no subscription wants it.
- **One scope.** The search stays inside the scope you name, like all the management, so
  you need to know the tenant. It is for your own code, such as a support page: it does
  no authorization and has no route.
- **What is stored** is the W3C trace id of the activity that is current when you
  publish, send a test message or send a challenge, as for
  [queued mail](/tasselli-dotnet/0.41.0/en/background-work#find-the-mail-of-a-request). It is a search key,
  never a permission: a caller may be able to choose it. Retries, redeliveries and a
  repeated source key keep the id of the first publication.
- **The receiver never sees it.** No header and no payload carries it. It goes with the
  message, at the end of `Retention` or when the subject erasure deletes the message. A
  message that does not name the person keeps it until `Retention` ends.

Without the call nothing is stored, and `FindAsync` throws an
`InvalidOperationException` that names it. Messages from before the call have no id, and
nothing is filled in later. The call throws when a `TraceId` column is already there.

### Retire a protector key

The signing secrets are sealed by the host's `ISecretProtector`. To stop
needing an old key without rotating the secrets your receivers hold, seal them
again with `IWebhookSecretResealer`, which `AddTasselliWebhookStore` registers:

```csharp
WebhookSecretReseal done = await resealer.ResealAsync(tenant.Scope, ct);
// done.Resealed secrets no longer need the old key; done.Unreadable did not open.
```

1. Make the new key the one every node seals with, and keep the old one
   readable. A node that still seals with the old key can write a secret under
   it after the reseal.
2. Call `ResealAsync` for every tenant scope. It has no route and does no
   authorization: run it from a job or an operator command of your own. With an
   audit trail, a job with no request actor runs it inside `IAuditScope.RunAs`.
3. Look into every `Unreadable` secret. It stays as it was, and an error log
   names the secret and subscription ids. Restore the key it needs and call
   again, or rotate it with the receiver.
4. Keep the old key until the payloads it sealed are gone, as described below.

These steps cover webhook data only. The same protectors also seal protected
audit values, provider grants, queued mail and whatever the host seals itself.
Keep the old key for as long as any of those need it: deleting it makes them
unreadable for good, and audit values cannot be sealed again because their
sealed form is part of the hash chain.

The values do not change, so receivers see the same signatures. Each
subscription commits on its own with one `webhooks.secrets-resealed` audit
entry that holds the two counts; one where nothing was resealed records
nothing. A rotation, an expiry, a delete or another reseal that runs meanwhile
wins over the reseal of that row. A failure that says nothing about a secret,
such as a key store that does not answer, fails the call: the subscriptions
done so far stay resealed, and a second call seals every secret again. Expired
secrets are skipped and not counted, since they never sign again and
maintenance deletes them.

Message payloads and response excerpts are sealed too, by the
`IBinarySecretProtector`, and are not resealed. Keep the old key readable for
`WebhookOptions.Retention` (14 days by default) plus `WebhookOptions.MaximumAge`
(72 hours) after the last node stopped sealing with it: a message is deleted
once it is older than `Retention`, and one sent again just before that can wait
for `MaximumAge` more. The delete itself runs in the maintenance, every
`WebhookStoreOptions.MaintenanceInterval`, so allow for a dispatcher that was
stopped or behind. Without the key, a delivery that still has to be sent ends
`Failed` with `Unreadable`, and the log shows no excerpt.

## Routes

`Tasselli.Webhooks.AspNetCore` maps the routes a tenant administrator's page
needs. Authorization stays with the host: Tasselli never decides who may manage
a scope's webhooks.

```csharp
builder.Services.AddScoped<IWebhookAccess, TenantAdminWebhookAccess>();

app.UseRateLimiter(); // after UseRouting, or the policy does not apply
WebhookRoutes routes = app.MapTasselliWebhooks("/webhooks", "tenant-admin", "webhooks");
```

Every route takes `?scope=`, requires the named authorization and rate limiting
policies, and then asks `IWebhookAccess.CanManageAsync`. A false answer, a
missing or repeated scope, an unknown id, an id of another scope and a malformed
id are the same `404 Webhooks.NotFound` with the same body. Every answer carries
`Cache-Control: no-store`; the answers that hold a secret (create and rotate)
show it once. Bodies are JSON objects of at most 8 KiB in the Tasselli result
envelope, and the session handler checks the CSRF header on browser writes
before any route runs.

| Method and path | Group | Answer |
| --- | --- | --- |
| `GET {prefix}/types` | Group | Visible types with description, example, deprecation |
| `GET {prefix}/subscriptions` | Group | Subscriptions, no secret |
| `POST {prefix}/subscriptions` | Changes | 201, the subscription and its secret, once |
| `GET {prefix}/subscriptions/{id}` | Group | The subscription |
| `PATCH {prefix}/subscriptions/{id}` | Changes | URL, types, description; body `version` |
| `POST {prefix}/subscriptions/{id}/enable` | Group | The subscription; body `version` |
| `POST {prefix}/subscriptions/{id}/disable` | Group | The subscription; body `version` |
| `DELETE {prefix}/subscriptions/{id}` | Group | 204 |
| `POST {prefix}/subscriptions/{id}/secrets` | Changes | 201, a new secret, once |
| `DELETE {prefix}/subscriptions/{id}/secrets/{secretId}` | Group | 204 |
| `POST {prefix}/subscriptions/{id}/test` | Group | 202, the delivery id |
| `POST {prefix}/subscriptions/{id}/verify` | Group | 202, the delivery id of a challenge; mapped only with `VerifyEndpoints` on |
| `POST {prefix}/subscriptions/{id}/recover` | Group | Counts and whether more remain; body `since` |
| `POST {prefix}/subscriptions/{id}/recover-across-url-change` | Changes | The same, across the last URL change |
| `GET {prefix}/subscriptions/{id}/deliveries?state=&type=&after=&limit=` | Group | A page of deliveries |
| `GET {prefix}/deliveries/{id}` | Group | The delivery and its attempts |
| `POST {prefix}/deliveries/{id}/redeliver` | Group | 202 |

Every route also takes `scope` in its query string; the table leaves it out.
With `VerifyEndpoints` on, a subscription also carries `verifiedAt`, null until
its URL is verified, and its `state` can be `unverified`.

`routes.Changes` holds the routes that can send data to a new place: create,
update, secret rotation and recovery across a URL change. Every `PATCH` is in
it, also one that changes only the types or the description. Put your step-up
or confirmation on these routes: a stolen manager session that changes the URL
can otherwise point a subscription elsewhere. Tasselli features are opt-in, so
it adds none itself. You have two choices:

- **Step-up on the group.** `RequireTasselliAssurance` is a group convention,
  so `routes.Changes.RequireTasselliAssurance(AuthenticationAssurance.MultiFactor,
  TimeSpan.FromMinutes(5))` asks every change for a recent second factor.
- **[Action confirmation](/tasselli-dotnet/0.41.0/en/action-confirmation) per route.** It takes one
  action name per endpoint and refuses a name used twice, so never declare it
  on `routes.Changes`: that puts one name on four endpoints and every request
  fails once the host starts. Declare it on `routes.Create`, `routes.Update`,
  `routes.RotateSecret` and `routes.RecoverAcrossUrlChange`, each with its own
  name.

```csharp
routes.Create.RequireTasselliActionConfirmation("webhooks.create", ConfirmWebhookChange);
routes.Update.RequireTasselliActionConfirmation("webhooks.update", ConfirmWebhookChange);
routes.RotateSecret.RequireTasselliActionConfirmation("webhooks.rotate-secret", ConfirmWebhookChange);
routes.RecoverAcrossUrlChange.RequireTasselliActionConfirmation(
    "webhooks.recover-across-url-change", ConfirmWebhookChange);

static void ConfirmWebhookChange(ActionConfirmationPolicy action)
{
    action.Assurance = new AssuranceRequirement(
        AuthenticationAssurance.MultiFactor, TimeSpan.FromMinutes(5));
    // The scope and the body as sent are bound to the ticket.
    action.Describe = context =>
    {
        WebhookWriteInput input = context.Argument<WebhookWriteInput>(0);
        return new ActionRequest(
            [new("webhook", input.SubscriptionId?.ToString() ?? "new")],
            ActionPayload.Create().Add("scope", input.Scope).Add("body", input.Body));
    };
    // Null when the caller may not manage the scope or the id is unknown.
    action.Resolve = async (context, request, cancellationToken) =>
        await context.Argument<WebhookWriteInput>(0)
                .ResolveAsync(context.User, cancellationToken) is { } target
            ? new ActionState([new(target.Version, target.DisplayName)])
            : null;
}
```

Each route of `Changes` takes `WebhookWriteInput` as its first parameter. It is
read before the endpoint filters, so `Describe` sees the single valid `scope`,
the subscription id and the JSON object as sent (`Body`, null when it is not a
JSON object of at most 8 KiB). `ResolveAsync` checks what the routes check:
the scope, `IWebhookAccess.CanManageAsync` with the session principal, and that
the subscription belongs to the scope. It returns the subscription version and
the host of its URL, or the scope with version `0` on create. A `Resolve` that
skipped these checks would let a challenge name a subscription the caller may
not manage.

With this `Describe`, the client repeats the confirmed request with the same
query and the same body, byte for byte, and the ticket in
`X-Tasselli-Action-Ticket`; any other body gets a fresh challenge. The body is
bound as text, so JSON escaping can make the canonical payload larger than the
8 KiB the route accepts: above `MaximumPayloadBytes` of
`TasselliActionConfirmationOptions`, 16 KiB by default, the filter answers 400
`Authentication.InvalidInput` for a body the route alone would take. If you
expect bodies near 8 KiB, raise `MaximumPayloadBytes`, for example to 24 KiB.

The routes spend the ticket themselves, after their own checks (scope, access,
body, id, `version`, `since`) and just before the service call, and only when
the endpoint declares an action. The challenge comes before those checks; a
request they refuse once confirmed answers as before and spends nothing. The
route opens no transaction around the consume, so the ticket is spent in a
transaction of its own before the service runs: a refusal of the service after
it, such as `Webhooks.InvalidUrl` or `Webhooks.Conflict`, still spends the
ticket. The client then starts a new confirmation and never resends that
ticket: the same body with it answers `409 Authentication.ActionAlreadyCompleted`,
which here does not mean the change happened, and another body with it raises a
High `tasselli.action.ticket.replay` signal. With confirmation on, a scope the caller may not manage
or an unknown id answers the empty `404` of the confirmation filter, not
`Webhooks.NotFound`. Both choices need a Tasselli session: an API key caller is
refused on these routes.

| Code | Status | When |
| --- | --- | --- |
| `Webhooks.NotFound` | 404 | Unknown, another scope, or access refused |
| `Webhooks.InvalidUrl` | 400 | Any URL refusal, with no detail |
| `Webhooks.UnknownType` | 400 | A type not registered or not visible |
| `Webhooks.Invalid` | 400 | A malformed body, cursor or filter |
| `Webhooks.LimitReached` | 409 | Subscriptions, types or secrets |
| `Webhooks.Conflict` | 409 | A stale `version`, recovery on a subscription that is not enabled, a create that lost to concurrent ones, a request key used with other content, or a challenge for a verified URL |
| `Webhooks.TestPending` | 409 | A test message or a challenge of the subscription is pending or was sent less than a minute ago |
| `Webhooks.NotVerified` | 409 | A test message for a URL that is not verified, with `VerifyEndpoints` on |
| `Webhooks.NotRedeliverable` | 409 | See redelivery above |
| `Webhooks.LastSecret` | 409 | Expiring the only live secret |

`Webhooks.WrongStore` is an exception, a programming error: the writer got a
context of another database.

## Audit, signals and metrics

**Audit.** With `IAuditTrail` registered, each management change appends an
entry in the same transaction, entity type `tasselli.webhook-subscription`, key
the subscription id (the scope for a purge and a change of its group), and a
reason code:
`webhooks.subscription-created`, `-updated`, `webhooks.url-changed`,
`webhooks.subscription-enabled`, `-disabled`, `-deleted`,
`webhooks.secret-rotated`, `-imported`, `-expired`,
`webhooks.secrets-resealed`, `webhooks.test-sent`, `webhooks.challenge-sent`,
`webhooks.redelivered`, `webhooks.recovered`,
`webhooks.recovered-across-url-change`, `webhooks.scope-purged`,
`webhooks.scope-group-changed` and, with a system actor,
`webhooks.subscription-verified` and
`webhooks.subscription-auto-disabled` with the reason
(`failing`, `gone`, `host` or `rejected`). Field changes record
the URL origin (scheme, host, port), never the path or query, which can carry a
token, and never a secret. The author's key in `created_by` and `updated_by`
comes from the host's `IAuditActorSource` when one is registered; it is the
account key the subject erasure looks for. Without the audit trail nothing is
audited; it is recommended.

**Signals,** through `ISecuritySignalWriter` when one is registered:

| Rule | Severity | When |
| --- | --- | --- |
| `tasselli.webhook.address-refused` | Medium | A delivery's resolution returned a non-public or denied address for a URL that passed the check at create or change: DNS rebinding, a probe or, with `ResolveNamesAtUrlCheck` off, a name that never had a public address. The detail names the subscription id. Once per subscription and hour |
| `tasselli.webhook.url-refused` | Low | A create or change refused for its URL; the detail names the subscription id of a change. Once per scope and hour |

**Counters** on a `Tasselli.Webhooks` meter:

- `tasselli.webhooks.published{outcome}`: `stored`, `duplicate`;
- `tasselli.webhooks.attempts{class}`: `delivered`, `gone`, `status`, `timeout`,
  `unreachable`;
- `tasselli.webhooks.deliveries.completed{reason}`: `delivered`, `expired`,
  `disabled`, `url-changed`, `attempted`, `unreadable`, `refused`,
  `unconfirmed`, `collapsed`;
- `tasselli.webhooks.subscriptions.disabled{reason}`: `person`, `failing`,
  `gone`, `host`, `rejected`;
- `tasselli.webhooks.gate{decision}`: `send`, `skip`, `disable`, `failed`; alert
  on `failed`, since a broken gate holds deliveries back;
- `tasselli.webhooks.attempt.duration`, a histogram in seconds, for every class
  except `unreachable`.

The counters say what happened, not what waits. For that, add the
[queue gauges](/tasselli-dotnet/0.41.0/en/outbound-webhooks#watch-the-queue).

Tags never carry a scope, URL, host, subscription id or message id. Logs carry
the delivery id, subscription id, database index, attempt number and class,
never a URL path or query, a secret or a response body.

### Watch the queue

`AddTasselliWebhookQueueMetrics` adds gauges that show a queue that grows. It is
opt-in, needs no table or index, and changes nothing in the dispatcher:

```csharp
builder.Services.AddTasselliWebhookQueueMetrics(options =>
{
    options.Interval = TimeSpan.FromMinutes(1);
    options.CountLimit = 10_000;
});
```

| Instrument on `Tasselli.Webhooks` | Meaning |
| --- | --- |
| `tasselli.webhooks.queue.deliveries{state}` | Deliveries that have not ended. `due`: a dispatcher can claim it now, also after another one died with it. `later`: it waits for a retry or for a paused subscription, or its subscription is not enabled and the maintenance will end it. `leased`: a dispatcher holds it |
| `tasselli.webhooks.queue.deliveries.oldest_age` (`s`) | How long the oldest `due` delivery has been due, counted from the end of its subscription's pause when that came later; 0 when none is |
| `tasselli.webhooks.queue.messages` | Messages not fanned out yet. They have no delivery, so the first two gauges do not show them |
| `tasselli.webhooks.queue.messages.oldest_age` (`s`) | Age of the oldest of those messages; 0 when there is none |
| `tasselli.webhooks.subscriptions{state,reason}` | Subscriptions by state: `enabled`, `unverified`, `disabled`. A disabled one also has the reason: `person`, `failing`, `gone`, `host`, `rejected` |
| `tasselli.webhooks.queue.samples{outcome}` | A counter, one per database and sample: `complete`, `limited`, `failed` |

- **Sampling.** A hosted service reads each database every `Interval` (10 seconds
  to 1 hour, default 1 minute) and the gauges report the last sample. Reading a
  gauge never queries a database. A sample that takes longer than a third of the
  interval fails.
- **Failures.** A failed sample is counted and logged with the error type only. It
  stops neither the host nor the dispatcher. A sample older than three intervals is
  no longer reported, so with one database the gauges go silent instead of showing
  an old value that looks healthy. Prometheus and the collector can show the last
  value for about five minutes more.
- **Cost.** Each count follows the index on state and due time, or on state and
  creation time, and stops at `CountLimit` rows (100 to 1,000,000, default 10,000)
  per database and state. It never reads what ended. Finding the `due` deliveries
  also passes over those a paused subscription holds, as the dispatcher does. The
  subscriptions have no index on the state, so a sample reads up to `CountLimit`
  of them, in id order.
- **Limit.** When a count stops at `CountLimit`, the outcome of the sample is
  `limited` and its counts mean "at least". With more subscriptions than the limit
  in one database, every number of the subscription gauge can be too low. Raise the
  limit if you need the exact numbers. The limit does not change the ages, but of
  the deliveries that a pause held it looks at no more than `CountLimit`.
- **Several databases.** The counts are summed and the ages are the highest. No tag
  names the database, because it can identify a tenant. When one database fails, the
  others are still reported and the sums leave it out, so alert on `failed` too.
- **Several nodes.** The queue is in the database, so every node that registers the
  gauges reports the same queue. Aggregate with `max`, never with `sum`. One process
  is enough: it needs the `ITenantDatabaseRouter` and the mapped tables, but neither
  the dispatcher nor `AddTasselliWebhookStore`. A process that does not dispatch
  can also notice that the dispatching one is gone. With
  [row-level security](/tasselli-dotnet/0.41.0/en/outbound-webhooks#row-level-security-on-postgresql) its login needs the
  `webhook_dispatcher` role; with the application's role the gauges read zero.

Example alerts, with the names of
[Prometheus](/tasselli-dotnet/0.41.0/en/observability#prometheus-names). The thresholds are starting
points:

```yaml
groups:
  - name: tasselli-webhooks
    rules:
      # Nobody fans out: no dispatcher runs, or it cannot keep up.
      - alert: TasselliWebhookFanOutStuck
        expr: max by (service_name) (tasselli_webhooks_queue_messages_oldest_age_seconds) > 300
        for: 5m
      # Deliveries are ready and nobody sends them.
      - alert: TasselliWebhookDeliveriesLate
        expr: max by (service_name) (tasselli_webhooks_queue_deliveries_oldest_age_seconds) > 900
        for: 10m
      # The endpoints of tenants keep failing.
      - alert: TasselliWebhookSubscriptionsFailing
        expr: max by (service_name) (tasselli_webhooks_subscriptions{state="disabled",reason="failing"}) > 10
        for: 15m
      # The gauges leave out at least one database. For an interval of 1 minute:
      # with a longer one, widen the window so that it holds more than 3 samples.
      - alert: TasselliWebhookQueueNotSampled
        expr: sum by (service_name) (increase(tasselli_webhooks_queue_samples_total{outcome="failed"}[15m])) > 3
      # No gauge at all: the sampler does not run.
      - alert: TasselliWebhookQueueUnknown
        expr: absent(tasselli_webhooks_queue_messages)
        for: 10m
```

`due` also counts the deliveries that wait for a free slot under `PerScopeInFlight`
and `PerSubscriptionInFlight`, or under `PerGroupInFlight` when it is set. One tenant
with many events and a slow endpoint can therefore raise the age while the others are
served: look at the delivery log before you add nodes. An endpoint that answers again
after a long failure does the same: its pause is cleared, and each delivery of its
backlog counts from its own due time until it is sent. A high `later` alone means that
endpoints fail, not that the dispatcher is slow.

## Operations and security

- Send webhooks from a dedicated egress IP address that has no access to
  internal networks and that tenants can allow-list.
- When a service trusts one of your own public addresses, such as that egress
  address, put it in `DeniedNetworks` (CIDR, IPv4 networks in IPv4 form) or
  answer `true` for it in `DenyAddress`. The URL check at create and change and
  every delivery then refuse it as a private address: the same
  `Webhooks.InvalidUrl`, and at delivery the same `Unreachable` attempt and
  `tasselli.webhook.address-refused` signal. Denials never open an address the
  rule refuses. Deliveries copy both options when the sender is built, while
  the URL check reads them on each call: a list that `DenyAddress` reads and
  that changes behind it applies to both, but replacing `DenyAddress` or
  `DeniedNetworks` on the options object changes only the URL check.
- A delivery sends no trace headers, so .NET records
  [no client span](/tasselli-dotnet/0.41.0/en/guarded-http#send-no-trace-headers) for it. The metrics
  still name the tenant's host: those of `System.Net.Http` tag `server.address`
  and `server.port`, and `System.Net.NameResolution` tags the name it looked up.
  Set `ObservabilityOptions.RedactOutboundHttpDestinations` to remove them (see
  [outbound destinations](/tasselli-dotnet/0.41.0/en/observability#keep-outbound-destinations-out-of-telemetry)).
- Set `HostOptions.ShutdownTimeout` to at least `WebhookOptions.Timeout` plus 30
  seconds, so a delivery that started can finish and mark itself.
- `AllowPrivateNetwork` makes 10.0.0.0/8, 100.64.0.0/10, 172.16.0.0/12,
  192.168.0.0/16 and fc00::/7 reachable and still refuses loopback, link-local
  and the other special-purpose blocks. Outside Development, start fails unless
  `AllowedDestinations` is set too: a host on an isolated network then reaches
  private endpoints only through its own list, never any private address a
  tenant types. Those ranges can hold a cloud service that the client does not
  [refuse by itself](/tasselli-dotnet/0.41.0/en/guarded-http#private-networks), such as
  `100.100.100.200`: add `100.100.100.200/32` to `DeniedNetworks`.
- The guarded client never follows a redirect and never uses a proxy: a host
  behind a mandatory egress proxy, or one that reaches IPv4 only through NAT64,
  cannot deliver.
- Treat the delivery log as tenant-visible data: an `Unreachable` attempt shows
  no refusal reason and no duration, so the log is not a map of your network.
- Call `PurgeScopeAsync` when you remove a tenant, and set `SubjectKeys` on every
  event whose `data` names a person.

After a restore of the database, read [what the recovery does with
webhooks](/tasselli-dotnet/0.41.0/en/recovery-after-restore#disabled-webhooks) before you enable a subscription.

## Advice for consumers

Tasselli guarantees neither order nor single delivery: deliveries run in
parallel on several nodes, a retry of an older message can arrive after a newer
one, and an expired lease, a redelivery or a recovery sends a `webhook-id`
again. Tell your consumers to:

1. verify the signature and the timestamp tolerance;
2. record `webhook-id` in the same transaction as their processing, and only
   after it;
3. never rely on arrival order: compare the payload `timestamp` with the last
   one applied to the same object, or fetch the object's current state and
   treat the event as a hint;
4. answer 2xx quickly and process asynchronously when processing is slow.
