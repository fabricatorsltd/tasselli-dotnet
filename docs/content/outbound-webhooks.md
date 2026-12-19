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
routes). It depends on the [signer](webhook-signing.md) and the [guarded
client](guarded-http.md). A host that does not register it sees no change: no
service, no hosted service, no table and no route.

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
`AddTasselliSingleTenantDatabase`), an `ISecretProtector` and an
`IBinarySecretProtector`; start fails without them. You generate your own
migrations: Tasselli maps six tables (`webhook_subscriptions`,
`webhook_secrets`, `webhook_messages`, `webhook_message_subjects`,
`webhook_deliveries` and `webhook_attempts`) and ships none.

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
scope returns `Duplicate` with the stored id. `PrepareAsync` checks the shape
and reads nothing from the database; a shape error throws `ArgumentException`,
and a context that is not the database of the scope throws a
`WebhookException` with `Webhooks.WrongStore`. Source keys under `tasselli:`
belong to Tasselli. `IWebhookPublisher.PublishAndSaveAsync` saves in a context
of its own, for a caller with no business transaction.

The payload is sealed in the database under the scope, the database and the
message id, so a payload copied to another row does not open. Set
`SubjectKeys` (account keys, at most 8) whenever `data` names a person: the
subject erasure finds messages by them.

## Delivery

One dispatcher per host passes every database of the router. A pass fans out
the new messages, sends the due deliveries and, every five minutes, runs the
maintenance.

- **Fan-out.** Publishing writes one message row and reads no subscription.
  The dispatcher claims the message with a lease, inserts one delivery for each
  enabled subscription of the scope that was created before the message and
  selects its type, and marks it fanned out in the same transaction. A
  message with no match is kept until retention, so recovery can reach it.
- **Sending.** Every delivery goes through the [guarded
  client](guarded-http.md) built from your options: no proxy, no redirects,
  every connect checked. The request carries `webhook-id`, `webhook-timestamp`,
  `webhook-signature` (one signature per live secret) and
  `user-agent: Tasselli-Webhooks`. A lease lasts `Timeout` plus 30 seconds and
  is renewed right before the POST.
- **Fairness.** One batch per database per pass, at most `PerScopeInFlight` (4)
  deliveries of a scope and `PerSubscriptionInFlight` (2) of a subscription in
  flight, and the rows are taken round-robin across scopes, so a tenant with a
  thousand due rows never holds every sending slot.

### Retries

| Class | Outcome | Next |
| --- | --- | --- |
| `Delivered` | 2xx | Done |
| `Gone` | 410 | Retried; three in a row over at least an hour disable the subscription |
| `Status` | Any other status, redirects included | Retried |
| `Timeout` | No answer within `Timeout` | Retried |
| `Unreachable` | A refused address, a DNS, connect or TLS failure | Retried |

Every non-2xx is retried until the delivery is older than `MaximumAge` (72
hours by default), then it ends `Failed` with `Expired`. The delay after
attempt `n` is `uniform(ceiling / 2, ceiling)` with `ceiling = min(MaximumBackoff,
FirstBackoff * 2^(n-1))`; a `Retry-After` answer replaces it, within
`FirstBackoff` and one hour. A failed attempt pauses the subscription until
its next attempt, in the database, so a dead endpoint with a thousand queued
messages costs a few attempts per pause window and every node honors it. An
`Unreachable` attempt stores no duration, and no response body is stored
unless `StoreResponseExcerpt` is on (256 bytes, sealed).

Unlike the detection sink, a 4xx is retried too: a tenant's endpoint answers
401 while it rotates its secret and 404 during a deploy, and failing those at
once loses events the tenant cannot get back.

### Maintenance and retention

Every `MaintenanceInterval` per database: a subscription failing for
`DisableAfter` with at least ten failed attempts is disabled with `Failing`,
and one with a complete 410 streak with `Gone`; the pending deliveries of a
disabled subscription end `Disabled`; deliveries past their age end `Expired`
even when their subscription is paused; expired secrets are deleted; and
messages older than `Retention` (14 days) are deleted with their subjects,
deliveries and attempts, unless the message is not fanned out yet or a
delivery still waits. `IWebhookSubscriptionObserver` is told once when a
subscription has been failing for `WarnAfter` and once when it is disabled;
the observer runs after the change committed, with a 10 second budget, and a
failure is logged, not retried.

## Tenancy and erasure

All rows of a scope live in the database the router names for it, and the
dispatcher opens contexts only through `router.OpenAsync`. Fan-out reads the
subscriptions of the message's scope, so an event of one tenant never reaches
another tenant's endpoint.

The subject erasure has a participant named `tasselli.webhooks` in the
notification stage. In every database of the router it deletes the messages
whose subject rows name the account key, with their deliveries and attempts,
delivered or not, and replaces the author fields of subscriptions that name
the subject. A message published without `SubjectKeys` cannot be found by
subject; its bound is `Retention`.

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
  addresses must all pass the rule, and your `AllowedDestinations` callback.
  Every failure, DNS included, is the same `Webhooks.InvalidUrl` with no
  detail. The check is a courtesy: the binding one runs at every connect.
- **Limits.** 20 subscriptions per scope (`MaximumSubscriptionsPerScope`, up to
  100), 100 types per subscription and 3 live secrets: `Webhooks.LimitReached`.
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
  (`Failing`, `Gone`). Enabling clears the failure state and the pause.
- **URL change.** In one transaction the URL changes, `UrlChangedAt` moves, the
  version goes up and the subscription's pending and leased deliveries end
  `Failed` with `UrlChanged`. A delivery claimed before the change and renewed
  after it ends the same way without a POST, and a POST already on the wire
  reaches the old URL, the one it was addressed to. Changing only the types or
  the description leaves `UrlChangedAt` alone.
- **Delete** removes the subscription with its secrets, deliveries and
  attempts. `PurgeScopeAsync(scope)` deletes every row of a scope: call it from
  the host's tenant removal procedure.

### Test, log, redelivery and recovery

`SendTestAsync` queues a message of the reserved type `tasselli.webhook.ping`
and returns the delivery id; it works on a disabled subscription, is attempted
once whatever the pause, never touches the failure state and is refused with
`Webhooks.TestPending` while another one waits. Nothing waits on the tenant's
endpoint: read the result from the log.

`ListDeliveriesAsync` pages the log newest first (state, end reason, type,
message id, attempts, next due, last class and status code) and
`GetDeliveryAsync` adds the attempts: number, time, class, status and
duration.

`RedeliverAsync` sends a `Delivered` or `Failed` delivery again with the same
`webhook-id`, due now, with a new age. It is refused with
`Webhooks.NotRedeliverable` for a pending or leased delivery, a test message, a
message past retention, a disabled subscription, or a message created before
the subscription's last URL change.

`RecoverAsync(subscriptionId, since)` takes the scope's messages created at or
after `since`, the subscription's creation and its last URL change, within
retention, that the subscription selects. It creates the delivery a message
never got, sends a `Failed` one again, whatever its reason, and leaves
`Delivered`, `Pending` and `Leased` ones. It handles at most 10,000 messages a
call and says whether more remain; call it again. It works on an enabled
subscription only.

A tenant that fixed a broken endpoint by moving to a new URL needs the work that
failed at the old one: `RecoverAsync(..., acrossUrlChange: true)` drops the
last-URL-change bound and also sends again the deliveries that ended
`UrlChanged`. Plain redelivery and recovery never reach a message older than the
last URL change, so a stolen manager session that changes the URL cannot pull
the history to a new endpoint without passing whatever you put on the `Changes`
group of the routes (see [the routes](#routes)).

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
