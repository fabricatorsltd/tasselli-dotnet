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
