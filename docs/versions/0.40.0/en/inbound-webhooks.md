# Receive webhooks

A receiver checks the webhooks your product receives from payment providers,
signing services and other applications. It verifies a Standard Webhooks
signature or a provider's own HMAC format on the exact body bytes, before the
body is bound, and enforces a timestamp tolerance. `WebhookReceiverOptions`
lives in `Tasselli.Webhooks.AspNetCore`, the schemes and `WebhookReceiverKeys`
in `Tasselli.Webhooks`. Nothing is registered unless the host adds a receiver;
a host that does not sees no change.

Terms: a **receiver** is a named configuration; a **receipt** is the record
that a message id of a receiver and partition was processed.

## Register a receiver

```csharp
builder.Services.AddTasselliWebhookReceiver("billing", receiver =>
{
    receiver.Scheme = WebhookScheme.Standard;
    receiver.Secrets = [builder.Configuration["Billing:WebhookSecret"]!];
});
builder.Services.AddTasselliWebhookReceipts<AppDbContext>();

app.MapPost("/hooks/billing", HandleBilling).RequireWebhookSignature("billing");
```

`AddTasselliWebhookReceiver(name, configure)` declares a receiver; the name is
1 to 64 of `a-z`, `0-9`, `.`, `_` and `-`, and a name declared twice throws.
`RequireWebhookSignature(name)` protects an endpoint or a group. A receiver
that is not declared, or a missing receipt store, fails when the endpoints are
first built, usually at the first request, not at host start. The handler runs only for a valid, fresh, first-seen message, reads
the verified bytes, and finds the message in `IWebhookReceiptFeature`
(receiver, partition, id and signed timestamp):

```csharp
static async Task<IResult> HandleBilling(HttpContext http, BillingEvent body)
{
    IWebhookReceiptFeature receipt = http.Features.Get<IWebhookReceiptFeature>()!;
    await billing.ApplyAsync(receipt.Partition, receipt.Id, body, http.RequestAborted);
    return Results.Ok();
}
```

If the handler keeps its own record of processed events, key it on the
partition and the id together, never on the id alone: the sender chooses the
id, so one tenant's sender could pick ids that suppress another tenant's
events in the host's table.

Receiving does not depend on outbound webhooks: `AddTasselliWebhooks` registers
no receiver service, and `AddTasselliWebhookReceiver` needs no event type.

## Options

| Option | Default | Range |
| --- | --- | --- |
| `Scheme` | `WebhookScheme.Standard` | `Standard` or `WebhookScheme.Hmac(...)` |
| `Secrets` | empty | 1 to 3 secrets, shared by every request, under the empty partition |
| `SecretsAsync` | null | Finds the keys and the partition of one request; null answers 401 |
| `Tolerance` | 5 minutes | 1 second to 1 hour, in both directions |
| `ReplayWindow` | 24 hours | At least twice `Tolerance` plus 1 minute, at most 30 days |
| `ProcessingLease` | 5 minutes | 30 seconds to 1 hour |
| `MaximumBodyBytes` | 256 KiB | 1 KiB to 4 MiB |

Set `Secrets` or `SecretsAsync`, not both. Start fails on any option outside
its range, on a secret that does not parse and on an HMAC format that
contradicts itself.

For `Standard`, a secret is a `whsec_` secret of 24 to 64 bytes, as in
[Sign and verify Standard Webhooks](/tasselli-dotnet/0.40.0/en/webhook-signing). For an HMAC scheme, a
secret is used as its UTF-8 bytes, the way providers with their own format
hand them out, and must be at least 24 bytes long. `SecretsAsync` returns the
key bytes directly, in a `WebhookReceiverKeys` with the partition the receipts
of the request are kept under, such as the tenant whose secrets they are:

```csharp
receiver.SecretsAsync = async (http, ct) =>
{
    string slug = (string)http.Request.RouteValues["tenant"]!;
    return await tenants.FindWebhookTenantAsync(slug, ct) is { } tenant
        ? new WebhookReceiverKeys(Partition: tenant.Id, tenant.WebhookKeys)
        : null;                                // unknown tenant: 401
};
```

The partition is not signed: the caller chooses the route, and the receipt is
keyed on whatever partition `SecretsAsync` returns.

- Return the canonical id the lookup found, such as the tenant's primary key,
  never the raw route value. A lookup that matches `ACME`, `acme` or `acme `
  to the same tenant (a case-insensitive collation does) would otherwise put
  one message under several partitions, and a captured request would run
  once per spelling.
- Give each partition its own key set. Keys shared by several partitions,
  such as one platform-wide provider secret, verify a message signed for one
  tenant on every tenant's route.
- The handler checks that the tenant the payload names is
  `receipt.Partition`, and refuses the message otherwise.

A partition holds 0 to 200 ASCII letters, digits, `.`, `_`, `:`, `/` or `-`;
the keys are 1 to 3 non-empty byte arrays. A partition outside its grammar is
answered as unknown keys: 401, without running the handler and without
logging an error. `WebhookReceiverKeys.ToString()` writes no key.

- `SecretsAsync` runs after the body is read and before the signature is
  checked. Find the tenant from the route, the host or a header, never from
  the unverified body.
- The keys from `SecretsAsync` are only checked to be non-empty: Tasselli
  cannot tell a weak key from a strong one. Use keys of at least 24 bytes,
  the Standard Webhooks minimum.

## Schemes

`WebhookScheme.Standard` reads `webhook-id`, `webhook-timestamp` and
`webhook-signature` and verifies them with `StandardWebhookSigner.Verify`. The
message id must be 1 to 256 printable ASCII characters. With it, and with
`HmacSignedContent.IdDotTimestampDotBody`, an id with a part after a dot that
[reads as a unix time](/tasselli-dotnet/0.40.0/en/webhook-signing#sign-a-message) is malformed.

`WebhookScheme.Hmac` describes a provider's own format. The settings are
copied when the scheme is built.

```csharp
receiver.Scheme = WebhookScheme.Hmac(hmac =>
{
    hmac.Layout = HmacLayout.Combined;        // "t=1797588000,v1=5257a8..."
    hmac.SignatureHeader = "Provider-Signature";
    hmac.Encoding = HmacEncoding.Hex;
    hmac.SignedContent = HmacSignedContent.TimestampDotBody;
});
```

| Setting | Values | Notes |
| --- | --- | --- |
| `Layout` | `Separate` (default), `Combined` | `Separate`: one signature in `SignatureHeader`; `Combined`: one header of `key=value` pairs |
| `SignatureHeader` | A header name | Required |
| `SignaturePrefix` | Text or null | `Separate` only, such as `sha256=`; a signature without it is malformed |
| `TimestampKey` | `t` | `Combined` only |
| `SignatureKey` | `v1` | `Combined` only; may repeat, and any one may match |
| `TimestampHeader` | A header name or null | `Separate` only; required when the timestamp is signed, refused otherwise |
| `IdHeader` | A header name or null | Required with `IdDotTimestampDotBody`, refused otherwise |
| `Encoding` | `Hex` (default), `Base64` | Hex is read in either case |
| `Algorithm` | `Sha256` (default), `Sha512` | SHA-1 is not offered |
| `SignedContent` | `Body` (default), `TimestampDotBody`, `IdDotTimestampDotBody` | The timestamp is signed as received |

The two common provider formats map like this:

| Provider format | Settings |
| --- | --- |
| A hex HMAC-SHA256 of the body behind `sha256=` in one header | `Separate`, `SignaturePrefix = "sha256="`, `Hex`, `Body` |
| A `t=...,v1=...` header signing the timestamp and the body | `Combined`, `Hex`, `TimestampDotBody` |
| An id, a timestamp and a signature header, all signed | `Separate`, `TimestampHeader`, `IdHeader`, `IdDotTimestampDotBody` |

- `Combined` reads at most 16 pairs; unknown keys are ignored, a pair without
  `=` or a repeated timestamp is malformed.
- A timestamp is plain digits, unix seconds: `+1`, `1e3` or an empty value is
  refused.
- The signature header is at most 8 KiB, and a message id 1 to 256 printable
  ASCII characters.
- A timestamp or an id that the format does not sign is refused at start: an
  unsigned timestamp proves nothing, and an unsigned id would let a captured
  request run again under a new id. A `Combined` format that signs the body
  only does not read its timestamp.

The MAC is computed once per key and every candidate signature is compared in
constant time before the timestamp is judged, as in `StandardWebhookSigner`: a
wrong signature is a forgery attempt from anyone, a valid signature outside the
tolerance is an authenticated replay.

## What a request goes through

`RequireWebhookSignature` runs before the endpoint binds its parameters, in
this order:

1. **Size.** A declared `Content-Length` over `MaximumBodyBytes` answers 413
   before anything is read.
2. **Body.** The body is read into memory, stopping at the limit plus one byte
   (413), and put back after the keys, so model binding and the handler read
   the same bytes. It is read before the keys, so an oversized body answers
   413 whether or not the partition exists.
3. **Keys.** `Secrets`, or `SecretsAsync`; null or a partition outside its
   grammar answers 401.
4. **Signature.** Any failure answers 401 `Webhooks.InvalidSignature` with no
   detail: missing or repeated headers, a malformed timestamp, a wrong
   signature, a wrong key, a stale timestamp and unknown keys all get the same
   status and body.
5. **Receipt key.** The receiver name, the partition and the message id. A
   scheme without an id uses the lowercase hex SHA-256 of the body.
6. **Receipt.** No receipt runs the handler under a new lease; a receipt whose
   lease or replay window ended is reclaimed and runs the handler; a live lease
   answers 409 `Webhooks.InProgress` with `Retry-After: 5`; a processed message
   answers 200 without the handler, because a 4xx would make the sender retry
   until its own maximum age.
7. **After the handler.** A 2xx marks the receipt processed until
   `ReplayWindow`; an exception or another status deletes it, so the sender's
   retry runs again. Both are conditioned on the lease token, so a request
   whose lease ended and was reclaimed by a retry changes nothing.

If the store throws, the request answers 503 and the handler does not run: a
message never runs unrecorded. If the store fails to complete or release the
receipt after the handler, the handler's answer is kept, the error is logged
and counted `store-failed`, and the receipt stays in processing until its lease
ends.

What an unauthenticated caller can learn: whether a receiver route exists (401
or 413 against 404). Unknown keys, a wrong key and a wrong signature get the
same status and body, so the answer tells nothing about secrets, partitions or
ids; the response time can still differ by the cost of the lookup and of the
MAC.

## Rate limiting

A tenant that holds its own secrets can sign any number of distinct ids, and
each processed id keeps a receipt row for `ReplayWindow`. Tasselli sets no
quota per partition. The ASP.NET Core rate limiter runs before the receiver,
when `IWebhookReceiptFeature` is not set yet, so:

- Limit unauthenticated floods with a route limiter partitioned by the client
  address. A limiter partitioned by the route value alone can be drained by
  anyone and would lock out the tenant's real sender.
- Cap each tenant's receipts with a limiter acquired in the handler,
  partitioned by `receipt.Partition`, that answers 429 when it is exhausted.
  A non-2xx answer deletes the receipt, so a refused message keeps no row and
  the sender retries later.

## Replay and deduplication

- With a signed timestamp, `Tolerance` bounds a replay in time and the receipt
  bounds it to one run within `ReplayWindow`, which is at least twice the
  tolerance plus 1 minute: the minute covers the sub-second rounding of the
  timestamp and clock skew between nodes.
- A scheme that signs no timestamp (`SignedContent = Body`) is protected only
  within `ReplayWindow`: a captured request sent again after the window runs
  again. Ask the provider for its longest retry age and set `ReplayWindow` to
  it plus a margin, and write handlers that check the state of the object
  instead of trusting the event.
- A scheme without an id deduplicates on the SHA-256 of the body. A retry
  carries the same body, so it is answered as a duplicate; two distinct events
  with identical bodies inside the window run once.
- Partitions keep tenants apart: the same id under two partitions runs twice,
  so one tenant cannot suppress another's message. This holds only when each
  tenant has one canonical partition and its own keys, as above. Static
  `Secrets` use the empty partition.

## Processing lease

`ProcessingLease` must be at least the request timeout of the endpoint (the
server's or a reverse proxy's, whichever is longer). A lease that ends while
the handler still runs lets a retry claim the receipt and run the handler a
second time; the late answer of the first request then changes nothing. A
sender that gets 409 retries later, as Standard Webhooks senders do.

## Receipt store

`AddTasselliWebhookReceipts<TContext>()` registers the EF store on the host's
`IDbContextFactory<TContext>` and a hosted purge. It does not use the tenant
router: receipts belong to the receiver, and a host that receives does not
have to register one. Map the table in that context and generate the
migration; Tasselli ships none:

```csharp
protected override void OnModelCreating(ModelBuilder modelBuilder) =>
    modelBuilder.ApplyTasselliWebhookReceipts();
```

- `webhook_receipts` has the key hash (the lowercase hex SHA-256 of receiver,
  partition and id, the primary key), the receiver, the partition, the id, the
  state, the lease token, the lease end, the creation time and the expiry, with
  an index on the expiry. The key hash keeps ids and partitions that differ
  only in case apart under any collation. `ApplyTasselliWebhooks` does not map
  it, so a host with outbound webhooks only gets no receipts table.
- The insert race is decided by the primary key; reclaim, complete and release
  are conditional statements keyed by the key hash and the lease token.
- The purge runs every hour and deletes, in pages of 1,000, processed receipts
  past their window and receipts in processing whose lease ended more than a
  day ago.
- `AddTasselliWebhookMemoryReceipts()` keeps receipts in memory on one
  instance, for tests and development; start fails outside the Development
  environment.
- Any other store implements `IWebhookReceiptStore`; register it before or
  instead of these.
- With row-level security on PostgreSQL, give the store a context type and a
  database role of its own: the purge deletes across every partition (see
  [the script](/tasselli-dotnet/0.40.0/en/outbound-webhooks#row-level-security-on-postgresql)).

## Signals, metrics and logs

**Signals,** through `ISecuritySignalWriter` when one is registered:

| Rule | Severity | When |
| --- | --- | --- |
| `tasselli.webhook.receiver.signature-invalid` | Low | A missing, malformed or wrong signature. Once per receiver and client network partition per hour |
| `tasselli.webhook.receiver.stale` | Low | A valid signature with a timestamp outside the tolerance: an authenticated replay. Once per receiver and hour |

Unknown keys from `SecretsAsync` raise no signal. The source limit tracks at
most 4,096 keys an hour on each node, and a new source past that raises
nothing; the stale rule is tracked apart, once per receiver, so a flood of
forged requests cannot silence it.

**Counter** on the `Tasselli.Webhooks` meter:
`tasselli.webhooks.receiver.requests{outcome}` with `processed`, `duplicate`,
`in-progress`, `invalid`, `stale`, `too-large`, `unknown-keys` and
`store-failed`. A handler that fails is not counted. Tags carry no receiver,
partition, id or address. Logs carry the receiver name and the outcome, never
a partition, an id, a key or a body.
