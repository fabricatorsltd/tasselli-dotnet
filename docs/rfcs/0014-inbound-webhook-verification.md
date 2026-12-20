# RFC 0014: Inbound webhook verification

- Status: Implemented
- Target version: 0.37.0
- Created: 2026-12-18
- Discussion: [#22](https://github.com/fabricatorsltd/tasselli-dotnet/discussions/22)
- Tracking issue: [#28](https://github.com/fabricatorsltd/tasselli-dotnet/issues/28)
- Supersedes: None
- Superseded by: None

## Summary

This RFC gives Tasselli hosts a standard way to receive webhooks. An
endpoint filter verifies a Standard Webhooks signature or a configured
HMAC scheme before the body is bound, enforces a timestamp tolerance, and
runs the handler once per message: a duplicate of a processed message
gets `200` without running it again. A receipt store keeps the ids,
partitioned by tenant when the secrets are per tenant.

It depends on [RFC 0012](0012-webhook-signing-and-guarded-http.md) for
`StandardWebhookSigner.Verify`. It is independent of
[RFC 0013](0013-outbound-webhooks.md), and opt-in: a host that does not
register a receiver sees no change.

## Motivation

Applications receive webhooks from payment providers, signing services
and other applications, Tasselli-based or not. Each one writes the same
checks by hand, and the mistakes are common and quiet:

- a signature compared with `==` instead of in constant time;
- no timestamp tolerance, so a captured request replays forever;
- the body bound to a model before verification, or verified after a
  reformatting that changed its bytes;
- a duplicate answered with 4xx, so the sender retries until its own
  maximum age;
- a duplicate processed twice because the id was recorded before the
  work committed, or not at all.

Nothing in Tasselli verifies an inbound signature today; the only
Standard Webhooks code signs detection alerts
(`src/Tasselli.Detection.AspNetCore/WebhookSigning.cs`), and RFC 0012
makes it public with a verifier.

## Guide-level explanation

```csharp
builder.Services.AddTasselliWebhookReceiver("billing", receiver =>
{
    receiver.Scheme = WebhookScheme.Standard;
    receiver.Secrets = [builder.Configuration["Billing:WebhookSecret"]!];
});
builder.Services.AddTasselliWebhookReceipts<AppDbContext>();

app.MapPost("/hooks/billing", HandleBilling).RequireWebhookSignature("billing");
```

A provider with its own HMAC format:

```csharp
receiver.Scheme = WebhookScheme.Hmac(hmac =>
{
    hmac.Layout = HmacLayout.Combined;        // "t=1797588000,v1=5257a8..."
    hmac.SignatureHeader = "Provider-Signature";
    hmac.Encoding = HmacEncoding.Hex;
    hmac.SignedContent = HmacSignedContent.TimestampDotBody;
});
```

Per-tenant secrets, one endpoint per tenant:

```csharp
receiver.SecretsAsync = async (http, ct) =>
{
    string slug = (string)http.Request.RouteValues["tenant"]!;
    return await tenants.FindWebhookTenantAsync(slug, ct) is { } tenant
        ? new WebhookReceiverKeys(Partition: tenant.Id, tenant.WebhookKeys)
        : null;                                // unknown tenant: 401
};
```

The handler runs only for a valid, fresh, first-seen message, and reads
the verified bytes. Terms: a **receiver** is a named configuration; a
**receipt** is the record that a message id of a receiver and partition
was processed.

## Reference-level explanation

Line references are to `main` at `37a0a967`. Where the implementation
differs, this section is updated and
[Implementation notes](#implementation-notes) gives the reason.

### Decisions

1. Verification runs before model binding, on the exact bytes the handler
   then reads.
2. A processed id answers `200` without running the handler.
3. A receipt is recorded as processed only after the handler answered
   2xx; a failure removes it so the sender's retry runs again.
4. Receipts are keyed by receiver, partition and id, so tenants that
   share an endpoint pattern cannot collide or suppress each other.
5. Failures answer `401` with no detail.
6. Mixed-version fleets are out of scope.

### Packages

- `Tasselli.Webhooks`: the schemes, `WebhookReceiverKeys`, the receipt
  store contract and the verifier core.
- `Tasselli.Webhooks.AspNetCore`: `WebhookReceiverOptions`,
  `AddTasselliWebhookReceiver` and `RequireWebhookSignature`.
- `Tasselli.Webhooks.EntityFrameworkCore`: the EF receipt store.

These are the packages RFC 0013 proposes; if this RFC ships first, it
creates them with its own types only.

### Options and schemes

```csharp
public sealed class WebhookReceiverOptions
{
    public WebhookScheme Scheme { get; set; } = WebhookScheme.Standard;
    public ImmutableArray<string> Secrets { get; set; } = [];                // 1 to 3; or SecretsAsync
    public Func<HttpContext, CancellationToken, ValueTask<WebhookReceiverKeys?>>? SecretsAsync { get; set; }
    public TimeSpan Tolerance { get; set; } = TimeSpan.FromMinutes(5);      // 1 s to 1 h
    public TimeSpan ReplayWindow { get; set; } = TimeSpan.FromHours(24);    // at least 2 * Tolerance, at most 30 d
    public TimeSpan ProcessingLease { get; set; } = TimeSpan.FromMinutes(5); // 30 s to 1 h
    public int MaximumBodyBytes { get; set; } = 262_144;                    // 1 KiB to 4 MiB
}

/// <summary>Partition: 0 to 200 ASCII letters, digits, '.', '_', ':', '/' or '-'; Keys: 1 to 3.</summary>
public sealed record WebhookReceiverKeys(string Partition, IReadOnlyList<byte[]> Keys)
{
    public override string ToString() => "[webhook receiver keys]";
}

public sealed class WebhookScheme
{
    public static WebhookScheme Standard { get; }
    public static WebhookScheme Hmac(Action<HmacWebhookScheme> configure);
}

public sealed class HmacWebhookScheme
{
    public HmacLayout Layout { get; set; }                    // Separate or Combined
    public string SignatureHeader { get; set; } = "";
    public string? SignaturePrefix { get; set; }              // Separate: for example "sha256="
    public string TimestampKey { get; set; } = "t";           // Combined
    public string SignatureKey { get; set; } = "v1";          // Combined; may repeat
    public string? TimestampHeader { get; set; }              // Separate
    public string? IdHeader { get; set; }
    public HmacEncoding Encoding { get; set; }                // Hex or Base64
    public HmacAlgorithm Algorithm { get; set; }              // Sha256 or Sha512; SHA-1 is not offered
    public HmacSignedContent SignedContent { get; set; }      // Body, TimestampDotBody, IdDotTimestampDotBody
}
```

- Static `Secrets` use the empty partition. `SecretsAsync` runs after
  the body is read and before the signature is checked, so it resolves
  the partition from the route, host or headers, never the unverified
  body; returning null answers 401.
- The partition is not signed. `SecretsAsync` returns the canonical id
  its lookup found, never the raw route value, and one key set per
  partition; the handler checks the payload's tenant against
  `IWebhookReceiptFeature.Partition`.
- `Separate` reads one signature from `SignatureHeader` after
  `SignaturePrefix`, and the timestamp from `TimestampHeader`.
- `Combined` reads one header of comma-separated `key=value` pairs: the
  timestamp under `TimestampKey` and one or more signatures under
  `SignatureKey`, any of which may match. Unknown keys are ignored; at
  most 16 pairs.
- Timestamps parse with `NumberStyles.None`, as in RFC 0012.
- Options are validated at start: a `TimestampDotBody` or
  `IdDotTimestampDotBody` scheme needs a timestamp source; an
  `IdDotTimestampDotBody` scheme needs `IdHeader`. `IdHeader` is refused
  with any other signed content, and `TimestampHeader` is refused with
  `Body`: an id or timestamp outside the signed content would let a
  captured request run again under a fresh value.

### The filter

`RequireWebhookSignature(name)` on an endpoint, in order:

1. **Size.** A declared `Content-Length` over `MaximumBodyBytes` answers
   413 before reading.
2. **Body and keys.** The body is buffered, stopping at the limit plus
   one byte (413). Then `Secrets`, or `SecretsAsync`; null or a partition
   outside its grammar answers 401. The request body is then replaced
   with the buffer, so model binding reads the same bytes.
3. **Verify.** `Standard` through `StandardWebhookSigner.Verify`; `Hmac`
   by computing the MAC once per key and comparing each candidate
   signature with `CryptographicOperations.FixedTimeEquals`. As in RFC
   0012, the MAC is checked before the timestamp: no match is
   `NoMatch`, a match outside the tolerance is `OutsideTolerance`. Any
   failure answers `401 Webhooks.InvalidSignature` with no detail.
4. **Receipt key.** (receiver name, partition, id). The id is the message
   id header for `Standard` and for `IdDotTimestampDotBody` schemes, the
   only ones that sign it. Otherwise it is the SHA-256 of the body: a timestamped scheme signs each
   retry differently, so the signature cannot serve, and the cost is that
   two distinct events with identical bodies inside the window run once.
   The guide names this for such providers.
5. **Receipt.** Through `IWebhookReceiptStore`:
   - no row: insert `Processing` with a new lease token and
     `LeaseExpires = now + ProcessingLease`; run the handler;
   - `Processing` with an expired lease: reclaim it with a conditional
     update that sets a new token and expiry; run the handler;
   - `Processing` with a live lease: `409` with `Retry-After: 5`, no
     handler;
   - `Processed`: `200`, no handler. A 4xx would make the sender retry
     until its own maximum age.
6. **After the handler.** On 2xx, mark the row `Processed` with
   `Expires = now + ReplayWindow`; on an exception or a non-2xx, delete
   it. Both are conditioned on the lease token, so a request whose lease
   expired and was reclaimed by a retry changes nothing.
7. **Feature.** The handler gets `IWebhookReceiptFeature` (receiver,
   partition, id, timestamp).

`ProcessingLease` must be at least the server's request timeout for the
endpoint; the guide says so, since a lease that ends while the handler
still runs lets a retry run it twice.

**Replay.** With a timestamp, the tolerance bounds a replay in time and
the receipt bounds it to one run within the window; `ReplayWindow` must
be at least twice the tolerance plus 1 minute. A body-only scheme signs no timestamp, so the
window is the whole protection: a captured request replayed after
`ReplayWindow` runs again. The guide says so and recommends handlers that
check state rather than trust the event.

**Store failure.** If the store throws, the filter answers 503 and does
not run the handler: never run unrecorded.

### Receipt store

```csharp
public interface IWebhookReceiptStore
{
    Task<WebhookReceiptClaim> ClaimAsync(WebhookReceiptKey key, TimeSpan lease, CancellationToken ct);
    Task CompleteAsync(WebhookReceiptKey key, Guid leaseToken, DateTimeOffset expires, CancellationToken ct);
    Task ReleaseAsync(WebhookReceiptKey key, Guid leaseToken, CancellationToken ct);
}
```

- `AddTasselliWebhookReceipts<TContext>()` registers the EF store on an
  `IDbContextFactory<TContext>`. It does not use the tenant router:
  receipts belong to the receiver, and a host that receives does not have
  to register a router. The package still references
  `Tasselli.Tenancy.EntityFrameworkCore` for RFC 0013's dispatcher.
- Table `webhook_receipts`: receiver (at most 64 characters, the
  registration grammar `[a-z0-9._-]`), partition (at most 200), receipt
  id (at most 256), state, lease token, lease expiry, created, expiry.
  The primary key is the lowercase hex SHA-256 of the length-prefixed
  receiver, partition and id, so a case-insensitive SQL Server collation
  cannot merge two ids that differ only in case; an index on the expiry.
  No filtered index, no hand-written SQL.
- The insert race is decided by the primary key, as in
  `EfOneTimeIntentStore`
  (`src/Tasselli.Authentication.EntityFrameworkCore/EfOneTimeIntentStore.cs:54`);
  reclaim, complete and release are conditional `ExecuteUpdate` and
  `ExecuteDelete` statements keyed by the hash and the token. A claim
  also reclaims a `Processed` row past its expiry, so a replay after the
  window runs again before the purge.
- A `Processing` row expires a day after its lease ends; a hosted purge
  deletes rows past their expiry, every hour, in pages of 1,000.
- An in-memory store exists for tests; the start refuses it outside the
  Development environment.
- The store gets a row in `docs/engineering/persistence-rules.md`.

### Signals and metrics

| Rule | Severity | When |
| --- | --- | --- |
| `tasselli.webhook.receiver.signature-invalid` | Low | `NoMatch`, `Malformed` or a missing or repeated header. Once per receiver and client IP partition per hour |
| `tasselli.webhook.receiver.stale` | Low | `OutsideTolerance`: a valid signature with an old timestamp, an authenticated replay. Once per receiver and hour |

Counter `tasselli.webhooks.receiver.requests{outcome}`: `processed`,
`duplicate`, `in-progress`, `invalid`, `stale`, `too-large`,
`unknown-keys`, `store-failed`. Tags carry no receiver partition, id or
address. Logs carry the receiver name and outcome.

### Idempotency-Key on API routes

Requirement recorded here: server-side support for the `Idempotency-Key`
request header on ordinary write routes, as an endpoint filter plus an EF
store, keyed by tenant scope, client (the authenticated subject or API
key) and operation (the route name), that records the response of the
first request and replays it for a repeat within a configurable window,
refusing a repeat whose body hash differs.

Decision: a separate RFC. A receipt here records only "processed". That
filter must store and replay status, headers and body, which raises its
own questions (what may be replayed to whom, size limits, responses that
carry secrets, RFC 0001 confirmations on the same route), and it applies
to every write route, not to webhooks. It can reuse this store's claim,
lease and table conventions.

### Migration notes

New types and one table; a host that adopts the receipt store generates a
migration. No existing package changes.

### Test plan

- Valid `Standard`; `Separate` HMAC with and without a prefix, hex and
  base64, SHA-256 and SHA-512; `Combined` with one and with two `v1`
  entries, the match on the second; each signed content variant.
- Each failure: missing headers, malformed timestamp (`+1`, `1e3`, empty),
  wrong signature, wrong key, a stale timestamp with a valid signature
  (signal `stale`) and with a wrong one (signal `signature-invalid`),
  each answering 401 with the same body.
- Size: a declared length over the limit refused before reading; a
  chunked body stopped at the limit plus one; model binding reads the
  verified bytes.
- Receipts:
  - first request runs the handler and records `Processed`;
  - a duplicate after success answers 200 without the handler;
  - a handler exception and a 500 delete the row, and the retry runs;
  - a concurrent duplicate answers 409;
  - an expired `Processing` row is reclaimed, and the original request's
    late complete changes nothing;
  - two partitions with the same id both run; static secrets use the
    empty partition;
  - a body-only scheme without an id header deduplicates on the body
    hash, and a replay after the window runs again;
  - the store throwing answers 503 without the handler;
  - the purge removes expired rows only.
- `SecretsAsync` returning null answers 401; a partition outside the
  grammar answers the same 401 without an error log; an oversized chunked
  body answers 413 for a known and an unknown partition alike.
- Options refused at start: missing timestamp source, window under twice
  the tolerance plus 1 minute, a static HMAC secret under 24 bytes,
  in-memory store outside Development.
- Opt-in: without a receiver, no filter and no table.

### Delivery plan

Each slice carries its guide changes, the Italian copies and its
`CHANGELOG.md` entry ending with "(RFC 0014)". RFC 0012 ships first.

1. **Verifier core.** Options, schemes and their parsing in
   `Tasselli.Webhooks`; the guide's receiving page with the scheme table.
2. **Filter and store.** `RequireWebhookSignature`, the EF receipt store,
   the purge, signals and the counter; the guide's replay and lease
   sections; a row in `docs/engineering/persistence-rules.md`.

## Implementation notes

The implementation follows the RFC. These are the places where it differs or
adds to it; the sections above are updated to match.

- **Signed ids and timestamps only.** `IdHeader` is accepted only with
  `IdDotTimestampDotBody`, and `TimestampHeader` is refused with `Body`. An
  unsigned id would let a captured request run again within the tolerance,
  or forever for a body-only scheme, by changing the id; an unsigned
  timestamp proves nothing. Providers that send an unsigned id deduplicate
  on the body hash, so a provider whose retry bodies differ gets no
  deduplication across retries.
- **Options package.** `WebhookReceiverOptions` is in
  `Tasselli.Webhooks.AspNetCore`, since `SecretsAsync` takes an
  `HttpContext`. `WebhookScheme` is a sealed class.
- **Keys.** HMAC secrets are used as their UTF-8 bytes; `Standard` secrets
  parse as `whsec_` values. Static HMAC secrets must be at least 24 UTF-8
  bytes, the Standard Webhooks minimum, so a placeholder fails the start.
  Keys from `SecretsAsync` are only checked for being non-empty; the guide
  recommends at least 24 bytes. Static keys are parsed once per options
  instance.
- **Grammar.** The partition is 0 to 200 characters, since static secrets
  use the empty partition. A partition outside the grammar is answered as
  unknown keys (401, counted `unknown-keys`), not 500: a caller can reach
  one through a loose lookup, such as `/hooks/acme%20` under a collation
  that ignores trailing spaces, and must not fill the logs with
  exceptions. Ids are 1 to 256 printable ASCII characters,
  for `Standard` too.
- **Order.** The body is read before the keys are resolved, so an
  oversized body answers 413 for a known and an unknown partition alike
  and the status does not tell whether a partition exists. An unknown
  tenant costs a body read up to the limit.
- **Partition.** The partition is not signed. The guide requires the
  canonical id from the lookup, one key set per partition and a handler
  that checks the payload's tenant against the partition; otherwise case
  variants of a route split one message across partitions, and shared
  keys let a message signed for one tenant run under another.
- **Replay window.** At least twice the tolerance plus 1 minute: the
  verifier rounds now down to whole seconds while the receipt expires at
  tick precision, so exactly twice the tolerance left a gap of up to a
  second, more with clock skew between nodes.
- **Store failures.** A failed complete or release keeps the handler's
  answer, is logged and counted `store-failed`, and leaves the row
  `Processing` until its lease ends.
- **Signals.** The hourly limit tracks at most 4,096 source keys; a new
  key past that is not tracked and raises no signal, so tracked keys keep
  their limits. The stale keys, one per declared receiver, are tracked
  apart, so a flood of forged requests cannot silence the stale rule.
  Unknown keys raise no signal.
- **Rate limiting.** Tasselli sets no receipt quota per partition. The
  guide recommends a route limiter by client address and a per-partition
  limiter in the handler that answers 429, since a non-2xx deletes the
  receipt; host-side idempotency keys on the partition and the id
  together.
- **Registration.** `AddTasselliWebhookMemoryReceipts()` registers the
  in-memory store, refused outside Development at start.
  `ApplyTasselliWebhookReceipts()` maps the table; `ApplyTasselliWebhooks()`
  does not. A missing receiver or store fails when the endpoints are first
  built, usually at the first request, not at host start.
- **Responses.** A processed duplicate answers 200 with an empty body; a
  live lease answers 409 `Webhooks.InProgress` with `Retry-After: 5`.

## Security considerations

| Threat | Scenario | Control |
| --- | --- | --- |
| Forgery | An attacker posts a fake event | MAC checked before binding, constant-time compare, 401 with no detail, Low signal |
| Replay | A captured valid request is sent again | Tolerance plus one run per id within the window; body-only schemes bounded by the window only, documented |
| Cross-tenant suppression | Tenant A's id blocks tenant B's message with the same id | Receipt key includes the partition from `SecretsAsync`; the host's own dedupe keys on partition and id |
| Partition confusion | A case variant of the route, or a message signed with shared keys, lands in another partition | The canonical id from the lookup, one key set per partition, the handler checks the payload's tenant; a partition outside the grammar answers 401 |
| Duplicate amplification | A 4xx on a duplicate makes the sender retry forever | A processed id answers 200 |
| Double run | A retry arrives while the first request still runs, or after its lease ended | 409 on a live lease; lease at least the request timeout; complete and release conditioned on the token |
| Body confusion | The handler reads bytes other than those verified | Buffered body, rewound for binding |
| Resource exhaustion | Large or slow bodies | 413 on declared and actual size; the server's request limits apply |
| Signature downgrade | A provider scheme with SHA-1 | Not offered |
| Fail open | The store is down | 503, handler not run |

What an unauthenticated caller can learn: whether a receiver route exists
(401 or 413 against 404). The status and body are the same for unknown
keys, a wrong key and a wrong signature, and an oversized body answers 413
before the keys are resolved, so they tell nothing about secrets,
partitions or ids; the response time can still differ by the lookup and
MAC cost.

## Drawbacks

- One table and a purge for hosts that adopt the store.
- Body-only HMAC schemes cannot be made replay-safe beyond the window.
- Deduplication by body hash can merge two identical events of a
  provider that sends no id.
- A 409 for in-progress duplicates relies on the sender retrying, which
  Standard Webhooks senders do.

## Rationale and alternatives

- **Record the id before the handler and keep it on failure.** A failed
  message would never run again.
- **Answer 409 or 4xx to a processed duplicate.** Senders retry it until
  their maximum age.
- **A cache-backed store.** `Tasselli.Caching.FusionCache` could hold
  receipts, but an eviction reopens replay; the EF store gives the
  guarantee the filter promises. A cache store can come later for hosts
  that accept that.
- **Do nothing.** Every host writes these checks by hand.

## Prior art

- [Standard Webhooks](https://www.standardwebhooks.com): verification,
  tolerance and idempotency advice.
- The two common provider formats: a hex HMAC of the body behind a
  `sha256=` prefix in one header, and a combined `t=...,v1=...` header
  signing the timestamp and body. The HMAC scheme options cover both.

## Unresolved questions

None. The questions raised while the RFC was Proposed were settled at
acceptance:

1. **In-progress duplicates:** `409` with `Retry-After`, not 503.
2. **Default replay window:** 24 hours. The guide asks for the sender's
   maximum retry age plus a margin for body-only providers.
3. **Body-hash deduplication:** on for schemes without an id, with the
   trade-off documented.

## Future possibilities

- Server-side `Idempotency-Key` on API routes, as its own RFC.
- Asymmetric verification (`v1a`) once RFC 0012 has it.
- A cache-backed receipt store.
