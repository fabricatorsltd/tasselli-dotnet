# RFC 0015: Webhook delivery control

- Status: Implemented
- Target version: 0.38.0
- Created: 2026-12-21
- Discussion: [#41](https://github.com/fabricatorsltd/tasselli-dotnet/discussions/41)
- Tracking issue: [#42](https://github.com/fabricatorsltd/tasselli-dotnet/issues/42)
- Supersedes: None
- Superseded by: None

## Summary

This RFC gives a host four opt-in controls over the outbound webhooks of
[RFC 0013](0013-outbound-webhooks.md): a gate asked before every attempt,
one request in place of many for types that only signal "something changed",
verification of an endpoint before it receives events, and
disabling a subscription at once on answers the host treats as final. A host
that uses none of them sees no change except one nullable column, and at most
one index, in its next migration.

## Motivation

- **Authorization is checked too early.** Fan-out decides who gets a message.
  An attempt can run up to `MaximumAge` later, after the tenant was suspended
  or the integration revoked. The only hook on the way out,
  `WebhookOptions.AllowedDestinations`, judges a URL: a refusal is
  `Unreachable`, is retried for 72 hours and counts against the endpoint.
- **Signals pile up.** A type such as `feed.changed` tells the receiver to
  read a feed. A receiver that was down for a night needs one such message,
  not a thousand.
- **Nobody proves the endpoint wants the events.** The URL check of RFC 0013
  proves that an address is public, not that its owner speaks the protocol or
  agreed. A mistyped URL sends one tenant's data to a stranger who answers 200.
- **Some hosts know that a status is final.** RFC 0013 retries every non-2xx,
  because a deploy or a rotation answers 404 or 401 for a while. A host whose
  contract says that a redirect or a 403 means "stop" has no way to act on it.

## Guide-level explanation

### Ask the host before every attempt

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

`Skip` ends this delivery and leaves the subscription alone. `Disable` also
disables the subscription. When the directory cannot be read, throw: nothing
is sent and the delivery is tried again later. The gate runs in the process
that dispatches.

### Collapse signals

```csharp
webhooks.Type("feed.changed", type => type
    .Describe("New entries are in the feed.")
    .CollapsePending());
```

When the receiver answers 2xx to a `feed.changed` it had not been sent before,
the other deliveries of that type that were already waiting for the same
subscription are done too: the receiver was told after all of them happened. A
night of downtime ends with a few requests, not a thousand. Use it only when
the receiver needs to know that something happened, not what: the other
payloads are never sent.

### Verify endpoints

```csharp
builder.Services.AddTasselliWebhooks(types, options => options.VerifyEndpoints = true);
```

1. The tenant creates a subscription. It is `Unverified` and receives nothing.
2. They install the signing secret at their endpoint, then press "Verify".
3. Tasselli sends one signed `tasselli.webhook.challenge` message:

   ```json
   {"type":"tasselli.webhook.challenge","timestamp":"2026-12-21T10:00:00.000Z","data":{"challenge":"4q0..."}}
   ```

4. The endpoint checks the signature and answers `200` with
   `{"challenge":"4q0..."}`. The subscription becomes `Enabled`.

A new URL needs a new verification.

### Stop on final answers

```csharp
options.DisableOnStatus = status =>
    status is >= 300 and < 400
    || status is >= 400 and < 500 and not (408 or 410 or 425 or 429);
```

The first such answer disables the subscription with the reason `Rejected`,
and the host's observer is told. After fixing the endpoint the tenant enables
the subscription and recovers what it missed, as in RFC 0013.

## Reference-level explanation

Implemented except for the Kit slice. File references are to the source after
RFC 0013. Mixed version fleets are out of scope, as there. `IWebhookSecretResealer` and
`WebhookStoreOptions.Dispatch`, named below, are additions to RFC 0013 that are
not released yet.

### Decisions

1. **Opt-in, one by one.** No control depends on another.
2. **Fail closed.** A gate that fails, an unverified endpoint and an answer
   that does not echo the challenge send no event.
3. **No new member on an interface a host may implement.** New operations get
   interfaces of their own, as `IWebhookSecretResealer` did.
4. **Everything leaves through the dispatcher.** A challenge is a queued
   delivery, never a request made by the management process, which may have no
   network path to tenants (`WebhookStoreOptions.Dispatch = false`).
5. **An unverified subscription is not `Enabled`.** Every existing
   `State == Enabled` condition (fan-out, claim, send, redelivery, recovery)
   then refuses it with no change.

### Public surface

```csharp
// Tasselli.Webhooks
public interface IWebhookDeliveryGate
{
    ValueTask<WebhookGateDecision> CheckAsync(WebhookDeliveryCheck check, CancellationToken cancellationToken);
}

public sealed record WebhookDeliveryCheck(
    string Scope, Guid SubscriptionId, string MessageId, string Type, DateTimeOffset MessageCreatedAt);

// Zero is not a decision: a default value is refused like a failure.
public enum WebhookGateDecision { Send = 1, Skip = 2, Disable = 3 }

public static class WebhookKeys { public const string ChallengeType = "tasselli.webhook.challenge"; }

public interface IWebhookVerification
{
    /// <summary>Queues a challenge and returns its delivery id.</summary>
    Task<Guid> SendChallengeAsync(string scope, Guid id, CancellationToken cancellationToken);
}

public sealed class WebhookTypeBuilder { public WebhookTypeBuilder CollapsePending(); }

public sealed class WebhookOptions
{
    public bool VerifyEndpoints { get; set; }                 // false
    public Func<int, bool>? DisableOnStatus { get; set; }     // null
}

public sealed record WebhookSubscription { public DateTimeOffset? VerifiedAt { get; init; } }
```

New values at the end of existing enums:

| Enum | Value | Wire and metric name |
| --- | --- | --- |
| `WebhookSubscriptionState` | `Unverified = 2` | `unverified` |
| `WebhookDisableReason` | `Host = 3` | `host` |
| `WebhookDisableReason` | `Rejected = 4` | `rejected` |
| `WebhookDeliveryEndReason` | `Refused = 5` | `refused` |
| `WebhookDeliveryEndReason` | `Unconfirmed = 6` | `unconfirmed` |
| `WebhookDeliveryEndReason` | `Collapsed = 7` | `collapsed` |

`WebhookTelemetry.Name` maps every unknown value to its last case today; it
gets one case per value, with a test that covers each enum.

The collapse flag lives in the internal type registry. `WebhookTypeInfo`, a
public positional record, and the type catalog do not change.

| Setting | Read by |
| --- | --- |
| Gate, `DisableOnStatus`, `CollapsePending()` | The process that dispatches |
| `VerifyEndpoints` | The process that manages subscriptions and maps the routes |

The dispatcher confirms a challenge whatever its own `VerifyEndpoints` says.

### Delivery gate

- The gate is an optional singleton, found like `IWebhookTypeAccess`
  (`WebhookPorts`). A host that reads a database in it uses a context factory.
- `ProcessAsync` (`WebhookWorker.cs`) asks it once per attempt, tests and
  challenges included, after the state, age, URL and payload checks and right
  before the lease renewal that counts the attempt. Only the renewal stands
  between the answer and the POST; a revocation committed in that time does
  not stop the request.
- The budget is 5 seconds, enforced with `WaitAsync` too, so a gate that
  ignores its token is abandoned. A sending slot is held meanwhile, so the guide
  tells hosts to answer from memory or one indexed read.

| Outcome | Delivery | Subscription |
| --- | --- | --- |
| `Send` | Goes on | Unchanged |
| `Skip` | `Failed`, `Refused`, no attempt counted | Unchanged: no pause, no failure |
| `Disable` | `Failed`, `Refused`, no attempt counted | `Disabled`, reason `Host` |
| Exception, timeout or an undefined value | Keeps a lease that lasts for the wait of its scope, with `Due = now`, and is claimed again after it; ends `Expired` at `MaximumAge` | Unchanged |

- The last row needs no new state and limits itself: a row under a live lease
  counts against `PerSubscriptionInFlight` and `PerScopeInFlight`, so an
  outage costs a scope at most `PerScopeInFlight` checks per wait. The wait
  starts at a lease (`Timeout` plus 30 seconds) and doubles each time a check of
  the scope fails after it, up to 10 minutes; the checks that fail before its end
  share it, and any answer ends the growth. The growth is in the memory of the
  worker, the wait itself in the lease, so other nodes respect it. Moving `Due`, under the lease token, puts the row behind
  the others of its subscription and scope: a gate that fails for one type
  slows the rest of the tenant but does not stop it. The delay can be hours
  behind a long backlog of the failing type, two rows per lease by default, so
  the guide tells hosts to answer `Skip` for what will not heal and to throw
  only for a passing failure.
- A test or challenge whose check fails ends at once, `Failed` with
  `Attempted` and no attempt, so it does not hold `Webhooks.TestPending` during
  an outage. The documentation of that value says so.
- `Disable` runs in one transaction, subscription first and delivery second
  (the lock order of RFC 0013). The subscription update requires `Enabled` and
  the `Version` the worker read. When it changes nothing, because a person
  acted in between, the delivery keeps its lease and the gate is asked again.
  When the delivery mark changes nothing, the subscription update rolls back.
  On a subscription that is not `Enabled` (a test or a challenge), `Disable`
  acts as `Skip`.
- A tenant can enable the subscription again. The gate is asked at its next
  delivery and stays the authority.
- `Refused` deliveries can be redelivered and recovered like any `Failed` one,
  and the gate is asked again before they leave.

### Collapsing

Publishing and fan-out do not change: every message keeps a delivery of its
own for each subscription. For a type with `CollapsePending()`:

1. When the delivery was never attempted (`Attempts` is 0), the worker reads,
   before it asks the gate, the ids of up to 1,000 other deliveries of the same
   subscription and type that are `Pending` and not a test, earliest due
   first.
2. It sends its own delivery as today.
3. After a 2xx, and only when its own mark changed the row and committed, it
   ends the rows it read: `Delivered` with the end reason `Collapsed`, in pages
   of 500 by primary key, each update repeating `State == Pending`.

Any other answer leaves the rows alone.

- **Only a first attempt collapses.** Consumers deduplicate by `webhook-id`, so
  a receiver that processed a message and lost the answer replies 200 to the
  retry without reading the feed again. A 2xx to a repeated id therefore says
  nothing about later changes. An id also repeats through another subscription
  of the scope that reaches the same consumer, which `Attempts` does not show:
  see the condition below. `Attempts` is raised before the POST and never
  cleared, so the rule covers retries, expired leases, redelivery and
  recovery. A row attempted before can still be collapsed by another one.
- **No signal is lost** when a consumer has one subscription for the type, or
  deduplicates per subscription. One that deduplicates across two can answer 200
  to a first attempt without reading the feed, and the rows that attempt ends
  are then lost if the other subscription does not send them. The guide makes
  this a requirement of the flag. Under it, a row read in step 1 belongs to a
  message committed before the POST began, so a receiver that reads the feed on
  that POST sees its change. A row that appears later is not in the list. Each
  message keeps its own row, age, URL rule and subject keys, so expiry, a URL
  change, disabling, erasure and redelivery work as in RFC 0013.
- **Failures cost a spare signal, never a missing one.** The read has a budget
  of 2 seconds; a store error or timeout gives an empty list and the delivery
  is sent. A row claimed meanwhile is no longer `Pending` and is sent. A crash
  or a store error in step 3 leaves the rows waiting; it is logged and not
  retried.
- **Locks.** Each page of step 3 runs in its own transaction and locks the
  subscription row first, the order of RFC 0013, so it does not deadlock with
  a pause, a URL change, a removal or a recovery. Under that lock it stops if
  `UrlChangedAt` is no longer the one the POST used.
- **The bound is on requests, not rows.** During an outage the pause already
  limits a subscription to `PerSubscriptionInFlight` attempts per window. When
  the endpoint returns, the rows not attempted yet go first, and the first 2xx
  to one of them clears up to 1,000. If the outage left none, the rows
  attempted during it are sent again. The rows themselves cost what they cost
  today, and retention bounds them.
- **Recovery needs no rule of its own.** `Collapsed` rows are `Delivered`, so
  it skips them; what it inserts or resets collapses like any waiting row.
- Collapsing adds no attempt. A row that failed before keeps its attempts and
  its last status, so clients show the end reason. `WebhookDeliveryEndReason`
  then no longer explains only `Failed` rows, and its documentation says so.
- `tasselli.webhooks.deliveries.completed` counts these rows as `collapsed`.
- Step 1 joins the message for its type and runs only for collapsing types. Its
  limit bounds the rows returned, not read. Behind 100,000 messages of another
  type in the same scope it took 7 to 8 ms on PostgreSQL 15 and 33 to 36 ms on
  SQL Server 2022 with fresh statistics (2026-12-21); the slowest first run was
  695 ms, inside the budget of 2 seconds. So it has no index of its own.

### Endpoint verification

One new nullable column, `webhook_subscriptions.VerifiedUtcTicks`: when the
current URL was verified. With `VerifyEndpoints` on:

| Event | State before | State after | `VerifiedAt` after |
| --- | --- | --- | --- |
| Create | | `Unverified` | null |
| URL change | `Enabled`, `Unverified` | `Unverified` | null |
| URL change | `Disabled` | `Disabled` | null |
| Enable | `Enabled` | `Enabled` | unchanged |
| Enable, proof present | `Disabled`, `Unverified` | `Enabled` | unchanged |
| Enable, no proof | `Disabled`, `Unverified` | `Unverified` | null |
| Disable | any | `Disabled` | unchanged |
| Challenge confirmed | `Unverified` | `Enabled` | now |
| Challenge confirmed | `Enabled`, `Disabled` | unchanged | now |

Each writer computes the new state inside its update, from the row's current
`State` and `VerifiedUtcTicks`, not from a value read earlier: a confirmation,
an auto-disable and a person can then run in any order. A confirmation does
not raise `Version`, like the other writes of the dispatcher.

- The URL change clears `VerifiedAt` with the option off too, so turning it on
  later never trusts an old proof.
- **No path to `Enabled` skips the proof** for a new URL: update, enable and
  the challenge are the only writers of that state, and each is in the table.
- **Existing subscriptions** stay `Enabled` when a host turns the option on.
  They need a verification at their next URL change, or when enabled again.
  A host that wants proof from all of them disables them first.
- With the option off, enable gives `Enabled` and a URL change keeps the
  state, as today.
- The audit entries of enable, disable and URL change record the real state
  before and after, `unverified` included.

**The challenge.**

- `SendChallengeAsync` stores a message of the reserved type
  `tasselli.webhook.challenge` and its delivery the way `SendTestAsync` does:
  same transaction, same lock on the subscription row, `FannedOut`,
  `Ping = true`, source key `tasselli:challenge:` and a GUID. So it is sent
  whatever the state, attempted once, waits out a pause, touches no failure
  counter, and is never fanned out, redelivered or recovered.
- The nonce is 32 random bytes in base64url. It lives in the sealed payload
  only; no column, log, audit entry or answer of the management API holds it.
  The response of a challenge is never stored as an excerpt, also with
  `StoreResponseExcerpt` on.
- It shares the limit of a test: `Webhooks.TestPending` while a test or a
  challenge is pending or was created less than a minute ago.
- `Webhooks.Conflict` when the option is off or the current URL is already
  verified. This check, the limit and the refusal of a test below run after
  the lock on the subscription row.
- **Creation sends no challenge.** The secret is shown in the answer to the
  create call, so a receiver that checks signatures would refuse a challenge
  sent at the same moment. A host that wants it calls `SendChallengeAsync`
  after `CreateAsync`.

**The answer.** The sender reads a challenge's response within the existing 1
KiB cap. It is confirmed when the status is 200 and the body is a JSON object
whose top-level string `challenge` equals the nonce (compared in fixed time). An
endpoint that reflects the request fails, because there the nonce is inside
`data`. A repeated member name is refused. The cap cuts the reply, so a longer
one is judged by its first 1 KiB. The content type is not checked, and a
compressed body is not decoded, so it does not match.

- Confirmed: in one transaction the subscription gets `VerifiedAt = now`, and
  `Enabled` if it was `Unverified`, only while its `UrlChangedAt` is the one
  the worker sent to; then the delivery is marked `Delivered` under its lease.
  Either update changing nothing rolls both back. A challenge answered by an
  old URL therefore never verifies a new one. When the audit entry cannot be
  written, the challenge ends `Failed` with `Attempted` and nothing is verified.
- A 2xx without the right echo: `Failed` with `Unconfirmed`. The attempt keeps
  the class `Delivered`, which means "a 2xx answer".
- Anything else: `Failed` with `Attempted`, as a test.

**Before verification** a test is refused with `Webhooks.NotVerified` (409,
new) when the option is on, `VerifiedAt` is null and the subscription is not
`Enabled`: no event data is sent without a proof. A test queued before the
subscription became `Unverified` may still arrive, and carries only the
subscription id.
Messages published meanwhile add no delivery. Plain recovery can fetch those
created since the subscription's creation and its last URL change.

**Route.** `POST {prefix}/subscriptions/{id}/verify?scope=` answers 202 with
the delivery id. It is in `Group`, not `Changes`: the URL it writes to passed
`Changes` already. It is mapped only when the option is on, and
`WebhookRoutes` does not change. The subscription body gains `verifiedAt`,
only when the option is on.

### Final answers

- `DisableOnStatus` is asked for every non-2xx status of an event delivery,
  never for a test or a challenge, and not for `Timeout` or `Unreachable`,
  which say nothing about the receiver's intent. An exception counts as false
  and is logged by type.
- True: `CompleteAsync`, in its transaction, sets the subscription `Disabled`
  with `Rejected` (`Gone` for a 410) while it is `Enabled` and at the `Version`
  the worker read, ends the delivery `Failed` with `Disabled`, and adds the
  attempt with its status. The failure counts as any other: `FailingSince` is
  set when it was null; no pause is set. If the version moved, the answer
  counts as an ordinary failure and is retried: a person may just have fixed
  it. The same happens when the audit entry of the disable cannot be written:
  no disable is committed without its record.
- The other deliveries end `Disabled` at the next maintenance pass, as for
  every disabled subscription, and recovery brings them back. Recovery selects
  by the creation of the message, which precedes the failure, normally by at
  most `MaximumAge`, so the guide and the Kit offer
  `FailingSince - MaximumAge` as the start. Enabling clears `FailingSince`, so
  they read it before; the observer's notice carries it too. An early start is
  harmless: delivered messages are skipped.
- Null keeps RFC 0013's behavior, the 410 streak included.

### Notices, audit and metrics

- `Host` and `Rejected` call `IWebhookSubscriptionObserver.DisabledAsync`
  after the commit, once, through the code auto-disable uses, and add
  `webhooks.subscription-auto-disabled` with the reason and a system actor in
  the same transaction. For `Host`, a subscription that is not failing has no
  `FailingSince` and the notice carries the time of the disabling; the last
  class and status are those of the last attempt. With no attempt the class is
  `Unreachable`, as today, and the documentation of the notice says to ignore
  it when the reason is `Host`. The observer's documentation names the new
  reasons.
- New audit codes: `webhooks.challenge-sent`, and
  `webhooks.subscription-verified` with a system actor and the URL origin.
- `tasselli.webhooks.deliveries.completed` and
  `tasselli.webhooks.subscriptions.disabled` get the new names.
  `tasselli.webhooks.gate{decision}` counts `send`, `skip`, `disable` and
  `failed`, so a broken gate is visible.

### Kit

A Kit without this change shows subscriptions as before, and does not know
`unverified` when the host turns the option on. The Kit slice adds the state,
a "Verify" action, the new reasons and their texts, and must ship before a
host with the Kit's component enables `VerifyEndpoints`.

### Migration notes

Every host that maps the webhook tables generates a migration for one nullable
column, also when it uses none of the controls. Code that switches over the
extended enums needs the new values.

### Test plan

- **Gate:** each decision; exception, timeout and an undefined value send
  nothing and are asked again after a wait that grows for that scope only; a
  scope is served while the checks of others fail; a gate that fails for one type
  lets the other types of the subscription leave; a gate that ignores its
  token; a test ends at once; no attempt counted on `Skip`;
  `Disable` racing an enable by a person; asked for tests and challenges; a
  retried delivery is asked again.
- **Collapse:** a retry, an expired lease and a redelivery that get a 2xx from
  a deduplicating receiver end nothing; the read failing or timing out still
  sends; the marks racing a pause, a URL change and a removal; a 2xx ends the
  rows read before the POST and none added during it; a failure ends none; a
  row claimed meanwhile is sent; more than 1,000 rows; a crash after the marks; other types, subscriptions and tests
  unaffected; recovery after an outage; erasure and a URL change of one
  message leave the others; two sends that collapse the same rows, on both
  servers; two subscriptions of one consumer: a signal is lost when it
  deduplicates across them, the documented limit, and none when it deduplicates
  per subscription.
- **Verification:** every row of the state table; a URL change followed by
  enable stays `Unverified`; a challenge answered after a URL change verifies
  nothing; wrong, nested, missing, oversized and non-JSON echoes; 201 with the
  right echo; enable, URL change and auto-disable racing a confirmation; enable
  on an `Enabled` subscription without a proof keeps it; the nonce absent with
  excerpts on; the limit under concurrent calls; a test refused before; a
  challenge queued by a process that does not dispatch; the nonce absent from
  logs, audit and API answers.
- **Final answers:** the first match disables; a version that moved retries;
  a throwing callback retries; 410 with and without the callback; tests and
  challenges never disable; `FailingSince` set; recovery from the suggested
  start reaches the rejected message.
- **Opt-in:** with nothing configured, the RFC 0013 tests pass unchanged and
  the answers of every route are byte-identical.
- The races run on PostgreSQL and SQL Server.

### Delivery plan

1. The gate and final answers, which share the transaction that disables.
2. Collapsing.
3. Verification: column, challenge, route.
4. Kit.

Each slice has its guide changes, the Italian copies and a `CHANGELOG.md`
entry ending with "(RFC 0015)". Only slice 3 needs a migration.

## Security considerations

| Threat | Scenario | Control |
| --- | --- | --- |
| Sending after revocation | A tenant loses access while deliveries wait | Gate before every attempt; failure sends nothing |
| Gate outage as an outage of webhooks | The host's directory is down | Deliveries wait and are retried within `MaximumAge`; `gate{failed}` |
| Verification bypass by URL change | Verify a harmless URL, then change it | The change clears the proof and the state in one update |
| Verification bypass by enable | Disable and enable an unverified subscription | Enable checks the proof |
| Late answer of an old URL | A challenge is answered while the URL changes | The confirmation requires the `UrlChangedAt` it was sent to |
| Accidental confirmation | A catch-all or reflecting endpoint answers 200 | Exact nonce in a top-level member |
| Third party used as a target | A tenant aims challenges at a stranger | One small request per minute and subscription; the route's rate limit; guarded client |
| Read channel through the echo | The answer reveals internal content | The tenant learns only confirmed or not; the body of that response is never stored |
| Tenant cut off by one answer | One 404 during a deploy matches `DisableOnStatus` | Off by default; the guide shows the trade-off, the observer and recovery |
| Receiver compromise | An attacker who controls the endpoint confirms the challenge | Not addressed: verification proves control of the endpoint, not who holds it |

Verification does not prove that the receiver checks signatures. It proves
that whoever controls the URL answered on purpose.

An unauthenticated caller reaches nothing new.

## Drawbacks

- Six new enum values for clients to show, one of them a subscription state.
- A gate adds a host call to each attempt and holds a sending slot meanwhile.
- `DisableOnStatus` brings back the behavior RFC 0013 refused as a default.
- Collapsing saves requests, not rows: a signal type still writes one delivery
  per message and subscription.
- Collapsing asks for one subscription per consumer and type, or deduplication
  per subscription, and Tasselli cannot check it.

## Rationale and alternatives

- **Extend `AllowedDestinations` instead of a gate.** It also runs at create
  and change, answers yes or no, and its refusal looks like a network failure.
- **An `Unavailable` gate decision.** An exception already means it, and two
  ways to say one thing invite a host to pick the wrong one.
- **Collapse at fan-out**, adding no delivery while one waits. It saves rows,
  but the waiting delivery then stands for other messages, and everything that
  can end or delay it (expiry, disabling, a URL change, erasure, its own
  backoff) must be taught about them. Each case missed loses a signal.
- **A separate `Verified` flag beside `Enabled`.** Every query that today
  checks the state would need a second condition; one forgotten would leak.
- **Prove possession of the secret** by asking for an HMAC of the nonce. It
  proves more, but every receiver would need code for it. The plain echo is
  what most receivers know.
- **Verify in the management request.** It holds a request thread on a
  tenant's endpoint and fails where only the dispatcher has network access.
- **A table of status codes instead of a callback.** Ranges with exceptions
  need a small language; `DenyAddress` set the precedent for a callback.

## Prior art

- The WebSub specification verifies the intent of a subscriber with a
  `hub.challenge` that must be echoed:
  <https://www.w3.org/TR/websub/#hub-verifies-intent>.
- CloudEvents defines an abuse protection handshake for webhooks, with
  `OPTIONS` and origin headers. This design uses the signed POST a receiver
  already handles:
  <https://github.com/cloudevents/spec/blob/main/cloudevents/http-webhook.md>.
- [Standard Webhooks](https://www.standardwebhooks.com) defines the signature
  and leaves endpoint verification to the sender.

## Unresolved questions

None. The questions raised while the RFC was Proposed were settled at
acceptance:

1. **First challenge:** creation queues none, because the receiver does not
   hold the secret yet.
2. **Existing subscriptions:** turning `VerifyEndpoints` on leaves them
   enabled; they are verified at the next URL change or enable.
3. **Collapsing:** it bounds the requests sent, not the rows written; a bound
   on rows is where signals get lost.
4. **`DisableOnStatus`:** it acts on the first matching answer; a host that
   wants patience leaves it null.

## Future possibilities

- An option of the RFC 0014 receiver that answers challenges by itself.
- A new verification after a long time disabled.
- Collapsing by a key inside the type, such as one signal per document.
