# RFC 0001: Confirm an action and reauthenticate its user

- Status: Proposed
- Target version: 0.34.0
- Created: 2026-11-17
- Discussion: None (moved from docs/engineering)
- Tracking issue: None
- Supersedes: None
- Superseded by: None

## Summary

Tasselli ships wire contracts for action confirmation but no enforcement.
In 0.34.0 an endpoint declares an action with
`RequireTasselliActionConfirmation`, a resolver for the resource, and two
combinable requirements: a typed, server-resolved phrase and recent
authentication. A request without a valid ticket gets a no-store 403
challenge and has no effect. The client answers it at a verification
endpoint, with the phrase and, when needed, a proof from the existing
step-up routes, and receives a short-lived, one-use ticket bound to the
user, session, tenant, action, resource version, payload and operation key.
The handler consumes the ticket in its own transaction. In the Kit minor
after 0.4.3 the BFF holds challenge and ticket, `ConfirmDialog` follows the
challenge, and the request resumes only after the person confirms.

## Motivation

Some operations cannot be taken back, or are costly to undo: deleting a
tenant or a project, transferring ownership, exporting a full data set,
removing the last administrator of an organization, or rotating a signing
key. Applications want two separate checks before them: that the person meant
this action on this resource, and that the person authenticated recently.

Tasselli covers the second check only, and only partly:

- A step-up proof is bound to the subject and the session, not to the
  action, resource or payload. A proof obtained for "rename project A" can
  be spent on "delete project B", and a body changed after the person looked
  at the dialog still passes. An elevation window binds even less.
- The typed name in the Kit `ConfirmDialog` is checked in the browser only;
  a direct API call or a modified client skips it.
- `ConfirmationMode.Simple`/`Password` and `RequireAuthConfirmationError`
  are an unenforced, exclusive switch that assumes a local password, which
  SSO and passkey-only users do not have.

Without a generic contract each application builds its own challenge store,
ticket, replay protection, limits and BFF handling, where binding, atomic
consume and lost responses are easy to get wrong.

## Guide-level explanation

### Terms

- **Action:** a stable, lower-case name chosen by the product, such as
  `project.delete`, never derived from the path.
- **Challenge:** the 403 answer that names the resource as the server
  resolved it, the phrase to type and the authentication required.
- **Ticket:** the one-use answer of the verification endpoint, sent in
  `X-Tasselli-Action-Ticket` when the original request resumes.
- **Binding:** the product's semantic part (resource, version, payload)
  plus Tasselli's identity part (authority, user, session, selected context)
  and the operation key, the request's `Idempotency-Key`.

### Two independent requirements

1. **Intent confirmation:** display the actual action and resource and
   optionally require its current name, identifier or another exact
   server-defined phrase. This reduces unintended actions; the phrase is not
   an authentication factor.
2. **Recent authentication:** require adequate fresh proof through the
   account's actual methods: password when present, passkey, TOTP or an
   admitted identity provider. A nonexistent local password is never asked
   of an SSO or passkey-only user.

They combine freely: a tenant deletion may need a typed name and
phishing-resistant authentication within 5 minutes, an export only recent
authentication. Products own the policy, admission and business effect.

### Mark an endpoint

```csharp
builder.Services.AddTasselliActionConfirmation();
builder.Services.AddTasselliActionConfirmationStore<AppDbContext>();
// OnModelCreating:
// modelBuilder.ApplyConfiguration(new ActionConfirmationConfiguration("security"));

app.MapTasselliIdentity(); // maps POST /action-confirmations/verify too

app.MapDelete("/projects/{id:guid}", DeleteProjectAsync)
    .RequireTasselliPermission("projects.delete")
    .RequireTasselliActionConfirmation("project.delete", action =>
    {
        action.Phrase = ActionPhrase.DisplayName;
        action.Assurance = new(
            AuthenticationAssurance.MultiFactor,
            TimeSpan.FromMinutes(5));
        action.Resolve = async (context, ct) =>
        {
            var db = context.Services.GetRequiredService<AppDbContext>();
            Project? project = await db.Projects.FindAsync([context.Argument<Guid>(0)], ct);
            if (project is null || !Projects.CanDelete(context.User, project))
                return null; // 404, the same answer as an unknown id
            return new ActionBinding(
                new("project", project.Id.ToString(), project.Version.ToString(), project.Name),
                Payload: new { purge = context.Argument<bool>(1) })
            { TenantId = project.TenantId };
        };
    });

static async Task<IResult> DeleteProjectAsync(
    Guid id, bool purge, AppDbContext db, HttpContext http, CancellationToken ct)
{
    await using var transaction = await db.Database.BeginTransactionAsync(ct);
    // Re-runs the resolver in the transaction and consumes the ticket there.
    await http.ConsumeTasselliActionTicketAsync(ct);
    await Projects.DeleteAsync(db, id, purge, ct);
    await db.SaveChangesAsync(ct);
    await transaction.CommitAsync(ct);
    return Results.NoContent();
}
```

### What the person sees with the Kit

The page wraps the button in `ConfirmDialog` as today, without a `typed`
phrase. The first press sends the request; the BFF keeps the challenge and
the dialog opens with the server's data: "Delete project Billing API", a
field "Type Billing API to confirm" and the step-up methods the account
has. After the person types and verifies, the BFF obtains the ticket and
resends the request once, with the same request id and idempotency key. A
cancelled dialog sends nothing; a script without the dialog gets the
challenge, and nothing is deleted.

## Reference-level explanation

Not implemented: everything below is new unless a path is cited as
existing. Out of scope: an idempotency receipt store, MVC filters,
four-eyes or out-of-band confirmation and machine credentials (see
[Future possibilities](#future-possibilities)).

### Current source boundaries

- Legacy contracts: `ConfirmationMode` and `RequireAuthConfirmationError`
  (`src/Tasselli.Kernel/Common/`), code `Auth.ConfirmationRequired`,
  `ErrorType.RequireAuthConfirmation = 5`, mapped to 403 in
  `src/Tasselli.Kernel.AspNetCore/ErrorHttpStatus.cs`. Nothing in `src/`
  issues or checks them; the Kit mirrors only the numeric value in its
  published testing helpers.
- Assurance: `StrongAuthenticationService` redeems purpose-bound, one-use
  StepUp proofs (`RedeemStepUpAsync`) and checks the session with
  `RequireCurrentAssuranceAsync` against `StepUpMaximumAge` (default 10
  minutes, 30 seconds to 1 day). Proofs live `CompletionLifetime` (1 minute).
- `RequireTasselliAssurance` and `AcceptTasselliStepUp`
  (`src/Tasselli.Authentication.AspNetCore/TasselliAssurance.cs`) wrap the
  request delegate, redeem `X-Tasselli-Step-Up` after authorization, fold
  `TasselliAssuranceMetadata` entries (strictest level, shortest age) and
  answer 401 `Authentication.StepUpRequired` when unmet. Impersonation is
  refused unless `AllowImpersonation()`; a proof is never accepted inside it.
- Proof sources (`docs/content/identity-http.md`): `/step-up/totp`,
  `/step-up/passkey`, `/reauthentication/password` and, since 0.33.0,
  `/reauthentication/external/*` (`TasselliOidcReauthentication`), each
  under its own limits. Elevation (`ElevationLifetime`) is off by default.
- One-use tokens: `OneTimeIntentService` stores a SHA-256 digest of a
  66-character selector and secret and consumes with one conditional update,
  on its own connection, as factor and session operations do.
  `EfActionLimiter<TContext>` instead runs on the host's scoped context and
  joins its transaction (`docs/content/action-limits.md`).
- Idempotency: Tasselli .NET has no server-side idempotency receipt. The
  Kit transport sends `Idempotency-Key` only on writes the product
  certifies with `retry: 'idempotent'`; other writes carry none, and their
  `operation` member is null.
- Audit and detection: `authentication_audit` rows with `Authentication.*`
  codes, chained with the access chain; `ISecuritySignalWriter` with the
  reserved prefixes `tasselli.`, `fab.`, `decoy.` and `honeypot.`
  (`src/Tasselli.Application/Security/Detection/SecurityRules.cs`).
- Kit 0.4.3: `ConfirmDialog` and `confirm.ts` (`typed` phrase checked only in
  the browser by `phraseMatches`, `shiftSkip`, `requiresStepUp`),
  `StepUpDialog` and `stepup.ts`, and the BFF `elevation.ts` (held proofs
  never reach the browser) and `ceremonies.ts` (receipts, request ids).

### Options

```csharp
public sealed class TasselliActionConfirmationOptions
{
    public string TicketHeader { get; set; } = "X-Tasselli-Action-Ticket";
    public string OperationKeyHeader { get; set; } = "Idempotency-Key";
    public TimeSpan ChallengeLifetime { get; set; } = TimeSpan.FromMinutes(5); // 1 to 15 minutes
    public TimeSpan TicketLifetime { get; set; } = TimeSpan.FromMinutes(2);    // 30 s to 10 min, at most StepUpMaximumAge
    public int MaximumAttempts { get; set; } = 5;                // phrase mismatches per challenge, 1 to 10
    public int ChallengesPerWindow { get; set; } = 20;           // per subject and action, 1 to 200
    public TimeSpan ChallengeWindow { get; set; } = TimeSpan.FromMinutes(15);  // 1 minute to 1 day
    public TimeSpan Cooldown { get; set; } = TimeSpan.FromMinutes(15);         // after a lock, 1 minute to 1 day
    public int MaximumBatchSize { get; set; } = 100;             // resources per binding, 1 to 1,000
    public int MaximumPayloadBytes { get; set; } = 16 * 1024;    // canonical form, 1 KB to 64 KB
    public TimeSpan Retention { get; set; } = TimeSpan.FromDays(1);            // after expiry, 1 hour to 30 days
    public Func<HttpContext, Error, int, Task>? WriteDenial { get; set; }      // null: ResultEnvelope
}
```

Header names follow `TasselliAssuranceOptions`; an operation key follows
the Kit pattern (`[A-Za-z0-9_-]`, 16 to 128) or answers 400
`Authentication.InvalidInput`. Values out of bounds fail at start, and so
does `AddTasselliActionConfirmation` without `AddStrongAuthentication`,
`AddTasselliSessionHttp`, `AddTasselliAssurance` and
`AddTasselliActionLimiter`.

### Endpoint convention and policy

```csharp
public enum ActionPhrase { None = 0, DisplayName = 1, Custom = 2 }

public sealed class ActionConfirmationPolicy
{
    public ActionPhrase Phrase { get; set; }             // None: acknowledgement only
    public bool PhraseCaseSensitive { get; set; }        // false
    public AssuranceRequirement? Assurance { get; set; } // null: no fresh authentication
    public bool AllowElevation { get; set; }             // false
    public bool RequireOperationKey { get; set; }        // false
    public ActionResolver? Resolve { get; set; }         // required
}

public delegate ValueTask<ActionBinding?> ActionResolver(
    ActionResolutionContext context, CancellationToken cancellationToken);

public sealed class ActionResolutionContext
{
    public HttpContext Http { get; }
    public ClaimsPrincipal User { get; }
    public IServiceProvider Services { get; }
    public bool InTransaction { get; }   // true when called by the consume
    public T Argument<T>(int index);     // bound handler arguments
}

public sealed record ActionResource(
    string Kind, string Id, string Version, string DisplayName);

public sealed record ActionBinding(ActionResource Resource, object? Payload)
{
    public string? TenantId { get; init; }  // the admitted tenant
    public ImmutableArray<ActionResource> Batch { get; init; } = [];
    public string? Phrase { get; init; }    // ActionPhrase.Custom only
}

// Endpoint metadata: TasselliActionConfirmationMetadata(Action, Policy).
public static TBuilder RequireTasselliActionConfirmation<TBuilder>(
    this TBuilder builder, string action,
    Action<ActionConfirmationPolicy> configure)
    where TBuilder : IEndpointConventionBuilder;

public static Task<ActionConsumption> ConsumeTasselliActionTicketAsync(
    this HttpContext http, CancellationToken cancellationToken = default);
```

Validation at start: `action` 1 to 64 of `[a-z0-9.-]`, unique per host;
`Resolve` set; `Assurance` age at most `StepUpMaximumAge`; one action per
endpoint, and no `AcceptTasselliStepUp` beside it.

Resolver values: `Kind` 1 to 64 of `[a-z0-9.-]`, `Id` 1 to 128 characters,
`Version` 1 to 64 (the product's concurrency token as text), `DisplayName`
and `Phrase` 1 to 200 characters of plain text, `TenantId` at most 128; a
missing `Phrase` under `Custom` is a 500. Null means "not found or not
allowed": the endpoint answers 404 in the product's shape before any
challenge, so an inaccessible resource is never named. A throw is a 500 and
issues nothing.

The convention adds an endpoint filter, so it runs after routing,
authentication, authorization, the antiforgery gate and model binding, and
before the handler. The filter:

1. requires a TasselliSession on a minimal API endpoint (MVC fails at
   start in 0.34), otherwise 401 `Authentication.Unauthorized`;
   a request authenticated by an API key or another scheme answers 403
   `Authentication.ActionConfirmationUnavailable`;
2. refuses impersonation (see [Composition](#composition));
3. reads at most one ticket and one operation key (required with
   `RequireOperationKey`), otherwise 400 `Authentication.InvalidInput`;
4. runs the resolver and computes the binding digest;
5. without a ticket, issues a challenge; with one, checks it read-only
   against the digest, the session and the assurance age, and on success
   sets `IActionConfirmationFeature` and `IAssuranceVerifiedFeature`;
6. after the handler, when the response is 2xx and the feature reports no
   consumption, logs an error, emits `tasselli.action.unconsumed` and, in
   Development, throws.

### Binding canonicalisation

The digest is SHA-256 over the RFC 8785 (JCS) canonical JSON of the object
below. .NET has no JCS serializer; with integers only, the subset is small,
and Tasselli implements it with no new dependency.

```json
{
  "v": 1,
  "authority": "identity",
  "user": "8d3f...",
  "session": "5b1e...",
  "context": "team-7",
  "tenant": "acme",
  "action": "project.delete",
  "resources": [{ "kind": "project", "id": "4f2a...", "version": "17" }],
  "phrase": "Billing API",
  "payload": { "purge": true },
  "operation": "base64url SHA-256 of the operation key, or null"
}
```

- The resolver supplies `resources`, `phrase`, `tenant` and `payload`;
  Tasselli supplies the identity members from the validated session
  (`SessionState.Id`, `ContextId`) and the operation key. Raw method, path,
  query string and body bytes are never hashed: the resolver puts the
  significant inputs, query included, in `payload` by meaning.
- `payload` is serialized with the Tasselli JSON options and canonicalised.
  Allowed: null, booleans, strings, integers within 2^53, arrays, objects.
  Other numbers, duplicate keys or more than `MaximumPayloadBytes` are a 500
  naming the action; amounts travel as strings.
- `Batch` is sorted by kind and id before hashing; more than
  `MaximumBatchSize` answers 400 `Authentication.InvalidInput`.
- `DisplayName` is not hashed, so `Version` must change with it.

### The challenge

A request without a valid ticket answers 403 with `Cache-Control: no-store`
and a `ResultEnvelope` whose error is the new `ActionConfirmationRequiredError`
(`ErrorType.RequireAuthConfirmation`, value 5, reused):

```json
{
  "isSuccess": false,
  "error": {
    "code": "Authentication.ActionConfirmationRequired",
    "description": "This action needs confirmation.",
    "type": 5,
    "challengeId": "q3J0Q2xkYm9yZ2l4aWV6Yw",
    "action": "project.delete",
    "reason": "required",
    "resource": { "kind": "project", "displayName": "Billing API" },
    "count": 1,
    "phrase": { "text": "Billing API", "caseSensitive": false },
    "assurance": { "level": "multiFactor", "maximumAgeSeconds": 300 },
    "methods": ["passkey", "totp"],
    "attemptsLeft": 5,
    "expiresAt": "2026-12-04T10:05:00Z"
  },
  "traceId": "..."
}
```

- `phrase` and `assurance` are null when not required. `reason` is
  `required`, `expired` (ticket expired or unknown), `changed` (binding no
  longer matches) or `stale` (authentication older than the age at use).
- `methods` lists the step-up methods that meet the level for this account:
  `password` only when one exists, `externalProvider` only for linked
  providers with `SupportsReauthentication`. A MultiFactor level without an
  enrolled factor answers the existing 403 `Authentication.MfaSetupRequired`.
- `count` is `1 + Batch.Length`; a batch shows the first resource only.
- Issuance checks the cooldown, then writes one row and spends one
  `ChallengesPerWindow` unit; in cooldown or over the limit it answers 429
  `Authentication.ActionConfirmationLimit` with `Retry-After`.

### The verification endpoint

`MapTasselliIdentity` adds, when `AddTasselliActionConfirmation` is
registered:

| Method and path | Who | Requirements | Response value |
| --- | --- | --- | --- |
| POST `/action-confirmations/verify` | session | no restriction kind admitted | `{ticket, expiresAt}` |

Body: `{challengeId, phrase}`, at most 2 KB; `phrase` is omitted for an
acknowledgement-only or authentication-only action. A step-up proof travels
in `X-Tasselli-Step-Up`, never in the body; the endpoint takes no password,
code or credential of its own. Steps, in order:

1. Load the challenge for this subject and session. Unknown, foreign,
   expired, verified or locked: one answer, 409
   `Authentication.ActionChallengeExpired`.
2. Cooldown for subject and action: 429
   `Authentication.ActionConfirmationLimit` with `Retry-After`.
3. Compare the phrase (NFC, trimmed, and case-folded with the invariant
   culture unless `PhraseCaseSensitive`, the same form the digest was
   computed over) with the stored digest. A mismatch spends an attempt: 400
   `Authentication.ActionPhraseMismatch` with `attemptsLeft`; the last one
   locks the challenge and starts the cooldown (429). The proof is not
   redeemed on a mismatch.
4. Assurance: the session's own authentication, the elevation window with
   `AllowElevation`, or the proof through `RedeemStepUpAsync`. Otherwise 401
   `Authentication.StepUpRequired`, 400 `Authentication.InvalidProof` or 409
   `Authentication.Conflict`, as on the assurance wrapper.
5. One conditional update (Open, unexpired, attempts left) marks it
   verified with the ticket digest and the authentication instant and level,
   and writes `Authentication.ActionConfirmed`.

Answers follow the other identity routes (`ResultEnvelope`, `no-store`,
CORS, CSRF or binding header); no restricted or Recovery session passes.

### The ticket

The ticket has the one-time intent format: the 22-character challenge id, a
dot and a 43-character secret from `AuthenticationRules.Token()`, stored as
a SHA-256 digest and valid for `TicketLifetime`. Its `ToString()` is
redacted, Tasselli never logs the header, and the BFF never forwards it.

### Consume in the owning transaction

`AddTasselliActionConfirmationStore<TContext>` registers
`EfActionConfirmationStore<TContext>` on the scoped `TContext`, as
`AddTasselliActionLimiter` does, so it joins the transaction the handler
opened on that context. With a context factory the host constructs it on the
context that owns the transaction. Issuance and verification use their own
short writes through the factory, so a challenge survives the rollback of
the request that triggered it.

`ConsumeTasselliActionTicketAsync` re-runs the resolver with
`InTransaction = true`, recomputes the digest and executes one conditional
update: row id, secret digest, subject, session, binding digest, state
Verified, ticket not expired, not consumed. It sets the consumed instant and
writes `Authentication.ActionTicketConsumed` when `authentication_audit` is
mapped on the same context. When the transaction rolls back, the consume
rolls back with it and the ticket stays usable until it expires. Outcomes:

```csharp
public enum ActionConsumptionStatus { Consumed = 0, AlreadyCompleted = 1 }
public sealed record ActionConsumption(
    ActionConsumptionStatus Status, Guid ConfirmationId);
```

`AlreadyCompleted` means the ticket was consumed before with the same
digest, operation key included (or absent both times): the effect committed
and its answer was lost. The handler must not repeat the effect; it returns
its recorded outcome if it keeps one, otherwise 409
`Authentication.ActionAlreadyCompleted`, which the Kit settles by a state
read. Any other mismatch throws `ActionConfirmationException`; the filter
catches it after the transaction is disposed and answers a fresh challenge
(`changed` or `expired`). A consumed ticket with another digest never
yields a second effect and raises `tasselli.action.ticket.replay`.

The resolver run inside the transaction is the authoritative check of
permission and resource state; Tasselli does not lock product rows, so the
product's own update keeps its optimistic version check.

Database per tenant: when the business tables live in a tenant database and
the confirmation table in the host database, the consume cannot share the
transaction. The host maps the table in the tenant context, or accepts that
a rollback after the consume spends the ticket. When the identity tables
share the transaction, the conditional update also requires the session
unrevoked and the account security version stored at verification.

### Composition

- **Assurance and step-up.** The policy's `Assurance` is folded with every
  `RequireTasselliAssurance` entry on the endpoint and its groups (strictest
  level, shortest age, elevation only when every entry allows it). On an
  endpoint with an action, the assurance wrapper in `TasselliAssurance.cs`
  no longer enforces on its own: the challenge lists the folded requirement,
  the ticket records the authentication instant used at verification, and
  the filter and the consume check that instant against the folded age. A
  step-up header sent to such an endpoint answers 400
  `Authentication.InvalidInput`, because a proof spent there would not be
  bound to the action.
- **OIDC and passkey-only users.** `methods` follows the account. A Primary
  requirement accepts a provider reauthentication proof, and
  `ChallengeLifetime` covers the redirect round trip. MultiFactor and above
  need an enrolled factor; provider `amr` and `acr` never raise the level.
- **Impersonation.** Refused with 409 `Impersonation.ActorRefused` and a new
  constant `ImpersonationActions.ActionConfirmation`
  (`tasselli.action-confirmation`), whatever `AllowImpersonation()` says.
- **Tenant context.** The digest carries the selected context and the tenant
  the resolver admitted, so a context switch answers a fresh challenge.
  `RequireTasselliTenantMfaAsync` keeps running in the product.
- **CSRF and CORS.** Verification is a session write and needs
  `X-Session-CSRF` or the native binding header. The ticket is not a CSRF
  token; the action endpoint keeps its antiforgery gate. A browser host that
  calls the API directly allows the ticket and operation key headers in its
  CORS policy; BFF hosts are same-origin.
- **Rate limiting.** `MaximumAttempts` per challenge, `ChallengesPerWindow`
  and the cooldown per subject and action through `IActionLimiter` (names
  `tasselli.action.challenge` and `tasselli.action.cooldown`, so a
  replacement challenge resets nothing), and the host's HTTP limiter on the
  verification route. Passwords keep `/reauthentication/password` and its
  attempt limiter.
- **Audit.** New `authentication_audit` codes, chained with the access
  stream: `Authentication.ActionConfirmed`,
  `Authentication.ActionConfirmationLocked`,
  `Authentication.ActionTicketConsumed` and
  `Authentication.ActionTicketRejected` (a matching secret with a foreign
  session, subject or binding). A detail row in `authentication_audit_action`
  (action, resource kind, digests of resource id, binding and operation key,
  method) enters the chain hash, as `authentication_audit_inspection` does.
  Challenges and mismatches go to metrics only. The business change stays in
  the records audit trail, correlated with the confirmation id.
- **Detection signals** (`ISecuritySignalWriter`, reserved prefix):

| Rule | Severity |
| --- | --- |
| `tasselli.action.ticket.foreign` (a matching secret from another session or subject) | High |
| `tasselli.action.ticket.replay` (a consumed ticket with another digest) | High |
| `tasselli.action.ticket.secret` (known selector, wrong secret) | Medium |
| `tasselli.action.locked` (a challenge locked by phrase mismatches) | Medium |
| `tasselli.action.unconsumed` (2xx answer with an unconsumed ticket) | High |
| `tasselli.action.challenge.limit` (one per subject and action per hour at the limit) | Low |

Metrics: `tasselli.action.challenges{action,reason}`,
`tasselli.action.verifications{action,outcome}` and
`tasselli.action.consumptions{action,status}`.

### Legacy contracts

`ConfirmationMode` and `RequireAuthConfirmationError` get `[Obsolete]` in
0.34.0 with a pointer to this contract and are removed in the next breaking
release. `ErrorType.RequireAuthConfirmation` (5) stays and is reused by
`ActionConfirmationRequiredError`, so clients that branch on `error.type`
keep working. `docs/content/action-confirmation.md` is rewritten around the
new contract.

### Persistence

New mappings in `Tasselli.Authentication.EntityFrameworkCore`; the host
applies them and generates its own migrations with its EF tooling. Tasselli
ships none and uses no SQL text (`docs/engineering/persistence-rules.md`).

- `authentication_action_confirmations`: id (Guid, the selector), authority
  hash, account key (64), session id, context id (128, empty for none),
  tenant id (128, empty for none), action (64), binding digest (44), phrase
  digest (44, empty for none), assurance level and maximum age ticks, allow
  elevation, security version, state (Open, Verified, Locked), attempts,
  secret digest (44, empty until verified), authenticated at, consumed at,
  created, challenge expiry and ticket expiry, all instants as UTC ticks,
  and a concurrency version. Indexes: primary key on id; (account key,
  action, created) for limits and erasure; (challenge expiry) for the sweep.
  Empty strings instead of nulls keep the indexes unfiltered.
- `authentication_audit_action`: event id (primary key, the audit row),
  action, resource kind, resource id digest, binding digest, operation key
  digest, method.

Phrase digests are SHA-256 over the challenge id and the normalized phrase,
so no resource name is stored. A new hosted sweep deletes rows `Retention`
after their last expiry with a batched `ExecuteDelete`. Subject erasure
deletes rows by account key and redacts detail rows as it does audit rows.
Store tests run on SQLite and PostgreSQL (concurrent consumes on
PostgreSQL); DDL and the conditional updates run live on SQL Server 2022,
with a row in the persistence rules table. No existing table changes.

### Kit side

- **Recognition.** A product write marked `confirm: true` on its ceremony
  entry recognizes a validated 403 `Authentication.ActionConfirmationRequired`.
  The BFF holds the challenge in the context under the browser binding, with
  the original request's receipt (request id, body digest, idempotency key),
  and answers the browser 403 `Bff.ActionConfirmationRequired` with every
  challenge member except the challenge id. A malformed challenge is 502
  `Bff.InvalidBackendResponse`.
- **No automatic replay.** Nothing is resent until the person confirms. A
  generic 401, 403, timeout or 5xx never becomes a resend. A fresh challenge
  on a resumed request (`changed`, `stale`, `expired`) is shown at most twice
  in a row; then the Kit answers 409 `Bff.ConfirmationLoop` and stops.
- **Verification.** A new ceremony `/action-confirmations/verify` takes
  `{requestId, phrase}`: the original client request id selects the held
  challenge (at most 4 per binding, the oldest dropped), and the BFF adds
  the challenge id and, when needed, the held step-up proof. The ticket is
  held like a proof, never in a browser answer or a receipt.
- **Resume.** The browser repeats the original operation with the same
  request id and body; the BFF matches the receipt, attaches the ticket and
  the same idempotency key, and sends the ticket at most once. A lost answer
  stays `Bff.OutcomeUnknown`; `Authentication.ActionAlreadyCompleted` counts
  as committed and is settled by a state read.
- **UI.** `ConfirmDialog` gains `challenge?: ActionChallenge`. When set, the
  phrase comes from the challenge and replaces `typed`, `shiftSkip` is
  ignored, the resource name and count fill the description, and the
  assurance sets `requiresStepUp` and limits `StepUpDialog` to `methods`.
  `phraseMatches` stays as a typing aid. A provider reauthentication returns
  through `ProviderReturn` with kind `resume`. Strings go in `messages.ts`
  and `messages-it.ts`.
- **Compatibility.** A host before 0.34 never sends the challenge, so the
  new Kit behaves as 0.4.3 there. An older Kit against a 0.34 host sees an
  ordinary 403 and stops: it fails closed, with no effect and no replay.

### Normative rules

These carry over from the earlier draft and bind the implementation:

- After session, authorization and CSRF checks, an unmet requirement returns
  a no-store 403 challenge; the BFF treats it as an interactive continuation,
  and no business effect occurs before it is satisfied.
- Display names and phrases are resolved on the server after authorization,
  and errors never expose inaccessible resource names.
- Typed input goes to the verification endpoint in a JSON body; existing
  proofs are reused, with no second password path. No plaintext password in
  headers, URLs, logs or retry ledgers; the opaque ticket is still sensitive.
- No automatic replay after a generic 401, 403 or timeout, and no unbounded
  prompting on validation failures.
- The ticket is bound to authority, user, session, admitted tenant, action,
  resource id and version, semantic payload, significant query inputs and
  operation key. The product supplies this canonical binding; raw method and
  path are not enough. Permission and resource state are rechecked at use.
- Consumption is atomic, durable and bounded (expiry, attempts, cooldown
  spanning replacement challenges), inside the owning transaction. One-use
  authentication is not exactly-once execution: a lost response stays
  recoverable, changed input or resource state needs a fresh challenge, and
  one operation key never creates a second effect.
- Confirming an action never invalidates sessions.

### Test plan

- Unit: option bounds; policy validation (duplicate or stacked actions,
  `AcceptTasselliStepUp` conflict, age above `StepUpMaximumAge`); RFC 8785
  test vectors, refused numbers and duplicate keys, batch order, payload
  size; assurance fold with group metadata; phrase normalization.
- HTTP through the real pipeline: challenge shape and `no-store`; resolver
  null with no row written; phrase mismatch, lock and cooldown across a
  replacement challenge; wrong, cancelled, expired and insufficient proofs;
  a step-up header on the action endpoint; password, TOTP, passkey and
  provider proofs; passkey-only and SSO-only accounts; `MfaSetupRequired`;
  impersonation, restricted and recovery sessions; API keys; missing CSRF.
- Binding: version change, foreign session, subject and tenant, context
  switch, changed body, query or operation key, expired ticket, stale
  authentication at use.
- Consume: concurrent consumes (exactly one wins), rollback leaving the
  ticket usable, `AlreadyCompleted`, replay with another key, the
  unconsumed 2xx check, a permission change or revocation before the
  consume. Stores on SQLite, PostgreSQL and live SQL Server 2022; sweep,
  erasure, audit chain hashes, signals and metrics.
- Kit: malformed challenges, no resend before confirmation, resume with the
  same request id and key, ticket never in a browser answer, receipt or log,
  loop guard, lost resumed answer, provider redirect; `ConfirmDialog` tests
  in both locales; contract tests against a real 0.34 host.

### Delivery plan

- **Tasselli 0.34.0**, in one phase: every piece above, the `[Obsolete]`
  marks and the rewritten guide.
- **Kit minor after 0.4.3**, once 0.34.0 is published for its contract
  tests: every Kit piece above.
- Later, not scheduled: see [Future possibilities](#future-possibilities).

## Security considerations

The phrase stops a client from skipping or rewriting the confirmation and
the person from acting on the wrong resource. It does nothing against an
attacker who holds the session, since the challenge shows it; that is the
job of the assurance requirement and its fresh factor.

| Threat | Effect if unhandled | Control in this design |
| --- | --- | --- |
| Phrase spoofing by the client | A client sends its own expected phrase or skips the dialog | The expected phrase is resolved on the server after authorization and stored as a digest; the client sends only what was typed. No ticket without the server check, no effect without a ticket. |
| Replay of a ticket | One confirmation performs the effect twice | One conditional update per ticket; a consumed ticket never yields a second effect, and another digest raises `tasselli.action.ticket.replay`. |
| Payload swap after confirmation | The person confirms one body; another is executed | The digest covers resources, version, payload and operation key; the consume recomputes it inside the transaction. Any change answers a fresh challenge. |
| Cross-session, cross-user or cross-tenant ticket | A ticket leaks to or is reused by another principal | Subject, session, selected context and admitted tenant are in the digest and the row; a foreign use is refused, audited as `ActionTicketRejected` and signalled. |
| Lost response after consume | The person cannot tell whether the effect happened, or retries into a second effect | Consume and effect commit together; the same ticket and key answer `AlreadyCompleted`, the Kit reads state instead of resending, and a rollback leaves the ticket usable. |
| Brute force of the phrase | Scripted guessing of a resource name | The name is shown, so guessing gains nothing; attempts, lock and cooldown still bound loops and keep metrics meaningful. |
| Brute force of a password | Guessing through the confirmation flow | The verification endpoint takes no password. Passwords go to `/reauthentication/password` under its existing attempt limiter. |
| Enumeration through challenge errors | Learning that a resource or another user's challenge exists | The resolver's null answers the product's 404 before any challenge. Unknown, foreign, expired, verified and locked challenge ids share one 409 answer. |
| Ticket leak in logs | A logged ticket is used by someone else | Redacted `ToString()`, no Tasselli logging of the header, digest-only storage, no ticket in the browser with the Kit, and the session binding makes a leaked ticket useless elsewhere. |
| Race with revocation | A session revoked during confirmation still acts | Session validation per request, a short ticket lifetime, and a consume that re-checks the session and security version when the identity tables share the transaction; otherwise the window is bounded by `TicketLifetime`. |
| BFF retry loop | The Kit resends a write or prompts forever | No resend without confirmation, the ticket sent at most once, the loop guard after two fresh challenges, and the challenge limit on the server. |
| Proof spent on the wrong action | A step-up proof for one action is used on another | On a confirmation endpoint the proof is accepted only by the verification endpoint for one challenge; the step-up header on the action endpoint is refused. |
| Consume forgotten in the handler | The effect runs without spending the ticket | The filter's after-check logs, signals `tasselli.action.unconsumed` and throws in Development. |
| Store unavailable | Confirmation skipped | Fail closed: issuance, verification and consume answer 503, and the handler's transaction rolls back. |

An unauthenticated caller learns nothing: every route needs a session.

## Drawbacks

- One extra round trip and a dialog on every protected action.
- Handlers must call the consume inside their transaction; the after-check
  sees a forgotten call only after the effect happened.
- The resolver runs twice per action, and every confirmable resource needs
  a meaningful version.
- Two new tables and a migration per adopting host; no MVC support in 0.34.
- The phrase adds friction without stopping a stolen session, which can
  mislead teams into treating it as a security control.

## Rationale and alternatives

- **Step-up alone.** A proof binds only subject and session, so it cannot
  express "this action on this resource with this body".
- **Bind the proof itself to the operation.** That would change every
  step-up route and the Kit's proof handling; a separate ticket leaves
  proofs as they are and adds the binding where the action is known.
- **Hash method, path and body.** Equivalent requests hash differently,
  irrelevant fields break confirmation, and inputs outside the body are
  missed.
- **Consume in the filter, before the handler.** A rolled-back effect would
  spend the ticket and a lost response would have nothing to match.
- **Client-only typed phrase, as in Kit 0.4.3.** Kept as a typing aid; it
  cannot be enforced.
- **Reuse `RequireAuthConfirmationError` as is.** Its method, path and body
  binding, relative expiry, `Auth.` code and exclusive mode contradict the
  rules above; only the error type value is kept.
- Without this change each product keeps building its own challenge store
  and BFF handling.

## Prior art

- **GitHub sudo mode** asks for recent authentication before sensitive
  account actions and accepts methods other than a password. Separately,
  deleting a repository asks the person to type its name. The two checks
  are independent, as here, and are not published as an HTTP contract.
- **AWS** offers deletion or termination protection on several resource
  types, and its console asks for a typed confirmation on many destructive
  actions. The protection is a resource attribute, not a per-request ticket.
- **Stripe idempotency keys** let a client retry a write and receive the
  first result instead of a second effect. The ticket binds the same kind
  of key; the stored response stays with the product.
- **RFC 9470 (OAuth 2.0 Step Up Authentication Challenge)** lets a resource
  server say that the token's authentication is too old or too weak, with
  `acr_values` and `max_age`. The challenge here carries the same kind of
  requirement but is bound to one action and answered with a one-use ticket.
- **OWASP transaction authorization guidance** asks that the person
  acknowledge the significant transaction data and that the server protect
  it until execution; the binding digest is that protection.

Sources:
[GitHub sudo mode](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/sudo-mode),
[RFC 9470](https://www.rfc-editor.org/rfc/rfc9470),
[RFC 8785](https://www.rfc-editor.org/rfc/rfc8785),
[Stripe idempotent requests](https://docs.stripe.com/api/idempotent_requests),
[OWASP transaction authorization](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html).

## Unresolved questions

1. Phrase always required, or per action? Recommended: per action
   (`ActionPhrase`), acknowledgement-only allowed; it is noise on exports.
2. Ticket lifetime? Recommended: 2 minutes (30 seconds to 10 minutes, at
   most `StepUpMaximumAge`); the BFF uses it at once, so longer only leaks.
3. Can one ticket cover a batch? Recommended: yes, through `Batch`, capped
   by `MaximumBatchSize` (100), with the count shown and every resource and
   version in the digest. Larger jobs confirm a server-side selection id.
4. Can a challenge require several factors? Recommended: no. One assurance
   level (MultiFactor, PhishingResistant) already expresses strength; two
   proofs in sequence add friction without a threat they clearly stop.
5. Does a host without EF get an in-memory store? Recommended: no. One-use
   and attempt limits do not hold across nodes or restarts, and the consume
   must join the business transaction. Tests use SQLite.
6. Deprecate or reuse `ConfirmationMode` and `RequireAuthConfirmationError`?
   Recommended: `[Obsolete]` in 0.34.0, removal in the next breaking
   release; `ErrorType.RequireAuthConfirmation` (5) carries the new error.
7. Should impersonation ever confirm on the target's behalf? Recommended:
   no in 0.34; revisit only with a staff-specific policy and audit.
8. Should the filter offer a transaction it owns, for handlers that write
   only through the scoped context? Recommended: not in 0.34; the explicit
   consume keeps the transaction boundary visible.
9. Should an elevation window satisfy the assurance part? Recommended: only
   with `AllowElevation`, off by default, as in `RequireTasselliAssurance`.

## Future possibilities

- An MVC action filter and attribute with the same policy.
- An idempotency receipt store, so `AlreadyCompleted` returns the first
  answer without product code.
- Four-eyes approval, for example to remove the last administrator.
- Out-of-band confirmation by mail or push for native clients.
- Confirmation for machine credentials and MCP tools, once a confirmation
  there can be bound to a human session.
