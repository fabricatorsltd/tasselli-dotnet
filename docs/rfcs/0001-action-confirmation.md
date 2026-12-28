# RFC 0001: Confirm an action and reauthenticate its user

- Status: Implemented
- Target version: 0.34.0
- Created: 2026-11-17
- Discussion: None (moved from docs/engineering)
- Tracking issue: [#2](https://github.com/fabricatorsltd/tasselli-dotnet/issues/2)
- Supersedes: None
- Superseded by: None

## Summary

Tasselli ships wire contracts for action confirmation but no enforcement.
In 0.34.0 an endpoint declares an action with
`RequireTasselliActionConfirmation`, a description of the request, a
resolver for the resource, and two combinable requirements: a typed,
server-resolved phrase and recent authentication. A request without a valid
ticket gets a no-store 403 challenge and has no effect. The client answers
it at a verification endpoint, with the phrase and, when needed, a proof
from the existing step-up routes, and receives a short-lived, one-use ticket
bound to the user, session, tenant, action, resource version, payload and
operation key. The handler consumes the ticket next to its business effect.
In the Kit minor after 0.4.3 the BFF holds challenge and ticket,
`ConfirmDialog` handles the challenge, and the browser resumes the request
only after the person confirms.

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
  `X-Tasselli-Action-Ticket` when the browser resumes the original request.
- **Request part:** what the request asks for, computed from the request
  alone: identity, action, target ids, payload and operation key.
- **State part:** what the server found when it resolved the targets:
  versions, phrase and admitted tenant.
- **Operation key:** the request's `Idempotency-Key`.

### Two independent requirements

1. **Intent confirmation:** display the actual action and resource and,
   per action, require its current name or another exact server-defined
   phrase, or only an acknowledgement. The phrase reduces unintended
   actions; it is not an authentication factor.
2. **Recent authentication:** one assurance level and a maximum age, met
   through the account's actual methods: password when present, passkey,
   TOTP or an admitted identity provider. A nonexistent local password is
   never asked of an SSO or passkey-only user.

They combine freely: a tenant deletion may need a typed name and
phishing-resistant authentication within 5 minutes, an export only recent
authentication. Products own the policy, admission and business effect.

### Mark an endpoint

```csharp
builder.Services.AddDbContext<AppDbContext>(configure);        // scoped, for the consume
builder.Services.AddDbContextFactory<AppDbContext>(configure); // singleton, as the access chain needs
builder.Services.AddTasselliActionConfirmation();
builder.Services.AddTasselliActionConfirmationStore<AppDbContext>();
// OnModelCreating: see "Required mappings" below.

app.UseRouting();
app.UseTasselliActionConfirmation(); // guard, capability flag, action name check
app.MapTasselliIdentity(); // maps POST /action-confirmations/verify too

app.MapDelete("/projects/{id:guid}", DeleteProjectAsync)
    .RequireTasselliPermission("projects.delete")
    .RequireTasselliActionConfirmation("project.delete", action =>
    {
        action.Phrase = ActionPhrase.DisplayName;
        action.Assurance = new(AuthenticationAssurance.MultiFactor, TimeSpan.FromMinutes(5));
        action.Describe = context => new ActionRequest(
            [new("project", context.Argument<Guid>(0).ToString())],
            ActionPayload.Create().Add("purge", context.Argument<bool>(1)));
        action.Resolve = async (context, request, ct) =>
        {
            var db = context.Services.GetRequiredService<AppDbContext>();
            Guid id = context.Argument<Guid>(0);
            Project? project = await db.Projects.AsNoTracking()
                .SingleOrDefaultAsync(item => item.Id == id, ct);
            if (project is null || !Projects.CanDelete(context.User, project))
                return null; // 404, the same answer as an unknown id
            return new ActionState([new(project.Version.ToString(), project.Name)])
            { TenantId = project.TenantId };
        };
    });

static async Task<IResult> DeleteProjectAsync(
    Guid id, bool purge, AppDbContext db, HttpContext http, CancellationToken ct)
{
    await using var transaction = await db.Database.BeginTransactionAsync(ct);
    // Read first: a later change of the row makes the save fail.
    Project? project = await db.Projects.SingleOrDefaultAsync(item => item.Id == id, ct);
    if (project is null)
        return Results.NotFound();
    // Re-runs Resolve in the transaction and consumes the ticket there.
    await http.ConsumeTasselliActionTicketAsync(ct);
    if (purge)
        db.Projects.Remove(project);
    else
        project.Archived = true;
    await db.SaveChangesAsync(ct);
    await transaction.CommitAsync(ct);
    return Results.NoContent();
}
```

### What the person sees with the Kit

The page wraps the button in `ConfirmDialog` with `confirmable` set. When the
host advertises the capability, pressing it opens the dialog and runs the action
at once, which is safe because a request without a ticket has no effect and a
host refuses it outright on an endpoint without an action; the BFF keeps the
challenge, and the dialog shows only the server's data: "Delete project Billing
API", a field "Type Billing API to confirm" and the step-up methods the account
has. There is no generic "Are you sure?" step before it. After the person types
and verifies, the dialog runs the action again; the BFF attaches the ticket to
that request. A cancelled dialog sends nothing; a script without the dialog gets
the challenge, and nothing is deleted.

## Reference-level explanation

Not implemented: everything below is new unless a path is cited as
existing. Out of scope: an idempotency receipt store, MVC filters,
four-eyes or out-of-band confirmation and machine credentials (see
[Future possibilities](#future-possibilities)).

### Current source boundaries

- Legacy contracts: `ConfirmationMode` and `RequireAuthConfirmationError`
  (`src/Tasselli.Kernel/Common/`), code `Auth.ConfirmationRequired`,
  `ErrorType.RequireAuthConfirmation = 5`, mapped to 403 in
  `src/Tasselli.Kernel.AspNetCore/ErrorHttpStatus.cs` and listed as a
  `JsonDerivedType` on `Error` (`Error.cs`). Nothing in `src/` issues or
  checks them; the Kit mirrors the numeric value in its testing helpers.
- Error codes: `Authentication.*` codes are string literals in
  `StrongAuthenticationException.ClientError` (Application) and
  `IdentityEndpoints.Describe`, not Kernel constants. `ErrorHttpStatus`
  maps by subtype, then by `ErrorType`. The serializer behind
  `TasselliDenials` has no `AddErrorPolymorphism()`, so a denial written
  outside the identity routes can carry only a subtype listed as a
  `JsonDerivedType` on `Error`. Derived members serialize before `code`,
  `description` and `type`, and `DateTimeOffset` as `+00:00`
  (`ErrorWireShapeTests`).
- Packages: `Tasselli.Authentication.AspNetCore` and
  `Tasselli.Authentication.EntityFrameworkCore` do not reference each other;
  both reference `Tasselli.Authentication`. The EF package has no hosting
  dependency, no Authentication package hosts a background service, and the
  AspNetCore package has no `InternalsVisibleTo`.
- Assurance: `StrongAuthenticationService` redeems purpose-bound, one-use
  StepUp proofs (`RedeemStepUpAsync`) and checks the session with
  `RequireCurrentAssuranceAsync` against `StepUpMaximumAge`
  (`src/Tasselli.Authentication/TasselliIdentityOptions.cs`, default 10
  minutes, 30 seconds to 1 day), registered by `AddTasselliIdentity`. Both
  also apply the host step-up policy (`StepUpAssurance`), so the effective
  requirement can exceed the endpoint's. Proofs live `CompletionLifetime`
  (1 minute).
- `RequireTasselliAssurance` and `AcceptTasselliStepUp`
  (`src/Tasselli.Authentication.AspNetCore/TasselliAssurance.cs`) replace
  the endpoint's request delegate, so they run before model binding and
  every endpoint filter. They redeem `X-Tasselli-Step-Up` after
  authorization, fold `TasselliAssuranceMetadata` entries (strictest level,
  shortest age, in a private `Fold`) and answer 401
  `Authentication.StepUpRequired` or `Authentication.ReauthenticationRequired`
  when unmet. Impersonation is refused with `ImpersonationActions.StepUp`
  unless `AllowImpersonation()`; a proof is never accepted inside it.
- Proof sources (`docs/content/identity-http.md`): `/step-up/totp`,
  `/step-up/passkey`, `/reauthentication/password` and, since 0.33.0,
  `/reauthentication/external/*` (`TasselliOidcReauthentication`), each
  under its own limits. Elevation (`ElevationLifetime`) is off by default.
- Step-up methods: `/state` lists them in `stepUp.methods` as `passkey`,
  `totp`, `recovery` and `primary`; for `primary` the `reauthentication`
  block says whether a password exists and which providers reauthenticate
  (`AuthenticationStateService.cs`).
- One-use tokens: an `OneTimeIntentService` token is 66 characters: the row
  Guid as base64url (22, the selector), a dot and a 43-character secret
  from `AuthenticationRules.Token()`. Only the secret is stored, as
  `AuthenticationRules.Hash("one-time-intent:" + secret)`, 64-character
  lowercase hex SHA-256 like every digest column; the internal `TryParse`
  checks the format and the comparison is constant-time. It consumes with
  one conditional update, on its own connection, as factor and session
  operations do.
  `EfActionLimiter<TContext>` instead runs on the host's scoped context,
  requires the caller's transaction and refuses pending changes
  (`EfActionLimiter.cs`). `IActionLimiter` has no check-only operation: a
  successful `TryAcquireAsync` always spends a unit.
- Idempotency: Tasselli .NET has no server-side idempotency receipt. The
  Kit transport sends `Idempotency-Key` only on routes marked idempotent,
  and `retry: 'idempotent'` excludes step-up writes (`ceremonies.ts`).
- Audit: `authentication_audit` rows with `Authentication.*` codes, written
  by the private `AddAuditAsync` of `EfStrongAuthenticationStore<TContext>`
  and chained with the access chain. The chain partition comes from a
  tracked session row, and access observers are called only after the
  context's writes commit. The sealer, export and verify recompute content
  hashes on the identity context of `AddTasselliAccessChain<TIdentity>`.
  `AccessAuditContent.ComputeHash` adds the inspection digest only when a
  detail row exists, so older hashes stay valid. Subject erasure keeps
  audit and inspection detail rows unchanged. `AddTasselliAccessChain`
  registers singletons that need a singleton `IDbContextFactory<TContext>`.
- Detection: `ISecuritySignalWriter` with the reserved prefixes `tasselli.`,
  `fab.`, `decoy.` and `honeypot.`; a rule matches
  `[a-z0-9]+(\.[a-z0-9-]+)+`, so an underscore makes the writer drop it
  (`src/Tasselli.Application/Security/Detection/SecurityRules.cs`).
- Kit 0.4.3: `ConfirmDialog` and `confirm.ts` (`typed` phrase supplied by
  the page and checked only in the browser, `runAction` catching a step-up
  refusal from the action and running it again), `stepup.ts`
  (`ProviderReturn` with a string `resume` record in `sessionStorage`), and
  the BFF `elevation.ts` (a held proof is marked used before it is sent and
  never reaches the browser) and `ceremonies.ts` (receipts, request ids).

### Decisions

Settled during review, so no longer open:

- The phrase is a per-action policy, and acknowledgement-only is allowed.
- The ticket lives 2 minutes by default, 30 seconds to 10 minutes, never
  above `StepUpMaximumAge`.
- One ticket covers a batch of up to 100 targets.
- A challenge carries one assurance level, never several factors.
- No in-memory store: one-use, limits and the consume need a durable,
  shared database.
- `ConfirmationMode` and `RequireAuthConfirmationError` are deprecated.
- No confirmation inside impersonation.
- The filter never owns the business transaction.
- An elevation window counts only with `AllowElevation`.
- The legacy contracts are removed in 0.36.0.
- The BFF holds the original body for a provider redirect, bounded by
  `ChallengeLifetime` and treated as personal data in the context store.
- The challenge window stays approximate; attempts and cooldown are exact.

Settled when the design was mapped onto the code:

- Digests are 64-character lowercase hex SHA-256 (`AuthenticationRules.Hash`)
  with a purpose prefix per input; canonical JSON has no numbers, so the
  version is the string `"v": "1"`.
- The ticket reuses the one-time intent format, parser and constant-time
  check; only its secret is hashed, under `action-ticket:`.
- An unmet assurance at verification answers as the assurance wrapper does.
- `AddTasselliIdentity` is a prerequisite too.
- Three Kernel subtypes carry extra members; every other code is a plain
  error, and `ErrorHttpStatus` gains no entry.
- The challenge sample is what the existing serializer writes.
- Erasure deletes confirmation rows and keeps audit and detail rows.
- `methods` uses the `/state` vocabulary.
- The sweep is a hosted service in the AspNetCore package over the store
  port; the EF package gains no hosting dependency.
- The host registers a scoped context and a singleton factory.
- The signal is `tasselli.action.not-configured`.
- The assurance wrapper skips action endpoints; the filter enforces the
  fold of the policy, the endpoint and group metadata and the host step-up
  policy.
- The convention adds no authorization policy; the filter authenticates the
  session scheme itself.
- Product records and the store port live in `Tasselli.Authentication`, the
  filter and the consume in the AspNetCore package, the store in the EF
  package.
- The consume reuses the handler arguments kept in the feature.
- The consume writes its audit through the existing store code and calls
  access observers only when it owns the transaction.
- The identity context maps the action detail table when the access chain
  is on, and the action digest enters hashes and exports only when present.
- The action filter runs outermost among the endpoint's filters.
- Action names are checked for uniqueness when the app starts.
- The guide gets an Italian copy.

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
    public int MaximumBatchSize { get; set; } = 100;             // targets per request, 1 to 100
    public int MaximumPayloadBytes { get; set; } = 16 * 1024;    // canonical form, 1 KB to 64 KB
    public TimeSpan Retention { get; set; } = TimeSpan.FromDays(1);            // 1 hour to 30 days, see the sweep
    public Func<HttpContext, Error, int, Task>? WriteDenial { get; set; }      // null: ResultEnvelope
}
```

Header names follow `TasselliAssuranceOptions`; an operation key follows
the Kit pattern (`[A-Za-z0-9_-]`, 16 to 128) or answers 400
`Authentication.InvalidInput`. Values out of bounds fail at start, and so
does `AddTasselliActionConfirmation` without `AddStrongAuthentication`,
`AddTasselliIdentity` (for `StepUpMaximumAge` and the verification route),
`AddTasselliSessionHttp` and `AddTasselliAssurance`.

### Endpoint convention and policy

Layering: `ActionTarget`, `ActionRequest`, `ActionTargetState`,
`ActionState`, `ActionPayload`, the JCS writer, the digest functions and
the store port `IActionConfirmationStore` live in `Tasselli.Authentication`,
namespace `Tasselli.Authentication.ActionConfirmation`, with no ASP.NET
dependency. `Tasselli.Authentication.EntityFrameworkCore` implements the
port. The options, policy, `ActionResolutionContext`, metadata, filter,
guard middleware and consume extension live in
`Tasselli.Authentication.AspNetCore`.

```csharp
public enum ActionPhrase { None = 0, DisplayName = 1, Custom = 2 }

public sealed class ActionConfirmationPolicy
{
    public ActionPhrase Phrase { get; set; }             // None: acknowledgement only
    public bool PhraseCaseSensitive { get; set; }        // false
    public AssuranceRequirement? Assurance { get; set; } // null: no fresh authentication
    public bool AllowElevation { get; set; }             // false
    public bool RequireOperationKey { get; set; }        // false
    public Func<ActionResolutionContext, ActionRequest>? Describe { get; set; } // required, no I/O
    public ActionResolver? Resolve { get; set; }         // required
}

public delegate ValueTask<ActionState?> ActionResolver(
    ActionResolutionContext context, ActionRequest request, CancellationToken cancellationToken);

public sealed class ActionResolutionContext
{
    public HttpContext Http { get; }
    public ClaimsPrincipal User { get; }
    public IServiceProvider Services { get; }
    public bool InTransaction { get; }   // true when called by the consume
    public T Argument<T>(int index);     // bound handler arguments, kept by the filter
}

public sealed record ActionTarget(string Kind, string Id);
public sealed record ActionRequest(ImmutableArray<ActionTarget> Targets, ActionPayload Payload);

public sealed record ActionTargetState(string Version, string DisplayName);
public sealed record ActionState(ImmutableArray<ActionTargetState> Targets) // same order as the request
{
    public string? TenantId { get; init; }  // the admitted tenant
    public string? Phrase { get; init; }    // ActionPhrase.Custom only
}

public sealed class ActionPayload // typed builder; nothing else reaches the digest
{
    public static ActionPayload Create();
    public ActionPayload Add(string name, string? value); // valid UTF-16 only
    public ActionPayload Add(string name, bool value);
    public ActionPayload Add(string name, long value);    // invariant string
    public ActionPayload Add(string name, decimal value); // invariant string, trailing zeros removed
    public ActionPayload Add(string name, Guid value);    // lowercase "D"
    public ActionPayload Add(string name, DateTimeOffset value); // UTC, "O" format, 7 fractional digits
    public ActionPayload Add(string name, ActionPayload value);
    public ActionPayload Add(string name, IEnumerable<ActionPayload> values);
}

// Endpoint metadata: TasselliActionConfirmationMetadata(Action, Policy).
public static TBuilder RequireTasselliActionConfirmation<TBuilder>(
    this TBuilder builder, string action, Action<ActionConfirmationPolicy> configure)
    where TBuilder : IEndpointConventionBuilder;

public static Task ConsumeTasselliActionTicketAsync(
    this HttpContext http, CancellationToken cancellationToken = default);
```

Validation at start: `action` 1 to 64 of `[a-z0-9.-]`; `Describe` and `Resolve`
set; `Assurance` age at most `StepUpMaximumAge`; one action per endpoint; the
endpoint has a minimal API handler whose data source builds its endpoint filters
(MVC fails in 0.34); it maps only methods other than GET, HEAD, OPTIONS and
TRACE and does not accept every method, since those skip the session's CSRF
check; and no `AcceptTasselliStepUp` on the endpoint or any of its groups.
Action names are unique per host: `UseTasselliActionConfirmation()` reads the
endpoint data sources once every endpoint is mapped (`ApplicationStarted`, or
the first request before it), as `HoneypotGuard` does; a duplicate is logged as
critical and every request fails.

Values: `Kind` 1 to 64 of `[a-z0-9.-]`, `Id` 1 to 128 characters, 1 to 100
targets, `Version` 1 to 64 (the product's concurrency token as text),
`DisplayName` and `Phrase` 1 to 200 characters of plain text, `TenantId` at
most 128. `ActionPayload` names are 1 to 64 characters and unique per
object. `Add` throws `ArgumentException` at the call for a duplicate name or
a name or string with a lone surrogate, and numbers travel as strings, so
JCS sees no number at all. A built payload therefore cannot fail
canonicalisation; only its size can, above `MaximumPayloadBytes` (400
`Authentication.InvalidInput`). `Describe` returning more than
`MaximumBatchSize` targets is 400 `Authentication.InvalidInput`; `Resolve`
returning a different number of target states than targets is a 500 with
an error log naming the action. A `Resolve` result of null means "not
found or not allowed": the endpoint answers an empty 404 with `no-store`
before any challenge, so an inaccessible resource is never named.

### Filter order

The convention adds an endpoint filter factory and no authorization policy
of its own. The filter runs after routing, authentication, authorization,
the antiforgery gate and model binding, and before the handler. The
convention inserts it first among the endpoint's filters, so it is the
outermost filter, and group filters that read `IAssuranceVerifiedFeature`, such as
the audit reveal guard, run inside it. Where ASP.NET Core cannot place it
first, startup refuses an action on an endpoint that also has group
filters. The assurance wrapper in `TasselliAssurance.cs` sees
`TasselliActionConfirmationMetadata` and calls the next delegate at once,
so the steps below own enforcement, the step-up header and impersonation.

1. Authenticate `InteractiveSessionDefaults.Scheme` in the filter. No
   session and no other authenticated identity answers 401
   `Authentication.Unauthorized`; an identity from another scheme, such as
   an API key, answers 403 `Authentication.ActionConfirmationUnavailable`.
   Refuse impersonation (see [Composition](#composition)).
2. Read at most one ticket and one operation key (the key required with
   `RequireOperationKey`), otherwise 400 `Authentication.InvalidInput`.
3. Run `Describe` and compute the request digest.
4. With a ticket, look its row up by selector before anything else, read
   only. When the secret matches, the row belongs to this session and is
   consumed, and the stored request digest equals this one, answer 409
   `Authentication.ActionAlreadyCompleted` with the confirmation id and the
   consumed instant, whatever the resource looks like now. When the row is
   consumed and the request digest differs, raise
   `tasselli.action.ticket.replay` and continue as without a ticket.
5. Run `Resolve` and compute the state digest.
6. Without a usable ticket, issue a challenge. With one, check both digests,
   the session and the assurance age; a state mismatch answers a fresh
   challenge with reason `changed`, and no signal. On success set
   `IActionConfirmationFeature`, which keeps the handler arguments for the
   consume, and `IAssuranceVerifiedFeature` with the folded requirement,
   call the handler and clear both afterwards.
7. After the handler returns without an exception and without a consume,
   unless its result, unwrapped through `INestedHttpResult` (as
   `Results<T1, T2>` needs), reports a status of 400 or more through
   `IStatusCodeHttpResult`, log an error, emit `tasselli.action.unconsumed`
   and, in Development, throw. The filter sees the result before it
   executes, so this check is about the handler's code path, not the final
   status; a handler that streams or redirects must consume before it
   returns its result.

### Binding canonicalisation

Both digests are `AuthenticationRules.Hash` (64-character lowercase hex
SHA-256) over a purpose prefix and RFC 8785 (JCS) canonical JSON:
`action-request:` and `action-state:`. .NET has no JCS serializer; the
typed payload keeps the input to strings, booleans, null, objects and
arrays, and the version member is the string `"1"`, so the documents hold
no number and Tasselli implements the subset itself with no new
dependency.

```json
{ "v": "1", "part": "request",
  "authority": "identity", "user": "8d3f...", "session": "5b1e...",
  "context": "team-7", "action": "project.delete",
  "targets": [{ "kind": "project", "id": "4f2a..." }],
  "payload": { "purge": true },
  "operation": "Hash(\"action-operation:\" + key), or null" }

{ "v": "1", "part": "state",
  "tenant": "acme", "versions": ["17"], "phrase": "Billing API" }
```

- The request part comes from the validated session (`SessionState.Id`,
  `ContextId`), the action, `Describe` and the operation key. It never
  needs the database, so a lost-response retry can be recognised after the
  resource is gone. Raw method, path, query string and body bytes are never
  hashed: `Describe` puts the significant inputs, query included, in the
  payload by meaning.
- The state part comes from `Resolve`. Under `DisplayName` the phrase is the
  display name and is hashed; under `None` it is null. A renamed or changed
  resource therefore changes the state digest even if the product forgot to
  bump its version.
- Targets are sorted by kind and id before hashing, and the versions follow
  that order.
- Other digests use the same function and their own prefix: the phrase is
  `Hash("action-phrase:" + challengeId + "\n" + normalizedPhrase)`, a target
  id in the audit detail row `Hash("action-target:" + id)`, and the ticket
  secret `Hash("action-ticket:" + secret)`.

### Errors

The three errors that carry members are Kernel records, each a
`JsonDerivedType` on `Error`, so every serializer writes them, the one
behind `TasselliDenials` included:

| Code | Carrier | Status |
| --- | --- | --- |
| `Authentication.ActionConfirmationRequired` | `ActionConfirmationRequiredError`, `ErrorType.RequireAuthConfirmation` (5) | 403 |
| `Authentication.ActionPhraseMismatch` | `ActionPhraseMismatchError`, Failure, `AttemptsLeft` | 400 |
| `Authentication.ActionAlreadyCompleted` | `ActionAlreadyCompletedError`, Conflict, `ConfirmationId` (string), `ConsumedAt` (`DateTimeOffset`) | 409 |
| `Authentication.ActionConfirmationUnavailable` | Forbidden; Failure when the store or the pipeline is unavailable | 403; 503 when the store or the pipeline is unavailable |
| `Authentication.ActionChallengeExpired` | Conflict | 409 |
| `Authentication.ActionConfirmationNotConfigured` | Failure | 400 |
| `Authentication.InvalidInput` | Failure | 400 |
| `Authentication.ActionConfirmationLimit` | `RetryAfterError` | 429 |

`ErrorHttpStatus` needs no new entry. Codes stay string literals where the
repository keeps the other `Authentication.*` codes; only the three records
declare theirs as `DefaultCode`.

### The challenge

A request without a usable ticket answers 403 with `Cache-Control: no-store`
and a `ResultEnvelope` whose error is the new `ActionConfirmationRequiredError`
(`ErrorType.RequireAuthConfirmation`, value 5, reused). The sample is what
the existing serializer writes: derived members before `code`,
`description` and `type`, enums as camel-case strings (the repository's
`Name<TEnum>` helper) and instants as `DateTimeOffset` with `+00:00`:

```json
{
  "isSuccess": false,
  "error": {
    "challengeId": "q3J0Q2xkYm9yZ2l4aWV6Yw",
    "action": "project.delete",
    "reason": "required",
    "resource": { "kind": "project", "displayName": "Billing API" },
    "count": 1,
    "phrase": { "text": "Billing API", "caseSensitive": false },
    "assurance": { "level": "multiFactor", "maximumAgeSeconds": 300 },
    "methods": ["passkey", "totp"],
    "attemptsLeft": 5,
    "expiresAt": "2026-12-04T10:05:00+00:00",
    "code": "Authentication.ActionConfirmationRequired",
    "description": "This action needs confirmation.",
    "type": 5
  },
  "traceId": "..."
}
```

- `phrase` and `assurance` are null when not required. `reason` is
  `required`, `expired` (ticket expired or unknown), `changed` (state no
  longer matches) or `stale` (authentication older than the age at use).
- `assurance` is the effective requirement: the policy folded with every
  `TasselliAssuranceMetadata` on the endpoint and its groups and with the
  host step-up policy (`StepUpAssurance`), so it is what verification will
  demand.
- `methods` lists the step-up methods that meet that level for this
  account, in the vocabulary of `stepUp.methods` in `/state`: `primary`,
  `totp` and `passkey`. For `primary` the client reads the state's
  `reauthentication` block (password, providers). A level the account
  cannot meet with an enrolled factor answers the existing 403
  `Authentication.MfaSetupRequired`.
- `count` is the number of targets; a batch shows the first one only.
- Limits are read from the confirmation rows themselves (see
  [Limits and transactions](#limits-and-transactions)); in cooldown or over
  `ChallengesPerWindow` the answer is 429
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
3. Compare the phrase with the stored digest. Both sides lose the invisible
   characters, have one space for every run of white space, are NFC, trimmed
   and, unless `PhraseCaseSensitive`, case-folded with the invariant
   culture before hashing. A mismatch spends an attempt: 400
   `Authentication.ActionPhraseMismatch` with `attemptsLeft`; the last one
   locks the challenge and starts the cooldown (429). The proof is not
   redeemed on a mismatch.
4. Assurance: the session's own authentication, the elevation window with
   `AllowElevation`, or the proof through `RedeemStepUpAsync`, against the
   effective requirement. Otherwise 401 `Authentication.StepUpRequired` or
   `Authentication.ReauthenticationRequired`, 400
   `Authentication.InvalidProof` or 409 `Authentication.Conflict`, as on the
   assurance wrapper.
5. One conditional update (Open, unexpired, attempts left) marks it
   verified with the ticket digest and the authentication instant and level,
   and writes `Authentication.ActionConfirmed`.

Answers follow the other identity routes (`ResultEnvelope`, `no-store`,
CORS, CSRF or binding header); no restricted or Recovery session passes.

### The ticket

The ticket has the one-time intent format: the selector, which is the row
Guid as base64url (22 characters) and also the challenge id, a dot and a
43-character secret from `AuthenticationRules.Token()`. Only the secret is
stored, as `Hash("action-ticket:" + secret)`, valid for `TicketLifetime`.
The filter parses it with the internal `OneTimeIntentService.TryParse` and
compares digests in constant time, as `OneTimeIntentService` does. Its
`ToString()` is redacted, Tasselli never logs the header, and the BFF never
forwards it to the browser.

### Consume

`ConsumeTasselliActionTicketAsync` re-runs `Resolve` with
`InTransaction = true` and the handler arguments kept in
`IActionConfirmationFeature`, so `ActionResolutionContext.Argument<T>`
returns what the filter saw. It recomputes the state digest and, through
`IActionConfirmationStore`, executes one conditional update: row id, secret
digest, subject, session, both digests, state Verified, ticket not expired,
not consumed. It sets the consumed instant and adds the
`Authentication.ActionTicketConsumed` audit row and its detail row on the
same context. When the identity tables share that database, the update also
requires the session unrevoked and the account security version stored at
verification.

The audit goes through a new partial of `EfStrongAuthenticationStore<TContext>`
that reuses the private `AddAuditAsync` and passes the session's
`ContextId` as the chain partition input, since the consume tracks no
session row. The consume refuses pending changes on the context, then saves
its own audit and chain rows there, so they never flush with the product's
save.

- **Inside a transaction** (the normal case): the consume joins the
  transaction open on the scoped context, as `EfActionLimiter` does. A
  rollback rolls the consume back and the ticket stays usable until it
  expires. Access observers are not called: the consume cannot know when
  the host commits. The rows are still written and chained.
- **Without a transaction** (allowed, for exports and other effects that are
  not database writes): the consume opens and commits its own transaction
  before the effect, then calls the access observers. A failure after it
  spends the ticket, and the person confirms again.
- **Lost race:** when the conditional update matches no row, the consume
  re-reads it. Consumed with the same request digest: it throws
  `ActionAlreadyCompletedException`, which the filter answers as 409
  `Authentication.ActionAlreadyCompleted`. Anything else throws
  `ActionConfirmationException`, answered after the transaction is disposed
  with a fresh challenge (`changed` or `expired`).

The `Resolve` run inside the transaction is the authoritative check of
permission and resource state; Tasselli does not lock product rows, so the
product's own update keeps its optimistic version check.

Database per tenant: when the business tables live in a tenant database and
the confirmation table in the host database, the consume cannot share the
transaction. The host maps the tables in the tenant context, or uses the
no-transaction form and accepts that a rollback after the consume spends
the ticket.

### Limits and transactions

`IActionLimiter` is not used: it cannot check without spending and needs
the caller's transaction. The limits live on the confirmation rows:

- **Attempts and lock:** `attempts` and `state` on the challenge row,
  changed by the verification's conditional updates.
- **Cooldown:** a Locked row of the subject and action whose `locked at` is
  younger than `Cooldown`. Checked at issuance and at verification, so a
  replacement challenge does not reset it.
- **Challenge window:** the count of the subject's rows for the action
  created within `ChallengeWindow`, read through the (account key, action,
  created) index at issuance. Concurrent issuance by one subject can exceed
  the count by the number of requests in flight; the attempts per challenge
  and the cooldown stay exact.

Contexts:

| Step | Context | Transaction |
| --- | --- | --- |
| Issuance | a new `TContext` from `IDbContextFactory<TContext>` | its own, committed before the 403 is written, so the challenge survives the request's rollback |
| Verification | a new `TContext` from the factory | its own; the attempt, lock and ticket writes are conditional updates |
| Filter ticket check | a new `TContext` from the factory | none, read only |
| Consume | the scoped `TContext` | the caller's, or its own when none is open |

The host therefore registers both: `AddDbContext<TContext>` for the scoped
context of the consume, and `AddDbContextFactory<TContext>` with its
default singleton lifetime, which the access chain singletons also need.

### Composition

- **Assurance and step-up.** The policy's `Assurance` is folded with every
  `RequireTasselliAssurance` entry on the endpoint and its groups and with
  the host step-up policy (`StepUpAssurance`): strictest level, shortest
  age, elevation only when every entry allows it. `Fold` in
  `TasselliAssurance.cs` becomes internal and the filter reuses it. On an
  endpoint with `TasselliActionConfirmationMetadata`, the assurance wrapper
  neither enforces, redeems the step-up header nor refuses impersonation;
  the filter owns all three. The challenge lists the folded requirement, the
  ticket records the authentication instant used at verification, and the filter
  and the consume check that instant against the folded age. A step-up header
  sent to such an endpoint is never redeemed: without a usable ticket the answer
  is the challenge, and with a valid ticket the header is ignored. The proof
  stays valid at the server until it expires. Migration: a client that sent a
  proof with a write to an endpoint that gains an action now gets a challenge
  instead of the effect; the Kit never sends a proof on a confirmable write (see
  [Kit side](#kit-side)).
- **OIDC and passkey-only users.** `methods` follows the account. A Primary
  requirement accepts a provider reauthentication proof, and
  `ChallengeLifetime` covers the redirect round trip. MultiFactor and above
  need an enrolled factor; provider `amr` and `acr` never raise the level.
- **Impersonation.** Refused by the filter and the verification route with
  409 `Impersonation.ActorRefused` and a new constant
  `ImpersonationActions.ActionConfirmation` (`tasselli.action-confirmation`),
  never `ImpersonationActions.StepUp`, whatever `AllowImpersonation()` says.
  The staff member ends the impersonation and acts as themselves.
- **Tenant context.** The request digest carries the selected context and
  the state digest the tenant `Resolve` admitted, so a context switch or a
  tenant change answers a fresh challenge.
  `RequireTasselliTenantMfaAsync` keeps running in the product.
- **CSRF and CORS.** Verification is a session write and needs
  `X-Session-CSRF` or the native binding header. The ticket is not a CSRF
  token; the action endpoint keeps its antiforgery gate. A browser host that
  calls the API directly allows the ticket and operation key headers in its
  CORS policy; BFF hosts are same-origin.
- **Rate limiting.** The row-based limits above, plus the host's HTTP
  limiter on the verification route. Passwords keep
  `/reauthentication/password` and its attempt limiter.
- **Audit.** New `authentication_audit` codes, chained with the access
  stream: `Authentication.ActionConfirmed`,
  `Authentication.ActionConfirmationLocked`,
  `Authentication.ActionTicketConsumed` and
  `Authentication.ActionTicketRejected` (a matching secret with a foreign
  session or subject). A detail row in `authentication_audit_action`
  (action, resource kind, digests of target ids, request, state and
  operation key, method) enters the chain hash, as
  `authentication_audit_inspection` does: `AccessAuditContent.ComputeHash`
  appends the action digest only when the row exists, and `ToJson` writes
  `"action"` only then, so existing sealed hashes and exports stay
  byte-identical. `AuthenticationAuditConfiguration` and the detail
  configuration must be mapped on `TContext`, and with the access chain on
  also on the identity context (see [Required mappings](#required-mappings));
  startup fails otherwise, so the consume is never unaudited and a sealed
  confirmation event never recomputes as tampered. Access observers see a
  consume only when it owns its transaction (see [Consume](#consume)).
  Challenges and mismatches go to metrics only. The business change stays
  in the records audit trail, correlated with the confirmation id.
- **Detection signals** (`ISecuritySignalWriter`, reserved prefix):

| Rule | Severity |
| --- | --- |
| `tasselli.action.ticket.foreign` (a matching secret from another session or subject) | High |
| `tasselli.action.ticket.replay` (a consumed ticket whose request digest differs) | High |
| `tasselli.action.ticket.secret` (known selector, wrong secret) | Medium |
| `tasselli.action.locked` (a challenge locked by phrase mismatches) | Medium |
| `tasselli.action.unconsumed` (handler returned without consuming, see the filter order) | High |
| `tasselli.action.not-configured` (the expected header reached an endpoint without an action) | Medium |
| `tasselli.action.challenge.limit` (one per subject and action per hour at the limit) | Low |

A state mismatch (a version or name changed between challenge and use) is
an ordinary fresh challenge and raises no signal.

Metrics: `tasselli.action.challenges{action,reason}`,
`tasselli.action.verifications{action,outcome}` and
`tasselli.action.consumptions{action,status}`.

### Legacy contracts

`ConfirmationMode` and `RequireAuthConfirmationError` get `[Obsolete]` in
0.34.0 with a pointer to this contract. Tasselli builds with
`TreatWarningsAsErrors`, so `Error.cs` keeps its `JsonDerivedType` entry for
the old type under a `#pragma warning disable CS0618` with a comment, and
adds one each for `ActionConfirmationRequiredError`,
`ActionPhraseMismatchError` and `ActionAlreadyCompletedError`. Hosts that
use the old types and treat warnings as errors will fail to build on 0.34.0
until they migrate or suppress CS0618; the changelog says so. Removal:
0.36.0. `ErrorType.RequireAuthConfirmation` (5) stays and carries the new
error, so clients that branch on `error.type` keep working.
`docs/content/action-confirmation.md` is rewritten around the new contract
and keeps the heading "OIDC-only users: dedicated reauthentication", whose
anchor four pages link to. An Italian copy is created at
`docs/translations/it/action-confirmation.md`; none exists today.

### Required mappings

`TContext` (the context of the consume) maps, under one schema:
`ActionConfirmationConfiguration`, `AuthenticationAuditConfiguration`,
`AuthenticationAuditActionConfiguration` and, when the access chain is on,
`ApplyTasselliAccessChainTables` (which includes
`AuthenticationAuditChainConfiguration`). When the access chain is on, the
identity context that `AddTasselliAccessChain<TIdentity>` uses maps
`AuthenticationAuditActionConfiguration` too, so the sealer, export and
verify recompute the same hash as the consume wrote. Startup checks both
contexts and fails when one mapping is missing. When the identity tables already live in another context on the
same database, `TContext` maps the audit and chain tables a second time
with `ExcludeFromMigrations()`, so only the identity context migrates them.
Under a database per tenant with the tables in the tenant context, consume
events go to the access chain of that tenant database, in the partition an
`IAuditPartitionResolver` returns from the session's selected context
(`default` otherwise), as the other access events do.

### Persistence

New mappings and the `IActionConfirmationStore` implementation in
`Tasselli.Authentication.EntityFrameworkCore`; the host applies them and
generates its own migrations with its EF tooling. Tasselli ships none and
uses no SQL text (`docs/engineering/persistence-rules.md`). Every digest
column is 64 characters of lowercase hex.

- `authentication_action_confirmations`: id (Guid, the selector), authority
  hash (64), account key (64), session id, context id (128, empty for none),
  tenant id (128, empty for none), action (64), request digest (64), state
  digest (64), phrase digest (64, empty for none), assurance level and
  maximum age ticks, allow elevation, security version, state (Open,
  Verified, Locked), attempts, locked at, secret digest (64, empty until
  verified), authenticated at, consumed at, created, challenge expiry and
  ticket expiry, all instants as UTC ticks, and a concurrency version.
  Indexes: primary key on id; (account key, action, created) for limits and
  erasure; (challenge expiry) for the sweep. Empty strings instead of nulls
  keep the indexes unfiltered.
- `authentication_audit_action`: event id (primary key, the audit row),
  action, resource kind, digests of target ids, request, state and
  operation key, method.

The phrase digest is `Hash("action-phrase:" + challengeId + "\n" +
normalizedPhrase)`. It keeps resource names out of plain view, but a short
or common name can be recovered by trying candidates, so the table is
treated as personal data: short retention and erasure. The store port has a
public `PurgeAsync(now)` that deletes a row `Retention` after the latest of
its ticket expiry, its `locked at` plus `Cooldown` and its creation plus
`ChallengeWindow`, with a batched `ExecuteDelete` as `SignalRetentionService`
does, so no row that a limit still reads is removed. A hosted service in
`Tasselli.Authentication.AspNetCore`, where hosting comes with the ASP.NET
Core framework reference, calls it on a timer; the EF package gains no
hosting dependency. Subject erasure deletes
`authentication_action_confirmations` rows by account key. It keeps
`authentication_audit` and `authentication_audit_action` rows, as it keeps
inspection detail rows: they hold digests and codes only, and redacting them
would break the chain hash. Store tests run on SQLite and PostgreSQL
(concurrent consumes on PostgreSQL); DDL and the conditional updates run live on
SQL Server 2022, with a row in the persistence rules table. No existing table
changes.

### Guards for confirmable mode

In confirmable mode the first write goes out before the person confirms
anything. Two guards make that fail closed when the endpoint cannot
challenge:

1. **Server guard.** The BFF sends `X-Tasselli-Action-Expected: 1` on the
   first call of a confirmable write. `UseTasselliActionConfirmation()`, a
   middleware the host places after routing, answers 400
   `Authentication.ActionConfirmationNotConfigured` before the handler runs
   when that header reaches an endpoint without
   `TasselliActionConfirmationMetadata`, and emits
   `tasselli.action.not-configured`; a request that matched no endpoint,
   which is every request when the middleware runs before routing, gets the
   same 400 without the signal. On an endpoint with an action the
   header is ignored. Hosts before 0.34 ignore it too, which the second
   guard covers.
2. **Capability gate.** `AuthenticationStateV2` gains, as an additive
   member, `features: { actionConfirmation: true }`, written only when
   `AddTasselliActionConfirmation` is registered and the guard middleware
   is in the pipeline (it sets a flag when the pipeline is built; the
   verification route answers 503 and logs when the flag is missing). The
   Kit reads it from the checked state. Without it, `ConfirmDialog` keeps
   the classic flow, a generic confirmation before `action()`, so an older
   host never sees a write without confirmation. A confirmable first call
   (one that asks the BFF for the expected header) is refused by the BFF
   with 409 `Bff.ActionConfirmationUnavailable` before any upstream call,
   which the dialog shows as a clear error; a `confirm: true` write sent
   after the classic confirmation proceeds as usual.

### Kit side

- **Resend rule (normative).** The browser starts every resume, and only
  after the person confirms. The BFF never resends a write by itself: on the
  browser's resume it only attaches the held ticket and the held operation
  key upstream. A generic 401, 403, timeout or 5xx never becomes a resend.
- **Recognition.** A product write marked `confirm: true` on its ceremony
  entry recognizes a validated 403 `Authentication.ActionConfirmationRequired`.
  `confirm` excludes `stepUp`, `proof` and `retry` on the same entry, so no
  step-up header and no held proof is ever sent with a confirmable write.
  The BFF holds the challenge under the browser binding with the original
  request's id, body digest, body and operation key (at most 4 challenges
  per binding, the oldest dropped; the body is dropped with the challenge,
  at most `ChallengeLifetime` later, and the context store treats it as
  personal data), and answers 403
  `Bff.ActionConfirmationRequired` with every challenge member except the
  challenge id. A malformed challenge is 502 `Bff.InvalidBackendResponse`.
- **Receipts.** The challenge answer leaves no terminal receipt for the
  request id, so the resume with the same request id is sent upstream
  rather than replayed from a stored answer.
- **Operation key.** The BFF mints a random key for every confirmable write
  on its first send and keeps it with the challenge; the route matcher's
  new `confirmable` flag lets the transport send the key without
  `retry: 'idempotent'`.
- **Verification.** A new ceremony `/action-confirmations/verify` takes
  `{originalRequestId, phrase}`; the original request id selects the held
  challenge, and the BFF adds the challenge id and, when needed, the held
  step-up proof. The name avoids the Kit's own `requestId` member. The
  ticket is held like a proof, never in a browser answer or a receipt.
- **Resume.** The browser repeats the original operation with the same request
  id and body; the BFF checks the body digest, attaches the ticket and the key,
  and sends the ticket at most once. After a provider redirect, the page has
  lost its state: `ProviderReturn.resume` carries `{ originalRequestId }`, and
  the page calls the entry's resume, for which the BFF uses the held body. A
  lost answer stays `Bff.OutcomeUnknown`.
  `Authentication.ActionAlreadyCompleted` counts as committed: the BFF passes it
  as `Bff.ActionAlreadyCompleted`, and `ConfirmDialog` treats it as success,
  calls `onDone` without a value, closes and lets the page refresh its data,
  instead of showing an error. A fresh challenge on a resume (`changed`,
  `stale`, `expired`) is shown at most twice in a row; then the Kit answers 409
  `Bff.ConfirmationLoop` and stops.
- **UI.** Today `ConfirmDialog` calls `action()` only from its confirm button,
  which would make the person confirm twice. A new `confirmable` prop changes
  that: opening the dialog runs `action()` at once (safe, since a ticketless
  request has no effect), the dialog catches `Bff.ActionConfirmationRequired` as
  `runAction` catches a step-up refusal, and renders the challenge directly
  (phrase field replacing any `typed` prop, resource name and count,
  `StepUpDialog` limited to `methods` when assurance is required). Confirm calls
  the verify ceremony, then runs `action()` again. Opening the dialog sends the
  write, so this mode runs only behind the two guards in [Guards for confirmable
  mode](#guards-for-confirmable-mode); without the capability the dialog keeps
  the classic flow. `phraseMatches` stays as a typing aid. Strings go in
  `messages.ts` and `messages-it.ts`.
- **Compatibility.** A host before 0.34 never sends the challenge and advertises
  no capability, so the new Kit behaves as 0.4.3 there: `confirmable` falls back
  to the classic flow, and a confirmable first call is refused before any
  upstream call. An older Kit against a 0.34 host sees an ordinary 403 and
  stops: it fails closed, with no effect and no replay.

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
- The browser starts every resume after the person confirms; the BFF never
  resends by itself, never after a generic 401, 403 or timeout, and never
  prompts without bound on validation failures.
- The ticket is bound to authority, user, session, admitted tenant, action,
  resource id and version, semantic payload, significant query inputs and
  operation key. The product supplies this canonical binding; raw method and
  path are not enough. Permission and resource state are rechecked at use.
- Consumption is atomic, durable and bounded (expiry, attempts, cooldown
  spanning replacement challenges). One-use authentication is not
  exactly-once execution: a lost response stays recoverable, changed input
  or resource state needs a fresh challenge, and one operation key never
  creates a second effect.
- Confirming an action never invalidates sessions.

### Test plan

- Unit, in `Tasselli.Authentication`: option bounds; RFC 8785 test
  vectors, payload builder output for decimals, dates and Guids, target
  order, payload size, digest prefixes and widths; phrase normalization and
  case folding.
- The filter, policy and fold are tested over HTTP only, since the
  AspNetCore package has no `InternalsVisibleTo`: policy validation
  (duplicate actions at start, `AcceptTasselliStepUp` on the endpoint or a
  group, MVC endpoint, age above `StepUpMaximumAge`); assurance fold with
  group metadata and the host step-up policy; filter order with a group
  filter that reads `IAssuranceVerifiedFeature`.
- HTTP through the real pipeline: challenge shape against a golden string,
  and `no-store`; `Resolve`
  null with no row written; phrase mismatch, lock and cooldown at issuance
  and verification across a replacement challenge; wrong, cancelled,
  expired and insufficient proofs; a step-up header on the action endpoint
  left unredeemed; password, TOTP, passkey and provider proofs;
  passkey-only and SSO-only accounts; `MfaSetupRequired`; impersonation,
  restricted and recovery sessions; API keys and no session; missing
  CSRF.
- Binding: version or name change (state, no signal), foreign session,
  subject and tenant, context switch, changed body, query or operation key
  (request), expired ticket, stale authentication at use.
- Lost response: a committed delete, then the same ticket and key, answers
  `AlreadyCompleted` although `Resolve` would return null; the same after a
  version change; another key raises the replay signal.
- Consume: concurrent consumes (exactly one wins, the other gets
  `AlreadyCompleted`), rollback leaving the ticket usable, the
  no-transaction form, pending changes refused, the unconsumed check, a
  permission change or revocation before the consume, startup failure
  without the audit mappings on either context, observers called only
  when the consume owns its transaction. Stores on SQLite, PostgreSQL and
  live SQL Server 2022; sweep, erasure keeping audit and detail rows, audit
  chain hashes (existing hashes and exports unchanged, an action event
  sealed and verified through the identity context), signals and metrics.
- Kit: malformed challenges, no resend before confirmation, no terminal
  receipt for the challenge, minted key carried to the resume, ticket never
  in a browser answer, receipt or log, `confirm` refused with `stepUp`,
  loop guard, lost resumed answer, provider redirect resume from the held
  body; `ConfirmDialog` tests in both locales; contract tests against a
  real 0.34 host.
- Confirmable guards: the expected header on an endpoint without an action
  answers `ActionConfirmationNotConfigured` with no handler call and a
  signal, and is ignored on one with an action; `features` present only with
  the middleware, verification 503 without it; against a state without the
  capability `ConfirmDialog` asks before `action()` and the BFF refuses a
  confirmable first call with no upstream call; a pre-0.34 host fixture never
  receives an unconfirmed write.

### Delivery plan

- **Tasselli 0.34.0**, in one phase: every piece above, the `[Obsolete]`
  marks and the rewritten guide with its Italian copy.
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
| Replay of a ticket | One confirmation performs the effect twice | One conditional update per ticket; a consumed ticket never yields a second effect, and a different request digest raises `tasselli.action.ticket.replay`. |
| Payload swap after confirmation | The person confirms one body; another is executed | The request digest covers targets, payload and operation key, and the state digest the versions and phrase; the consume recomputes the state inside the transaction. Any change answers a fresh challenge. |
| Cross-session, cross-user or cross-tenant ticket | A ticket leaks to or is reused by another principal | Subject, session, selected context and admitted tenant are in the digests and the row; a foreign use is refused, audited as `ActionTicketRejected` and signalled. |
| Lost response after consume | The person cannot tell whether the effect happened, or retries into a second effect | Consume and effect commit together; the filter recognises the consumed ticket by its request digest before resolving, answers `AlreadyCompleted` even when the resource is gone, and the Kit reads state instead of resending. A rollback leaves the ticket usable. |
| Brute force of the phrase | Scripted guessing of a resource name | The name is shown, so guessing gains nothing; attempts, lock and cooldown still bound loops and keep metrics meaningful. |
| Brute force of a password | Guessing through the confirmation flow | The verification endpoint takes no password. Passwords go to `/reauthentication/password` under its existing attempt limiter. |
| Enumeration through challenge errors | Learning that a resource or another user's challenge exists | `Resolve` returning null answers an empty `no-store` 404 before any challenge. Unknown, foreign, expired, verified and locked challenge ids share one 409 answer. |
| Ticket leak in logs | A logged ticket is used by someone else | Redacted `ToString()`, no Tasselli logging of the header, digest-only storage, no ticket in the browser with the Kit, and the session binding makes a leaked ticket useless elsewhere. |
| Race with revocation | A session revoked during confirmation still acts | Session validation per request, a short ticket lifetime, and a consume that re-checks the session and security version when the identity tables share the transaction; otherwise the window is bounded by `TicketLifetime`. |
| BFF retry loop | The Kit resends a write or prompts forever | The BFF never resends by itself, the ticket is sent at most once, the loop guard stops after two fresh challenges, and the server limits challenges. |
| Proof spent on the wrong action | A step-up proof for one action is used on another | On a confirmation endpoint only the verification endpoint redeems a proof, for one challenge; a step-up header on the action endpoint is left unredeemed. |
| Confirmable first call reaches an endpoint without an action | The write runs with no confirmation at all | The expected header makes a 0.34 host answer `ActionConfirmationNotConfigured` before the handler; the Kit uses confirmable mode only when `/state` advertises `features.actionConfirmation`, so an older host only ever gets the classic confirmed flow. |
| Consume forgotten in the handler | The effect runs without spending the ticket | The filter's after-check logs, signals `tasselli.action.unconsumed` and throws in Development. |
| Store unavailable | Confirmation skipped | Fail closed: issuance, verification and consume answer 503, and the handler's transaction rolls back. |

An unauthenticated caller learns nothing: every route needs a session.

## Drawbacks

- One extra round trip and a dialog on every protected action.
- Access observers miss a consume made inside the host's transaction; the
  audit and chain rows are still written.
- Handlers must call the consume; the after-check sees a forgotten call
  only after the handler ran, and only by its code path.
- Two delegates per action (`Describe` and `Resolve`), and `Resolve` runs
  twice per confirmed request.
- Two new tables and a migration per adopting host; no MVC support in 0.34.
- The challenge window is approximate under concurrent issuance.
- Hosts that use the legacy types with warnings as errors must change code
  to build on 0.34.0.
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
- **One digest.** A single digest needs the resolver before the ticket can
  be judged, so a retry after a committed delete would get a 404 and an
  honest retry after a version change would look like a replay.
- **Consume in the filter, before the handler.** A rolled-back effect would
  spend the ticket.
- **`IActionLimiter` for the limits.** It spends a unit on every check and
  needs the caller's transaction; the rows already hold what is needed.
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
  it until execution; the digests are that protection.

Sources:
[GitHub sudo mode](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/sudo-mode),
[RFC 9470](https://www.rfc-editor.org/rfc/rfc9470),
[RFC 8785](https://www.rfc-editor.org/rfc/rfc8785),
[Stripe idempotent requests](https://docs.stripe.com/api/idempotent_requests),
[OWASP transaction authorization](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html).

## Unresolved questions

None.

## Future possibilities

- An MVC action filter and attribute with the same policy.
- An idempotency receipt store, so `AlreadyCompleted` returns the first
  answer without product code.
- Four-eyes approval, for example to remove the last administrator.
- Out-of-band confirmation by mail or push for native clients.
- Confirmation for machine credentials and MCP tools, once a confirmation
  there can be bound to a human session.
