# Confirm a sensitive action and reauthenticate its user

An endpoint can ask the person to confirm what it
is about to do, and to authenticate again, before the request has any effect.
You declare the action on the endpoint, Tasselli answers a challenge until the
person confirms, and your handler spends a one-use ticket in the same
transaction as its business change. The reauthentication primitives it builds
on are older: see
[OIDC-only users: dedicated reauthentication](/tasselli-dotnet/0.41.0/en/action-confirmation#oidc-only-users-dedicated-reauthentication).

## What it is

A request to a marked endpoint without a valid ticket answers a no-store 403
**challenge** and nothing runs. The client answers the challenge at
`POST /action-confirmations/verify` under the identity prefix (`/auth/identity`
by default), with the phrase the person typed and, when the action asks for it,
a step-up proof. It receives a **ticket** and repeats the original request with
the ticket in a header. The handler consumes the ticket next to its business
effect.

- **Action:** a stable, lower-case name you choose, such as `project.delete`.
  It is never derived from the path.
- **Challenge:** the 403 answer. It names the resource as the server resolved
  it, the phrase to type and the authentication required.
- **Ticket:** the one-use answer of the verification route, sent in
  `X-Tasselli-Action-Ticket`.
- **Operation key:** the request's `Idempotency-Key`, when it carries one: 16 to
  128 characters from `A-Z`, `a-z`, `0-9`, `_` and `-`, for example a GUID.

A ticket is bound to the user, the session, the selected context, the admitted
tenant, the action, the targets and their versions, the payload and the
operation key. Change any of them after the person confirmed and the request
gets a fresh challenge instead of the effect.

## The two requirements

Each action chooses either requirement, both or neither:

1. **Intent confirmation.** The person types the resource's display name
   (`ActionPhrase.DisplayName`), a phrase your resolver supplies
   (`ActionPhrase.Custom`), or only acknowledges (`ActionPhrase.None`). The
   server resolves the phrase after authorization and stores only a digest. The
   phrase reduces mistakes. It is not an authentication factor: the challenge
   shows it, so it does nothing against someone who holds the session.
2. **Recent authentication.** One assurance level and a maximum age, met
   through the account's own methods: a password when it has one, a passkey,
   TOTP, a device key of a native app (or, in a browser, an approval signed with it)
   or a linked identity provider. A password is never asked of a
   passkey-only or SSO-only user, because the challenge lists only the methods
   the account can use.

A tenant deletion can need a typed name and phishing-resistant authentication
within 5 minutes, an export only recent authentication. You own the policy,
the admission and the business effect.

## Register it

`AddTasselliActionConfirmation` needs `AddStrongAuthentication`,
`AddTasselliSessionHttp`, `AddTasselliAssurance` and `AddTasselliIdentity`;
`AddTasselliIdentity` calls `AddTasselliAssurance` itself and requires the
other two. Start fails naming the missing one, without an
`IActionConfirmationStore`, when `TicketLifetime` exceeds `StepUpMaximumAge`,
and when a configure of the store options sets other lifetimes or limits (see
below).

```csharp
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

// Issuance, verification and the ticket check use the singleton factory, which
// the access chain needs too. The consume uses the scoped context.
builder.Services.AddDbContextFactory<AppDbContext>(options =>
    options.UseNpgsql(connectionString));
builder.Services.AddScoped(provider =>
    provider.GetRequiredService<IDbContextFactory<AppDbContext>>()
        .CreateDbContext());

builder.Services.AddTasselliActionConfirmation();
builder.Services.AddTasselliActionConfirmationStore<AppDbContext>();

app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
app.UseTasselliActionConfirmation();
app.MapTasselliSessions();
app.MapTasselliIdentity(); // maps POST /action-confirmations/verify too
```

`UseTasselliActionConfirmation` goes after `UseRouting`. It checks that no two
endpoints share an action name, sets the capability flag and runs the guard
described in [guard confirmable clients](/tasselli-dotnet/0.41.0/en/action-confirmation#guard-confirmable-clients).
Placed before `UseRouting`, it sees no endpoint on any request, so the guard
refuses every first call of a confirmable client until you move it.
The store is scoped. It needs the scoped context, the singleton factory and the
state protector that `AddTasselliSessionHttp` registers; start fails when the
context or its mappings are missing.

`AddTasselliActionConfirmation` takes the options below. A value out of bounds
fails at start.

| Option | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `TicketHeader` | `X-Tasselli-Action-Ticket` | 1 to 64 of `[A-Za-z0-9-]` | Header that carries the ticket |
| `OperationKeyHeader` | `Idempotency-Key` | as above | Header that carries the operation key |
| `ChallengeLifetime` | 5 minutes | 1 to 15 minutes | How long a challenge can be verified; it must cover a provider redirect |
| `TicketLifetime` | 2 minutes | 30 seconds to 10 minutes, at most `StepUpMaximumAge` | How long a ticket can be consumed |
| `MaximumAttempts` | 5 | 1 to 10 | Phrase mismatches per challenge before it locks |
| `ChallengesPerWindow` | 20 | 1 to 200 | Challenges per subject and action in `ChallengeWindow` |
| `ChallengeWindow` | 15 minutes | 1 minute to 1 day | The window `ChallengesPerWindow` counts in |
| `Cooldown` | 15 minutes | 1 minute to 1 day | How long a subject waits after a lock |
| `MaximumBatchSize` | 100 | 1 to 100 | Targets one request may name |
| `MaximumPayloadBytes` | 16384 | 1 KB to 64 KB | Canonical size of the request payload |
| `Retention` | 1 day | 1 hour to 30 days | How long finished rows are kept |
| `WriteDenial` | none | | Writes the denials of the filter and the guard; null writes the `ResultEnvelope` |

The two header names must differ from each other and from
`X-Tasselli-Action-Expected`. The store reads its lifetimes and limits from
these options. Set them here: when the delegate of
`AddTasselliActionConfirmationStore`, or any other configure of
`ActionConfirmationStoreOptions`, sets a value that differs, start fails. A
host that registers only the store, such as a worker that purges, sets them in
that delegate and must use the `Cooldown`, `ChallengeWindow` and `Retention`
of the hosts that issue: shorter values delete rows their limits still read.
`WriteDenial` does not apply to the verification route, which always writes the
envelope.

### Map the tables

The context you pass to `AddTasselliActionConfirmationStore` maps, under one
schema:

```csharp
modelBuilder.ApplyConfiguration(new ActionConfirmationConfiguration());
modelBuilder.ApplyConfiguration(new AuthenticationAuditConfiguration());
modelBuilder.ApplyConfiguration(new AuthenticationAuditActionConfiguration());
// With the access chain on, also:
modelBuilder.ApplyTasselliAccessChainTables();
```

When the access chain is on and its identity context is another one, that
identity context (the one `AddTasselliAccessChain<TIdentity>` uses) maps
`AuthenticationAuditActionConfiguration` too, so the sealer, the export and
the verification recompute the hash the consume wrote. Start checks both
contexts, without a connection, and fails naming the missing mapping, so a
consume is never unaudited and a sealed confirmation never recomputes as
tampered. When the identity tables already live in another context on the same
database, map the audit and chain tables a second time in this context with
`ExcludeFromMigrations()`, so only the identity context migrates them.

Tasselli ships no migration: generate yours with your EF tooling. See
[persistence and erasure](/tasselli-dotnet/0.41.0/en/action-confirmation#persistence-and-erasure).

## Mark an endpoint

`RequireTasselliActionConfirmation(action, configure)` declares the action on a
minimal API endpoint:

```csharp
using System.Globalization;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.ActionConfirmation;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Kernel.AspNetCore;

app.MapDelete("/projects/{id:guid}", DeleteProjectAsync)
    .RequireTasselliPermission("projects.delete")
    .RequireTasselliActionConfirmation("project.delete", action =>
    {
        action.Phrase = ActionPhrase.DisplayName;
        action.Assurance = new AssuranceRequirement(
            AuthenticationAssurance.MultiFactor, TimeSpan.FromMinutes(5));

        // Names the targets and the payload from the bound arguments.
        // Argument<T>(i) counts every handler parameter, services included.
        action.Describe = context => new ActionRequest(
            [new("project", context.Argument<Guid>(0).ToString())],
            ActionPayload.Create().Add("purge", context.Argument<bool?>(1) ?? false));

        // Reads the current state of the targets. Null means not found or not
        // allowed.
        action.Resolve = async (context, request, cancellationToken) =>
        {
            var db = context.Services.GetRequiredService<AppDbContext>();
            Guid id = context.Argument<Guid>(0);
            Project? project = await db.Projects.AsNoTracking()
                .SingleOrDefaultAsync(item => item.Id == id, cancellationToken);
            if (project is null || !ProjectAccess.CanDelete(context.User, project))
            {
                return null;
            }
            return new ActionState([
                new(project.Version.ToString(CultureInfo.InvariantCulture), project.Name),
            ])
            {
                TenantId = project.TenantId,
            };
        };
    });

static async Task<IResult> DeleteProjectAsync(
    Guid id, bool? purge, AppDbContext db, HttpContext http,
    CancellationToken cancellationToken)
{
    await using var transaction =
        await db.Database.BeginTransactionAsync(cancellationToken);
    // Read first: a later change of the row makes the save fail.
    Project? project = await db.Projects
        .SingleOrDefaultAsync(item => item.Id == id, cancellationToken);
    if (project is null)
    {
        return Results.NotFound();
    }
    // Runs Resolve again in this transaction and spends the ticket there.
    await http.ConsumeTasselliActionTicketAsync(cancellationToken);
    if (purge ?? false)
    {
        db.Projects.Remove(project);
    }
    else
    {
        project.Archived = true;
    }
    await db.SaveChangesAsync(cancellationToken);
    await transaction.CommitAsync(cancellationToken);
    return Results.NoContent();
}
```

`Project` and `ProjectAccess` are your own types. Read with `AsNoTracking` in
`Resolve`: it runs again inside the handler's transaction and must see the
current row, not a tracked copy. `Version` must be a concurrency token in EF, with
`IsRowVersion` or `IsConcurrencyToken`. The row that the handler read before the
consume then has to be the one that was confirmed: a change in between fails the
consume or the save, and the rollback leaves the ticket usable.

### The policy

| Member | Default | Meaning |
| --- | --- | --- |
| `Phrase` | `None` | `DisplayName` is the display name of the first target; `Custom` is `ActionState.Phrase`, which `Resolve` must then set; `None` asks for an acknowledgement only |
| `PhraseCaseSensitive` | false | Compare the typed phrase with its case |
| `Assurance` | null | Fresh authentication to require; null asks for none. Age 10 seconds to `StepUpMaximumAge` |
| `AllowElevation` | false | Let an open elevation window stand in for fresh authentication |
| `RequireOperationKey` | false | Refuse a request without an operation key |
| `Describe` | required | Names the targets and the payload from the request alone. No I/O |
| `Resolve` | required | Reads the state of the targets; null means not found or not allowed |

`Describe` returns an `ActionRequest`: 1 to 100 targets (`Kind` 1 to 64 of
`[a-z0-9.-]`, `Id` 1 to 128 characters) and an `ActionPayload`. Put in the
payload every input that changes what the request does, the query string
included. Tasselli never hashes the method, the path or the body bytes. The
payload builder takes strings, booleans, `long`, `decimal`, `Guid`,
`DateTimeOffset`, nested payloads and lists of them, and writes numbers as
strings. `Add` throws `ArgumentException` for a duplicate name or an invalid
string. A canonical payload above `MaximumPayloadBytes` answers 400
`Authentication.InvalidInput`.

`Resolve` returns an `ActionState`: one `ActionTargetState(Version,
DisplayName)` per target, in the order of the request. `Version` is your
concurrency token as text, 1 to 64 characters; `DisplayName` and `Phrase` are
1 to 200 characters of plain text; `TenantId` is the admitted tenant, at most
128. Under `ActionPhrase.DisplayName` a renamed resource changes the state
digest even when you forgot to bump the version; under `None` and `Custom` the
display name is not hashed, so bump `Version` on rename when the name matters.
A result with the wrong number of targets or an invalid value
answers an empty 500 and logs an error naming the action. With several
targets, the phrase and the challenge's `resource` are those of the first.

The challenge shows the target, not the payload. When the value in the request is
what matters, such as the new owner or an amount, use `ActionPhrase.Custom` and put
that value in `ActionState.Phrase`: the person reads it from your server, whatever
the page shows, and types it.

Checks at start: the action name is 1 to 64 of `[a-z0-9.-]`; `Describe` and
`Resolve` are set; the assurance age is at most `StepUpMaximumAge`; the endpoint
carries one action, is a minimal API endpoint whose data source builds its
endpoint filters (MVC fails to start), maps only methods other than GET,
HEAD, OPTIONS and TRACE and does not accept every method (those skip the
session's CSRF check, so a foreign page could spend the person's challenge
window), and neither it nor its groups use `AcceptTasselliStepUp`. Two endpoints
that share an action name are found once every endpoint is mapped: the host logs
a critical error and every request fails.

### Consume the ticket in the handler

`ConsumeTasselliActionTicketAsync` re-runs `Resolve` with `InTransaction` true,
recomputes the state digest and spends the ticket with one conditional update.
It also writes the audit row `Authentication.ActionTicketConsumed` and its
detail row. Call it once, before the effect and before other changes on that
context: it refuses pending changes, saves its own rows and a second call
throws `InvalidOperationException`.

- **Inside a transaction** (the normal case) it joins the transaction open on
  the scoped context. A rollback rolls the consume back and the ticket stays
  usable until it expires. Access observers are not called, since the consume
  cannot know when you commit; the rows are still written and chained.
- **Without a transaction**, for an export or another effect that is not a
  database write, it opens and commits its own transaction before the effect
  and then calls the access observers. A retry of the execution strategy after
  a commit whose answer was lost counts as this consume. A failure after the
  commit spends the ticket, and the person confirms again.
- **A refusal** throws `ActionAlreadyCompletedException` or
  `ActionConfirmationException`. Let it leave the handler so its transaction
  is disposed: the filter answers 409 `Authentication.ActionAlreadyCompleted`,
  a fresh challenge, or 404 when the resource is gone. A handler that catches
  the exception still gets that answer.
- **A database error** in the consume leaves the handler the same way and the
  filter answers 503 `Authentication.ActionConfirmationUnavailable` with
  `no-store`. Inside your transaction it rolls back and the ticket stays usable.
  Without one, a commit that landed before the error, with the retries spent or
  the request cancelled, has spent the ticket with no effect, and the person
  confirms again.
- **A forgotten consume.** When the handler returns without consuming and its
  result is not a status of 400 or more, Tasselli logs an error, raises
  `tasselli.action.unconsumed` and, in Development, throws. The filter sees the
  result before it executes, so a handler that streams or redirects must
  consume before it returns its result.

Tasselli does not lock your rows. `Resolve` in the transaction is the
authoritative check of permission and resource state, and your own update keeps
its optimistic version check. In a database per tenant, when the business
tables live in a tenant database and the confirmation table in the host
database, the consume cannot share the transaction: map the tables in the
tenant context, or use the form without a transaction and accept that a
rollback after the consume spends the ticket.

The handler can read `http.Features.Get<IActionConfirmationFeature>()` for
`Action`, `ConfirmationId` (to correlate with your records audit trail),
`Targets`, `OperationKey` and `ConsumedAt`. The ticket is never exposed.
While the handler runs the filter also sets `ITasselliActionTicketFeature`, from
`Tasselli.Kernel.AspNetCore`: its `ConsumeAsync` is the same consume, for the
routes of other Tasselli packages, such as the
[webhook routes](/tasselli-dotnet/0.41.0/en/outbound-webhooks#routes), that spend the ticket without
referencing this package.

`Describe` and `Resolve` receive the session principal the filter confirmed,
in `ActionResolutionContext.User`. `http.User` in the handler is what the
endpoint's authorization produced: on an endpoint that also accepts another
scheme, such as an API key, the two can differ. Decide permissions in
`Resolve`, which runs again inside the consume, and not from `http.User`.

## The challenge

A request without a usable ticket gets 403 with `Cache-Control: no-store`.
This is what the serializer writes for the endpoint above, for an account with
an authenticator app. The members always come in this order, and the values
here are invented:

```json
{
  "isSuccess": false,
  "value": null,
  "error": {
    "challengeId": "q3J0Q2xkYm9yZ2l4aWV6Yw",
    "action": "project.delete",
    "reason": "required",
    "resource": { "kind": "project", "displayName": "Billing API" },
    "count": 1,
    "phrase": { "text": "Billing API", "caseSensitive": false },
    "assurance": { "level": "multiFactor", "maximumAgeSeconds": 300 },
    "methods": ["totp"],
    "attemptsLeft": 5,
    "expiresAt": "2026-12-04T10:05:00+00:00",
    "code": "Authentication.ActionConfirmationRequired",
    "description": "This action needs confirmation.",
    "type": 5
  },
  "traceId": "..."
}
```

`type` is 5, `ErrorType.RequireAuthConfirmation`, so a client that branches on
`error.type` keeps working.

| Member | Meaning |
| --- | --- |
| `challengeId` | 22 characters; send it back to the verification route |
| `reason` | `required` (no usable ticket), `expired` (the ticket is expired, unknown, replayed or not yours), `changed` (the request or the state no longer matches) or `stale` (the authentication is older than the age at use) |
| `resource`, `count` | The first target as resolved, and how many targets there are |
| `phrase` | What to type, or null when none is required |
| `assurance` | The effective requirement, or null; `level` is `primary`, `multiFactor` or `phishingResistant` |
| `methods` | The step-up methods that meet that level for this account, in the vocabulary of `stepUp.methods` in `/state`: `passkey`, `totp`, `deviceKey` (only for a session of the native client that owns a key), `deviceKeyApproval` (only for a browser session, where the level is `multiFactor` and the policy allows [the approval](/tasselli-dotnet/0.41.0/en/strong-authentication#approve-a-browser-request-with-a-device-key)), `primary`. For `primary`, read the `reauthentication` block of `/state` for the password and providers. Empty when `assurance` is null |
| `attemptsLeft` | Phrase mismatches left before the challenge locks |
| `expiresAt` | When the challenge stops being accepted |

`assurance` is what verification will demand: the policy folded with every
`RequireTasselliAssurance` entry on the endpoint and its groups and with the
host step-up policy, taking the strictest level and the shortest age. When the
account has no passkey or TOTP and the level is above Primary, the answer is
403 `Authentication.MfaSetupRequired` and no row is written. A device key of the
session's client counts as a factor here, and so does the approval on a browser
where the level is MultiFactor. When the account's only factor is a device
key of another native client, the refusal carries `factorElsewhere: true`, also when
MFA is not required: a key counts for management on every client, so enrolling a second
factor elsewhere is a dead end (see
[the native app guide](/tasselli-dotnet/0.41.0/en/native-app#let-another-client-say-where-the-key-is)). A state mismatch
between challenge and use is an ordinary fresh challenge with reason
`changed` and raises no signal.

The filter runs after routing, authentication, authorization, the antiforgery
gate and model binding, and before the handler, as the outermost filter of the
endpoint, so group filters that read `IAssuranceVerifiedFeature` run inside it.
Other answers it can give before or instead of a challenge:

| Status and code | When |
| --- | --- |
| 401 `Authentication.Unauthorized` | No session and no other authenticated identity |
| 401 `Authentication.InvalidSession` | The session is expired or revoked, or a browser write lacks its CSRF header |
| 403 `Authentication.ActionConfirmationUnavailable` | Another authenticated scheme, such as an API key, or a Recovery session |
| 403 `Authentication.SessionRestricted` | A restricted session, even where the endpoint admits one |
| 409 `Impersonation.ActorRefused` | An impersonation session |
| 400 `Authentication.InvalidInput` | More than one ticket or key header, an invalid or missing operation key (the description names the format), too many targets or a payload over the limit |
| 405 `Authentication.InvalidInput` | A GET, HEAD, OPTIONS or TRACE request that reached the endpoint, such as a CORS preflight the routing admits without CORS middleware to answer it; checked before the session |
| 404, empty, `no-store` | `Resolve` returned null: nothing is written and no challenge names the resource |
| 429 `Authentication.ActionConfirmationLimit` | In cooldown or over `ChallengesPerWindow`; `Retry-After` says when |
| 500, empty | `Describe` or `Resolve` returned an invalid record |
| 503 `Authentication.ActionConfirmationUnavailable`, `no-store` | `UseTasselliActionConfirmation` is not in the pipeline (an error is logged), or the store failed with a database error while reading the ticket or issuing the challenge: nothing is issued and no effect runs. A database error is a `DbException` or an exception that wraps one; a custom store that throws anything else answers 500. Tell it from the 403 with the same code by the status: 503 is worth a retry |

## Verify the challenge

`POST /auth/identity/action-confirmations/verify` takes a session and the
body `{challengeId, phrase}`, at most 2 KB. Omit `phrase` for an
acknowledgement-only challenge: sending one answers 400
`Authentication.InvalidInput`. A step-up proof travels in `X-Tasselli-Step-Up`,
never in the body; the route takes no password or code of its own. The client
gets the proof from the existing routes: `/step-up/totp/complete`,
`/step-up/passkey/complete`, `/step-up/device-key/complete`,
`/step-up/device-key-approval/complete`,
`/reauthentication/password` or the provider reauthentication (see
[the identity routes](/tasselli-dotnet/0.41.0/en/identity-http#routes)).

The route runs these steps in order:

1. Load the challenge for this subject and session. Unknown, foreign, expired,
   verified or locked: one answer, 409 `Authentication.ActionChallengeExpired`.
2. Refuse during the cooldown of the subject and action: 429
   `Authentication.ActionConfirmationLimit` with `Retry-After`.
3. Compare the phrase. Both sides lose the characters that nobody sees: the
   Unicode format characters, such as the bidirectional controls, the zero-width
   ones and the soft hyphen, the variation selectors and the invisible fillers.
   A phrase made only of them keeps them. Every run of white space, no-break and
   other Unicode spaces and line breaks included, then counts as one plain
   space, as a page shows it. Both are then normalized to NFC, are trimmed, and
   are upper-cased with the invariant culture unless `PhraseCaseSensitive`. A
   mismatch spends an attempt and answers 400
   `Authentication.ActionPhraseMismatch` with `attemptsLeft`; the last one locks
   the challenge and starts the cooldown (429). The proof is not redeemed on a
   mismatch.
4. Check the assurance: the session's own authentication, an elevation window
   when the challenge allows it, or the step-up proof, against the requirement
   the challenge recorded. An unmet requirement answers as the assurance wrapper
   does: 401 `Authentication.StepUpRequired` or
   `Authentication.ReauthenticationRequired`, 400 `Authentication.InvalidProof`
   or 409 `Authentication.Conflict`. An authentic proof below the
   requirement is spent and the check runs as without a proof.
5. Mark the challenge verified with one conditional update, write
   `Authentication.ActionConfirmed` to the audit and return the ticket.

```json
{ "isSuccess": true, "value": { "ticket": "q3J0Q2xk...c3.2mZ0...Ok", "expiresAt": "2026-12-04T10:02:00+00:00" } }
```

The route needs the session's CSRF header or the native binding header (a
browser write without it answers 401 `Authentication.InvalidSession`), and
refuses a restricted session, an impersonation session (409
`Impersonation.ActorRefused`) and a Recovery session (403
`Authentication.ActionConfirmationUnavailable`). Without
`UseTasselliActionConfirmation` in the pipeline it answers 503
`Authentication.ActionConfirmationUnavailable` and logs an error; a database
error of the store answers the same 503 and issues no ticket. Put your HTTP
rate limiter in front of it; the row limits below are in addition.

### Prove an action with a device key

A native app can answer the challenge with a device key. It calls
`POST /auth/identity/step-up/device-key` with `{keyId, actionChallengeId}`, where
`actionChallengeId` is the challenge's `challengeId`. Tasselli loads that challenge for
this subject and session, open and unexpired (409 `Authentication.ActionChallengeExpired`
otherwise, 400 `Authentication.InvalidInput` when action confirmation is not registered),
and builds a message that names the action and the challenge id. The app signs it, and the
completion mints a MultiFactor proof that carries the action challenge id.

- The verification accepts a device key proof only when it is bound to its own
  `challengeId`. An unbound device key proof answers 400 `Authentication.InvalidProof`
  and is not spent; it stays valid for the assurance wrapper and `/elevate`. TOTP and
  passkey proofs are accepted unbound, as before.
- Every other redemption (the assurance wrapper, `/elevate`, an enrollment carry, tenant
  MFA) answers 400 `Authentication.InvalidProof` for a proof bound to an action, without
  spending it. So a signature for one action cannot be spent on another endpoint or
  another action.
- The message names the action and its challenge, not the resource or the payload;
  those stay bound by the digests of the challenge row. The ticket and the audit detail
  record the method `deviceKey`.
- An elevation window opened with an unbound device key proof still satisfies an action
  whose policy sets `AllowElevation`, as any window does.

A custom `IActionConfirmationStore` that validates `ActionVerification.Method` must accept
uppercase letters, because the method names are `deviceKey` and `deviceKeyApproval`: the rule is
`[A-Za-z0-9.-]`.

### Prove an action with a device key approval

A browser can have the app answer the challenge. It calls
`POST /auth/identity/step-up/device-key-approval` with `{actionChallengeId}`, shows
the code, and polls until it receives the proof, as described in
[the identity routes](/tasselli-dotnet/0.41.0/en/identity-http#device-key-approval-routes). The app shows
the action name, not the resource. As for a device key, the verification accepts
an approval proof only when it is bound to its own `challengeId`, and every other
redemption of a bound proof answers 400 `Authentication.InvalidProof` without
spending it. The ticket and the audit detail record the method
`deviceKeyApproval`. A policy that asks PhishingResistant never offers it.

## The ticket

A ticket is 66 characters: the 22-character selector, which is also the
challenge id, a dot and a 43-character secret. Tasselli stores only the
SHA-256 of the secret, compares it in constant time and never logs the header.
The ticket lives `TicketLifetime` and is good for one request: the same
action, the same targets, payload and operation key, and the same state.

The client repeats the original request with the ticket in `TicketHeader`.
With an operation key, send the same `Idempotency-Key` on both calls: it is
part of the request digest, so a different key is a different request. The key
is 16 to 128 characters of `[A-Za-z0-9_-]`; another value answers 400
`Authentication.InvalidInput`. A browser client that calls the API directly
allows the ticket and key headers in the CORS policy of its product endpoints;
the identity CORS policy already allows them on the identity routes. The ticket
is not a CSRF token: the action endpoint keeps its own antiforgery gate. To give
a repeat the recorded response of the action, add
[AcceptTasselliIdempotencyKey](/tasselli-dotnet/0.41.0/en/idempotency-key#with-an-action-confirmation),
which reads the same header.

A ticket the server finds unusable gets a fresh challenge instead of the effect:
one from another session or subject, one with the wrong secret, one for another
request, an expired one, one whose resource or request changed, or one whose
authentication is now older than the age (reason `stale`).

## Lost responses and AlreadyCompleted

One-use authentication is not exactly-once execution. When the handler
committed and the answer got lost, the client resends the same request with the
same ticket and key. Before it resolves anything, the filter looks the ticket
up. When it was consumed by the same request, it answers 409
`Authentication.ActionAlreadyCompleted` with `confirmationId` and `consumedAt`,
whatever the resource looks like now, even when `Resolve` would return null or
the version has moved on:

```json
{
  "isSuccess": false,
  "value": null,
  "error": {
    "confirmationId": "q3J0Q2xkYm9yZ2l4aWV6Yw",
    "consumedAt": "2026-12-04T10:01:20+00:00",
    "code": "Authentication.ActionAlreadyCompleted",
    "description": "This action was already completed.",
    "type": 4
  },
  "traceId": "..."
}
```

Treat it as committed and read the state instead of resending. This works while
the confirmation row exists: Tasselli keeps it for `Retention` after the ticket
expires. A rollback leaves the ticket usable until it expires. A consumed ticket
sent with another request, for example another operation key, is a replay: it
raises `tasselli.action.ticket.replay` and the request gets a fresh challenge,
or 404 when the resource is gone.

## Limits

The limits live on the confirmation rows, so they hold across nodes and
restarts:

- **Attempts and lock.** `MaximumAttempts` phrase mismatches per challenge. The
  last one locks it.
- **Cooldown.** After a lock the subject waits `Cooldown` for that action. It is
  checked at issuance and at verification, so a replacement challenge does not
  reset it.
- **Challenge window.** At most `ChallengesPerWindow` challenges per subject and
  action in `ChallengeWindow`. Concurrent requests can exceed the count by the
  number in flight; attempts and the cooldown stay exact.

All three answer 429 `Authentication.ActionConfirmationLimit` with
`Retry-After`. The phrase is shown in the challenge, so guessing gains nothing;
the limits bound loops and keep the metrics meaningful. Passwords keep
`/reauthentication/password` and its own attempt limiter.

## Conditional access

With `AddTasselliAccess`, challenge issuance and
`POST /action-confirmations/verify` are `StepUp` points of the
[access policy](/tasselli-dotnet/0.41.0/en/conditional-access#action-confirmation), for the tenant the action's
`Resolve` admitted. A `Deny` answers 403 `Authentication.AccessDenied` before a challenge
is created, an attempt is spent or a proof is redeemed. A factor outcome joins the
challenge's `assurance`, so the client sees what verification will demand. The ticket
check and `ConsumeTasselliActionTicketAsync` do not evaluate again: a ticket already
minted works until `TicketLifetime` ends. An endpoint marked with
`RequireTasselliTenant` is the exception. There the ticket check is a `StepUp` point
too, for the tenant the endpoint runs in: a `Deny` answers 403 and leaves the ticket
unspent, and a factor outcome counts as met by the verification of the ticket.

## Impersonation, restricted sessions and recovery

- **Impersonation** is refused by the filter and the verification route with
  409 `Impersonation.ActorRefused` and the action
  `ImpersonationActions.ActionConfirmation` (`tasselli.action-confirmation`),
  whatever `AllowImpersonation()` says. The staff member ends the impersonation
  and acts as themselves.
- **Restricted sessions** get 403 `Authentication.SessionRestricted`, also on an
  endpoint that calls `AllowRestrictedSession`.
- **Recovery sessions** get 403 `Authentication.ActionConfirmationUnavailable`.
  Recovery is not a fallback for sensitive actions.
- **API keys and other schemes** get 403
  `Authentication.ActionConfirmationUnavailable`. The filter authenticates the
  interactive session scheme itself and the convention adds no authorization
  policy.

An action endpoint never redeems `X-Tasselli-Step-Up`; only the verification
route does, for one challenge. The assurance wrapper stands aside on such an
endpoint, and `AcceptTasselliStepUp` on it or its groups fails at start. A
client that used to send a proof with a write to an endpoint that now has an
action gets a challenge instead of the effect. `AllowElevation` lets an open
[elevation window](/tasselli-dotnet/0.41.0/en/strong-authentication#session-elevation) meet the
requirement at verification; the ticket then records the method `elevation` and
the instant of the step-up that opened the window. The ticket ages from that
instant, so its use answers reason `stale` once the step-up is older than the
maximum age, even within `TicketLifetime`.

## Guard confirmable clients

A client that sends the write before the person confirms, as a confirmable
dialog does, must fail closed when the endpoint cannot challenge. Two guards
cover it:

1. **Server guard.** The client sends `X-Tasselli-Action-Expected: 1` on that
   first call. `UseTasselliActionConfirmation` answers 400
   `Authentication.ActionConfirmationNotConfigured` before the handler runs when
   the header reaches an endpoint without an action, and raises
   `tasselli.action.not-configured`. A request with the header that matched no
   endpoint gets the same 400 without the signal; that is every request when
   the middleware runs before `UseRouting`. On an action endpoint the header is
   ignored.
2. **Capability flag.** `GET /state` gains `features: { "actionConfirmation": true }`
   when `AddTasselliActionConfirmation` is registered and
   `UseTasselliActionConfirmation` is in the pipeline. The member is omitted
   otherwise. A client reads it before it relies on the challenge, so an older
   host never receives an unconfirmed write.

## Signals and metrics

Tasselli raises these signals through `ISecuritySignalWriter`. The detail is the
action name, except for `not-configured`, which carries the route pattern:

| Rule | Severity | Raised when |
| --- | --- | --- |
| `tasselli.action.ticket.foreign` | High | A ticket with the right secret arrives from another session or subject; once an hour per person and action on each node |
| `tasselli.action.ticket.replay` | High | A consumed ticket arrives with another request; once an hour per person and action on each node |
| `tasselli.action.ticket.secret` | Medium | A known selector arrives with the wrong secret; once an hour per person and action on each node |
| `tasselli.action.locked` | Medium | A challenge locks after phrase mismatches |
| `tasselli.action.unconsumed` | High | A handler returned without consuming |
| `tasselli.action.not-configured` | Medium | The expected header reached an endpoint without an action; once an hour per client network on each node |
| `tasselli.action.challenge.limit` | Low | A subject hit the challenge window; once an hour per subject and action on each node |

The device key proofs raise their own signals and counters, listed in
[intrusion detection](/tasselli-dotnet/0.41.0/en/intrusion-detection#device-key-signals) and
[observability](/tasselli-dotnet/0.41.0/en/observability#device-key-counters); approvals add those of
[device key approval signals](/tasselli-dotnet/0.41.0/en/intrusion-detection#device-key-approval-signals)
and [their counters](/tasselli-dotnet/0.41.0/en/observability#device-key-approval-counters).

The meter `Tasselli.Authentication` publishes three counters. The `action` tag
is your action name:

| Instrument | Other tag and values |
| --- | --- |
| `tasselli.action.challenges` | `reason`: `required`, `expired`, `changed`, `stale`, `limited` |
| `tasselli.action.verifications` | `outcome`: `verified`, `mismatch`, `locked`, `limited`, `invalid`, `assurance`, `expired` |
| `tasselli.action.consumptions` | `status`: `consumed`, `completed`, `changed`, `expired`, `stale`, `unconsumed` |

The audit codes are `Authentication.ActionConfirmed`,
`Authentication.ActionConfirmationLocked`, `Authentication.ActionTicketConsumed`
and `Authentication.ActionTicketRejected` (a matching secret with a foreign
session or subject; once an hour for each ticket and session that presents it, on
each node). They enter the access chain. Challenges and mismatches go
to the metrics only. The business change stays in your records audit trail,
which you correlate with `ConfirmationId`.

## Persistence and erasure

Two tables, both holding digests and codes only. Every digest column is 64
characters of lowercase hex (SHA-256 with a purpose prefix):

- `authentication_action_confirmations`: one row per challenge, with the
  subject key, session, context, tenant, action, request, state and phrase
  digests, the required assurance, the state (open, verified, locked), the
  attempts, the ticket secret digest, the authentication instant and the
  expiry and consume instants.
- `authentication_audit_action`: the detail row of an audit event (action,
  resource kind, digests of the target ids, request, state and operation key,
  method). It enters the chain hash only when it exists, so hashes and exports
  sealed without it do not change.

The phrase digest keeps resource names out of plain view, but a short or common
name can be recovered by trying candidates. Treat the table as personal data:
short retention and erasure.

A hosted service purges finished rows every 15 minutes, with no run at start.
A row goes `Retention` after the latest of its ticket expiry, its lock plus
`Cooldown` and its creation plus `ChallengeWindow`, so no row a limit still
reads is removed. Subject erasure deletes the subject's confirmation rows by
account key. It keeps `authentication_audit` and `authentication_audit_action`
rows, as it keeps the inspection detail rows: they hold digests and codes only,
and redacting them would break the chain hash. See
[erase a person's data](/tasselli-dotnet/0.41.0/en/subject-erasure).

When the store fails with a database error (a `DbException` or an exception
that wraps one), the filter, the verification route and the consume answer 503
`Authentication.ActionConfirmationUnavailable` with `no-store`: nothing is
confirmed and the handler's transaction rolls back; a custom store that throws
anything else answers 500.

## OIDC-only users: dedicated reauthentication

`OidcLoginPurpose.Reauthenticate` uses a server-owned context binding the current
subject/session, session-binding hash, already linked issuer/subject and operation
hash. It never matches by email, registers an account or links a provider.
`IOidcReauthenticationAuthority` must recheck live admission before redirect,
at callback and atomically with its product completion/audit. A product must not
register an allow-all adapter or accept these context records from browser JSON.
`AddTasselliIdentityOidcReauthentication` supplies such an
authority and the routes around it for Tasselli identity hosts, ending in a
Primary step-up proof: see
[reauthenticate through an external provider](/tasselli-dotnet/0.41.0/en/identity-http#reauthenticate-through-an-external-provider).

`OidcProvider.SupportsReauthentication` defaults to false. Opt in only after
validating the configured issuer's freshness capability. Missing capability or
authority fails with `Authentication.ReauthenticationUnavailable` before redirect;
callback rejection uses a no-store 403 `Authentication.ReauthenticationRejected`.
Cancellation/failure never clears the existing product session. No local password
is required, and unavailable methods must not produce a password/retry loop.

The bridge requests `prompt=login`, `max_age=0` and essential signed `auth_time`,
as specified by
[OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest).
It requires actual provider authentication within the requested age and no earlier
than the intent minus a 30-second clock tolerance. It allows at most 30 seconds of
future skew and clamps that timestamp to the current instant. Comparisons use
DateTimeOffset instants; persisted/transmitted proof times normalize to UTC.
New callback/token issuance or account selection alone is insufficient. Provider
`amr`/`acr` does not automatically establish local MFA or phishing resistance.
A provider with `ReauthenticationFreshness = RecentSession` is asked
only for the essential `auth_time` and accepts a provider session that signed in
within its `ReauthenticationMaximumSessionAge`, possibly before the intent: a
weaker guarantee for providers that cannot force a fresh login, such as Google.
See [choose the freshness](/tasselli-dotnet/0.41.0/en/identity-http#choose-the-freshness).

After validated primary identity, a trusted host can call
`CompletePrimaryStepUpAsync` with credential/session epochs captured before the
ceremony. The host supplies the validated primary actor, exact current session
binding and provider authentication time. A host authority completing a provider
reauthentication passes `verification.Freshness ==
OidcReauthenticationFreshness.RecentSession` to the overload with
`recentProviderSession`; the overload without it records a fresh-login
proof. This mints an audited one-use StepUp
proof, not a login proof, and cannot satisfy a stronger MFA policy. Redemption
rechecks current freshness, assurance, methods and epochs. The action
confirmation redeems such a proof at its verification route and binds the ticket
to the operation. A host that wires its own enforcement must still bind the
operation hash and fence concurrent revocation: generic Tasselli proofs alone do
not authorize arbitrary business operations.

An enrolled passkey/TOTP can also renew proof freshness from an older admitted
session when `AuthenticationPolicy.AllowStepUpFromExistingSession` is explicitly
enabled. The host still validates the live session on every request; account
epochs, actual factor verification and proof freshness remain mandatory. This
opt-in does not relax enrollment, login or management freshness requirements.
Recovery is not an automatic sensitive-operation fallback. No path invalidates
all existing sessions implicitly. Live IdP and physical-device acceptance remain
separate from controlled protocol/software-authenticator tests.

## Bind authentication to the actual action

A step-up proof binds the subject and the session, not the action. Account
linking, registration and email equality cannot establish this authority
either. The action confirmation above adds the binding where the action is
known: the ticket carries the canonical request and state of one operation, and
`Resolve` rechecks live permission and resource state in your transaction.
Cancelling or failing reauthentication leaves the current session intact and
offers a supported method or a bounded unavailable result.

A product can also open a short
[session elevation](/tasselli-dotnet/0.41.0/en/strong-authentication#session-elevation) with one
step-up proof, so the sensitive calls of the next few minutes pass
RequireCurrentAssuranceAsync without a new prompt. An elevation proves recent
authentication on that session only; it is not bound to an operation. An action
meets its requirement through an elevation only with `AllowElevation`. Keep a
per-operation proof redeemed with RedeemAsync, and call
RequireCurrentAssuranceAsync(false), for actions that must not ride an open
window and need no typed phrase.

An endpoint can declare the freshness and assurance it needs
with RequireTasselliAssurance, and the client sends a step-up proof in the
`X-Tasselli-Step-Up` header; Tasselli redeems it after authorization, once
per request. See [combine permission and assurance](/tasselli-dotnet/0.41.0/en/authorization#combine-permission-and-assurance).
Use it for a gate without a typed phrase or a ticket; use the action
confirmation when the request itself must be confirmed.

## Integration checks

Test same-identity freshness, wrong identity with matching email, expired and future
authentication, cancellation, revoked sessions and changed authority. Verify that
a ticket cannot cross users, sessions, tenants or operations, and that a proof
cannot weaken the selected MFA policy. Exercise a handler that rolls back after
the consume (the ticket stays usable), a lost response (the same ticket and key
answer `AlreadyCompleted`), a resource that changed between challenge and use, a
concurrent revocation and a forgotten consume. No global session invalidation
follows implicitly from confirming an action.

Continue with [external login](/tasselli-dotnet/0.41.0/en/oidc-login), [strong authentication](/tasselli-dotnet/0.41.0/en/strong-authentication)
and [request protection](/tasselli-dotnet/0.41.0/en/request-security).
