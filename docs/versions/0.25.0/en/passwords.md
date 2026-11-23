# Verify and store passwords

Available since **0.25.0**. Foundation can store a password hash per account,
verify a login without telling an anonymous caller whether the login exists,
reauthenticate a signed-in user with a password, import hashes from an existing
user table and send reset links through a product mailer. Every part is opt-in:
a host that registers none of it keeps its own password code unchanged.

Foundation 0.25.0 ships services, not a login or reset route. The host keeps
its login endpoint, calls the service and hands the resulting proof to the
existing session login. Password reauthentication is the only password route,
and it is mapped by [the identity routes](/dotnet-foundation/0.25.0/en/identity-http).

## Register the password services

Reference `Fabricators.Authentication` and
`Fabricators.Authentication.EntityFrameworkCore`. Apply the configurations to
your context and generate the migration with your own EF tooling; Foundation
ships no migrations:

```csharp
modelBuilder.ApplyConfiguration(new AuthenticationPasswordConfiguration("security"));
modelBuilder.ApplyConfiguration(new ActionLimitConfiguration("security"));
// Only with password reset:
modelBuilder.ApplyConfiguration(new OneTimeIntentConfiguration("security"));
```

```csharp
services.AddDbContextFactory<AppDbContext>(...);
services.AddFoundationActionLimiter<AppDbContext>(options =>
    options.PartitionKey = [.. Convert.FromBase64String(limitKeyFromVault)]
);
services.AddFoundationPasswordStore<AppDbContext>();
services.AddSingleton<IPasswordHasher, Argon2idPasswordHasher>();
services.AddScoped<IAuthenticationAccountResolver, ProductAccountResolver>();
services.AddFoundationPasswords();
```

`AddFoundationIdentity` calls `AddFoundationPasswords` for you and copies
`FoundationIdentityOptions.Password` into `PasswordCredentialOptions`; pass
`passwords: false` to leave passwords out. With passwords, start fails when no
`IPasswordCredentialStore` or `IAuthenticationAttemptLimiter` is registered.
Called alone, `AddFoundationPasswords`
takes an optional `Action<PasswordCredentialOptions>`.

The services need:

- `AddStrongAuthentication` with `StrongAuthenticationMethods.Primary` in its
  methods, because a password proof is a Primary completion;
- an `IPasswordHasher` that implements `IsSupportedHash`. At start Foundation
  hashes a random value and checks that the hasher accepts its own output; a
  hasher without the method fails start. `Argon2idPasswordHasher` implements it;
- `AddFoundationPasswordStore<TContext>`, which registers the
  `IPasswordCredentialStore` on the strong authentication tables and an
  `IAuthenticationAttemptLimiter` that commits in its own transaction. It needs
  `IDbContextFactory<TContext>` and the options from `AddFoundationActionLimiter`;
- for login and reset, an `IAuthenticationAccountResolver`: the product maps a
  login name or email to an admitted subject, or null when it is unknown,
  disabled or not eligible. Make a miss cost about the same as a hit, for
  example one indexed read in both cases.

The `authentication_passwords` table has one row per account: `AccountKey`
(primary key and cascading foreign key to `authentication_accounts`),
`Version` (concurrency token), `ProtectedHash` (at most 2048 characters) and
`UpdatedUtcTicks`. The limiter uses the `action_limits` table, and reset uses
`one_time_intents`. A host that already adopted action limits or one-time
intents already has those tables.

## Storage and hashing

The stored value is the hasher's PHC string, encrypted with the strong
authentication protector under a purpose bound to the account key. A row copied
onto another account does not decrypt, and a read of the table alone gives no
hash to crack offline. Losing the key ring loses every password, as it already
loses every factor.

`Argon2idPasswordHasher` hashes with Argon2id at m=19456 KiB, t=2 and p=1.
`IsSupportedHash` accepts argon2id and argon2i at version 19 with memory from
4096 KiB to four times the current value, t and p from 1 to 4, a hash of 16 to
64 bytes, a salt of at least 8 bytes and a string of at most 512 characters.
These ceilings keep an imported value from making one verification arbitrarily
expensive. A supported value weaker than the current parameters verifies, and a
successful login or reauthentication replaces it with a new hash under a
compare-and-swap on the row version; a concurrent password change wins.

A process-wide gate caps concurrent hash computations at
`MaximumConcurrentVerifications`, the processor count by default (1 to 64). A
caller waits at most 5 seconds; then login answers `Throttled` and the other
operations throw `Authentication.AttemptsExceeded` with a retry of 1 second.

## Verify a login

`PasswordCredentialService.VerifyLoginAsync` checks a login and a password and
returns a `PasswordLoginResult`:

| Status | Meaning | Host action |
| --- | --- | --- |
| `Succeeded` | Correct password, and the login policy needs no second factor | Return `Proof` and `Subject.UserId` to the client, which posts them to `/auth/session/{profile}/login` |
| `SecondFactorRequired` | Correct password, and the subject has a factor | Continue your second-factor step with `Subject`, `VerifiedAt` and `SecurityVersion`; no proof was issued |
| `Failed` | Unknown login, no password, a wrong password or a hash the hasher does not support | Answer one generic error |
| `Throttled` | A limit is full, or the verification gate stayed full | Answer 429 with `RetryAfterSeconds` |

Until the password is correct, an anonymous caller sees only `Failed` or
`Throttled`. Every admitted attempt runs exactly one hash verification, against
the stored hash or a dummy hash, does the same store reads and writes one
`Authentication.PasswordRejected` audit row on failure, whether or not the
login exists. The limit keys never depend on whether the login exists.

The answers are always alike; the timing is alike only when the stored hash has
the dummy's parameters, because a verification costs what its memory, time and
lane parameters cost. By default the dummy is made at start with the hasher's
current parameters, so a wrong password on an account whose hash still has
other parameters, such as an imported hash not yet rehashed, takes a different
time than an unknown login. Set `PasswordCredentialOptions.DummyHash` (or
`FoundationIdentityOptions.Password.DummyHash`) to a hash of a random value at
the parameters most stored hashes have:

```csharp
// A PHC string of a random value, hashed at the parameters of the imported hashes.
services.AddFoundationPasswords(options => options.DummyHash = legacyDummyHash);
```

The value must pass the hasher's `IsSupportedHash`, otherwise start fails.
It must also cost at least as much as the stored hashes it stands in for: a
cheaper dummy makes unknown logins answer faster and reopens the timing gap.
Accounts at other parameters stay distinguishable by timing, so move the
setting with the population: set it to the import's parameters while most
accounts still have imported hashes, and remove it once most have been rehashed
at the current parameters.

A host login endpoint reads the session client as the session routes do, so
the proof is bound to the binding of the client that will post it:

```csharp
app.MapPost("/auth/password/browser", async (
    HttpContext http,
    PasswordLoginBody body,
    SessionHttpTransport transport,
    PasswordCredentialService passwords) =>
{
    SessionClient client = transport.ReadClient(http, SessionProfile.Browser);
    transport.ValidateBrowserWrite(http, client);
    PasswordLoginResult result = await passwords.VerifyLoginAsync(
        new PasswordLoginRequest(body.Login, body.Password, client)
        {
            NetworkPartition = http.GetClientIpPartition(),
        },
        http.RequestAborted);
    return result.Status switch
    {
        PasswordLoginStatus.Succeeded => Results.Ok(new
        {
            userId = result.Subject!.UserId,
            proof = result.Proof!.Token,
        }),
        PasswordLoginStatus.Throttled => Throttled(http, result.RetryAfterSeconds),
        PasswordLoginStatus.SecondFactorRequired => ContinueWithSecondFactor(result),
        _ => Results.BadRequest(),
    };
});
```

`Throttled` is the host's helper that sets `Retry-After` from
`RetryAfterSeconds` and answers 429. The resolver receives the trimmed login in its original case; Foundation compares
logins in upper invariant case for the limit keys. An empty login, one over 256
characters or one with control characters takes the failure path without
calling the resolver. A password longer than 1024 characters
(`PasswordCredentialOptions.VerifyMaximumLength`) fails after a dummy
verification; no character filter applies at login.

For `SecondFactorRequired`, the host keeps the password result in its own
protected pending-login state and runs the second factor as the actor
`(Subject, client.Binding, VerifiedAt, Primary, SecurityVersion)` inside
`AuthenticationActorScope.RunAsAsync`, for example
`BeginVerificationAsync(method, AuthenticationPurpose.Login)` and
`CompleteVerificationAsync`. Foundation 0.25.0 has no continuation store for
this step.

With `AddFoundationIdentity`, `VerifyLoginAsync` throws
`Authentication.MethodUnavailable` when `LoginMethods` does not include
`Password`. Without an `IAuthenticationAccountResolver` it throws
`InvalidOperationException`.

## Limits and the client IP

Every key is acquired all or none, before any account-dependent work, so
concurrent attempts admit exactly the limit. The pair, network, reauthentication
and reset keys count successes too. A login whose password verifies gives its
`password.login.name` attempts back, so only failed verifications spend the
name budget; nothing else is reset on a success:

| Key | Partition | Default | Option |
| --- | --- | --- | --- |
| `password.login.pair` | login plus network | 10 per 15 minutes | `LoginPairLimit` |
| `password.login.name` | login, from any network | 100 per hour and 500 per day | `LoginNameLimits` |
| `password.network` | network | 300 per 15 minutes | `NetworkLimit` |
| `password.reauth` | session subject | 10 per minute and 200 per day | `ReauthSubjectLimits` |
| `password.reset.pair` | login plus network | 3 per hour | `ResetPairLimit` |
| `password.reset.login` | login, from any network | 10 per hour and 30 per day | `ResetLoginLimits` |
| `password.reset.network` | network | 20 per hour | `ResetNetworkLimit` |

The pair key stops one address from guessing one login without letting a
third party at another address lock the victim out. The name key is the
online-guessing ceiling, and it has a residual cost: a third party who spends
500 failures on a login in a day, which one address can do within the pair
limit in about 13 hours, blocks password login for that login, the correct
password included, for up to a day. Correct logins never spend it, so the
owner's own sign-ins do not bring that day closer. A verified password gives
the name attempt back whatever the outcome, `SecondFactorRequired` included.
The give-back is best effort: when it fails, the attempt stays counted, the
login keeps its outcome and `fabricators.password_login.release_failures` on
the `Fabricators.Authentication` meter counts it. Reauthentication also takes
`password.network`. Partitions are stored only inside the limiter's HMAC
digest; see [action limits](/dotnet-foundation/0.25.0/en/action-limits).

Pass the client network as `NetworkPartition`, usually
`HttpContext.GetClientIpPartition()`. A null value or `"anonymous"`, which
`GetClientIpPartition` returns without a remote address, skips the
network-scoped keys instead of sharing one global bucket. Behind a proxy or a
BFF, run `UseBffClientIp` or the forwarded-headers middleware first, so the
network keys apply; see [request security](/dotnet-foundation/0.25.0/en/request-security).

## Reauthenticate with a password

`ReauthenticateAsync(password, networkPartition)` checks the password of the
current session subject and returns a Primary `StepUp` proof, which the client
sends with a sensitive request or posts to `/elevate`. `POST
/auth/identity/reauthentication/password` wraps it; see
[the identity routes](/dotnet-foundation/0.25.0/en/identity-http).

| Code | Route status | When |
| --- | --- | --- |
| `Authentication.InvalidInput` | 400 | Empty password or longer than 1024 characters |
| `Authentication.MethodUnavailable` | 403 | A recovery session, password reauthentication disabled, or a step-up policy that needs more than Primary |
| `Authentication.PrimaryRequired` | 401 | The session is below Primary |
| `Authentication.AttemptsExceeded` | 429 | A limit is full, with `RetryAfterSeconds` |
| `Authentication.InvalidCredentials` | 400 | No password, a wrong password or an unsupported hash, all alike |
| `Authentication.StepUpRequired` | 401 | The credential or session version changed during the request |

Called outside the identity routes, the service throws
`StrongAuthenticationException`. Behind `UseFoundationExceptionHandler` only
`InvalidCredentials`, `AttemptsExceeded` (with `Retry-After`) and
`StepUpRequired` map to their status; the other codes answer 500 unless the
host maps them.

Password reauthentication raises a session only to Primary, so it is offered
only while the step-up policy asks for no more: once a subject has TOTP or a
passkey, step up with that factor. Without `AddFoundationIdentity`, the gate is
the host authority's `StepUp` policy: it must require Primary and list
`Primary` in its methods.

## Set a password

`SetPasswordAsync(subject, newPassword, actorKey, sessionEffect)` is a trusted
server-side write for the host's own change-password or administration flow.
The length must be within `MinimumLength` and `MaximumLength` (12 and 128 by
default; 8 to 64 and up to 256), otherwise it throws
`Authentication.PasswordPolicy` (422). It bumps the credential version, clears
outstanding proofs and, with `FactorChangeSessionEffect.RevokeAll` (the
default), ends every session of the subject. `actorKey` is an opaque key of
the operator or service, never an email or name. The length policy applies on
set and reset only, never at login or reauthentication. `HasPasswordAsync`
tells whether a subject has a stored password.

## Import existing hashes

`IPasswordCredentialImporter.ImportAsync(subject, storedHash, actorKey, mode)`
stores an existing hash as it is; plaintext is never accepted. Hashes that the
registered hasher accepts in `IsSupportedHash`, such as Argon2id PHC strings
from an earlier user table, import without a rehash and are rehashed on the
next successful login when they are weaker than the current parameters.

| Mode and stored state | Result | Account versions |
| --- | --- | --- |
| `IfAbsent`, no password | `Imported` | Unchanged, so sessions, proofs and reset links stay valid |
| Same hash already stored | `Unchanged` | Unchanged |
| `IfAbsent`, another hash stored | `Skipped` | Unchanged |
| `Replace`, another hash stored | `Imported` | As a set, with `replaceEffect` (`RevokeAll` by default) |
| Hash the hasher does not accept | `UnsupportedHash` | Nothing written |

Each subject is one transaction, so a backfill can be rerun. A backfill that
reports no `Skipped` and no `UnsupportedHash` has moved every password.

Imported hashes keep their own parameters until the next successful login, so
during the import window set `DummyHash` to a hash at the imported parameters,
as described under "Verify a login" above. A host whose user table holds hashes at
older parameters sets it to a hash at those parameters until most accounts
have signed in again.

## Reset a password

`PasswordResetService` issues and redeems reset links over
[single-use emailed links](/dotnet-foundation/0.25.0/en/one-time-intents) with the purpose
`foundation.password-reset`. Version 0.25.0 ships the service only; the host
maps its own request and completion routes. Enable it with
`PasswordCredentialOptions.ResetEnabled` (or `FoundationIdentityOptions.Password.ResetEnabled`)
and register `AddFoundationOneTimeIntents`, `AddFoundationOneTimeIntentStore<TContext>`,
`AddInteractiveSessions` and an `IPasswordResetMailer`. Start fails when one is
missing; resolving the service while reset is disabled throws.

`RequestAsync(login, networkPartition)` answers the same, and takes at least
`ResetMinimumDuration` (400 ms by default, up to 2 seconds), whether the login
exists or not. Only the network limit is reported, as
`Authentication.AttemptsExceeded` with `RetryAfterSeconds`; a full pair or
login limit, an unknown login and a delivery failure end silently. Because
`password.reset.login` counts from any network, a third party who sends 30
requests for a login in a day fills it and suppresses that account's reset mail
for up to a day, silently for both of them. For a known
login it issues a link that lasts `ResetLifetime` (30 minutes by default,
5 minutes to 24 hours) and calls the mailer.

```csharp
public sealed class ResetMailer(IMailOutbox outbox, ProductUsers users)
    : IPasswordResetMailer
{
    public async Task SendAsync(PasswordResetLink link, CancellationToken cancellationToken)
    {
        // Resolve the address and build the URL; enqueue only, never send inline.
    }
}
```

The mailer runs inside the padded window, so it must only enqueue, for example
with the [mail outbox](/dotnet-foundation/0.25.0/en/background-work#persist-before-delivery). The
product resolves the recipient and builds the link URL. Never log the token.

`CompleteAsync(token, newPassword)` returns a `PasswordResetStatus`:
`PolicyRejected` before the link is spent when the length policy fails,
`Invalid`, `Expired` or `AlreadyUsed` for the link, `CredentialChanged` when the
password or a factor changed after the link was issued, and `Completed`. The
subject must still resolve through `ISessionPrincipalSource`, otherwise the
result is `Invalid`. The new password is written as a Reset bound to the link's
credential version, with `ResetSessionEffect` (`RevokeAll` by default).

## Audit and telemetry

Every write adds one audit row in the same transaction:
`Authentication.PasswordSet`, `Authentication.PasswordReset`,
`Authentication.PasswordImported` or `Authentication.PasswordRehashed`. A
rejected login or reauthentication writes `Authentication.PasswordRejected`,
without an account key for an unknown login. The first password of a subject
without a strong authentication account also writes
`Authentication.SubjectInitialized`. `ToString()` of every password type is
redacted, and no hash or token reaches a log, an audit row or an exception.

The reset service writes no logs. It reports through the
`Fabricators.Authentication` meter, which `AddFoundationObservability` now
subscribes to: `fabricators.password_reset.delivery_failures` counts requests
whose link could not be issued or handed to the mailer, and
`fabricators.password_reset.overruns` records, in milliseconds, requests that
took longer than `ResetMinimumDuration`. A growing overrun count means the
padding no longer hides the known-login path; move work out of the mailer.

Next: [map the identity routes](/dotnet-foundation/0.25.0/en/identity-http) and
[integrate strong authentication](/dotnet-foundation/0.25.0/en/strong-authentication).
