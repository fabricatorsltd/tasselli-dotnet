# Verify and store passwords

Tasselli can store a password hash per account,
verify a login without telling an anonymous caller whether the login exists,
reauthenticate a signed-in user with a password, import hashes from an existing
user table and send reset links through a product mailer. Every part is opt-in:
a host that registers none of it keeps its own password code unchanged.

The host can map password login, the second factor,
password change and reset with `MapTasselliLogin` and
`MapTasselliPasswordRoutes` (see [the identity routes](/tasselli-dotnet/0.41.0/en/identity-http)),
or keep its own endpoints: it calls the services and hands the proof
to the existing session login.

Each of these is opt-in: a password and MFA policy that a product
provider supplies at runtime, enforcement of a tightened policy at the next
login, accounts that are known but blocked, and a staff-issued reset by mail.

## Register the password services

For a whole host in one place, see
[a complete host with password sign-in](/tasselli-dotnet/0.41.0/en/identity-http#a-complete-host-with-password-sign-in).

Reference `Tasselli.Authentication`,
`Tasselli.Authentication.EntityFrameworkCore` and, for the Argon2id hasher,
`Tasselli.Infrastructure`. These tables come on top of the
[strong authentication and session tables](/tasselli-dotnet/0.41.0/en/strong-authentication#register-and-protect-the-lifecycle). Apply the configurations to
your context and generate the migration with your own EF tooling; Tasselli
ships no migrations:

```csharp
modelBuilder.ApplyConfiguration(new AuthenticationPasswordConfiguration("security"));
modelBuilder.ApplyConfiguration(new ActionLimitConfiguration("security"));
// Only with password reset:
modelBuilder.ApplyConfiguration(new OneTimeIntentConfiguration("security"));
// Only with the login routes (login continuations):
modelBuilder.ApplyConfiguration(new LoginContinuationConfiguration("security"));
```

```csharp
using Tasselli.Application.Security;              // IPasswordHasher
using Tasselli.Application.Security.Passwords;    // IAuthenticationAccountResolver
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Infrastructure.Security;           // Argon2idPasswordHasher

services.AddDbContextFactory<AppDbContext>(...);
services.AddTasselliActionLimiter<AppDbContext>(options =>
    options.PartitionKey = [.. Convert.FromBase64String(limitKeyFromVault)]
);
services.AddTasselliPasswordStore<AppDbContext>();
services.AddSingleton<IPasswordHasher, Argon2idPasswordHasher>();
services.AddScoped<IAuthenticationAccountResolver, ProductAccountResolver>();
services.AddTasselliPasswords();
```

`AddTasselliIdentity` calls `AddTasselliPasswords` for you and copies
`TasselliIdentityOptions.Password` into `PasswordCredentialOptions`; pass
`passwords: false` to leave passwords out. A setting made in `PasswordCredentialOptions`
before that call would be lost, so the start fails and names it: set it in
`TasselliIdentityOptions.Password`. With passwords, start fails when no
`IPasswordCredentialStore` or `IAuthenticationAttemptLimiter` is registered.
Called alone, `AddTasselliPasswords`
takes an optional `Action<PasswordCredentialOptions>`. `AddTasselliPasswordStore`
also registers the login continuation store that the login routes need.

The services need:

- `AddStrongAuthentication` with `StrongAuthenticationMethods.Primary` in its
  methods, because a password proof is a Primary completion;
- an `IPasswordHasher` that implements `IsSupportedHash`. At start Tasselli
  hashes a random value and checks that the hasher accepts its own output; a
  hasher without the method fails start. `Argon2idPasswordHasher` implements it;
- `AddTasselliPasswordStore<TContext>`, which registers the
  `IPasswordCredentialStore` on the strong authentication tables and an
  `IAuthenticationAttemptLimiter` that commits in its own transaction. It needs
  `IDbContextFactory<TContext>` and the options from `AddTasselliActionLimiter`;
- for login and reset, an `IAuthenticationAccountResolver`: the product maps a
  login name or email to an admitted subject, or null when it is unknown,
  disabled or not eligible. Compare logins exactly, or by one canonical form
  that you compute and store; a database collation that treats different
  characters as equal is neither. Make a miss cost about the same as a hit, for
  example one indexed read in both cases.

The `authentication_passwords` table has one row per account: `AccountKey`
(primary key and cascading foreign key to `authentication_accounts`),
`Version` (concurrency token), `ProtectedHash` (at most 2048 characters) and
`UpdatedUtcTicks`. The limiter uses the `action_limits` table, and reset uses
`one_time_intents`. A host that already adopted action limits or one-time
intents already has those tables.

The model also has the nullable column
`authentication_accounts.PasswordChangeRequiredUtcTicks` and the table
`authentication_login_continuations`. Generate and apply a migration for them.

## Storage and hashing

The stored value is the hasher's PHC string, encrypted with the strong
authentication protector under a purpose bound to the account key. A row copied
onto another account does not decrypt, and a read of the table alone gives no
hash to crack offline. Losing the key ring loses every password, as it already
loses every factor.

`Argon2idPasswordHasher` hashes with Argon2id at m=19456 KiB, t=2 and p=1.
`IsSupportedHash` accepts argon2id and argon2i at version 19 with memory from
4096 KiB to four times the current value, t and p from 1 to 4, a hash of 16 to
64 bytes, a salt of at least 8 bytes and a string of at most 512 characters. It
refuses a string with a `data=` parameter or with characters outside ASCII, and
`Verify` answers `Failed` for every value it refuses. These ceilings keep an
imported value from making one verification arbitrarily expensive. A supported
value weaker than the current parameters verifies, and a successful login or
reauthentication replaces it with a new hash under a compare-and-swap on the row
version; a concurrent password change wins.

A process-wide gate caps concurrent hash computations at
`MaximumConcurrentVerifications`, 1 to 64. The default is the number that fits
in the memory of the process, up to the processor count (see
[container memory](/tasselli-dotnet/0.41.0/en/production#container-memory)). A caller waits at most 5
seconds; then login answers `Throttled` and the other operations throw
`Authentication.AttemptsExceeded` with a retry of 1 second.

## Run the hasher on your platform

`Argon2idPasswordHasher` computes Argon2 with
[libsodium](https://libsodium.org), a native library that comes with
`Tasselli.Infrastructure`. It runs on these platforms:

| System | Architectures | Needs | Tested in CI |
| --- | --- | --- | --- |
| Linux with glibc | x64, arm64, arm | glibc 2.14 on x64, 2.17 on arm64 | x64, arm64 |
| Linux with musl, such as Alpine | x64, arm64, arm | Nothing else | x64 |
| macOS | arm64, x64 | macOS 11 | arm64 |
| Windows | x64, x86, arm64 | Microsoft Visual C++ Redistributable | x64 |

There is no managed fallback. On any other platform, or to run without
libsodium, register your own hasher in place of `Argon2idPasswordHasher`. Do it
before `AddTasselliUserSessions`, which adds `Argon2idPasswordHasher` when it
finds no hasher:

```csharp
services.AddSingleton<IPasswordHasher, MyPasswordHasher>();
```

On Windows, install the Visual C++ Redistributable, which provides
`VCRUNTIME140.dll`. Development machines usually have it, because it comes with
Visual Studio and the .NET SDK. A clean server or a small container image may
not.

The first `Hash` or `Verify` of the process loads the library from the folders
of the application, never from those of the system, and checks its version and
its answers to known hashes. With `AddTasselliPasswords` this happens at start,
so a library that is missing, too old or wrong stops the host with a message
that says which (see
[troubleshooting](/tasselli-dotnet/0.41.0/en/troubleshooting#a-host-with-passwords-does-not-start)). A
host that uses the hasher without `AddTasselliPasswords` finds out at the first
login. Call it once at start to find out earlier:

```csharp
app.Services.GetRequiredService<IPasswordHasher>().Hash("start check");
```

A host without passwords ships the file and never loads it.

A fault of the library is never reported as a wrong password. `Hash` and
`Verify` throw `OutOfMemoryException` when libsodium cannot get its work memory
and `InvalidOperationException` for any other fault. The next call tries again,
except after a library that is missing, too old or wrong: fix the deployment and
restart the process.

libsodium neither locks nor wipes the work memory of a check. Whoever reads that
memory, from swap, a core dump or a container checkpoint, can test guesses of
that password without paying the memory cost. Encrypt or disable swap, and
protect dumps and checkpoints. The password itself, a .NET `string`, needs the
same care.

The parameters and the format of the hashes are the same as in the earlier
versions of Tasselli, which used a managed library. An upgrade needs no
migration or rehash, old and new nodes can run together, and after a rollback
the earlier version verifies every hash the new one wrote. Before you upgrade,
[check imported hashes](/tasselli-dotnet/0.41.0/en/passwords#check-hashes-before-an-upgrade).

## Verify a login

`PasswordCredentialService.VerifyLoginAsync` checks a login and a password and
returns a `PasswordLoginResult`:

| Status | Meaning | Host action |
| --- | --- | --- |
| `Succeeded` | Correct password, and the login policy needs no second factor | Return `Proof` and `Subject.UserId` to the client, which posts them to `/auth/session/{profile}/login` |
| `SecondFactorRequired` | Correct password, and the subject has a factor | Continue your second-factor step with `Subject`, `VerifiedAt` and `SecurityVersion`; no proof was issued |
| `Blocked` | Correct password for a known account that may not sign in | See [report a blocked account](/tasselli-dotnet/0.41.0/en/passwords#report-a-blocked-account) |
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
`TasselliIdentityOptions.Password.DummyHash`) to a hash of a random value at
the parameters most stored hashes have:

```csharp
// A PHC string of a random value, hashed at the parameters of the imported hashes.
services.AddTasselliPasswords(options => options.DummyHash = legacyDummyHash);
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
`RetryAfterSeconds` and answers 429. The resolver receives the trimmed login in its original case; Tasselli compares
logins in upper invariant case for the limit keys. An empty login, one over 256
characters or one with control characters takes the failure path without
calling the resolver. A password longer than 1024 characters
(`PasswordCredentialOptions.VerifyMaximumLength`) fails after a dummy
verification; no character filter applies at login.

`Succeeded`, `SecondFactorRequired` and `Blocked` also carry `VerifiedAt`,
`SecurityVersion` and `Epoch`, the account versions read before the hash.

For `SecondFactorRequired`, the login routes keep the result in a
server-side login continuation and run the second factor from it (see
[the login routes](/tasselli-dotnet/0.41.0/en/identity-http#map-the-login-routes)). A host with its own
routes can call `LoginFlowService.StartAsync(result, start)` for the same
behavior. A host that keeps its own pending-login state
runs the second factor as the actor
`(Subject, client.Binding, VerifiedAt, Primary, SecurityVersion)` inside
`AuthenticationActorScope.RunAsAsync`, for example
`BeginVerificationAsync(method, AuthenticationPurpose.Login)` and
`CompleteVerificationAsync`; such state cannot count attempts across
challenges, so it allows more code guesses per password than the continuation.

With `AddTasselliIdentity`, `VerifyLoginAsync` throws
`Authentication.MethodUnavailable` when `LoginMethods` does not include
`Password`. Without an `IAuthenticationAccountResolver` it throws
`InvalidOperationException`.

## Report a blocked account

`IAuthenticationAccountResolver.ResolveLoginAsync(login)` returns an
`AccountResolution`. Its default calls `FindByLoginAsync` and reports the
subject as `Active`. `ResolveSubjectAsync(subject)` does the same for a subject
a sign-in learned without a login name, and its default answers `Active`.
Override both to report a known account that may not sign in:

```csharp
public async Task<AccountResolution?> ResolveLoginAsync(
    string login, CancellationToken cancellationToken) =>
    Resolve(await users.FindByLoginAsync(login, cancellationToken));

public async Task<AccountResolution?> ResolveSubjectAsync(
    AuthenticationSubject subject, CancellationToken cancellationToken) =>
    Resolve(await users.FindByIdAsync(subject.UserId, cancellationToken));

private static AccountResolution? Resolve(ProductUser? user) =>
    user is null
        ? null
        : new AccountResolution(
            new AuthenticationSubject("app", user.Id),
            user.Suspended ? AccountResolutionStatus.Blocked : AccountResolutionStatus.Active)
        {
            Reason = user.Suspended ? "suspended" : null,
            Address = user.Email,
        };
```

`Address` is optional: the stored address that matched the login, never the text
of the request. Only a [sign-in link](/tasselli-dotnet/0.41.0/en/identity-http#sign-in-by-email-link)
uses it, as its recipient; every other sign-in ignores it. The default of
`ResolveLoginAsync` gives none.

Override both or neither. A resolver registered by type or
instance that overrides only one fails start with an
`OptionsValidationException` (from `AddTasselliPasswords` and
`AddTasselliIdentityPolicy`): `The registered IAuthenticationAccountResolver
overrides only one of IAuthenticationAccountResolver.ResolveLoginAsync and
IAuthenticationAccountResolver.ResolveSubjectAsync. Override both, so a
blocked account is blocked for every sign-in method, or neither.` A resolver
registered through a factory hides its type until it is built, so it still
throws `InvalidOperationException` when Tasselli first resolves it, with its
type name in place of `The registered IAuthenticationAccountResolver`. With
one override, a blocked account would be blocked for some sign-in methods and
active for the others.

`ResolveSubjectAsync` must answer for the subject it was asked about. An
answer that names another subject is a host fault: Tasselli throws
`InvalidOperationException` (500) and never treats the sign-in as active. A
null answer still leaves the sign-in to the session principal source. An email
link whose login now resolves to no account or to a different one answers
`Authentication.InvalidProof`: the link is spent and no session starts. A reset link
follows the same rule with `FindByLoginAsync`, after the blocked check. So the resolver
must find the login also in the request that uses the link: if it looks only in the
tenant of the request, for example, that request must name the same tenant.

`Reason` is a product code of 1 to 64 characters from `A-Z a-z 0-9 . _ -`. A
blocked subject takes the same reads and the same single hash verification as
any other. A wrong password answers `Failed` and writes the usual rejection row.
Only a correct password answers `Blocked`, with `BlockedReason` and
`HasSecondFactor`: no proof, no rehash, the login and account attempts given back and an
`Authentication.LoginBlocked` audit row. When `HasSecondFactor` is true, never
reveal the block until every factor has succeeded; the login routes do that.

The login routes answer 403 `Authentication.AccountBlocked` with `reason`: right
after the password for a subject without a factor, and after the second factor
for one with a factor. The factor step itself answers exactly as for an active
subject, even when your facts source denies blocked subjects.

This makes a blocked account an oracle for whoever knows its correct password,
that is the account holder or someone who already has the password. The oracle
is reachable only with the right password and the attempt limits still apply.
A password reset request uses `FindByLoginAsync`, so a blocked account resolves
to null there and the request ends silently. Email-link requests, passkey sign-ins and
email-link redemptions use `ResolveLoginAsync` or `ResolveSubjectAsync`: a
blocked account is mailed its link as an active one is, and is told it is
blocked only after the link or passkey and any second factor succeeded. When
you block an account, also call `OneTimeIntentService.RevokeForSubjectAsync(subject)`
so the links mailed before the block do not work again after an
unblock. This also holds for a link issued while the account was active and
redeemed after the block: the redemption spends the link, so a later unblock
does not revive it.

A reset completion asks `ResolveSubjectAsync` for the link's
account after the link is spent, so a link issued before the block, by the
user or by staff, no longer sets a password. A blocked answer returns
`PasswordResetStatus.Blocked` and writes the `Authentication.LoginBlocked` row;
the reset route answers it with the same 400 `Authentication.InvalidProof` as
every other link failure, because the link proves the mailbox but no second
factor. The link stays spent: after an unblock the user asks for a new one.

Passkey and email-link sign-ins and reset completions write their `Authentication.LoginBlocked` row
through `IStrongAuthenticationStore.RecordLoginBlockedAsync`. The EF store
writes it on SQLite, PostgreSQL and SQL Server, and no `IPasswordCredentialStore`
is needed. A third-party `IStrongAuthenticationStore` writes no row until it
implements that default member. A third-party `IPasswordCredentialStore` writes
the row of a password login only when it implements its own default member
`RecordLoginBlockedAsync`.

One limit applies under a custom `IStrongAuthenticationAuthority` whose Login
policy differs from Tasselli's: someone who holds only the primary factor can
tell a blocked account from an active one before the second factor. With
Tasselli's default authority both get the same offer.

## Limits and the client IP

Every key is acquired all or none, so concurrent attempts admit exactly the
limit. The two account keys are taken right after the resolver answers, the
others before any account-dependent work. The pair, network, reauthentication
and reset keys count successes too. A login whose password verifies gives its
`password.login.name` and `password.login.account` attempts back, so only
failed verifications spend those budgets; nothing else is reset on a success:

| Key | Partition | Default | Option |
| --- | --- | --- | --- |
| `password.login.pair` | login plus network | 10 per 15 minutes | `LoginPairLimit` |
| `password.login.name` | login, from any network | 100 per hour and 500 per day | `LoginNameLimits` |
| `password.login.account` | the account the login resolves to | 100 per hour and 500 per day | `LoginNameLimits` |
| `password.network` | network | 300 per 15 minutes | `NetworkLimit` |
| `password.reauth` | session subject | 10 per minute and 200 per day | `ReauthSubjectLimits` |
| `password.reset.pair` | login plus network | 3 per hour | `ResetPairLimit` |
| `password.reset.login` | login, from any network | 10 per hour and 30 per day | `ResetLoginLimits` |
| `password.reset.account` | the account the login resolves to | 10 per hour and 30 per day | `ResetAccountLimits` |
| `password.reset.network` | network | 20 per hour | `ResetNetworkLimit` |

A login that is refused because every verification is busy checked no password, so
it gives back its name, pair and account attempts. The network attempt stays
spent.

The pair key stops one address from guessing one login without letting a
third party at another address lock the victim out. The name key is the
online-guessing ceiling, and it has a residual cost: a third party who spends
500 failures on a login in a day, which one address can do within the pair
limit in about 13 hours, blocks password login for that login, the correct
password included, for up to a day. Correct logins never spend it, so the
owner's own sign-ins do not bring that day closer. A verified password gives
the name and account attempts back whatever the outcome, `SecondFactorRequired`
included. The give-back is best effort: when it fails, the attempts stay
counted, the login keeps its outcome and
`tasselli.password_login.release_failures` on the `Tasselli.Authentication`
meter counts it. Reauthentication also takes
`password.network`. Partitions are stored only inside the limiter's HMAC
digest; see [action limits](/tasselli-dotnet/0.41.0/en/action-limits).

The account key counts together every login the resolver maps to one account,
for example a username, an email address and each spelling it accepts, with the
values of `LoginNameLimits`. When it is full, the password is still verified but
the login answers `Failed`, as for a wrong password, never `Throttled`: a retry
time only an account can give would reveal that the login has one. A login that
resolves to no account takes a key of its own, so the limiter calls are the
same. Until the window ends the owner's correct password is answered as a wrong
one too, and a password reset does not empty the key; the other sign-in methods
keep working. `tasselli.password_login.account_limited` counts these logins.

Pass the client network as `NetworkPartition`, usually
`HttpContext.GetClientIpPartition()`. A null value or `"anonymous"`, which
`GetClientIpPartition` returns without a remote address, skips the
network-scoped keys instead of sharing one global bucket. Behind a proxy or a
BFF, run `UseBffClientIp` or the forwarded-headers middleware first, so the
network keys apply; see [request security](/tasselli-dotnet/0.41.0/en/request-security).

## Reauthenticate with a password

`ReauthenticateAsync(password, networkPartition)` checks the password of the
current session subject and returns a Primary `StepUp` proof, which the client
sends with a sensitive request or posts to `/elevate`. `POST
/auth/identity/reauthentication/password` wraps it; see
[the identity routes](/tasselli-dotnet/0.41.0/en/identity-http).

| Code | Route status | When |
| --- | --- | --- |
| `Authentication.InvalidInput` | 400 | Empty password or longer than 1024 characters |
| `Authentication.MethodUnavailable` | 403 | A recovery session, password reauthentication disabled, or a step-up policy that needs more than Primary |
| `Authentication.PrimaryRequired` | 401 | The session is below Primary |
| `Authentication.AttemptsExceeded` | 429 | A limit is full, with `RetryAfterSeconds` |
| `Authentication.InvalidCredentials` | 400 | No password, a wrong password or an unsupported hash, all alike |
| `Authentication.StepUpRequired` | 401 | The credential or session version changed during the request |

Called outside the identity routes, the service throws
`StrongAuthenticationException`. Behind `UseTasselliExceptionHandler` only
`InvalidCredentials`, `AttemptsExceeded` (with `Retry-After`) and
`StepUpRequired` map to their status; the other codes answer 500 unless the
host maps them.

Password reauthentication raises a session only to Primary, so it is offered
only while the step-up policy asks for no more: once a subject has TOTP or a
passkey, step up with that factor. Without `AddTasselliIdentity`, the gate is
the host authority's `StepUp` policy: it must require Primary and list
`Primary` in its methods.

## Set the password policy

Every password decision (set, change, reset
completion, the login re-check, the policy route and `/state`) asks one
provider, `IIdentityPolicyProvider`, for the policy of the subject involved,
once per subject per request scope. The default provider,
`OptionsIdentityPolicyProvider`, reads `IOptionsMonitor`, so options bound to
configuration apply after a reload with no restart; options set in code with
`Configure` stay fixed. A provider you register before `AddTasselliPasswords`
or `AddTasselliIdentityPolicy` replaces the options entirely: the `Mfa`
options and the password length options are read only by the default provider,
and nothing is merged.

| Policy member | Default option | Range |
| --- | --- | --- |
| `MinimumLength` | `MinimumLength` 12, or `MinimumLengthWithSecondFactor` 8 for a subject with an allowed second factor | 8 to 64 |
| `MaximumLength` | `MaximumLength` 128 | `MinimumLength` to 256 |
| `MinimumCharacterClasses` | 0 | 0 to 4 |
| `Enforcement` | `OnChange` | `OnChange`, `RequireChangeAtLogin` |
| `ChangeSessionLifetime` | 1 hour | 1 minute to 1 day |

A subject with a TOTP or an allowed passkey may use 8 characters; everyone else
needs 12, so password-only accounts see no change. A subject whose MFA is
required but who has no factor yet signs in with the password alone, so 12
applies to them. `MinimumLengthWithSecondFactor` is checked only against 8 to 64
and the effective value is at most `MinimumLength`. Set it to `MinimumLength` to
apply one minimum to every account. Length counts Unicode scalar values, not UTF-16 units,
and no normalization is applied: existing hashes were made from the input as
typed, and normalizing now would reject some of them. A host that wants NFC
normalizes in its own form layer; that is a known deviation from a NIST SHOULD.

The provider answers per subject through `IdentityPolicyContext`: the
application id, the subject (null for the anonymous policy route and the reset
form), the product roles, the enrolled second factors, the staff actor inside an
impersonation session and the tenant id for tenant checks. This sample is the
NIST SP 800-63B-4 rule, 15 characters without a second factor and 8 with one:

```csharp
public sealed class NistIdentityPolicy : IIdentityPolicyProvider
{
    public ValueTask<PasswordPolicy> GetPasswordPolicyAsync(
        IdentityPolicyContext context, CancellationToken cancellationToken)
    {
        bool hasFactor = context.EnrolledFactors != StrongAuthenticationMethods.None;
        return ValueTask.FromResult(new PasswordPolicy(hasFactor ? 8 : 15, 128));
    }

    public ValueTask<MfaPolicy> GetMfaPolicyAsync(
        IdentityPolicyContext context, CancellationToken cancellationToken) =>
        ValueTask.FromResult(new MfaPolicy
        {
            Required = context.Roles.Contains("administrator"),
        });
}

services.AddScoped<IIdentityPolicyProvider, NistIdentityPolicy>();
services.AddTasselliPasswords();
```

Keep the provider cheap: it runs on every check and nothing is cached between
requests, so cache inside it. `/state` calls `GetMfaPolicyAsync` once per tenant
entry, up to 100, besides the subject; the per-scope cache keeps that to one
call per tenant, so a provider that reads a store per call pays up to 101 reads
per `/state`. An invalid result throws `InvalidOperationException` and every
route answers 500: it is a host bug, and nothing falls back to the options.
A write fails closed when the provider or a candidate check throws. The login
re-check fails open (see below). MFA policy evaluation on the session path fails
closed, so a provider that can fail should return a cached last
good value.

After the declarative checks, every registered `IPasswordCandidateCheck` runs in
registration order and the first `false` rejects the password:

```csharp
public sealed class ProductPasswordCheck(CommonPasswords common) : IPasswordCandidateCheck
{
    public ValueTask<bool> IsAcceptableAsync(
        string candidate, IdentityPolicyContext context, CancellationToken cancellationToken) =>
        ValueTask.FromResult(
            !common.Contains(candidate)
            && !candidate.Contains("app", StringComparison.OrdinalIgnoreCase));
}

services.AddScoped<IPasswordCandidateCheck, ProductPasswordCheck>();
```

The order is: count, `TooShort`, `TooLong`, `TooFewCharacterClasses`, then the
checks (`Rejected`). A check must not log or store the candidate. Tasselli
ships no blocklist, because a corpus would need a dependency or a data file to
keep current. NIST asks verifiers to compare a new password against common,
expected and compromised values, including the service name and the login, so
register a check that rejects at least those and a common-password list.
NIST also says verifiers shall not impose composition rules.
`MinimumCharacterClasses` exists because products ask for it; raising it above
its default of 0 contradicts that guidance.

`GET /auth/identity/password-policy` (anonymous, from `MapTasselliPasswordRoutes`)
returns `minimumLength`, `maximumLength` and `minimumCharacterClasses` for no
subject, so with the defaults it reports 12. It also returns
`minimumLengthWithSecondFactor`: the minimum the policy gives a subject with
every second factor enrolled, `MinimumLengthWithSecondFactor` capped at
`MinimumLength` with the options (8 by default) or the answer of your
`IIdentityPolicyProvider` for an anonymous context with `EnrolledFactors` set to
TOTP and passkey. A sign-up form shows `minimumLength`; a form that knows the
user has a factor can show the lower one. A signed-in form reads the
subject's own policy from `/state` (`password.policy`). A rejected password
answers 422 `Authentication.PasswordPolicy` as a `FieldValidationError` on the
Tasselli routes: `field` is `newPassword`, `description` gives the reason
(too short, too long, too few character classes, or "not allowed" for a
candidate-check rejection without saying which list matched) and `max` is set
for too long. `StrongAuthenticationException.ClientError` and
`UseTasselliExceptionHandler` keep the `Error.Validation` body.

## Tighten the policy without locking anyone out

With `Enforcement = OnChange`, the default, the
policy applies to new passwords only. With
`PasswordPolicyEnforcement.RequireChangeAtLogin`, each correct password login
re-checks the password against the subject's policy, the only moment the
plaintext of an existing credential is available, and records the result on the
account:

- The marker is written after the password verified and the rehash ran, with a
  conditional update on the account credential version read before the hash. A
  set, reset or changing import that races it bumps that version, wins and
  clears the marker in its own transaction. A wrong password never touches it.
- While the marker is set and the policy still says `RequireChangeAtLogin`, the
  subject's sessions are restricted with `PasswordChangeRequired` for at most
  `ChangeSessionLifetime`. New sessions persist the restriction, and existing
  sessions get it on the next request, so a weak password found on device B
  also restricts device A. Precedence: product restriction, `SetupRequired`,
  then `PasswordChangeRequired`.
- MFA runs before the session exists, so the restricted session carries the full
  assurance. A restricted session reaches only the credential-repair routes:
  `/state`, `/password`, `/reauthentication/password`, the factor listing and
  enrollment routes and recovery codes, plus logout and `/auth/session/me`. A
  product endpoint answers 403 `Authentication.SessionRestricted`; the client
  shows the change-password form when `session.restriction.kind` is
  `passwordChangeRequired`.
- The re-check fails open: an exception from the provider or a candidate check
  leaves the marker as it was and the login completes, counted on
  `tasselli.password_login.recheck_failures`. A store without
  `MarkComplianceAsync` is counted on
  `tasselli.password_login.compliance_unsupported` and signs in unrestricted.
- No policy fingerprint is stored. A marker written under a stricter policy
  stays until the next login recomputes it or a password write clears it. Back
  to `OnChange`, the dynamic restriction stops on the next request, but a
  session that was created restricted keeps the stored restriction until
  `/password` lifts it or `ChangeSessionLifetime` ends it.
- On the session path the password policy is resolved only for a marked subject,
  so a compliant subject costs nothing extra, and a provider that throws there
  fails closed: that subject's requests answer 500. Cache a last good value.
- A host with its own `ISessionPrincipalSource` gets the restriction only by
  delegating to `TasselliSessionPrincipalSource` or by reading
  `AuthenticationFactorSummary.PasswordChangeRequired` itself.

`POST /auth/identity/password` (mapped by `MapTasselliPasswordRoutes`) changes
the password of the session subject. It admits `SetupRequired`, `EnrollmentOnly`
and `PasswordChangeRequired` sessions and takes
`{ "currentPassword": "...", "newPassword": "..." }`. The current password is
required even in a restricted session that was just created, so a stolen
restricted session cannot replace the password. It uses the reauthentication
limits (`password.reauth` and `password.network`) with one hash verification,
against a dummy hash when the subject has no password:

| Outcome | Status | Body |
| --- | --- | --- |
| Changed | 200 | `{ "restrictionLifted": true, "otherSessionsRevoked": true }` |
| Wrong current password or no password | 400 | `Authentication.InvalidCredentials` |
| New password refused | 422 | `Authentication.PasswordPolicy` (`FieldValidationError`, `field` `newPassword`) |
| Limit full | 429 with `Retry-After` | `Authentication.AttemptsExceeded` |
| Password changed meanwhile | 409 | `Authentication.Conflict` |
| Impersonation session | 409 | `Impersonation.ActorRefused` |

`PasswordCredentialService.ChangePasswordAsync(currentPassword, newPassword,
networkPartition, currentSessionId, revokeOtherSessions = true)` is the service
behind it and returns whether other sessions were revoked. In one transaction it
writes the password, bumps the account versions, clears the marker, revokes
every other session of the subject except `currentSessionId`, and writes
`Authentication.PasswordChanged`. Afterwards it lifts the current session's
stored `SetupRequired` or `PasswordChangeRequired` restriction when the principal
source now returns none. A store that does not declare
`SupportsRevokeOthers` writes with `Preserve` and the route answers
`otherSessionsRevoked: false`; the EF store declares it. The service does not use
`RevokeOtherSessionsAsync`, which needs an unrestricted session.

Turning `RequireChangeAtLogin` on restricts every
user whose password fails the policy at their next login, imported hashes
included, so announce it first.

## Set a password

`SetPasswordAsync(subject, newPassword, actorKey, sessionEffect)` is a trusted
server-side write for the host's own change-password or administration flow.
The password must meet the subject's [password policy](/tasselli-dotnet/0.41.0/en/passwords#set-the-password-policy),
otherwise it throws `Authentication.PasswordPolicy` (422), and the throw is a
`PasswordPolicyException` that carries the reason. It bumps the credential version, clears
outstanding proofs and, with `FactorChangeSessionEffect.RevokeAll` (the
default), ends every session of the subject. `actorKey` is an opaque key of
the operator or service, never an email or name. The policy applies on set,
change and reset, and, with `RequireChangeAtLogin`, as a re-check at password
login (see [tighten the policy](/tasselli-dotnet/0.41.0/en/passwords#tighten-the-policy-without-locking-anyone-out));
reauthentication never applies it. `SetPasswordAsync` rejects
`FactorChangeSessionEffect.RevokeOthers`. `HasPasswordAsync`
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
have signed in again. The default of the
[verification gate](/tasselli-dotnet/0.41.0/en/production#container-memory) then counts the memory of
that hash too.

### Check hashes before an upgrade

Earlier versions of Tasselli accepted some values that the hasher now refuses:

- `IsSupportedHash` accepted a string with a `data=` parameter, or with some
  characters outside ASCII.
- `Verify`, when your own code called it directly, also computed hashes outside
  the ceilings, such as m=1024, m=80000 or t=5.

An account with such a hash can no longer sign in with its password, and the
answer looks like a wrong password. If you keep hashes in your own table, run
`IsSupportedHash` of the new version over them before you upgrade, for example
in a small console program: it does not load libsodium. Reset the passwords it
refuses, or verify them with other code.

The rows Tasselli stores are encrypted, so you cannot search them. Only the first
change affects them, because the Tasselli services always ask `IsSupportedHash`
before `Verify`. After the upgrade, watch the counter in
[audit and telemetry](/tasselli-dotnet/0.41.0/en/passwords#audit-and-telemetry).

## Reset a password

`PasswordResetService` issues and redeems reset links over
[single-use emailed links](/tasselli-dotnet/0.41.0/en/one-time-intents) with the purpose
`foundation.password-reset`. `MapTasselliPasswordRoutes` maps `POST
/auth/identity/password-reset/{browser|native}/request` and `/complete` when
reset is enabled (see [the identity routes](/tasselli-dotnet/0.41.0/en/identity-http#map-the-password-routes)),
and a host can still map its own. Enable it with
`PasswordCredentialOptions.ResetEnabled` (or `TasselliIdentityOptions.Password.ResetEnabled`)
and register `AddTasselliOneTimeIntents`, `AddTasselliOneTimeIntentStore<TContext>`,
`AddInteractiveSessions` and an `IPasswordResetMailer`. Start fails when one is
missing; resolving the service while reset is disabled throws.

`RequestAsync(login, networkPartition)` answers the same, and takes at least
`ResetMinimumDuration` (400 ms by default, up to 2 seconds), whether the login
exists or not. It ends at that minimum rather than on a timer tick, unless the
request's own work takes longer. Only the network limit is reported, as
`Authentication.AttemptsExceeded` with `RetryAfterSeconds`; a full pair or
login limit, an unknown login and a delivery failure end silently. Because
`password.reset.login` counts from any network, a third party who sends 30
requests for a login in a day fills it and suppresses that account's reset mail
for up to a day, silently for both of them.

By default a reset also gives a password to an account that has none, for example
one that signs in only through a company's provider. Set
`PasswordCredentialOptions.ResetRequiresPassword` (or
`TasselliIdentityOptions.Password.ResetRequiresPassword`) to send such an account no link:
the request ends silently, and links issued by staff still work. Leave it off when
new users set their first password through a reset. See
[password reset links](/tasselli-dotnet/0.41.0/en/one-time-intents#password-reset-links).

`ResetAccountLimits` (and `TasselliEmailLinkOptions.AccountLimits`
for email login links) also limits mail by the account a login resolves to, so
a username, an email address and every login variant your resolver accepts
share one budget. It is on by default at 10 per hour and 30 per day, the values
of the login limits, so an account with one login sees no change, and an
account with several logins gets at most that much mail in all. It applies in
addition to the login limits, after the resolver found the account, and a full
key ends the request silently like an unknown login: no link and no mail, and
`tasselli.password_reset.account_limited` (or
`tasselli.email_link.account_limited`) counts it. A decoy account spends the
key as a real one does. The key costs one more limiter write on the known-login
path, inside the `ResetMinimumDuration` padding; with the padding set to zero
the extra write shows in the timing, as the intent and the mail already do.
A [subject erasure](/tasselli-dotnet/0.41.0/en/subject-erasure) deletes the
account key's rows for the windows configured at that time.

Change it with other values, or disable it with an empty array:

```csharp
options.ResetAccountLimits =
    [new(TimeSpan.FromHours(1), 10), new(TimeSpan.FromDays(1), 30)];
options.ResetAccountLimits = []; // no account limit
```

Avoid a small hourly budget such as 3: the pair limit admits 3 requests an hour
from one network, so a single network that knows one login would keep a 3 per
hour account key full.

The limit has a recovery trade-off. A sustained, targeted attack that keeps the
account key full also throttles the real owner until the window ends: their own
request answers like any other and sends nothing. For reset, the mails the
attack triggers are working links in the owner's inbox, because a reset link is
not bound to the requester, so the owner is stuck only in the gaps between
them; once the daily key is full that gap can last most of a day. Email login
links are bound to the requesting client, so the mails an attacker triggers are
useless to the owner, who signs in another way for the window. A staff-issued
reset (`IssueForSubjectAsync`) has no limit and stays the way out. The same
holds for the login limit of an account with one login.

For a known
login it issues a link that lasts `ResetLifetime` (30 minutes by default,
5 minutes to 24 hours) and calls the mailer.

```csharp
public sealed class ResetMailer(IMailOutbox outbox, ProductUsers users)
    : IPasswordResetMailer
{
    public async Task SendAsync(PasswordResetLink link, CancellationToken cancellationToken)
    {
        // Look up the address stored for link.Subject and build the URL; enqueue only, never send inline.
    }
}
```

The mailer runs inside the padded window, so it must only enqueue, for example
with the [mail outbox](/tasselli-dotnet/0.41.0/en/background-work#persist-before-delivery). The
product sends to the address it stores for `link.Subject` and builds the link
URL. Never log the token.

### Tell the mail who asked and pass product data

`PasswordResetLink.Issuer` says who asked for the
link: `PasswordResetIssuer.SelfService` for `RequestAsync`, or an issuer of
kind `PasswordResetIssuerKind.Staff` whose `ActorKey` is the actor key passed
to `IssueForSubjectAsync`, so one mailer can word the two mails differently.
`PasswordResetLink.Context` carries product data for the mail, such as a brand
or a locale, when the caller passes it to the overloads
`RequestAsync(login, networkPartition, context)` and
`IssueForSubjectAsync(subject, actorKey, revokeSessions, context)`; it is null
otherwise.

```csharp
await resets.RequestAsync(
    login,
    networkPartition,
    new Dictionary<string, string> { ["brand"] = "acme", ["locale"] = "it-IT" },
    cancellationToken);
```

The context goes to the mailer and nowhere else: it is never stored, never put
in the link or the token, never written to an audit row or a security event,
and never logged. The mailer gets a read-only copy, so later changes to the
caller's dictionary do not reach it. It holds at most 16 entries
(`PasswordResetLink.MaximumContextEntries`), each key 1 to 64 characters
(`MaximumContextKeyLength`) and each value 0 to 256 characters, never null
(`MaximumContextValueLength`). A context beyond these limits throws
`ArgumentException` before anything else happens: on a request before the
login is looked up, whether or not it exists, and on a staff reset before any
session ends. The reset request route passes no context.

`CompleteAsync(token, newPassword)` returns a `PasswordResetStatus`:
`PolicyRejected` before the link is spent when the subject's password policy
fails, `Invalid`, `Expired` or `AlreadyUsed` for the link, `CredentialChanged`
when the password or a factor changed after the link was issued, `Blocked`
when the resolver reports the account as blocked (see
[report a blocked account](/tasselli-dotnet/0.41.0/en/passwords#report-a-blocked-account)), and
`Completed`. The policy is resolved only after the token matched, for the
subject the link belongs to, so a link that does not match answers `Invalid`
even with a short password; this stops probing the policy with made-up tokens. A
policy failure keeps the link usable. For a link that the person requested,
`FindByLoginAsync` must still resolve the login typed then to the same subject,
and the subject must still resolve through `ISessionPrincipalSource`; otherwise
the result is `Invalid` and the link is spent. A link issued by staff has no
login to check. The new password is written as a Reset bound to the link's
credential version, with `ResetSessionEffect` (`RevokeAll` by default), and
clears the `RequireChangeAtLogin` marker. The reset routes do not sign the user
in and answer 400 `Authentication.InvalidProof` for every link failure, so the
client logic is "request a new link". One more answer exists: a [password write
participant](/tasselli-dotnet/0.41.0/en/passwords#write-product-rows-with-the-password) that refuses
the write gives 409 `Authentication.PasswordWriteRefused`. The link is already
spent then, so the client asks for a new link here too, not a retry with the
same one.

An exception after the link is spent, from `ResolveSubjectAsync`, `FindByLoginAsync`,
`ISessionPrincipalSource`, the hasher or the password store, propagates to the
caller and leaves the link spent and the password unchanged; the user requests
a new link. Tasselli does not give the link back, so a link is never redeemed
twice.

## Issue a staff reset

`PasswordResetService.IssueForSubjectAsync(subject,
actorKey, revokeSessions = true)` is a trusted server-side call for a support
tool. There is no route: Tasselli checks nothing about the actor. Your product
decides who may reset whom, including an impersonating staff member, a staff
target or a target more privileged than the actor, and rate-limits its own tool,
because no request limit applies. It needs `ResetEnabled`, the `PasswordResetService`
dependencies and an `IPasswordResetMailer`.

```csharp
await resets.IssueForSubjectAsync(
    new AuthenticationSubject("app", userId),
    "staff:" + staffId,
    revokeSessions: true,
    cancellationToken);
```

The call validates `actorKey` as an opaque key, never an email or name, and
refuses the reserved keys `foundation.password-reset` and
`foundation.password-reset.staff` with `Authentication.InvalidInput`; a subject
of another authority throws `ArgumentException`. It then, in this order:

1. ends every session of the subject through the actor-keyed
   `InvalidateSubjectAsync` when `revokeSessions` is true (the default),
   including the impersonations of the subject and those the subject started as
   staff. It throws `InvalidOperationException` when no
   `IInteractiveSessionStore` is registered, and a non-EF store must implement
   that method;
2. issues a link bound to the current credential version, with the purpose
   `foundation.password-reset.staff.` plus 32 hex characters of the digest of
   `actorKey`;
3. writes the audit row `Authentication.PasswordResetIssued` with the actor key,
   before the token leaves the service;
4. hands the link to `IPasswordResetMailer`, with an `Issuer` of kind `Staff`
   and the actor key, plus the optional context.

The token never returns to the caller, so a staff reset cannot become a staff
sign-in as the user. A mailer exception does propagate, with the link unusable
to anyone without the mail. `CompleteAsync` accepts these links and writes
`Authentication.PasswordReset` with the issuing actor key, found through the
subject's `PasswordResetIssued` rows; two staff members who issue links for one
subject are attributed correctly. A link whose issuing row is gone completes with the
actor key `foundation.password-reset.staff`, and so does one on a store that
lacks `FindResetIssuerAsync`, rather than strand a valid mail.
`IPasswordCredentialStore` gains `RecordEventAsync` and `FindResetIssuerAsync`,
default members that throw `NotSupportedException`; the EF store implements both.

The current password keeps signing in until the reset completes, and links
issued earlier stay valid until a password write. To end them first, call
`OneTimeIntentService.RevokeForSubjectAsync(subject, PasswordResetService.Purpose)`
(see [revoke outstanding links](/tasselli-dotnet/0.41.0/en/one-time-intents#revoke-outstanding-links)).
For immediate lockout combine the call with `RequireChangeAtLogin` or revoke the
credential in your host.

## Write product rows with the password

`ISecurityEventObserver` runs after the write committed and a failing observer
is swallowed, so it cannot make a product side effect, such as a credential
epoch that ends personal API tokens, atomic with the password. An
`IPasswordWriteParticipant<TContext>` can, with the EF store only: it runs
inside the store's transaction, under the account lock, on the context that
holds the new password row, after the account and audit rows changed and
before `SaveChanges`.

```csharp
public sealed class TokenEpoch : IPasswordWriteParticipant<AppDbContext>
{
    public async Task OnWritingAsync(
        AppDbContext context,
        PasswordWriteNotice write,
        CancellationToken cancellationToken
    )
    {
        // Product entity mapped in AppDbContext; saved with the password.
        // An upsert: the first password of a new user has no row yet.
        ApiTokenEpoch? epoch = await context.TokenEpochs.SingleOrDefaultAsync(
            row => row.UserId == write.Subject.UserId,
            cancellationToken
        );
        if (epoch is null)
        {
            epoch = new() { UserId = write.Subject.UserId };
            context.TokenEpochs.Add(epoch);
        }
        epoch.CredentialVersion = write.CredentialVersion;
    }
}

services.AddTasselliPasswordWriteParticipant<AppDbContext, TokenEpoch>();
```

- It runs for every write that stores a hash: `Set` (staff set and
  self-service change), `Reset` (self-service and staff-issued links) and
  `Import`, including an `OnlyIfAbsent` import that fills an empty slot, where
  `PasswordWriteNotice.ChangesCredential` is false and `CredentialVersion` did
  not move. It never runs for `Rehash` or for a write that ends `Unchanged`,
  `Present` or `Conflict`.
- `PasswordWriteNotice` carries the subject, the kind, the actor key, the time,
  the credential version after the write and `ChangesCredential`; never the
  hash.
- Use only the context it receives, and the connection and transaction under
  it, for the rows of this write. A second context or connection gets no
  atomicity, and a write through it waits on the locks this transaction holds:
  the SQLite database write lock until the busy timeout, or the locked account
  and password rows on PostgreSQL until the command timeout, so the password
  write fails. Do not change Tasselli entities tracked by the context, and do
  not commit, roll back or replace its transaction.
- A participant that throws rolls back the password, the account changes, the
  audit row and every product change on that context. A row the participant
  added or changed that fails at the store's `SaveChanges` (a product unique
  or foreign key violation, a `DbUpdateException` naming that row) counts as
  the same refusal. The caller gets
  `StrongAuthenticationException` with `Authentication.PasswordWriteRefused`
  (409 through `ClientError` and the identity routes) and the participant's
  exception as `InnerException`; Tasselli logs nothing, so log in the
  participant. A reset link is spent by then: the user requests a new one. A
  participant's `OperationCanceledException` is not wrapped.
- The account row of a first password, and its
  `Authentication.SubjectInitialized` audit row, are committed before the
  transaction, so both remain after a refusal; the account carries no
  credential and no password event is written.
- A provider execution strategy (for example `EnableRetryOnFailure`) runs the
  whole write again on a new context after a transient failure, including a
  transient exception the participant throws, so the participant runs again
  and must give the same result when repeated.
- Atomicity covers only entities mapped in the same `TContext`, or a context
  the product enlists in that transaction on the same connection. A call to
  another service or database is not rolled back.
- The participant holds the account lock and the open transaction: keep it to
  a few short statements (a budget of tens of milliseconds), with no network
  calls.
- Registering the same type twice adds it once. The store takes the
  participants through the optional `passwordWriteParticipants` constructor
  parameter, which dependency injection fills; a store built by hand without
  it runs none.
- A [subject erasure](/tasselli-dotnet/0.41.0/en/subject-erasure) does not call it: deleting the
  password is not a password write. A product that ends personal API tokens
  here ends them in its erasure participant too.

## Audit and telemetry

Every write adds one audit row in the same transaction:
`Authentication.PasswordSet`, `Authentication.PasswordReset`,
`Authentication.PasswordChanged` (the self-service change),
`Authentication.PasswordImported` or `Authentication.PasswordRehashed`. A staff
issue writes `Authentication.PasswordResetIssued`. A rejected login or
reauthentication writes `Authentication.PasswordRejected`, without an account
key for an unknown login, and a correct password on a blocked account writes
`Authentication.LoginBlocked`. The first password of a subject
without a strong authentication account also writes
`Authentication.SubjectInitialized`. `ToString()` of every password type is
redacted, and no hash or token reaches a log, an audit row or an exception.

The reset service writes no logs. It reports through the
`Tasselli.Authentication` meter, which `AddTasselliObservability` now
subscribes to: `tasselli.password_reset.delivery_failures` counts requests
whose link could not be issued or handed to the mailer, and
`tasselli.password_reset.overruns` records, in milliseconds, requests that
took longer than `ResetMinimumDuration`. A growing overrun count means the
padding no longer hides the known-login path; move work out of the mailer.

`tasselli.password_login.unsupported_hashes` on the same meter counts the
password checks, at login, reauthentication or password change, of an account
whose stored hash the hasher refuses. Each was answered as a wrong password,
whatever the user typed. When it grows, some accounts need a
[password reset](/tasselli-dotnet/0.41.0/en/passwords#reset-a-password), which stores a new hash. It
has no tags and writes no log line, so it does not say which accounts.

The same meter also carries
`tasselli.password_login.account_limited` (see
[limits and the client IP](/tasselli-dotnet/0.41.0/en/passwords#limits-and-the-client-ip)),
`tasselli.password_login.recheck_failures` and
`tasselli.password_login.compliance_unsupported` (see
[tighten the policy](/tasselli-dotnet/0.41.0/en/passwords#tighten-the-policy-without-locking-anyone-out));
`tasselli.login_flow.release_failures`, `tasselli.step_up.release_failures`,
`tasselli.post_login.failures` and `tasselli.security_events.failures` (see
[strong authentication](/tasselli-dotnet/0.41.0/en/strong-authentication#react-to-logins-and-security-events));
and `tasselli.email_link.delivery_failures`,
`tasselli.email_link.overruns`,
`tasselli.password_reset.account_limited` and
`tasselli.email_link.account_limited`.

A product that wants to notify users observes these writes through
`ISecurityEventObserver`, which reports `PasswordSet`, `PasswordReset`,
`PasswordChanged`, `PasswordImportedReplace` and `PasswordResetIssued` after the
write committed.

Next: [map the identity routes](/tasselli-dotnet/0.41.0/en/identity-http) and
[integrate strong authentication](/tasselli-dotnet/0.41.0/en/strong-authentication).
