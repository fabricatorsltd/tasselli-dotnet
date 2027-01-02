# Map the Tasselli identity routes

`AddTasselliIdentity` and `MapTasselliIdentity`
give a host one MFA policy evaluated over its own facts, HTTP routes for factor
management, step-up, password reauthentication and discoverable passkey login,
and an authentication state the client reads to decide what to show. Nothing
changes for a host that does not call them.

The product still owns users, roles, tenants, account linking and the login
screens. Tasselli evaluates the MFA rules and runs the flows.

Everything else has its own call: a runtime policy provider for the password and
MFA rules, routes for password login, the second factor, email-link login, OIDC
login, password change and reset, unlinking a login provider, session assertions
for a stateless BFF, staff impersonation, a post-login hook and a security event
observer. `MapTasselliIdentity` always maps the state, factor management,
step-up and browser and native passkey login routes. It maps password
reauthentication only when `AddTasselliIdentity` registers passwords (the
default), and provider reauthentication, action confirmation verification,
remembered factors and device keys only with their own registration
(`AddTasselliIdentityOidcReauthentication`, `AddTasselliActionConfirmation`,
`AddTasselliAccess` with `RememberedFactor` set, `AddTasselliDeviceKeys`), so a
host that registers nothing else gets no other route.

## Register the identity

```csharp
services.AddScoped<IAuthenticationFactsSource, ProductAuthenticationFacts>();
services.AddTasselliIdentity(options =>
{
    options.Mfa.RequiredRoles = ["administrator"];
    options.Mfa.TenantRoles = ["owner", "administrator"];
    options.ElevationLifetime = TimeSpan.FromMinutes(5);
});

app.UseRouting();
app.UseCors();
app.UseAuthentication();
app.UseAuthorization();
app.MapTasselliSessions();
app.MapTasselliIdentity();
```

`AddTasselliIdentity` requires an `IAuthenticationFactsSource`,
`AddStrongAuthentication` with `AddStrongAuthenticationStore<TContext>`,
`AddInteractiveSessions` and `AddTasselliSessionHttp`, which also registers the
CORS services and the `TasselliSession` scheme. With `passwords: true`, the default, it also calls
[`AddTasselliPasswords`](/tasselli-dotnet/0.41.0/en/passwords), which needs the password store and
hasher; start fails when no `IPasswordCredentialStore` or
`IAuthenticationAttemptLimiter` is registered, rather than `/state` answering
500 later. Tasselli passkey login needs an `IAuthenticationAttemptLimiter`, which
`AddTasselliPasswordStore` registers; `MapTasselliIdentity` throws when
passkey login is enabled without one, when `StrongAuthenticationOptions.Methods`
lists `Passkey` and no `IPasskeyVerifier` is registered (`AddNativePasskeys`
registers one), and when `AddTasselliIdentity` was not called.

It registers:

- `AddTasselliAssurance`, `AddTasselliIdentityPolicy` and
  `AddTasselliAuthorizationResults`;
- `TasselliHttpAuthenticationAuthority` as `IStrongAuthenticationAuthority`
  and `TasselliSessionPrincipalSource` as `ISessionPrincipalSource`, each only
  when the host registered none. A host can keep its own authority and
  principal source and delegate to `TasselliAuthenticationPolicy`;
- `AuthenticationStateService`;
- a CORS policy provider that serves the `TasselliSession.Identity` policy
  (`InteractiveSessionDefaults.IdentityCors`) and passes every other policy
  name to the provider it wraps.

Tasselli wraps the `ICorsPolicyProvider` and the
`IAuthorizationMiddlewareResultHandler` registered when it is called. Register
your own before `AddTasselliIdentity`; one registered later fails at start.

### A complete host with password sign-in

The smallest host that signs people in with a password and protects a route.
It needs the packages `Tasselli.Authentication`, `Tasselli.Authentication.AspNetCore`,
`Tasselli.Authentication.EntityFrameworkCore`, `Tasselli.Infrastructure` and
`Tasselli.Kernel.AspNetCore`, and here the SQLite provider of EF Core:

```csharp
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Infrastructure.Security;
using Tasselli.Kernel.AspNetCore;

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
IServiceCollection services = builder.Services;

services
    .AddDataProtection()
    .SetApplicationName("example")
    .PersistKeysToFileSystem(new DirectoryInfo(builder.Configuration["KeyRing"]!));
services.AddDbContextFactory<AppDbContext>(options =>
    options.UseSqlite(builder.Configuration.GetConnectionString("App"))
);

services.AddStrongAuthentication(options =>
{
    options.Authority = AppDirectory.Authority;
    options.Issuer = "Example";
    options.Methods = StrongAuthenticationMethods.Primary;
});
services.AddStrongAuthenticationStore<AppDbContext>();
services.AddInteractiveSessions(options =>
{
    options.Authority = AppDirectory.Authority;
    options.ApplicationId = "example-web";
});
services.AddTasselliSessionHttp(options =>
    options.BrowserOrigins = ["https://app.example.com"]
);

services.AddTasselliActionLimiter<AppDbContext>(options =>
    options.PartitionKey =
    [
        .. Convert.FromBase64String(builder.Configuration["Limits:PartitionKey"]!),
    ]
);
services.AddTasselliPasswordStore<AppDbContext>();
services.AddSingleton<IPasswordHasher, Argon2idPasswordHasher>();

services.AddScoped<IAuthenticationFactsSource, DirectoryFacts>();
services.AddScoped<IAuthenticationAccountResolver, DirectoryAccounts>();
services.AddTasselliIdentity(options =>
{
    options.LoginMethods = LoginMethods.Password;
});
services.AddAuthorization();

WebApplication app = builder.Build();
app.UseTasselliExceptionHandler();
app.UseRouting();
app.UseCors();
app.UseAuthentication();
app.UseAuthorization();
app.MapTasselliSessions();
app.MapTasselliIdentity();
app.MapTasselliLogin();
app.MapGet("/api/hello", () => "Hello")
    .RequireAuthorization(policy =>
        policy
            .AddAuthenticationSchemes(InteractiveSessionDefaults.Scheme)
            .RequireAuthenticatedUser()
    );
app.Run();
```

`/api/hello` names the session scheme in its policy. When an endpoint and its group
both call `RequireAuthorization`, ASP.NET Core merges the policies into one:

- Every requirement of every policy must pass.
- The schemes add up, and one that signs in is enough. A group with the session
  scheme and an endpoint with an API key scheme accept either credential, not both
  together. `RequireApiScope` and a credential policy bring their scheme too: inside a
  group with the policy of the session, such an endpoint opens with the API key alone.
  When an endpoint takes one kind of caller, keep it out of the group of the other, or
  require a claim that only that scheme issues.
- `RequireAuthorization()` without a policy adds the default policy of the host, but
  only while no policy built in code, such as the one of `/api/hello`, is attached to
  the endpoint: that one drops the default policy, also the one the group asked for.
  When every endpoint of a group must meet a rule, give the group a policy with a name.
- The fallback policy applies only to an endpoint without any authorization of its
  own, and is never merged.
- `AllowAnonymous()`, on the endpoint or its group, switches all of them off.

`Authority` names your user directory. It is part of every stored account, so
choose it once and use the same value in both options and in every
`AuthenticationSubject`. `ApplicationId` names the application a session belongs
to, and `Issuer` is the name an authenticator app shows. The context, the login
lookup and the facts are yours:

```csharp
public static class AppDirectory
{
    public const string Authority = "example";
}

public sealed class AppUser
{
    public Guid Id { get; set; }
    public required string Login { get; set; }
}

public sealed class AppDbContext(DbContextOptions<AppDbContext> options)
    : DbContext(options)
{
    public DbSet<AppUser> Users => Set<AppUser>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<AppUser>().HasIndex(user => user.Login).IsUnique();
        modelBuilder.ApplyConfiguration(new AuthenticationAccountConfiguration());
        modelBuilder.ApplyConfiguration(new AuthenticationCredentialConfiguration());
        modelBuilder.ApplyConfiguration(new AuthenticationChallengeConfiguration());
        modelBuilder.ApplyConfiguration(new AuthenticationAuditConfiguration());
        modelBuilder.ApplyConfiguration(new InteractiveSessionConfiguration());
        modelBuilder.ApplyConfiguration(new InteractiveSessionTokenConfiguration());
        modelBuilder.ApplyConfiguration(new AuthenticationPasswordConfiguration());
        modelBuilder.ApplyConfiguration(new LoginContinuationConfiguration());
        modelBuilder.ApplyConfiguration(new ActionLimitConfiguration());
    }
}

public sealed class DirectoryAccounts(AppDbContext context)
    : IAuthenticationAccountResolver
{
    public async Task<AuthenticationSubject?> FindByLoginAsync(
        string login,
        CancellationToken cancellationToken
    )
    {
        string normalized = login.Trim().ToLowerInvariant();
        AppUser? user = await context
            .Users.AsNoTracking()
            .SingleOrDefaultAsync(user => user.Login == normalized, cancellationToken);
        // The column's collation may match a login that is spelled differently.
        return user is null
            || !string.Equals(user.Login, normalized, StringComparison.Ordinal)
            ? null
            : new AuthenticationSubject(AppDirectory.Authority, user.Id);
    }
}

public sealed class DirectoryFacts(AppDbContext context) : IAuthenticationFactsSource
{
    public async Task<AuthenticationPrincipalFacts?> GetPrincipalAsync(
        AuthenticationSubject subject,
        string applicationId,
        CancellationToken cancellationToken
    ) =>
        await context.Users.AnyAsync(
            user => user.Id == subject.UserId,
            cancellationToken
        )
            ? new AuthenticationPrincipalFacts(subject, [])
            : null;

    public async Task<AuthenticationFacts?> GetAsync(
        AuthenticationSubject subject,
        string applicationId,
        CancellationToken cancellationToken
    ) =>
        await GetPrincipalAsync(subject, applicationId, cancellationToken) is { } principal
            ? new AuthenticationFacts(principal) { Tenants = [] }
            : null;

    public Task<AuthenticationTenantFacts?> GetTenantAsync(
        AuthenticationSubject subject,
        string applicationId,
        string tenantId,
        CancellationToken cancellationToken
    ) => Task.FromResult<AuthenticationTenantFacts?>(null);
}
```

Create each user's first password with `PasswordCredentialService.SetPasswordAsync`
([set a password](/tasselli-dotnet/0.41.0/en/passwords#set-a-password)), and generate the migration with
your EF tooling. The sign-in route is then
`POST /auth/identity/login/browser/password`. Store `Login` in lowercase, because
the lookup lowercases what the person types and then compares it exactly. When accounts can be disabled,
return null for a disabled one from both `DirectoryAccounts` and `DirectoryFacts`.

To add a factor, no further table is needed:

- TOTP: add `Totp` to `StrongAuthenticationOptions.Methods`.
- Passkeys: add `Passkey` there and to `LoginMethods`, and call
  `AddNativePasskeys`.

Before production:

- Encrypt the key ring. The sample writes the Data Protection keys to a folder in
  clear, and those keys protect the password hashes, the factors and the session
  tokens. See [protect the key ring](/tasselli-dotnet/0.41.0/en/secret-protection#register-a-persistent-key-ring).
- Behind a reverse proxy, configure forwarded headers for both the scheme and the
  client address. Without the scheme the session routes answer 403, and without
  the address everyone shares one network limit. See
  [the trusted client address](/tasselli-dotnet/0.41.0/en/request-security#trusted-client-address).

## Supply the facts

`IAuthenticationFactsSource` answers three questions; null from any of them
denies with 403 `Authentication.AccessDenied`:

- `GetPrincipalAsync(subject, applicationId)` runs on every session request.
  Return the subject's roles (at most 100, each 1 to 128 characters) and an
  optional product `SessionRestrictionPolicy`, from one cheap read. The
  restriction can carry a stricter session policy (see
  [carry a session policy](/tasselli-dotnet/0.41.0/en/strong-authentication#carry-a-session-policy-with-the-restriction)).
- `GetAsync(subject, applicationId)` feeds `/state`: the principal facts, at
  most 100 tenants with `TenantsTruncated`, and an optional `Product` JSON value
  of at most 16 KB that is passed through as it is.
- `GetTenantAsync(subject, applicationId, tenantId)` returns one tenant for
  enforcement, with its roles, `TenantMfaMode` and `MfaEnforceFrom`. It is
  never derived from the possibly truncated list.

## Set the MFA and reauthentication policy

`TasselliIdentityOptions` holds the policy:

| Option | Default | Rule |
| --- | --- | --- |
| `Mfa.Required` | false | Every subject needs a second factor |
| `Mfa.RequiredRoles` | empty | Subject roles that need one; at most 50 |
| `Mfa.TenantRoles` | empty | Tenant roles covered by `TenantMfaMode.RequiredForRoles`; at most 50 |
| `Mfa.EnforceFrom` | null | The global and role rules apply when null or once the clock reaches it |
| `Mfa.RestrictSetupRequiredSessions` | true | Issue SetupRequired sessions to subjects that need a factor and have none |
| `Mfa.SetupSessionLifetime` | 1 hour | 1 minute to 1 day |
| `Mfa.AllowedFactors` | Totp, Passkey | Factor kinds that count for compliance and may be newly enrolled; `DeviceKey` and, with it, `DeviceKeyApproval` are also accepted, see [device keys](/tasselli-dotnet/0.41.0/en/strong-authentication#device-keys) and [approvals](/tasselli-dotnet/0.41.0/en/strong-authentication#approve-a-browser-request-with-a-device-key) |
| `LoginMethods` | Password, Passkey | Reported in `/state`; Passkey enables passkey login |
| `StepUpMethods` | Totp, Passkey, Primary | Only those also in `StrongAuthenticationOptions.Methods` are used, so the default suits a host without passkeys; `DeviceKey` and `DeviceKeyApproval` are added by the host |
| `ReauthenticationMethods` | Password, ExternalProvider | Sources of a Primary step-up |
| `SessionMaximumAuthenticationAge` | 30 days | 1 minute to 90 days |
| `StepUpMaximumAge` | 10 minutes | 30 seconds to 1 day |
| `ElevationLifetime` | null | 1 to 15 minutes; null disables elevation |
| `AllowRecoverySessions` | true | |
| `AllowRecoveryFactorReplacement` | false | A Recovery session may enroll a factor and then remove a lost one; see [replace a lost factor](/tasselli-dotnet/0.41.0/en/strong-authentication#replace-a-lost-factor-from-a-recovery-session) |
| `AdmissionReads` | PerRequest | `Always` rereads the principal facts at every admission check |
| `FactorChangeEffect` | Preserve | Session effect of a factor change |
| `Revocation` | null | Session revocation policy |
| `Password` | see [passwords](/tasselli-dotnet/0.41.0/en/passwords) | Applied to `PasswordCredentialOptions` |
| `PasskeyLoginNetworkLimit` | 30 per minute | Per client network |
| `PasskeyLoginGlobalLimit` | 600 per minute | Requests without a client IP, counted together |
| `ContinuationLifetime` | null (5 minutes) | 30 seconds to 15 minutes when set; effective value at most `StepUpMaximumAge` |
| `SecondFactorPairLimit` | 5 per 15 minutes | Second-factor attempts per subject and network, key `mfa.login.pair`; TOTP codes of a step-up per session, key `mfa.step-up.session` |
| `SecondFactorSubjectLimits` | 10 per 15 minutes and 50 per day | Per subject from any network, key `mfa.login.subject`; TOTP codes of a step-up per subject from any session, key `mfa.step-up.subject`; 1 to 4 windows |
| `FactorRenameLimit` | 20 per hour | Factor renames per subject, key `factor.rename.subject`; every admitted request counts, an invalid name or unknown factor included; without an `IAuthenticationAttemptLimiter` the route is not mapped |
| `EmailLink` | see [email link](/tasselli-dotnet/0.41.0/en/identity-http#sign-in-by-email-link) | Email login links |
| `Impersonation` | disabled | See [impersonation](/tasselli-dotnet/0.41.0/en/strong-authentication#impersonate-a-user-as-staff) |

A subject has a factor when it has TOTP or at least one passkey; recovery codes
alone are not a factor. The evaluator applies these rules:

- MFA is required when `Mfa.Required` is set or the subject has a role in
  `Mfa.RequiredRoles`, and `EnforceFrom` is reached. While `EnforceFrom` is in
  the future, `/state` reports it.
- Setup is required when MFA is required and the subject has no factor.
- Step-up needs MultiFactor when the subject has a factor, otherwise Primary.
  The methods offered are the enrolled TOTP and passkey, plus Primary while
  step-up needs only Primary and a reauthentication source is enabled.
- Sessions start at Primary. A subject with a factor needs MultiFactor to
  start a new session (`LoginRequiredAssurance`).

When setup is required and `RestrictSetupRequiredSessions` is on, the session
is a SetupRequired [restricted session](/tasselli-dotnet/0.41.0/en/strong-authentication#restricted-sessions)
that lasts at most `SetupSessionLifetime`. After a factor enrollment on the
identity routes, Tasselli lifts that restriction when the stored kind is
SetupRequired, the product returned no restriction of its own, and setup is no
longer required. The lift is best effort after the enrollment commit; a
failure is logged and the route still succeeds. A product EnrollmentOnly
restriction is never lifted by Tasselli.

An enrollment completed under a fresh primary proof also
raises the session from Primary to MultiFactor, as a new login with the first
factor and the new factor would, whether MFA is required or optional. A passkey
enrollment gives MultiFactor too, never PhishingResistant, since the first
factor was not. The primary proof is a step-up proof of method Primary: the
`proof` of `POST /reauthentication/password`, the `proof` of
`POST /reauthentication/external/complete` (see
[reauthenticate through an external provider](/tasselli-dotnet/0.41.0/en/identity-http#reauthenticate-through-an-external-provider)),
or one the host mints with
`StrongAuthenticationService.CompletePrimaryStepUpAsync` after its own
reauthentication. Send it
in the step-up header (`X-Tasselli-Step-Up` by default) with the enrollment
begin, which records it on the challenge for the completion, or with the
completion itself. It must be minted for this session (the client binding
Tasselli mints per session, and the session id the proof records) and redeemed
within `StepUpMaximumAge`, and it is single use: the request redeems it, or the
completion consumes the challenge that carried it. A step-up proof of a second
factor, or the session alone, never raises, so a session stolen while fresh can
enroll a factor but does not gain MultiFactor. An account without a password or
a primary reauthentication the host wires (for example email link only) has no
such proof and keeps the fallback below. The raise also needs a Primary session
that is no longer restricted after the lift, is not an impersonation, still
holds the authentication and versions the request started with, and whose
account still has the enrolled factor. The session keeps its id, its
first-factor method and its authentication time: the time of the original
sign-in, so an operation that needs a recent sign-in or a recent password still
asks for one. Every access and refresh token issued before the raise stops
working, and the response carries new credentials in the login shape: the
browser profile gets new cookies and `{signInAgainForMfa: false, session,
csrfToken}`, the native profile gets `{signInAgainForMfa: false, session,
accessToken, refreshToken, binding, accessExpiresAt, refreshExpiresAt}` (and
`context` with session assertions) and must store the new tokens. The store
writes an `Authentication.SessionAssuranceRaised` audit. A Recovery or
MultiFactor session is not raised.

When the raise does not happen (no primary proof, a product restriction,
another repair still pending, a concurrent change, a store without
`RaiseSessionAssuranceAsync`),
the enrollment still succeeds, the credentials stay as they were and the
response is `{signInAgainForMfa}`, true when MFA is required and the session
is below MultiFactor, so the client can offer a new login. The flag is
advisory; nothing ends or downgrades the session if the client ignores it, and
the lifted session reaches every endpoint that asks for no more than Primary
and runs no tenant MFA check. An endpoint that needs MFA must declare
`RequireTasselliAssurance(AuthenticationAssurance.MultiFactor)` (see
[endpoint requirements](/tasselli-dotnet/0.41.0/en/authorization#combine-permission-and-assurance)),
which a step-up proof, a raised session or the new login then satisfies.

### Resolve the policy from the product

The MFA policy and the password policy come from an
`IIdentityPolicyProvider`, resolved per check and cached for the request scope
only. The default provider reads these options through `IOptionsMonitor`, so
options bound to configuration apply after a reload. A provider you register
replaces the options entirely, with no merge: `Mfa.Required`,
`Mfa.RequiredRoles` and the other rules above are then ignored. The provider
returns an `MfaPolicy` per subject (`Required`, `EnforceFrom`, `AllowedFactors`,
`AllowRecoverySessions`, `AllowRecoveryFactorReplacement`, `TenantRoles`,
`RestrictSetupRequiredSessions`, `SetupSessionLifetime`); the password half and a NIST sample are in
[set the password policy](/tasselli-dotnet/0.41.0/en/passwords#set-the-password-policy). `/state`
calls `GetMfaPolicyAsync` once per tenant entry, up to 100, besides the
subject, so keep the provider cheap or cache inside it.

`AllowedFactors` decides which enrolled factors count: setup is required when
MFA is required and the subject has no allowed factor, and the enrollment routes
answer 403 `Authentication.MethodUnavailable` for a kind that is not allowed,
before the challenge is created. Login and step-up still accept any enrolled
factor. Tightening never locks anyone out:

| Tightening | Existing session | Next login |
| --- | --- | --- |
| `Required` becomes true and the subject has no allowed factor | SetupRequired on the next request | Primary login; the session is restricted SetupRequired and can enroll |
| `AllowedFactors` drops TOTP and the subject has only TOTP | SetupRequired | TOTP still signs in and steps up (grandfathered); the session stays SetupRequired until an allowed factor exists |
| `AllowRecoverySessions` becomes false | Recovery sessions run to their expiry | Recovery codes no longer sign in; a user who lost every factor needs the staff path |
| `EnforceFrom` moves earlier | As `Required` | As `Required` |

### Re-read the principal facts within a request

`AuthenticationPolicyEvaluator` is scoped, one per request, and by default reads
`GetPrincipalAsync` once per subject per request: a subject the product
disables after the first check is still admitted until the request ends.
`AdmissionReads.Always` reads the facts again at every session admission
(`TasselliSessionPrincipalSource.ResolveAsync`) and every
`TasselliAuthenticationPolicy` check, so the next check answers
`Authentication.AccessDenied` or denies admission. A fresh read also resolves
the MFA policy again from the new roles. Each check then costs one
`GetPrincipalAsync` call and, with your own `IIdentityPolicyProvider`, one
`GetMfaPolicyAsync` call. Keep the evaluator scoped: registering it as
transient is not supported, and `Always` replaces that workaround.

## Enforce tenant MFA

Tenant rules are checked per tenant, only where the product calls the check.
Session admission applies the global and role rules only, because no tenant is
known at login. Call it in your tenant admission code:

```csharp
await http.RequireTasselliTenantMfaAsync(tenantId);
```

It reads the tenant through `GetTenantAsync` and the session's own assurance.
Without [conditional access](/tasselli-dotnet/0.41.0/en/conditional-access) it never reads a step-up
proof or an elevation. With `AddTasselliAccess`, it also evaluates
the tenant's `TenantEntry` and `StepUp` rules and the host's, as described in
[step-up and tenant entry](/tasselli-dotnet/0.41.0/en/conditional-access#step-up-and-tenant-entry):

| Code | Status | When |
| --- | --- | --- |
| `Authentication.AccessDenied` | 403 | Unknown or denied tenant |
| `Authentication.MfaSetupRequired` | 403 | MFA is required and the subject has no factor. It carries `factorElsewhere: true` when the subject's only factor is a device key of another native client |
| `Authentication.MfaLoginRequired` | 401 | MFA is required, the subject has a factor, and the session is below MultiFactor |
| `Authentication.Unauthorized` | 401 | The request has no TasselliSession |
| `Authentication.StepUpRequired` | 401 | With access: a `StepUp` rule asks a level or age the request's assurance does not meet; retry with an `X-Tasselli-Step-Up` proof |
| `Authentication.AccessPolicyUnavailable` | 503 | With access: the policy, the gate or a country resolution could not be read |

The check throws `StrongAuthenticationException`; the statuses above are those
`UseTasselliExceptionHandler` answers with. Through
`StrongAuthenticationException.ClientError` the handler also answers a 4xx
`ResultEnvelope` for `Authentication.ReauthenticationRequired` (401),
`Authentication.InvalidProof` (400), `Authentication.Conflict` (409),
`Authentication.AccountBlocked` (403), `Authentication.AccountNotLinked` (403)
and `Authentication.LastLoginMethod` (409); the `/auth/session/*` and
`/auth/identity/*` routes keep their own mapping.
`MfaLoginRequired` means "sign in again with a second factor": a step-up cannot
raise the session's own assurance, so asking for one would loop the client.
`AuthenticationPolicyEvaluator.RequireTenantMfaAsync(session, tenantId)` is the
same check for code that holds a `SessionIdentity`.

## Routes

`MapTasselliIdentity(prefix = "/auth/identity")` maps the routes below; the
`RepairKinds` and `SetupKinds` defaults are in
[choose the restriction kinds per route](/tasselli-dotnet/0.41.0/en/identity-http#choose-the-restriction-kinds-per-route):

| Method and path | Who | Requirements | Response value |
| --- | --- | --- | --- |
| GET `/state` | session | `AllowRestrictedSession()` | authentication state v2 |
| POST `/reauthentication/password` | session, only with passwords | `AllowRestrictedSession(RepairKinds)` | `{proof, assurance, expiresAt}` |
| POST `/reauthentication/external/{providerId}/begin` | session, only with `AddTasselliIdentityOidcReauthentication` | `AllowRestrictedSession(RepairKinds)` | `{authorizationUrl}` (browser) or `{challengeId, nonce, expiresAt}` (native) |
| POST `/reauthentication/external/complete` | browser session, as above | as above | `{proof, assurance, expiresAt}` |
| POST `/reauthentication/external/{providerId}/native/complete` | native session, as above, with the native delegates | as above | `{proof, assurance, expiresAt}` |
| GET `/factors` | session | `AllowRestrictedSession(RepairKinds)` | `[{id, name, method, createdAt, lastUsedAt}]`, `lastUsedAt` null until the factor completes a sign-in or a step-up; a device key is `method: "deviceKey"`, its `id` is the key id, and it adds `clientId` and `attestation` (the verdict, null when none), written only for device keys |
| POST `/factors/totp/enrollment` | session | as above, `AcceptTasselliStepUp()` | `{challengeId, sharedSecret, provisioningUri, expiresAt}` |
| POST `/factors/totp/enrollment/complete` | session | as above | `{signInAgainForMfa}`, with the login grant when raised |
| POST `/factors/passkeys/enrollment` | session | as above | `{challengeId, publicKey, expiresAt}` |
| POST `/factors/passkeys/enrollment/complete` | session | as above | `{signInAgainForMfa}`, with the login grant when raised |
| POST `/factors/device-keys/enrollment` | native session of a listed client, only with `AddTasselliDeviceKeys` | as above | `{challengeId, message, expiresAt}` |
| POST `/factors/device-keys/enrollment/complete` | as above | as above | the enrollment answer plus `keyId`, and `recoveryCodes` when issued |
| PATCH `/factors/{factorId}` | session, only with an `IAuthenticationAttemptLimiter` | none | 204; renames the factor, 1 to 80 characters; 429 `Authentication.AttemptsExceeded` past `FactorRenameLimit`; a device key id is accepted |
| DELETE `/factors/{factorId}` | session | `AcceptTasselliStepUp()` | 204; a device key id is accepted; 409 `Authentication.LastLoginMethod` for the last passkey of a person with [no other way to sign in](/tasselli-dotnet/0.41.0/en/identity-http#keep-the-last-way-to-sign-in) |
| POST `/factors/recovery-codes` | session | `AllowRestrictedSession(RepairKinds)`, `AcceptTasselliStepUp()` | `{codes}` |
| POST `/step-up/totp` | session | `AllowRestrictedSession(SetupKinds)` | `{challengeId, expiresAt}` |
| POST `/step-up/totp/complete` | session | as above | `{proof, assurance, expiresAt}`; 429 `Authentication.AttemptsExceeded` past the [step-up limits](/tasselli-dotnet/0.41.0/en/strong-authentication#limit-the-totp-codes-of-a-step-up) |
| POST `/step-up/passkey` | session | as above | `{challengeId, publicKey, expiresAt}` |
| POST `/step-up/passkey/complete` | session | as above | `{proof, assurance, expiresAt}` |
| POST `/step-up/device-key-approval` | browser session, only with `AddTasselliDeviceKeyApprovals` | as above | `{approvalId, link, number, expiresAt, retryAfterSeconds, notified?}` |
| POST `/step-up/device-key-approval/complete` | as above | as above | 202 `{status, retryAfterSeconds}`, or `{proof, assurance, expiresAt}` |
| POST `/device-key-approvals/pending`, `/open`, `/begin`, `/complete`, `/refuse`, `/push` | native session of a listed client, as above | impersonation and restricted sessions refused | see [the approval routes](/tasselli-dotnet/0.41.0/en/identity-http#device-key-approval-routes) |
| POST `/step-up/device-key` | native session of a listed client, only with `AddTasselliDeviceKeys` | as above | `{challengeId, message, expiresAt}` |
| POST `/step-up/device-key/complete` | as above | as above | `{proof, assurance, expiresAt}` |
| POST `/action-confirmations/verify` | session, only with `AddTasselliActionConfirmation` | no restricted, impersonation or Recovery session | `{ticket, expiresAt}`; see [confirm a sensitive action](/tasselli-dotnet/0.41.0/en/action-confirmation#verify-the-challenge) |
| POST `/passkey-login/{browser,native}/begin` | anonymous | session client, method, limit | `{challengeId, publicKey, expiresAt}` |
| POST `/passkey-login/{browser,native}/complete` | anonymous | as above | as `/auth/session/{profile}/login` |
| DELETE `/remembered-factors` | session, only with `RememberedFactor` | none; no fresh factor | `{revoked}`; revokes the grant this device presents |
| DELETE `/remembered-factors/all` | session, only with `RememberedFactor` | MultiFactor within 5 minutes; host access rules alone | `{revoked}`; revokes every grant of the user |

Request bodies are JSON: `{name}` for TOTP enrollment and a factor rename, `{challengeId, code}`
for TOTP completion, `{name, replaces?}` and `{challengeId, publicKey, signature, attestation?}` for
device key enrollment, `{keyId, actionChallengeId?}` and `{challengeId, signature}` for device key
step-up, `{challengeId, phrase}` for an action confirmation, `{challengeId, credential, name}` and
`{challengeId, credential}` for passkeys, with `credential` the WebAuthn
response object, `{challengeId, credential, requestId}` for the passkey login
completion, `{password}` for password reauthentication, `{returnPath}`
(browser) or `{clientId}` (native) for the provider reauthentication begin,
`{clientId, challengeId, nonce, idToken}` for its native completion and `{}`
for the other begin routes and the browser completion. Bodies are limited to
8 KB, to 72 KB on the passkey completion routes, to 32 KB on the native
provider reauthentication completion, and, on the device key routes, to
4 KB, or 4 KB plus the base64url length of `MaximumAttestationBytes` on the
enrollment completion.

The TOTP `provisioningUri` labels the account with the subject's `UserId`, or
with the name an `IAccountDisplayNameSource` supplies: see
[name the account in authenticators](/tasselli-dotnet/0.41.0/en/strong-authentication#name-the-account-in-authenticators).

Every response is a `ResultEnvelope` (`isSuccess`, `value`, `error`, and
`traceId` on failures) with `Cache-Control: no-store` and `Vary: Origin`.
Enum values are camelCase strings, as in `/state`; `error.type` stays numeric.
The exception is the `session` object of a signed-in answer on the login routes
(password, second factor, email link, OIDC, passkey login): its `assurance` and
`elevatedAssurance` are numbers (`1` Primary, `2` Recovery, `3` MultiFactor, `4`
PhishingResistant), and so is `restriction.kind`. The same object on
`/auth/session/{profile}/login` and `/refresh` follows the host's JSON options.
A 429 carries `Retry-After`. Signed-in routes use the TasselliSession scheme, so
browser writes need the CSRF token and native requests the binding header, as on
the session routes.

The group uses the `TasselliSession.Identity` CORS policy: an exact
`BrowserOrigins` match gets credentials, a native `WebViewOrigins` match gets
none, and any other origin gets no CORS headers. The policy allows the step-up
header (and, with `RememberedFactor`, `X-Tasselli-Remembered-Factor`) and exposes
`Retry-After`. The passkey-login routes use the browser and
native session CORS policies.

`MapTasselliIdentity` maps no password login, second factor, email link,
reset or OIDC route. Each of those is a separate call, listed under
[map the login routes](/tasselli-dotnet/0.41.0/en/identity-http#map-the-login-routes); a host that
keeps its own routes calls the [password services](/tasselli-dotnet/0.41.0/en/passwords) as before.
Every call returns a `RouteGroupBuilder` with the same group conventions,
requires `AddTasselliIdentity`, checks its own dependencies when it maps and
throws `InvalidOperationException` naming the missing call or interface.

### Choose the restriction kinds per route

The overloads `MapTasselliIdentity(configure,
prefix)` and `MapTasselliPasswordRoutes(configure, prefix)` take an
`Action<TasselliIdentityRouteOptions>` that sets which
[restricted sessions](/tasselli-dotnet/0.41.0/en/strong-authentication#restricted-sessions) each route
admits. The overloads without `configure` use the defaults:

| Property | Routes | Default |
| --- | --- | --- |
| `RepairKinds` | password reauthentication, POST `/password`, factor listing, factor enrollment, recovery codes | SetupRequired, EnrollmentOnly, PasswordChangeRequired |
| `SetupKinds` | the step-up routes, those of the approval included | SetupRequired, EnrollmentOnly |

When `RepairKinds` admits PasswordChangeRequired and `SetupKinds` is not
empty, the session scheme lets a PasswordChangeRequired session of a
`FreshFactor` subject reach the step-up routes, whose filter keeps it to an
account change proof (see
[step up and enroll a factor](/tasselli-dotnet/0.41.0/en/identity-http#step-up-and-enroll-a-factor)).
For any other subject, and for an impersonation session, the scheme refuses it
as before. The kinds those routes declare are unchanged.

```csharp
app.MapTasselliIdentity(routes =>
    routes.RepairKinds =
    [
        SessionRestrictionKind.SetupRequired,
        SessionRestrictionKind.PasswordChangeRequired,
    ]);
app.MapTasselliPasswordRoutes(routes =>
    routes.RepairKinds = [SessionRestrictionKind.PasswordChangeRequired]);
```

An empty list admits no restricted session, unlike `AllowRestrictedSession()`
with no kinds. `/state` admits every kind whatever the options say. The lists
are read once when the routes are mapped: a null list throws
`ArgumentException` and a value that is not a `SessionRestrictionKind` throws
`ArgumentOutOfRangeException`, both naming the property. Each call takes its
own options, so a host that maps both groups sets `RepairKinds` on both.

Widening a set lets more restricted sessions reach credential routes and step
up: a session restricted for another reason could then change factors or the
password, and a step-up proof issued to it is accepted on every route that
admits its kind. Add a kind only when the product means that restriction to
allow credential repair.

### Step up and enroll a factor

Factor management needs a sign-in younger than `StepUpMaximumAge` or a step-up
proof in the step-up header. The step-up routes admit SetupRequired and
EnrollmentOnly sessions, as the enrollment routes do, so a restricted session
whose sign-in is too old can step up with an enrolled factor instead of signing
in again. A proof issued to a restricted session works only where the
restriction already admits the session: the factor listing, enrollment and
recovery-code routes. Every other endpoint, factor removal and `/elevate`
included, rejects the session with 403 `Authentication.SessionRestricted`
before it reads the step-up header, so the proof stays unused. This holds while
the restriction is in place: once it is lifted, a proof issued to the
restricted session and not yet expired (`CompletionLifetime`, 1 minute by
default) is accepted like any other.

One proof covers both calls of a TOTP, passkey or device key enrollment:

1. Step up with `/step-up/totp`, `/step-up/passkey`, `/step-up/device-key` or
   `/step-up/device-key-approval` and the matching completion route.
2. Send the proof in the step-up header to `/factors/totp/enrollment`,
   `/factors/passkeys/enrollment` or `/factors/device-keys/enrollment`. Tasselli redeems it and records it on the
   enrollment challenge, on the server, with the subject, the session binding,
   the security version and the session version. A request records its proof
   on one enrollment challenge at most.
3. Call the completion route without the begin's proof: it was consumed at
   begin, so resending it answers 400 `Authentication.InvalidProof` before the
   route runs (the challenge stays usable). Tasselli accepts the recorded
   proof for that challenge only, while the challenge is unexpired and
   unconsumed, on the same session (a refresh keeps it), while the account's
   security and session versions are unchanged, and while the proof is younger
   than `StepUpMaximumAge`, which always holds with the default lifetimes (1
   minute for the proof, 5 minutes for the challenge). A wrong code can be
   retried on the same challenge until its attempts run out.

A completion that sends a new proof that meets the requirement still works,
and one with a new but weaker proof falls back to the recorded proof. Without
the recorded proof, a completion answers as before. Recovery codes and factor
removal need a proof per request. A host route that calls the enrollment
services behind `AcceptTasselliStepUp()` behaves the same way.

With `AccountChange.Mode = FreshFactor` (see
[require a fresh factor for account changes](/tasselli-dotnet/0.41.0/en/strong-authentication#require-a-fresh-factor-for-account-changes)),
the enrollment, removal and recovery code routes and POST `/password` take an
account change proof only, and the session never counts:

- Begin the step-up with `{"purpose": "accountChange"}` on `/step-up/totp`
  and `/step-up/passkey`, or `{"keyId", "purpose"}` on `/step-up/device-key`,
  without `actionChallengeId`, and `{"purpose"}` on
  `/step-up/device-key-approval`. `/reauthentication/password`
  (`{"password", "purpose"}`) and the external reauthentication completion
  routes take the same member and mint a Primary account change proof, which
  serves only a subject without a factor. In `Session` mode the member is
  400 `Authentication.InvalidInput`, as before, and nothing is minted; any
  other value is 400
  `Authentication.InvalidInput`.
- Send the proof in the step-up header of the change. It covers that change
  only, and an enrollment's begin records it for the completion, while it is
  within `MaximumAge`.
- A proof without the purpose answers 400 `Authentication.InvalidProof` on
  these routes and stays unspent. An account change proof answers the same on
  every other endpoint, and on these routes in `Session` mode.
- A change without a sufficient proof answers 401
  `Authentication.AccountChangeProofRequired` with `level` and `methods`; begin
  a step-up with one of the methods and retry. A removal by a factor still
  within its cooldown answers 409 `Authentication.RecentFactorCooldown` with
  `availableAt`.
- A PasswordChangeRequired session may begin and complete a step-up with this
  purpose only, in `FreshFactor` mode. In `Session` mode the session scheme
  refuses it as before: 403 `Authentication.SessionRestricted` in the result
  envelope, and host middleware after authorization never sees the request.
  For a `FreshFactor` subject the request reaches the route, so that
  middleware sees it, and any other step-up gets the same 403 before the body
  is used or an access rule is checked.
- `/elevate` refuses an account change proof with 400
  `Authentication.InvalidProof` before the session store sees it.

### Device key routes

`MapTasselliIdentity` maps the four device key routes when
`AddTasselliDeviceKeys` is registered. They carry the conventions of their passkey
neighbours: the session scheme, the native binding header, `Cache-Control: no-store`,
impersonation refused (`ImpersonationActions.FactorManagement` for enrollment,
`ImpersonationActions.StepUp` for step-up), `RepairKinds` on enrollment and
`SetupKinds` on step-up, and `AcceptTasselliStepUp()` on enrollment. A browser
session, a native client that `DeviceKeyOptions.Clients` does not list, or a host
without the registration answers 403 `Authentication.MethodUnavailable` before the
body is read.

- **Enrollment begin** runs the factor management check (freshness and level as for
  a passkey, with device keys counted on every client). A subject with no factor
  needs `DeviceKey` in its `AllowedFactors`, else 403
  `Authentication.MethodUnavailable`; outside that first enrollment `AllowedFactors`
  does not gate it. It then applies `EnrollmentLimit` (429
  `Authentication.AttemptsExceeded`) and `MaximumPerSubject` (409
  `Authentication.FactorLimit`). `name` is 1 to 80 characters; `replaces`, when set,
  names a key of the same client that the completion removes in the same commit.
- **Enrollment completion** verifies the signature over the stored message, runs the
  attestation check and commits the key. A bad signature spends an attempt. The key
  id is derived by the server. Concurrent completions cannot pass `MaximumPerSubject`.
- **Step-up begin** takes a `keyId` of the session's client; any other id answers 403
  `Authentication.MethodUnavailable`. With `actionChallengeId` it binds the proof to an
  open [action confirmation](/tasselli-dotnet/0.41.0/en/action-confirmation) challenge of this subject and
  session.
- **Step-up completion** applies the step-up access rules first, then verifies the
  signature. It mints a one-use MultiFactor proof, audited as
  `Authentication.DeviceKeyVerified`, and sets the key's `lastUsedAt`.

The message and the encodings are in
[the native app guide](/tasselli-dotnet/0.41.0/en/native-app#read-the-signed-message). The errors are 403
`Authentication.MethodUnavailable`, 400 `Authentication.InvalidInput`, 400
`Authentication.InvalidProof`, 409 `Authentication.FactorLimit` and
`Authentication.FactorAlreadyExists`, 401 `Authentication.ReauthenticationRequired`
and `Authentication.StepUpRequired`, 429 `Authentication.AttemptsExceeded`, 409
`Authentication.RecoveryUnavailable`, 409 `Authentication.ActionChallengeExpired`, 400
`Authentication.AttestationRejected` and 503 `Authentication.AttestationUnavailable`.

### Device key approval routes

With `AddTasselliDeviceKeyApprovals`, `MapTasselliIdentity` maps two browser
step-up routes and five app routes, and `MapTasselliLogin` maps two browser login
routes. A browser asks and polls; the native app of the same subject answers. See
[approve a browser request with a device key](/tasselli-dotnet/0.41.0/en/strong-authentication#approve-a-browser-request-with-a-device-key).
`/device-key-approvals/push` and `notified` are there only with
[the push](/tasselli-dotnet/0.41.0/en/strong-authentication#wake-the-app-for-an-approval); `push: false` in the
body of a begin asks for no wake-up and is accepted on every host.

| Method and path | Body | Answer |
| --- | --- | --- |
| POST `/step-up/device-key-approval` | `{actionChallengeId?, purpose?, push?}` | `{approvalId, link, number, expiresAt, retryAfterSeconds, notified?}` |
| POST `/step-up/device-key-approval/complete` | `{approvalId}` | 202, or `{proof, assurance, expiresAt}` |
| POST `/login/browser/second-factor/device-key-approval` | `{continuation, push?}` | `{approvalId, link, number, expiresAt, retryAfterSeconds, notified?}` |
| POST `/login/browser/second-factor/device-key-approval/complete` | `{continuation, approvalId, requestId, loginInformation?}` | 202, or the login answer |
| POST `/device-key-approvals/pending` | `{}` | `{requests: [{approvalId, purpose, requestedAt, expiresAt}]}` |
| POST `/device-key-approvals/open` | `{approvalId}` | `{approvalId, purpose, origin, action, requestedAt, expiresAt, location}` |
| POST `/device-key-approvals/begin` | `{approvalId, keyId, number}` | `{message, expiresAt}` |
| POST `/device-key-approvals/complete` | `{approvalId, signature}` | 204 |
| POST `/device-key-approvals/refuse` | `{approvalId, reason}` | 204 |
| POST `/device-key-approvals/push` | `{keyId, handle}` | 204 |

While the app has not approved, a completion route answers 202. `status` is
`pending`, or `opened` once the app has scanned the code. The poll that finds the
request approved redeems it and answers 200.

```json
{ "isSuccess": true, "value": { "status": "pending", "retryAfterSeconds": 2 } }
```

The app routes are described in
[the native app guide](/tasselli-dotnet/0.41.0/en/native-app#approve-a-browser-request-from-the-app).
The step-up routes need a browser session (a native one is refused before the body
is read) and refuse impersonation. `actionChallengeId` binds the proof to an open
[action confirmation](/tasselli-dotnet/0.41.0/en/action-confirmation) challenge of this subject and
session; `purpose: "accountChange"` asks for an account change proof. They cannot
be combined. The login routes exist on the browser profile only, follow the other
second factor routes, and take no `rememberFactor`.

| Situation at a browser route | Code | Status |
| --- | --- | --- |
| Method not allowed or not offered, no key of a listed client, a native session | `Authentication.MethodUnavailable` | 403 |
| Unknown or redeemed approval, another browser's, another continuation's | `Authentication.InvalidProof` | 400 |
| Both `actionChallengeId` and `purpose`, another `purpose`, a malformed body | `Authentication.InvalidInput` | 400 |
| Refused in the app, ended by wrong numbers or bad signatures, or replaced by a newer code | `Authentication.ApprovalRefused` | 409 |
| Expired while the browser polls | `Authentication.ApprovalExpired` | 409 |
| Action challenge unknown, foreign, expired or already verified | `Authentication.ActionChallengeExpired` | 409 |
| `BeginLimit`, or the second factor limits at sign-in | `Authentication.AttemptsExceeded` | 429 with `Retry-After` |

The browser is never told why a request was refused, or anything about the phone. With
the push, `notified` says whether a wake-up was queued, so it can show that the person
has a phone to wake, and that the wake-ups stopped after a "This wasn't me".

**Poll like this.**

- Wait `retryAfterSeconds` between polls, stop at `expiresAt`, at any error and
  when the screen closes, and do not start a poll while one is in flight.
- At sign-in, make one `requestId` per code and send it with every poll of that
  code. When an answer is lost, send the poll again once with the same
  `requestId`: it gets the same session without reading the approval.
- A step-up poll has no `requestId`. When its answer is lost the approval is
  spent and the poll answers `Authentication.InvalidProof`: start a new code, and
  do not show it as a refusal.
- An expired row can be pruned, after which a poll answers
  `Authentication.InvalidProof` instead of `Authentication.ApprovalExpired`.

At sign-in each code takes one of the continuation's attempts and counts against
the second factor limits, as a passkey begin does, so a refused or expired code
stays spent. An attempt with another factor on the same sign-in (a TOTP or
recovery code, a passkey begin) replaces the open code, whose poll then answers
`Authentication.ApprovalRefused`. A BFF passes the 202 through with its status.

### Conventions on the returned group

`MapTasselliIdentity` returns the route group, and a convention added to it
applies to every identity route, the anonymous passkey-login routes included;
the login groups behave the same, and their login and reset routes are
anonymous.
`RequireTasselliAssurance` or `AcceptTasselliStepUp` on the group makes
passkey login answer 401 `Authentication.Unauthorized`, because those requests
have no session. A rate limiter or endpoint filter on the group runs on
anonymous requests too. Add such conventions to the individual routes you
mean, or wrap only the routes that need them.

`MapTasselliSessions` returns its group too, and its login and refresh routes are
anonymous. Give it a rate limit, `app.MapTasselliSessions().RequireRateLimiting("sessions")`,
with a policy of yours partitioned by the address of the client. Behind a BFF that is
the [forwarded address](/tasselli-dotnet/0.41.0/en/conditional-access#register-it), not the one of the BFF.

### Passkey login

Passkey login is discoverable-only: begin asks the authenticator for
any credential of the relying party, without a login name. Credentials
registered as non-discoverable keep working only through a host route that
calls `BeginPasskeyLoginAsync(subject)` inside `RunAsAsync`. Both routes check
the session client, then that `LoginMethods` and
`StrongAuthenticationOptions.Methods` include Passkey (else 403
`Authentication.MethodUnavailable`), then take one attempt from
`passkey.login.network`, or from `passkey.login.global` without a client IP
(else 429 `Authentication.AttemptsExceeded`). A passkey without user
verification for a subject that has factors answers 400
`Authentication.AssuranceInsufficient`.

The complete route consumes the challenge before it starts the session, so it
is not replayable as `/auth/session/{profile}/login` is: a retry of the same
complete request after a lost response answers 400
`Authentication.InvalidProof`. Restart from begin with a new challenge and a
fresh 43-character `requestId`.

## Map the login routes

`MapTasselliLogin()` is an explicit opt-in that
maps password login, the second factor and, when their registrations exist, the
email-link and OIDC routes:

```csharp
services.AddTasselliPasswordStore<AppDbContext>();   // also the continuation store
services.AddScoped<IAuthenticationAccountResolver, ProductAccountResolver>();
services.AddTasselliIdentity(options => options.LoginMethods = LoginMethods.Password);

app.MapTasselliIdentity();
app.MapTasselliLogin();
app.MapTasselliPasswordRoutes();
```

It needs `AddTasselliIdentity`, an `ILoginContinuationStore` (for example from
`AddTasselliLoginContinuationStore<TContext>`, which `AddTasselliPasswordStore`
calls), an `IAuthenticationAttemptLimiter` and, for password login, an
`IAuthenticationAccountResolver`. Every anonymous route exists per profile,
`browser` and `native`, under the default prefix `/auth/identity`:

| Method and path | Body | Value |
| --- | --- | --- |
| POST `/login/{profile}/password` | `{login, password, requestId, persistent?, context?, loginInformation?, useRememberedFactor?, deviceKey?}` (`deviceKey`, native only) | signed in, or second factor required |
| POST `/login/{profile}/second-factor/totp` | `{continuation, code, requestId, loginInformation?, rememberFactor?}` | signed in |
| POST `/login/{profile}/second-factor/recovery` | as TOTP; `rememberFactor` is ignored | signed in with a degraded Recovery session; only when recovery sessions are allowed |
| POST `/login/{profile}/second-factor/passkey` | `{continuation}` | `{challengeId, publicKey, expiresAt}` |
| POST `/login/{profile}/second-factor/passkey/complete` | `{continuation, challengeId, credential, requestId, loginInformation?, rememberFactor?}` | signed in |
| POST `/login/native/second-factor/device-key` | `{continuation, keyId}` | `{challengeId, message, expiresAt}`; native only |
| POST `/login/native/second-factor/device-key/complete` | `{continuation, challengeId, signature, requestId, loginInformation?}` | signed in; `rememberFactor` is `InvalidInput` |
| POST `/login/browser/second-factor/device-key-approval` | `{continuation, push?}` | `{approvalId, link, number, expiresAt, retryAfterSeconds, notified?}`; browser only |
| POST `/login/browser/second-factor/device-key-approval/complete` | `{continuation, approvalId, requestId, loginInformation?}` | 202 `{status, retryAfterSeconds}`, or signed in |
| POST `/login/{profile}/email-link` | `{login}` | 202 `{}` |
| POST `/login/{profile}/email-link/complete` | `{token, requestId, persistent?, context?, loginInformation?, useRememberedFactor?}` | signed in, or second factor required |
| POST `/login/browser/oidc/complete` | `{requestId, persistent?, context?, loginInformation?, useRememberedFactor?}` | signed in, or second factor required |

The email-link routes exist when an `IEmailLinkLoginMailer` is registered, and
the OIDC route after `AddTasselliIdentityOidcLogin`. `LoginMethods.EmailLink`
without a mailer fails when the routes map, and a route whose method is not in
`LoginMethods` (or without `Primary` in `StrongAuthenticationOptions.Methods`)
answers 403 `Authentication.MethodUnavailable` before it reads the body.

Each route starts with the session client check, as the passkey-login routes do:
browsers send the binding cookie and `X-Session-CSRF` from
`/auth/session/browser/context`, native clients `X-Session-Binding`. The CSRF
token lasts `SessionHttpOptions.CsrfLifetime` (30 minutes by default, 1 minute to
1 hour), and every grant, login or refresh, carries a new `csrfToken`. A tab that
comes back later calls `GET /auth/session/browser/context` before its refresh, or
`POST /auth/session/browser/refresh` answers 403 `Authentication.CsrfRejected`. A
rejected client or a disabled method spends no attempt. Bodies are JSON, limited
to 8 KB and to 72 KB for the passkey completion, and unknown members are rejected.
`requestId` is required on every route that can end in a session, with the same
rules as `/auth/session/{profile}/login`. `persistent` defaults to true; false
starts a [transient session](/tasselli-dotnet/0.41.0/en/strong-authentication#start-a-transient-session).
`context` is an opaque JSON object of at most 4 KB (400 `Authentication.InvalidInput`
above that) that reaches the [post-login hook](/tasselli-dotnet/0.41.0/en/strong-authentication#react-to-logins-and-security-events)
as untrusted client input. `loginInformation` is as on the session login.

With the `RememberedFactor` option of
[conditional access](/tasselli-dotnet/0.41.0/en/conditional-access#weaker-skip-the-second-factor-on-a-remembered-device-inside-a-zone),
the primary routes (password, email link completion and the OIDC finish) accept
`useRememberedFactor` (default true; send false to ignore a remembered device, for
example right after an `Authentication.MfaLoginRequired` that a remembered session
got). The remembered factor secret travels in the `{CookiePrefix}rf` cookie of the
browser profile or in the `X-Tasselli-Remembered-Factor` header on any profile; a
cookie and a header that differ, a malformed value or a repeated header count as no
secret, and never answer an error. The second factor routes for TOTP and passkey
accept `rememberFactor` (default false) to ask for the device to be remembered;
the recovery route ignores it. Without the option both members are accepted and
ignored.

Answers are a `ResultEnvelope`; the samples here show its `value`. A signed-in
answer is the session grant with a leading `status`:

```json
{ "status": "signedIn", "session": { }, "csrfToken": "..." }
```

Native clients get `accessToken`, `refreshToken`, `binding`, `accessExpiresAt`
and `refreshExpiresAt` instead of `csrfToken`, plus a `context` member when
[session assertions](/tasselli-dotnet/0.41.0/en/bff-authentication#verify-the-session-assertion-in-the-bff) are registered. A session that
is restricted is a successful login whose `session.restriction` is set. When a
second factor is needed, the answer is a prompt, and the client continues with
`continuation` on the second-factor routes:

```json
{ "status": "secondFactorRequired", "continuation": "...", "methods": ["totp", "passkey", "recovery"], "expiresAt": "2026-11-22T08:05:00+00:00" }
```

The prompt comes as soon as the account has a TOTP or a passkey: once a user
enrolls one, a password, email-link or OIDC login on any device asks for it, and
`methods` lists only the factors the account holds (`["passkey"]` for a passkey
alone). A user on a new device signs in with a synced passkey, or with a recovery
code where recovery sessions are allowed, unless a remembered factor admits the
login.

With `RememberedFactor`, this prompt also carries `rememberFactorOffered: true` and
`rememberFactorScope` (`"zone"` or `"anyNetwork"`) when the address is inside a
listed zone, or anywhere with `AnyNetwork`, and both are omitted otherwise. The
offer is the same whatever the access outcome and the subject's roles, which are
judged only when the grant would be issued, so it is not a promise. A signed-in
answer that issued a grant carries the secret once: the browser profile
gets a `Set-Cookie` for `{CookiePrefix}rf` (`HttpOnly`, `Secure`, `SameSite=Strict`)
and nothing in the body, and the native profile gets `rememberedFactor: { token,
expiresAt }`. A sign-out never deletes the cookie. A host that logs HTTP traffic
redacts the header and the cookie.

`/auth/session/*` keeps its grant shape without `status`.

### How the continuation works

After a correct primary (password, email link or OIDC), Tasselli stores a
server-side continuation bound to the client's binding and returns its token. On
the password route, a password that needs no second factor signs in at once and
stores none. A client-held blob would not do: it cannot count attempts across
challenges, so it would allow unlimited code guesses per password.

- **Epoch.** Tasselli reads the account's `SecurityVersion`, `SessionVersion`
  and `CredentialVersion` before it verifies the primary and compares them at
  every later step. A reset with `RevokeAll`, a password set, a factor removal or
  a security-version bump in between ends the login with 400
  `Authentication.InvalidProof` and no proof is minted.
- **Lifetime and attempts.** The continuation lives `ContinuationLifetime` (5
  minutes by default, at most `StepUpMaximumAge`), allows 5 attempts and one
  consumption.
- **Limits.** Before each code check the route takes one attempt from
  `mfa.login.pair` (`SecondFactorPairLimit`), `mfa.login.subject`
  (`SecondFactorSubjectLimits`) and, when a network exists, `password.network`;
  full answers 429 `Authentication.AttemptsExceeded` with `Retry-After`. A
  correct factor gives the subject and pair attempts back. Someone who knows the
  password can still use up the real user's second-factor attempts for a day,
  which is the price of a bound on code guessing; the pair key stops one network
  from doing it cheaply.
- **Lost response.** A retry with the same continuation and the same `requestId`
  gets the same session, for the replay window of the session login, and the
  post-login hook does not run again. A different `requestId` answers 400
  `Authentication.InvalidProof`. After a wrong code, the same `requestId` can be
  sent again with the right one. A second submit of a `requestId` that is still
  in progress answers 409 `Authentication.Conflict`: send it again with the same
  `requestId`.
- **Blocked accounts.** For a blocked subject with a second factor the 403
  `Authentication.AccountBlocked` waits until the factor succeeded; see
  [report a blocked account](/tasselli-dotnet/0.41.0/en/passwords#report-a-blocked-account).
- **Purge.** Expired continuations stay until the host asks for their cleanup:
  register [`AddTasselliIdentityCleanup`](/tasselli-dotnet/0.41.0/en/one-time-intents#clean-up). Without
  it, call
  `ILoginContinuationStore.PurgeAsync(clock.GetUtcNow(), cancellationToken)` from
  your own job.
  The EF store deletes a backlog in batches of 500 rows, each its own
  statement; pass a batch size from 1 to 1000 to
  `AddTasselliLoginContinuationStore<TContext>(purgeBatchSize)` to change it.

### Read the login answers

Every login route answers with a `ResultEnvelope` and the same codes:

| Code | Status | Routes | Client action |
| --- | --- | --- | --- |
| `Authentication.InvalidCredentials` | 400 | password | Show "wrong login or password"; the same answer for an unknown login, no password, a wrong password, an unsupported hash and a blocked account with a wrong password |
| `Authentication.AttemptsExceeded` | 429 with `Retry-After` | all | Wait |
| `Authentication.AccountBlocked` (`reason`) | 403 | password, second factor, email link, passkey login, OIDC | Show the product message for `reason` |
| `Authentication.MethodUnavailable` | 403 | all | Hide the method |
| `Authentication.InvalidProof` | 400 | second factor, email link, OIDC | Restart the login; after a wrong code retry while attempts remain |
| `Authentication.AssuranceInsufficient` | 400 | passkey complete | Use another factor |
| `Authentication.Conflict` | 409 | all | Send again with the same `requestId` |
| `Authentication.ApprovalRefused`, `ApprovalExpired` | 409 | device key approval complete | Offer a new code or another factor |
| `Authentication.ReauthenticationRequired` | 401 | second factor, email link, OIDC | The primary is older than the login policy allows; restart the login |
| `Authentication.InvalidSession` | 401 | all | Restart the login |
| `Authentication.SessionLimit`, `RefreshConflict`, `RefreshSuperseded` | 409 | all | Sign out elsewhere or restart |
| `Authentication.ClientRejected`, `CsrfRejected` | 403 | all | Reload the context |
| `Authentication.InvalidInput` | 400 | all | Fix the request |
| `Authentication.AccountNotLinked` | 403 | OIDC | Start the product's sign-up; the body carries a [registration handle](/tasselli-dotnet/0.41.0/en/oidc-login#register-an-identity-that-is-not-linked) |

A provider that returns an invalid policy is a host error and answers 500.

A proof or factor enrollment commit that loses the account version race only to
another completion, session start or factor-usage write is retried, at most 32
attempts within 5 seconds, then 409 `Authentication.Conflict`, so two
simultaneous correct logins of one subject both succeed. A race with a security
write is never retried and mints no proof.

The native password login can name a device key and the login can
require one. Only after the password verified, and only with
`DeviceKeyOptions.AllowLoginSecondFactor`, Tasselli looks the `deviceKey` id up among the
subject's keys of the login's client: found, the answer is `SecondFactorRequired` with
`deviceKey` first in `methods`, even for a subject with no other factor; not found or
absent, the member is ignored and the login goes on as without it. When MFA is required
for the subject and `AllowedFactors` counts device keys, the key may be the subject's only
allowed factor: on the owning client the login then asks for `deviceKey` (and `recovery`
when allowed) whether or not the body names it, and whatever `AllowLoginSecondFactor`
says. On a browser the login asks for `deviceKeyApproval` when the subject's policy allows
[the approval](/tasselli-dotnet/0.41.0/en/strong-authentication#approve-a-browser-request-with-a-device-key);
otherwise, there and on any other client, the key does not count, and the subject gets a
SetupRequired session or 403 `Authentication.MfaSetupRequired` with `factorElsewhere:
true` (see [the native app guide](/tasselli-dotnet/0.41.0/en/native-app#let-another-client-say-where-the-key-is)).
The session `/login` route answers that refusal as a flat `{code, factorElsewhere,
traceId}` body. A device key never offers or issues a remembered factor. The attempt
limits of the other second factors and the access policy at the factor step apply as
for TOTP.

## Sign in by email link

Register an `IEmailLinkLoginMailer`, add
`LoginMethods.EmailLink`, and Tasselli maps the request and completion routes
with `MapTasselliLogin`. It needs the account resolver,
`AddTasselliOneTimeIntents` with a store and an `ISessionPrincipalSource`.
The mailer runs inside the padded window, so it only enqueues:

```csharp
public sealed class LinkMailer(IMailOutbox outbox, ProductUsers users)
    : IEmailLinkLoginMailer
{
    public async Task SendAsync(EmailLoginLink link, CancellationToken cancellationToken)
    {
        string address = link.Address
            ?? await users.EmailOfAsync(link.Subject.UserId, cancellationToken);
        // Build https://app.example.test/login/link#token=... and enqueue it
        // for address; never send inline and never log the token.
    }
}

services.AddScoped<IEmailLinkLoginMailer, LinkMailer>();
```

`EmailLoginLink.Address` is the recipient: the stored address that your account
resolver gave for the login, in
[`AccountResolution.Address`](/tasselli-dotnet/0.41.0/en/passwords#report-a-blocked-account). It is
null when the resolver gives none; then look up the address you store for
`link.Subject`, as the example does.

The address is 1 to 256 characters, not blank and without control characters.
With any other value no link goes out: the request answers as it does for every
login, and `tasselli.email_link.delivery_failures` counts it. Tasselli stores
the address neither with the link nor with the login, and never logs it.

`EmailLoginLink.Login` is the text typed in the request. It can differ from the
stored address and still resolve to the account, so it is never the recipient.
It is obsolete: `link.Login` gives the compiler warning `CS0618`.

| Option (`TasselliIdentityOptions.EmailLink`) | Default | Rule |
| --- | --- | --- |
| `Lifetime` | 15 minutes | 5 minutes to 1 hour |
| `SameClient` | true | Only the client context that requested a link can redeem it |
| `PairLimit` | 5 per hour | Login plus network, key `email-link.pair`; a full key ends silently |
| `LoginLimits` | 10 per hour and 30 per day | Login from any network, key `email-link.login`; ends silently |
| `AccountLimits` | 10 per hour and 30 per day | The account the login resolves to, key `email-link.account`, so every login of one account shares it; ends silently. `[]` disables it; a small hourly budget lets one network keep the key full and suppress the account's links (see [passwords](/tasselli-dotnet/0.41.0/en/passwords#reset-a-password)) |
| `NetworkLimit` | 20 per hour | Network, key `email-link.network`; the only one reported |
| `MinimumDuration` | 400 ms | 0 to 2 seconds |

The request answers 202 `{}` for every login, padded to `MinimumDuration` (it
ends at the minimum rather than on a timer tick, unless its own work takes
longer), and 429 only for the network limit; delivery errors end silently, as the password
reset request does. Put the token in the URL fragment, for example
`https://app.example.test/login/link#token=...`: the SPA reads the fragment and
posts it to `/email-link/complete`, so the token never reaches server logs or
`Referer`.

With `SameClient`, a link redeems only from the browser or device that requested
it, which stops login CSRF through mailed links (an attacker requests a link for
their own account and makes the victim open it). The cost: a mail client that
opens the link in another browser, as many mobile mail apps do, gets 400
`Authentication.InvalidProof`, and the user requests a new link from the browser
they will use. Set `SameClient = false` only when you accept that trade.

The completion is a Primary method like a password, so a subject with a factor
gets the second-factor prompt, and `continuation` is the link token itself. A
password or factor change invalidates outstanding links, every link failure
answers 400 `Authentication.InvalidProof`, and a retry with the same link and
`requestId` after a lost response gets the same session. A link consumed by a
concurrent request that has not finished answers 409 `Authentication.Conflict`.

Tasselli marks no address verified. A completed link proves the address your
mailer sent it to, so in the
[post-login hook](/tasselli-dotnet/0.41.0/en/strong-authentication#react-to-logins-and-security-events),
which receives `Method = EmailLink`, mark the address you store for the subject.
`EmailLinkLogin` is only the login typed in the request: it can be another login
of the account or another spelling, so it proves no address. For an account with
several addresses, mark the one your resolver gives for that login.
A new address confirmed with
[`EmailConfirmationReason.NewAddress`](/tasselli-dotnet/0.41.0/en/one-time-intents#confirm-a-new-address)
revokes the login and reset links mailed before it. A login link, or a reset link
that the person requested, also stops working when the login typed for it no longer
resolves to the account, so a link requested with the old address is refused once your
resolver no longer knows that address. A link that the person is requesting during the
change does not reach the old address either, once you revoked: Tasselli resolves the
login again after it stored the link, and sends nothing when the account or its
`Address` changed.

What stays is a link already mailed to the old address for another login of the account,
such as a username, a reset link that staff issued, and your own purposes. So when your
code removes or replaces an address in any other way, still call
`OneTimeIntentService.RevokeForSubjectAsync(subject)` after the change is saved,
without a purpose. Otherwise such a link in the old mailbox still works, and a login
with it would mark the new address as verified. The resolver and the mailers must read
the stored address each time, for example with `AsNoTracking`: a copy that the request
read before the change is the old address.

## Confirm an email address

`MapTasselliEmailConfirmation()` maps the
[email confirmation](/tasselli-dotnet/0.41.0/en/one-time-intents#confirm-an-email-address) routes
under `/auth/identity/email-confirmation` for the session subject. It needs
`AddTasselliIdentity`, `AddTasselliEmailConfirmation` and an
`IEmailConfirmationTarget`, the product port that names the subject's pending
address and records a confirmed one; a missing dependency throws
`InvalidOperationException` when the routes are mapped, and Code mode without a
`CodeKey` fails at start.

```csharp
public sealed class PendingEmails(ProductUsers users) : IEmailConfirmationTarget
{
    public Task<string?> PendingAddressAsync(AuthenticationSubject subject, CancellationToken cancellationToken) =>
        users.PendingEmailAsync(subject.UserId, cancellationToken);

    public Task ConfirmedAsync(AuthenticationSubject subject, string address, CancellationToken cancellationToken) =>
        // Idempotent; ignore an address that is no longer the pending one.
        users.MarkEmailVerifiedAsync(subject.UserId, address, cancellationToken);
}

services.AddScoped<IEmailConfirmationTarget, PendingEmails>();
app.MapTasselliEmailConfirmation();
```

To confirm an address the account asks to move to, set `SupportsNewAddress` and name
the [reason](/tasselli-dotnet/0.41.0/en/one-time-intents#confirm-a-new-address):

```csharp
public sealed class PendingEmails(ProductUsers users, OneTimeIntentService intents) : IEmailConfirmationTarget
{
    public bool SupportsNewAddress => true;

    // PendingAddressAsync and ConfirmedAsync without a reason stay as above.

    public async Task<PendingEmailAddress?> PendingAsync(AuthenticationSubject subject, CancellationToken cancellationToken) =>
        await users.NewEmailAsync(subject.UserId, cancellationToken) is { } address
            ? new(address, EmailConfirmationReason.NewAddress)
            : await PendingAddressAsync(subject, cancellationToken) is { } current
                ? new(current, EmailConfirmationReason.CurrentAddress)
                : null;

    public async Task ConfirmedAsync(AuthenticationSubject subject, string address, EmailConfirmationReason reason, CancellationToken cancellationToken)
    {
        if (reason != EmailConfirmationReason.NewAddress)
        {
            await ConfirmedAsync(subject, address, cancellationToken);
            return;
        }
        // Idempotent; ignore an address that is no longer the new one.
        await users.MoveToEmailAsync(subject.UserId, address, cancellationToken);
        // After the move: no link in the old mailbox works from here on.
        await intents.RevokeForSubjectAsync(subject, cancellationToken: cancellationToken);
    }
}
```

The routes ask `PendingAsync` which address waits and why, and `/code` and `/link`
read the reason from the confirmation, so the client never names it and the
requests and answers stay the same. They handle the one address `PendingAsync`
names; a page that offers both at once calls `EmailConfirmationService` itself. While
`SupportsNewAddress` is false, the default, a confirmation of a new address answers
`Authentication.InvalidProof` and stays unspent, and `/request` throws
`InvalidOperationException` and mails nothing when `PendingAsync` names a new address.

The client never sends an address: the product stores the pending one with its
own profile route, so the routes cannot be used to probe addresses. Every route
needs a full session (browsers send `X-Session-CSRF`, native clients the
bearer token and binding) and refuses impersonation
(`ImpersonationActions.EmailConfirmation`). Responses are a `ResultEnvelope`
with `Cache-Control: no-store`.

| Route | Body | Success | Failures |
| --- | --- | --- | --- |
| `POST /email-confirmation/request` | `{}` | 202 `{ mode, codeFormat, challengeId, expiresAt }` | 401 without a session |
| `POST /email-confirmation/code` | `{ challengeId, code }` | 200 `{ confirmed: true, address }` | 400 or 409, see below |
| `POST /email-confirmation/link` | `{ token }` | 200 `{ confirmed: true, address }` | 400 or 409, see below |

`/request` is also the resend. `mode` is `link` or `code`; in Code mode
`codeFormat` is `numeric` or `alphanumeric` and `challengeId` is the 66-character
id the client keeps for `/code`, for example in BFF state; in Link mode both are
null. The answer has the same shape and takes at least `MinimumDuration` whether
the mail was sent, a limit was full, the mailer failed or the subject has no
pending address, and a challenge id that was never mailed answers
`Authentication.InvalidProof`. `code` may hold spaces, hyphens, underscores or
dots and lowercase letters.

| Code | Status | Meaning |
| --- | --- | --- |
| `Authentication.EmailConfirmationWrongCode` | 400 | Wrong code; one attempt spent, try again |
| `Authentication.EmailConfirmationExhausted` | 400 | Attempts spent; this call deleted the challenge, request a new one |
| `Authentication.EmailConfirmationExpired` | 400 | Expired; request a new one |
| `Authentication.EmailConfirmationUsed` | 409 | Already confirmed |
| `Authentication.InvalidProof` | 400 | Unknown, malformed, revoked or burned challenge or link, one of another subject, one for a new address while `SupportsNewAddress` is false, or one requested before a password or factor change |

The specific codes appear only after the challenge id or link matched a
confirmation of the session subject.

Tasselli maps no GET for links: mail scanners and link previews fetch GET
URLs, so a GET must never confirm. Mail a link to a product page with the token
in the URL fragment, for example `https://app.example.test/confirm-email#token=...`.
The page asks the user to sign in if needed, reads the fragment, removes it from
the address bar and posts it to `/email-confirmation/link`; the route confirms
only a link the session subject requested. `ConfirmedAsync` runs after the
confirmation is spent; an exception from it reaches the host exception handler.

## Sign in through an external provider

`AddTasselliIdentityOidcLogin()` registers the
Tasselli completion for the OIDC login bridge, and `MapTasselliLogin` then
maps `POST /login/browser/oidc/complete`. The begin call must be an XHR, the
callback sets a continuation cookie and the SPA finishes with that route. The
whole flow, `ILoginProviderLinks` and Apple's cross-site form POST are in
[external login](/tasselli-dotnet/0.41.0/en/oidc-login#sign-in-through-tasselli).

## Reauthenticate through an external provider

A user who signs in only through an OIDC provider
has no password, so `POST /reauthentication/password` cannot give them the
Primary proof that raises a session after a factor enrollment, and the
enrollment answers `signInAgainForMfa`. `AddTasselliIdentityOidcReauthentication`
lets such a user prove the first factor again at the provider and returns the
same `{proof, assurance, expiresAt}` as the password route:

```csharp
// google is the OidcProvider registered with AddTasselliOidc, with
// SupportsReauthentication = true and, for Google, the RecentSession
// freshness and its Google project setting (see "Choose the freshness").
services.AddTasselliOidc(google);
services.AddScoped<ILoginProviderLinks, ProductLoginProviderLinks>(); // with FindLinkAsync
services.AddTasselliIdentityOidcReauthentication((http, providerId, context) =>
    http.RequestServices.GetRequiredService<OidcLoginBridge>().BeginAsync(
        http,
        providerId == google.Id ? google : throw new InvalidOperationException(),
        context));

app.MapTasselliIdentity(); // maps the reauthentication/external routes
```

The delegate only starts the provider redirect: `Tasselli.Authentication.AspNetCore`
does not reference `Tasselli.Authentication.OpenIdConnect`, so the host passes
the bridge call. Tasselli calls it only for a provider it already admitted and
with a context it built. The call registers `TasselliOidcReauthenticationAuthority`
as the `IOidcReauthenticationAuthority` unless the host registered its own, and
needs `AddTasselliIdentity`, an `ILoginProviderLinks` that implements
`FindLinkAsync`, an `IOneTimeIntentStore` and an
`IAuthenticationAttemptLimiter`; a missing one, or a port that keeps the default
`FindLinkAsync`, fails start with `OptionsValidationException`. A host that keeps its own authority must complete
the contexts of the begin route itself: only the Tasselli authority writes the
handoff that the completion route reads. When it mints the proof with
`CompletePrimaryStepUpAsync`, it must pass
`verification.Freshness == OidcReauthenticationFreshness.RecentSession` to the
overload with `recentProviderSession`: the overload without it records a
fresh-login proof (`Authentication.Verified`).

The flow has three steps:

1. **Begin, as an XHR.** The SPA posts `{returnPath}`, the local page to
   come back to, such as the page that asked for the step-up, to
   `/reauthentication/external/{providerId}/begin` from the provider's
   `PublicOrigin` (or one of its `AdditionalPublicOrigins`), with the
   `X-Session-CSRF` header. The provider is offered under the same rules as the
   `providers` list of [the authentication state](/tasselli-dotnet/0.41.0/en/identity-http#read-the-authentication-state):
   `ReauthenticationMethods` includes `ExternalProvider`, step-up needs only
   Primary, the provider has `SupportsReauthentication` and the subject is
   linked to it. Tasselli reads the link with
   `ILoginProviderLinks.FindLinkAsync(subject, providerId)`: the issuer and
   subject the provider must answer come from that stored link, never from the
   request and never from an email address. The context binds the session id,
   the client binding, that link and the account versions read at begin, and the
   provider is asked for `prompt=login`, `max_age=0` and a signed `auth_time`
   (with the `RecentSession` freshness, only the signed `auth_time`; see
   [choose the freshness](/tasselli-dotnet/0.41.0/en/identity-http#choose-the-freshness)).
   The 302 challenge becomes a 200 `{authorizationUrl}` that keeps the
   Set-Cookie headers; the SPA sets `window.location` to it.
   `returnPath` may carry a query (`/orders/42?tab=billing`); the path is kept
   in the server-side context and is never read from the callback. Anything
   else answers 400 `Authentication.InvalidInput`: more than 512 characters,
   no leading `/`, a scheme, `//` anywhere, `\`, `#`, a control character, `%`
   before the query, and in the query any character outside the RFC 3986 query
   set (ASCII letters and digits, `-._~!$&'()*+,;=:@/?`) or a percent-encoding
   other than `%` and two hex digits, and the encodings of `/`, `\`, `%` and
   control characters (`%2F`, `%5C`, `%25`, `%00` to `%1F`, `%7F`, either
   case).
2. **Callback.** The bridge validates the code flow, the expected issuer and
   subject, and an `auth_time` no earlier than the begin minus 30 seconds and
   within `StepUpMaximumAge` (with `RecentSession`, within the provider's
   `ReauthenticationMaximumSessionAge` instead of after the begin). The authority then checks that the account
   versions are those of the begin and that the link still names the same issuer
   and subject, and records a single-use handoff: a one-time intent (purpose
   `oidc.reauthentication`, 5 minutes) and the sealed
   `__Host-tasselli-reauthentication` cookie (`HttpOnly`, `Secure`,
   `SameSite=Lax`) that names it. Nothing goes in the redirect URL. The bridge
   redirects to `returnPath`; a refused callback answers 403
   `Authentication.ReauthenticationRejected` and leaves the session as it was.
   An ID token without `auth_time` is refused the same way and logs a warning
   that names the provider and the missing claim. For the
   Google profile, the bare issuer `accounts.google.com` that Google also signs
   with counts as `https://accounts.google.com`, in the token and in the stored
   link; no other spelling of any issuer is folded.
3. **Complete.** The SPA posts `{}` to `/reauthentication/external/complete`.
   Tasselli reads and deletes the cookie, checks that it was made for this
   session, client and account versions, consumes the intent once, and mints a
   Primary step-up proof with `CompletePrimaryStepUpAsync`. The proof carries
   the versions captured at begin and the provider's `auth_time` as its
   authentication time, not the time of the original sign-in, so it is fresh
   only within `StepUpMaximumAge` of the provider authentication. Send it in
   the step-up header with the enrollment, as the password proof.
   A proof from a `RecentSession` provider is marked: its completion and the
   redeemed `VerifiedAuthentication` have `RecentProviderSession` true, and its
   audit row is `Authentication.VerifiedRecentSession` instead of
   `Authentication.Verified`.

| Code | Status | When |
| --- | --- | --- |
| `Authentication.InvalidInput` | 400 | A `returnPath` that is not a local path, or a missing `clientId`, `challengeId`, `nonce` or `idToken` |
| `Authentication.ReauthenticationUnavailable` | 403 | The provider is not offered: unknown id or `SupportsReauthentication` false, no link, a links port that refuses the lookup, `ExternalProvider` disabled, a step-up that needs more than Primary, a Recovery session, or a native session without the native delegates |
| `Authentication.ReauthenticationRejected` | 403 | The bridge or the authority refused the begin, the callback or the native token |
| `Authentication.AttemptsExceeded` | 429 | A limit of the begin or of the native completion is full |
| `Authentication.InvalidSession` | 401 | At begin, the account's security or session version is no longer the session's |
| `Authentication.InvalidProof` | 400 | Completion without a handoff of this session: missing, expired, already used, made for another session, or the session or security version changed since begin |
| `Authentication.StepUpRequired` | 401 | At completion, the credential or session version changed between the callback and the completion (for example a password set) |
| `Impersonation.ActorRefused` | 409 | An impersonation session |

Each begin, and each native completion, takes `external.reauth` per subject (`ReauthSubjectLimits`, 10 per
minute and 200 per day by default) and `external.network` per client network
(`NetworkLimit`), the limits of password reauthentication in their own buckets.
Provider `amr` and `acr` never count as a second factor: the proof is Primary
whatever the provider reports.

`FindLinkAsync` is a new member of `ILoginProviderLinks` that returns a
`LoginProviderLink(Issuer, ExternalSubject)`, or null when the subject has no
link to the provider or more than one. Its default throws
`NotSupportedException`, and start refuses a port that keeps it. A port that
throws `NotSupportedException` at run time answers 403
`Authentication.ReauthenticationUnavailable` and logs an error; with a port that
keeps the default, `/state` lists no reauthentication provider.

### Native sessions

The overload with `beginNative` and `completeNative` also serves native
sessions, through the provider's native SDK and the existing native OIDC
exchange:

```csharp
static OidcLoginBridge Bridge(HttpContext http) =>
    http.RequestServices.GetRequiredService<OidcLoginBridge>();
OidcProvider Provider(string id) =>
    id == google.Id ? google : throw new InvalidOperationException();

services.AddTasselliIdentityOidcReauthentication(
    (http, id, context) => Bridge(http).BeginAsync(http, Provider(id), context),
    (http, id, clientId, context, binding) =>
        Bridge(http).BeginNativeAsync(http, Provider(id), clientId, context, binding),
    (http, id, clientId, exchange, binding) =>
        Bridge(http).CompleteNativeAsync(http, Provider(id), clientId, exchange, binding));
```

1. The app posts `{clientId}`, the id of an `OidcNativeClient` of the provider,
   to `/reauthentication/external/{providerId}/begin` with its session binding
   header and access token. The rules and the context are the browser's, and
   the bridge challenge is bound to a secret Tasselli derives from the native
   session's client binding. The answer is `{challengeId, nonce, expiresAt}`.
2. The app runs the provider SDK with that nonce (`prompt=login` or its SDK
   equivalent; the SDK, not Tasselli, decides what it sends) and posts `{clientId, challengeId, nonce, idToken}` to
   `/reauthentication/external/{providerId}/native/complete` on the same
   session. The bridge validates the token, the expected issuer and subject
   and a fresh `auth_time`, and consumes the challenge once; another session's
   challenge or a replayed one answers 403
   `Authentication.ReauthenticationRejected`. A token that fails validation
   leaves the challenge usable, so every completion takes the begin's
   `external.reauth` and `external.network` limits (429
   `Authentication.AttemptsExceeded`). A links port that refuses the lookup at
   this point answers 403 `Authentication.ReauthenticationUnavailable`, and a
   store or port failure reaches the host exception handler instead of being
   reported as a rejected token. The handoff is redeemed in that
   same token-authenticated request and the answer is the proof: nothing goes
   through a redirect, a query string or a deep link.
3. The app sends the proof with the factor enrollment. A raised native session
   gets new `accessToken` and `refreshToken` in the enrollment answer, as
   described above, and must store them.

Without the native delegates a native session answers 403
`Authentication.ReauthenticationUnavailable` at begin, and `/state` lists no
reauthentication provider to it. Check `SupportsReauthentication` live with the
native SDK too: many SDKs reuse the signed-in account without a fresh
authentication, and their tokens then carry an old `auth_time` that is always
refused.

`SupportsReauthentication` stays false by default. Turn it on per provider only
after checking live that the provider returns a signed `auth_time` for this
request that passes the provider's freshness rule below. Without it every
callback is refused. Tasselli's tests use a controlled issuer and do not
certify any provider.

### Choose the freshness

`OidcProvider.ReauthenticationFreshness` says what
the provider's `auth_time` must prove:

| Freshness | Asks the provider for | Accepts an `auth_time` | Guarantee |
| --- | --- | --- | --- |
| `FreshLogin` (default) | `prompt=login`, `max_age=0`, essential `auth_time` | no earlier than the begin minus 30 seconds, within `StepUpMaximumAge` | The user signed in at the provider during this reauthentication |
| `RecentSession` | essential `auth_time` only | within `ReauthenticationMaximumSessionAge`, possibly before the begin | The user's provider session signed in at most that long ago |

`FreshLogin` is the default and needs no change. `RecentSession` is
for a provider that does not support forced reauthentication, such as Google:

```csharp
var google = new OidcProvider("google", OidcProviderProfile.Google, clientId, origin)
{
    SupportsReauthentication = true,
    ReauthenticationFreshness = OidcReauthenticationFreshness.RecentSession,
    ReauthenticationMaximumSessionAge = TimeSpan.FromMinutes(10),
};
```

- `ReauthenticationMaximumSessionAge` is required with `RecentSession` and
  refused without it, from 1 minute to 1 day at registration. With
  `AddTasselliIdentityOidcReauthentication` and the catalog `AddTasselliOidc`
  registers, start fails with `OptionsValidationException` when it is above
  `StepUpMaximumAge`, so a `StepUpMaximumAge` under 1 minute fails start for
  every `RecentSession` provider. Whatever the host registers, the callback
  applies the lower of the two.
- `RecentSession` needs `SupportsReauthentication`; `AddTasselliOidc` throws
  `ArgumentException` otherwise.
- `auth_time` stays mandatory. A token without it is refused, and the warning
  names `RecentSession`. Tasselli never uses `iat` in its place, and an
  `auth_time` more than 30 seconds in the future is refused as with
  `FreshLogin`.
- The rest does not change: the same linked issuer and subject, the admission
  and account version checks at begin and at the callback, the single-use
  handoff, and the proof's authentication time is the provider's `auth_time`,
  so an older provider session leaves less of `StepUpMaximumAge` to use the
  proof.
- Start logs a warning once for each `RecentSession` provider.

`RecentSession` is weaker than a password, passkey or TOTP step-up and weaker
than `FreshLogin`: it proves that someone signed in to the provider account
recently, not that the person at this session did so now. A provider session
left open on a shared device passes it. Use it only where a provider-only user
has no other way to step up, keep the age short, and read
`RecentProviderSession` or the `Authentication.VerifiedRecentSession` audit
code where a policy must tell the two apart. A session
[elevated](/tasselli-dotnet/0.41.0/en/strong-authentication#session-elevation) with such
a proof does not carry the marker: its elevation reads as any Primary proof's,
and the `Authentication.VerifiedRecentSession` row of the proof is the record.

A user whose provider session is older than the age is refused with
`Authentication.ReauthenticationRejected`, like any other refusal. With Google
nothing in the request makes Google ask for the password again, so that user
must sign out of Google and sign in again, then retry.

#### Google

Google sends `auth_time` only when both hold:

- the request asks for it with the `claims` parameter, which Tasselli always
  sends for a reauthentication;
- the Google Auth Platform project has **Session age claims** turned on, in
  Settings, then Advanced Settings. It is off by default, and Google offers it
  only for an app that is in production and verified.

Google documents only `none`, `consent` and `select_account` for `prompt` and
does not support reauthentication requests, so its `auth_time` is the time the
user's existing Google session signed in. With the default `FreshLogin`,
Google reauthentication is always refused: without the setting there is no
`auth_time`, and with it the time is usually before the begin. Use
`RecentSession` for Google.

#### Microsoft Entra ID

Microsoft Entra ID (v2 endpoint) honors `prompt=login`, so it can use
`FreshLogin` once the ID token carries `auth_time`, which it sends only as an
optional claim. To add it: in the Microsoft Entra admin center open Entra ID,
App registrations, your application, Token configuration, then Add optional
claim, token type ID, claim `auth_time`, Add. In the app manifest the same
setting is:

```json
"optionalClaims": {
  "idToken": [{ "name": "auth_time", "essential": false }]
}
```

Keep the optional claims already in the manifest when you edit it. A callback
refused for a missing `auth_time` logs the warning "the ID token has no
auth_time claim" with the provider id. Check it live for your app registration
before you turn `SupportsReauthentication` on.

## Map the password routes

`MapTasselliPasswordRoutes()` needs
`AddTasselliIdentity` with passwords:

| Method and path | Who | Value |
| --- | --- | --- |
| GET `/password-policy` | anonymous | `{minimumLength, maximumLength, minimumCharacterClasses, minimumLengthWithSecondFactor}` |
| POST `/password` | session; admits `RepairKinds`; in `FreshFactor` mode, an account change proof in the step-up header for a subject with a factor | `{restrictionLifted, otherSessionsRevoked}` |
| POST `/password-reset/{profile}/request` | anonymous, with `ResetEnabled` | 202 `{}` |
| POST `/password-reset/{profile}/complete` | anonymous, with `ResetEnabled` | 200 `{}` |

The policy and change routes are described in
[set the password policy](/tasselli-dotnet/0.41.0/en/passwords#set-the-password-policy) and
[tighten the policy](/tasselli-dotnet/0.41.0/en/passwords#tighten-the-policy-without-locking-anyone-out).
The reset request body is `{login}` and answers 202 `{}` for every login-dependent
outcome, padded to `ResetMinimumDuration`; only the network limit answers 429.
The completion body is `{token, newPassword}`:

| Result | Status | Code |
| --- | --- | --- |
| `Completed` | 200 | |
| `PolicyRejected` | 422 | `Authentication.PasswordPolicy` (`FieldValidationError`, `newPassword`); the link stays usable |
| `Invalid`, `Expired`, `AlreadyUsed`, `CredentialChanged`, `Blocked` | 400 | `Authentication.InvalidProof` |
| Verification gate full | 429 with `Retry-After: 1` | `Authentication.AttemptsExceeded` |

The completion does not sign in and does not touch the caller's cookies; the
client goes to login. When `RevokeAll` ended a session that this browser holds,
its next request answers 401 `Authentication.InvalidSession` and the session
client clears it. With `ResetEnabled` false the reset routes do not exist (404).

## Unlink a login provider

`MapTasselliLoginProviders()` maps `DELETE
/login-providers/{providerId}`: a session route with `AcceptTasselliStepUp()`
that needs a current step-up (browsers send `X-Session-CSRF`) and answers 204. It
needs a host-registered `ILoginProviderLinks` that implements `UnlinkAsync`.

Tasselli passes `keepAtLeastOne`, true when the person has no other way to sign in
(see [the next section](/tasselli-dotnet/0.41.0/en/identity-http#keep-the-last-way-to-sign-in)). The port
must then refuse atomically, in its own transaction, to remove the last link and
return false, which answers 409 `Authentication.LastLoginMethod`. An impersonation
session answers 409 `Impersonation.ActorRefused`.

## Keep the last way to sign in

Two routes refuse to take the last way to sign in, with 409
`Authentication.LastLoginMethod`: the unlink of a provider, and `DELETE
/factors/{factorId}` for the last passkey. Nothing is removed, and the person first adds
another passkey, sets a password or links a provider. A TOTP and a device key are
second factors, so they never count and can always be removed under the rules of
[factor management](/tasselli-dotnet/0.41.0/en/strong-authentication#require-a-fresh-factor-for-account-changes).

The removal of the last passkey is checked when passkey login is on and Tasselli
knows the other ways in: the host registers `IOtherLoginMethods`, or it registers
`ILoginProviderLinks` and email link login is off. In every other host the removal
works without this check. The other refusals, such as a missing step-up or a required
factor, answer first.

| Another way in | Without `IOtherLoginMethods` | With it |
| --- | --- | --- |
| Password | The person has one | Password login is on and the person has one |
| Passkey (unlink only) | The person has one | Passkey login is on and the person has one |
| Login provider | A link exists | A link exists |
| Anything else | Not known | `AnyAsync` answers true |

A login is on when it is in `TasselliIdentityOptions.LoginMethods` and
`StrongAuthenticationOptions.Methods` allows it (`Primary` for a password or an email
link, `Passkey` for a passkey). A link counts also while its provider is disabled.

Register the port when people can sign in in a way that Tasselli does not count: email
links, or a password, passkey or provider that only your application checks. The
unlink route asks it too:

```csharp
public sealed class EmailLoginMethods(AppDbContext db) : IOtherLoginMethods
{
    public Task<bool> AnyAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    ) =>
        db.Users.AnyAsync(
            user => user.Id == subject.UserId && user.EmailConfirmed,
            cancellationToken
        );
}

services.AddScoped<IOtherLoginMethods, EmailLoginMethods>();
```

An exception of the port or of the links store fails the request, and nothing is
removed. Two removals of two passkeys at the same moment cannot take both: the second
answers 409 `Authentication.Conflict`, and the client reads the factors and tries
again. Two races stay open: an unlink at the same moment as the removal of the last
passkey, and either of them at the same moment as a password that the host deletes.
They can leave an account with no way to sign in, because closing them would need one
transaction across Tasselli and product stores. Password reset or the staff path
recovers it.

## Share a session with a BFF and start impersonation

Two more calls map routes. `MapTasselliSessionContext()` maps `POST
/session-context`, `GET /jwks` and `GET /session` for
[session assertions](/tasselli-dotnet/0.41.0/en/bff-authentication#verify-the-session-assertion-in-the-bff).
`MapTasselliImpersonation()` maps `POST /impersonation/{profile}` and
`POST /impersonation/{profile}/end` for
[staff impersonation](/tasselli-dotnet/0.41.0/en/strong-authentication#impersonate-a-user-as-staff).
`MapTasselliAccess()` maps the
[access administration routes](/tasselli-dotnet/0.41.0/en/conditional-access#administer-the-policy-over-http).

## Read the authentication state

`GET /state` returns version 2 of the authentication state:

```json
{
  "version": 2,
  "userId": "0f8fad5b-d9cb-469f-a165-70867728950e",
  "authority": "app",
  "session": {
    "id": "8f0c1e2a-0000-4000-8000-000000000001",
    "assurance": "primary",
    "authenticatedAt": "2026-11-22T08:00:00+00:00",
    "absoluteExpiresAt": "2026-12-22T08:00:00+00:00",
    "restriction": null,
    "elevation": null,
    "endsAt": "2026-12-22T08:00:00+00:00"
  },
  "degradedRecovery": false,
  "factors": { "password": true, "totp": false, "passkeys": 0, "recoveryCodes": false, "deviceKeys": 0 },
  "mfa": { "required": false, "setupRequired": false, "enforceFrom": null, "allowedFactors": ["totp", "passkey"] },
  "password": { "changeRequired": false, "policy": { "minimumLength": 12, "maximumLength": 128, "minimumCharacterClasses": 0 } },
  "loginMethods": ["password", "passkey"],
  "stepUp": { "assurance": "primary", "methods": ["primary"] },
  "reauthentication": { "password": true, "providers": [] },
  "tenants": [
    { "tenantId": "t1", "mfaRequired": true, "setupRequired": false, "compliant": false, "enforceFrom": null }
  ],
  "tenantsTruncated": false,
  "product": null,
  "serverTime": "2026-11-22T08:05:00+00:00"
}
```

Assurance is the session's own. `degradedRecovery` is true for a recovery
session. `mfa.recoveryReplacement` is written only when true, for a recovery session that may
[replace a lost factor](/tasselli-dotnet/0.41.0/en/strong-authentication#replace-a-lost-factor-from-a-recovery-session).
`reauthentication.password` is true when password reauthentication is
enabled, the subject has a password, step-up needs only Primary and the session
is not a recovery session. `providers` lists the configured reauthentication
providers the subject has linked, from `IReauthenticationProviderCatalog`
(registered by `AddTasselliOidc`) and the product's `ILoginProviderLinks`;
it is empty without both. With `?tenantId=`, `tenants` holds that tenant only,
read through `GetTenantAsync`. `userId` and `actor.userId` are the lowercase
`"D"` text of the [user id](/tasselli-dotnet/0.41.0/en/strong-authentication#user-ids). New members may
be added to version 2; a breaking change becomes version 3.

`session.endsAt` is the first instant at which the host refuses this session
whatever the client does, and `serverTime` is the time of the server when it
read the state. Compare the two with each other, not with the clock of the
device. `endsAt` is the earliest of:

- `absoluteExpiresAt`, which already holds the cap of a restricted session, of a
  session that is not persistent, of the remembered factor that admitted the login
  and of an impersonation grant;
- `restriction.expiresAt`, when the session is restricted;
- the age of the sign-in: `authenticatedAt` plus `MaximumAuthenticationAge` of the
  session policy in force. That is `SessionMaximumAuthenticationAge`, or the
  shorter age of the policy a product restriction carries, or the age your own
  `ISessionPrincipalSource` returns. A sign-in exactly that old still passes, so
  this end is one tick (100 nanoseconds) later.

A new sign-in starts a session with its own `endsAt`. A step-up, an elevation
and a refresh do not make the sign-in younger, so they never move it later. It
can move earlier: when a refresh finds a shorter impersonation grant, or when
the policy becomes stricter. It moves later only when the policy becomes looser,
as when you clear a restriction that carried a shorter age. Read the state again
after each of them.

A session can end before `endsAt`. An idle one ends when `RefreshLifetime`
passes without a refresh; that end moves at every refresh, so it is not part of
`endsAt`. A session also ends when it is revoked, when the account changes, or
when a rule of yours refuses it: a principal source that returns null, an access
rule, an impersonation authorizer that denies. Tasselli cannot know the time of
such a refusal in advance. If a rule of yours ends sessions at a known age,
return that age as `MaximumAuthenticationAge` in the session policy, and
Tasselli both enforces it and reports it. Treat `endsAt` as the latest end under
the present policy, and still handle a 401 at any time.

Only the state carries the two members; `/auth/session/me`, the grants and the
session list do not.

`factors.deviceKeys` is the subject's count of device keys on every client,
`stepUp.methods` lists `deviceKey` after `passkey` for a session of a client that owns a key
when the method is allowed, and `mfa.allowedFactors` may list `deviceKey`. On a browser
session whose policy allows [the approval](/tasselli-dotnet/0.41.0/en/strong-authentication#approve-a-browser-request-with-a-device-key),
`stepUp.methods` lists `deviceKeyApproval`, also while `stepUp.assurance` is `primary`
(an action challenge offers it only where MultiFactor is asked), and `mfa.allowedFactors`
may list it; a native session is told neither. `mfa.factorElsewhere`
is written only when true, for a SetupRequired session whose factor is a device key of another
native client, so enrolling one here cannot succeed; it names no client, device or key.

`features`, `{ "actionConfirmation": true }`, appears when
`AddTasselliActionConfirmation` is registered and `UseTasselliActionConfirmation` is in the
pipeline, and is omitted otherwise: a client that sends a write before the person confirms
checks it first (see [guard confirmable clients](/tasselli-dotnet/0.41.0/en/action-confirmation#guard-confirmable-clients)).
It also appears, with `"idempotencyKey": true`, when `AddTasselliIdempotency` and a store are
registered; `actionConfirmation` is then false on a host without the confirmation (see
[what the client sends](/tasselli-dotnet/0.41.0/en/idempotency-key#what-the-client-sends)).

`access`, `{ "zone": { "id", "displayName" } or null, "reason": null }`,
appears when `AddTasselliAccess` is registered: the host zone the request address is inside, and
with `?tenantId=` the reason a tenant refuses this session (`outsideZone`, `unknownAddress`,
`rule` or `country`). No network is ever sent (see
[read the zone from a client](/tasselli-dotnet/0.41.0/en/conditional-access#read-the-zone-from-a-client)).
With `RememberedFactor` or `ZoneStepUp`, `access` also carries
`rememberedFactor: { active, expiresAt, scope }` and `relaxations`, a list of
`rememberedFactor` and `zoneStepUp`; the guide describes when each shows.

`accountChange`, `{ "mode": "freshFactor", "removalLevel": "matchRemoved",
"maximumAgeSeconds": 300 }`, appears only when the subject's account change
mode is `FreshFactor`, so a client asks for an account change proof before the
first refusal; `removalLevel` is `matchRemoved` or `multiFactor`.

The state carries three more members. `password` appears only when the password
services are registered: `changeRequired` is true while the
`RequireChangeAtLogin` marker is set, and `policy` is the policy of this subject.
`mfa.allowedFactors` lists the factor kinds that count. `actor`, `{ "userId":
"..." }`, appears only in an [impersonation session](/tasselli-dotnet/0.41.0/en/strong-authentication#impersonate-a-user-as-staff),
the same member that `/auth/session/me` and the grants gain there; no other body
carries `"actor": null`.

## Send a step-up proof with a request

A client that holds a step-up proof sends it in the `X-Tasselli-Step-Up`
header on an endpoint that declares `RequireTasselliAssurance` or
`AcceptTasselliStepUp` (see
[endpoint requirements](/tasselli-dotnet/0.41.0/en/authorization#combine-permission-and-assurance)).
Tasselli redeems the proof only after authorization admitted the request,
only on those endpoints and once per request; other endpoints never read or
consume the header. The one exception is `RequireTasselliTenantMfaAsync`: on an endpoint without those conventions it redeems the header itself when a
`StepUp` rule of the host or the tenant matched (see
[conditional access](/tasselli-dotnet/0.41.0/en/conditional-access#step-up-and-tenant-entry)). One proof is good for one request; the completion of an
enrollment begun with a proof needs none (see
[step up and enroll a factor](/tasselli-dotnet/0.41.0/en/identity-http#step-up-and-enroll-a-factor)).

Register `AddTasselliAssurance(options => ...)`, which `AddTasselliIdentity`
already calls, to change the header. More than one step-up header value answers 400
`Authentication.InvalidInput`.
`WriteDenial` replaces the `ResultEnvelope` body of the wrapper's denials, for a
host that keeps its own error shape.

A product endpoint that accepts the header from a browser must allow it in its
own CORS policy; the identity policy covers only the identity routes.

An endpoint with `RequireTasselliActionConfirmation` never redeems the header: only
`POST /action-confirmations/verify` does, for one challenge (see
[confirm a sensitive action](/tasselli-dotnet/0.41.0/en/action-confirmation)).

An authentication too old for the endpoint answers 401
`Authentication.StepUpRequired` when a step-up can resolve it: the account holds
a TOTP or a passkey that the step-up accepts (`stepUp.methods` of `GET /state`),
and a proof from `/step-up/totp` or `/step-up/passkey` then meets the endpoint.
It answers 401 `Authentication.ReauthenticationRequired` only when no step-up
can: the account has no such factor, the host's step-up policy does not let a
step-up start from the existing session, or the session is an impersonation. A primary proof from
`POST /reauthentication/password` or `/reauthentication/external`, or a new
login, then resolves it; a primary proof meets a Primary requirement only, so an
endpoint that asks for MultiFactor needs a factor enrolled first. A level the
session does not meet answers `StepUpRequired`. Factor enrollment, removal and
recovery code regeneration follow the same rule, and a first enrollment, with no
factor yet, takes a primary proof.

A proof that passes every check (made for this session, unexpired,
unspent, minted for step-up) but is below the level the endpoint asks for, or
below the session's own assurance (a TOTP proof on a passkey session), is spent,
and the request gets the answer it would get without a proof: 401
`Authentication.StepUpRequired` where a step-up serves the account, or the
endpoint's own answer where the session alone meets it. Such a proof never
raises or lowers the session. The header is redeemed once per request, so a later check of
the same request, such as `RequireTasselliTenantMfaAsync` behind the wrapper,
never reads it again. Every other refused proof,
unknown, forged, spent, expired, made for another session or too old, answers
400 `Authentication.InvalidProof` and the answers do not tell them apart. The
same holds wherever Tasselli reads the step-up header: `AcceptTasselliStepUp`,
`RequireTasselliTenantMfaAsync`, the session revocation routes and
`POST /action-confirmations/verify`.

| Response | Proof consumed | Client action |
| --- | --- | --- |
| 400 `Authentication.InvalidInput` | No | Send exactly one step-up header |
| 400 `Authentication.InvalidProof` | No | Ask for a new step-up; the proof is invalid or too old |
| 401 `Authentication.StepUpRequired` | Yes, when one was sent and redeemed, also one below the level | Step up with a method of `stepUp.methods` and retry with the header, or use `/elevate` when the endpoint allows elevation |
| 401 `Authentication.ReauthenticationRequired` | As above | No step-up can resolve it: reauthenticate with a password or provider and retry with that proof, or sign in again; an endpoint that asks for more than Primary needs a factor enrolled first |
| 401 `Authentication.MfaLoginRequired` | Yes, when one was sent: `RequireTasselliTenantMfaAsync` runs in the endpoint, after the redemption | Sign in again with a second factor |
| 401 `Authentication.AccountChangeProofRequired` | Yes, when an account change proof was sent | Begin a step-up with `purpose: "accountChange"` and a method of `methods`, at `level`, and retry with the new proof |
| 409 `Authentication.RecentFactorCooldown` | Yes | The proving factor is too recent to remove this factor; retry after `availableAt`, or with a proof from an older factor |
| 409 `Authentication.LastLoginMethod` | Yes, when one was sent | Show "add another way to sign in first"; see [keep the last way to sign in](/tasselli-dotnet/0.41.0/en/identity-http#keep-the-last-way-to-sign-in) |
| 401 `Authentication.InvalidSession` or `Authentication.Unauthorized` | No | Refresh or sign in |
| 403 `Authentication.SessionRestricted` | No | Go to setup or enrollment |
| 403 `Authentication.MfaSetupRequired` | Yes, when one was sent, as for `MfaLoginRequired` | Go to setup or enrollment |
| 409 `Authentication.Conflict` | No | The account changed during the request; retry |
| 409 `Impersonation.ActorRefused` | No | Show "not available while impersonating"; the staff member ends the impersonation |
| Any 4xx from the endpoint after admission | Yes | Fix the request, then step up again |

Next: [authorize endpoints](/tasselli-dotnet/0.41.0/en/authorization) and
[verify and store passwords](/tasselli-dotnet/0.41.0/en/passwords).
