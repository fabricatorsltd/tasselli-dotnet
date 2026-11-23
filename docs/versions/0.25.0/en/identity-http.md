# Map the Foundation identity routes

Available since **0.25.0**. `AddFoundationIdentity` and `MapFoundationIdentity`
give a host one MFA policy evaluated over its own facts, HTTP routes for factor
management, step-up, password reauthentication and discoverable passkey login,
and an authentication state the client reads to decide what to show. Nothing
changes for a host that does not call them.

The product still owns users, roles, tenants, account linking and the login
screens. Foundation evaluates the MFA rules and runs the flows.

## Register the identity

```csharp
services.AddScoped<IAuthenticationFactsSource, ProductAuthenticationFacts>();
services.AddFoundationIdentity(options =>
{
    options.Mfa.RequiredRoles = ["administrator"];
    options.Mfa.TenantRoles = ["owner", "administrator"];
    options.ElevationLifetime = TimeSpan.FromMinutes(5);
});

app.UseRouting();
app.UseCors();
app.UseAuthentication();
app.UseAuthorization();
app.MapFoundationSessions();
app.MapFoundationIdentity();
```

`AddFoundationIdentity` requires an `IAuthenticationFactsSource`,
`AddStrongAuthentication`, `AddInteractiveSessions` and
`AddFoundationSessionHttp`. With `passwords: true`, the default, it also calls
[`AddFoundationPasswords`](/dotnet-foundation/0.25.0/en/passwords), which needs the password store and
hasher; start fails when no `IPasswordCredentialStore` or
`IAuthenticationAttemptLimiter` is registered, rather than `/state` answering
500 later. Foundation passkey login needs an `IAuthenticationAttemptLimiter`, which
`AddFoundationPasswordStore` registers; `MapFoundationIdentity` throws when
passkey login is enabled without one, and when `AddFoundationIdentity` was not
called.

It registers:

- `AddFoundationAssurance`, `AddFoundationIdentityPolicy` and
  `AddFoundationAuthorizationResults`;
- `FoundationHttpAuthenticationAuthority` as `IStrongAuthenticationAuthority`
  and `FoundationSessionPrincipalSource` as `ISessionPrincipalSource`, each only
  when the host registered none. A host can keep its own authority and
  principal source and delegate to `FoundationAuthenticationPolicy`;
- `AuthenticationStateService`;
- a CORS policy provider that serves the `FoundationSession.Identity` policy
  (`InteractiveSessionDefaults.IdentityCors`) and passes every other policy
  name to the provider it wraps.

Foundation wraps the `ICorsPolicyProvider` and the
`IAuthorizationMiddlewareResultHandler` registered when it is called. Register
your own before `AddFoundationIdentity`; one registered later fails at start.

## Supply the facts

`IAuthenticationFactsSource` answers three questions; null from any of them
denies with 403 `Authentication.AccessDenied`:

- `GetPrincipalAsync(subject, applicationId)` runs on every session request.
  Return the subject's roles (at most 100, each 1 to 128 characters) and an
  optional product `SessionRestrictionPolicy`, from one cheap read.
- `GetAsync(subject, applicationId)` feeds `/state`: the principal facts, at
  most 100 tenants with `TenantsTruncated`, and an optional `Product` JSON value
  of at most 16 KB that is passed through as it is.
- `GetTenantAsync(subject, applicationId, tenantId)` returns one tenant for
  enforcement, with its roles, `TenantMfaMode` and `MfaEnforceFrom`. It is
  never derived from the possibly truncated list.

## Set the MFA and reauthentication policy

`FoundationIdentityOptions` holds the policy:

| Option | Default | Rule |
| --- | --- | --- |
| `Mfa.Required` | false | Every subject needs a second factor |
| `Mfa.RequiredRoles` | empty | Subject roles that need one; at most 50 |
| `Mfa.TenantRoles` | empty | Tenant roles covered by `TenantMfaMode.RequiredForRoles`; at most 50 |
| `Mfa.EnforceFrom` | null | The global and role rules apply when null or once the clock reaches it |
| `Mfa.RestrictSetupRequiredSessions` | true | Issue SetupRequired sessions to subjects that need a factor and have none |
| `Mfa.SetupSessionLifetime` | 1 hour | 1 minute to 1 day |
| `LoginMethods` | Password, Passkey | Reported in `/state`; Passkey enables passkey login |
| `StepUpMethods` | Totp, Passkey, Primary | Each must also be in `StrongAuthenticationOptions.Methods` |
| `ReauthenticationMethods` | Password, ExternalProvider | Sources of a Primary step-up |
| `SessionMaximumAuthenticationAge` | 30 days | 1 minute to 90 days |
| `StepUpMaximumAge` | 10 minutes | 30 seconds to 1 day |
| `ElevationLifetime` | null | 1 to 15 minutes; null disables elevation |
| `AllowRecoverySessions` | true | |
| `FactorChangeEffect` | Preserve | Session effect of a factor change |
| `Revocation` | null | Session revocation policy |
| `Password` | see [passwords](/dotnet-foundation/0.25.0/en/passwords) | Applied to `PasswordCredentialOptions` |
| `PasskeyLoginNetworkLimit` | 30 per minute | Per client network |
| `PasskeyLoginGlobalLimit` | 600 per minute | Requests without a client IP, counted together |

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
is a SetupRequired [restricted session](/dotnet-foundation/0.25.0/en/strong-authentication#restricted-sessions)
that lasts at most `SetupSessionLifetime`. After a factor enrollment on the
identity routes, Foundation lifts that restriction when the stored kind is
SetupRequired, the product returned no restriction of its own, and setup is no
longer required. The lift is best effort after the enrollment commit; a
failure is logged and the route still succeeds. A product EnrollmentOnly
restriction is never lifted by Foundation. The session keeps its assurance,
Primary, until the user signs in again: the enrollment response carries
`signInAgainForMfa: true` when MFA is required, so the client can offer a new
login. The flag is advisory; nothing ends or downgrades the session if the
client ignores it, and the lifted session reaches every endpoint that asks for
no more than Primary and runs no tenant MFA check. An endpoint that needs MFA must declare
`RequireFoundationAssurance(AuthenticationAssurance.MultiFactor)` (see
[endpoint requirements](/dotnet-foundation/0.25.0/en/authorization#combine-permission-and-assurance)),
which a step-up proof or the new login then satisfies.

Enable the MFA rules and `ElevationLifetime` only once every node runs 0.25.0.

## Enforce tenant MFA

Tenant rules are checked per tenant, only where the product calls the check.
Session admission applies the global and role rules only, because no tenant is
known at login. Call it in your tenant admission code:

```csharp
await http.RequireFoundationTenantMfaAsync(tenantId);
```

It reads the tenant through `GetTenantAsync` and the session's own assurance,
never a step-up proof or an elevation:

| Code | Status | When |
| --- | --- | --- |
| `Authentication.AccessDenied` | 403 | Unknown or denied tenant |
| `Authentication.MfaSetupRequired` | 403 | MFA is required and the subject has no factor |
| `Authentication.MfaLoginRequired` | 401 | MFA is required, the subject has a factor, and the session is below MultiFactor |
| `Authentication.Unauthorized` | 401 | The request has no FoundationSession |

The check throws `StrongAuthenticationException`; the statuses above are those
`UseFoundationExceptionHandler` answers with.
`MfaLoginRequired` means "sign in again with a second factor": a step-up cannot
raise the session's own assurance, so asking for one would loop the client.
`AuthenticationPolicyEvaluator.RequireTenantMfaAsync(session, tenantId)` is the
same check for code that holds a `SessionIdentity`.

## Routes

`MapFoundationIdentity(prefix = "/auth/identity")` maps:

| Method and path | Who | Requirements | Response value |
| --- | --- | --- | --- |
| GET `/state` | session | `AllowRestrictedSession()` | authentication state v1 |
| POST `/reauthentication/password` | session, only with passwords | `AllowRestrictedSession(SetupRequired, EnrollmentOnly)` | `{proof, assurance, expiresAt}` |
| GET `/factors` | session | `AllowRestrictedSession(SetupRequired, EnrollmentOnly)` | `[{id, name, method, createdAt}]` |
| POST `/factors/totp/enrollment` | session | as above, `AcceptFoundationStepUp()` | `{challengeId, sharedSecret, provisioningUri, expiresAt}` |
| POST `/factors/totp/enrollment/complete` | session | as above | `{signInAgainForMfa}` |
| POST `/factors/passkeys/enrollment` | session | as above | `{challengeId, publicKey, expiresAt}` |
| POST `/factors/passkeys/enrollment/complete` | session | as above | `{signInAgainForMfa}` |
| DELETE `/factors/{factorId}` | session | `AcceptFoundationStepUp()` | 204 |
| POST `/factors/recovery-codes` | session | `AllowRestrictedSession(SetupRequired, EnrollmentOnly)`, `AcceptFoundationStepUp()` | `{codes}` |
| POST `/step-up/totp` | session | `AllowRestrictedSession(SetupRequired, EnrollmentOnly)` | `{challengeId, expiresAt}` |
| POST `/step-up/totp/complete` | session | as above | `{proof, assurance, expiresAt}` |
| POST `/step-up/passkey` | session | as above | `{challengeId, publicKey, expiresAt}` |
| POST `/step-up/passkey/complete` | session | as above | `{proof, assurance, expiresAt}` |
| POST `/passkey-login/{browser,native}/begin` | anonymous | session client, method, limit | `{challengeId, publicKey, expiresAt}` |
| POST `/passkey-login/{browser,native}/complete` | anonymous | as above | as `/auth/session/{profile}/login` |

Request bodies are JSON: `{name}` for TOTP enrollment, `{challengeId, code}`
for TOTP completion, `{challengeId, credential, name}` and
`{challengeId, credential}` for passkeys, with `credential` the WebAuthn
response object, `{password}` for reauthentication and `{}` for the begin
routes. Bodies are limited to 8 KB, and to 72 KB on the passkey completion
routes.

Every response is a `ResultEnvelope` (`isSuccess`, `value`, `error`, and
`traceId` on failures) with `Cache-Control: no-store` and `Vary: Origin`.
Enum values are camelCase strings; `error.type` stays numeric. A 429 carries
`Retry-After`. Signed-in routes use the FoundationSession scheme, so browser
writes need the CSRF token and native requests the binding header, as on the
session routes.

The group uses the `FoundationSession.Identity` CORS policy: an exact
`BrowserOrigins` match gets credentials, a native `WebViewOrigins` match gets
none, and any other origin gets no CORS headers. The policy allows the step-up
header and exposes `Retry-After`. The passkey-login routes use the browser and
native session CORS policies.

Foundation 0.25.0 maps no password login, MFA login, magic link, reset or
OIDC route. Password login and reset are [services](/dotnet-foundation/0.25.0/en/passwords) the host
calls from its own routes.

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

One proof covers both calls of a TOTP or passkey enrollment:

1. Step up with `/step-up/totp` or `/step-up/passkey` and the matching
   completion route.
2. Send the proof in the step-up header to `/factors/totp/enrollment` or
   `/factors/passkeys/enrollment`. Foundation redeems it and records it on the
   enrollment challenge, on the server, with the subject, the session binding,
   the security version and the session version. A request records its proof
   on one enrollment challenge at most.
3. Call the completion route without the begin's proof: it was consumed at
   begin, so resending it answers 400 `Authentication.InvalidProof` before the
   route runs (the challenge stays usable). Foundation accepts the recorded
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
services behind `AcceptFoundationStepUp()` behaves the same way.

### Conventions on the returned group

`MapFoundationIdentity` returns the route group, and a convention added to it
applies to every identity route, the anonymous passkey-login routes included.
`RequireFoundationAssurance` or `AcceptFoundationStepUp` on the group makes
passkey login answer 401 `Authentication.Unauthorized`, because those requests
have no session. A rate limiter or endpoint filter on the group runs on
anonymous requests too. Add such conventions to the individual routes you
mean, or wrap only the routes that need them.

### Passkey login

Passkey login is discoverable-only in 0.25.0: begin asks the authenticator for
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

## Read the authentication state

`GET /state` returns version 1 of the authentication state:

```json
{
  "version": 1,
  "userId": "u1",
  "authority": "app",
  "session": {
    "id": "8f0c1e2a-0000-4000-8000-000000000001",
    "assurance": "primary",
    "authenticatedAt": "2026-11-22T08:00:00+00:00",
    "absoluteExpiresAt": "2026-12-22T08:00:00+00:00",
    "restriction": null,
    "elevation": null
  },
  "degradedRecovery": false,
  "factors": { "password": true, "totp": false, "passkeys": 0, "recoveryCodes": false },
  "mfa": { "required": false, "setupRequired": false, "enforceFrom": null },
  "loginMethods": ["password", "passkey"],
  "stepUp": { "assurance": "primary", "methods": ["primary"] },
  "reauthentication": { "password": true, "providers": [] },
  "tenants": [
    { "tenantId": "t1", "mfaRequired": true, "setupRequired": false, "compliant": false, "enforceFrom": null }
  ],
  "tenantsTruncated": false,
  "product": null
}
```

Assurance is the session's own. `degradedRecovery` is true for a recovery
session. `reauthentication.password` is true when password reauthentication is
enabled, the subject has a password, step-up needs only Primary and the session
is not a recovery session. `providers` lists the configured reauthentication
providers the subject has linked, from `IReauthenticationProviderCatalog`
(registered by `AddFoundationOidc`) and the product's `IExternalAccountLinks`;
it is empty without both. With `?tenantId=`, `tenants` holds that tenant only,
read through `GetTenantAsync`. New members may be added to version 1; a
breaking change becomes version 2.

## Send a step-up proof with a request

A client that holds a step-up proof sends it in the `X-Fabricators-Step-Up`
header on an endpoint that declares `RequireFoundationAssurance` or
`AcceptFoundationStepUp` (see
[endpoint requirements](/dotnet-foundation/0.25.0/en/authorization#combine-permission-and-assurance)).
Foundation redeems the proof only after authorization admitted the request,
only on those endpoints and once per request; other endpoints never read or
consume the header. One proof is good for one request; the completion of an
enrollment begun with a proof needs none (see
[step up and enroll a factor](/dotnet-foundation/0.25.0/en/identity-http#step-up-and-enroll-a-factor)).

Register `AddFoundationAssurance(options => ...)`, which `AddFoundationIdentity`
already calls, to change the header or accept a second name for older clients:
`LegacyStepUpHeader = "X-Identity-Step-Up"` accepts that header too, for one
release; it is null by default and goes away in 0.26.0. More than one step-up
header value in total answers 400 `Authentication.InvalidInput`.
`WriteDenial` replaces the `ResultEnvelope` body of the wrapper's denials, for a
host that keeps its own error shape.

A product endpoint that accepts the header from a browser must allow it in its
own CORS policy; the identity policy covers only the identity routes.

| Response | Proof consumed | Client action |
| --- | --- | --- |
| 400 `Authentication.InvalidInput` | No | Send exactly one step-up header |
| 400 `Authentication.InvalidProof` | No | Ask for a new step-up; the proof is invalid, insufficient or too old |
| 401 `Authentication.StepUpRequired` | Yes, when one was sent and redeemed | Step up and retry with the header, or use `/elevate` when the endpoint allows elevation |
| 401 `Authentication.ReauthenticationRequired` | As above | Reauthenticate with a password or provider, then retry |
| 401 `Authentication.MfaLoginRequired` | Yes, when one was sent: `RequireFoundationTenantMfaAsync` runs in the endpoint, after the redemption | Sign in again with a second factor |
| 401 `Authentication.InvalidSession` or `Authentication.Unauthorized` | No | Refresh or sign in |
| 403 `Authentication.SessionRestricted` | No | Go to setup or enrollment |
| 403 `Authentication.MfaSetupRequired` | Yes, when one was sent, as for `MfaLoginRequired` | Go to setup or enrollment |
| 409 `Authentication.Conflict` | No | The account changed during the request; retry |
| Any 4xx from the endpoint after admission | Yes | Fix the request, then step up again |

Next: [authorize endpoints](/dotnet-foundation/0.25.0/en/authorization) and
[verify and store passwords](/dotnet-foundation/0.25.0/en/passwords).
