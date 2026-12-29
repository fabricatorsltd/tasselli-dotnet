# External login with product-owned admission

Status: supplied. No real provider applications or callbacks are configured.

## Ownership

`Tasselli.Authentication.OpenIdConnect` uses the official
Microsoft.AspNetCore.Authentication.OpenIdConnect handler for discovery, code
exchange, signature, issuer/audience/lifetime, correlation and nonce validation.
The provider-neutral contracts live in Application, without HTTP/EF dependencies.

The adapter supplies neither a user database nor an application session cookie.
A validated external identity reaches a mandatory product completion port only
after the entire protocol succeeds and a durable browser-bound intent is consumed.
No access token, refresh token, unsigned Apple profile or amr/acr assurance crosses
that port. Email equality never grants account linking or tenant access.

Products own signup, stable UserIds, username/email normalization, external-key
uniqueness, linking/unlinking, MFA, user admission, audit, recovery and migrations.
An external key includes the configured provider/client namespace, validated issuer
and stable subject. Keep that namespace stable across deployments and client-ID
changes, or perform an explicitly reviewed identity migration.

Existing products can keep their current external-link keys in their completion
adapter. Map only the explicitly approved provider/client/issuer namespace to the
existing key format; reject ambiguous mappings. Tasselli does not require its
transport records to become product database keys or force a data migration.

## Register the bridge

First [create the application at the provider](/tasselli-dotnet/0.40.0/en/provider-applications).

```csharp
services.AddTasselliOidc(new OidcProvider(
    "google",
    OidcProviderProfile.Google,
    configuredClientId,
    new Uri("https://login.example.test")));
```

Register scoped implementations of IOidcLoginIntentStore, IOidcLoginCompletion and
IOidcClientSecretSource. No permissive or process-local production fallback exists.
Configure persistent shared Data Protection keys with the correct application
discriminator. Call `UseAuthentication()` before product endpoints. Configure
trusted proxy forwarding before authentication; callback scheme/host must match
PublicOrigin exactly. The default has no path base; the
BFF transport below adds an explicit public prefix.

From a CSRF-protected product POST, call OidcLoginBridge.BeginAsync with the fixed
registered provider and an OidcLoginContext created by the trusted product host.
ContextId references server-owned pending user/client state; never bind it to an
anonymous UserId. Begin additionally requires HTTPS, same-origin Origin and JSON.
Translate invalid-input exceptions to bounded no-store errors in the product API.
The adapter does not publish a start endpoint or grant linking authority by itself.

Linking requires recent authenticated consent before Begin and a current authority
recheck in completion. A login intent must not become a link intent because an
email matches. Disablement and changed method policies must still deny completion.

ReturnPath is a bounded local path without a query, fragment, encoded separators
or backslashes. Store any return context server-side; do not carry credentials or
native handoff tokens in URLs. The browser binding is a per-intent Secure, HttpOnly,
host-only cookie with SameSite=None for Apple's cross-site form POST. Provider
correlation and nonce cookies remain managed by the official handler.

Products must enforce request/body limits, rate budgets and bounded pending-intent
counts at the start/callback routes and reverse proxy. Keep callback traffic out
of credential-bearing query/body logs, traces and third-party page assets. Leave
IdentityModel PII/security-artifact logging disabled. The built-in backchannel
uses HTTPS, bounded responses/timeouts and no cookies or HTTP redirect following.

### Let the person choose the account

A person who is signed in at the provider is often sent straight back, with no page in
between. On a shared computer that account can be someone else's. A begin with
`OidcLoginPurpose.Link` therefore asks Google and Microsoft to show their account chooser
(`prompt=select_account`), so the person sees which account they link. A sign-in does not
ask: turn it on where people share computers.

```csharp
await bridge.BeginAsync(http, google, context, new OidcBeginOptions { ChooseAccount = true });
```

| `ChooseAccount` | Login | Link | Reauthenticate |
| --- | --- | --- | --- |
| null (default) | Not asked | Asked, where the provider supports it | Not asked |
| true | Asked | Asked | Not asked |
| false | Not asked | Not asked | Not asked |

`OidcProvider.SupportsAccountChoice` is true for Google and Microsoft. Apple documents no
such parameter: a link there sends nothing, and `ChooseAccount = true` throws
`InvalidOperationException` before the intent and its cookie are written. A
reauthentication ignores the option, because it accepts only the linked account. For a
runtime provider the definition decides: see
[let the person choose the account](/tasselli-dotnet/0.40.0/en/runtime-external-login#let-the-person-choose-the-account).

The chooser is a request to the provider, not a proof: the address passes through the
browser, and no provider says in its answer that it showed the page. After a link, show
which account was linked, with its address, and a way to undo it, such as
[the unlink route](/tasselli-dotnet/0.40.0/en/identity-http#unlink-a-login-provider).

## Durable consumption and local completion

CreateAsync persists a fresh intent with its provider, browser-binding hash,
trusted product context and a five-minute lifetime. TryConsumeAsync atomically
checks all of those fields, creation/expiry and unused state across instances.
Mismatches must not consume another intent. Prune expired data using host policy.
The bridge independently checks the returned intent before product completion.
`AddTasselliOidcLoginIntentStore<TContext>()` registers an EF store
with this contract, and `AddTasselliOidcClientSecrets(section)` reads client
secrets from configuration (not for Apple, whose secret is a signed JWT); see
[store the intents](/tasselli-dotnet/0.40.0/en/runtime-external-login#store-the-intents) and
[read the client secrets](/tasselli-dotnet/0.40.0/en/runtime-external-login#read-the-client-secrets-from-configuration).

Consumption happens before product effects. CompleteAsync rechecks current product
authority and records linking/login, audit and the next local handoff/MFA step in
its own transaction, idempotent by intent ID. A failed completion consumes this
attempt; restart login with a new intent. Never fall through to signing the provider
principal into a product cookie. No application session scheme is installed here.

VerifiedAt is the local validation time. ProviderAuthenticatedAt is the signed
auth_time when supplied; its absence does not prove recent reauthentication.
An upstream amr/acr claim does not satisfy local MFA. Product mapping to Tasselli
primary-login proofs must preserve these distinctions and enforce the chosen policy.
The adapter does not solve cross-store credential/session transactions.

Browser/PWA clients can use the local completion flow directly. Capacitor clients
need a system-browser launch and a product-owned, single-use native handoff bound
to the original registered app/client. Do not return provider tokens through a
custom URL scheme or treat an embedded WebView as a trusted authentication origin.
Native handoff/client UX and physical-device acceptance remain product work.

## Sign in through Tasselli

This is for browsers. The completion port above stays the
product's, and a product that wrote its own `IOidcLoginCompletion` keeps it:
`AddTasselliIdentityOidcLogin()` registers `TasselliOidcLoginCompletion` only
when the host registered none, and a product completion calls
`TasselliOidcLogin.CompleteLoginAsync` for the Login contexts it does not
handle itself. Link contexts stay product-owned; Reauthenticate contexts too,
unless the host calls `AddTasselliIdentityOidcReauthentication` (see
[provider reauthentication](/tasselli-dotnet/0.40.0/en/identity-http#reauthenticate-through-an-external-provider)). Runtime providers have the
same flow through `AddTasselliIdentityExternalLogin()`: see
[sign in through Tasselli](/tasselli-dotnet/0.40.0/en/runtime-external-login#sign-in-through-tasselli). The call
needs `AddTasselliIdentity`, a host `ILoginProviderLinks` and an
`ILoginContinuationStore`; a missing port fails start with
`OptionsValidationException`, and `MapTasselliLogin` throws
`InvalidOperationException` naming `ILoginProviderLinks`.

```csharp
services.AddTasselliIdentityOidcLogin();
services.AddScoped<ILoginProviderLinks, ProductLoginProviderLinks>();

app.MapTasselliLogin();   // adds POST /auth/identity/login/browser/oidc/complete

// google is the OidcProvider registered with AddTasselliOidc.
app.MapPost("/auth/oidc/google/begin", async (HttpContext http, OidcLoginBridge bridge) =>
{
    await bridge.BeginAsync(http, google, TasselliOidcLogin.CreateContext(http, "/dashboard"));

    // BeginAsync answers a 302 challenge, which a cross-origin XHR or fetch
    // cannot use. Turn it into a 200 JSON body and keep the Set-Cookie headers.
    if (http.Response.StatusCode == StatusCodes.Status302Found
        && http.Response.Headers.Location.ToString() is { Length: > 0 } location)
    {
        http.Response.Headers.Remove("Location");
        http.Response.StatusCode = StatusCodes.Status200OK;
        await http.Response.WriteAsJsonAsync(new { authorizationUrl = location });
    }
});
```

The flow has three steps:

1. **Begin, as an XHR.** The product's begin route passes
   `TasselliOidcLogin.CreateContext(http, returnPath)` to
   `OidcLoginBridge.BeginAsync`. `CreateContext` reads the session client and needs
   the `X-Session-CSRF` header, so the begin call is a JSON POST from the SPA
   (`BeginAsync` already requires HTTPS, a same-origin `Origin` and JSON). A
   top-level form POST cannot send the header. The host endpoint turns the 302
   challenge into a 200 JSON body `{ "authorizationUrl": <Location> }` that keeps
   the Set-Cookie headers, as in the sample above, and the SPA sets
   `window.location` to that URL. A BFF, including a Worker BFF, returns that JSON
   to the SPA and never a raw 302. `CreateContext` also checks that
   `LoginMethods.ExternalProvider` and `Primary` are enabled and throws
   `Authentication.MethodUnavailable` otherwise. It sets the context id to
   `foundation:` plus a hash of the client binding.
2. **Callback.** The bridge validates the full flow as before.
   `TasselliOidcLoginCompletion` resolves the identity through
   `ILoginProviderLinks.ResolveAsync`, which maps provider, issuer and subject to
   a subject and never goes by email. For a linked subject it reads the account
   versions and stores a login continuation; for a subject that is not linked it
   records `notLinked` and stores the validated identity behind
   a registration handle (see below). It then writes the `__Host-tasselli-continuation` cookie
   (`HttpOnly`, `Secure`, `SameSite=Lax`, 5 minutes) sealed with the binding hash,
   and the bridge redirects to the return path. Setting the cookie on Apple's
   cross-site form POST is allowed, and sending the session cookies on it is not,
   so the binding travels in the context id and the sealed cookie instead.
3. **Finish.** The SPA posts `{requestId, persistent?, context?, loginInformation?}` to
   `/auth/identity/login/browser/oidc/complete`. Tasselli reads and deletes the
   cookie, checks its binding against the current client and continues: a signed-in
   answer, or the second-factor prompt with the continuation token, after which the
   client uses the [second-factor routes](/tasselli-dotnet/0.40.0/en/identity-http#map-the-login-routes).
   A subject that is not linked answers 403 `Authentication.AccountNotLinked`
   with a registration handle, a blocked one 403 `Authentication.AccountBlocked` (after the factor when the
   subject has one), and a missing, expired or foreign cookie 400
   `Authentication.InvalidProof`. The account versions are checked again at the
   finish, so a reset between callback and finish ends the login. Every answer
   deletes the cookie except 409 `Authentication.Conflict` (the same `requestId`
   is still in progress), so the client can submit again, and a retry after a lost
   response still finds the cookie and gets the same session.

`ILoginProviderLinks` is the host port for linked providers.
`ListLinkedProvidersAsync` lists them. `ResolveAsync`
returns an `AccountResolution` (null when not linked, `Blocked` with a reason for
a blocked link) and may still provision on a first login; the
product can instead register the account through the handle described below.
`UnlinkAsync` serves the
[unlink route](/tasselli-dotnet/0.40.0/en/identity-http#unlink-a-login-provider).

### Register an identity that is not linked

When `ResolveAsync` returns null the callback stores the
validated identity server-side (provider, issuer, subject, `email` and
`email_verified` exactly as the provider asserted them, the optional name and
picture claims, the application and the client binding) and the finish route
answers:

```json
{
  "isSuccess": false,
  "error": {
    "code": "Authentication.AccountNotLinked",
    "description": "The external account is not linked.",
    "registration": "<handle>",
    "registrationExpiresAt": "2026-11-23T10:10:00+00:00"
  }
}
```

The error is an `AccountNotLinkedError`; `AddTasselliIdentity` and
`AddTasselliIdentityOidcLogin` register it for serialization. The SPA offers to
create an account and posts the handle to a product route, from the same browser:

```csharp
app.MapPost("/account/register-external", async (
    HttpContext http, RegisterExternalInput input, AccountService accounts) =>
{
    // Consumes the handle: 400 Authentication.InvalidProof when unknown,
    // spent, expired, or issued to another client context or application.
    RedeemedOidcRegistration registration =
        await TasselliOidcRegistration.RedeemAsync(http, input.Handle);
    OidcExternalIdentity identity = registration.Identity;

    // Product rules: terms, invitations, uniqueness. EmailVerified is the word of
    // the provider: enough from one you trust yourself, such as Google. For one that
    // a customer configures, confirm the address with a mail of your own. Never
    // attach the identity to an existing account because the email matches.
    AuthenticationSubject subject = await accounts.CreateAsync(identity, input);
    await accounts.LinkAsync(subject, identity); // ResolveAsync now finds it

    // Records the login for the finish route; Tasselli starts the session.
    await TasselliOidcRegistration.ContinueLoginAsync(http, registration);
    return Results.NoContent();
});
```

Both calls read the session client like `CreateContext`, so the route is a JSON
POST with `X-Session-CSRF`. After it answers, the SPA posts to
`/auth/identity/login/browser/oidc/complete` exactly as after a callback and gets
the session, the second-factor prompt or `Authentication.AccountBlocked`; the
login method is `ExternalProvider` and `VerifiedAt` stays the time the provider
login was validated.

- The handle is single use: `RedeemAsync` consumes it whatever the product does
  next, and a failed registration starts again with a new provider login. The
  redeemed registration lives only in that request, so redeem, create, link and
  `ContinueLoginAsync` belong in one product route; a multi-step sign-up form
  collects its fields before it posts the handle, and can
  [check the identity](/tasselli-dotnet/0.40.0/en/oidc-login#check-an-identity-before-the-sign-up) first.
- Both calls throw `StrongAuthenticationException`; the 400 and 403 answers
  above come from `UseTasselliExceptionHandler`. Without it the route answers
  500.
  `ContinueLoginAsync` runs once per redeemed registration and resolves the
  identity again through `ILoginProviderLinks`; when it is still not linked it
  answers 403 `Authentication.AccountNotLinked` without a new handle.
- With an [access policy](/tasselli-dotnet/0.40.0/en/conditional-access), `RedeemAsync` asks it before it
  spends the handle: when nobody may sign in from this address it answers 400
  `Authentication.InvalidProof`, and no account is created. A rule that names roles
  needs the account, so `ContinueLoginAsync` judges it. There the account exists and
  the login is refused with `Authentication.ExternalRejected`, which
  `UseTasselliExceptionHandler` does not translate: catch it in your route, and say
  that the account was created but cannot sign in from here.
- The handle lives for `TasselliIdentityOptions.OidcRegistrationLifetime`
  (10 minutes by default, 1 to 30 minutes) and never longer than
  `StepUpMaximumAge` after the provider login, because the finish checks the login
  age against it: the time the user spends on the sign-up form, and on a second
  factor, counts. It is 256 bits of randomness and only
  its hash is stored; another client context gets `Authentication.InvalidProof`
  and does not spend it.
- The rows live in `authentication_login_continuations` under one placeholder
  account row (authority `foundation.oidc-registration`), so there is no schema
  change. `AddTasselliIdentityCleanup`, or your own call of
  `ILoginContinuationStore.PurgeAsync`, removes expired ones with the other
  continuations.
- Tasselli never links by email and runs no product hook during the login.

`VerifiedAt` is the Tasselli validation time, not the provider's `auth_time`,
and provider `amr` and `acr` never count as local MFA. An OIDC link begin
(`OidcLoginPurpose.Link`) inside an impersonation session answers 409
`Impersonation.ActorRefused`, because linking an identity the staff member
controls to the target would outlive the impersonation. The bridge asks the registered
`IStrongAuthenticationAuthority` who acts. In a host that registers none, or whose own
authority throws `StrongAuthenticationException` for this request, the link goes on and
your rule for links has to refuse a staff member itself. The authority of
`AddTasselliIdentity` answers for every session.

### Check an identity before the sign-up

`RedeemAsync` spends the handle, so an application that redeems to check the identity
has nothing left for the confirm. `TasselliOidcRegistration.PeekAsync` returns what the
provider said about the person and leaves the handle as it is: the page can refuse a
sign-up before the person fills in the form. The page posts the handle to a check, and
later to the confirm:

```csharp
app.MapPost("/account/register-external/check", async (
    HttpContext http, RegisterExternalInput input, SignUpRules rules, CancellationToken ct) =>
{
    OidcRegistrationPreview seen =
        await TasselliOidcRegistration.PeekAsync(http, input.Handle, ct);
    string? refusal = await rules.RefuseAsync(Applicant.Of(seen), ct);
    return Results.Ok(new { refusal }); // the decision, not the identity
}).RequireRateLimiting("sign-up");

app.MapPost("/account/register-external", async (
    HttpContext http, RegisterExternalInput input, SignUpRules rules,
    AccountService accounts, CancellationToken ct) =>
{
    RedeemedOidcRegistration registration =
        await TasselliOidcRegistration.RedeemAsync(http, input.Handle, ct);
    // The same rules again: the answer of the check may be out of date.
    if (await rules.RefuseAsync(Applicant.Of(registration.Identity), ct) is { } refusal)
    {
        return Results.Conflict(new { refusal });
    }
    await accounts.CreateAndLinkAsync(registration.Identity, input, ct);
    await TasselliOidcRegistration.ContinueLoginAsync(http, registration, ct);
    return Results.NoContent();
}).RequireRateLimiting("sign-up");

// The values the rules need, the same for the look and for the redeem.
public sealed record Applicant(
    string ProviderId, string Issuer, string Subject, string? VerifiedEmail)
{
    public static Applicant Of(OidcRegistrationPreview seen) =>
        new(seen.ProviderId, seen.Issuer, seen.Subject,
            seen.EmailVerified ? seen.Email : null);

    public static Applicant Of(OidcExternalIdentity identity) =>
        new(identity.ProviderId, identity.Issuer, identity.Subject,
            identity.EmailVerified ? identity.Email : null);
}
```

The check is a JSON `POST` with `X-Session-CSRF` from the same browser, like the
confirm. The look refuses what the redeem refuses, with the same codes:
`Authentication.InvalidProof` (400) for a handle that is unknown, spent, expired or of
another client or application, and `Authentication.MethodUnavailable` (403) when external
sign-in is off or a runtime provider is no longer active. A request without the session
client or its CSRF token gets 403 `Authentication.ClientRejected` or
`Authentication.CsrfRejected`. An access policy that lets nobody sign in from this address
answers 400 `Authentication.InvalidProof`, and one that cannot be read 503
`Authentication.AccessPolicyUnavailable`. A refused look does not spend the handle
either.

- **A look is advice, and the confirm decides.** Run every rule again after the redeem,
  and keep a unique key on the link (provider, issuer and subject) and on the address.
  A sign-up that the confirm refuses has spent its handle, and starts again at the
  provider.
- **Do not search for an unverified address.** At some providers a person can enter any
  address, so "this address has an account" would tell strangers who your users are. A
  verified address is worth as much as its provider: for one that a customer of yours
  configures, do not reveal accounts outside that customer.
- **The time does not stop.** A look does not extend the handle. `ExpiresAt` is the
  `registrationExpiresAt` the page already has, so it can say when the person has to
  sign in again.
- A look writes nothing and does not call `ILoginProviderLinks`. To learn whether the
  identity was linked meanwhile, look up provider, issuer and subject in your own link
  table.
- `OidcRegistrationPreview` is no `OidcExternalIdentity`, and `ContinueLoginAsync` does
  not accept it. Create the account only from the redeemed registration.
- Tasselli does not limit the looks. Give the route the rate limit of the other sign-up
  routes.

## Provider profiles

- Google uses its fixed authority and code/PKCE S256 flow. Its default scopes are
  openid/email/profile; an
  [explicit scope list and optional profile data](/tasselli-dotnet/0.40.0/en/oidc-scopes-profile) are supported.
- Apple uses its fixed authority, code flow and form_post callback. PKCE is explicitly
  disabled for this profile, rather than inferred from another provider. Only signed
  identity claims are returned; Apple's unsigned first-login profile is ignored.
  A signed `is_private_email` claim is exposed as
  [`IsPrivateEmail`](/tasselli-dotnet/0.40.0/en/oidc-scopes-profile#read-optional-email-claims).
  IOidcClientSecretSource supplies a runtime signed client-secret JWT. The
  AppleClientSecret.Create helper signs ES256 with a server-owned P-256 key, explicit
  team/client/key IDs and a lifetime of one minute to one day; the caller owns key
  loading, protection and rotation. No key is serialized into login state.
- Microsoft defaults to openid/email/profile scopes, like Google. It accepts a
  canonical directory GUID. Its explicit `MicrosoftTenantId` can also be `common` (organizational and personal accounts),
  `organizations` (organizational accounts) or `consumers` (personal accounts).
  These profiles use the official Microsoft issuer and signing-key issuer
  validators, require the signed canonical `tid` to match the exact tenant issuer,
  and retain signature, audience, lifetime, nonce and correlation validation.
  The returned issuer is the actual tenant issuer, never the `common` alias.
  Account admission remains the completion adapter's responsibility. Existing
  explicit-GUID profiles and their namespaces remain unchanged.
  A signed `xms_edov` claim is exposed as
  [`EmailDomainOwnerVerified`](/tasselli-dotnet/0.40.0/en/oidc-scopes-profile#read-optional-email-claims);
  Microsoft emits it only when the app registration enables that optional claim.

All redirect profiles require confidential-client credentials at runtime, fixed HTTPS
PublicOrigin and derived callback paths `/auth/oidc/callback/{providerId}`. Token
validation accepts only signed RS256 ID tokens with a well-formed payload (numeric
`exp`/`iat`/`nbf`, fractional allowed) and, for several audiences, `azp` equal to
the ClientId; Apple's ES256 client secret is a different credential. Native and web client audiences must be configured explicitly.
Microsoft sign-in requests no Graph grant: mailbox OAuth consent remains separate.
A callback body over 32 KiB is refused while it is read, whether or not the request
names its length.

A logout that the provider starts (front-channel or back-channel) is not supported:
the session of the product goes on until it ends or your code revokes it.

## Evidence and limits

A separate Reauthenticate purpose exists. See [dedicated reauthentication](/tasselli-dotnet/0.40.0/en/action-confirmation#oidc-only-users-dedicated-reauthentication)
for issuer capability opt-in, expected linked identity, live session/operation
admission, signed auth_time and one-use primary StepUp integration. Ordinary
Login and Link retain their existing semantics. No provider is opted in by
default and controlled issuer tests do not certify any live provider profile.
`AddTasselliOidc` also registers an
`IReauthenticationProviderCatalog` with the IDs of the providers whose
`SupportsReauthentication` is true. Only the
[authentication state](/tasselli-dotnet/0.40.0/en/identity-http#read-the-authentication-state) reads
it, together with the product's `ILoginProviderLinks` to list the providers a user can reauthenticate with.

Controlled HTTPS issuer fixtures exercise real discovery/JWKS retrieval, signed
token exchange, PKCE, Apple's form POST, invalid signatures/issuer/audience/nonce,
state/correlation/browser binding, expiry, concurrent consumption and product
rejection. Independent package consumers compile the public registration API.
Product stores must separately prove PostgreSQL uniqueness, rollback, current
admission, atomic intent consumption and credential/session races. These fixtures
do not establish live Google, Apple or Microsoft interoperability.

Local verification: 22 OIDC/Apple signing tests; full family acceptance passes
399 SDK-only and 11 PostgreSQL tests, zero-warning Release build, formatting,
info-level analyzers/unused imports/layout, 28 package archives and independent
consumer/tool/documentation checks. CI verifies the published source/tag separately;
consumer adoption and product integration remain explicit operations.

References: [official OIDC integration](https://learn.microsoft.com/en-us/aspnet/core/security/authentication/configure-oidc-web-authentication?view=aspnetcore-10.0),
[Apple authentication](https://developer.apple.com/documentation/signinwithapple/authenticating-users-with-sign-in-with-apple),
[Microsoft OIDC protocol](https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc).

## Native token exchange and authenticated BFFs

Status: supplied. No frontend, provider-console
configuration or physical-device acceptance is implied by these APIs.

Native SDK tokens use a separate entry point. The existing web callback still
rejects incoming ID/access tokens and accepts only its correlated code flow.
Capacitor can also use a system browser, PKCE and verified universal/app links;
SDK token exchange is an additional supported topology, not a reason to embed
Google's login page in a WebView.

Configure native audiences and authorized parties on trusted provider profiles:

```csharp
var apple = new OidcProvider("apple", OidcProviderProfile.Apple,
    "com.example.app.web", new Uri("https://app.example.test"))
{
    PublicPathBase = "/api",
    NativeClients =
    [
        new("ios", ["com.example.app"])
        {
            NonceMode = OidcNonceMode.Sha256Hex,
        },
    ],
};
var google = new OidcProvider("google", OidcProviderProfile.Google,
    webClientId, new Uri("https://app.example.test"))
{
    NativeClients =
    [
        new("ios", [webClientId, iosClientId])
        {
            ValidAuthorizedParties = [iosClientId, webClientId],
            NonceMode = OidcNonceMode.Raw,
        },
    ],
};
services.AddTasselliOidc(apple, google);
```

`NativeClients` defaults to empty. Each profile's `ValidAudiences` is a nonempty,
case-sensitive allowlist. Every audience in the token must be approved; multiple
audiences require `azp`. A nonempty `ValidAuthorizedParties` list always requires
`azp` and must contain it. When that list is empty, `azp` stays optional for a
single audience and, when present, must occur in the audience list.
Use exact client IDs issued to your product, never audiences read from a request
or unvalidated token. The web code-flow audience remains its original `ClientId`.
Microsoft retains its explicitly configured directory issuer. Do not accept
arbitrary tenants or use email equality to join identities across providers.

From a product-owned HTTPS JSON POST after CSRF/native-client admission:

1. Create a trusted `OidcLoginContext` and recover a random per-client pending-login
   binding from the BFF's durable state. `clientBinding` must have at least 256 bits
   of entropy (43 base64url characters), remain bound to the same browser/app login,
   and never be an anonymous UserId or a freely submitted JSON field.
2. Call `BeginNativeAsync(http, provider, "ios", context, clientBinding)`.
   Return the resulting `OidcNativeChallenge` (ID, raw nonce, UTC expiry) through a
   no-store response. Tasselli persists a five-minute intent using the existing
   `IOidcLoginIntentStore`; no new production schema or memory fallback is supplied.
3. Give the SDK the nonce in the configured convention. `Raw` compares the nonce
   directly; `Sha256Hex` compares lowercase hexadecimal SHA-256 of the UTF-8 raw
   nonce. Some SDKs hash automatically: configure the convention actually signed
   into the ID token and avoid double hashing. There is no raw/hash fallback.
4. POST `OidcNativeTokenExchange(ChallengeId, Nonce, IdToken)` through the BFF.
   Recover the same server-owned binding, select the same configured native profile
   and call `CompleteNativeAsync`. Never put the token/nonce in a URL or logs.

The bridge validates HTTPS discovery/JWKS, RS256 signatures, exact issuer, approved
clients/authorized party, lifetime, integer time claims and nonce before atomically
consuming the bound intent. Key rollover uses IdentityModel's cached configuration
and refresh machinery; a refresh-in-progress can require retrying the exchange.
An invalid token or mismatched binding does not consume another attempt. Profile,
audience policy, nonce convention, nonce and client binding are committed into the
intent binding; configuration changes require a new attempt. Concurrent valid
exchanges have one winner. Failed product completion consumes that attempt and
requires a new login, as for web callbacks. Apply bounded start/exchange budgets
and prune expired intents in the product store.

`CompleteNativeAsync` calls the same `IOidcLoginCompletion` and dedicated
reauthentication authority as the web flow. It sets no cookie and performs no
redirect. The product/BFF owns the returned local session or single-use handoff,
with current user/linking admission, MFA, audit and account uniqueness unchanged.
For reauthentication, the provider capability must be explicitly enabled and the
SDK must obtain a fresh signed `auth_time` for the same linked identity. An old
cached SDK token or upstream `amr: mfa` is not local reauthentication/MFA evidence.
Cancellation propagates; other exchange failures are redacted without provider
exceptions or tokens. Product route handlers still map errors to bounded HTTP
responses and enforce stream/body limits (including chunked requests).

### Private API origin, public BFF cookies and callbacks

Two supported arrangements are explicit:

- A conventional trusted reverse proxy can use ASP.NET forwarded-header middleware
  with fixed known proxies/networks before authentication, restoring the public
  HTTPS host and path base. Never trust arbitrary forwarded headers globally.
- A BFF-only pipeline can install `UseTasselliOidcBff` before authentication:

```csharp
app.UseTasselliOidcBff(
    new OidcBffOptions(new Uri("https://app.example.test"), "/api"),
    authenticateProxy: (http, cancellationToken) =>
        proxyCredentials.VerifyAsync(http, cancellationToken));
app.UseAuthentication();
```

The mandatory delegate verifies server-to-server provenance, for example mTLS or
an authenticated BFF service credential. Origin/Host/X-Forwarded-* or a browser
cookie do not authenticate a proxy. The middleware denies all downstream requests
on that pipeline until the check succeeds, then applies only its fixed configured
public origin/prefix. It ignores caller-provided forwarded-host values. Protect
this transport on a private network/TLS connection; browser callers never receive
the proxy credential. If only selected routes use the BFF, install this middleware
on their branch, including start, exchange and callback paths.

The BFF strips `/api` before forwarding and relays the original Origin header,
query/form body and individual Set-Cookie headers. The provider's `PublicPathBase`
must match the BFF options. Its public callback becomes
`https://app.example.test/api/auth/oidc/callback/apple`, while the API handler still
matches `/auth/oidc/callback/apple`. Configure that exact public callback with the
provider. Correlation/nonce and intent cookies are Secure/HttpOnly, root-path,
host-only cookies; through the BFF they belong to `app.example.test`, not the API
origin. Do not follow provider redirects server-side or flatten Set-Cookie headers.
Do not change Apple's cross-site form-post SameSite behavior. A missing or mismatched
correlation cookie still fails before product completion. For the fixed providers the
correlation and nonce cookies have the names of ASP.NET Core; see
[the cookies a BFF forwards](/tasselli-dotnet/0.40.0/en/bff-authentication#forward-the-tasselli-cookies-and-headers).

The product's completion port records a client-bound local result; the BFF can
redeem that result using its original pending ContextId and set its own session
cookies. Do not expose raw provider tokens/principals through a redirect or treat
an unbound ContextId as a completion credential. Shared Data Protection keys and
atomic durable intents remain necessary across API instances.

Protocol references: [native OAuth topology](https://www.rfc-editor.org/rfc/rfc8252),
[Google backend ID-token validation](https://developers.google.com/identity/sign-in/web/backend-auth),
[Apple server authentication](https://developer.apple.com/documentation/signinwithapple/authenticating-users-with-sign-in-with-apple).

## Keep and revoke provider tokens

Status: supplied. Everything here is opt-in: a
provider with the default `TokenRetention.None` discards provider tokens exactly as
before, and a host that registers no sink sees no change in behavior, logs or wire output.
The design is [RFC 0009](https://github.com/fabricatorsltd/tasselli-dotnet/blob/main/docs/rfcs/0009-provider-tokens.md).

Some products must act on the provider's grant after the sign-in: delete an Apple
account (App Store Review Guideline 5.1.1(v) requires revoking the person's Sign in
with Apple tokens), end the grant when a person unlinks Google, or call a provider API
later. Tasselli hands the tokens of a completed login or link to a sink you write, and
offers one call, `IProviderTokenRevocation`, that revokes a token at any provider it
signs in with. By default Tasselli does not store the tokens: you keep them in your own
store and call the revocation from your own erasure and unlink code (see
[the Apple account deletion walkthrough](/tasselli-dotnet/0.40.0/en/mobile-authentication#delete-an-account-that-signed-in-with-apple)).
A second opt-in, [the grant store](/tasselli-dotnet/0.40.0/en/oidc-login#let-tasselli-keep-and-revoke-the-grants), keeps only
the revocation material, encrypted, binds it to the local subject and revokes it on
erasure and unlink for you.

### Choose what to keep

`OidcProvider.TokenRetention` and `ExternalProviderDriver.TokenRetention` take one of:

| Value | The sink receives |
| --- | --- |
| `None` (default) | Nothing. No sink is resolved. |
| `Revocation` | The refresh token, or the access token when the provider issued no refresh token and the response had no `expires_in`. A short-lived access token is dropped, because it is no revocation material once it expires, and counted `no-token`. |
| `ApiAccess` | Both tokens, the access token's expiry and the granted scopes (the requested scopes when the response lists none). |

```csharp
services.AddTasselliOidc(
    new OidcProvider("apple", OidcProviderProfile.Apple,
        "com.example.web", new Uri("https://app.example.test"))
    {
        TokenRetention = ProviderTokenRetention.Revocation,
    },
    new OidcProvider("google", OidcProviderProfile.Google,
        googleWebClientId, new Uri("https://app.example.test"))
    {
        TokenRetention = ProviderTokenRetention.Revocation,
    });
services.AddScoped<IProviderTokenSink, MyTokenSink>();
services.AddSingleton<IOidcClientSecretSource, AppleSecrets>();
```

A value outside the bounds (a token of 1 to 16,384 characters without control
characters, at most 64 scopes of the usual scope grammar) is dropped on its own and
counted `invalid`; the other members are still delivered. Retention is a property of the
provider or driver and never of the product-supplied runtime definition. A provider with
retention other than `None` needs at least one registered `IProviderTokenSink`: the host
fails at start otherwise.

### Receive the tokens in a sink

```csharp
public interface IProviderTokenSink
{
    Task AcceptAsync(ProviderTokens tokens, CancellationToken cancellationToken);
}
```

Every registered sink is called in registration order, each with its own exception
handling, once per completed login or link, in the request:

| Flow | Purpose | The sinks run |
| --- | --- | --- |
| Redirect, fixed or runtime provider | Login, Link | After `IOidcLoginCompletion.CompleteAsync` or `IExternalLoginCompletion.CompleteAsync` returned, before the redirect |
| Native (see [the native guide](/tasselli-dotnet/0.40.0/en/mobile-authentication#keep-provider-tokens-from-a-native-login)) | Login, Link | After the completion returned and the code, if any, was redeemed |
| Any | Reauthenticate | Never |
| Any | The completion threw | Never; the tokens are dropped |

"Completed" means your completion accepted the identity, not that a session exists:
with Tasselli identity the session is issued later by the finish route, possibly after a
second factor, and an unlinked identity first goes through registration. A response with
nothing to deliver calls no sink. An exception in a sink is counted `sink-failed` and
never fails the login. Each sink gets a cancellation token with a 10 second budget of
its own, not the request's: a client that disconnects after the completion returned
does not stop the delivery. A slow sink delays the redirect or the native answer, so
write and return.

`ProviderTokens` has these members:

| Member | Meaning |
| --- | --- |
| `Account` | `ProviderAccountKey(ProviderId, Issuer, Subject)`, the same triple `ILoginProviderLinks` keys links by. A runtime provider also carries `ExternalAccount`. |
| `OAuthClientId` | The exact OAuth client the tokens were issued to: the provider's `ClientId` for a redirect login, the native client's `CodeRedemptionClientId` for a redeemed code. Tasselli sets it from configuration, never from a request or a token. Store it unchanged: revocation is only as correct as this value. |
| `Purpose`, `ContextId`, `Origin` | `Login` or `Link`, your `OidcLoginContext.ContextId`, and `Redirect` or `NativeCode`. |
| `ReceivedAt` | UTC instant of the capture. |
| `Subject` | The local `AuthenticationSubject` the completion resolved, when it named it (below); otherwise `null`. It is not a signed-in session: the subject may still need a second factor, and the finish route may still refuse it, for example as blocked. |
| `RevealRefreshToken()`, `RevealAccessToken()` | The tokens, per the retention. They are methods, not properties, so a serializer or a log that destructures the object never reads them. |
| `AccessTokenExpiresAt`, `Scopes` | `ApiAccess` only. `AccessTokenExpiresAt` is `null` when the response had no `expires_in`, or one that is not a whole number of seconds up to ten years, which is also counted `invalid`. A `null` expiry is unknown, not "does not expire". |

`ToString` is redacted and no property holds a token. Tasselli never puts
a provider token into `AuthenticationProperties`, the ticket, a cookie, a log line, an
activity tag or an audit row, and no Tasselli route returns one. Store them encrypted,
never log them and never return them to a client.

Name the subject so the sink can tell whose tokens these are. `ProviderTokenSubject` is
a scoped service, one per request. Tasselli identity sets it on its linked login path.
Tasselli identity completes Login only, so a product completion that links an account
(`OidcLoginPurpose.Link`), and every native completion, which is product-owned, must set
it:

```csharp
public sealed class ProductLoginCompletion(
    ProviderTokenSubject tokenSubject /* ... your services */) : IOidcLoginCompletion
{
    public async Task CompleteAsync(
        ValidatedOidcLogin login, CancellationToken cancellationToken)
    {
        AuthenticationSubject subject = await LinkOrSignInAsync(login, cancellationToken);
        tokenSubject.Set(subject);
    }
}
```

`Set` accepts the same value twice and throws `InvalidOperationException` for a
different one; from then on `ProviderTokens.Subject` is `null` for that request, so
neither subject owns the tokens. When Tasselli identity resolves a subject other than
the one your code named earlier in the request, it logs a warning and the login goes on
with no subject for the tokens. With the grant store and no earlier row for the account,
the tokens are then stored unbound and the pruner revokes them after `UnboundLifetime`;
for Google that ends the user's whole authorization of that client. Without a call, `ProviderTokens.Subject` is `null`:
correlate by `ContextId` or key the row by the account key until the registration
finishes.

### Keep an existing refresh token

A new login for an account you already hold tokens for does not always bring a refresh
token. A `Revocation` sink is only called when there is something to keep, so a missing
refresh token never reaches it. An `ApiAccess` sink can receive an access token with
no refresh token: when `RevealRefreshToken()` is `null` and you already hold one for the same
account and `OAuthClientId`, keep it. Do not revoke the token a new login replaces:
Google revokes the whole authorization of that user and client on any revocation, and
Apple's revocation was observed to end more than one grant (see below), so revoking
the old token could end the new one.

### Offline access and returning Google users

Apple returns a refresh token at every code exchange. Microsoft returns one when the
provider's `Scopes` include `offline_access`, but it cannot be revoked (see below).
Google returns a refresh token only with `access_type=offline`, and only when the person
grants consent. A Google provider with retention other than `None` adds
`access_type=offline` to its sign-in request, except on a reauthentication request, which
never captures. A returning Google user who consented before gets no refresh token at the
next code exchange, so enabling retention on an existing Google provider captures
nothing for people who already signed in. A native Google code follows the same rule; see
[redeem a Google server auth code](/tasselli-dotnet/0.40.0/en/mobile-authentication#redeem-a-google-server-auth-code).

`OidcProvider.ForceRefreshToken` (Google only, default `false`) adds `prompt=consent`, so
Google shows its consent screen at every login and issues a refresh token again. That is
a visible cost for every person, so it stays opt-in. People who consented earlier
otherwise get a refresh token only when they consent again, for example after they revoke
the application's access. When the begin also asks for the
[account chooser](/tasselli-dotnet/0.40.0/en/oidc-login#let-the-person-choose-the-account), as a link does, the
request carries `prompt=select_account consent`.

### Revoke a provider token

`IProviderTokenRevocation` is registered by `AddTasselliOidc` and
`AddTasselliExternalProviders` and serves fixed and runtime providers alike. It is
scoped, so a background service creates a scope first.

```csharp
ProviderTokenRevocationResult result = await revocation.RevokeAsync(
    new ProviderTokenRevocationRequest(
        account, oauthClientId, refreshToken, ProviderTokenType.RefreshToken),
    cancellationToken);
```

The call never throws for a provider answer, a network failure or a missing secret: each
is an outcome. It throws `ArgumentException` for a null or out-of-bounds request and
`OperationCanceledException` for cancellation. There is no retry inside the call and it
has the HTTP client's 15 second timeout and 1 MiB body bound; retries belong to the caller.

| Outcome | Meaning | Do this |
| --- | --- | --- |
| `Revoked` | The provider accepted the request (any 2xx). | Delete the token. |
| `AlreadyInvalid` | The provider answered 400 `invalid_token`: expired, revoked or unknown. | Delete the token. |
| `Unsupported` | The provider cannot revoke by design, or the token's client can no longer authenticate: Microsoft; a client id that left the configuration of a fixed provider that authenticates the revocation (neither `ClientId` nor a `CodeRedemptionClientId`, for Apple or an adapter); a runtime driver with no revocation endpoint and no adapter; a runtime definition whose `ClientId` changed, when the revocation authenticates the client (not for `RevocationAuthentication = None`). Google takes the token alone, so any client id still revokes. | Delete the token, but do not tell the person it was revoked. |
| `Rejected` | The provider refused the request: 400 or 401 with another OAuth error (`ProviderError` holds the code), or another 4xx such as 403 or 404 (no code). `invalid_grant` is `Rejected`, because RFC 6749 also uses it for a grant issued to another client. | Keep the token and look at `ProviderError`. |
| `Unavailable` | A network failure, timeout, 429, 503 or other 5xx (`RetryAfter` is set from `Retry-After` on 429 and 503, at most one day), a refused redirect, a secret that could not be read, a fixed provider this host does not configure, a runtime definition or driver that could not be resolved, an account key whose `ProviderId` is not its `ExternalAccount.LinkProviderId` or whose `Issuer` is not the definition's (nothing is sent), or an adapter that threw. | Keep the token and retry later. |

A client id that leaves the configuration is final for its tokens: revoke them before
you remove a native client's `CodeRedemptionClientId` or change a runtime definition's
`ClientId`. With the grant store, each of their rows is deleted as abandoned the next time
it is revoked, without the retries an `Unavailable` answer gets.

`Revoked` means that the provider accepted the request. For Apple that is not proof that
a grant ended, as the next section shows.

**Apple.** `https://appleid.apple.com/auth/revoke` is a pinned constant and takes the
token, a `token_type_hint` and the client authentication with the client id of the
request and its secret. As observed against Apple's production service on 2026-12-17, it
answers 200 with an empty body for an unknown token, for an already revoked token and for
a live token sent with a wrong client id that exists in the same developer team, and in
that last case the token stays live. A client id that does not exist answers 400
`invalid_client`, which is `Rejected`. So `AlreadyInvalid` never occurs for Apple, and the
request is only as correct as the client id it carries: send the `OAuthClientId` you stored
from `ProviderTokens` unchanged. Revoking the access token or the refresh token of a
grant ends both. Revocation ends the authorization of every client grouped under the same
primary App ID, in both directions: revoking the web (services id) grant removed the
application from the person's list of apps using Sign in with Apple, and revoking one native
(bundle id) refresh token ended the other native grants and the web grant of the same
person (recorded 2026-12-17). Revoke each client's token you hold anyway: a second call
costs one request and Apple answers 200 for a token that is already revoked.

**Google.** `https://oauth2.googleapis.com/revoke` is a pinned constant and takes the token
alone: Tasselli sends neither a hint nor client authentication. As observed on 2026-12-17
with a Google Workspace account and the web client, it answers 200 for a live token and
400 `invalid_token` for a revoked or unknown one, which is `AlreadyInvalid`. Revoking
either token ends the whole authorization of that user for that client, including the
tokens of earlier code exchanges, and the next sign-in shows the first consent screen
again. An expired access token was not tried.

**Microsoft.** Entra ID has no per-grant revocation, so a fixed Microsoft provider answers
`Unsupported`. Microsoft Graph `revokeSignInSessions` signs a user out of every
application and is not what this call does. Retention `Revocation` on a Microsoft
provider is refused at start unless `AllowUnrevocableRetention` is set on it, because
nothing it keeps could be revoked; `ApiAccess` is allowed.

### Client secrets per OAuth client id

A native client's OAuth client id can differ from the web client's: an Apple bundle id
against an Apple services id. `IOidcClientSecretSource` has a second member for the
bundle id:

```csharp
Task<string> GetAsync(
    string providerId, string oauthClientId, CancellationToken cancellationToken);
```

Tasselli calls the existing member when the client id equals the provider's `ClientId`
and the new one for any other. Google native codes are redeemed with the web client id,
so they use the existing member. The default implementation throws
`NotSupportedException`, so a source never answers with the web client's secret for
another client; the throw is counted `secret-unavailable` for a capture and answers
`Unavailable` for a revocation. Existing implementations compile and behave as before.
`ConfigurationOidcClientSecretSource` reads the new member from
`OidcClientSecretOptions.ClientSecretsByClient`, provider id then client id then secret,
under the same secret rules. Apple secrets are short-lived JWTs, so Apple hosts implement
the source with `AppleClientSecret.Create`, once per client id:

```csharp
public sealed class AppleSecrets(AppleSigningKey key, TimeProvider clock)
    : IOidcClientSecretSource
{
    public Task<string> GetAsync(string providerId, CancellationToken ct) =>
        Task.FromResult(Create("com.example.web"));

    public Task<string> GetAsync(
        string providerId, string oauthClientId, CancellationToken ct) =>
        oauthClientId == "com.example.app"
            ? Task.FromResult(Create(oauthClientId))
            : throw new InvalidOperationException("Unknown OAuth client.");

    private string Create(string clientId) =>
        AppleClientSecret.Create(
            key.TeamId, clientId, key.KeyId, key.Key,
            clock.GetUtcNow(), TimeSpan.FromMinutes(10));
}
```

### Runtime drivers and keyed adapters

A runtime provider keeps tokens when its trusted driver says so. The new
`ExternalProviderDriver` members are:

| Member | Default | Meaning |
| --- | --- | --- |
| `TokenRetention` | `None` | As for fixed providers. The definition never sets it. |
| `RevocationEndpoints` | empty | The exact endpoints the built-in RFC 7009 strategy may call; at most 32, each inside a listed `RevocationOrigins` entry. |
| `RevocationOrigins` | empty | HTTPS origins with no path; at most 32. A driver that lists only origins needs a keyed adapter. |
| `RevocationAuthentication` | `ClientSecretPost` | `ClientSecretPost`, `ClientSecretBasic` or `None` (token alone). `None` is refused for the driver's token endpoint `ClientAuthentication`. |
| `AllowUnrevocableRetention` | `false` | Starts a driver that keeps tokens and cannot revoke them, with a warning at start. |

An OAuth 2 definition can carry `RevocationEndpoint`, which must equal a driver entry. For
an OIDC driver the discovered `revocation_endpoint` is used only when it equals an entry of
`RevocationEndpoints`; any other value answers `Unavailable`, is counted and logged, and
never fails a login. Revocation resolves the current definition through
`IExternalProviderSource` and proceeds only when its driver, client namespace and
`ClientId` still match the request's account and client id. It then reads the secret of
the current binding from `IExternalProviderSecretSource`. A rotated secret of the same
client still revokes, and a disabled definition still revokes, so disabling a provider does
not stop clean-up; a source that returns `null` for disabled providers therefore gives
`Unavailable`.

A provider with its own revocation API registers an `IProviderTokenRevocationAdapter`,
keyed by the fixed provider id or the runtime driver id. An adapter takes precedence over
the built-in strategy:

```csharp
public interface IProviderTokenRevocationAdapter
{
    Task<ProviderTokenRevocationResult> RevokeAsync(
        ProviderTokenRevocationContext context, CancellationToken cancellationToken);
}
```

The context carries the `Request`, the runtime `Definition` (`null` for a fixed provider),
`ClientSecretAsync` for the secret of the request's client, and `Client`, an `HttpClient`
pinned to the driver's `RevocationOrigins` and to its `RevocationEndpoints` when it lists
any. `Client` throws `InvalidOperationException` for a fixed provider and for a driver
with no revocation origin: the adapter owns its destination then. An exception from an
adapter, or an undefined outcome, is `Unavailable`. The context is server-only: never put
it in client JSON or logs. Tasselli ships no adapters; the
[runtime provider guide](/tasselli-dotnet/0.40.0/en/runtime-external-login#revoke-provider-tokens-with-a-keyed-adapter)
shows one for GitHub.

### Let Tasselli keep and revoke the grants

The grant store is the second opt-in of RFC 0009: instead of writing a sink and an
erasure participant, register one call. It keeps the revocation material of each
external account, binds it to the local subject, revokes it when the subject is erased or
unlinks the provider, and retries a failed revocation. Nothing changes for a host that
does not call it.

```csharp
builder.Services.AddTasselliProviderGrantStore<AppDbContext>(options =>
{
    // options.UnboundLifetime = TimeSpan.FromHours(1);   // 5 minutes to 1 day
    // options.DeleteUnrevokedOnErasure = false;
    // options.MaximumUnlinkAttempts = 12;                // 1 to 100
});
```

The call is generic in the context that holds your identity tables, as the other
Entity Framework registrations are. Apply `ProviderGrantConfiguration` (an optional
schema, the table `provider_grants`) to that context and generate your migration:
Tasselli ships none. Start fails without `AddTasselliIdentity` and a valid
`StrongAuthenticationOptions.Authority`, an `ISecretProtector`, an
`IAuthenticationStateProtector`, an `IProviderTokenRevocation` (registered by
`AddTasselliOidc` and `AddTasselliExternalProviders`), an `IDbContextFactory` of the
context, a context that maps `provider_grants` and the authentication audit, or with
options outside their bounds. When Tasselli identity signs in with an external provider,
start also fails unless `UnboundLifetime` is at least five minutes longer than
`TasselliIdentityOptions.OidcRegistrationLifetime`, so the grant of a person who is still
registering is not revoked before the registration can bind it. The store is itself an `IProviderTokenSink`, so it also
satisfies the start check of a provider with retention, and it composes with a sink of
your own: both are called, in registration order.

| What | How |
| --- | --- |
| Rows | One row per authority, provider account and OAuth client id. One Apple account that signed in on the web (services id) and in the app (bundle id) has two grants at Apple and two rows; a login replaces only its own client's row. |
| What is kept | The refresh token, or an access token that has no expiry. Never a token that expires, and never an access token over a stored refresh token: a returning Google user's code exchange carries none. The token, issuer, provider subject and runtime account namespace are protected with `ISecretProtector` under the scope of the authority and the provider id; the table holds no provider subject in clear and no email or name. The account is looked up by an HMAC-SHA256 of the provider id, issuer and subject under a random key that the first node makes and keeps in a row of the same table, wrapped with `ISecretProtector`, so a database reader cannot recompute it from a public id such as a GitHub user id. Each process wraps that row again with the current Data Protection key on its first read, so key rotation does not strand it. A Data Protection key must reach every node before it becomes active, as it does with the default key ring settings: a row wrapped with a key other nodes do not have yet makes the account lookup unreadable for the whole fleet, not for one grant. A node that cannot read it revokes and deletes nothing: its pruner waits and an erasure keeps the rows and asks for a rerun. Never delete that row, since the existing rows can no longer be found or checked without it. A missing row while grants are left counts as one that cannot be read: no node makes a new key, a login stores nothing, `BindAsync` and `ReplaceAsync` throw `InvalidOperationException`, and the rows wait until the row is restored from a backup. |
| Replacement | A new login for the same account and client replaces that row's material. The replaced token is never revoked, because Google ends the whole grant on any revocation and Apple's revocation ends the user's authorization of the client, so revoking the old token could end the new grant. The drivers of runtime providers follow the same rule, because Tasselli cannot know whether another provider ends one token or the whole grant: a replaced token lives until it expires at the provider. A login that names no subject keeps an existing binding, and a row queued for revocation by an unlink goes back to active. |
| Hosts that refresh tokens | Call `IProviderGrantStore.ReplaceAsync(account, oauthClientId, token, type, ct)` after a refresh, or the store may revoke a token the provider already rotated away. A row that does not exist is left alone. A write that conflicts with another write to the row reads it again; after five conflicts in a row the call throws `DbUpdateConcurrencyException`, so retry it. |

**Binding.** A row is bound to the local subject when `ProviderTokens.Subject` is set at
write time: the linked Tasselli identity path sets it, and a product completion that
logs in or links calls `ProviderTokenSubject.Set`. The registration that follows an
unlinked Tasselli identity login binds the rows it left (`ContinueLoginAsync` calls
`IProviderGrantStore.BindAsync`), and a product that finishes a registration outside
Tasselli identity calls `BindAsync(account, subject, ct)` itself. Every active row of the
account is bound, also one still bound to an earlier owner: the registration made the
provider account the new subject's, so a binding left by an erasure that could not revoke,
or by a link removed outside the unlink route, passes to it. A row queued for revocation
stays queued.

- A Login row that stays unbound for `UnboundLifetime` is revoked and deleted by the
  pruner: the person never finished, and an unowned grant is what the store exists to
  avoid.
- A **Link** that names no subject is not stored: counted on
  `tasselli.provider_grants.unbound_link` and logged once per provider and hour. A
  product Link completion must call `ProviderTokenSubject.Set`; a missing call shows at
  the first link in testing.

**Erasure.** The store registers a subject erasure participant named
`tasselli.provider-grants`, store `provider_grants`, at the Product stage. It revokes
every row bound to the subject, every client of every account:

| Provider answer | Row | Audit code |
| --- | --- | --- |
| `Revoked`, `AlreadyInvalid` | Deleted | `Authentication.ProviderGrantRevoked` |
| `Unsupported` (Microsoft, a driver without revocation, a client that was removed from configuration) | Deleted, since nothing was revoked | `Authentication.ProviderGrantAbandoned` and the signal below |
| `Rejected`, `Unavailable` | Kept | `Authentication.ProviderGrantRevocationFailed` |
| A row whose own payload cannot be read (the Data Protection key that protected it is gone, or the row was altered) while the account hash key can | Deleted, since the subject is going away; reported as `Deleted` only | `Authentication.ProviderGrantAbandoned` and the signal below |
| Every row of the subject, while the account hash key cannot be read or its row is missing | Kept, also with `DeleteUnrevokedOnErasure`; the run reports `Partial` with `RerunAfter` of six hours | None |

A run that kept rows reports `Partial` with `Pending` set to the rows kept and
`RerunAfter` set to the longest `RetryAfter` a provider sent, at least five minutes. The
participant does not throw for a provider failure, so `StopProductsAfterFailure` does not
hold back later product participants for an outage that concerns only this store. The run
is `Incomplete`: run it again with the same `ErasureId` after the delay. A host that
prefers a complete run over a provider outage sets `DeleteUnrevokedOnErasure`: the rows
a provider answered `Rejected` or `Unavailable` for are then deleted, audited as
abandoned, signalled and counted as deleted. It does not reach the rows kept while the
account hash key cannot be read: their payloads may still be revocable by a node that can
read it, so they wait for the rerun. Erasing an
Apple account, like unlinking Apple on one surface, ends the app's Sign in with Apple
consent on every client grouped under the same primary App ID.

**Unlink.** After `DELETE /auth/identity/login-providers/{providerId}` committed and its
event was emitted, the route queues the revocation of the subject's rows of that provider
(`IProviderGrantStore.QueueRevocationAsync(subject, providerId, ct)`) and wakes the pruner.
The route makes no outbound call, and its answer never changes: a failure to queue is
logged. `SecurityEvent.ProviderId` carries the unlinked provider id on
`LoginProviderUnlinked`, so a product that keeps its own tokens can revoke from an
observer.

**The pruner.** `AddTasselliIdentity` registers the hosted service; it does nothing until
the store is registered. One loop per node takes up to 100 due rows per pass, every five
minutes or when a revocation was queued, and again at once while a pass finds more. Each
pass creates a dependency injection scope, so a scoped secret source, runtime provider
source or revocation adapter resolves as in a request. A node claims a row with a
conditional update of its due time (a lease of 15 minutes) before calling the provider, so
two nodes do not revoke one row in one pass. A failed attempt is retried after one minute
doubling to six hours, or after the provider's `RetryAfter` when that is longer, up to
`MaximumUnlinkAttempts`; the last failure deletes the row as abandoned. A row it cannot
read is never deleted: it is signalled, kept and tried again after six hours, so a node
with a wrong key ring cannot destroy what another node can still read. Its error line is
written once per provider and hour, and the line for an account hash key the node cannot
read once an hour, so a lost key ring does not repeat them on every pass; the signal is
still raised for each row. A login whose tokens cannot be stored for the same reason logs
a warning with the provider id, once an hour, and the capture counts it `sink-failed`. A
login that
arrives while the pruner is revoking the same row keeps the row with its new token, but the
revocation already sent can end the grant at the provider (Google ends the whole grant), so
the stored token may already be dead: its later revocation answers `AlreadyInvalid` and
deletes the row.

**Audit, signal and counters.** Every write and delete is a code-only
`authentication_audit` row, chained like the others, with the subject when the row is
bound: `Authentication.ProviderGrantStored`, `Authentication.ProviderGrantRevoked`,
`Authentication.ProviderGrantRevocationFailed` (each failed attempt of an erasure or
unlink revocation) and `Authentication.ProviderGrantAbandoned`. A binding that passes a
row to a subject, by `BindAsync` or by a login that names another subject, writes
`Authentication.ProviderGrantStored` keyed to the new subject; when the row belonged to
an earlier subject, the store also logs that it moved, with the provider id only. A row deleted without a
revocation also raises
[the signal](/tasselli-dotnet/0.40.0/en/intrusion-detection#provider-token-signals)
`tasselli.provider-token.abandoned`. The counters
`tasselli.provider_grants.pending` and `tasselli.provider_grants.unbound_link` are in
[the observability guide](/tasselli-dotnet/0.40.0/en/observability#provider-token-counters).

### Start checks

Registration fails with `ArgumentException` when:

- `ForceRefreshToken` is set on a provider that is not Google, or whose retention is `None`;
- a fixed Microsoft provider has retention `Revocation` and `AllowUnrevocableRetention` is
  not set;
- a native client's `CodeRedemptionClientId` is set on a provider with retention `None`
  or on a Microsoft provider, differs from `ClientId` on a Google provider, or is not one
  of its `ValidAudiences`;
- a driver lists an invalid revocation endpoint or origin, or sets `None` as its token
  endpoint `ClientAuthentication`.

The host fails at start when a provider or driver has retention and no `IProviderTokenSink`
is registered, when a driver lists `RevocationOrigins` but no `RevocationEndpoints` and no
keyed adapter is registered for it, and when a driver has retention but neither
`RevocationEndpoints` nor a keyed adapter and `AllowUnrevocableRetention` is not set.
It also fails when a fixed provider id equals a runtime driver id and either has
retention or a keyed adapter is registered for that id: the two would share the adapter,
which would receive the other's tokens and client secret. These checks are added only
when some provider or driver uses the feature, or, for the last one, when an id is both.

### Signals, counters and logs

Three signals and four counters describe the feature. See
[provider token signals](/tasselli-dotnet/0.40.0/en/intrusion-detection#provider-token-signals) and
[provider token counters](/tasselli-dotnet/0.40.0/en/observability#provider-token-counters). Logs name the
provider id and an outcome code; no exception text from IdentityModel or `HttpClient`, no
token and no provider error description is logged.
