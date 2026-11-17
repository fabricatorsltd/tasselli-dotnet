# External login with product-owned admission

Status: supplied in Foundation 0.9.0. The older 0.8.0 packages do not contain this
adapter. No real provider applications or callbacks are configured.

## Ownership

`Fabricators.Authentication.OpenIdConnect` uses the official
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

## Register the bridge

```csharp
services.AddFoundationOidc(new OidcProvider(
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
PublicOrigin exactly. Path-base hosting is not supported by this increment.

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

## Durable consumption and local completion

CreateAsync persists a fresh intent with its provider, browser-binding hash,
trusted product context and a five-minute lifetime. TryConsumeAsync atomically
checks all of those fields, creation/expiry and unused state across instances.
Mismatches must not consume another intent. Prune expired data using host policy.
The bridge independently checks the returned intent before product completion.

Consumption happens before product effects. CompleteAsync rechecks current product
authority and records linking/login, audit and the next local handoff/MFA step in
its own transaction, idempotent by intent ID. A failed completion consumes this
attempt; restart login with a new intent. Never fall through to signing the provider
principal into a product cookie. No application session scheme is installed here.

VerifiedAt is the local validation time. ProviderAuthenticatedAt is the signed
auth_time when supplied; its absence does not prove recent reauthentication.
An upstream amr/acr claim does not satisfy local MFA. Product mapping to Foundation
primary-login proofs must preserve these distinctions and enforce the chosen policy.
The adapter does not solve cross-store example product credential/session transactions.

Browser/PWA clients can use the local completion flow directly. Capacitor clients
need a system-browser launch and a product-owned, single-use native handoff bound
to the original registered app/client. Do not return provider tokens through a
custom URL scheme or treat an embedded WebView as a trusted authentication origin.
Native handoff/client UX and physical-device acceptance remain product work.

## Provider profiles

- Google uses its fixed authority and code/PKCE S256 flow, with openid/email only.
- Apple uses its fixed authority, code flow and form_post callback. PKCE is explicitly
  disabled for this profile, rather than inferred from another provider. Only signed
  identity claims are returned; Apple's unsigned first-login profile is ignored.
  IOidcClientSecretSource supplies a runtime signed client-secret JWT. The
  AppleClientSecret.Create helper signs ES256 with a server-owned P-256 key, explicit
  team/client/key IDs and a lifetime of one minute to one day; the caller owns key
  loading, protection and rotation. No key is serialized into login state.
- Microsoft requires a specific canonical directory GUID. Register approved
  directories separately; use OidcProvider.MicrosoftConsumerTenant for personal
  accounts. Each configuration has its own provider/client namespace. The generic
  common/organizations aliases and arbitrary tenant discovery are intentionally
  unsupported until a separate maintained multitenant issuer policy is implemented.

All profiles require confidential-client credentials at runtime, fixed HTTPS
PublicOrigin and derived callback paths `/auth/oidc/callback/{providerId}`. Token
validation accepts RS256 ID tokens; Apple's ES256 client secret is a different
credential. Native and web client audiences must be configured explicitly.
Microsoft sign-in requests no Graph grant: mailbox OAuth consent remains separate.

## Evidence and limits

Version **0.15.0** adds a separate Reauthenticate purpose; it is
not in published 0.14.0. See [dedicated reauthentication](/dotnet-foundation/0.18.0/en/action-confirmation#oidc-only-users-dedicated-reauthentication)
for issuer capability opt-in, expected linked identity, live session/operation
admission, signed auth_time and one-use primary StepUp integration. Ordinary
Login and Link retain their existing semantics. No provider is opted in by
default and controlled issuer tests do not certify any live provider profile.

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
