# Integrate OIDC behind a BFF

Connect a browser or Capacitor client through a BFF while keeping the provider
validation, account resolution and local session boundaries explicit. The exact
API contract is in [external login](/tasselli-dotnet/0.41.0/en/oidc-login).

A signed session assertion never authorizes an API call. Tasselli
can give a stateless BFF a signed statement of who the session belongs to, but
every API request is still authenticated by the opaque access token and the
session row and authorized by the product inside the API; see
[verify the session assertion in the BFF](/tasselli-dotnet/0.41.0/en/bff-authentication#verify-the-session-assertion-in-the-bff).

## Establish the topology first

For example, the browser reaches `https://app.example.test` and the BFF proxies
`/api/*` to a private API. Configure that public origin and `/api` prefix on both
`OidcProvider` and `OidcBffOptions`. The private handler still matches
`/auth/oidc/callback/{providerId}` after the BFF strips `/api`.

Register the exact public URL with the provider:
`https://app.example.test/api/auth/oidc/callback/google`. The Microsoft and Apple
profiles use their own final provider ID. Register Google's/Apple's client IDs and
Microsoft's tenant mode deliberately; Tasselli does not configure consoles.
Tasselli supports the explicit `common`, `organizations` and `consumers`
Microsoft profiles with maintained multi-tenant issuer/key validation.

## Authenticate the BFF-to-API transport

Install `UseTasselliOidcBff` before authentication on the protected proxy branch.
Its mandatory delegate verifies actual server-to-server provenance, such as mTLS
or a checked service credential. It then applies only the fixed public origin and
prefix. A browser cookie, Origin or X-Forwarded-Host does not authenticate a proxy.

The delegate is a required application integration point. Do not copy a
`return true` implementation into a host. With conventional ASP.NET forwarding,
configure exact trusted proxies/networks instead of accepting all forwarded hosts.
See [request security](/tasselli-dotnet/0.41.0/en/request-security) for the rest of the private transport.

## Serve several public frontends

Add the explicitly admitted HTTPS origins to
`AdditionalPublicOrigins` on both `OidcProvider` and `OidcBffOptions` (or the
options passed to `AddTasselliExternalProviders`). They share `PublicPathBase`;
register the exact derived callback for each origin in the provider console.
Keep provider IDs and client namespaces stable when adding a frontend.

The four-argument `UseTasselliOidcBff` overload authenticates the proxy first,
then calls the product's origin resolver. Map a verified BFF credential or mTLS
identity to its configured public origin. The selected origin must belong to the
allowlist; a forwarded host, browser Origin or shared unverified site label alone
cannot select it. The original overload continues to select the primary origin.

Each flow stores the selected origin in protected protocol state. Redirect and
code exchange use that origin's callback. A callback on another allowed frontend
fails before token exchange, even if somebody copies the original state/cookies.
This applies to the fixed OIDC profiles and the runtime OIDC/OAuth bridges.

All start and callback responses must preserve individual `Set-Cookie` headers:
not only local access/refresh cookies, but also Tasselli intent, correlation
and nonce cookies, including deletions. Forward their cookies back only through
the matching public frontend. Retain Secure, HttpOnly, SameSite and host-only
semantics; never combine several Set-Cookie headers into a comma-separated value.
An interceptor forwarding only `__access` and `__refresh` is insufficient. Test
two independent frontend cookie jars and Apple's cross-site form POST before
switching traffic; Tasselli cannot configure the product's BFF routes.

## Implement the product ports

| Port/state | Responsibility |
| --- | --- |
| `IOidcLoginIntentStore` | Durable, expiring, provider/client-bound intent and atomic one-use consumption across replicas; `AddTasselliOidcLoginIntentStore<TContext>()` provides an EF store |
| `IOidcLoginCompletion` | Current user/linking admission, stable external key, audit and local MFA/session handoff |
| `IOidcClientSecretSource` | Runtime confidential-client secret; Apple uses its signed client-secret JWT; `AddTasselliOidcClientSecrets(section)` reads the others from configuration |
| BFF pending state | Original client/session binding and safe return context, not an anonymous UserId from JSON |
| Shared Data Protection | Correlation/state readability across API instances |

Persist/protect keys before relying on cross-instance callbacks. Follow
[secret protection](/tasselli-dotnet/0.41.0/en/secret-protection) and own the migrations for the product
stores. A valid provider identity is not an application session or tenant grant.

## Complete browser login

From a CSRF-protected product POST, create the trusted `OidcLoginContext` and call
`BeginAsync`. When Tasselli completes the login, the context comes
from `TasselliOidcLogin.CreateContext`, which needs `X-Session-CSRF`: the begin
call is a JSON POST from script, not a top-level form POST, which cannot send
that header. `BeginAsync` answers a 302 challenge, which a cross-origin XHR or
fetch cannot use: the host endpoint turns it into a 200 JSON body
`{ "authorizationUrl": <Location> }` that keeps the Set-Cookie headers, and the
SPA navigates to that URL. The BFF returns that JSON to the SPA, never a raw 302.
See [sign in through Tasselli](/tasselli-dotnet/0.41.0/en/oidc-login#sign-in-through-tasselli).
Preserve Origin and the individual Set-Cookie headers. Correlation, nonce and intent cookies belong to the BFF's public host.
Apple's form POST needs its cross-site SameSite behavior preserved.

The callback validates the full code flow, consumes the original intent and calls
the product completion port. Record a local client-bound result; the BFF redeems
that result and sets its own session cookies. Never put a provider token or unbound
ContextId into a redirect as a completion credential. Do not sign the upstream
provider principal directly into the application's session.

## Forward the runtime provider callback

A runtime provider (see
[sign in through Tasselli](/tasselli-dotnet/0.41.0/en/runtime-external-login#sign-in-through-tasselli))
redirects the browser to the shared callback, one for every tenant, driver and
provider, or, when its definition sets `UseOwnCallback`, to
[an address of its own](/tasselli-dotnet/0.41.0/en/runtime-external-login#give-a-provider-its-own-return-address).
Register `https://<public origin><PublicPathBase>` and that path with the provider, for
example `https://app.example.test/api/auth/external/callback` when `OidcBffOptions` is
`("https://app.example.test", "/api")`. The BFF, such as
a SvelteKit server route on a Worker that reaches the API over a private service
binding, forwards both as follows:

| Step | Contract |
| --- | --- |
| Public routes | `<PublicPathBase>/auth/external/callback`, and `<PublicPathBase>/auth/external/return/` followed by exactly 64 lowercase hexadecimal characters: `GET` with the query unchanged; `POST` with `application/x-www-form-urlencoded` only for a provider configured with `UseFormPost` |
| Upstream route | The path on which the answer arrived, unchanged, with `PublicPathBase` removed, over the authenticated server-to-server transport that `UseTasselliOidcBff` admits and maps to the public origin; never a forwarded browser `Host` or `Origin` |
| Parameters | `state` and exactly one of `code` or `error`, plus whatever else the provider sends (`iss`, `scope`, `error_description`); forward them all unchanged. At most 16 single-valued parameters, 16,384 characters each, `code` at most 4,096, form field names at most 64 characters and the query or body at most 32,768. A request with `id_token` or `access_token`, a `GET` with a body or a `POST` with a query is refused |
| Request cookies | Every `__Host-tasselli.external.*` cookie: the intent cookie `__Host-tasselli.external.<intent>` and the `correlation.` and `nonce.` cookies the begin call set. They are `SameSite=None`, so the browser sends them on the provider's cross-site redirect or form POST |
| Success | 302 with a local `Location` (the `returnPath` of `CreateContext`, such as `/dashboard`) and `Set-Cookie` for `__Host-tasselli-continuation` (`SameSite=Lax`, 5 minutes) plus the deletions of the flow cookies. Return the 302 to the browser as it is, resolved against the public origin, with each `Set-Cookie` header kept separate |
| Failure | 401 JSON `{ "code": "Authentication.ExternalRejected", "traceId": ... }` with `Cache-Control: no-store`. The BFF may show its own page, but still forwards the `Set-Cookie` headers |
| Unadmitted proxy | 403 JSON `{ "code": "Authentication.BffRejected", "traceId": ... }` from `UseTasselliOidcBff` when the server-to-server credential is missing or wrong; the bridge never runs and the intent stays unconsumed. It means a BFF configuration error, not a user failure |

**Forward the path of the request**, never one taken from the flow in progress or from the
configuration of the provider. The API refuses an answer that arrived on another address
than the one its provider uses, and it can only do so if the BFF tells where it arrived.

Rules written for `/auth/external/callback`, such as a route of a reverse proxy or a request
limit, do not cover `/auth/external/return/`: add it. Every path of that form gets the same
refusal, whether a provider has it or not, so the request limit has to count them together.

The callback runs before product authorization and needs no session cookie: the
client binding travels in the protected state and the sealed continuation cookie.
The finish and second-factor routes answer 403 `Authentication.MethodUnavailable`
when the provider was disabled or recreated after the callback. After the redirect,
the SPA posts `{requestId}` to
`<PublicPathBase>/auth/identity/login/browser/oidc/complete` with
`X-Session-CSRF`, the session cookies and the continuation cookie, exactly as for
a fixed provider; the answer is the session, the second-factor prompt, or 403
`Authentication.AccountNotLinked` with a registration handle.

## Forward the Tasselli cookies and headers

The BFF must forward every Tasselli cookie and header in both directions, and
preserve each `Set-Cookie` header individually. With the default
`CookiePrefix` of `__Host-tasselli-`, which the names with `tasselli.` and
`.AspNetCore.` do not follow:

| Cookie | Written by | Purpose |
| --- | --- | --- |
| `__Host-tasselli-access` | session login, refresh | Opaque access token |
| `__Host-tasselli-refresh` | session login, refresh | Opaque refresh token |
| `__Host-tasselli-client` | session context, login | Session client binding |
| `__Host-tasselli-context` | session grants | Signed session assertion; only with `AddTasselliSessionAssertions` |
| `__Host-tasselli-continuation` | OIDC callback | Sealed outcome of an OIDC login for 5 minutes; only with `AddTasselliIdentityOidcLogin` |
| `__Host-tasselli-reauthentication` | OIDC callback of a reauthentication | Sealed outcome of a provider reauthentication; only with `AddTasselliIdentityOidcReauthentication` |
| `__Host-tasselli.oidc.*` | Begin and callback of a fixed provider | Intent state, including its deletion |
| `.AspNetCore.Correlation.*`, `.AspNetCore.OpenIdConnect.Nonce.*` | Begin and callback of a fixed provider | Correlation and nonce state of ASP.NET Core, including their deletions. They do not have the `__Host-` prefix, and a sign-in without them is refused |
| `__Host-tasselli.external.*` | Begin and callback of a runtime provider | Intent, correlation and nonce state, including their deletions |
| `__Host-tasselli-rf` | A second-factor login that asked to remember the device | The remembered factor secret; only with `RememberedFactor` in [conditional access](/tasselli-dotnet/0.41.0/en/conditional-access#weaker-skip-the-second-factor-on-a-remembered-device-inside-a-zone) |

Browser writes also need the `X-Session-CSRF` header, and native clients the
`X-Session-Binding` header. The CSRF token expires after
`SessionHttpOptions.CsrfLifetime` (30 minutes by default), so a returning tab
calls `GET /auth/session/browser/context` before its refresh, or the refresh
answers 403 `Authentication.CsrfRejected`.

The context cookie is `HttpOnly`, `Secure`, `SameSite=Lax` and expires with the
access token; for a transient login (`persistent: false`) and for an
impersonation it is a session cookie. The continuation cookie is `HttpOnly`,
`Secure`, `SameSite=Lax`, path `/` and lasts 5 minutes. Tasselli deletes the
context cookie on logout, on revoke-all and whenever it writes a grant or a
context selection without an assertion, so the BFF never keeps an older context.

The `rf` cookie is `HttpOnly`, `Secure`, `SameSite=Strict` and host-only, with a
`Max-Age` equal to what is left of the grant. Tasselli does not delete it on
logout: the device stays remembered until the grant expires or is revoked. A BFF
that fronts a browser keeps the secret in a cookie of its own, never gives it to
page script, and sends it to Tasselli in the `X-Tasselli-Remembered-Factor` header
on the primary login requests, on `GET /state`, on `DELETE /remembered-factors`
and on `POST /revoke-others`. Without it `DELETE /remembered-factors` revokes
nothing and answers `{revoked: 0}`, and revoke-others revokes the asking device's
grant along with the others. Send it one way: a cookie and a header that differ
count as no secret. A `SameSite=Strict` cookie does not ride a
navigation from another site, so a login that comes back from an identity provider
or a mail link reads the secret on your own site's finish or redemption request.
Redact the header and the cookie in any request logging.

## Verify the session assertion in the BFF

The assertion never authorizes an API call. Every API request is authenticated
by the opaque access token and the session row, and authorized by the product
inside the API. The BFF may use the assertion for routing, rendering and early
rejection only, and the API must authorize the team, tenant and permission
itself. This works only when the host opts in:

```csharp
services.AddTasselliSessionHttp(...);
services.AddScoped<ISessionClaimsSource, ProductSessionClaims>();
services.AddTasselliSessionAssertions(options =>
    options.Keys = [new SessionAssertionKey("2026-11", privateKeyPemFromVault)]);

app.MapTasselliSessionContext();
```

Wherever a session grant is written (the session login and refresh, every
Tasselli login route, impersonation start and context selection), Tasselli
issues a compact ES256 JWS with the header `typ` `tasselli-session+jwt` and
these claims:

| Claim | Value |
| --- | --- |
| `iss`, `aud` | `StrongAuthenticationOptions.Issuer`, `InteractiveSessionOptions.ApplicationId` |
| `sub`, `auth` | User id and authority |
| `sid` | Session id |
| `iat`, `exp` | Now, and the expiry of the access token the grant carries |
| `asr`, `aat` | Session assurance as a camelCase name, and authentication time in epoch seconds |
| `rst` | Restriction kind, when restricted |
| `ctx` | Selected context id, when one is selected |
| `act` | `{ "sub": "<staff user id>" }` in an impersonation session |
| `prd` | Product claims from `ISessionClaimsSource`, when it returns any |

Browsers receive it in the `__Host-tasselli-context` cookie, which the Worker
reads from the forwarded cookie header; native clients get a `context` member in
the grant, `null` when none was issued. Verify the signature with the public key
from `GET /auth/identity/jwks` (anonymous, `Cache-Control: public, max-age=300`,
never a private member; publishing is on unless `PublishKeys` is false). A Worker
that holds only public keys cannot mint assertions, which is why ES256 and not a
shared secret.

Limits and freshness:

- The assertion is issued at login and refresh, not on ordinary requests, so
  its claims are as fresh as the refresh cadence: at most `AccessLifetime`
  (5 minutes by default, at most 15). A logout or revocation reaches the BFF at
  its next refresh, bounded by `exp`.
- The encoded JWS is capped at 3,800 bytes, so that the cookie name and value stay
  under the 4,096-byte browser limit; a larger cookie is dropped silently. Over the
  cap, or when `ISessionClaimsSource` throws, no assertion is issued, the cookie is
  deleted, the login succeeds and the skip is counted on
  `tasselli.session_assertions.skipped`. Keep product claims within about 2 KB.
  The API path is unaffected.
- `prd` is readable by anyone who holds the cookie. Never put a secret there.
- A claims source that returns null omits `prd`; the assertion is still issued.
- Without the registration every session response keeps its usual body and
  `Set-Cookie` headers.

`POST /auth/identity/session-context` takes `{ "contextId": "team-7" }` (1 to 128
characters, no control characters, or `null` to clear) from a session with no
restriction. `ISessionClaimsSource.CanSelectContextAsync` decides; false, or no
claims source registered, answers 403 `Authentication.AccessDenied`. The choice
is stored on the session, survives refresh and is checked again at each refresh;
when it turns false the selection is cleared and the new assertion has no `ctx`.
`ContextId` is a selection, never proof of membership: API code that reads it
authorizes the team itself. `GET /auth/identity/session` returns the claims as
JSON plus `expiresAt`, the introspection fallback for a BFF that prefers a call
(it works even with no keys configured).

### Keep the signing keys

Load each key from your secret store into `SessionAssertionOptions.Keys`, never
from committed configuration. Keys are P-256 in PEM, up to four with distinct
ids of 1 to 64 characters from `A-Z a-z 0-9 . _ -`; the first signs and all are
published. An invalid PEM, a key that is not P-256 or a bad id fails start.
Zero keys is valid and leaves only the introspection route. See
[secret protection](/tasselli-dotnet/0.41.0/en/secret-protection).

Rotate without a window in which a valid assertion fails to verify:

1. Add the new key second and deploy.
2. Wait at least the JWKS `max-age` (300 seconds) plus any key cache in the Worker.
3. Move the new key first and deploy; new assertions are signed with it.
4. Wait `AccessLifetime`, so assertions signed with the old key have expired.
5. Remove the old key.

Removing a compromised key takes effect at a verifier only after the same cache
time.

## Elevate the session through the proxy

`POST /auth/session/browser/elevate` sits under the same
`/auth/session/browser/*` prefix as login, refresh and logout, so a path-prefix
proxy that already forwards that prefix reaches it without a new route. Forward
the session cookies and the X-Session-CSRF header as for the other writes; a
request without them is rejected with 401 before the proof is read, while a
rejected proof answers 400 so the client does not mistake it for an expired
session. The proof comes from
the host's step-up flow, such as fresh OIDC reauthentication completed with
CompletePrimaryStepUpAsync, and must be bound to the same session. See
[session elevation](/tasselli-dotnet/0.41.0/en/strong-authentication#session-elevation).

## Add native SDK sign-in

Configure a named `NativeClients` profile with exact `ValidAudiences` and approved
`ValidAuthorizedParties`. Start a server-issued challenge with `BeginNativeAsync`;
keep the original client binding in trusted BFF state. Give the SDK the raw nonce
or its lowercase SHA-256 hex according to the configured convention and the SDK's
actual behavior. Avoid double hashing.

Return the original challenge ID/raw nonce and the SDK ID token through the BFF
to `CompleteNativeAsync`. The bridge reuses current product completion, without
setting an API-host cookie or redirect. The existing web callback remains code-only.
A client-supplied nonce with no server-bound intent is not the same protection.

## Serve realtime hubs through the BFF

A product's SignalR hub,
mapped with `MapTasselliRealtime<THub>(route, policy)`, reaches the browser
through a same-origin path of the BFF, and the browser keeps the official
`@microsoft/signalr` client. This section is the backend's view; the Kit guide
"Use a realtime hub through the BFF" covers the SvelteKit side (the gate, the
Node wrapper, the Workers relay and the client helper). The SvelteKit side
needs Kit 0.4.0 or later.

### Topology

```text
browser --wss /realtime/<hub>--> BFF (Node or Workers) --WebSocket, sealed session cookies--> backend hub
```

- The browser never learns the backend origin and holds no backend credential:
  no access token, no refresh token, no backend cookie, no query-string token.
- Only WebSockets without negotiate (`skipNegotiation`), so one request opens
  one connection and the connection itself needs no sticky routing. Server-sent
  events, long polling and the Azure SignalR Service are not served. The
  exception is the notification hub, whose notices a product may also read as
  server-sent events that the Kit republishes when it cannot use the relay (see
  [Realtime hub](/tasselli-dotnet/0.41.0/en/notifications#realtime-hub)).
- A prepare request, an ordinary BFF route, refreshes the session when its
  access credential runs low. The BFF then checks the upgrade, opens the hub
  handshake itself with the sealed session cookies, as it does for every other
  backend call, and relays the connection until either side closes, the session
  expires or the person signs out.

### What the hub receives

The BFF builds the upstream handshake from scratch: the session cookies for the
hub path, `Origin` set to the public origin, `X-Bff-Client-IP`, `X-Bff-Secret`,
a child `traceparent`, the trace secret when one is set and the browser's
`User-Agent`. It never forwards the browser's cookies, `Authorization`,
`Sec-WebSocket-Extensions`, forwarding headers or a query string. So:

- Map hubs with `MapTasselliRealtime<THub>(route, policy)`, not plain `MapHub`:
  the connection closes at access expiry. Register the same hub with
  `AddTasselliRealtime<THub>` (the notification hub registers itself) to get
  the immediate-close registry of
  [strong authentication](/tasselli-dotnet/0.41.0/en/strong-authentication#immediate-close-on-revocation),
  which closes it as soon as its session is revoked and authenticates it again
  every 60 seconds.
- Keep `EnableDetailedErrors` off and keep internal detail out of `HubException`
  messages: hub frames reach the browser unchanged.
- With [conditional access](/tasselli-dotnet/0.41.0/en/conditional-access#say-where-the-client-address-comes-from),
  declare `AddressSource = BffAuthenticated`, list the BFF's socket peers in
  `BffPeers`, and make the BFF strip a client `X-Original-For`; the gate runs
  `UseBffClientIp` for you.
- Run `UseBffClientIp` before authentication, list the public origin in
  `SessionHttpOptions.BrowserOrigins` and serve the backend over HTTPS.
- Never add a query-string token reader (for example a JwtBearer
  `OnMessageReceived` that reads `access_token`) to a hub served through a BFF.
- With more than one hub process, or revocations in another process, register a
  distributed `ISessionEndChannel`, and add the product's SignalR backplane for
  sends.

### Reconnect cadence

A Tasselli session's connection closes at its access expiry (5 minutes by
default, 15 at most), so every connection reconnects at least once per access
lifetime, each time with a new connection id. The hub rejoins its groups in
`OnConnectedAsync`, and pushes sent during the gap are lost: the client reads
its state again after every reconnect.

The Kit's client helper runs the prepare request before every connect and
reconnect, one tab at a time, and restarts the connection shortly before the
access credential expires, with a random jitter so tabs do not restart together.
Give `withAutomaticReconnect` a policy without SignalR's default first retry at
0 ms, for example `[2000, 10000, 30000]`: every reconnect runs a prepare, so
after a deploy every open tab would otherwise hit the BFF and the backend at the
same moment.

### Refresh conflicts

Prepare is the only place that refreshes: the gate that opens the socket never
does, because its answer cannot carry the cookies of a refresh. Two backend
answers matter, both 409 from the refresh route:

| Code | Meaning | What the Kit does |
| --- | --- | --- |
| `Authentication.RefreshConflict` | The refresh token was already used by a different request inside its retry window | A retryable conflict: the client helper waits a short random time and retries at most twice; the session stays |
| `Authentication.RefreshSuperseded` | The token's successor was already used, so a newer refresh exists | The session ends: the person signs in again |

A 400 or 401 refresh answer ends the session too. A version race between two
tabs on the BFF's own context is a retryable 409 as well and never ends it.

### Closing connections

- **Revocation.** A sign-out elsewhere, a password or factor change or a staff
  action closes the person's hub connections at once, on every hub process that
  receives the session end through your `ISessionEndChannel`. The periodic
  re-authentication bounds a missed delivery to one interval. See
  [Immediate close on revocation](/tasselli-dotnet/0.41.0/en/strong-authentication#immediate-close-on-revocation).
- **The BFF's own sign-outs.** A sign-out, a revoke-all, an expiry or a finished
  security reset through this BFF ends that browser's connections in the same
  process or isolate, without waiting for the backend. A sign-in on the same
  browser ends them too and the helper reconnects under the new session. Other
  BFF processes rely on the backend's close and on the access lifetime.
- **Expiry.** The hub closes a connection when its authentication expires; the
  BFF ends it a few seconds later if it is still open (5 seconds by default).
  The access lifetime stays the outer bound for anything both miss.

What the client reads for each close is in
[Immediate close on revocation](/tasselli-dotnet/0.41.0/en/strong-authentication#immediate-close-on-revocation).
Correctness never depends on the close reason: a client that reconnects
authenticates again, and a revoked session gets 401.

## Test before switching traffic

Exercise wrong Origin, forged forwarded headers, missing correlation, wrong
issuer/audience/nonce, another client's binding, concurrent redemption, expired
intent and changed product admission. Verify the complete local refresh/revoke
path separately. For a public production host, also verify real provider behavior,
proxy cookie preservation, key sharing and native app/domain associations.

Next: [local sessions](/tasselli-dotnet/0.41.0/en/mobile-authentication),
[fresh OIDC reauthentication](/tasselli-dotnet/0.41.0/en/action-confirmation#oidc-only-users-dedicated-reauthentication)
and [request presentation](/tasselli-dotnet/0.41.0/en/presentation-localization).
