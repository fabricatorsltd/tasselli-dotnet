# Browser and Capacitor authentication

Status: backend integration supplied, including the session policy and
login information below. The
backend lifecycle is tested over HTTP and real databases. Physical devices,
Capacitor bridges and frontend acceptance remain product integration work.

## One lifecycle, two transports

The package supplies explicit fresh OIDC primary
reauthentication and opt-in local factor renewal from an existing session.
See [the reauthentication contract](/tasselli-dotnet/0.39.2/en/action-confirmation). These
primitives do not replace the browser/native session or revoke other families.
The product still supplies live admission and trusted client/session binding;
no new OIDC or biometrics frontend is provided by the package.

| Profile | Login proof | Session transport |
| --- | --- | --- |
| Browser/PWA | WebAuthn at an explicit HTTPS origin, or a verified host primary/MFA flow | Opaque access and refresh credentials in Secure/HttpOnly host-only cookies; bound CSRF proof |
| Capacitor iOS | AuthenticationServices passkey bridge and approved app/domain association | Opaque bearer access token, rotating refresh token and protected binding in native secure storage |
| Capacitor Android | Credential Manager bridge, approved package/signing certificate and Digital Asset Links | Same native transport and server lifecycle |

The adapter does not issue JWTs. Every protected request checks authoritative
session/family state, both account epochs and the current product directory,
roles and policy. There is no stale authorization cache. The older
IUserSessionStore/IAccessTokenIssuer ports remain a separate legacy stack; their
counter and sessions are not automatically migrated or revoked by this adapter.

Face ID, Touch ID or a device PIN can unlock a passkey. The backend receives
verified cryptographic evidence, never biometrics or proof of the selected local
unlock method. A local biometric prompt unlocking a stored refresh credential
is not a new authentication proof or an MFA upgrade.

## Required host composition

Register AddStrongAuthentication, `AddStrongAuthenticationStore<TContext>`,
AddInteractiveSessions and AddTasselliSessionHttp, and AddNativePasskeys only when
you offer passkeys
([a complete host](/tasselli-dotnet/0.39.2/en/identity-http#a-complete-host-with-password-sign-in)). Configure the same authority and application ID in
ceremony and session options. Configure explicit browser HTTPS origins and native
clients with their approved IDs, signing fingerprints and WebView origins.
No identity provider or permissive user directory is supplied by default.

The host must implement IStrongAuthenticationAuthority and
ISessionPrincipalSource, unless AddTasselliIdentity registers them. Resolve the actor from verified server identity or a
protected pending-login context, never from an anonymous user ID or biometric
flag. Resolve current enabled status, roles and required methods/assurance on
login, refresh and protected requests. OIDC and magic-link verification remain
host integrations; password verification can use the
[password services](/tasselli-dotnet/0.39.2/en/passwords) and the policy can come from
[the identity routes](/tasselli-dotnet/0.39.2/en/identity-http). CompletePrimaryLoginAsync exchanges a verified, fresh
host actor for a one-use completion proof; it cannot bypass required MFA or make
an old upstream login fresh again.

Apply all six EF configurations: AuthenticationAccount, AuthenticationChallenge,
AuthenticationCredential, AuthenticationAudit, InteractiveSession and
InteractiveSessionToken. Their names end in Configuration. Products own their
context, schema and migrations. The account mapping adds SessionVersion with a
zero default; legacy protected account payloads deserialize it as zero. Sessions
and token hashes are new tables. Keep existing rows, keys and encrypted payloads.
The acceptance suite generates the populated-schema upgrade through EF's model
differ/SQL generator and verifies transactional DDL rollback on SQLite and
PostgreSQL. No product migration history is supplied or rewritten by Tasselli.

Persist and protect the Data Protection key ring across restarts and replicas;
use shared authoritative database state and consistent authority, RP, application
and client configuration. The adapter has no production in-memory fallback.

The HTTP pipeline must call UseRouting, UseCors, UseAuthentication and
UseAuthorization in that order. Select the TasselliSession authentication
scheme as the default for product endpoints or name it explicitly in their
policy. Call MapTasselliSessions and optionally MapTasselliAppAssociations.
[The identity routes](/tasselli-dotnet/0.39.2/en/identity-http) map the ceremonies for you. Ceremony
endpoints of your own must use the same trusted client
binding and browser-write validation as the session endpoints. The HTTP fixtures
exercise this composition; they are not a permissive production authority.

## HTTP flow

The default session route prefix is /auth/session. All requests require HTTPS.
Successful responses and authentication errors use Cache-Control: no-store.

| Route | Contract |
| --- | --- |
| GET /browser/context | Sets protected binding cookie; returns csrfToken and requestId |
| POST /native/{clientId}/context | Returns protected binding and requestId for a configured client |
| POST /browser/login or /native/login | Body: userId, proof, requestId; consumes the verified one-use completion proof atomically with session creation |
| POST /browser/refresh | Body: requestId; uses the refresh cookie |
| POST /native/refresh | Body: refreshToken, requestId; uses the protected native binding |
| POST /browser/logout or /native/logout | Revokes the bound family; browser body: `{}`; native body: refreshToken; works after access expiry |
| POST /browser/revoke-all or /native/revoke-all | Requires active access; revokes the subject's families and outstanding completion proofs |
| POST /browser/revoke-others or /native/revoke-others | Requires active access and management policy; retains the authenticated caller's family and credentials, revokes all other families for the same authority/subject and clears outstanding completion proofs |
| POST /browser/elevate or /native/elevate | Body: proof; requires active access, rejects restricted sessions; opens an elevation window when SessionPolicy.ElevationLifetime is set (403 Authentication.ElevationUnavailable otherwise); a missing or rejected proof answers 400 |
| POST /browser/revoke/{sessionId} or /native/revoke/{sessionId} | Requires active access; only the owner's session can be revoked |
| GET /browser/sessions or /native/sessions | Requires active access and an unrestricted session; lists the subject's live sessions in this application (see below) |
| GET /me | Requires the TasselliSession scheme; returns bounded session metadata |

The error body of these routes is the flat `{code, traceId}`. A login refused
with `Authentication.MfaSetupRequired` for a subject whose only factor is a device key of
another native client adds `factorElsewhere: true` to it, written only for that case (see
[the native app guide](/tasselli-dotnet/0.39.2/en/native-app#let-another-client-say-where-the-key-is)).

Browser responses set access/refresh cookies without returning credentials in
JSON. Send credentials with browser requests and X-Session-CSRF with the returned
csrfToken on writes. A successful login rotates the binding and CSRF proof: use
the new value. The CSRF proof is independent of user claims and remains usable
for refresh after access expiry. This is a dedicated synchronizer-token protocol,
not an ASP.NET IAntiforgery token or the legacy X-XSRF-TOKEN convention.
A page keeps the csrfToken in memory, so call GET /browser/context again after
a reload, before the first write.
Authenticated unsafe requests using this scheme enforce it automatically: without
a valid token they answer 401 Authentication.InvalidSession, the same as an
expired session. The anonymous session routes (login, refresh and logout) answer
403 instead. In both cases call GET /browser/context and repeat the request once;
anonymous product write routes must enforce their own admission/CSRF policy.
Do not globally disable another security gate to adopt the session adapter.

Native requests send X-Session-Binding and Authorization: Bearer for protected
calls. Login/refresh responses return credentials and the protected binding.
Store them through a reviewed Keychain/Keystore bridge, not localStorage or
Capacitor Preferences. Native requests reject Cookie headers. Origin, when
present, must match a configured WebView origin; the native HTTP bridge can omit
it. Mixed browser/native credentials are rejected. CORS uses explicit origins,
allows credentials only for the browser profile and rejects unrelated origins.

Generate a fresh 43-character random request ID for each login/refresh operation
(InteractiveSessionService.NewRequestId, or base64url without padding of 32 random
bytes in a browser). Reuse that ID and the original input
when retrying an uncertain network result. Coordinate refreshes within a client:
a distinct ID racing the same refresh receives 409 RefreshConflict; a cached
result already superseded by another rotation receives 409 RefreshSuperseded.
Never blindly loop either conflict with a new ID and an old token.

## Transactions, replay and revocation

Proof consumption, family/access/refresh creation and audit commit together.
Rotation consumes the old refresh token and inserts its successor/access token
in the same transaction. Account-row locking serializes rotation with factor
changes and revocation. The default retry window is 30 seconds: the same bound
request receives the same result. A short-lived encrypted receipt is the explicit
exception to hash-only credential persistence; prune it after the retry window.
A replay outside that window revokes only the affected family and commits its
audit before returning an error. Other devices remain active.

Defaults: access 5 minutes, refresh idle lifetime 14 days, absolute session cap
30 days, at most 10 active sessions per user/application. Refresh preserves method,
assurance, original authentication time, both epochs and the absolute cap.
Policy changes can require reauthentication; refresh never launders old MFA.
Routine factor changes advance CredentialVersion and clear outstanding completion
proofs. Bound challenges carrying an older revision fail, including legacy bound
challenges once the revision advances. Existing sessions and their original
assurance/time remain valid. Anonymous discoverable-passkey ceremonies still need
a current valid credential; a missing factor cannot authenticate after removal.
Global logout advances the separate session epoch and invalidates outstanding
completion proofs. Trusted security-event invalidation remains available.

## Explicit authentication and revocation policy

AuthenticationPolicy.SessionEffect defaults to FactorChangeSessionEffect.Preserve.
The host's existing AuthorizeAsync receives EnrollFactor, RemoveFactor or
RegenerateRecovery and can select RevokeAll for that operation. RevokeAll advances
the security epoch, denying existing access and refresh credentials immediately.
Routine maintenance does not require this choice. Regenerating recovery codes
still destroys the previous set; removing a factor still prevents its future use.

Factor-management authorization still requires a fresh authenticated actor and
the required assurance, through AuthenticationPolicy.MaximumAuthenticationAge
and RequiredAssurance. This change does not bypass enrollment/bootstrap policy,
mandatory MFA, challenge replay protection or the current directory/policy lookup.

SessionPolicy.Revocation separately configures SessionRevocationPolicy: required
assurance, maximum authentication age and AllowIndividual/AllowOthers/AllowAll.
Its default is primary assurance, authentication no older than ten minutes and
all three management operations allowed. Hosts can require MFA or a shorter
freshness window. Missing/stale proof returns Authentication.StepUpRequired;
disabled management operations return Authentication.RevocationDenied. No state
changes before admission succeeds. Logout of one's own bound family is still
available through the refresh credential even after access/freshness expiry.

Past that age, the three revocation routes (revoke/{sessionId}, revoke-others,
revoke-all) also accept a fresh step-up proof instead of a new sign-in: the
client sends one proof per revocation in the X-Tasselli-Step-Up header
(TasselliAssuranceOptions.StepUpHeader). The proof comes from the identity
step-up routes of MapTasselliIdentity (TOTP or passkey), bound to this session.
The route redeems it once with the checks of AcceptTasselliStepUp, without
that convention on the route: the session's binding and subject, the StepUp
purpose, single use, expiry and the age and assurance of the host's step-up
policy (AuthenticationOperation.StepUp). It is redeemed after the CSRF check.

The proof must also reach SessionRevocationPolicy.RequiredAssurance, and at
least the session's own assurance, within SessionRevocationPolicy's
MaximumAuthenticationAge. Keep the step-up policy at least as strict as the
revocation policy: a proof that passes the first but not the second answers
401 Authentication.StepUpRequired. The proof is spent as soon as it is
redeemed, so it is gone even when the revocation is then refused (401
Authentication.StepUpRequired, 403 Authentication.RevocationDenied or 403
Authentication.SessionRestricted); a retry needs a new step-up.

A rejected, expired, replayed or foreign proof answers 400
Authentication.InvalidProof; more than one header, or a blank one, answers 400
Authentication.InvalidInput; a proof that another request redeemed at the same
moment answers 409 Authentication.Conflict; inside an impersonation any proof
answers 409 Impersonation.ActorRefused. A session elevation window is never
accepted for revocation. Without a recent sign-in or a valid proof the route
answers 401 Authentication.StepUpRequired as before. An account with neither
TOTP nor a passkey cannot mint a step-up proof, so past the age it signs in
again to revoke. The non-HTTP API takes the
redeemed proof as the VerifiedAuthentication stepUp argument of
InteractiveSessionService.RevokeAsync and RevokeOtherSessionsAsync.

Use InteractiveSessionService.RevokeOtherSessionsAsync or the revoke-others HTTP
route. The server derives the retained family from the validated access token and
binding. There is no client-selected exemption ID, and user IDs from JSON cannot
select another subject. All other families across applications for that same
authority/subject are revoked; other users/authorities remain unaffected. The
retained family, refresh token and epochs are unchanged. Pending completion proofs
are cleared transactionally so a racing login cannot resurrect an older proof;
new authentication admitted after the operation can establish a new session.
Refresh and revocation share the account-row lock and commit with audit. Providers
implementing IInteractiveSessionStore must implement the new operation; the
default interface implementation throws rather than silently skipping revocation.

## List the subject's sessions

GET /auth/session/browser/sessions (cookies, no X-Session-CSRF) or
/auth/session/native/sessions (X-Session-Binding and Authorization: Bearer)
returns the live sessions of the authenticated subject in this application, so
a security page can show them and revoke one through revoke/{sessionId}. The
non-HTTP API is InteractiveSessionService.ListSessionsAsync(accessToken, client).

A session is listed while it is not revoked, is within both the idle (refresh)
and the absolute lifetime, and carries the account's current security and
session versions, the same rule that admits its tokens. The subject comes from
the validated access token only; no request input selects another subject,
application or session. The caller's own session comes first with
`current: true`, then the others newest first, at most 100
(InteractiveSessionService.MaximumListedSessions). The list is cut at that
bound without a marker: beyond it the oldest sessions are left out, and
revoke-others still ends them. The per-user cap (MaximumSessions, at most 100)
keeps ordinary sessions within the bound; only impersonation sessions, which
the cap does not count, or sessions kept after the cap was lowered can exceed
it.

```json
{
  "sessions": [
    {
      "id": "6f1c0a6e-0f7b-4a53-9a43-6a2a1c3f2b10",
      "profile": "browser",
      "clientId": "browser",
      "createdAt": "2026-12-01T09:00:00+00:00",
      "lastRefreshedAt": "2026-12-01T09:40:00+00:00",
      "absoluteExpiresAt": "2026-12-31T09:00:00+00:00",
      "refreshExpiresAt": "2026-12-15T09:40:00+00:00",
      "persistent": true,
      "current": true,
      "impersonation": false,
      "loginInformation": {
        "userAgent": "Mozilla/5.0 ...",
        "deviceName": null,
        "clientVersion": null
      }
    }
  ]
}
```

| Member | Meaning |
| --- | --- |
| `id` | Session id (UUID), the value revoke/{sessionId} takes |
| `profile` | `browser` or `native` |
| `clientId` | `browser`, or the configured native client id |
| `createdAt`, `lastRefreshedAt` | Login instant, and the instant the session last issued credentials (its creation until the first refresh) |
| `absoluteExpiresAt`, `refreshExpiresAt` | Absolute end, and the idle end that each refresh moves |
| `persistent` | False for a "do not remember me" login |
| `current` | True for the session that asked |
| `impersonation` | True for a staff impersonation of this account; the staff member is not named |
| `loginInformation` | The captured user agent, device name and client version, or null when none was captured |

`userAgent`, `deviceName` and `clientVersion` are untrusted text: the user agent
is whatever header the client sent, and the labels are client declarations.
Render them as plain text, never as HTML or markup, and never base a security
decision on them.

Member names are fixed: the route serializes with its own JSON options, so a
host naming policy does not rename them.

Only sessions of the calling application are listed, impersonations included:
an impersonation that staff started in another application of the same account
does not appear here, while revoke-others and revoke-all still end it.

The list never carries an IP address or a client-reported location: those stay
on the caller's own snapshot in /me and the login response. `lastRefreshedAt`
comes from the stored token rows; listing writes nothing, and there is still no
per-request last-seen write.

Admission matches the revocation routes except for step-up: the session must
be unrestricted (403 Authentication.SessionRestricted) and meet the current
session policy, and inside an impersonation the list answers 409
Impersonation.ActorRefused (action `tasselli.session-listing`). Reading needs no
fresh authentication; revoking a listed session still applies
SessionRevocationPolicy. Errors use the flat `{code, traceId}` body of the
other session routes, and the response is `Cache-Control: no-store`.

Stores implementing IInteractiveSessionStore must implement ListSessionsAsync
to serve the route; the default interface implementation throws
NotSupportedException.

## Optional login information

All capture is disabled by default. SessionHttpOptions independently enables
CaptureUserAgent, CaptureIpAddress, CaptureDeviceInformation and
CaptureClientLocation. User agent is observed from the request but spoofable.
IP defaults to Connection.RemoteIpAddress, never raw forwarded headers. Behind
a proxy/BFF, supply ClientIpResolver using the host's configured trusted-forwarding
or authenticated-BFF resolver. A peer IP may identify the proxy rather than the
end user. IP is descriptive telemetry, never identity or MFA evidence.

LoginInput accepts optional loginInformation with DeviceName, ClientVersion and
Location. It does not accept an IP or user agent supplied through JSON. Location
is ClientReportedLocation: latitude, longitude, accuracy in meters, CapturedAt and
ConsentReported. Coordinate ranges, finite values, accuracy and capture time are
bounded. ConsentReported must be true and server capture enabled. This records
the client's declaration; it does not verify location or legal consent. Products
must actually request permission and explain capture. No GPS collection, IP
geolocation provider, external lookup or fingerprinting is performed by Tasselli.

The non-HTTP API LoginWithInformationAsync accepts a host-created
SessionLoginInformation. Device/version labels and GPS are unverified client
descriptions. Existing fields already provide application/client/profile, session
creation/expiry, original authentication time, method and assurance. No continuous
location tracking or per-request last-seen writes are introduced.

Information is saved only in a successful initial-login transaction, encrypted
in ProtectedLoginInformation, a nullable string column on interactive_sessions
(maximum length 16384), with a session-specific protection purpose.
Audit failure rolls it back. Login retries return the original committed snapshot;
refresh does not overwrite it or renew the GPS timestamp. The authenticated /me
response and login response expose the caller's own snapshot. The session list
shows the subject's own sessions with the user agent, device name and client
version only; there is no directory of other users' sessions.
Metadata-bearing models redact their ToString output.

Products own purpose, disclosure, access and retention policy. Bounded session
pruning deletes metadata with the expired family; schedule it and select suitable
session lifetimes/retention before enabling capture. It is not an automatic
independent retention service for location data.

## Trusted invalidation and pruning

For trusted password-reset, directory-disable or other security events call
IInteractiveSessionStore.InvalidateSubjectAsync with a stable event ID. This
transaction revokes the subject's families and proofs without needing an active
user session. Delivery is idempotent: redelivering that ID does not kill a later
new login. Retain the corresponding audit IDs for the event-redelivery window.
Do not expose this trusted operation through anonymous input.

Call AddTasselliSessionPruning, or schedule bounded PruneSessionsAsync batches
yourself. They clear expired retry receipts, expired rows and expired
strong-authentication challenges, but retain consumed unexpired refresh rows as
replay evidence.
Audit failure rolls back login, rotation and revocation. Current tests establish
SQLite and PostgreSQL behavior; accept another relational provider explicitly
before production use. In-flight requests admitted before a revocation require
normal product transaction/authorization rules; the next authentication rejects
revoked state.

## Native association and acceptance

MapTasselliAppAssociations serves /.well-known/apple-app-site-association and
/.well-known/assetlinks.json on the configured RP host only. Configure Apple
TEAMID.bundleid values and Android package IDs with approved colon-separated
SHA-256 signing-certificate fingerprints. Serve these over the real identity
HTTPS domain; configure OS entitlements/associations and release certificate
rotation consistently. Android origins must exactly match the approved
`android:apk-key-hash:<base64url SHA256 certificate hash>` for the bound client.
An app that shows the site in a WebView uses browser sessions instead: list its
origin in `NativePasskeyOptions.BrowserAndroidOrigins`.
iOS uses the reviewed HTTPS origin. No wildcard or implicit trust of Capacitor
local schemes or tenant subdomains is granted. The binding is not device
attestation and an app ID alone does not prove binary identity.

Backend tests cover software WebAuthn registration/assertion through HTTP,
cookie and bearer protected requests, expiry, refresh, logout, origin rejection,
CSRF/CORS, concurrent/replayed rotation, rollback, global/factor revocation and
populated-schema upgrades. Run scripts/verify.sh (Windows: scripts\\verify.cmd)
and its postgres mode. The latter uses TASSELLI_TEST_POSTGRES when configured
or a disposable loopback-only cluster using installed PostgreSQL binaries. CI
has a separate PostgreSQL 16 service job. No Python or Node runtime is required.

Real browser/PWA and Capacitor iOS/Android builds must still pass physical
passkey, secure-storage, app/domain association and recovery journeys. Software
fixtures do not establish Touch ID, Face ID or physical YubiKey acceptance.

References: [Apple passkeys](https://developer.apple.com/documentation/authenticationservices/supporting-passkeys/),
[Android passkey origins](https://developer.android.com/identity/passkeys/create-passkeys),
[Capacitor configuration](https://capacitorjs.com/docs/config).

## Keep provider tokens from a native login

Status: supplied and opt-in. A native login that
sends only an ID token behaves as before. Provider retention, the sink and revocation are
described in [keep and revoke provider tokens](/tasselli-dotnet/0.39.2/en/oidc-login#keep-and-revoke-provider-tokens);
this section covers what is specific to a native app.

Sign in with Apple returns an identity token and an authorization code in one call. The
ID token proves who signed in, and the code can be exchanged at Apple for a refresh token,
which is what an account deletion has to revoke. The native exchange takes the
code as well, and Tasselli redeems it for the sinks.

Apple and Google are supported (see
[redeem a Google server auth code](/tasselli-dotnet/0.39.2/en/mobile-authentication#redeem-a-google-server-auth-code)). Start refuses a
`CodeRedemptionClientId` on a Microsoft provider with `ArgumentException`: a public
native client's code is bound to a PKCE verifier the app keeps.

### Redeem the Apple authorization code

Configure the provider with retention and name the OAuth client that redeems the code,
the app's bundle id:

```csharp
var apple = new OidcProvider("apple", OidcProviderProfile.Apple,
    "com.example.app.web", new Uri("https://app.example.test"))
{
    TokenRetention = ProviderTokenRetention.Revocation,
    NativeClients =
    [
        new("ios", ["com.example.app"])
        {
            NonceMode = OidcNonceMode.Sha256Hex,
            CodeRedemptionClientId = "com.example.app",
        },
    ],
};
services.AddTasselliOidc(apple);
services.AddScoped<IProviderTokenSink, AppleTokenSink>();
services.AddSingleton<IOidcClientSecretSource, AppleSecrets>();
```

`CodeRedemptionClientId` is trusted configuration, never read from a request or a token.
It must be one of the client's `ValidAudiences`, and start fails when it is set on a
provider with retention `None` or on a Microsoft provider, or on a Google provider with a
value other than its `ClientId`. The product's native
complete route passes the code in the new `AuthorizationCode` member, which is an `init`
property, so existing callers compile unchanged:

```csharp
await bridge.CompleteNativeAsync(
    http, apple, "ios",
    new OidcNativeTokenExchange(body.ChallengeId, body.Nonce, body.IdentityToken)
    {
        AuthorizationCode = body.AuthorizationCode,
    },
    clientBinding);
```

The code is bounded to 1 to 4,096 characters without control characters. A value outside
that is ignored and counted `invalid`; the login goes on, because the code is auxiliary.
The native reauthentication route keeps its body: a reauthentication never redeems a code.

The bundle id has its own Apple secret. `AppleSecrets` implements the new
`IOidcClientSecretSource.GetAsync(providerId, oauthClientId, ct)` member for it (see
[client secrets per OAuth client id](/tasselli-dotnet/0.39.2/en/oidc-login#client-secrets-per-oauth-client-id)),
or you set `OidcClientSecretOptions.ClientSecretsByClient` for a static secret. A source
without the member throws, and the capture is counted `secret-unavailable`.

Tasselli redeems the code after the login, in this order:

1. It validates the ID token, consumes the challenge and runs your completion, exactly as
   today. Any error here is a rejected login.
2. It stops there when retention is `None`, the client has no `CodeRedemptionClientId`, the
   purpose is Reauthenticate or no code was sent. When the validated token's audiences do
   not contain `CodeRedemptionClientId`, it stops and counts `audience-missing`: a
   configuration gap, not an attack.
3. It posts `grant_type=authorization_code`, the code, the bundle id as `client_id` and its
   secret to Apple's token endpoint, a pinned constant that is not read from discovery.
   There is no `redirect_uri` and no `code_verifier`. The whole redemption has a 10 second
   budget of its own: the budget ends it as `unavailable`. It does not stop when the app
   disconnects, because the provider may already have issued the grant.
4. It validates the returned ID token (signature, issuer, lifetime, audience equal to the
   bundle id). Apple repeats the nonce of the authorization request, so the nonce is
   required and must equal the expected one. The issuer and subject must equal the ones of
   the validated token.
5. It calls the sinks with `Origin = NativeCode` and `OAuthClientId` equal to the bundle id.

Each failure after step 1 ends the capture, is counted and logged by code with the
provider id only, and never fails the login: the person sees no difference and your sink
gets no tokens for that login.

The redemption and each sink run on a 10 second budget of their own, not on
`RequestAborted`. When the app disconnects after your completion returned, the
redemption and the sinks still finish, so the grant the code created reaches your sink
and can be revoked later. A sink that runs past its budget sees its cancellation token
fire.

| Counter outcome | Cause |
| --- | --- |
| `audience-missing` | The token's audiences do not include `CodeRedemptionClientId`. |
| `invalid` | The code was out of bounds, the response was no JSON object, or its ID token failed validation (signature, issuer, lifetime, audience, `azp`, nonce, a missing or repeated `sub`). |
| `secret-unavailable` | The secret source has no secret for the redeeming client id, or threw. |
| `rejected` | The provider refused the exchange with a 4xx other than 429, such as `invalid_grant` for a reused or unknown code. |
| `unavailable` | A network failure, the 10 second budget, 429 or a 5xx. |
| `no-id-token` | The response had no ID token. |
| `mismatch` | The ID token names another issuer or subject: a code of another account. Also raises the High signal `tasselli.provider-token.subject-mismatch`. |
| `no-token`, `sink-failed`, `delivered` | As for the redirect flow. |

Interop status: the code exchange and revocation for the **web** client (services id)
were recorded against Apple's production service on 2026-12-17: Apple returns a refresh
token and an ID token, repeats the nonce, keeps the same `sub` as the native sign-in and
answers 400 `invalid_grant` for a reused or unknown code. The native exchange with the
bundle id was recorded on a real iPhone the same day: 200 with a refresh token and an ID
token whose `aud` is the bundle id, whose `sub` equals the web one and whose nonce is the
value the app sent (the hashed one with `NonceMode = Sha256Hex`, which is how Tasselli
compares it). A native code sent with the services id answers 400 `invalid_grant` and is
not spent. Apple answers the same with `redirect_uri` empty or omitted; Tasselli omits it. Run one
exchange against your own app before you rely on it.

### Redeem a Google server auth code

Google's native SDKs issue a server auth code for the **web** client id, and the code is
redeemed with that client and its existing secret, so `CodeRedemptionClientId` is the
provider's `ClientId` and start refuses any other value. The app gets the code with a
second call next to the sign-in:

- iOS: GoogleSignIn with `serverClientID` set to the web client id returns the ID token
  and `serverAuthCode` from one sign-in.
- Android: Credential Manager returns the ID token, and a separate
  `AuthorizationClient` request with `requestOfflineAccess(webClientId)` and the `openid`
  scope returns the code. Without `openid` the exchange returns no ID token and the
  capture is counted `no-id-token`.

The sign-in ID token has `aud` equal to the web client id and `azp` equal to the iOS or
Android client id, so list the web client id in `ValidAudiences` and the platform client
ids in `ValidAuthorizedParties`:

```csharp
var google = new OidcProvider("google", OidcProviderProfile.Google,
    webClientId, new Uri("https://app.example.test"))
{
    TokenRetention = ProviderTokenRetention.Revocation,
    NativeClients =
    [
        new("mobile", [webClientId])
        {
            ValidAuthorizedParties = [iosClientId, androidClientId],
            NonceMode = OidcNonceMode.Raw,
            CodeRedemptionClientId = webClientId,
        },
    ],
};
```

The existing `IOidcClientSecretSource.GetAsync(providerId, ct)` member supplies the
secret; no per-client secret is needed. The order is the one above, with these
differences:

- Tasselli posts the code, the web client id and its secret to
  `https://oauth2.googleapis.com/token`, a pinned constant, without `redirect_uri`.
- The returned ID token must have `aud` equal to the web client id and, when present,
  `azp` equal to it too. Google leaves the nonce out of a native code's ID token, so the
  nonce is not required; a nonce that is present must equal the expected one. Either
  spelling of Google's issuer is accepted, and the issuer and subject must equal the ones
  of the sign-in token.
- The sinks get `Origin = NativeCode` and `OAuthClientId` equal to the web client id, the
  same client as a browser login. A refresh token kept from a native login revokes like a
  web one.

Google returns a refresh token only when the person grants consent. On Android a
returning user's silent authorization yields a code without a refresh token, counted
`no-token` with retention `Revocation`, and no sink is called. Set
`forceCodeForRefreshToken` on the authorization request to get one again; it shows the
consent screen. On iOS a refresh token came on every SDK sign-in in the recorded tests,
returning users included. Keep the refresh token you already stored when a login brings
none: it stays valid, and revoking it ends the authorization of the user for the
web client, which covers web, iOS and Android grants alike.

A failed attempt with a wrong but existing client id answers 401 `unauthorized_client`
and spends the code, so the client id must be right on the first try. Google answers a
reused or unknown code with 400 `invalid_grant` and an unknown client with 401
`invalid_client`; all three count `rejected`.

Interop status: recorded against Google's production service on 2026-12-17 with
GoogleSignIn on iOS and `AuthorizationClient` on Android: the exchange answers 200 with
`redirect_uri` empty, omitted or set to the web callback, and the redeemed ID token has
`aud` = `azp` = the web client id, the same `sub` as the sign-in and no nonce. Run one
exchange against your own app before you rely on it.

### Delete an account that signed in with Apple

App Store Review Guideline 5.1.1(v) asks an app that offers account creation to let people
delete the account, and for Sign in with Apple to revoke the person's tokens when they do.
Tasselli revokes for you only when you call it, because it keeps no tokens of its own in
this release. The walkthrough keeps them in your store with a sink, revokes on erasure
and on unlink, and handles both clients of the same person: a web login (services id) and
the app (bundle id) are two grants at Apple, and each needs its own token and its own
revocation.

1. **Name the subject.** Your native completion resolves the account and calls
   `ProviderTokenSubject.Set(subject)`, as shown in
   [receive the tokens in a sink](/tasselli-dotnet/0.39.2/en/oidc-login#receive-the-tokens-in-a-sink). Tasselli
   identity does not complete native logins, so nothing else sets it.
2. **Store the tokens in a sink.** Encrypt them, and key a row by the account key and the
   `OAuthClientId`. A new login replaces the row of the same key and never revokes the
   replaced token.

   ```csharp
   public sealed class AppleTokenSink(AppDbContext db, ISecretProtector protector)
       : IProviderTokenSink
   {
       public async Task AcceptAsync(
           ProviderTokens tokens, CancellationToken cancellationToken)
       {
           string? token = tokens.RevealRefreshToken() ?? tokens.RevealAccessToken();
           if (token is null || tokens.Subject is not { } subject)
           {
               return; // nothing to keep, or no account to attach it to
           }
           ProviderTokenRow row = await db.ProviderTokens.SingleOrDefaultAsync(
               candidate =>
                   candidate.ProviderId == tokens.Account.ProviderId
                   && candidate.Issuer == tokens.Account.Issuer
                   && candidate.ProviderSubject == tokens.Account.Subject
                   && candidate.OAuthClientId == tokens.OAuthClientId,
               cancellationToken)
               ?? db.ProviderTokens.Add(new ProviderTokenRow
               {
                   Id = Guid.NewGuid(),
                   ProviderId = tokens.Account.ProviderId,
                   Issuer = tokens.Account.Issuer,
                   ProviderSubject = tokens.Account.Subject,
                   OAuthClientId = tokens.OAuthClientId,
               }).Entity;
           row.UserId = subject.UserId;
           row.Type = tokens.RevealRefreshToken() is null
               ? ProviderTokenType.AccessToken
               : ProviderTokenType.RefreshToken;
           row.Protected = protector.Protect(ProviderGrants.Scope, token);
           await db.SaveChangesAsync(cancellationToken);
       }
   }
   ```

3. **Revoke from one place.** `ProviderGrants` revokes a user's rows, for one provider or
   for all, and deletes only the rows that reached a terminal outcome:

   ```csharp
   public sealed class ProviderGrants(
       AppDbContext db,
       ISecretProtector protector,
       IProviderTokenRevocation revocation)
   {
       internal static readonly SecretProtectionScope Scope =
           new("app", ["provider-token"]);

       public async Task<(int Deleted, int Kept, TimeSpan? RetryAfter)> RevokeAsync(
           Guid userId, string? providerId, CancellationToken cancellationToken)
       {
           int deleted = 0;
           int kept = 0;
           TimeSpan? retryAfter = null;
           List<ProviderTokenRow> rows = await db.ProviderTokens
               .AsNoTracking()
               .Where(row => row.UserId == userId
                   && (providerId == null || row.ProviderId == providerId))
               .ToListAsync(cancellationToken);
           foreach (ProviderTokenRow row in rows)
           {
               ProviderTokenRevocationResult result = await revocation.RevokeAsync(
                   new ProviderTokenRevocationRequest(
                       new ProviderAccountKey(
                           row.ProviderId, row.Issuer, row.ProviderSubject),
                       row.OAuthClientId,
                       protector.Unprotect(Scope, row.Protected),
                       row.Type),
                   cancellationToken);
               if (result.Outcome is ProviderTokenRevocationOutcome.Revoked
                   or ProviderTokenRevocationOutcome.AlreadyInvalid
                   or ProviderTokenRevocationOutcome.Unsupported)
               {
                   await db.ProviderTokens.Where(candidate => candidate.Id == row.Id)
                       .ExecuteDeleteAsync(cancellationToken);
                   deleted++;
               }
               else
               {
                   kept++;
                   TimeSpan delay = result.RetryAfter ?? TimeSpan.FromMinutes(5);
                   retryAfter = retryAfter is { } current && current > delay
                       ? current
                       : delay;
               }
           }
           return (deleted, kept, retryAfter);
       }
   }
   ```

4. **Revoke on erasure.** A participant at the Product stage reports `Partial` while a
   provider is unavailable, so the run stays `Incomplete` and you rerun it with the same
   `ErasureId` after `RerunAfter`, without holding back the other participants (see
   [your participants](/tasselli-dotnet/0.39.2/en/subject-erasure#your-participants) and
   [rerun after RerunAfter](/tasselli-dotnet/0.39.2/en/subject-erasure#rerun-after-rerunafter)):

   ```csharp
   public sealed class ProviderTokenErasure(ProviderGrants grants)
       : ISubjectErasureParticipant
   {
       public string Name => "product.provider-tokens";
       public SubjectErasureStage Stage => SubjectErasureStage.Product;
       public ImmutableArray<string> Stores => ["provider_tokens"];

       public async Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
           SubjectErasureContext context, CancellationToken cancellationToken)
       {
           (int deleted, int kept, TimeSpan? retryAfter) = await grants.RevokeAsync(
               context.Request.Subject.UserId, null, cancellationToken);
           return
           [
               new(Name, "provider_tokens",
                   kept == 0 ? SubjectErasureOutcome.Done : SubjectErasureOutcome.Partial)
               {
                   Deleted = deleted,
                   Pending = kept,
                   RerunAfter = kept == 0 ? null : retryAfter,
               },
           ];
       }
   }
   ```

   Register it with `AddTasselliSubjectErasureParticipant<ProviderTokenErasure>()`. Do
   not delete the rows before the revocation: a deleted row is a grant nobody can revoke.
5. **Revoke on unlink.** Tasselli's unlink route calls `ILoginProviderLinks.UnlinkAsync`,
   which you implement, and its `LoginProviderUnlinked` event carries no provider id in
   this release, so revoke from `UnlinkAsync` itself: after the transaction that removed
   the link committed, and only when it returned true, call
   `grants.RevokeAsync(subject.UserId, providerId, cancellationToken)`. Never call it inside
   the transaction, because it makes an outbound request. A row that stays after
   `Rejected` or `Unavailable` needs a retry in your own worker, which creates a scope per
   pass because `IProviderTokenRevocation` is scoped.

Read the outcomes with care. `Revoked` from Apple means Apple accepted the request: it also
answers 200 for an unknown token and, as observed, for a live token sent with a wrong client
id of the same team, which stays live. That is why the sink stores `OAuthClientId`
unchanged and the code sends it as is. Revoking one client's grant ends the grants of every
client under the same primary App ID, web and app alike (recorded 2026-12-17), so unlinking
Apple on one surface, or erasing the account, ends the person's Sign in with Apple consent
for the app everywhere. Revoke each client's token you hold anyway.
A person who signed in only on the web and never in the app has one row, and the walkthrough
needs no native code.

## Related integration guides

For an iOS or Android app that keeps its session behind Face ID, Touch ID or the Android biometric prompt, follow [build a native app with biometric unlock](/tasselli-dotnet/0.39.2/en/native-app).

For the public/private-origin topology, follow [BFF integration](/tasselli-dotnet/0.39.2/en/bff-authentication). For native provider SDK tokens, see [the OIDC exchange](/tasselli-dotnet/0.39.2/en/oidc-login#native-token-exchange-and-authenticated-bffs). A native app can also [keep provider tokens](/tasselli-dotnet/0.39.2/en/mobile-authentication#keep-provider-tokens-from-a-native-login) and delete an account that signed in with Apple.

A native session of a user who signs in only through an OIDC
provider can get a Primary step-up proof from the provider's native SDK through
the identity routes, so a factor enrollment raises the session and answers new
tokens: see [native provider reauthentication](/tasselli-dotnet/0.39.2/en/identity-http#native-sessions).
