# Browser and Capacitor authentication

Status: implemented in the **local, unreleased 0.7.0-preview.1** source. The
backend lifecycle is tested over HTTP and real databases. Physical devices,
Capacitor bridges and frontend acceptance remain product integration work.

## One lifecycle, two transports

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

Register AddStrongAuthentication, AddNativePasskeys,
AddStrongAuthenticationStore<TContext>, AddInteractiveSessions and
AddFoundationSessionHttp. Configure the same authority and application ID in
ceremony and session options. Configure explicit browser HTTPS origins and native
clients with their approved IDs, signing fingerprints and WebView origins.
No identity provider or permissive user directory is supplied by default.

The host must implement IStrongAuthenticationAuthority and
ISessionPrincipalSource. Resolve the actor from verified server identity or a
protected pending-login context, never from an anonymous user ID or biometric
flag. Resolve current enabled status, roles and required methods/assurance on
login, refresh and protected requests. Password, OIDC and magic-link verification
remain host integrations. CompletePrimaryLoginAsync exchanges a verified, fresh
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
PostgreSQL. No product migration history is supplied or rewritten by foundation.

Persist and protect the Data Protection key ring across restarts and replicas;
use shared authoritative database state and consistent authority, RP, application
and client configuration. The adapter has no production in-memory fallback.

The HTTP pipeline must call UseRouting, UseCors, UseAuthentication and
UseAuthorization in that order. Select the FoundationSession authentication
scheme as the default for product endpoints or name it explicitly in their
policy. Call MapFoundationSessions and optionally MapFoundationAppAssociations.
Ceremony endpoints remain product-owned and must use the same trusted client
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
| POST /browser/logout or /native/logout | Revokes the bound family; native body: refreshToken; works after access expiry |
| POST /browser/revoke-all or /native/revoke-all | Requires active access; revokes the subject's families and outstanding completion proofs |
| POST /browser/revoke/{sessionId} or /native/revoke/{sessionId} | Requires active access; only the owner's session can be revoked |
| GET /me | Requires the FoundationSession scheme; returns bounded session metadata |

Browser responses set access/refresh cookies without returning credentials in
JSON. Send credentials with browser requests and X-Session-CSRF with the returned
csrfToken on writes. A successful login rotates the binding and CSRF proof: use
the new value. The CSRF proof is independent of user claims and remains usable
for refresh after access expiry. This is a dedicated synchronizer-token protocol,
not an ASP.NET IAntiforgery token or the legacy X-XSRF-TOKEN convention.
Authenticated unsafe requests using this scheme enforce it automatically;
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
(InteractiveSessionService.NewRequestId). Reuse that ID and the original input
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
Factor changes invalidate sessions through the security epoch. Global logout
advances the separate session epoch and invalidates outstanding completion proofs.

For trusted password-reset, directory-disable or other security events call
IInteractiveSessionStore.InvalidateSubjectAsync with a stable event ID. This
transaction revokes the subject's families and proofs without needing an active
user session. Delivery is idempotent: redelivering that ID does not kill a later
new login. Retain the corresponding audit IDs for the event-redelivery window.
Do not expose this trusted operation through anonymous input.

Schedule bounded PruneSessionsAsync batches. Clear expired retry receipts and
expired rows, but retain consumed unexpired refresh rows as replay evidence.
Audit failure rolls back login, rotation and revocation. Current tests establish
SQLite and PostgreSQL behavior; accept another relational provider explicitly
before production use. In-flight requests admitted before a revocation require
normal product transaction/authorization rules; the next authentication rejects
revoked state.

## Native association and acceptance

MapFoundationAppAssociations serves /.well-known/apple-app-site-association and
/.well-known/assetlinks.json on the configured RP host only. Configure Apple
TEAMID.bundleid values and Android package IDs with approved colon-separated
SHA-256 signing-certificate fingerprints. Serve these over the real identity
HTTPS domain; configure OS entitlements/associations and release certificate
rotation consistently. Android origins must exactly match the approved
android:apk-key-hash:<base64url SHA256 certificate hash> for the bound client.
iOS uses the reviewed HTTPS origin. No wildcard or implicit trust of Capacitor
local schemes or tenant subdomains is granted. The binding is not device
attestation and an app ID alone does not prove binary identity.

Backend tests cover software WebAuthn registration/assertion through HTTP,
cookie and bearer protected requests, expiry, refresh, logout, origin rejection,
CSRF/CORS, concurrent/replayed rotation, rollback, global/factor revocation and
populated-schema upgrades. Run scripts/verify.sh (Windows: scripts\\verify.cmd)
and its postgres mode. The latter uses FOUNDATION_TEST_POSTGRES when configured
or a disposable loopback-only cluster using installed PostgreSQL binaries. CI
has a separate PostgreSQL 16 service job. No Python or Node runtime is required.

Real browser/PWA and Capacitor iOS/Android builds must still pass physical
passkey, secure-storage, app/domain association and recovery journeys. Software
fixtures do not establish Touch ID, Face ID or physical YubiKey acceptance.

References: [Apple passkeys](https://developer.apple.com/documentation/authenticationservices/supporting-passkeys/),
[Android passkey origins](https://developer.android.com/identity/passkeys/create-passkeys),
[Capacitor configuration](https://capacitorjs.com/docs/config).
