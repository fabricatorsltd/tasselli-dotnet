# Passkeys and multi-factor authentication

Status: backend integrations supplied in **0.7.0**. Physical-device acceptance,
client bridges, product identity and deployment configuration remain host-owned.

Version 0.7.1 separates credential revisions from
session revocation, adds revoke-others and explicit management policy, and permits
opt-in encrypted login descriptions. These changes are not in published 0.7.0.
See [session policy, metadata and migration](mobile-authentication.md).

## Methods and consuming applications

Tasselli must offer optional integrations that consuming product hosts can
enable without implementing their own credential verification:

- Passkey login using WebAuthn/FIDO2, including platform authenticators unlocked
  with Touch ID, Face ID, Windows Hello or a device PIN.
- Roaming FIDO2 security keys, including compatible YubiKeys, for primary login
  or a required additional factor.
- TOTP second factors compatible with standards-based Authenticator applications.
- One-time recovery codes and secure factor replacement/revocation.
- Step-up authentication for operations requiring stronger or fresher assurance.

Passkey login is an additional primary authentication method. MFA is an orthogonal
policy applied to password, OIDC, passkey or other supported login flows. A touch
confirming presence alone does not prove user verification. Classify passkeys by
verified ceremony evidence and product policy; do not count every security-key
assertion as multi-factor authentication automatically.

Biometric matching stays on the authenticator. The backend verifies cryptographic
proof and user-verification flags; it does not receive face/fingerprint templates
or prove whether Touch ID, Face ID or a PIN unlocked a credential. TOTP is not
phishing-resistant assurance. Authenticator push approvals and proprietary YubiOTP
protocols are separate integrations, not implied by TOTP or FIDO2 support.

The consumer owns its user directory, identity authority, tenant/role policy,
supported client UI and deployment domains. Tasselli owns reusable contracts,
ceremony verification adapters, secure defaults and conformance tests. The shared
session lifecycle and transport integration are supplied in 0.7.0.
Hosts select/configure the adapter and bind
their user/policy model rather than inventing the security choreography.
Use established framework/library implementations; do not implement WebAuthn
cryptography from scratch or add a provider dependency before it is approved.

## Policy and authentication flow

Expose a method/capability catalog and explicit host configuration. The policy
resolves permitted methods, required assurance and freshness per user, tenant,
role and operation. Products may make MFA optional or mandatory. Disabled methods
must fail through direct API calls as well as disappear from the UI.

Model pending primary authentication, enrollment, factor verification and completed
authentication explicitly. Do not issue a normal authenticated session while a
required factor is pending. Challenges have a short expiry, cryptographic entropy,
single-use consumption and binding to the user/login intent, purpose and trusted
client context. Rate-limit attempts and return stable, non-enumerating errors.

Successful step-up records the achieved method/assurance, time and current session
binding. It is not a permanent role or a claim accepted from the client. Sensitive
operations recheck policy and session/factor revocation, including through MCP.

An OIDC login may satisfy policy through validated issuer-specific assurance
claims. Validate the token, issuer, audience and authentication context first;
do not trust arbitrary `amr`/`acr` strings or email equality. An insufficient or
stale upstream authentication requires an explicit supported step-up path.

## Credential and persistence contracts

Keep provider-neutral user/credential references, method metadata, challenge
stores, policy resolution, key protection and session integration separate from
verification providers. Products own their EF context and migrations, following
the existing configuration-per-entity pattern. No production in-memory store or
allow-all policy may substitute for transactional challenge/replay storage.

WebAuthn registration and assertion must validate challenge, ceremony type,
trusted RP ID/origin, signatures and required user presence/verification. Bind
credentials to the correct local user and identity authority. Store public-key
credential material and relevant authenticator metadata, never private keys or
biometric templates. Define counter and backup-state handling for synced passkeys;
do not assume every valid authenticator has a strictly increasing nonzero counter.

TOTP seeds require encryption at rest through the host's key-management provider,
with rotation and restricted access. Confirm a code before enrollment becomes
active. Verification uses an explicit bounded time window and atomic replay
protection so concurrent requests cannot consume the same accepted time step.
Tests use an injected clock and published algorithm vectors.

Recovery codes require adequate random entropy and hash-only storage. Consumption
is atomic and one-time. Regeneration revokes the previous set. Enrollment, adding
or removing a factor and recovery need a declared fresh-authentication policy,
audit and appropriate session invalidation. A password reset or magic link must
not silently bypass mandatory MFA or create a recovery downgrade. Since 0.29.0 a
host can opt in to replacing a lost factor from a Recovery session, new factor
first and with recovery codes still regenerated only at MultiFactor (see
[replace a lost factor](doc:strong-authentication#replace-a-lost-factor-from-a-recovery-session-0290)).

Do not log seeds, codes, attestation/assertion payloads or recovery material.
Public responses expose bounded enrollment/challenge data only. Preserve a safe
recovery path without relying on a single biometric device or security key.

## Managed cloud, dedicated instances and self-host

The product chooses its identity authority and RP/origin deployment contract.
Managed cloud and managed dedicated products may share central identity through
explicit federation. Business apps declare assurance requirements; they do
not create separate credential stores or substitute their own login authority.

Central cloud login should perform the ceremony at the configured identity origin;
dedicated tenant subdomains consume its authenticated result. Do not enable a
parent-domain RP ID or trust every tenant/custom origin implicitly. Self-host
owns local identity and registered origins/RP IDs. Optional cloud OIDC linking is
explicit and does not copy cloud credentials or grant local membership. Native
platform association and mobile-client claims require their own supported profile
and acceptance; a backend adapter alone does not implement native app UX.

## Development order and acceptance

Version **0.15.0** supplies dedicated OIDC primary reauthentication
and explicit AllowStepUpFromExistingSession for fresh local factor ceremonies.
See [action confirmation and reauthentication](content/action-confirmation.md).
This changes neither 0.14.0 nor existing session families automatically. Provider
capability, product live session admission and current operation authorization
remain required; a fresh primary IdP proof never implies local MFA.

Browser/PWA and **Capacitor iOS/Android** are confirmed target clients. See the
[mobile and session contract](mobile-authentication.md) for the implemented
opaque-token lifecycle, native association/origin configuration, transactions
and HTTP routes. Physical devices and Capacitor bridges still require product
acceptance. The backend packages do not supply a Face ID frontend or native bridge.

1. Finalize challenge/credential/policy/assurance contracts against the existing
   human-session ports, including recovery and revocation semantics.
2. Select approved WebAuthn and TOTP providers and implement optional adapters.
3. Add durable store integration and explicit EF configurations; products own
   migrations, key management and issuer/session binding.
4. Prove enrollment, login, step-up, revocation and recovery through a host fixture
   before consuming products expose these methods.

Required evidence includes invalid origins/RP IDs/signatures, expired/replayed
challenges, concurrent consumption, cross-user/authority isolation, disabled-method
bypass, missing user verification, TOTP vectors/drift/replay, encrypted seed storage,
recovery reuse, enrollment/revocation races, session invalidation and OIDC assurance
downgrade. Real database tests must prove transactional properties. Real browser
and supported authenticator tests are required before claiming Touch ID/Face ID
or physical-key interoperability. No frontend application is introduced by this plan.

References: [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/),
[FIDO passkeys](https://fidoalliance.org/passkeys/),
[TOTP RFC 6238](https://www.rfc-editor.org/rfc/rfc6238.html).
