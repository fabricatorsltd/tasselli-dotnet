# Reauthenticate before a sensitive action

Available since **0.15.0**. Reauthenticate an OIDC-only user or request fresh
factor proof without requiring a local password. The primitives in this guide
are released; the product still owns the action policy and atomic business effect.

## Current source boundaries

Tasselli contains `ConfirmationMode.Simple`, `ConfirmationMode.Password` and
`RequireAuthConfirmationError` in `Tasselli.Kernel.Common`, plus its error
serialization/status mapping. These are wire contracts, not enforcement.
There is no generic action challenge issuer/store, endpoint requirement or
confirmation interceptor shipped with them. StrongAuthentication supplies
freshness/assurance checks and purpose-bound authentication proofs separately.

### OIDC-only users: dedicated reauthentication

Supplied in **0.15.0**; version 0.14.0 still has Login/Link only.
`OidcLoginPurpose.Reauthenticate` uses a server-owned context binding the current
subject/session, session-binding hash, already linked issuer/subject and operation
hash. It never matches by email, registers an account or links a provider.
`IOidcReauthenticationAuthority` must recheck live admission before redirect,
at callback and atomically with its product completion/audit. A product must not
register an allow-all adapter or accept these context records from browser JSON.
Since **0.33.0** `AddTasselliIdentityOidcReauthentication` supplies such an
authority and the routes around it for Tasselli identity hosts, ending in a
Primary step-up proof: see
[reauthenticate through an external provider](/tasselli-dotnet/0.33.2/en/identity-http#reauthenticate-through-an-external-provider).

`OidcProvider.SupportsReauthentication` defaults to false. Opt in only after
validating the configured issuer's freshness capability. Missing capability or
authority fails with `Authentication.ReauthenticationUnavailable` before redirect;
callback rejection uses a no-store 403 `Authentication.ReauthenticationRejected`.
Cancellation/failure never clears the existing product session. No local password
is required, and unavailable methods must not produce a password/retry loop.

The bridge requests `prompt=login`, `max_age=0` and essential signed `auth_time`,
as specified by
[OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest).
It requires actual provider authentication within the requested age and no earlier
than the intent minus a 30-second clock tolerance. It allows at most 30 seconds of
future skew and clamps that timestamp to the current instant. Comparisons use
DateTimeOffset instants; persisted/transmitted proof times normalize to UTC.
New callback/token issuance or account selection alone is insufficient. Provider
`amr`/`acr` does not automatically establish local MFA or phishing resistance.
From 0.33.2 a provider with `ReauthenticationFreshness = RecentSession` is asked
only for the essential `auth_time` and accepts a provider session that signed in
within its `ReauthenticationMaximumSessionAge`, possibly before the intent: a
weaker guarantee for providers that cannot force a fresh login, such as Google.
See [choose the freshness](/tasselli-dotnet/0.33.2/en/identity-http#choose-the-freshness).

After validated primary identity, a trusted host can call
`CompletePrimaryStepUpAsync` with credential/session epochs captured before the
ceremony. The host supplies the validated primary actor, exact current session
binding and provider authentication time. A host authority completing a provider
reauthentication passes `verification.Freshness ==
OidcReauthenticationFreshness.RecentSession` to the overload with
`recentProviderSession` (0.33.2); the overload without it records a fresh-login
proof. This mints an audited one-use StepUp
proof, not a login proof, and cannot satisfy a stronger MFA policy. Redemption
rechecks current freshness, assurance, methods and epochs. The host's atomic
completion must still bind the operation hash and fence concurrent revocation;
generic Tasselli proofs alone do not authorize arbitrary business operations.

An enrolled passkey/TOTP can also renew proof freshness from an older admitted
session when `AuthenticationPolicy.AllowStepUpFromExistingSession` is explicitly
enabled. The host still validates the live session on every request; account
epochs, actual factor verification and proof freshness remain mandatory. This
opt-in does not relax enrollment, login or management freshness requirements.
Recovery is not an automatic sensitive-operation fallback. No path invalidates
all existing sessions implicitly. Live IdP and physical-device acceptance remain
separate from controlled protocol/software-authenticator tests.

## Bind authentication to the actual action

A trusted product chooses the required freshness and assurance, binds the proof
to the current user/session and canonical operation, and rechecks live permission
and resource state in its transaction. Account linking, registration and email
equality cannot establish this authority. Cancelling or failing reauthentication
must leave the current session intact and offer a supported method or a bounded
unavailable result.

A typed resource name confirms intent; it is not an authentication factor. A product
may require it in addition to recent authentication. Tasselli does not currently
ship a generic typed-name challenge store, action ticket, verification endpoint or
frontend interceptor. The legacy Simple/Password DTOs alone do not enforce one.
Keep business confirmation in the product until an explicit reusable contract ships.

From **0.24.0** a product can instead open a short
[session elevation](/tasselli-dotnet/0.33.2/en/strong-authentication#session-elevation) with one
step-up proof, so the sensitive calls of the next few minutes pass
RequireCurrentAssuranceAsync without a new prompt. An elevation proves recent
authentication on that session only; it is not bound to an operation. Keep a
per-operation proof redeemed with RedeemAsync, and call
RequireCurrentAssuranceAsync(false), for actions such as an ownership transfer
that must not ride an open window.

From **0.25.0** an endpoint can declare the freshness and assurance it needs
with RequireTasselliAssurance, and the client sends a step-up proof in the
`X-Tasselli-Step-Up` header; Tasselli redeems it after authorization, once
per request. See [combine permission and assurance](/tasselli-dotnet/0.33.2/en/authorization#combine-permission-and-assurance).
Binding the proof to the canonical operation stays with the product.

## Integration checks

Test same-identity freshness, wrong identity with matching email, expired and future
authentication, cancellation, revoked sessions and changed authority. Verify that
a proof cannot cross users, sessions or operations, or weaken the selected MFA
policy. Exercise rollback, concurrent revocation and lost-response recovery in the
product transaction. No global session invalidation follows implicitly from
confirming an action.

Continue with [external login](/tasselli-dotnet/0.33.2/en/oidc-login), [strong authentication](/tasselli-dotnet/0.33.2/en/strong-authentication)
and [request protection](/tasselli-dotnet/0.33.2/en/request-security).
