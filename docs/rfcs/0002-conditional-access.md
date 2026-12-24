# RFC 0002: Conditional access with network zones

- Status: Implemented
- Target version: 0.34.0
- Created: 2026-12-04
- Discussion: None (moved from docs/engineering)
- Tracking issue: [#3](https://github.com/fabricatorsltd/tasselli-dotnet/issues/3)
- Supersedes: None
- Superseded by: None

## Summary

This RFC adds named network zones and a deterministic access policy. A host
declares where the client address comes from, names the networks it trusts,
such as an office or a VPN egress, and writes rules that add friction
depending on the zone: require a second factor, require a fresh step-up, or
deny. The policy runs at login, session refresh, tenant entry and step-up. Since
0.39.0 a host can also apply it to every request of a session; that is an option,
off by default. Version 0.34.0 also adds manual and standing source
blocks, tenant deny zones and deny-only country conditions through a
host-supplied resolver. Rules only add friction; two opt-in relaxations, a
remembered second factor (in a zone or on any network) and a longer step-up
inside a zone, are separate options behind acknowledgements and also ship in
0.34.0. The Kit side ships with it, after the Kit side of RFC 0001.

## Motivation

Applications built on Tasselli often serve people who work from a known
office network one day and from home, a hotel or a phone the next.
Administrators want to treat these cases differently: a second factor every
time outside the office, a refusal for an administrative role outside the
corporate VPN, or a block on an address range that is running credential
stuffing against the login.

Tasselli has none of this today. Access context records the client address
but, by design, never allows, denies or steps up a request. The only network
allow-list, `CredentialNetworkPolicy`, covers API credentials. A host that
needs network-aware access writes its own middleware, and has to get several
details right on its own: which address to trust when it arrives through
proxies and the BFF, where in the pipeline to run so a refused request reads
nothing, what to do when the address is missing, and how to refuse a login
without revealing that the password was right.

Putting the policy in Tasselli gives every host the same address rules,
fail-closed defaults, validation limits, audit events and refusal answers,
composed with the MFA and step-up policy that Tasselli already enforces.

## Guide-level explanation

A host that serves its users through the Kit BFF declares that the client
address comes from the BFF, names its office network and requires a second
factor outside it. It also blocks an address range that has been guessing
passwords. `AddTasselliAccess` registers the policy, as
`AddTasselliActionConfirmation` registers action confirmation, and installs
the access gate at the front of the pipeline.

```csharp
builder.Services.AddTasselliAccess(access =>
{
    access.AddressSource = ClientAddressSource.BffAuthenticated;
    access.BffPeers = ["10.20.0.0/24"];
    access.AuthorizeHostAdmin = (http, ct) =>
        ValueTask.FromResult(http.User.IsInRole("security-admin"));
    access.HostZones =
    [
        new NetworkZone(
            "main-office",
            "Main office",
            ["203.0.113.0/24", "2001:db8:1200::/48"]),
    ];
    access.HostRules =
    [
        new AccessRule(
            "mfa-outside-office",
            AccessPoint.Login,
            AccessOutcome.RequireMultiFactor)
        {
            Zone = ZoneCondition.OutsideAll,
        },
        new AccessRule(
            "admins-in-office",
            AccessPoint.Login | AccessPoint.StepUp,
            AccessOutcome.Deny)
        {
            Zone = ZoneCondition.OutsideAll,
            SubjectRoles = ["admin"],
        },
    ];
    access.StandingBlocks =
    [
        new StandingBlock(
            "stuffing-2026-12",
            "Credential stuffing against the login",
            ["198.51.100.0/24"]),
    ];
});
```

With these options:

- The address is the one the BFF forwards with a valid secret, and only when
  the BFF connects from `10.20.0.0/24`. A request without a valid proof has no
  address, and a missing address is outside every zone.
- A user signing in from the office matches no rule. Login works as today:
  a user with an enrolled factor still presents it.
- A user signing in from anywhere else matches `mfa-outside-office`. A user
  without a factor is treated as MFA required for this login: a restricted
  setup session, or `Authentication.MfaSetupRequired` when
  `RestrictSetupRequiredSessions` is off.
- A user with the `admin` role is refused outside the office, at login and
  at step-up. At login the refusal comes after the second factor, or looks
  like a wrong password for a user without one.
- A request from `198.51.100.0/24` is refused on every identity route without
  a session before any credential or account is read, and gets the answer
  that route gives a wrong credential. At refresh it gets 401
  `Authentication.InvalidSession` without its token being read, and nothing
  is revoked.

A block that should end on its own is added at runtime instead, through
`PUT /access/blocks/{id}` with a reason and an expiry at most 90 days away,
by a caller that `AuthorizeHostAdmin` admits.
Signed-in users see the zone they are in on the Kit security panel, for
example "Recognized network: Main office".

## Reference-level explanation

Not implemented. Version 0.33.3, and `main` with RFC 0001 action
confirmation, have no network zones and no access policy; every rule below
is new unless a path is cited as existing. The Kit side ships with
Tasselli 0.34.0, after the Kit side of RFC 0001.

### Scope

In scope: named network zones, a deterministic access policy evaluated at
login, session refresh, tenant entry and step-up, audit and detection
signals, the wire fields the Kit reads, and two opt-in relaxations:
a remembered second factor and a longer step-up inside a zone. Out of scope:
device compliance or MDM posture, a bundled geolocation or ASN database, risk
scoring by machine learning, pinning a session to the address it started from, and
API credentials (they keep their own allow-list, see below).

### Background: current source boundaries

- MFA policy: `TasselliMfaOptions` in
  `src/Tasselli.Authentication/TasselliIdentityOptions.cs` (`Required`,
  `RequiredRoles`, `TenantRoles`, `EnforceFrom`,
  `RestrictSetupRequiredSessions`, `SetupSessionLifetime`, `AllowedFactors`),
  resolved per subject into `MfaPolicy` by `IIdentityPolicyProvider`
  (`src/Tasselli.Application/Security/StrongAuthentication/IdentityPolicyContracts.cs`).
  A registered provider replaces the options entirely, with no merge.
- Login requirement: `TasselliAuthenticationPolicy.AuthorizeAsync` in
  `src/Tasselli.Authentication/AuthenticationPolicyEvaluator.cs` returns
  `RequiredAssurance = Recovery` for `AuthenticationOperation.Login` whenever
  the subject has a factor, `Primary` otherwise. `LoginFlowService`
  (`src/Tasselli.Authentication/LoginFlowService.cs`, private
  `MethodsAsync`, through the registered `IStrongAuthenticationAuthority`)
  turns that into `LoginStepStatus.SecondFactorRequired`. So an enrolled
  subject always presents a factor at login today, whether MFA is "required"
  or not; "required" governs enrollment (SetupRequired restricted session).
- Blocked accounts (`AccountResolutionStatus.Blocked`) are the precedent for
  a refusal at login: the subject gets the same second-factor offer as an
  active one and `Authentication.AccountBlocked` only after the factor, but
  a subject without a factor gets it at once, after the password.
- Step-up: `AuthenticationOperation.StepUp` asks MultiFactor when a factor is
  enrolled, within `StepUpMaximumAge` (default 10 minutes, 30 seconds to 1 day).
  Proofs are minted by `/step-up/totp/complete`, `/step-up/passkey/complete`,
  `/reauthentication/password` and the `/reauthentication/external/*` routes.
  Endpoints declare
  `RequireTasselliAssurance(level, maximumAge, allowElevation)`
  (`src/Tasselli.Authentication.AspNetCore/TasselliAssurance.cs`), whose
  wrapper folds every entry (strictest level, shortest age) with the internal
  `AssuranceFold` (`src/Tasselli.Authentication/AssuranceFold.cs`), which action
  confirmation reuses; the proof travels in `X-Tasselli-Step-Up` and is never
  accepted inside impersonation. `/elevate` opens an elevation window
  (`ElevationLifetime`, off by default). Session raise after enrollment (0.32.0)
  and OIDC reauthentication (0.33.0) are documented in
  `docs/content/identity-http.md`. Since 0.33.2 a provider may accept a recent
  provider session (`ReauthenticationFreshness = RecentSession`,
  `ReauthenticationMaximumSessionAge`); the proof is marked
  `RecentProviderSession` and its age counts from the provider's `auth_time`.
- Action confirmation (RFC 0001, on `main` for 0.34.0):
  `RequireTasselliActionConfirmation`
  (`src/Tasselli.Authentication.AspNetCore/TasselliActionConfirmation.cs`,
  `ActionConfirmationFilter.cs`, `ActionConfirmationEndpoints.cs`) answers a
  403 challenge whose `assurance` is the fold of the action's `Assurance`,
  the endpoint and group metadata and the host step-up policy.
  `POST /action-confirmations/verify` redeems the step-up proof, or accepts
  the session's own authentication or, with `AllowElevation`, its elevation
  window, and mints a one-use ticket that lives `TicketLifetime` (2 minutes
  by default, never above `StepUpMaximumAge`). The filter checks the ticket
  on the resumed request and the handler spends it with
  `ConsumeTasselliActionTicketAsync`. The assurance wrapper stands aside on
  such an endpoint, impersonation is refused there
  (`ImpersonationActions.ActionConfirmation`), and
  `UseTasselliActionConfirmation` sits after routing. Its store failure is a
  plain `Error.Failure` written with an explicit 503, and its sweep is a
  hosted service in the AspNetCore package
  (`docs/content/action-confirmation.md`).
- Tenants: `TenantMfaMode` (`Optional`, `RequiredForRoles`,
  `RequiredForEveryone`) is product data returned by
  `IAuthenticationFactsSource.GetTenantAsync`
  (`src/Tasselli.Application/Security/StrongAuthentication/AuthenticationFacts.cs`).
  Tasselli does not store tenant settings. Tenant MFA is enforced per request
  where the product calls `RequireTasselliTenantMfaAsync(tenantId)`
  (`TasselliAssurance.cs`, over
  `AuthenticationPolicyEvaluator.RequireTenantMfaAsync`), not at login: login
  has no tenant. It throws 403 `Authentication.AccessDenied`, 403
  `Authentication.MfaSetupRequired` or 401 `Authentication.MfaLoginRequired`,
  plain errors with no reason member.
- Session context: `POST /session-context` (`MapTasselliSessionContext`,
  `src/Tasselli.Authentication.AspNetCore/SessionAssertions.cs`) selects a
  product context through `ISessionClaimsSource.CanSelectContextAsync`; a
  refused selection is 403 `Authentication.AccessDenied`, and a context the
  source no longer allows is cleared at refresh. The context id is opaque:
  Tasselli does not know whether a context is a tenant.
- Refresh: `/refresh` (`SessionEndpoints.cs`) answers errors as
  `{ code, traceId }` through its own `HandleAsync`, which maps a few codes
  to 400, 403 and 409 and every other code to 401. A revoked or unknown
  session answers 401 `Authentication.InvalidSession`. Session ends are
  published through `ISessionEndChannel` with a `SessionEndReasons`
  constant (`SessionEndContracts.cs`); the audit codes
  `Authentication.SessionRevoked`, `.OtherSessionsRevoked` and
  `.AllSessionsRevoked` carry no reason.
- Client address: `GetClientIp` (`src/Tasselli.Kernel.AspNetCore/ClientIpExtensions.cs`)
  returns `Connection.RemoteIpAddress`. `UseBffClientIp`
  (`src/Tasselli.Kernel.AspNetCore/BffClientIpMiddleware.cs`) replaces it
  only when the secret header (`SecretHeaderName`, default `X-Bff-Secret`)
  matches and the address header (`ClientIpHeaderName`, default
  `X-Bff-Client-IP`, both in `BffClientIpOptions.cs`) holds one valid
  address, and records `BffClientIpFeature(ForwardingEnabled,
  AuthenticatedAddress)`. When forwarding is enabled and the proof fails,
  `RemoteIpAddress` stays the socket peer (the BFF itself or a direct
  caller). `CreateForwardedHeadersOptions` refuses `X-Forwarded-For`, so
  behind a plain proxy the address is the proxy.
- CIDR parsing precedent: `CredentialNetworks`
  (`src/Tasselli.Authentication/CredentialNetworks.cs`) for
  `CredentialNetworkPolicy`: at most 64 entries of at most 64 characters, no
  `%` scope, canonical base address, IPv4-mapped IPv6 normalized, null
  address denies. `RequestCorrelation.TrustedNetworks` rejects `/0`.
- Access context (`docs/content/access-context.md`) records IP, user agent and
  labels next to `authentication_audit` rows and states that this data never
  allows, denies or steps up a request. That stays true: the policy reads the
  live trusted address, never access-context rows.
- Audit: an `authentication_audit` row (`AuthenticationAuditRecord`) holds
  only the authority hash, account key, event code, instant and actor key,
  written by the private `AddAuditAsync` of
  `EfStrongAuthenticationStore<TContext>`. Details live in detail tables,
  `authentication_audit_inspection` and, since RFC 0001,
  `authentication_audit_action`. `AccessAuditContent.ComputeHash`
  (`src/Tasselli.Auditing/AccessAuditContent.cs`) always writes the
  inspection digest as a nullable hash, and appends the action digest only
  when it is set, so hashes sealed before RFC 0001 stay valid.
- Detection: `ISecuritySignalWriter`
  (`src/Tasselli.Application/Security/Detection/SignalContracts.cs`) and the
  decoy rules (`docs/content/intrusion-detection.md`). A `SecuritySignal`
  has no count member; its `Detail` holds at most 400 UTF-8 bytes, and the
  dispatcher collapses signals into alerts by deduplication key and window.
  Rules match `[a-z0-9]+(\.[a-z0-9-]+)+` under the reserved prefixes
  (`SecurityRules.cs`). Counters live on the `Tasselli.Authentication`
  meter, as the `tasselli.action.*` ones do. There is no new-country or
  impossible-travel detection in Tasselli; the only mention is a product
  `IAccessContextObserver` example in `access-context.md`.
- Wire: `AuthenticationStateV2` (`src/Tasselli.Authentication/AuthenticationStateService.cs`),
  additive members only. `features` (0.34.0) is the precedent for a member
  that the identity route sets, never `ReadAsync`, and omits when null.
  `/state?tenantId=` reads one tenant through `GetTenantAsync`. Kit 0.4.5
  `parseState` (Kit repository:
  `packages/tasselli-sveltekit-bff/src/session.ts`) builds its snapshot from
  known members, so new optional members are ignored by old Kits. The Kit
  BFF sets `X-Bff-Client-IP` from `event.getClientAddress()` (Kit
  repository: `packages/tasselli-sveltekit-bff/src/transport.ts`).
- Epochs: `LoginEpoch(SecurityVersion, SessionVersion, CredentialVersion)`;
  `SecurityVersion` is bumped by factor writes
  (`src/Tasselli.Authentication.EntityFrameworkCore/EfFactorOperations.cs`) and
  by password writes that revoke (`EfPasswordOperations.cs`). Renaming a
  factor (`PATCH /factors/{factorId}`, 0.34.0) bumps nothing. Factors report
  `lastUsedAt`, set when a passkey or TOTP completes a sign-in or step-up.
- Sessions: `SessionAuthentication.Method` is a `StrongAuthenticationMethods`
  value, which is also the `/state` method vocabulary; the session's
  authentication is stored protected in one column
  (`InteractiveSessionRecord.ProtectedAuthentication`). Session cookies take
  `SessionHttpOptions.CookiePrefix` (default `__Host-tasselli-`).
- No server-issued device token exists; `SessionLoginInformation` device
  labels are client-reported and untrusted.

### Decisions

Settled during review, so no longer open:

- Tenant zones live in a Tasselli store, so validation and audit are the
  same for every host; `IAccessZoneSource` lets a product that already owns
  the data supply it instead (see [Zones](#zones)).
- A host relaxation never applies in a tenant that did not opt in; tenant
  rules only add friction to host relaxations (see
  [The remembered factor inside a zone](#the-remembered-factor-inside-a-zone)).
- Audit records non-`Allow` decisions and `Allow` decisions that used a
  relaxation; metrics count every decision.
- Refresh re-evaluation is on by default.
- Zone prefixes stay at least IPv4 `/16` and IPv6 `/48`; `AllowWideZones`
  and `AllowPrivateRanges` are the host-only escapes.
- A remembered factor lasts 7 days by default and 30 days at most.
- A remembered factor may also be network-free (`AnyNetwork`), behind its own
  acknowledgement; a login inside a listed zone still gets the zone-bound
  grant.
- `ZoneStepUp { AcknowledgeWeakerStepUp, Zones, MaximumAge }` replaces a bare
  age: the longer age applies to the session's authentication time and to the
  start of an elevation window, each recorded with its zone.
- `DELETE /remembered-factors` removes only the grant the device presents;
  `DELETE /remembered-factors/all` removes every grant and asks a fresh
  factor.
- Relaxations ship in 0.34.0.
- A Deny before a session is the generic `Authentication.AccessDenied` or
  the route's wrong-credential answer; `access.reason` in `/state` is set
  only for a session refused at tenant entry.
- A block raises one detection signal per hour, on its first hit in that
  hour; the hit count goes to metrics and to the hourly audit row, and the
  alert's update `Count` counts signals, not hits.
- A tenant may set `AllowOnlyCountries`, audited and visible in the
  tenant's own admin view.
- Standing blocks have no hard cap; startup warns above 100,000 entries and
  reports the build time.

Settled when the design was mapped onto the code:

- Admin routes call host-supplied predicates: `AuthorizeTenantAdmin` for
  every tenant route and `AuthorizeHostAdmin` for host data; mapping fails
  at start without the one a route needs.
- The gate resolves the address and the pre-session decision and refuses
  nothing; each route consults the decision before it reads its body, and
  `/refresh` consults only blocks there. The result can be `Unavailable`
  (503). Host rules at `Anonymous` may only `Deny`. The gate and its
  feature exist whenever `AddTasselliAccess` is registered.
- Host zones are invisible to tenants unless marked `TenantReferable`; the
  tenant test route is rate limited by `ZoneTestLimit`.
- The policy types and the evaluator live in `Tasselli.Authentication`; the
  options, gate and routes in the AspNetCore package.
- Challenge issuance and verification of action confirmation are `StepUp`
  points; the access age is one more entry in the assurance fold; the
  ticket check and the consume do not evaluate again, except inside a tenant
  of [RFC 0017](0017-tenant-isolation.md). `ActionChallenge` gains
  `TenantId`.
- A `RequireFreshStepUp` age bounds a `RecentProviderSession` proof from
  its `auth_time`, and an elevation window accepted under `allowElevation`.
- The tenant of a `StepUp` point is the explicit tenant of
  `RequireTasselliAssurance` or `RequireTasselliTenantMfaAsync`, the action's
  admitted tenant, and only otherwise the selected session context.
  Membership is checked before any tenant store read. One tenant delegate
  per endpoint, a null result falling back to the context.
  `RequireTasselliTenantMfaAsync` redeems a step-up proof itself on an
  endpoint without the assurance conventions.
- Impersonation start is a `StepUp` point, evaluated by the route's wrapper
  for the staff and again in the handler with the target; `AccessRequest`
  carries the staff's roles in `ActorRoles`.
- Refresh is decided in a callback inside `RefreshAsync`, after the
  principal read and before rotation; `/elevate` likewise inside
  `ElevateAsync`, before the proof is consumed.
- At refresh only host outcomes end or refuse a session: a host Deny answers
  401 `Authentication.InvalidSession`, writes
  `Authentication.SessionRevoked` and ends with
  `SessionEndReasons.AccessPolicy`; a tenant non-`Allow` outcome clears the
  selected context. A block at refresh answers `InvalidSession` without
  reading the token. 401 and 403 refusals carry no reason member, and
  `access.reason` is read from `/state?tenantId=`.
- `Authentication.AccessPolicyUnavailable` is a Kernel record that
  `ErrorHttpStatus` maps to 503; the wrapper, the action filter and the
  session routes pass 503 explicitly. A Deny at `/elevate`, the assurance
  wrapper and the action filter is 403 `Authentication.AccessDenied`,
  before any proof is redeemed.
- The policy is registered with `AddTasselliAccess`.
- Audit detail goes in `authentication_audit_access`, appended to the chain
  hash under its own tag only when present; refusals before a subject is
  known are audited once per block or country and hour, per node.
- Block and country signals carry the block or country as `PlacementKey`
  and no source partition; metrics use the `Tasselli.Authentication` meter.
- `/state.access` is set by the identity route, as `features` is.
- A remembered-factor session keeps the factor kind as its method and gets a
  `RememberedFactorId` marker inside its protected authentication.
- The tenant opt-in is `acceptRelaxations`, allowed only with
  `AllowTenantRelaxation`.
- `IAccessZoneSource` snapshots are validated like the store, keep the last
  good snapshot for 5 minutes, and are audited once per change across
  nodes; the tenant zone routes are not mapped with a source.
- Under `AllowOnlyCountries`, a failed country resolution answers 503
  `Authentication.AccessPolicyUnavailable` at every point and revokes
  nothing; no country is a Deny.
- A personal access token for a subject that a zone-based host Deny rule
  covers needs an `AllowList` inside the zones that rule admits.
- A host `RequireMultiFactor` at refresh revokes the session family before
  it answers `MfaLoginRequired`.
- Audit rows of refusals without a subject hash only the block or country,
  the hour, the hit count and the overflow; source partitions are in an
  unhashed side table, written only with IP capture on.
- Where a session exists, subject roles come from the session principal;
  the facts source only where none exists. Tenant roles come from
  `GetTenantAsync`.
- `AddTasselliAccess` replaces the `CredentialService` registration with a
  factory, so the token check cannot be skipped by constructor choice.
- Tenant country lists have their own route and reserved row; a dangling
  zone reference makes the tenant answer 503.
- The session `/login` route is a `Login` point.
- New tables take plural names and a configuration class each, as the
  existing ones do; periodic work runs in a hosted service in the AspNetCore
  package.

### Model and public API

#### Address source

```csharp
public enum ClientAddressSource { Undeclared = 0, SocketPeer = 1, BffAuthenticated = 2 }

public sealed class TasselliAccessOptions
{
    public ClientAddressSource AddressSource { get; set; }          // must be declared
    public ImmutableArray<string> InfrastructureNetworks { get; set; } = []; // never match a zone
    public ImmutableArray<string> BffPeers { get; set; } = [];      // required with BffAuthenticated
    public BffClientIpOptions? BffClientIp { get; set; }            // null: bound from the Network section
    public Func<HttpContext, string, CancellationToken, ValueTask<bool>>? AuthorizeTenantAdmin { get; set; } // caller administers tenantId
    public Func<HttpContext, CancellationToken, ValueTask<bool>>? AuthorizeHostAdmin { get; set; }           // caller administers host data
    public AttemptLimit ZoneTestLimit { get; set; } = new(TimeSpan.FromMinutes(1), 30); // POST /access/zones/test
    public bool AllowPrivateRanges { get; set; }                    // off
    public bool AllowWideZones { get; set; }                        // off
    public ImmutableArray<NetworkZone> HostZones { get; set; } = []; // host-global
    public ImmutableArray<AccessRule> HostRules { get; set; } = [];
    public bool AllowTenantZones { get; set; }                      // off
    public bool AllowTenantRelaxation { get; set; }                 // off: no tenant can opt in; needs AllowTenantZones
    public bool ReevaluateOnRefresh { get; set; } = true;
    public bool EvaluateEveryRequest { get; set; }                  // off (0.39.0)
    public RememberedFactorOptions? RememberedFactor { get; set; }  // null: off
    public ZoneStepUpOptions? ZoneStepUp { get; set; }              // null: off
    public ImmutableArray<StandingBlock> StandingBlocks { get; set; } = []; // no expiry, no count cap
    public CountryConditions? Countries { get; set; }               // null: off; needs ICountryResolver
    public bool AutoInstallGate { get; set; } = true;               // false: the host calls UseTasselliAccessGate
}

public sealed record CountryConditions(
    ImmutableArray<string> DenyCountries,      // ISO 3166-1 alpha-2, unknown does not match
    ImmutableArray<string> AllowOnlyCountries); // empty: off; unknown is denied

public interface ICountryResolver           // host supplied; no geolocation database is bundled
{
    ValueTask<string?> ResolveAsync(IPAddress address, CancellationToken ct);
}
```

Packages. `CredentialService` and `LoginFlowService` live in
`Tasselli.Authentication`, which has no ASP.NET Core reference, while the
options above hold `HttpContext` delegates and `BffClientIpOptions`. So:

- `Tasselli.Authentication` holds the policy itself: `NetworkZone`,
  `TenantNetworkZone`, `AccessRule`, the enums, `AccessDecision`,
  `AccessRequest`, `SourceBlock`, `StandingBlock`, `CountryConditions`,
  `ICountryResolver`, `IAccessZoneSource`, `IAccessPolicyEvaluator` and
  its implementation, and the store port. The evaluator reads an
  `AccessPolicySnapshot` (host zones, rules, blocks, countries) that the
  AspNetCore registration builds from the options.
- `Tasselli.Authentication.AspNetCore` holds `TasselliAccessOptions`,
  `AddTasselliAccess`, the address resolution, the gate, the routes and the
  admin predicates.
- `Tasselli.Authentication.EntityFrameworkCore` implements the store.
- `CredentialService` gains a constructor that also takes an
  `IAccessCoverage` (implemented by the evaluator over the snapshot) and an
  `IAuthenticationFactsSource`. Its operation is
  `ImmutableArray<NetworkZone>? CoveringZones(ImmutableArray<string> roles)`:
  null when no host rule covers those roles, otherwise the host zones that
  every covering rule admits; and `bool AnyCoverage`, true when at least
  one host rule could cover some owner (see the token bullet in
  [Composition with existing policy](#composition-with-existing-policy)).
  `AddTasselliCredentials` registers `CredentialService` with
  `AddScoped<CredentialService>()` (`CredentialService.cs`, line 456), and
  the container picks the longest constructor it can satisfy, so a second
  optional constructor would lose the coverage whenever the decoy one wins.
  `AddTasselliAccess` therefore replaces that registration with a factory
  that passes the decoys, the attempt observers, the coverage and the facts
  source, as `PasswordCredentialService` is registered
  (`PasswordCredentialOptions.cs`, line 232), and a start check fails when
  access is registered and the resolved `CredentialService` holds no
  coverage. Hosts that never register access keep today's constructors and
  behaviour.

The gate resolves the access address once per request and exposes it as
`AccessGateFeature.Address` (`IPAddress?`): `BffAuthenticated`
returns `BffClientIpFeature.AuthenticatedAddress`, never the peer, and only when
the TCP peer that presented the proof is in `BffPeers`. The middleware
overwrites `RemoteIpAddress`, so `BffClientIpFeature`, a positional record
(`BffClientIpMiddleware.cs`, line 14), gains an `init` property `Peer` recording
the original socket peer, not a constructor parameter, so the record stays
source and binary compatible; `SocketPeer` returns `RemoteIpAddress` only when
no `BffClientIpFeature` with `ForwardingEnabled` is present; `Undeclared` fails
at start whenever `AddTasselliAccess` is registered. An address in
`InfrastructureNetworks`, with a scope id, or unparsable is null. Null is
outside every zone. Blocks only deny, so when the address is null but the gate
knows the socket peer (the peer under `SocketPeer`, or a peer outside
`BffPeers` under `BffAuthenticated`), blocks match that peer, normalized; zone
rules and countries still see null. Startup refuses an `InfrastructureNetworks`
or `BffPeers` entry wider than IPv4 `/8` or IPv6 `/32`.

#### Gate position in the request pipeline

Today the order is only stated in comments (`AccessContextMiddleware.cs`,
line 14: after `UseBffClientIp`). For access it is enforced.

The gate refuses nothing. It resolves the access address and the
pre-session decision, stores them in an `AccessGateFeature`, and calls the
next middleware. A refusal must have the shape of the route that refuses,
and the identity prefix is configurable, so the routes refuse, not the
gate:

```csharp
public enum PreSessionStatus { Allow = 0, Deny = 1, Unavailable = 2 }

public sealed record PreSessionResult(PreSessionStatus Status, AccessDecision? Decision);

public sealed class AccessGateFeature
{
    public IPAddress? Address { get; }        // the resolved access address
    // Blocks only: no country resolution, no rule.
    public PreSessionResult Blocks { get; }
    // Blocks, host country conditions and host rules at this point; memoized per point.
    public ValueTask<PreSessionResult> PreSessionAsync(AccessPoint point, CancellationToken ct);
}
```

`Blocks` is an in-memory lookup over the block snapshot, computed by the gate;
it is `Unavailable` once the runtime block snapshot is older than 5 minutes (see
[Country conditions, deny only (0.34)](#country-conditions-deny-only-034)).
`PreSessionAsync(point)` folds the block result, the host country conditions and
the host rules that name that point and have no `SubjectRoles`; it calls
`ICountryResolver` only when a route asks, so product requests never resolve a
country unless `EvaluateEveryRequest` is on. `Unavailable` answers 503 `Authentication.AccessPolicyUnavailable` on
every route. Every route without a session, the login routes included, consults
`PreSessionAsync(AccessPoint.Anonymous)` before it reads its body, an account or
an attempt window; `Login` rules run later, in the login flow, so a Deny for a
subject with a factor still comes after the factor. `/refresh` consults only
`Blocks` before its body, counted as a `Refresh` decision when it refuses; the host country conditions and rules at refresh run
later, at the `Refresh` point inside `RefreshAsync` (see [Session behavior when
the address changes](#session-behavior-when-the-address-changes)). Validation
refuses a host rule whose `Points` include `Anonymous` with an outcome other
than `Deny` (`Authentication.InvalidAccessRule`): a request without a session
has no factor to ask for.

- Default order. When `AddTasselliAccess` is registered, it adds an
  `IStartupFilter`, as `CorrelationStartupFilter` (`RequestCorrelation.cs`,
  line 444) and the drill filter (`SecurityDrillRegistration.cs`) do, whether
  or not zones, blocks or countries are configured yet: runtime blocks and
  tenant deny zones are created over HTTP later and must never find the
  gate missing. It prepends, outside everything in `Program.cs`, the address
  resolution for the declared `AddressSource` and then the gate, so the gate
  runs before `UseRouting`, authentication and
  `UseTasselliActionConfirmation`.
- The address resolution under `BffAuthenticated` is the BFF middleware with
  `TasselliAccessOptions.BffClientIp`, or, when null, the options bound
  from the `Network` section that `UseBffClientIp(configuration)` reads.
  Startup fails under `BffAuthenticated` when those options do not enable
  forwarding. `UseBffClientIp` is idempotent since 0.33.1
  (`BffClientIpMiddleware.cs`, lines 59-62): the first run wins, so a host
  that also calls `UseBffClientIp(options)` with other options gets the
  gate's. The guide says to pass the same options to both, or to set
  `BffClientIp` and drop the host's own call.
- Under `SocketPeer` the gate runs before any host `UseBffClientIp`, so it
  never sees a feature that middleware adds later. Startup fails under
  `SocketPeer` when the bound `Network` options enable forwarding, and an
  evaluation point that finds a `BffClientIpFeature` with
  `ForwardingEnabled` under `SocketPeer` logs an error and emits
  `tasselli.access.gate.late` once per process, as a late gate does, and
  treats the address as null.
- Under either source startup fails when `ASPNETCORE_FORWARDEDHEADERS_ENABLED`
  is on: the web host defaults then install the forwarded-headers middleware
  with no known proxy outside every startup filter. A request that carries an
  original-for header (`X-Original-For`, and the `OriginalForHeaderName` set
  with `Configure<ForwardedHeadersOptions>`) has a peer a forwarded-headers
  middleware replaced, so every point answers 503; the BFF must strip a
  client `X-Original-For`.
- `AutoInstallGate = false` lets a host place `UseTasselliAccessGate()` itself.
  The host then calls `UseRouting()` explicitly after it, because
  `WebApplication` otherwise inserts routing first and every request finds the
  gate late.
- Late detection, for that case: on each request the gate checks whether
  routing ran (`GetEndpoint() != null`), authentication ran
  (`IAuthenticateResultFeature` present) or the response started. Any of them
  writes one error log per process and `tasselli.access.gate.late`, and every
  point of that request answers 503 `Authentication.AccessPolicyUnavailable`,
  in production too; in Development it throws with the fix.
- Fail closed without the gate: whenever `AddTasselliAccess` is registered,
  every evaluation point requires the `AccessGateFeature`. The points are the
  login routes (`/login/{profile}/*`: password, second factor, recovery,
  passkey, email link request and redemption, and the OIDC login callback
  under `/login/browser/oidc`), `/passkey-login/*`, the password reset
  routes (`/password-reset/{profile}/*`), the session `/login`, `/refresh`
  and `/elevate`, the step-up and reauthentication routes,
  `/session-context`, impersonation start (`POST /impersonation/{profile}`),
  the assurance wrapper, the action confirmation filter and
  `POST /action-confirmations/verify`, and `RequireTasselliTenantMfaAsync`.
  Without the feature they answer 503
  `Authentication.AccessPolicyUnavailable`, log an error once per process and
  emit `tasselli.access.gate.missing` once per process; they never proceed
  unchecked. A host that does not register `AddTasselliAccess` keeps today's
  behaviour, so the addition is patch safe.

These refusals leave through four different writers, and each must produce
the same status:

- The identity routes (the login, passkey login and password reset routes, the
  step-up and reauthentication routes, `/session-context`, impersonation start
  and the admin routes) go through `IdentityEndpoints.HandleAsync`, whose
  `Describe` already maps `Authentication.AccessDenied` to 403 and lets unmapped
  codes reach the host exception handler. `Describe` gains
  `Authentication.AccessPolicyUnavailable` (503),
  `Authentication.InvalidNetworkZone` (400) and
  `Authentication.InvalidAccessRule` (400), so admin input errors never become
  500.
- The session routes (`/login`, `/refresh`, `/elevate`) go through
  `SessionEndpoints.HandleAsync`, which answers `{ code, traceId }`, takes
  per-route code lists for 400 and 409, and maps every other unlisted code
  to 401. It gains a per-route forbidden list and lists
  `AccessPolicyUnavailable` as 503. `/elevate` and the session `/login` list
  `Authentication.AccessDenied` as 403, and the session `/login` also lists
  `Authentication.MfaSetupRequired` as 403, as every other route answers it;
  `/refresh` does not, because other
  refusals already reach it as 401, and a Deny at refresh answers 401
  `Authentication.InvalidSession`.
- The assurance wrapper and the action confirmation filter write through
  their denial writers (`TasselliDenials.WriteAsync` or the host's
  `WriteDenial`), which take an explicit status
  (`TasselliAssurance.cs`, lines 553-562; `ActionConfirmationFilter.cs`,
  line 572). They pass 403 for `AccessDenied` and 503 for
  `AccessPolicyUnavailable`.
- `RequireTasselliTenantMfaAsync` throws into product code, whose status comes
  from `TasselliExceptionHandler` and `ErrorHttpStatus.Resolve(ClientError)`.
  `ErrorHttpStatus` maps by subtype and then by `ErrorType`, and no type maps to
  503, so the code gets a Kernel record, `AccessPolicyUnavailableError`, listed
  as a `JsonDerivedType` on `Error` and mapped to 503 by subtype: the one new
  `ErrorHttpStatus` entry. `StrongAuthenticationException.ClientError` returns
  it for the code. An access `Deny` thrown from there carries `MappedError =
  Error.Forbidden("Authentication.AccessDenied", ...)`, as the tenant check's
  own `AccessDenied` does
  (`src/Tasselli.Application/Security/StrongAuthentication/AuthenticationModels.cs`,
  comment at lines 395-398, field at line 399), because
  `ClientError` returns null for `AccessDenied` otherwise and the answer would
  be 500. A product override installed with `ErrorHttpStatus.Configure` runs
  first and can change it; that is the product's choice.

Limits. ASP.NET Core does not expose the built pipeline, so late detection
happens on the first request, not at startup. The gate refuses nothing, so
middleware before the routes, the host's own body logging included, still
runs for a blocked request; the edge stays the preferred place to drop
volume (see [Prior art](#prior-art)). Middleware that reads the address must
run after the gate to see the same address. Startup filters wrap in
registration order, the first registered outermost. Tasselli's order is
correlation first, then the address resolution and the gate: correlation
reads only trace headers and the TCP peer (its `TrustedNetworks` match the
peer before forwarding), and gate-time logs then carry the trace id.
`CorrelationStartupFilter` is internal to `Tasselli.Observability.AspNetCore`,
which the Authentication packages do not reference, so
`Tasselli.Kernel.AspNetCore`, which both reference, gains a public marker
interface, `IRequestCorrelationStartupFilter`, that the correlation filter
implements. The access filter reads the registered `IStartupFilter` list
when the pipeline is built and fails startup when a filter with that
marker is registered after it.

#### Zones

```csharp
public sealed record NetworkZone(string Id, string DisplayName, ImmutableArray<string> Networks)
{
    public bool TenantReferable { get; init; }   // host zones only; false: invisible to tenants
}
```

Zone references have two namespaces. A host zone is referenced by its bare
`Id`; a tenant zone by `t:{tenantId}:{id}`. `Id` cannot contain `:`, so the
two never collide, and a tenant admin cannot create or rename a zone into a
host reference. A tenant id may contain `:`, so a tenant reference is split
at its last colon. `RememberedFactor.Zones`, `ZoneStepUp.Zones` and host
rules accept host zone references only, so no tenant-written zone can ever
unlock a relaxation. Tenant rules may reference their own tenant's zones
and the host zones marked `TenantReferable`, never another tenant's zones
and never an unmarked host zone. A reference to an unknown id and to an
unmarked host zone get the same `Authentication.InvalidAccessRule`, so a
tenant admin cannot probe which host zones exist. `TenantReferable` set on
a tenant zone is invalid.

A reference can dangle when a host zone loses `TenantReferable` or is
removed by a deploy, a tenant zone is deleted, or a source stops returning
a zone. `DELETE /access/zones/{id}?tenantId=` refuses a zone that a rule
of the tenant references, with `Authentication.InvalidNetworkZone`. For
the other cases, a tenant rule whose zone no longer resolves makes that
tenant's snapshot invalid: the tenant answers 503
`Authentication.AccessPolicyUnavailable`, as for an invalid source
snapshot, Tasselli logs it, and `tasselli.access.zone.dangling` (High)
fires once per tenant and hour. Startup logs a warning for each tenant rule
that references a host zone not marked `TenantReferable`, so a deploy that
breaks tenants is visible before the first request.

Validation (code `Authentication.InvalidNetworkZone`, 400 on admin routes,
`OptionsValidationException` for options): `Id` 1 to 64 of `[a-z0-9-]`;
`DisplayName` 1 to 80 characters, plain text; 1 to 64 networks per zone, parsed
with the `CredentialNetworks` rules plus: no `/0`; IPv4 prefix at least `/16`
and IPv6 at least `/48`, down to `/8` and `/32` only with `AllowWideZones` (host
option, never settable by a tenant); RFC 1918, `100.64.0.0/10`, loopback,
link-local, `fc00::/7`, NAT64 `64:ff9b::/96` and 6to4 `2002::/16` only with
`AllowPrivateRanges`, since a translated address names the translator, not the
client; no overlap with `InfrastructureNetworks`. At most 32 host zones and 16
zones per tenant. Matching is pure in-memory prefix comparison over a snapshot.

Tenant zones live in the Tasselli zone store by default, written through
the admin routes (see [HTTP and wire changes](#http-and-wire-changes)), so
every host gets the same validation and audit. A product that already owns
its tenants' network data registers a source instead:

```csharp
public sealed record TenantNetworkZone(NetworkZone Zone, bool Deny);

public interface IAccessZoneSource   // optional; replaces the store for tenant zones
{
    // Null or default: unavailable. Empty: no zones, also for an unknown tenant.
    ValueTask<ImmutableArray<TenantNetworkZone>?> GetZonesAsync(
        string tenantId, CancellationToken ct);
}
```

With a source, the tenant zone routes are not mapped; tenant rules and
tenant country lists stay in the Tasselli store. The source returns bare
zone ids; Tasselli adds the `t:{tenantId}:` prefix, and an id that contains
`:` is invalid. Tasselli reads the source through the same per-tenant cache
as the store (30-second refresh), with a 1-second budget per call, and only
for a tenant whose membership the caller already passed (see
[Composition with existing policy](#composition-with-existing-policy)), so
caller-chosen ids never fill the cache. Every snapshot is validated with the
rules above. A snapshot with one invalid zone, a null or default answer, an
exception or a timeout is a failed refresh: the last good snapshot stays in
force for up to 5 minutes, as for runtime blocks, after which that tenant
fails closed with 503 `Authentication.AccessPolicyUnavailable` and Tasselli
logs the reason. A tenant with no good snapshot yet fails closed at once.

Changes are audited once, not once per node or restart: the SHA-256 of the
last audited snapshot of each tenant is stored in `authentication_access_rules`
under the reserved rule id `:source-hash`, in its rule JSON column as
`{"hash": "<hex>"}`, guarded by the row's `version`. On first sight of a
tenant the node inserts the row with the snapshot's hash and writes the
audit event in the same transaction; a unique-key conflict means another
node inserted it first, and the loser rereads the row. Later, a node whose
snapshot hash differs from the stored one updates the row with
`WHERE version = <the version this node read>`, raising the version, and in
the same transaction writes `Authentication.NetworkZoneChanged` with author
`source`, the previous hash and the new values; when the update matches no
row, another node already audited the change, and this node only rereads
the row. The
`tasselli.access.zone.widened` rule applies to the change, so a change made
outside Tasselli is still audited and detected.

#### Rules and outcomes

```csharp
public enum AccessOutcome { Allow = 0, RequireMultiFactor = 1, RequireFreshStepUp = 2, Deny = 3 }
public enum ZoneCondition { Any = 0, InsideAny = 1, OutsideAll = 2, InsideZone = 3, OutsideZone = 4 }
[Flags] public enum AccessPoint { Login = 1, Refresh = 2, TenantEntry = 4, StepUp = 8, Anonymous = 16 }

public sealed record AccessRule(string Id, AccessPoint Points, AccessOutcome Outcome)
{
    public ZoneCondition Zone { get; init; }
    public string? ZoneId { get; init; }                         // for InsideZone/OutsideZone
    public ImmutableArray<string> SubjectRoles { get; init; } = [];
    public ImmutableArray<string> TenantRoles { get; init; } = []; // TenantEntry, StepUp and Refresh in a tenant only
    public LoginMethods Methods { get; init; }                   // Login point only; None: any
    public TimeSpan? StepUpMaximumAge { get; init; }             // RequireFreshStepUp only, 30 s to StepUpMaximumAge
}

public sealed record AccessDecision(
    AccessOutcome Outcome,
    string? RuleId,
    string? ZoneId,            // matched zone or null
    AccessReason Reason,
    TimeSpan? StepUpMaximumAge);

public enum AccessReason { None = 0, OutsideZone = 1, UnknownAddress = 2, Rule = 3, Block = 4, Country = 5 }

/// Built by the transport from the request; never from client JSON.
public sealed record AccessRequest(
    AccessPoint Point,
    AuthenticationSubject? Subject,          // null at Anonymous and before a discoverable passkey resolves
    IPAddress? Address,                      // AccessGateFeature.Address
    LoginMethods Method,                     // the primary login method at Login; None elsewhere
    ImmutableArray<string> SubjectRoles)
{
    public string? TenantId { get; init; }   // see "Tenant of a point" below
    public ImmutableArray<string> TenantRoles { get; init; } = [];
    public AuthenticationSubject? Actor { get; init; } // impersonation staff
    public ImmutableArray<string> ActorRoles { get; init; } = []; // the staff's roles
}

public interface IAccessPolicyEvaluator
{
    ValueTask<AccessDecision> EvaluateAsync(AccessRequest request, CancellationToken ct);
}
```

Limits: 64 host rules, 32 rules per tenant, 50 roles per rule (as
`RequiredRoles`). Validation refuses a tenant rule whose `Points` include
`Login` or `Anonymous` (`Authentication.InvalidAccessRule`): login and routes
without a session have no tenant, and a tenant must not be able to shape
every tenant's login. It also refuses `Methods` on a rule whose `Points`
include anything but `Login`: `LoginMethods` names primary login methods
only, so a rule cannot condition on TOTP, recovery or a step-up method.
A rule with `SubjectRoles` never matches a request without a subject; at
`Anonymous` only rules without roles apply. Wherever a session exists
(refresh, step-up, tenant entry, impersonation, action confirmation), the
roles are the session principal's (`SessionPrincipal.Roles` from
`ISessionPrincipalSource`, which a host may replace and which impersonation
start already reads); only where no session exists yet (login, the session
`/login`, token issuance) do they come from
`IAuthenticationFactsSource.GetPrincipalAsync`. A null principal denies in
both cases, so an outage fails closed. Tenant roles come from
`GetTenantAsync`, after the membership check.

Precedence is deterministic and independent of rule order: collect every
matching rule; the outcome is the maximum of `Allow < RequireMultiFactor <
RequireFreshStepUp < Deny`; among `RequireFreshStepUp` the shortest age wins;
`RuleId` is the lowest ordinal id among the winners, for audit stability. Host
and tenant rules fold together the same way, so a tenant cannot override a
host Deny. No matching rule is `Allow`, meaning "no extra friction", never a
relaxation. Relaxations are not outcomes: they are separate options (see
[The remembered factor inside a zone](#the-remembered-factor-inside-a-zone))
that apply only when the final outcome is `Allow` and, for a zone-bound
remembered factor and for the longer step-up, the address is inside the named
zone. The one relaxation with no zone is the any-network remembered factor,
which has its own acknowledgement.

#### Composition with existing policy

The access policy is a separate seam composed after `MfaPolicy`, not a field of
it, so a custom `IIdentityPolicyProvider` cannot drop zone rules silently, and
a host `IStrongAuthenticationAuthority` cannot either: the access decision is
folded in after the authority answers.

Address path: `TasselliAuthenticationPolicy.AuthorizeAsync(actor, subject,
operation, ct)` (`AuthenticationPolicyEvaluator.cs`, line 605) has no address
and stays unchanged. The HTTP transport builds an `AccessRequest` from the
request at each step and calls `IAccessPolicyEvaluator`; `LoginFlowService`
stores on the continuation the strictest decision so far and the host zone every
step was inside (null once any step was outside or the steps disagree).

`LoginContinuation` lives in `Tasselli.Application`
(`LoginContinuationContracts.cs`, line 15), which cannot reference the
access types, so it stores the decision as primitives: the outcome as an
`int`, the rule id as a string, the `RequireFreshStepUp` age as ticks, and
the host zone id. The continuation also keeps the listed remembered factor
zone and the listed `ZoneStepUp` zone every step was inside, each folded like
the host zone and kept apart from it, because host zones may overlap and a
first match must never decide a relaxation. The
decision reaches `LoginFlowService` through a scoped port in
`Tasselli.Authentication`, `IAccessRequestContext`, which the AspNetCore
package fills from the gate feature for the request (address, point and
pre-session result), not through new parameters on its entry points
(`LoginFlowService.cs`, lines 209-603). `PasswordCredentialService` reads
the same port (see the Deny response rule).
Evaluation runs at the primary step and again at factor completion; the
strictest result applies. A continuation stored before the upgrade has no
decision and no zone: its factor step is evaluated alone, and it can never
issue a remembered factor. Discoverable passkey login gets `Primary`
before the subject is known (line 614), so the access check runs after the
assertion resolves the subject and before the session is created. The final
requirement is the stricter of `AuthorizeAsync` and the access decision:

- Login, subject with a factor: unchanged (second factor). `Deny` refuses
  after the factor. `RequireFreshStepUp` at login has no extra meaning and
  folds to `RequireMultiFactor`.
- Login, subject without a factor: `RequireMultiFactor` treats the subject as
  MFA required for this login: a SetupRequired restricted session when
  `RestrictSetupRequiredSessions`, otherwise `Authentication.MfaSetupRequired`.
  `AllowedFactors` still applies.
- Step-up: the `StepUp` point is evaluated where a proof is minted (the
  `/step-up/*/complete` and `/reauthentication/*` routes), at `/elevate`, and
  where an endpoint requirement is checked (the assurance wrapper and action
  confirmation, below). Minting applies `Deny` (403
  `Authentication.AccessDenied`) and `RequireMultiFactor` (no factor:
  `Authentication.MfaSetupRequired`). `/elevate`, the assurance wrapper and
  the action confirmation filter evaluate before they redeem any proof, and
  answer a `Deny` with 403 `Authentication.AccessDenied`, so the proof stays
  unspent and the Kit does not read the answer as "no window, send the proof
  with the write". Where a requirement is checked,
  `RequireFreshStepUp(age)` enters the fold as one more entry, so the
  effective maximum age is `min(endpoint age, StepUpMaximumAge, age)`, and
  `RequireMultiFactor` raises the level to MultiFactor. An elevation window
  accepted under `allowElevation` is measured against the same age. An
  endpoint with `AcceptTasselliStepUp` alone is a `StepUp` point as well,
  with or without a proof: a `Deny` answers 403 and an unreadable policy 503
  before anything is redeemed. The level and age a factor outcome asks are
  kept on the request's `AuthenticationActorScope` as a floor that every
  later assurance check of the request folds in: the proof it redeems,
  `RequireCurrentAssuranceAsync` and its elevation window, and factor
  management, so `DELETE /factors/{id}` and `POST /factors/recovery-codes`
  meet the rule. A subject with no factor to give is held to the floor's
  age alone where it redeems a proof, and its first enrollment to the host
  policy alone, so a factor rule never makes a first factor impossible to
  enroll. A `RecentProviderSession` proof counts its age from the
  provider's `auth_time`, so a rule age shorter than
  `ReauthenticationMaximumSessionAge` refuses an older provider session.
- Tenant of a point. Tasselli does not know whether a product context is a
  tenant, so the tenant comes from the caller where it can:
  - `RequireTasselliAssurance` gains an overload with a tenant,
    `RequireTasselliAssurance(level, maximumAge, allowElevation,
    Func<HttpContext, string?> tenant)`; the wrapper evaluates that tenant's
    `TenantEntry` and `StepUp` rules before it redeems a proof, so a
    `RequireTasselliTenantMfaAsync` for the same tenant later on the request
    reuses those decisions and never refuses a request whose proof the
    wrapper spent. Startup fails when more than one tenant delegate
    applies to one endpoint, from the endpoint or its groups, so there is no
    fold to define. The delegate must read the tenant exactly as the handler
    reads it. Only null falls back to the selected context, as below; an
    empty id answers 400 `Authentication.InvalidInput`.
  - `RequireTasselliTenantMfaAsync(tenantId)` evaluates the tenant's
    `TenantEntry` and `StepUp` rules. A `StepUp` age is checked against the
    request's assurance, as the wrapper checks it, and an unmet one answers
    401 `Authentication.StepUpRequired`. The request's assurance is the
    proof the wrapper already redeemed; on an endpoint without
    `RequireTasselliAssurance` or `AcceptTasselliStepUp`, the call redeems
    an `X-Tasselli-Step-Up` proof itself when one is present and a tenant
    `StepUp` rule matched, once per request, after its membership check, and
    otherwise uses the session. A
    client that gets `StepUpRequired` there can therefore always retry with
    a proof. This widens the rule in `docs/content/identity-http.md` that
    only the two conventions read the header; the guide changes with it,
    and a proof is spent there only when a `StepUp` rule matched, the
    tenant's or the host's: a host rule asks the same of the request, so
    this is stricter than a tenant rule alone.
  - The access administration routes that name a tenant pass it as the
    overload does, with the host's `AuthorizeTenantAdmin` as the membership
    check and the tenant id validated (400 `Authentication.InvalidInput`)
    before any policy or store is read. A caller whom `AuthorizeHostAdmin`
    also admits is held to the host's rules alone there, so a tenant rule
    can never lock the host out of the routes that remove it; a tenant-only
    administrator stays bound by the tenant's rules. The host routes (the
    block routes and the zone test without a tenant) hold a caller whom
    `AuthorizeHostAdmin` admits to the host's rules alone as well, so a
    tenant rule of the selected context never applies there.
  - Action confirmation uses the tenant the action's `Resolve` admitted.
  - Only where none of these gives a tenant (the minting routes,
    `/elevate`, the wrapper without the overload, an action without a
    tenant, refresh) and `AllowTenantZones` is on, the session's selected
    context id stands in for the tenant. A user can clear the context or
    select a more lenient tenant there; see [Drawbacks](#drawbacks).
  A host's own `IAccessPolicyEvaluator` is given no tenant at any session
  point (refresh, `/elevate`, the `StepUp` checks, tenant entry), as it
  folds what it knows into one decision; the membership of an explicit
  tenant is still checked. Membership runs before any tenant store or
  source read:
  `GetTenantAsync` for an explicit tenant, as `/state?tenantId=` already
  does (`AuthenticationStateService.cs`, lines 221-227), and
  `CanSelectContextAsync` for the selected context. A tenant the subject
  does not belong to answers 403 `Authentication.AccessDenied` before the
  store is read, so a store or source outage (503) never tells a caller that
  a tenant exists.
- Tenant entry: evaluated inside `RequireTasselliTenantMfaAsync(tenantId)`
  and at `POST /session-context`, with the tenant's rules and tenant roles.
  A `Deny` answers the existing 403 `Authentication.AccessDenied`, and so
  does a context the claims source admits but the product knows no tenant
  facts for, as at the selected-context fallback and at refresh. A
  `RequireMultiFactor` on a Primary session answers the existing
  `Authentication.MfaLoginRequired` (401), with no reason in the body; the
  client reads it from `access.reason` in `/state?tenantId=`. A
  session admitted by a remembered factor counts as below MultiFactor for
  `RequireTasselliTenantMfaAsync` in every tenant that has not opted in to
  relaxations (see
  [The remembered factor inside a zone](#the-remembered-factor-inside-a-zone)),
  so a tenant that did not opt in never accepts a remembered login as MFA.
- Action confirmation (RFC 0001): challenge issuance and
  `POST /action-confirmations/verify` are `StepUp` points, with the tenant
  the action's `Resolve` admitted, or the selected context without one.
  `Resolve` does not run at verification, so `ActionChallenge`
  (`src/Tasselli.Authentication/ActionConfirmation/ActionConfirmationStore.cs`)
  gains `TenantId`, read from the challenge row, which already stores it
  (`EfActionConfirmationStore.cs`, lines 30 and 237), with the stored empty
  string mapped to null. At issuance the access
  decision enters the fold of the action's assurance, so the stored
  challenge and its `assurance` member show the requirement verification
  will demand; a `Deny` answers 403 `Authentication.AccessDenied` and
  creates no challenge, so no challenge window is spent. Verification
  evaluates again on its own request, before it compares the phrase or
  redeems a proof: a `Deny` answers 403 `Authentication.AccessDenied`,
  spends no attempt and redeems no proof, and a stricter outcome than the
  stored one is enforced with the stricter requirement. The filter's ticket
  check and `ConsumeTasselliActionTicketAsync` do not evaluate again: the
  ticket is bound to the session, lives at most `TicketLifetime` (never
  above `StepUpMaximumAge`), and refresh re-evaluation still ends the
  session. A `Deny` zone therefore never spends or refuses a ticket already
  minted; it refuses the next challenge and verification. Only an endpoint
  that runs inside a tenant ([RFC 0017](0017-tenant-isolation.md)) applies a
  `Deny` of that tenant to the request that carries the ticket.
- Session `/login` (`SessionEndpoints.cs`, lines 418-455): it creates a
  session from a login proof minted by `PasswordCredentialService` without
  `LoginFlowService`, so it is a `Login` point of its own, evaluated with
  the proof's subject before the session is created. A `Deny` answers 403
  `Authentication.AccessDenied` through the route's forbidden list; the
  holder of the proof has already presented the credential, so no
  wrong-password shape is needed. `RequireMultiFactor` for a subject
  without a factor answers `Authentication.MfaSetupRequired`.
- OIDC login: the zone is evaluated on the callback request (the user's
  browser through the BFF), never on the provider's address. Provider `amr`
  still does not count as local MFA. A `Deny` for a subject without a
  factor answers `Authentication.ExternalRejected`, as a rejected provider
  login does. A policy that cannot be read at the callback answers the same
  401 `Authentication.ExternalRejected`, not 503, because the provider bridge
  can only reject a login; the access metric records it as unavailable. OIDC
  reauthentication is a Primary step-up and obeys the same
  step-up outcome.
- Passkey login: a user-verified passkey already yields its assurance; only
  `Deny` and tenant or step-up rules affect it, checked once the subject is
  resolved. A `Deny` answers 403 `Authentication.AccessDenied`, since the
  passkey is the factor.
- Email link: the redeeming request's address is evaluated, not the
  requesting one. A `Deny` for a subject without a factor answers
  `Authentication.InvalidProof` with the body of a rejected link, and the
  link is spent, but it does not go through `RejectedAsync`
  (`EmailLinkLoginService.cs`, lines 513-529), which calls
  `RecordLoginFailureAsync`: a zone Deny never writes persistent
  failed-login state, as the Deny response rule says.
- Native clients: `AddressSource = SocketPeer` only when the API is reached
  directly; behind a load balancer the host must use a BFF or accept that
  every native request is outside all zones. This is documented, not guessed.
- Impersonation: the staff actor's own address is evaluated at impersonation
  start, at refresh, at tenant entry and at every assurance check an
  `AllowImpersonation()` endpoint makes. Impersonation start (`POST
  /impersonation/{profile}`) is a `StepUp` point evaluated twice. The route
  already carries `RequireTasselliAssurance(MultiFactor, StartFreshness,
  allowElevation: true)` (`ImpersonationEndpoints.cs`, lines 90-95), so the
  wrapper's evaluation is the staff-only pass, with no target known yet. The
  handler then evaluates again with the target and the staff, before the
  impersonation session is created: a `Deny` answers 403
  `Authentication.AccessDenied` through the identity writer, and a
  `RequireMultiFactor` or `RequireFreshStepUp` checks level and age against
  `StaffAuthentication(http, session)` (the redeemed proof, else a stronger
  elevation, else the login) and, unmet, answers 401
  `Authentication.StepUpRequired`. `AccessRequest.Subject` is the target with
  its roles in `SubjectRoles`, and `Actor` the staff with its roles in
  `ActorRoles`, read through the staff principal read that impersonation already
  does. A host rule is matched once against each role set and the strictest
  outcome applies; tenant rules match the target's tenant roles. Target rules
  never relax staff. A step-up proof and action confirmation are refused inside
  impersonation already, and relaxations never apply there. The admin routes and
  both `DELETE /remembered-factors` routes refuse impersonation with 409
  `Impersonation.ActorRefused` and a new
  `ImpersonationActions.AccessAdministration`
  (`tasselli.access-administration`).
- Recovery sessions: relaxations never apply; Deny applies.
- API credentials: excluded from evaluation. `CredentialNetworkPolicy`
  remains their network control; mixing both would give two sources of
  truth. One check joins them, in `CredentialService.IssueAsync`, for a
  personal access token whose owner is a user:
  - Coverage. A host rule covers the owner when its outcome is `Deny`, its
    `Points` include `Login`, `Refresh` or `StepUp`, its zone condition is
    `OutsideAll` or `OutsideZone`, and its `SubjectRoles` are empty or
    intersect the owner's roles from `GetPrincipalAsync`, through
    `CoveringZones`. Rules that deny inside a zone do not count: they keep
    people out of a network, which a token does not change.
  - Admitted networks. `OutsideAll` admits every host zone, `OutsideZone z`
    admits `z`; with several covering rules, a network must be admitted by
    each of them.
  - Refusal. For a covered owner, `CredentialNetworkMode.Unrestricted` is
    refused, and so is an `AllowList` with any network that does not lie
    inside an admitted host zone, which also refuses `0.0.0.0/0` and
    `::/0`, since `CredentialNetworks` accepts them on their own.
  - Owner identity. `CredentialOwner.SubjectId` is text of up to 256
    characters; the check needs `AuthenticationSubject(Authority, Guid)`. An
    owner whose authority is not `InteractiveSessionOptions.Authority`,
    whose `SubjectId` is not a Guid, or whose principal facts are null is
    refused the same way, fail closed, but only while
    `IAccessCoverage.AnyCoverage` is true; otherwise the check is skipped.
  The check runs after `ValidateRequest` and before
  `ICredentialAuthority.AuthorizeCreationAsync`, and throws the existing
  `CredentialException("Credentials.InvalidNetworkPolicy")`; the product
  then asks for an `AllowList` inside the office networks. Workload owners
  are not checked. Tokens issued before the rule existed keep working until
  they expire or are revoked. Tokens are never checked against blocks or
  country conditions, at issuance or at use: their `AllowList` is their
  network control.
- MCP: `MapTasselliMcp(route, authorizationPolicy)` authorizes through the
  host's authentication and a host policy (`McpHttpRegistration.cs`, lines
  27-36; `docs/content/mcp.md`), so access rules never run on MCP requests.
  A host that admits Tasselli API credentials there gets their network
  policy and the refusal above; a host that admits other tokens applies its
  own network control, which the guide says.
- Decoys: evaluation runs for decoy subjects exactly as for real ones and the
  answer is the ordinary failure.

#### Manual source blocking (0.34)

A block is a host zone plus an implicit host rule `Deny` at
`Anonymous | Login | Refresh`:

```csharp
public sealed record SourceBlock(string Id, ImmutableArray<string> Networks, string Reason, DateTimeOffset? ExpiresAt)
{
    public bool Permanent { get; init; }   // ExpiresAt null exactly when true
    public string? Author { get; init; }   // set by the server from the actor, never from the body
}
```

- Storage: standing blocks in `TasselliAccessOptions.StandingBlocks`; runtime
  blocks in the zone store with an empty tenant id. Blocks on routes without
  a session are host-only.
- `Id` follows zone id rules and lives in its own `b:{id}` reference space;
  `Reason` 1 to 200 characters of plain text; `ExpiresAt` required, at most 90
  days after the write, unless the runtime block sets `Permanent` (no expiry,
  audited, still within the cap, listed weekly by
  `tasselli.access.block.permanent`). An expired block stops matching at once.
- Networks follow zone validation: 1 to 64 entries, no `/0`, wider than IPv4
  `/16` or IPv6 `/48` only with `AllowWideZones`. A single IPv4 address is
  allowed; an IPv6 block is at least a `/64`, because a client rotates
  freely inside its `/64`.
  Validation refuses overlap with any host zone, `BffPeers` or
  `InfrastructureNetworks` (`Authentication.InvalidNetworkZone`). A stored
  block that a later deploy makes overlap one of them is not reported at
  startup: the block refresh refuses the whole runtime list, keeps the
  previous one and logs an error once per block id, and after 5 minutes the
  block lookup turns `Unavailable` until the block is deleted or changed.
- Where: every route without a session that the gate list names (see
  [Gate position in the request pipeline](#gate-position-in-the-request-pipeline))
  reads the gate's block match before its body, and so does `/refresh`.
  Evaluation needs only the address, so a blocked request reads no
  credential, account, token or attempt window. A block at refresh answers
  401 `Authentication.InvalidSession` without reading the refresh token, and
  revokes nothing.
- At most 256 runtime blocks in force, `Permanent` ones included; an expired
  block no longer counts while it waits for its purge. Matching is in
  memory over a snapshot refreshed every 30 seconds.

Standing blocks (`StandingBlock(Id, Reason, Networks)`, author `options`) have
no expiry and no count cap, for lists of thousands of CIDRs. They change only by
deploy, so they are code-reviewed and have no admin route. Startup validates
every entry with the runtime rules (widths, overlap with host zones, `BffPeers`
and `InfrastructureNetworks`); one invalid entry fails startup. Startup merges
them per address family into sorted, coalesced ranges searched by binary search:
building is O(n log n) once (about 20 ms for 10,000 entries), lookup is O(log n)
per request, memory about 32 bytes per IPv6 range. Overlap checks run over the
merged ranges. Coalesced ranges no longer know which entry they came from, so a
standing hit reports the block id `standing`: one key for every standing block
in the audit, the signal (`PlacementKey` `b:standing`) and the metric tag. There
is no hard cap on the count: startup logs the entry count and the build time,
and logs a warning above 100,000 entries. At startup and every 24 hours an
`Authentication.StandingBlocksSnapshot` audit and a
`tasselli.access.block.standing` signal record the count, the build time and the
SHA-256 of the canonical sorted list, so a silent change shows up.

#### Tenant deny zones (0.34)

With `AllowTenantZones`, a tenant admin may mark a tenant zone as a deny zone:
a `t:{tenantId}:{id}` zone plus an implicit tenant `Deny` rule at
`TenantEntry | StepUp | Refresh` within that tenant, never at login or on
routes without a session. It cannot reference or override host zones, follows
the zone width rules, and uses the step-up protected `/access/zones` route and
its audit. At refresh the tenant is the session's selected context (see
[Composition with existing policy](#composition-with-existing-policy)). A
deny at refresh clears that selected context, as a context the product no
longer allows is cleared today; it never revokes the session family, so one
tenant cannot end a user's sessions in other tenants. This fits "tenant
rules only add friction".

#### Country conditions, deny only (0.34)

Host `Countries` and per-tenant `CountryConditions` (in the tenant rule store)
reach a request only through `ICountryResolver`; a configured list without a
resolver fails startup. Codes are uppercase ISO 3166-1 alpha-2, at most 250
per list. Results are cached for 10 minutes per IPv4 address and per IPv6
`/64`, at most 100,000 entries. A lookup has three results: a country, no
country (the resolver answered null, or the address is null), or a failed
resolution (an error or a timeout of the 200 ms budget). A failed
resolution is not cached.

- `DenyCountries` matches only a known country in the list: no country and
  a failed resolution do not match, and the request continues.
- `AllowOnlyCountries` denies every country outside the list, and denies no
  country (fail closed). A failed resolution answers 503
  `Authentication.AccessPolicyUnavailable` at every point, login and routes
  without a session included, and revokes nothing. That still fails closed,
  says nothing about the credential, and keeps a resolver outage from
  revoking every session that refreshes or looking like a wrong password.

The audit and the signals name a country by its code, no country as
`unknown` and a failed resolution as `unresolved`: the hourly audit row is
keyed by that value, and the signal's `PlacementKey` is
`country:{code|unknown|unresolved}:{host or tenant id}`.

The two fail in opposite directions on purpose: a deny list is a noise filter
whose gaps leave the other controls in place, while an allow list is a claim
that only these countries may enter, which an unresolved address must not be
able to bypass. Host lists apply on routes without a session, at login, refresh,
tenant entry and step-up. Tenant lists apply only at tenant entry, step-up and
refresh in that tenant. A country match only ever produces `Deny`, answered by
the Deny response rule; it never grants `Allow`, never skips a factor and never
enables a relaxation.

A tenant may set `AllowOnlyCountries`. It shuts out the tenant's travelling
users and anyone whose address does not resolve, but only inside that
tenant, so it is allowed: every change is audited as
`Authentication.AccessRuleChanged` with the old and new lists, and the
active lists are shown in the tenant's own admin view
(`GET /access/countries?tenantId=`).

Tenant country lists have their own route,
`GET`, `PUT /access/countries?tenantId=` with
`{ denyCountries, allowOnlyCountries }`, stored in
`authentication_access_rules` under the reserved rule id `:countries`. They
are not rules: they do not count toward the 32 rules of a tenant and do not
appear in `GET /access/rules`.

Deny response rule (the only statement of it): there is no distinct deny
code. At login, a subject with a factor gets Deny after the factor step as the
existing 403 `Authentication.AccessDenied`, without a reason. A subject without
a factor gets `Authentication.InvalidCredentials` with the same body and timing
as a wrong password, so a zone Deny never confirms a password. This is
stricter than the blocked-account path, which answers
`Authentication.AccountBlocked` at once to a subject without a factor. That
synthetic failure is spent in the attempt-limit windows exactly like a real
failure (otherwise the window offset would itself be the oracle). Today
`PasswordCredentialService.VerifyLoginAsync` acquires the name, pair and
network windows before it verifies (`PasswordCredentialService.cs`, line
706), and after a correct password gives the name windows back (lines
788-797), so a later check in `LoginFlowService` would come too late: the
release has already happened. So the password primary is evaluated inside
`VerifyLoginAsync`, through `IAccessRequestContext`, after a correct
verification and before that release. A `Deny` for a subject without a
factor then skips the release and returns `Failed`, leaving the windows
exactly as a wrong password leaves them. It never counts toward any
persistent failed-login state of the account: there is no password lockout
state, and the wrong-password audit row `Authentication.PasswordRejected`
(`RecordRejectionAsync`) is not written; `Authentication.AccessEvaluated`
records the real reason instead. Outside
login, Deny is 403 `Authentication.AccessDenied`. A source block, checked
before any credential, answers what that route gives a wrong credential or an
unknown account: `Authentication.InvalidCredentials` at login, the padded 202
of email link and reset requests, the ordinary refusal elsewhere, and at
refresh 401 `Authentication.InvalidSession` with nothing revoked. Blocked
requests spend no account window. Host country conditions on routes without
a session answer the same way. The audit row always records the real
reason; a request refused before any subject is known is audited once per
block or country and hour (see [Audit and detection](#audit-and-detection)).
The other no-factor shapes, for the OIDC callback, email link redemption and
passkey login, are in
[Composition with existing policy](#composition-with-existing-policy).

Other codes: `Authentication.InvalidNetworkZone` (400) and
`Authentication.InvalidAccessRule` (400) for admin input;
`Authentication.AccessPolicyUnavailable` (503) when the tenant zone store or the
`IAccessZoneSource` cannot be read, when a country resolution fails under
`AllowOnlyCountries`, or when the gate feature is missing. Login evaluates only
host zones and rules, which live in options, so it never depends on the store.
Tenant entry and step-up refuse with 503. Refresh with an unavailable store
refuses the refresh with 503 and does not revoke the session family; the client
retries. Runtime blocks are the one store read on anonymous routes: the last
good snapshot stays in force for up to 5 minutes, after which those routes
answer 503 `Authentication.AccessPolicyUnavailable` (fail closed). The block
table shares the database with the identity tables, so an outage that long
already fails login.

### The remembered factor inside a zone

Option name: `RememberedFactor` (class `RememberedFactorOptions`), with the
documentation heading "Weaker: skip the second factor on a remembered device
inside a zone". A second heading, "Weaker: skip the second factor on a
remembered device on any network", covers the `AnyNetwork` option below. Off by
default; enabling it also requires `AcknowledgeWeakerLogin = true`, and
`AnyNetwork` also requires `AcknowledgeAnyNetworkLogin = true`. A missing
acknowledgement fails start.

```csharp
public sealed class RememberedFactorOptions
{
    public bool AcknowledgeWeakerLogin { get; set; }
    public bool AnyNetwork { get; set; }                      // off: grants are bound to a zone
    public bool AcknowledgeAnyNetworkLogin { get; set; }      // required with AnyNetwork
    public ImmutableArray<string> Zones { get; set; } = [];   // host zone ids only; at least one unless AnyNetwork
    public TimeSpan Lifetime { get; set; } = TimeSpan.FromDays(7); // 1 hour to 30 days, at most SessionMaximumAuthenticationAge
    public ImmutableArray<string> ExcludedRoles { get; set; } = []; // subject roles never remembered
    public int MaximumPerSubject { get; set; } = 10;          // 1 to 20, oldest evicted
}
```

Two scopes. A grant is bound to a zone or free of any network:

- **Zone-bound.** When every step of the login (primary and factor) was inside
  the same listed host zone, the grant records that zone id and a fingerprint of
  its networks, and it is honored only inside that zone. This is the default
  and the only scope without `AnyNetwork`.
- **Any network** (`AnyNetwork`, "trust this browser"). A login that was not
  inside one listed zone gets a grant that records no zone and no fingerprint,
  and that is honored on any address. A login inside a listed zone still gets a
  zone-bound grant, so listing the office zone keeps the stricter grant where it
  can be had. With `AnyNetwork`, `Zones` may be empty.

A stolen any-network device secret works from anywhere until it expires or is
revoked. That is why the option has its own acknowledgement and its own
heading, and why passkeys, which bind the proof to the device, stay the
recommended path for people who sign in from many networks. Every other
condition and exclusion below applies to both scopes.

What is stored: a new row in `authentication_remembered_factors` with id,
account key, a SHA-256 hash of a 32-byte random device secret (64-character
lowercase hex, `AuthenticationRules.Hash` with the purpose prefix
`remembered-factor:`), the zone id and the zone fingerprint it was granted in
(both null for an any-network grant), the factor method used,
`FactorVerifiedAt`, `ExpiresAt`, `SecurityVersion` and `CredentialVersion` at
issue, `RevokedAt`. The secret is returned once: the browser profile in an
`HttpOnly`, `Secure`, `SameSite=Strict` cookie `{CookiePrefix}rf`
(`SessionHttpOptions.CookiePrefix`, by default `__Host-tasselli-`, so
host-only) whose `Max-Age` equals the remaining lifetime; the native profile in
the login answer, in `rememberedFactor: { token, expiresAt }`, stored by the
client next to its refresh token. A sign-out does not delete the cookie: the
device stays remembered until the grant expires or is revoked. The Kit BFF keeps
the secret in its own cookie and forwards it as `X-Tasselli-Remembered-Factor`,
never to the browser script.

Issue: only on a login that completed a real TOTP or passkey factor (never a
recovery code), when the folded access outcome is `Allow`, for a subject not in
`ExcludedRoles`, not in impersonation and not at Recovery assurance, and only
when the client asked (`rememberFactor: true` on the second-factor completion).
The second-factor answer carries `rememberFactorOffered: true` and
`rememberFactorScope: "zone"` or `"anyNetwork"` after a valid primary whenever
`RememberedFactor` is configured, a TOTP or passkey is among the methods and the
address is inside a listed zone (`"zone"`) or `AnyNetwork` is on
(`"anyNetwork"`). The offer ignores the folded outcome and `ExcludedRoles`: an
answer given before a session exists must not tell either, so a login that a
rule refuses after the factor, or a subject with an excluded role, sees the same
offer and gets no grant. The issue still checks both and refuses silently; only
the signed-in answer says that a grant was issued. Issuing one
more grant than `MaximumPerSubject` deletes the oldest live one and writes an
`Authentication.RememberedFactorRevoked` row for it.

Use: at login, after the primary, a presented grant (the cookie, or the
`X-Tasselli-Remembered-Factor` header on any profile; a client opts out with
`useRememberedFactor: false` on the primary login body) counts only when all
hold: hash
match for the same account; not expired, not revoked, and its factor verified
no longer ago than `SessionMaximumAuthenticationAge`; current `SecurityVersion`
and `CredentialVersion` equal the stored ones; for a zone-bound grant, its zone
is still listed with the same fingerprint and the current address is inside that
zone (not merely any zone); for an any-network grant, `AnyNetwork` is still on;
the access outcome is `Allow`; the subject has no excluded role now; the subject
still has the factor kind; the login is not Recovery. Then the login finishes
without `SecondFactorRequired`. A grant that fails any condition is as if none
had been presented: the normal second factor, with the same answer, and a
`.Rejected` audit row naming the reason. The session gets MultiFactor with
`SessionAuthentication.Method` set to the remembered factor kind (`Totp` or
`Passkey`), so the `/state` method vocabulary does not change, and a new
optional `SessionAuthentication.RememberedFactorId` marks it, next to the zone
id and fingerprint of the grant. The marker is stored inside the protected
authentication of the session row, so no column is added, and it is what
refresh, tenant MFA and `/state` read. The session's authentication time is the
older of the primary time and `FactorVerifiedAt`, so any endpoint with an
explicit `maximumAge`, factor management, the 0.32 raise and action
confirmation ask for a live factor once the remembered factor is older than the
age each accepts. Remembrance never satisfies a step-up
proof or an action verification, and a login admitted by it does not update the
factor's `lastUsedAt`. The session never outlives its grant: its absolute expiry
is clamped to the grant's `ExpiresAt`.

`ExpiresAt` is `FactorVerifiedAt + Lifetime`, not sliding; use does not
extend it. `Lifetime` defaults to 7 days and is at most 30, and start fails when
it is longer than `SessionMaximumAuthenticationAge`, because a remembered login
carries the age of its factor.

Tenants. A host relaxation never applies in a tenant that did not opt in.
`AllowTenantRelaxation` (host option, off, needs `AllowTenantZones`) only allows
tenants to opt in; each tenant then opts in through its own setting,
`PUT /access/tenant-settings?tenantId=` with `{ acceptRelaxations: true }`,
audited as `Authentication.AccessRuleChanged` and raising
`tasselli.access.zone.widened` when it turns on. In a tenant that has not opted
in, a session admitted by a remembered factor counts as below MultiFactor for
that tenant's MFA, and the longer step-up age of `ZoneStepUp` does not apply to
a step-up in that tenant. A tenant that opted in still only adds friction: its
rules fold with the host rules, and any non-`Allow` outcome, the tenant's
included, voids the relaxation. No tenant setting or rule can create a
relaxation or name a zone for one.

Revocation. A `SecurityVersion` or `CredentialVersion` bump (password change or
reset, factor enroll or remove, factor reset by staff) voids every grant of the
subject by comparison; no row is written for it. Renaming a factor bumps
nothing and keeps the grants. A grant is marked revoked (`RevokedAt`, with an
`Authentication.RememberedFactorRevoked` row) by:

- `DELETE /remembered-factors`, which revokes only the grant the device
  presents. It needs a session and no fresh factor: it can only remove a
  privilege, and it is not a `StepUp` point, so no rule refuses it.
- `DELETE /remembered-factors/all`, which revokes every grant of the user. It is
  `RequireTasselliAssurance(MultiFactor, 5 minutes)` and a `StepUp` point held to
  the host rules alone.
- Revoking all sessions (`POST /revoke-all`, staff `InvalidateSubjectAsync`),
  which revokes every live grant of the subject in the same transaction.
  Revoking the other sessions (`POST /revoke-others`) revokes every grant but the
  one the asking device presents, so that device keeps its trust and the others
  ask for their factor again; the public `RevokeOtherSessionsAsync`, which
  knows no device, revokes them all. Revoke-others needs the EF session store
  itself: a store that wraps it and hides its interface revokes the other
  sessions and leaves the grants. Revoke-all and revoke-others reach only the
  table of the EF session store's context, which must be the access store's
  table on the same database (a start check); a host-supplied
  `IRememberedFactorStore` is not reached by them.

Eviction at `MaximumPerSubject` is not a revocation of this kind: the store
deletes the oldest live grant and writes an `Authentication.RememberedFactorRevoked`
row for it.

Both `DELETE` routes refuse impersonation with 409 `Impersonation.ActorRefused`
and `ImpersonationActions.AccessAdministration`, and expire the cookie of the
request when it carried one. Zone removal or edit voids the grants bound to
that zone through the fingerprint. Subject erasure deletes the rows. Rows are
purged 30 days after they expire or are revoked.

Audit: `Authentication.RememberedFactorIssued`, `.Used`, `.Rejected` (with
the reason: expired, version, outside zone, policy) and `.Revoked`. The detail
row carries the host zone id, and a null zone id on a remembered row means an
any-network grant.

The second relaxation, `ZoneStepUp` (class `ZoneStepUpOptions`, heading
"Weaker: longer step-up inside a zone"), lets a step-up check accept an older
authentication than `StepUpMaximumAge`, up to `MaximumAge`, inside a listed
zone. It needs `AcknowledgeWeakerStepUp = true`, which fails start when missing.

```csharp
public sealed class ZoneStepUpOptions
{
    public bool AcknowledgeWeakerStepUp { get; set; }
    public ImmutableArray<string> Zones { get; set; } = [];   // host zone ids only, at least one
    public TimeSpan MaximumAge { get; set; } = TimeSpan.FromHours(1); // more than StepUpMaximumAge, at most 1 day
}
```

The rule: where an endpoint declares an assurance requirement, the age it can
use is capped by `StepUpMaximumAge`. Inside a listed zone the cap becomes
`MaximumAge`, for two instants only: the session's own authentication time, and
the start of an elevation window. Each is recorded with the zone it happened in
(`SessionAuthentication.StepUpZoneId` from the login, `SessionElevation.ZoneId`
from the `/elevate` request), and counts only when the request that relies on it
is inside the same listed zone. The longer age only raises a cap: the age an
endpoint or a rule declares stays a ceiling, so an endpoint that asks for two
minutes still gets two. A step-up proof keeps its own short lifetime. The zone
id is recorded without a fingerprint, so a host that widens a listed zone widens
this relaxation with it, within the one-day cap.

It never applies to an action's age, `TicketLifetime`, factor management,
recovery code regeneration, impersonation start or an endpoint that only accepts
a proof (`AcceptTasselliStepUp` alone); to a session that a remembered factor, a
recovery code or an impersonation made; when the request is outside the zone
where the authentication or the window happened; in a tenant that has not opted
in; or when any access decision of the request is not `Allow`. A check that
passes only because of the longer age is audited as an `AccessEvaluated` row with
outcome `allow` and the zone id, and counted.

### Session behavior when the address changes

By default there is no per-request address check. The policy is re-evaluated on
refresh (`ReevaluateOnRefresh`, on by default) and at every step-up and
tenant entry. Unless `EvaluateEveryRequest` is on (see
[Check of every request (0.39.0)](#check-of-every-request-0390)), refresh
re-evaluation is the only check that bounds a stolen Deny-covered session outside
the zone, so turning it off is a host choice that the guide marks as weaker. The grant check of a remembered session runs at
refresh whatever that option says.

The refresh seam. `InteractiveSessionService.RefreshAsync(token, requestId,
client, ct)` has no address. Between `ReadSessionAsync` and the rotation in
`RefreshSessionAsync` (line 424) it reads the principal (line 417) and, in an
impersonation session, runs `ReauthorizeAsync`, which may end the impersonation
and loads the staff principal (lines 1380-1432). An evaluation after the
rotation, where the context re-check of `SessionAssertions.CurrentAsync` runs,
would leave a rotated token behind a refusal and send the client's retry into
replay handling. So `RefreshAsync` gains an overload with a
`Func<RefreshAccessContext, CancellationToken, ValueTask<RefreshAccessOutcome>>`
callback, which the `/refresh` route passes with the resolved address. It runs
after `PrincipalAsync` and `ReauthorizeAsync` and before `RefreshSessionAsync`.
`ReauthorizeAsync` (line 1383) already loads the staff principal; it returns it
as well (an internal change), so `RefreshAccessContext` gets `ActorRoles`
without a second read. `RefreshAccessContext` carries the session, its selected
context, the principal's roles and, in an impersonation session, the staff actor
and its roles (`ActorRoles`). Tenant roles for the selected context come from
`GetTenantAsync` after the `CanSelectContextAsync` membership check. Every
refresh outcome is decided there, before anything rotates: `Continue`,
`ClearContext`, `Revoke`, `RequireMultiFactor` and `Unavailable`. The public
`SessionRefresh` record gains no `ClearContext` member: on `ClearContext` the
service always clears after the rotation, through its existing
`ClearContextAsync`, as it already guards `AbsoluteLimit` after the store call
(lines 453-457). `ClearContextAsync` returns a bare `Task`, so the service then
returns the grant with `Session = grant.Session with { ContextId = null }`, as
`SessionAssertionIssuer.CurrentAsync` does when it clears a context; the
`/refresh` route therefore issues no context assertion for the cleared tenant.

`/elevate` uses the same kind of callback in `ElevateAsync`, after its
`PrincipalAsync` and before `ElevateSessionAsync` consumes the proof. The
`ElevationLifetime` null check (lines 543-548) runs before the callback, so
a host with elevation off answers 403 `Authentication.ElevationUnavailable`
to everyone, Deny or not, which reveals nothing. At refresh:

- A host `Deny` revokes the session family. The refresh answers 401
  `Authentication.InvalidSession`, as for any revoked session; the
  revocation writes the existing `Authentication.SessionRevoked` audit code
  next to `Authentication.AccessEvaluated`, which carries the reason, and
  publishes the end through `ISessionEndChannel` with a new
  `SessionEndReasons.AccessPolicy`.
- A tenant `Deny`, and a tenant `RequireMultiFactor` or
  `RequireFreshStepUp` (which folds to it at refresh) on a session below
  MultiFactor, only clear the session's selected context, as the refresh
  already does when `CanSelectContextAsync` refuses it (see
  [Tenant deny zones (0.34)](#tenant-deny-zones-034)). A session that meets
  MultiFactor meets a tenant's factor as it meets the host's, and keeps its
  context. That exemption applies only when the session was not
  admitted by a remembered factor in a tenant that has not opted in to
  relaxations. Only host outcomes may refuse a refresh, so one tenant never
  ends a session that other tenants use.
- A retry within `RetryWindow` answers with the grant the store saved at the
  rotation, whose context may be one an earlier refresh then cleared. So the
  service also clears the context of any grant whose context is not the one
  access judged at this refresh, and the route issues no assertion for it.
- A host `RequireMultiFactor` on a session below MultiFactor, or
  admitted by a remembered factor, revokes the session family, publishes
  `SessionEndReasons.AccessPolicy`, and answers 401
  `Authentication.MfaLoginRequired`, with no reason, so the client signs in
  again with a factor and no refresh token stays usable; the session routes'
  `HandleAsync` already maps it to 401. A host `RequireFreshStepUp` has no
  meaning at refresh and folds to `RequireMultiFactor`. A SetupRequired
  restricted session is exempt: it is what `RequireMultiFactor` gives a
  subject without a factor at login, it can only enroll one, and
  `SetupSessionLifetime` caps it, so revoking it at refresh would only send
  a slow enrollment back to the login. An enrollment raises the session to
  MultiFactor in place only when the first factor was proven again for it
  (Session raise after enrollment, 0.32.0); otherwise the restriction is
  lifted and the session stays Primary. Its `signInAgainForMfa` follows the
  subject's MFA policy, which an access rule is not part of, so it can be
  false; the next refresh under that rule then revokes the session with
  `Authentication.MfaLoginRequired`, and the login that follows asks for the
  new factor and reaches MultiFactor.
- A session admitted by a remembered factor is checked against its grant at
  every refresh, whether or not `ReevaluateOnRefresh` is on, and also when
  `RememberedFactor` has been switched off since (then every remembered
  session ends, so turning the option off leaves no weaker session behind). The
  check reads the grant by id. The family is revoked and the answer is 401
  `Authentication.MfaLoginRequired` when the grant is revoked, evicted, erased
  or another subject's (silently, the rows already say why); when it expired
  or the account's `SecurityVersion` or `CredentialVersion` differs from the
  grant's; when a zone-bound grant's zone is no longer listed or its
  fingerprint changed, when a role is now excluded or an any-network grant's
  option is off; and when a zone-bound session is refreshed from an address
  outside its zone (audited `.Rejected` with `outsideZone`, and
  `tasselli.access.remembered.outside` raised). Any host outcome other than
  `Allow` ends it too, and a tenant outcome other than `Allow`, an opted-in
  tenant's included, makes the session count as below MultiFactor for that
  request. A gate that did not run answers 503 and revokes nothing.
- A block answers 401 `Authentication.InvalidSession` before the token is
  read, and revokes nothing (see
  [Manual source blocking (0.34)](#manual-source-blocking-034)).
- A failed country resolution, an unavailable store or source answers 503;
  nothing rotates and nothing is revoked, so the client retries with the
  same token.
- Once a decision exists, its audit row, the revoke, the session end and
  the security event are not cancelled with the request. A revoke never
  waits on its `AccessEvaluated` row: a row that cannot be written is
  counted (`tasselli.access.audit.errors`) and logged, and the session still
  ends. A refresh that would rotate, or a proof `/elevate` would redeem,
  whose row cannot be written answers 503 instead.
- `Allow` changes nothing.

The access token lifetime therefore bounds how long a stolen cookie works
outside the zone only in two cases: a rule that answers Deny at refresh, and
a session admitted by a zone-bound remembered factor (marked so the check is
exact; an any-network grant has no zone to hold its session to). A
session whose login presented a live factor keeps working outside the zone
until it expires or is revoked, unless a Deny rule covers refresh; that is
the same exposure as today.

### Check of every request (0.39.0)

This section amends the RFC. Before it, a stolen session or access token worked
outside the zone until its next refresh or until the access token expired, and a
block added during a session had the same delay. `EvaluateEveryRequest` closes that
window for hosts that ask for it.

It is off by default because of two costs. A person who changes network, such as a
phone that leaves the office Wi-Fi, is refused in the middle of their work. And the
policy becomes a dependency of every request: work on each one, and 503 on each one
when the block list is older than 5 minutes.

- **Where.** `InteractiveSessionHandler`, the session scheme, runs the check after it
  read the session and before it hands the identity to the request. No order of
  middleware skips it, and a missing, late or untrusted gate is 503. A refused
  session leaves no identity, so routes that allow anonymous callers still answer.
  `/logout` is one of them and stays reachable.
- **What.** The source blocks, the host country lists and the host rules of the
  `Refresh` point. There is no new `AccessPoint` value: stored tenant rules, their
  JSON and the validator do not change, and a host that already has a `Refresh` rule
  only sets the option.
- **No store read.** Everything is in the memory snapshot of the gate and the
  evaluator. Tenant rules need `CanSelectContextAsync` and `GetTenantAsync`, which
  are reads of the product, so they are left out, and so are host rules with
  `TenantRoles`. A country list uses the resolver's 10-minute cache.
- **Answer.** 403 `Authentication.AccessDenied` for a block, a country and a rule.
  Nothing is revoked. A 401 would make the client refresh, and a refresh from
  outside a Deny ends the session, so a phone that changed network for one request
  would be signed out for good. A policy that cannot be read is 503
  `Authentication.AccessPolicyUnavailable`. Refresh keeps its own behavior.
- **Factor outcomes.** `RequireMultiFactor` and `RequireFreshStepUp` refuse the
  sessions that a refresh would end for them: those below MultiFactor, except a
  SetupRequired session, and those a remembered factor admitted. A MultiFactor
  session goes on. The age of `RequireFreshStepUp` is not measured, because a step-up
  on every request could not be met.
- **Remembered sessions.** The zone of the grant, its fingerprint, the excluded roles
  and the option are compared in memory. The grant itself is read at refresh.
  `ZoneStepUp` does not change.
- **Impersonation.** The staff actor's roles count, as at refresh. The scheme already
  read them to keep the impersonation alive.
- **Hub connections.** The handshake and each long polling request are checked. The
  registry's own check of an open connection is not a request and is left alone. An
  open socket keeps its peer and closes when its access token expires.
- **Credentials.** Personal access tokens and API keys keep their own network policy.
- **Audit.** No row per refused request, which a client that polls would turn into a
  flood. Blocks and host countries count in the existing hourly row. A rule's
  refusal is counted on `tasselli.access.decisions` with `point` `request`, and is
  audited when a refresh meets it.

### Audit and detection

Authentication audit events (in `authentication_audit`, with access context
when enabled). An audit row holds only its code, so the detail of each event
below goes in a new detail table, `authentication_audit_access`, written
through a new partial of `EfStrongAuthenticationStore<TContext>` that reuses
`AddAuditAsync`, as `authentication_audit_action` is. Its event kind is
one of `evaluated`, `refused-hour` (the hourly row of refusals without a
subject), `zone-changed`, `rule-changed`, `block-added`, `block-removed`
and `standing-snapshot`, and `remembered-issued`,
`remembered-used`, `remembered-rejected` and `remembered-revoked`: the
remembered-factor events write a detail row too, with the zone id and, for
a rejection, the reason. Its columns: audit row id (key), event kind,
access point, outcome, reason, rule id, zone id,
tenant id, block id, country value, hour start and end (UTC ticks), hit
count, overflow count, and a change JSON for the change events (old and new
values, author, previous hash). Its digest is an `AuditCanonicalWriter`
with the prefix `access-detail`, writing those values in that order after
the row id: strings with `Text` (null allowed), ticks and counts with
`Number64`, absent numbers with `NullableNumber64`, the change JSON as
`Text` of its canonical (JCS) form. The networks in a change JSON are
configuration an administrator entered, not client data, so they stay in
the hash. The action digest is appended with `NullableHash`, whose `0x01`
is the presence marker of a nullable value
(`AccessAuditContent.cs`, lines 53-55), not a tag, and
`AuditCanonicalWriter` (lines 42-125) has no method that writes a raw byte.
So `AuditCanonicalWriter` gains a public `TaggedHash(byte tag, string hex)`
that writes the tag byte and then the raw 32 bytes of the hash.
`ComputeHash` appends `TaggedHash(0x02, accessDigest)` after the optional
action digest, and only when a detail row exists. An action digest always
starts with `0x01` and the access digest with `0x02`, so neither can be
read as the other, and `ToJson` writes
`"access"` only then. Hashes and exports sealed before 0.34.0 stay
byte-identical.

- `Authentication.AccessEvaluated`: every login, refresh and step-up decision
  whose outcome is not `Allow`, plus every `Allow` that used a
  relaxation. A decision that is not `Allow` and refuses nothing (at
  refresh a host or tenant factor the session meets, or a host factor a
  SetupRequired session is left to meet; at a step-up check or a tenant
  entry a factor the session's own login meets, with no proof in play) is
  written at most once per access point, session, tenant and outcome per
  clock hour, a throttle kept in memory on each node, so such a row never
  hides a refusal. Refusals, revocations, cleared contexts and a factor
  outcome met only with a proof are always written. A row that cannot be
  written for a decision that lets the request go on answers 503 before
  anything is redeemed, minted or stored; a refusal is still answered as
  the refusal.
  A plain `Allow` is never audited; metrics count every decision.
  Detail: outcome, rule id, zone id or `unknown`, reason, access point.
- Blocks and host country denials on routes without a session have no subject.
  Each node counts them in memory per block or country and hour, and its hosted
  service writes one `AccessEvaluated` row per block or country when the hour
  closes, and flushes the open hour in `StopAsync`, with the flush instant
  as the hour end. A row is written once and
  never updated, as the hash chain requires. Its chain fields: `AuthorityHash`
  from `InteractiveSessionOptions.Authority`, a null account key and actor key,
  `OccurredUtcTicks` the write instant (the hour bounds are in the detail), no
  access-context row (`withClient: false`), and the partition from
  `IAuditPartitionResolver` with a null subject key. The hashed detail holds
  only the block id or the country value, the hour start and end, the hit count
  and an overflow count. Client data never enters the hash, as
  `AccessAuditContent` requires: the ten source partitions
  (`GetClientIpPartition`) with the most hits and their counts go in a side
  table, `authentication_audit_access_sources`, outside the hash. The side
  rows follow the access context's rules for client data
  (`AccessContextOptions`, `src/Tasselli.Authentication/AccessContext.cs`):
  they are written only when `CaptureIpAddress` is on (off by default),
  their payload is protected with the data protector the access-context rows
  use (`EfAccessContextOperations.cs`, lines 440-473), and they are deleted
  after the shorter of 30 days and `AccessContextOptions.Retention`. The
  counter keeps at most 1,000 partitions per block or country and hour, and
  at most 100,000 partitions per node and hour across all keys; hits from
  further partitions only raise the overflow count of their key. Counters are
  per node, so a host with several nodes gets one row per node, and a node that
  stops without `StopAsync` loses its open hour (metrics still have it).
- Tenant-entry decisions follow the same rule: a refusal is written every
  time, a factor outcome the session's login meets once per session, tenant
  and outcome per hour, and every decision is counted in metrics.
- `Authentication.NetworkZoneChanged` and `Authentication.AccessRuleChanged`:
  actor, tenant or host, old and new values in full.
- `Authentication.SourceBlockAdded`, `.Removed` and
  `Authentication.StandingBlocksSnapshot` keep their detail (author, reason,
  networks and expiry; count, build time and list hash) in the same table.

Detection signals through `ISecuritySignalWriter`, under `tasselli.access.`.
Tasselli reserves `tasselli.`, `fab.`, `decoy.` and `honeypot.`
(`src/Tasselli.Application/Security/Detection/SecurityRules.cs`), so these are
Tasselli's own rules and products cannot forge them:

| Rule | Severity |
| --- | --- |
| `tasselli.access.deny` (a policy Deny after a valid factor) | Medium |
| `tasselli.access.zone.widened` (a zone change adds more than one IPv4 `/24` or one IPv6 `/48`, uses `AllowWideZones`, or a tenant relaxation is enabled) | High |
| `tasselli.access.address.unknown` (share of null addresses above 5% over 10 minutes, counting under `BffAuthenticated` only requests whose TCP peer is in `BffPeers`, so direct native clients do not keep it raised) | High |
| `tasselli.access.address.dominant` (one address outside every host zone and `BffPeers` carries more than 50% of distinct subjects over 10 minutes, with at least 20 subjects: a proxy collapsing every client into its own address; an office NAT inside a host zone is expected) | High |
| `tasselli.access.remembered.outside` (a grant presented outside its zone) | Medium |
| `tasselli.access.block.hit` (one signal per block per hour, on its first hit; `PlacementKey` `b:{id}`, no source partition) | Low |
| `tasselli.access.block.standing` (daily count and list hash of standing blocks) | Low |
| `tasselli.access.block.permanent` (weekly list of `Permanent` runtime blocks for review) | Low |
| `tasselli.access.country.denied` (one signal per country and level per hour, on its first denial; `PlacementKey` `country:{code|unknown|unresolved}:{host or tenant id}`, no source partition) | Low |
| `tasselli.access.gate.late` (gate ran after routing, authentication or a started response; once per process) | Medium |
| `tasselli.access.gate.missing` (an evaluation point saw no gate feature; once per process) | High |
| `tasselli.access.zone.dangling` (a tenant rule references a zone that no longer resolves; once per tenant and hour) | High |

The dispatcher deduplicates by rule, `PlacementKey`, `SourcePartition`,
drill and decoy ids and the hour (`AlertKeys.Dedup`,
`src/Tasselli.Detection/Signals/AlertAdmission.cs`, lines 81-96). With the
block or country as `PlacementKey` and no partition, each block or country
gives one alert per hour. Tasselli writes one signal per block or country
and hour per node, so the alert's update `Count` counts those signals, not
hits; the hit count is only in metrics and in the hourly audit row. A
`SecuritySignal` has no count member, and `Detail` (at most 400 bytes)
carries no network list and no secret. The 10-minute windows of the address
rules live in memory on each node.
New-country and impossible-travel detection do not exist today, and this
proposal adds none (see [Location conditions](#location-conditions)).

Metrics, on the `Tasselli.Authentication` meter:
`tasselli.access.decisions{point,outcome,reason}`,
`tasselli.access.unknown_address`, `tasselli.access.zone_store.errors`,
`tasselli.access.block.hits{block}`, `tasselli.access.country.denials{country}`
and `tasselli.access.country.unknown`, so a failing resolver is visible.

### HTTP and wire changes

`AuthenticationStateV2` gains an `access` member. Like `features`, the
identity route sets it from the request's resolved address, never
`ReadAsync`, which has no request, and it is omitted when null: it appears
only when the access policy is registered. `rememberedFactor` and
`relaxations` are present only when a relaxation is configured.

```json
"access": {
  "zone": { "id": "main-office", "displayName": "Main office" },
  "reason": null,
  "rememberedFactor": { "active": true, "expiresAt": "2026-12-11T09:00:00+00:00", "scope": "zone" },
  "relaxations": ["rememberedFactor", "zoneStepUp"]
}
```

`zone` is null outside every zone. No zone network is ever on the wire.
`reason` is null unless `/state` is read with `?tenantId=` and the access
policy refuses this session's entry to that tenant; then it is
`outsideZone`, `unknownAddress`, `rule` or `country` (blocks are host-only
and never apply at tenant entry). That is the
only place a reason reaches a client: every refusal answer, before or after
a session exists, carries its code and no reason.

Before a session exists a Deny is the generic `Authentication.AccessDenied`
or the route's wrong-credential answer (see the Deny response rule in
[Country conditions, deny only (0.34)](#country-conditions-deny-only-034)).
The second-factor login answer gains no reason: even a fixed `policy` value
would tell an unauthenticated caller that a rule matched its current
address. No zone name before the session exists. With `RememberedFactor` the
second-factor answer gains `rememberFactorOffered: true` and
`rememberFactorScope` (`"zone"` or `"anyNetwork"`) when the client may ask for
it, whatever the outcome and the subject's roles (the scope tells only whether
the address is inside a listed zone), second-factor completion accepts
`rememberFactor: boolean`, primary login bodies accept
`useRememberedFactor: boolean` (default true; without `RememberedFactor` both
inputs are accepted and ignored), and a login that
issued a grant answers with the secret once: in the `{CookiePrefix}rf` cookie
for the browser profile, in `rememberedFactor: { token, expiresAt }` for the
native profile. `/state.access.rememberedFactor` carries `active`, `expiresAt`
and, while active, `scope`; `relaxations` lists what would apply to this session
at this address now, `rememberedFactor` and `zoneStepUp`, and is empty when none
would. The identity CORS policy allows the header `X-Tasselli-Remembered-Factor`
only with `RememberedFactor`.

Admin routes, all `RequireTasselliAssurance(MultiFactor, 5 minutes)`.
Tasselli does not decide who administers a tenant or the host, so it calls
the host's predicates:

- Every route with `tenantId` calls
  `AuthorizeTenantAdmin(http, tenantId, ct)` before it reads or writes
  anything; false, or an unknown tenant, answers 403
  `Authentication.AccessDenied`, the same answer for both. Tenant routes are
  mapped only with `AllowTenantZones`, and mapping fails at start when
  `AuthorizeTenantAdmin` is null.
- The block routes and the host form of the test route call
  `AuthorizeHostAdmin(http, ct)`; mapping fails at start when it is null.
  Tenant admin rights never reach host data.
- `POST /access/zones/test?tenantId=` reports, for the tenant admin, the
  matching zones and rules of that tenant only, and the `TenantReferable`
  host zones by id; no other host zone is evaluated. Without `tenantId` it
  needs `AuthorizeHostAdmin` and reports host zones, host rules and blocks.
  The route allows `ZoneTestLimit` (an `AttemptLimit`, 30 a minute by
  default) per caller, under the key `access.zone-test.subject` and the
  caller's account key, through `IAuthenticationAttemptLimiter`, as
  `FactorRenameLimit` does, and answers 429
  `Authentication.AttemptsExceeded` above it, so it cannot sweep the
  address space; without a limiter it is not mapped. Subject erasure
  deletes those limit rows, as it deletes `factor.rename.subject`
  (`EfSubjectErasure.cs`, line 858). The erasure computes limit keys in the
  EF package (lines 828 and following), which does not reference the
  AspNetCore package, so the limit is exposed through a holder type in
  `Tasselli.Authentication`, `AccessLimitOptions`, that the registration
  fills from `ZoneTestLimit` and the erasure resolves.

| Route | Body |
| --- | --- |
| `GET /access/zones?tenantId=` | list |
| `PUT /access/zones/{id}?tenantId=` | `{ displayName, networks }` |
| `DELETE /access/zones/{id}?tenantId=` | |
| `GET /access/rules?tenantId=` | list of the tenant's rules; reserved rows never appear |
| `GET`, `PUT /access/countries?tenantId=` | `{ denyCountries, allowOnlyCountries }` |
| `GET`, `PUT`, `DELETE /access/rules/{id}?tenantId=` | `AccessRule` JSON |
| `GET`, `PUT /access/tenant-settings?tenantId=` | `{ acceptRelaxations }`; only with `AllowTenantRelaxation`; the value must be present; writing the stored value changes and audits nothing |
| `POST /access/zones/test?tenantId=` | `{ address }`: which zones and rules match, for the admin's own check |
| `DELETE /remembered-factors` | the grant the device presents, `{ revoked }`; no fresh factor; mapped by `MapTasselliIdentity` only with `RememberedFactor` |
| `DELETE /remembered-factors/all` | every grant of the user, `{ revoked }`; `MultiFactor` within 5 minutes; as above |
| `GET /access/blocks`, `PUT`, `DELETE /access/blocks/{id}` | `{ networks, reason, expiresAt }` or `{ networks, reason, permanent: true }`; host only, `AuthorizeHostAdmin` |

Host zones, rules, standing blocks and host country lists are options only,
not editable over HTTP; runtime blocks are the one host-scoped write. A tenant
deny zone is `PUT /access/zones/{id}?tenantId=` with `kind: "deny"`; tenant
country lists go through `/access/countries`. With an `IAccessZoneSource` the
tenant zone routes are not mapped. The admin routes answer as the other
identity routes do (`ResultEnvelope`, `no-store`, identity CORS, CSRF or
binding header). The identity CORS policy allows `GET`, `POST`, `PATCH`
and `DELETE` (`IdentityCors.cs`, lines 22-28); it gains `PUT` for the admin
routes. Block writes audit
`Authentication.SourceBlockAdded` and `.Removed` with author, reason, networks
and expiry; a blocked caller sees no reason. Tenant routes exist only with
`AllowTenantZones`. No tenant rule can unlock a relaxation; a tenant's
`acceptRelaxations` only lets host relaxations apply in that tenant.

Kit (sketch): `parseState` gains an optional `access` member validated with the
same helpers (`text(displayName, 80)`, `name(reason)`); absent stays absent.
The BFF needs no new address code: it already forwards
`event.getClientAddress()`. It adds a start warning, not a refusal, when
running on Node with no `ADDRESS_HEADER` and a non-loopback peer: the Kit
cannot tell a direct socket from a proxy, refusing would break the rate limits
and honeypot that work today, and the backend is the enforcement point
(`BffPeers`, refused private ranges, `tasselli.access.address.dominant`).
`SecurityPanel` shows "Recognized network: Main office" or "Outside your
organization's networks". With Tasselli 0.34.0 the BFF carries the
remembered-factor cookie as a BFF-held credential, and the panel shows the
remembered device with its expiry and a "Forget this device" action, which
calls the scoped `DELETE /remembered-factors`. New
`kit.*` keys in
`messages/en.json` and `messages/it.json`, which `messages.ts` and
`messages-it.ts` expose.

### Persistence and migration impact

New EF mappings in `Tasselli.Authentication.EntityFrameworkCore`, applied by
the host, migrations generated by the host (Tasselli ships none):

- `authentication_network_zones` (`NetworkZoneConfiguration`): authority,
  tenant id (empty string for none, so the unique index needs no filter),
  kind (`zone`, `deny` or `block`), zone id, display name, networks as a
  JSON text column (at most 64 x 64 characters), version, updated at (UTC
  ticks). Stored block ids are bare, without `b:`; the kind tells them
  apart. Unique (authority, tenant id, kind, zone id).
- `authentication_access_rules` (`AccessRuleConfiguration`): same keys plus
  kind, rule JSON and version. Unique (authority, tenant id, rule id); the
  rows that are not rules use reserved rule ids that contain `:`,
  which a rule id cannot, so they never collide with one. With an
  `IAccessZoneSource`, the last audited snapshot hash of each tenant is the
  row `:source-hash`. A tenant's country lists are the row `:countries`, and
  its `acceptRelaxations` setting the row `:settings`. Reserved
  rows are not rules: `GET /access/rules` never lists them and they do not
  count toward the 32-rule limit.
- Runtime blocks use `authentication_network_zones` with kind `block` and the
  extra columns reason, nullable author key, nullable expires at and
  permanent; expired
  rows are deleted 30 days after expiry (the audit keeps the history). Tenant
  deny zones use kind `deny` with their tenant id; tenant country lists are
  rule JSON. Standing blocks and host country lists are not persisted.
- `authentication_remembered_factors` (`RememberedFactorConfiguration`),
  needed only with `RememberedFactor`: as in
  [The remembered factor inside a zone](#the-remembered-factor-inside-a-zone);
  index (account key, expires at) and unique secret hash.
- `authentication_audit_access_sources`
  (`AuthenticationAuditAccessSourceConfiguration`): audit row id, protected
  payload (source partition and hit count), expires at; outside the hash,
  written only with `CaptureIpAddress`, deleted after the shorter of 30 days
  and `AccessContextOptions.Retention`.
- `authentication_audit_access` (`AuthenticationAuditAccessConfiguration`):
  one detail row per access audit event, keyed by the audit row id, as
  `authentication_audit_action` is. With the access chain on, it must also
  be mapped on the chain's identity context; startup fails otherwise, so a
  sealed access event never recomputes as tampered.

Each configuration takes the optional schema, as the existing ones do.
`AddTasselliAccessStore<TContext>` registers the EF store, as
`AddTasselliActionConfirmationStore<TContext>` does, and `AddTasselliAccess`
fails at start without an access store, since runtime blocks and the
tenant routes need one.

Host zones and rules stay in options. Tenant zones are cached per tenant with a
30-second refresh and an optimistic version; a read failure of the Tasselli
store fails closed at once, while a source keeps its last good snapshot for 5
minutes. The difference is intended: the store shares the identity database,
whose outage already fails login, while a source is a product dependency with
its own outages. With an `IAccessZoneSource` the store holds no tenant zones;
the source's snapshots are cached and validated the same way (see
[Zones](#zones)). Under a database per tenant
(`Tasselli.Tenancy.EntityFrameworkCore`) the tables live with the identity
tables in the host database, not the tenant one, because login and refresh run
before a tenant is routed. Subject erasure deletes the remembered-factor rows,
sets the author key of a runtime block to null when its author is the erased
subject, and keeps audit and detail rows, as it does for every audit table;
retention extends to the remembered-factor table. No change to existing tables:
the remembered-factor marker lives in the session's protected authentication.
`AuthenticationStateV2` stays version 2. The block snapshot refresh, expired
block deletion and the daily and weekly signals run in a hosted service in the
AspNetCore package, as the action confirmation sweep does.

### Test plan

- Unit: address resolution matrix (forwarding on/off, proof valid/invalid,
  infrastructure peer, scope id, mapped IPv4, null); zone validation limits,
  `/0`, private ranges, overlap; precedence folding (deny wins, shortest age,
  host plus tenant, order independence); custom `IIdentityPolicyProvider`
  plus rules (rules still apply); `BffPeers` required at start and a valid
  secret from a peer outside it; tenant zone namespace, tenant `Login` rule
  refused, relaxation options refusing tenant references; an
  `IAccessZoneSource` snapshot validated like the store, an invalid or null
  one keeping the last good snapshot for 5 minutes and then failing the
  tenant closed, a changed one audited once across two nodes and a restart,
  an unknown tenant answering empty, the tenant zone routes unmapped with a
  source; a tenant id containing `:` parsed at the last colon; `Methods`
  refused outside `Login`, a role rule never matching without a subject;
  NAT64 and 6to4 refused without `AllowPrivateRanges`.
- Host zone privacy: a tenant rule naming an unknown and an unmarked host
  zone getting the same error, the tenant test route reporting only
  `TenantReferable` host zones and answering 429 above `ZoneTestLimit`;
  subject erasure deleting the `access.zone-test.subject` rows.
- Registration: with access registered, the resolved `CredentialService`
  holding the coverage whether or not decoys are registered, and the start
  check failing when a host registration drops it.
- Refresh in impersonation: the callback running after `ReauthorizeAsync`
  with the staff's roles; on `ClearContext`, `ClearContextAsync` always
  called after the rotation, the returned session's `ContextId` null, and
  no context assertion issued on that refresh.
- Zone source hash: two nodes seeing a tenant first, one insert and one
  audit row; a later change audited once under the version guard.
- Tenant countries: `/access/countries` round trip, reserved rows absent
  from `GET /access/rules` and from the 32-rule count.
- Dangling references: deleting a referenced tenant zone refused, a host
  zone losing `TenantReferable` turning the tenant to 503 with
  `zone.dangling`, the startup warning.
- Partition side rows: absent with `CaptureIpAddress` off, protected, and
  deleted at the shorter retention; standing hits reported as `standing`;
  the 100,000-partition node cap.
- Impersonation start as a `StepUp` point with `ActorRoles`: the wrapper
  pass for the staff, the handler pass with the target answering 403 on a
  Deny and 401 `StepUpRequired` on an unmet age against the staff
  authentication; refused without the gate feature.
- Admin routes: a tenant admin of A refused on every route for B with the
  same 403 as an unknown tenant; mapping failing at start without
  `AuthorizeTenantAdmin` or `AuthorizeHostAdmin`; the test route scoped to
  the caller's tenant; impersonation refused with
  `ImpersonationActions.AccessAdministration`; `InvalidNetworkZone` and
  `InvalidAccessRule` answering 400, never 500.
- Login paths: password, TOTP, passkey second factor, discoverable passkey,
  OIDC callback, email link, recovery, impersonation start, decoy subject
  (same answer and timing class as real); the strictest decision across the
  primary and factor steps, an address change between them, discoverable
  passkey checked after the subject resolves; the synthetic
  `InvalidCredentials` leaving the name, pair and network windows spent as
  a wrong password does (no name-window release), with no
  `PasswordRejected` row; a stored continuation decision read back from its
  primitives; `IAccessRequestContext` filled once per request;
  the no-factor Deny shapes of the OIDC callback (`ExternalRejected`) and
  email link (`InvalidProof`); the session `/login` route answering 403
  `AccessDenied`.
- Tenant of a point: the overload's tenant and `RequireTasselliTenantMfaAsync`
  applying that tenant's `StepUp` rules, the latter redeeming a header proof on
  an endpoint without the assurance conventions, two tenant delegates failing
  startup, a null delegate result falling back to the context, the selected
  context used only without them, membership checked before the store so a
  non-member gets 403 even while the store is down.
- Personal access tokens: an Unrestricted token refused with
  `Credentials.InvalidNetworkPolicy` for a subject a zone-based host Deny
  rule covers; an `AllowList` accepted inside an admitted zone and refused
  with `0.0.0.0/0`, `::/0` or any network outside it; a non-Guid subject
  id or foreign authority refused; workload owners and hosts without a
  covering rule unaffected; `CredentialService` built without the
  evaluator skipping the check.
- Remembered factor: issue conditions, every rejection reason, each
  epoch bump, zone edit, eviction at the cap, outside-zone use, session time
  equals the older instant, explicit `maximumAge` still asks, a factor rename
  keeping the grants, `lastUsedAt` unchanged by a remembered login; tenant
  opt-in: refused without `AllowTenantRelaxation`, a remembered session below
  MultiFactor in a tenant that did not opt in and accepted in one that did; the
  any-network scope (grant without a zone, honored on any address, refused
  without its acknowledgement); the scoped and the full `DELETE`; revoke-all and
  revoke-others revoking grants; the session clamped to its grant; a host
  without the options seeing no new route, header, member, table or start
  failure.
- The refresh callback running after the principal read and before rotation: a
  refused, unavailable or `MfaLoginRequired` refresh leaving no rotated token,
  `MfaLoginRequired` revoking the family, `ClearContext` applied after the
  rotation with `SessionRefresh` unchanged; `/elevate` refusing before the proof
  is consumed; an access `Deny` from `RequireTasselliTenantMfaAsync` answering
  403, not 500; the session `/login` answering `MfaSetupRequired` as 403; a
  continuation from before the upgrade.
- Refresh and step-up re-evaluation, a host Deny at refresh answering 401
  `Authentication.InvalidSession` with `SessionEndReasons.AccessPolicy`, a
  refresh answering 503 without revocation when the store is down or a country
  resolution fails, a block at refresh answering `InvalidSession` without
  reading the token, every tenant non-`Allow` outcome only clearing the selected
  context; `/elevate`, the wrapper and the action filter answering a Deny with
  403 `AccessDenied` and the proof unspent, `access.reason` only on
  `/state?tenantId=`, a remembered session refused by tenant MFA
  without `AllowTenantRelaxation`, tenant entry audit throttling, the
  dominant-address signal ignoring host zones and `BffPeers`, the
  unknown-address signal ignoring direct peers.
- Stores on SQLite and PostgreSQL in tests, including concurrent zone writes
  with optimistic versions and concurrent grant use; DDL checked and
  run live on SQL Server 2022.
- Source blocks: refused overlaps, expiry cap and expiry at the instant, every
  anonymous route answering its wrong-credential shape, no account window spent,
  refresh answering `InvalidSession` with nothing revoked, snapshot staleness
  then 503, one `block.hit` signal per block and hour with `PlacementKey`
  `b:{id}`, one audit row per block and hour at hour close with the top ten
  partitions and the overflow count at the 1,000-partition cap, IPv6 blocks
  narrower than `/64` refused, audit of add and remove; `Permanent` within
  the cap and in the weekly signal.
- Standing blocks: one invalid entry fails startup, overlap refused, lookup
  against 10,000 mixed IPv4 and IPv6 entries with a build-time budget, stable
  snapshot hash and its change on a list change, the warning above 100,000
  entries.
- Tenant deny zones: never at login or anonymous routes, refresh drops only
  that tenant's context, no host zone reference.
- Gate position: the gate installed whenever `AddTasselliAccess` is registered,
  with no zone, block or country configured; a block created over HTTP later
  refusing at once; the gate refusing nothing and each route consulting its
  decision before reading the body; no country resolution on a product request
  while `EvaluateEveryRequest` is off;
  auto-install puts address resolution and the gate before every `Program.cs`
  middleware and after correlation; startup fails when a filter with
  `IRequestCorrelationStartupFilter` is registered after access, and under
  `BffAuthenticated` when the effective `BffClientIpOptions` do not enable
  forwarding; each late branch (endpoint set, authenticate result present,
  response started) logs once, signals once and throws in Development; every
  listed endpoint answers 503 without the feature, through each of the four
  writers (identity routes, session routes, `TasselliDenials` and the host
  exception handler); `gate.missing` once per process; no feature check without
  `AddTasselliAccess`.
- Countries: missing resolver fails startup; deny list lets unknown through,
  allow list denies no country, a failed resolution answering 503 at login,
  on anonymous routes and at refresh without revocation, `/refresh` reading
  only blocks before its body, the IPv6 cache keyed per
  `/64`, cache TTL, tenant lists absent at login, a country never lifting a
  factor, no reason before a session, `country.denied` with its
  `PlacementKey`.
- Action confirmation: a Deny at challenge issuance creates no challenge and
  spends no window; the challenge `assurance` shows a `RequireFreshStepUp`
  age; a Deny at verification spends no attempt and redeems no proof; a
  stricter outcome at verification than at issuance is enforced; a ticket
  minted before a zone change is consumed unchanged; `ZoneStepUp`
  never lengthens an action age or `TicketLifetime`.
- Hourly refusal rows: the hash covering only block or country, hour bounds,
  hit and overflow counts; partitions only in the side table and pruned; the
  open hour flushed in `StopAsync`; sealing and verification of a row with a
  null account key; `country:unknown` and `country:unresolved` keys.
- Email link: a zone Deny writing no persistent failed-login state.
- `SocketPeer`: startup failing when the `Network` options enable
  forwarding, and a later forwarding feature logged and signalled once.
- Audit detail: `TaggedHash` writing one tag byte and 32 raw bytes; the
  access detail row enters the chain hash under tag `0x02` and
  the export only when present, an action-only row and an access-only row never
  hashing alike, older sealed hashes unchanged, startup failing without the
  mapping on the chain's identity context.
- Kit contract: state with and without `access`, malformed `access` gives
  `Bff.InvalidBackendResponse`, the remembered-factor cookie never
  reaching page script, `SecurityPanel`
  component tests in both locales.

### Delivery plan

- **0.34.0**: address source declaration, zones (host options, the tenant
  store and `IAccessZoneSource`), rules with strictening outcomes only
  (`RequireMultiFactor`, `RequireFreshStepUp`, `Deny`), evaluation at
  login, refresh, tenant entry, step-up and action confirmation, audit with
  its detail table, `tasselli.access.` signals, `/state.access` without
  relaxations, admin routes with the host's admin predicates, manual and
  standing source blocks, tenant deny zones, deny-only country conditions,
  the auto-installed gate with late and missing detection, the tenant
  overload of `RequireTasselliAssurance`, and the refusal of Unrestricted
  personal access tokens, and the relaxations, each behind its own
  acknowledgement option: `RememberedFactor` (in a zone, and on any network with
  `AnyNetwork`), `ZoneStepUp`, the tenant opt-in (`AllowTenantRelaxation`,
  `acceptRelaxations`) and the remembered-factor table. The 0.34.0 release waits
  for this RFC.
- **Kit**: ships with Tasselli 0.34.0, after the Kit side of RFC 0001, parses
  `/state.access` and shows the panel display and the remembered-device UI.
- Later, not scheduled: location conditions (below).

## Security considerations

Principles fixed before this proposal: an IP address is not an identity and
reaches Tasselli second-hand; a missing or untrusted address is outside every
zone; context adds friction freely, and relaxes it only through named, opt-in,
bounded and audited options; a network never replaces an enrolled factor with
"password only".

### Threat model

| Threat | Effect if unhandled | Control in this design |
| --- | --- | --- |
| Spoofed `X-Forwarded-For` or `X-Bff-Client-IP` | Attacker claims an office address | Only `BffClientIpFeature.AuthenticatedAddress` or a declared socket peer counts; raw headers never. Forwarding enabled without a valid proof means no address. |
| Misconfigured proxy or Kit on Node without `ADDRESS_HEADER` | Every user shares the proxy's private address; a zone containing it admits everyone | Private, loopback, link-local, ULA and CGNAT ranges are refused in zones unless `AllowPrivateRanges` is set. Declared infrastructure networks never match a zone. Start check fails when the address source is undeclared. A public proxy that collapses every client into one address is caught by `tasselli.access.address.dominant`. |
| Shared NAT or VPN egress | Zone covers a coffee shop or a commercial VPN | Zones are an administrator assertion; validation caps width (IPv4 at least `/16`, IPv6 at least `/48`; wider only with `AllowWideZones`). Relaxations stay bounded and keep MFA enrolled; a zone that is widened later widens a `ZoneStepUp` that listed it, within its one-day cap. |
| Remembered-factor secret stolen, any-network grant | The attacker skips the second factor from any network until the grant ends | Only with `AnyNetwork` and its own acknowledgement. The grant lasts at most 30 days and never slides; a `SecurityVersion` or `CredentialVersion` bump voids it; revoke-all, `DELETE /remembered-factors/all` and `DELETE /remembered-factors` from the device it was taken from revoke it, and revoke-others only when called from another device, because it keeps the grant the asking device presents; `/all` or a password change is the full reset; the secret is `HttpOnly`, `Secure`, `SameSite=Strict` and host-only; it never satisfies a step-up or an action verification; tenants that did not opt in ignore it. Passkeys, which bind the proof to the device, are the recommended path for people who sign in from many networks. |
| Second-factor offer read before a session exists | A caller who knows the password learns the access outcome or the subject's roles | The offer ignores both: it depends only on the option, the factors offered and whether the address is inside a listed zone. Its scope (`zone` or `anyNetwork`, or no offer without `AnyNetwork`) tells whether the address is inside a listed zone, the only signal before a session exists, accepted because the zone names and networks stay hidden. |
| Remembered-factor secret stolen, zone-bound grant | The attacker presents it from outside the zone | Rejected as `outsideZone`, the normal second factor is asked, and `tasselli.access.remembered.outside` is raised; a session it admitted is ended at refresh when the address leaves the zone. |
| Compromised in-office device | Attacker inside the zone | Zones never lower below Primary plus an enrolled factor. Remembered factor is per device token, revocable, capped in days. Step-up for sensitive endpoints still needs a live factor. |
| Session cookie stolen, replayed from outside | Session used outside the zone | Refresh re-evaluation, on by default (see [Session behavior when the address changes](#session-behavior-when-the-address-changes)) and tenant-entry evaluation; zone-bound relaxations are lost outside the zone. |
| Tenant admin acting on another tenant | Admin of tenant A adds a deny zone `0.0.0.0/1` to tenant B, or reads B's zones | Every tenant route calls the host's `AuthorizeTenantAdmin(http, tenantId)` first and answers an unknown tenant and a refused one alike; mapping fails without it. Host data needs `AuthorizeHostAdmin`; the test route is scoped to the caller's tenant. |
| Zone list tampering by a tenant admin | Admin widens a zone to `0.0.0.0/1` | Tenant zones and rules only add friction; no tenant rule can unlock a relaxation, and a host relaxation applies in a tenant only after that tenant opts in, which `AllowTenantRelaxation` must allow. Zone writes need fresh MultiFactor step-up, are audited with old and new values, and raise a detection signal. |
| IPv6 privacy addresses | Office user misses the zone every day | Zones match prefixes, recommended `/48` or `/56`; evaluation never uses a single `/128` unless written. |
| BFF to backend hop | BFF secret leak lets anyone assert any address | BFF secret is already 32 to 4096 characters and stripped. With `AddressSource = BffAuthenticated`, `TasselliAccessOptions.BffPeers` is required (start fails without it) and a forwarded address counts only when the TCP peer that carried it is in `BffPeers`, so a leaked secret alone asserts nothing. |
| Password oracle | A zone Deny after password reveals the password was right | The single Deny response rule in [Country conditions, deny only (0.34)](#country-conditions-deny-only-034); decoys take the same path. |
| Zone name disclosure | Unauthenticated caller learns "Main office" exists, or that a rule matched its address | Pre-session answers carry no reason at all; names and reasons appear only in the authenticated `/state`. |
| Credential stuffing or lockout abuse from known sources | Repeated guesses, victims' attempt windows spent | Manual source blocks refuse the request before any credential or account read. |
| Block aimed at the operator's own infrastructure or a customer office | Every user or a whole customer locked out | Validation refuses overlap with host zones, `BffPeers` and `InfrastructureNetworks`; every block has an author, a reason, a capped expiry and an audit row. |
| Forgotten block | A reassigned address stays blocked for months | Runtime expiry is required and capped at 90 days; `Permanent` runtime blocks are listed weekly; standing blocks change only by reviewed deploy. |
| Silent change of a standing list | Deploy widens or empties the list unnoticed | Daily audit and signal snapshot with the count and a hash of the active list. |
| Access gate placed late or not at all | Address resolved after its consumers, or blocks never checked | A startup filter installs the gate outermost whenever `AddTasselliAccess` is registered, so a runtime block created later is enforced at once; a late gate logs and signals once (throws in Development) and every point of a late request answers 503, in production too; every evaluation point, the action confirmation filter and verification included, refuses with 503 without the gate's feature. |
| Sensitive action confirmed from outside the zone | A step-up rule bypassed through action confirmation | Challenge issuance and verification are `StepUp` points: a Deny refuses both without spending an attempt or a proof, and a `RequireFreshStepUp` age enters the challenge's assurance. A ticket already minted is not checked again, except for a `Deny` of the tenant its endpoint runs in; it is session-bound and lives at most `TicketLifetime`. |
| Product zone source returns bad data | A tenant zone wider than the limits, or another tenant's zone | Every `IAccessZoneSource` snapshot is validated with the store's rules; the source returns bare ids and Tasselli adds the tenant prefix; an invalid one keeps the last good snapshot for 5 minutes and then fails that tenant closed, and a change is audited once and checked by `tasselli.access.zone.widened`. |
| Audit or alert flood from a blocked source | Millions of audit rows or alerts from a credential-stuffing run, or one per rotated IPv6 address | Blocks and host country denials on routes without a session write one audit row per block or country and hour per node, with a capped partition counter, and one signal per block or country and hour with no source partition; metrics count every hit. |
| Step-up rules of a tenant avoided | A user clears the selected context, or selects a lenient tenant, before a sensitive request | Endpoints that know their tenant pass it to `RequireTasselliAssurance` or call `RequireTasselliTenantMfaAsync`, which apply that tenant's `StepUp` rules whatever the context. The selected context is only a fallback for points with no explicit tenant, a limit stated in [Drawbacks](#drawbacks). |
| Step-up rule avoided on an accept-only endpoint | A factor removed or recovery codes regenerated from outside the zone without the factor or age a rule asks | `AcceptTasselliStepUp` endpoints are `StepUp` points with or without a proof; a factor outcome raises a floor for the request that the proof, `RequireCurrentAssuranceAsync`, the elevation window and factor management all fold in. |
| Tenant rule that locks out its administrators | A tenant admin adds a `Deny` rule for every point, and no admin route that would remove it answers | On the tenant admin routes and the host admin routes a caller whom `AuthorizeHostAdmin` also admits is held to the host's rules alone, so the host can always remove the rule and reach the host routes; a tenant-only administrator stays bound by it. |
| Personal access token minted in the zone, used outside it | A user whom a host Deny rule keeps in the office takes an Unrestricted token home | Issuance refuses `CredentialNetworkMode.Unrestricted`, and any `AllowList` network outside the zones the rule admits (`0.0.0.0/0` included), for a subject a zone-based host Deny rule covers (`Credentials.InvalidNetworkPolicy`), so the token's `AllowList`, which `CredentialNetworkPolicy` enforces on every use, stays inside the office networks. |
| Tenant admin probing host zones | A tenant admin learns the host's office networks through rule validation or the test route | Host zones are invisible to tenants unless marked `TenantReferable`; an unknown and an unmarked id give the same error; the test route evaluates only the tenant's zones and marked host zones, under `ZoneTestLimit`. |
| MCP endpoint used from outside the zone | Tools reached with a token the access policy never sees | MCP authorizes through the host's authentication and policy, and access rules do not run there, except the check of every request where that policy authenticates with the Tasselli session; Tasselli API credentials keep their network policy and the token refusal above, and a host that admits other tokens applies its own network control. |
| Country spoofing through a VPN or proxy | Country conditions bypassed trivially | Countries only deny, as a noise filter: a country never grants `Allow`, never skips a factor and never relaxes anything. |

## Drawbacks

- An IP address is not an identity. A zone is an administrator assertion, and
  a shared NAT or VPN egress inside a zone admits everyone behind it. The
  width limits reduce this; they do not remove it.
- By default there is no per-request address check. A session whose login
  presented a live factor keeps working outside the zone until it expires or is
  revoked, unless a Deny rule covers refresh. `EvaluateEveryRequest` closes this
  for the host's rules, at the cost of refusing people who change network.
- Native clients that reach the API through a load balancer without a BFF are
  outside every zone.
- A gate placed by hand is checked on the first request, not at startup, and
  middleware placed before it is invisible to the check.
- Routes without a session depend on the block store: matching uses a
  snapshot, and after 5 minutes without the store those routes answer 503.
- Standing blocks change only by deploy.
- The change adds options, four tables the host must migrate and a fifth
  when it turns on `RememberedFactor`, admin routes and a `/state` member that
  the Kit parses.
- A ticket minted by action confirmation is not checked again against the
  zone when it is used, within its `TicketLifetime`, unless its endpoint runs
  inside a tenant.
- The session `/login` judges the proof after the session store started the
  session, so a refused login may already have evicted the subject's oldest
  session at `MaximumSessions`.
- A zone Deny for a subject without a factor answers like a wrong password,
  so a user with the right password who is refused for the network sees a
  wrong-password message and may reset a password that was correct.
- Where an endpoint passes no tenant, a tenant's `StepUp` rules follow the
  selected session context, which the user controls: clearing it, or
  selecting a more lenient tenant, avoids them at that endpoint.
- Counters for blocked requests and the address signals are per node, so a
  multi-node host gets one audit row per node and hour, and a node that
  stops loses its current hour from the audit.

## Rationale and alternatives

- The access policy is a separate seam composed after `MfaPolicy`, not a
  field of it, so a custom `IIdentityPolicyProvider` cannot drop zone rules.
  See [Composition with existing policy](#composition-with-existing-policy).
- Rules only add friction. Relaxations are separate, named options that need
  an acknowledgement, and ship in the same release as the strictening half (see
  [Delivery plan](#delivery-plan)).
- By default re-evaluation happens at refresh, step-up and tenant entry, not per
  request. The first version of this RFC rejected a per-request check, because it
  would break mobile and roaming users and add a store read to every request.
  Version 0.39.0 adds it as an option, `EvaluateEveryRequest`. The first reason
  still holds, so it is off by default. The second is avoided by leaving out what
  needs a read: the tenant's rules and the grant of a remembered session. Refresh
  re-evaluation is on by default because without the option it is the only check
  that bounds a stolen Deny-covered session outside the zone; a remembered session is bounded by its grant at every refresh
  either way (see
  [Session behavior when the address changes](#session-behavior-when-the-address-changes)).
- Countries only deny, because a VPN or proxy defeats them trivially. A
  tenant may still set `AllowOnlyCountries`: it only adds friction inside
  that tenant, and the change is audited and visible to its admins.
- Tenant zones live in a Tasselli store, not in product data like tenant
  facts, because validation and audit must be the same for every host;
  `IAccessZoneSource` covers products that already own the data, under the
  same validation.
- A host relaxation needs the tenant's own opt-in: a tenant that requires
  MFA must not silently accept a login that skipped the factor.
- Only non-`Allow` and relaxed `Allow` decisions are audited; auditing every
  `Allow` would write a row per login and refresh with no security value,
  and metrics still count them.
- The remembered factor lasts 7 days by default and 30 at most. Comparable
  hosted identity services allow up to 365 days, which is too weak for a
  security-first default.
- Zone widths stay at IPv4 `/16` and IPv6 `/48` at least, because a wider
  zone mostly covers networks the administrator does not control; the two
  host-only escapes keep the unusual case possible and visible.
- A block alerts once per hour, not per hit, and its signal names the block,
  not the source partition: a blocked source is already handled, and
  per-hit or per-partition alerts would let it flood the alert sinks (one
  IPv6 `/48` holds 65,536 `/64` partitions). The hit count lives in metrics
  and the hourly audit row instead.
- Admin authorization is a host predicate, not a Tasselli role, because
  Tasselli does not know who administers a tenant; failing at start without
  it keeps the routes from shipping open.
- The gate annotates and the routes refuse, because a refusal must have the
  route's own shape and the identity prefix is configurable.
- Standing blocks have no hard cap, because published lists of tens of
  thousands of CIDRs are normal; the startup warning and the reported build
  time make a list that has grown by mistake visible.
- The Kit warns instead of refusing on Node without `ADDRESS_HEADER`; the
  reasons are in [HTTP and wire changes](#http-and-wire-changes).
- API credentials keep `CredentialNetworkPolicy`, so there is one source of
  truth for their networks.
- Without this change, each host writes its own address handling and gate,
  with none of the shared validation, audit or refusal rules above.

## Prior art

### Microsoft Entra Conditional Access

Conditional Access policies can target
[named locations](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-assignment-network),
defined as IP ranges or as countries and regions, and an IP range location
can be marked as trusted. The older
[multifactor authentication service settings](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-mfasettings)
have a trusted IPs list, whose users get no MFA prompt, and a setting that
remembers MFA on a device for a configurable number of days. Microsoft
resolves country locations itself.

### Okta network zones

Okta sign-on and authentication policies reference
[network zones](https://help.okta.com/en-us/content/topics/security/network/network-zones.htm).
An IP zone lists addresses and CIDR ranges, including trusted proxies; a
dynamic zone matches attributes such as location, ASN or the kind of proxy,
resolved by Okta. A zone can also be used to block requests.

### Edge IP lists and geo rules

AWS WAF ([IP sets](https://docs.aws.amazon.com/waf/latest/developerguide/waf-ip-set-managing.html),
[geographic match](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-geo-match.html))
and Cloudflare ([lists](https://developers.cloudflare.com/waf/tools/lists/),
[IP access rules](https://developers.cloudflare.com/waf/tools/ip-access-rules/))
allow, block or challenge requests by address or country before they reach
the application; Cloudflare's IP access rules also match an ASN. They know
nothing about the account, its factors or its session. The edge is the
preferred enforcement point for blocks; Tasselli's own check is the last
line.

### Where Tasselli differs

- It fails closed on an untrusted address. A missing, unproven or
  infrastructure address is outside every zone, and `AllowOnlyCountries`
  denies an address it cannot resolve.
- A network never replaces an enrolled factor with password only. Zones,
  rules and countries only add friction. The relaxations are options, not rules.
  The remembered factor still needs an enrolled factor verified on that
  device, expires at a fixed time and never satisfies a step-up, and its
  default grant is honored only inside the zone it was issued in; the
  any-network grant is a separate, acknowledged choice. The longer step-up
  stays inside a listed zone and below one day.
- It bundles no geolocation or ASN database. Countries reach the policy only
  through a host-supplied `ICountryResolver`.

## Unresolved questions

None.

## Future possibilities

The two subsections below are design notes, not scheduled work.

### Location conditions

Deny-only countries ship in 0.34 (above). Still later: ASN conditions through
a host resolver, country conditions with `RequireMultiFactor` or
`RequireFreshStepUp` (an unresolved location matching them, fail closed), and
any country-based relaxation, which this design never recommends. The resolved
country could also reach `IAccessContextObserver`, the base for new-country and
impossible-travel detection.

### Automatic source detection

Design notes only; a separate proposal.

- Aggregation per IPv4 `/24`, IPv6 `/48` and, only through a host resolver,
  per ASN. Inputs: failed logins across many accounts, decoy and honeypot
  hits (highest confidence) and `tasselli.access.address.dominant`.
- Graduated response: slowdown, then a required factor, then a temporary
  block only above a high threshold, only on routes without a session, always
  with a TTL and decay.
- Guardrails: declared zones, `BffPeers` and `InfrastructureNetworks` are
  never blocked automatically; wider prefixes stay manual; one kill switch
  turns it off; every automatic block is audited and liftable by an admin.
- Framing threat: an attacker steers traffic through a customer's shared
  egress to get it blocked. The guardrails bound this: a declared zone is
  immune, a block only touches routes without a session so signed-in users
  keep working, and TTL with decay ends it without action.
- Reputation (Tor, VPN, abuse lists) only through a host-supplied
  `IAddressReputationSource`; no feed is bundled.
- Edge export: blocks published as a feed or webhook for a WAF or CDN. The
  edge is the preferred enforcement point; Tasselli's own check is the last
  line.
