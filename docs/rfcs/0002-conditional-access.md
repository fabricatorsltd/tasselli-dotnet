# RFC 0002: Conditional access with network zones

- Status: Proposed
- Target version: 0.34.0
- Created: 2026-12-04
- Discussion: None (moved from docs/engineering)
- Tracking issue: None
- Supersedes: None
- Superseded by: None

## Summary

This RFC adds named network zones and a deterministic access policy. A host
declares where the client address comes from, names the networks it trusts,
such as an office or a VPN egress, and writes rules that add friction
depending on the zone: require a second factor, require a fresh step-up, or
deny. The policy runs at login, session refresh, tenant entry and step-up,
not on every request. Version 0.34.0 also adds manual and standing source
blocks, tenant deny zones and deny-only country conditions through a
host-supplied resolver. In 0.34.0 rules only add friction; two opt-in
relaxations, a remembered second factor and a longer step-up inside a zone,
follow in 0.35.0. The Kit side targets the Kit minor after 0.4.2.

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
passwords. The registration call is not named yet; this sketch shows the
options only.

```csharp
builder.Services.Configure<TasselliAccessOptions>(access =>
{
    access.AddressSource = ClientAddressSource.BffAuthenticated;
    access.BffPeers = ["10.20.0.0/24"];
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
  a session, and at refresh, before any credential or account is read. The
  caller gets the answer that route gives a wrong credential.

A block that should end on its own is added at runtime instead, through
`PUT /access/blocks/{id}` with a reason and an expiry at most 90 days away.
Signed-in users see the zone they are in on the Kit security panel, for
example "Recognized network: Main office".

## Reference-level explanation

Not implemented. Version 0.33.1 has no
network zones and no access policy; every rule below is new unless a path is
cited as existing. The Kit side targets the Kit minor after 0.4.2.

### Scope

In scope: named network zones, a deterministic access policy evaluated at login,
session refresh, tenant entry and step-up, audit and detection signals, the
wire fields the Kit reads, and two opt-in relaxations (0.35.0): a remembered
second factor and a longer step-up inside a zone. Out of scope: device compliance or MDM posture, a
bundled GeoIP or ASN database, risk scoring by machine learning, per-request
network pinning of a session, and API credentials (they keep their own
allow-list, see below).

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
  (`src/Tasselli.Authentication/LoginFlowService.cs`, `MethodsAsync`) turns
  that into `LoginStepStatus.SecondFactorRequired`. So an enrolled subject
  always presents a factor at login today, whether MFA is "required" or not;
  "required" governs enrollment (SetupRequired restricted session).
- Step-up: `AuthenticationOperation.StepUp` asks MultiFactor when a factor is
  enrolled, within `StepUpMaximumAge` (default 10 minutes, 30 seconds to 1
  day). Endpoints declare `RequireTasselliAssurance(level, maximumAge)`
  (`src/Tasselli.Authentication.AspNetCore/TasselliAssurance.cs`); the proof
  travels in `X-Tasselli-Step-Up`. Session raise after enrollment (0.32.0) and
  OIDC reauthentication (0.33.0) are documented in
  `docs/content/identity-http.md`.
- Tenants: `TenantMfaMode` (`Optional`, `RequiredForRoles`,
  `RequiredForEveryone`) is product data returned by
  `IAuthenticationFactsSource.GetTenantAsync`
  (`src/Tasselli.Application/Security/StrongAuthentication/AuthenticationFacts.cs`).
  Tasselli does not store tenant settings. Tenant MFA is enforced per request
  by `RequireTasselliTenantMfaAsync`, not at login: login has no tenant.
- Client address: `GetClientIp` (`src/Tasselli.Kernel.AspNetCore/ClientIpExtensions.cs`)
  returns `Connection.RemoteIpAddress`. `UseBffClientIp`
  (`src/Tasselli.Kernel.AspNetCore/BffClientIpMiddleware.cs`) replaces it only
  when the secret header (`SecretHeaderName`, default `X-Bff-Secret`) matches
  and the address header (`ClientIpHeaderName`, default `X-Bff-Client-IP`,
  both in `BffClientIpOptions.cs`) holds one valid address, and records `BffClientIpFeature(ForwardingEnabled, AuthenticatedAddress)`.
  When forwarding is enabled and the proof fails, `RemoteIpAddress` stays the
  socket peer (the BFF itself or a direct caller). `CreateForwardedHeadersOptions`
  refuses `X-Forwarded-For`, so behind a plain proxy the address is the proxy.
- CIDR parsing precedent: `CredentialNetworks` (`src/Tasselli.Authentication/CredentialNetworks.cs`)
  for `CredentialNetworkPolicy`: at most 64 entries of at most 64 characters,
  no `%` scope, canonical base address, IPv4-mapped IPv6 normalized, null
  address denies. `RequestCorrelation.TrustedNetworks` rejects `/0`.
- Access context (`docs/content/access-context.md`) records IP, user agent and
  labels next to `authentication_audit` rows and states that this data never
  allows, denies or steps up a request. That stays true: the policy reads the
  live trusted address, never access-context rows.
- Detection: `ISecuritySignalWriter`
  (`src/Tasselli.Application/Security/Detection/SignalContracts.cs`) and the
  decoy rules (`docs/content/intrusion-detection.md`). There is no new-country
  or impossible-travel detection in Tasselli; the only mention is a product
  `IAccessContextObserver` example in `access-context.md`.
- Wire: `AuthenticationStateV2` (`src/Tasselli.Authentication/AuthenticationStateService.cs`),
  additive members only. Kit 0.4.2 `parseState`
  (Kit repository: `packages/tasselli-sveltekit-bff/src/session.ts`) builds its snapshot from known
  members, so new optional members are ignored by old Kits. The Kit BFF sets
  `X-Bff-Client-IP` from `event.getClientAddress()`
  (Kit repository: `packages/tasselli-sveltekit-bff/src/transport.ts`).
- Epochs: `LoginEpoch(SecurityVersion, SessionVersion, CredentialVersion)`;
  `SecurityVersion` is bumped by factor writes
  (`src/Tasselli.Authentication.EntityFrameworkCore/EfFactorOperations.cs`) and
  by password writes that revoke (`EfPasswordOperations.cs`).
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
- Relaxations ship in 0.35.0, not 0.34.0.
- A Deny before a session is the generic `Authentication.AccessDenied` or
  the route's wrong-credential answer; `access.reason` in `/state` is set
  only for a session refused at tenant entry.
- A block raises a detection signal only on its first hit in an hour; the
  hourly `tasselli.access.block.hit` signal carries the count.
- A tenant may set `AllowOnlyCountries`, audited and visible in the
  tenant's own admin view.
- Standing blocks have no hard cap; startup warns above 100,000 entries and
  reports the build time.

### Model and public API

#### Address source

```csharp
public enum ClientAddressSource { Undeclared = 0, SocketPeer = 1, BffAuthenticated = 2 }

public sealed class TasselliAccessOptions
{
    public ClientAddressSource AddressSource { get; set; }          // must be declared
    public ImmutableArray<string> InfrastructureNetworks { get; set; } = []; // never match a zone
    public ImmutableArray<string> BffPeers { get; set; } = [];      // required with BffAuthenticated and any zone
    public bool AllowPrivateRanges { get; set; }                    // off
    public bool AllowWideZones { get; set; }                        // off
    public ImmutableArray<NetworkZone> HostZones { get; set; } = []; // host-global
    public ImmutableArray<AccessRule> HostRules { get; set; } = [];
    public bool AllowTenantZones { get; set; }                      // off
    public bool AllowTenantRelaxation { get; set; }                 // off: no tenant can opt in
    public bool ReevaluateOnRefresh { get; set; } = true;
    public RememberedFactorOptions? RememberedFactor { get; set; }  // null: off
    public TimeSpan? ZoneStepUpMaximumAge { get; set; }             // null: off
    public ImmutableArray<StandingBlock> StandingBlocks { get; set; } = []; // no expiry, no count cap
    public CountryConditions? Countries { get; set; }               // null: off; needs ICountryResolver
    public bool AutoInstallGate { get; set; } = true;               // false: the host calls UseTasselliAccessGate
}

public sealed record CountryConditions(
    ImmutableArray<string> DenyCountries,      // ISO 3166-1 alpha-2, unknown does not match
    ImmutableArray<string> AllowOnlyCountries); // empty: off; unknown is denied

public interface ICountryResolver           // host supplied; no GeoIP is bundled
{
    ValueTask<string?> ResolveAsync(IPAddress address, CancellationToken ct);
}
```

`ResolveAccessAddress(HttpContext)` returns `IPAddress?`:
`BffAuthenticated` returns `BffClientIpFeature.AuthenticatedAddress`, never
the peer, and only when the TCP peer that presented the proof is in
`BffPeers`. The middleware overwrites `RemoteIpAddress`, so
`BffClientIpFeature` gains an additive `Peer` member recording the original
socket peer; `SocketPeer` returns `RemoteIpAddress` only when no
`BffClientIpFeature` with `ForwardingEnabled` is present; `Undeclared` fails at
start when any zone or rule exists. An address in `InfrastructureNetworks`,
with a scope id, or unparsable is null. Null is outside every zone.

#### Gate position in the request pipeline

Today the order is only stated in comments (`AccessContextMiddleware.cs`,
line 14: after `UseBffClientIp`). For access it is enforced:

- Default order. When zones, blocks or country conditions are configured, the
  access registration adds an `IStartupFilter`, as `CorrelationStartupFilter`
  (`RequestCorrelation.cs`, line 444) and the drill filter
  (`SecurityDrillRegistration.cs`) do. It prepends, outside everything in
  `Program.cs`, the address resolution for the declared `AddressSource` (the
  BFF middleware bound from the same `Network` section `UseBffClientIp` reads)
  and then the access gate (address, blocks, host countries).
- `UseBffClientIp` is idempotent since 0.33.1 (`BffClientIpMiddleware.cs`),
  so the gate's address resolution can run next to a host's own call. A
  request that already carries a `BffClientIpFeature` keeps it, and the secret
  header is still removed. Before 0.33.1 a second run found the header already
  removed and replaced the feature with one without `AuthenticatedAddress`,
  which under `BffAuthenticated` would have left every request without an
  address.
- `AutoInstallGate = false` lets a host place `UseTasselliAccessGate()` itself.
- Late detection, for that case: on each request the gate checks whether
  routing ran (`GetEndpoint() != null`), authentication ran
  (`IAuthenticateResultFeature` present) or the response started. Any of them
  writes one error log per process and `tasselli.access.gate.late`; in
  Development it throws with the fix.
- Fail closed without the gate: the gate sets an `AccessGateFeature` marker.
  Tasselli login, refresh, recovery, registration and step-up endpoints and
  the tenant entry check require it and otherwise answer 503
  `Authentication.AccessPolicyUnavailable`, log an error and emit
  `tasselli.access.gate.missing`; they never proceed unchecked. Only when
  access features are configured: hosts without zones, blocks or countries
  keep today's behaviour, so the addition is patch safe.

Limits. ASP.NET Core does not expose the built pipeline, so detection happens
on the first request, not at startup. Middleware placed before the gate (the
host's own or a startup filter registered earlier) is invisible to it; the
guide must warn against heavy work or body logging there. Startup filters
wrap in registration order, the first registered outermost. Tasselli's order
is correlation first, then the address resolution and the gate: correlation
reads only trace headers and the TCP peer (its `TrustedNetworks` match the
peer before forwarding), and gate denials then carry the trace id. The access
filter checks the registered `IStartupFilter` list when the pipeline is built
and fails startup when the correlation filter is registered after it.

#### Zones

```csharp
public sealed record NetworkZone(string Id, string DisplayName, ImmutableArray<string> Networks);
```

Zone references have two namespaces. A host zone is referenced by its bare
`Id`; a tenant zone by `t:{tenantId}:{id}`. `Id` cannot contain `:`, so the
two never collide, and a tenant admin cannot create or rename a zone into a
host reference. `RememberedFactor.Zones`, `ZoneStepUpMaximumAge` and host
rules accept host zone references only, so no tenant-written zone can ever
unlock a relaxation. Tenant rules may reference host zones and their own
tenant's zones, never another tenant's.

Validation (code `Authentication.InvalidNetworkZone`, 400 on admin routes,
`OptionsValidationException` for options): `Id` 1 to 64 of `[a-z0-9-]`;
`DisplayName` 1 to 80 characters, plain text; 1 to 64 networks per zone,
parsed with the `CredentialNetworks` rules plus: no `/0`; IPv4 prefix at
least `/16` and IPv6 at least `/48`, down to `/8` and `/32` only with
`AllowWideZones` (host option, never settable by a tenant); RFC 1918,
`100.64.0.0/10`, loopback, link-local and `fc00::/7` only with
`AllowPrivateRanges`; no overlap with `InfrastructureNetworks`. At most 32
host zones and 16 zones per tenant. Matching is pure in-memory prefix
comparison over a snapshot.

Tenant zones live in the Tasselli zone store by default, written through
the admin routes (see [HTTP and wire changes](#http-and-wire-changes)), so
every host gets the same validation and audit. A product that already owns
its tenants' network data registers a source instead:

```csharp
public sealed record TenantNetworkZone(NetworkZone Zone, bool Deny);

public interface IAccessZoneSource   // optional; replaces the store for tenant zones
{
    // Null: unavailable (fails closed). Empty: the tenant has no zones.
    ValueTask<ImmutableArray<TenantNetworkZone>?> GetZonesAsync(
        string tenantId, CancellationToken ct);
}
```

With a source, the tenant zone routes are not mapped; tenant rules and
tenant country lists stay in the Tasselli store. Tasselli reads the source
through the same per-tenant cache as the store (30-second refresh) and
validates every snapshot with the rules above, the tenant namespace
included. A snapshot with one invalid zone, a null answer, an exception or
a timeout fails that tenant closed with 503
`Authentication.AccessPolicyUnavailable`, as an unreadable store does, and
logs the reason. A snapshot whose content differs from the previous one
writes `Authentication.NetworkZoneChanged` with author `source` and the old
and new values, and the `tasselli.access.zone.widened` rule applies to it,
so a change made outside Tasselli is still audited and detected.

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
    public ImmutableArray<string> TenantRoles { get; init; } = []; // TenantEntry and StepUp in a tenant only
    public LoginMethods Methods { get; init; }                   // None: any
    public TimeSpan? StepUpMaximumAge { get; init; }             // RequireFreshStepUp only, 30 s to StepUpMaximumAge
}

public sealed record AccessDecision(
    AccessOutcome Outcome,
    string? RuleId,
    string? ZoneId,            // matched zone or null
    AccessReason Reason,       // None, OutsideZone, UnknownAddress, Rule, Block, Country
    TimeSpan? StepUpMaximumAge);

/// Built by the transport from the request; never from client JSON.
public sealed record AccessRequest(
    AccessPoint Point,
    AuthenticationSubject Subject,
    IPAddress? Address,                      // ResolveAccessAddress result
    LoginMethods Method,                     // the login or step-up method of this step
    ImmutableArray<string> SubjectRoles)
{
    public string? TenantId { get; init; }   // TenantEntry, StepUp in a tenant
    public ImmutableArray<string> TenantRoles { get; init; } = [];
    public AuthenticationSubject? Actor { get; init; } // impersonation staff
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
every tenant's login.

Precedence is deterministic and independent of rule order: collect every
matching rule; the outcome is the maximum of `Allow < RequireMultiFactor <
RequireFreshStepUp < Deny`; among `RequireFreshStepUp` the shortest age wins;
`RuleId` is the lowest ordinal id among the winners, for audit stability. Host
and tenant rules fold together the same way, so a tenant cannot override a
host Deny. No matching rule is `Allow`, meaning "no extra friction", never a
relaxation. Relaxations are not outcomes: they are separate options (see
[The remembered factor inside a zone](#the-remembered-factor-inside-a-zone))
that apply only when the final outcome is `Allow` and the address is inside
the named zone.

#### Composition with existing policy

The access policy is a separate seam composed after `MfaPolicy`, not a field of
it, so a custom `IIdentityPolicyProvider` cannot drop zone rules silently.

Address path: `TasselliAuthenticationPolicy.AuthorizeAsync(actor, subject,
operation)` (`AuthenticationPolicyEvaluator.cs`, line 605) has no address and
stays unchanged. The HTTP transport builds an `AccessRequest` from the request
at each step and calls `IAccessPolicyEvaluator`; `LoginFlowService` stores on
the continuation the strictest decision so far and the host zone every step was
inside (null once any step was outside or the steps disagree). Evaluation runs
at the primary step and again at factor completion; the strictest result
applies. Discoverable passkey login gets `Primary` before the subject is known
(line 614), so the access check runs after the assertion resolves the subject
and before the session is created. The final requirement is the stricter of
`AuthorizeAsync` and the access decision:

- Login, subject with a factor: unchanged (second factor). `Deny` refuses
  after the factor. `RequireFreshStepUp` at login has no extra meaning and
  folds to `RequireMultiFactor`.
- Login, subject without a factor: `RequireMultiFactor` treats the subject as
  MFA required for this login: a SetupRequired restricted session when
  `RestrictSetupRequiredSessions`, otherwise `Authentication.MfaSetupRequired`.
  `AllowedFactors` still applies.
- Step-up: `RequireFreshStepUp(age)` lowers the effective maximum age to
  `min(endpoint age, StepUpMaximumAge, age)`; `RequireMultiFactor` with no
  factor answers `Authentication.MfaSetupRequired`.
- Tenant entry: evaluated inside `RequireTasselliTenantMfaAsync` and at
  session context selection, with the tenant's rules and tenant roles; a
  `RequireMultiFactor` on a Primary session answers the existing
  `Authentication.MfaLoginRequired` (401), with no reason in the body; the
  client reads it from `access.reason` in `/state`. A session admitted by a remembered factor counts as below MultiFactor for
  `RequireTasselliTenantMfaAsync` in every tenant that has not opted in to
  relaxations (see
  [The remembered factor inside a zone](#the-remembered-factor-inside-a-zone)),
  so a tenant that did not opt in never accepts a remembered login as MFA.
- OIDC login: the zone is evaluated on the callback request (the user's
  browser through the BFF), never on the provider's address. Provider `amr`
  still does not count as local MFA. OIDC reauthentication is a Primary
  step-up and obeys the same step-up outcome.
- Passkey login: a user-verified passkey already yields its assurance; only
  `Deny` and tenant or step-up rules affect it, checked once the subject is
  resolved.
- Email link: the redeeming request's address is evaluated, not the
  requesting one.
- Native clients: `AddressSource = SocketPeer` only when the API is reached
  directly; behind a load balancer the host must use a BFF or accept that
  every native request is outside all zones. This is documented, not guessed.
- Impersonation: the staff actor's own address is evaluated with the staff
  subject's rules at impersonation start and on step-up; target rules never
  relax staff, and relaxations never apply inside impersonation.
- Recovery sessions: relaxations never apply; Deny applies.
- API credentials: excluded. `CredentialNetworkPolicy` remains their network
  control; mixing both would give two sources of truth.
- Decoys: evaluation runs for decoy subjects exactly as for real ones and the
  answer is the ordinary failure.

#### Manual source blocking (0.34)

A block is a host zone plus an implicit host rule `Deny` at
`Anonymous | Login | Refresh`:

```csharp
public sealed record SourceBlock(string Id, ImmutableArray<string> Networks, string Reason, DateTimeOffset ExpiresAt)
{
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
  `/16` or IPv6 `/48` only with `AllowWideZones`. A single address is allowed.
  Validation refuses overlap with any host zone, `BffPeers` or
  `InfrastructureNetworks` (`Authentication.InvalidNetworkZone`).
- Where: before authentication on every identity route without a session
  (login steps, registration, email link request and redemption, password
  reset, recovery), and at refresh. Evaluation needs only the address, so a
  blocked request reads no credential, account or attempt window.
- At most 256 runtime blocks, `Permanent` ones included; matching is in
  memory over a snapshot refreshed every 30 seconds.

Standing blocks (`StandingBlock(Id, Reason, Networks)`, author `options`) have
no expiry and no count cap, for lists of thousands of CIDRs. They change only by
deploy, so they are code-reviewed and have no admin route. Startup validates
every entry with the runtime rules (widths, overlap with host zones, `BffPeers`
and `InfrastructureNetworks`); one invalid entry fails startup. Startup merges
them per address family into sorted, coalesced ranges searched by binary
search: building is O(n log n) once (about 20 ms for 10,000 entries), lookup is
O(log n) per request, memory about 32 bytes per IPv6 range. Overlap checks run
over the merged ranges. There is no hard cap on the count: startup logs the
entry count and the build time, and logs a warning above 100,000 entries. At
startup and every 24 hours an `Authentication.StandingBlocksSnapshot` audit
and a `tasselli.access.block.standing` signal record the count, the build
time and the SHA-256 of the canonical sorted list, so a silent change shows
up.

#### Tenant deny zones (0.34)

With `AllowTenantZones`, a tenant admin may mark a tenant zone as a deny zone:
a `t:{tenantId}:{id}` zone plus an implicit tenant `Deny` rule at
`TenantEntry | StepUp | Refresh` within that tenant, never at login or on
routes without a session. It cannot reference or override host zones, follows
the zone width rules, and uses the step-up protected `/access/zones` route and
its audit. A deny at refresh drops that tenant from the session's selected
context; it never revokes the session family, so one tenant cannot end a
user's sessions in other tenants. This fits "tenant rules only add friction".

#### Country conditions, deny only (0.34)

Host `Countries` and per-tenant `CountryConditions` (in the tenant rule store)
reach a request only through `ICountryResolver`; a configured list without a
resolver fails startup. Codes are uppercase ISO 3166-1 alpha-2, at most 250
per list. Resolver errors, timeouts (200 ms budget) and a null address count as
unknown. Results are cached per address for 10 minutes, at most 100,000
entries.

- `DenyCountries` matches only a known country in the list: unknown does not
  match and the request continues.
- `AllowOnlyCountries` denies every country outside the list, and denies
  unknown (fail closed).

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
(`GET /access/rules?tenantId=`).

Deny response rule (the only statement of it): there is no distinct deny
code. At login, a subject with a factor gets Deny after the factor step as the
existing 403 `Authentication.AccessDenied`, without a reason. A subject without
a factor gets `Authentication.InvalidCredentials` with the same body and timing
as a wrong password, so a zone Deny never confirms a password. That synthetic
failure is spent in the attempt-limit windows exactly like a real failure
(otherwise the window offset would itself be the oracle), but it never counts
toward any persistent lockout or failed-login state of the account. Outside
login, Deny is 403 `Authentication.AccessDenied`. A source block, checked
before any credential, answers what that route gives a wrong credential or an
unknown account: `Authentication.InvalidCredentials` at login, the padded 202
of email link and reset requests, the ordinary refusal elsewhere, and at
refresh the Deny-at-refresh revocation. Blocked requests spend no account
window. Host country conditions on routes without a session answer the same
way. The audit row always records the real reason.

Other codes: `Authentication.InvalidNetworkZone` (400) and
`Authentication.InvalidAccessRule` (400) for admin input;
`Authentication.AccessPolicyUnavailable` (503) when the tenant zone store
cannot be read. Login evaluates only host zones and rules, which live in
options, so it never depends on the store. Tenant entry and step-up refuse
with 503. Refresh with an unavailable store refuses the refresh with 503 and
does not revoke the session family; the client retries. Runtime blocks are
the one store read on anonymous routes: the last good snapshot stays in force
for up to 5 minutes, after which those routes answer 503
`Authentication.AccessPolicyUnavailable` (fail closed). The block table shares
the database with the identity tables, so an outage that long already fails
login.

### The remembered factor inside a zone

Option name: `RememberedFactor` (class `RememberedFactorOptions`), with the
documentation heading "Weaker: skip the second factor on a remembered device
inside a zone". Off by default; enabling it also requires
`AcknowledgeWeakerLogin = true`, which fails start when missing.

```csharp
public sealed class RememberedFactorOptions
{
    public bool AcknowledgeWeakerLogin { get; set; }
    public ImmutableArray<string> Zones { get; set; } = [];   // host zone ids only, at least one
    public TimeSpan Lifetime { get; set; } = TimeSpan.FromDays(7); // 1 hour to 30 days
    public ImmutableArray<string> ExcludedRoles { get; set; } = []; // subject roles never remembered
    public int MaximumPerSubject { get; set; } = 10;          // 1 to 20, oldest evicted
}
```

What is stored: a new row `authentication_remembered_factor` with id, account
key, a SHA-256 hash of a 32-byte random device secret, the zone id it was
granted in, the factor method used, `FactorVerifiedAt`, `ExpiresAt`,
`SecurityVersion` and `CredentialVersion` at issue, `RevokedAt`. The secret is
returned once: the browser profile in an `HttpOnly`, `Secure`,
`SameSite=Strict`, host-only cookie `{prefix}rf` whose `Max-Age` equals the
remaining lifetime; the native profile in the login response, stored by the
client next to its refresh token. The Kit BFF keeps it in its own cookie and
forwards it as `X-Tasselli-Remembered-Factor`, never to the browser script.

Issue: only on a login that completed a real TOTP or passkey factor, when
every step of the continuation (primary and factor) was inside the same listed
host zone, for a subject not in `ExcludedRoles`, not in
impersonation and not at Recovery assurance, and only when the client asked
(`rememberFactor: true` on the second-factor completion).

Use: at login, after the primary, the grant counts only when all hold: hash
match for the same account; not expired, not revoked; current
`SecurityVersion` and `CredentialVersion` equal the stored ones; the current
address is inside the grant's zone (not merely any zone); the access outcome
is `Allow`; the subject still has the factor kind; the login is not Recovery.
Then the login finishes without `SecondFactorRequired`. The session gets
MultiFactor with elevation method `RememberedFactor`, and its authentication
time is the older of the primary time and `FactorVerifiedAt`, so any endpoint
with an explicit `maximumAge`, factor management and the 0.32 raise still ask
for a live factor. Remembrance never satisfies a step-up proof.

`ExpiresAt` is `FactorVerifiedAt + Lifetime`, not sliding; use does not
extend it. `Lifetime` defaults to 7 days and is at most 30.

Tenants. A host relaxation never applies in a tenant that did not opt in.
`AllowTenantRelaxation` (host option, off) only allows tenants to opt in;
each tenant then opts in through its own setting,
`PUT /access/tenant-settings?tenantId=` with `{ acceptRelaxations: true }`,
audited as `Authentication.AccessRuleChanged` and raising
`tasselli.access.zone.widened`. In a tenant that has not opted in, a session
admitted by a remembered factor counts as below MultiFactor for that
tenant's MFA, and `ZoneStepUpMaximumAge` does not apply to a step-up in that
tenant. A tenant that opted in still only adds friction: its rules fold with
the host rules, and any non-`Allow` outcome voids the relaxation. No tenant
setting or rule can create a relaxation or name a zone for one.

Revocation: any `SecurityVersion` or `CredentialVersion` bump (password
change or reset, factor enroll or remove, factor reset by staff, revoke-all)
invalidates every grant of the subject by comparison, with an explicit
`RevokedAt` write in the same transaction for clarity. The user can revoke all
grants from the security page (`DELETE /remembered-factors`, MultiFactor
step-up). Zone removal or edit invalidates grants bound to that zone id.
Subject erasure deletes the rows.

Audit: `Authentication.RememberedFactorIssued`, `.Used`, `.Rejected` (with
the reason: expired, version, outside zone, policy), `.Revoked`.

The second relaxation, `ZoneStepUpMaximumAge` (heading "Weaker: longer
step-up inside a zone"), lets a step-up proof minted inside a listed zone be
redeemed up to that age, at most 1 day, instead of `StepUpMaximumAge`. It
never extends an endpoint's explicit `maximumAge`, factor management, recovery
regeneration or impersonation start, and is void when the redeeming request is
outside the zone where the proof was minted.

### Session behavior when the address changes

There is no per-request address check. The policy is re-evaluated on
refresh (`ReevaluateOnRefresh`, on by default) and at every step-up and
tenant entry. Refresh re-evaluation is the only check that bounds a stolen
remembered or Deny-covered session outside the zone, so turning it off is
a host choice that the guide marks as weaker. At refresh: a host `Deny` revokes the session family with
`Authentication.SessionRevoked` reason `AccessPolicy`; a tenant `Deny` drops
that tenant from the session's selected context (see
[Tenant deny zones (0.34)](#tenant-deny-zones-034)); `RequireMultiFactor`
on a session admitted by `RememberedFactor` or below MultiFactor ends the
refresh with 401 `Authentication.MfaLoginRequired`, with no reason;
`Allow` changes nothing. The access token lifetime therefore bounds how long a
stolen cookie works outside the zone only in two cases: a rule that answers
Deny at refresh, and a session admitted by a remembered factor (marked so the
check is exact). A session whose login presented a live factor keeps working
outside the zone until it expires or is revoked, unless a Deny rule covers
refresh; that is the same exposure as today.

### Audit and detection

Authentication audit events (in `authentication_audit`, with access context
when enabled):

- `Authentication.AccessEvaluated`: every login, refresh and step-up decision
  whose outcome is not `Allow`, plus every `Allow` that used a relaxation.
  A plain `Allow` is never audited; metrics count every decision.
  Detail: outcome, rule id, zone id or `unknown`, reason, access point.
- Tenant-entry decisions are not written per request; a non-`Allow` outcome is
  written once per session and tenant per hour, and counted in metrics always.
- `Authentication.NetworkZoneChanged` and `Authentication.AccessRuleChanged`:
  actor, tenant or host, old and new values in full.

Detection signals through `ISecuritySignalWriter`, under `tasselli.access.`.
Tasselli reserves `tasselli.`, `fab.`, `decoy.` and `honeypot.`
(`src/Tasselli.Application/Security/Detection/SecurityRules.cs`), so these are
Tasselli's own rules and products cannot forge them:

| Rule | Severity |
| --- | --- |
| `tasselli.access.deny` (a policy Deny after a valid factor) | Medium |
| `tasselli.access.zone.widened` (a zone change adds more than one IPv4 `/24` or one IPv6 `/48`, uses `AllowWideZones`, or a tenant relaxation is enabled) | High |
| `tasselli.access.address.unknown` (share of null addresses above 5% over 10 minutes) | High |
| `tasselli.access.address.dominant` (one address carries more than 50% of distinct subjects over 10 minutes, with at least 20 subjects: a proxy collapsing every client into its own address) | High |
| `tasselli.access.remembered.outside` (a grant presented outside its zone) | Medium |
| `tasselli.access.block.hit` (written on the first hit of a block in each hour, the only alert a block raises; it carries the block's hit count of the hour before) | Low |
| `tasselli.access.block.standing` (daily count and list hash of standing blocks) | Low |
| `tasselli.access.block.permanent` (weekly list of `Permanent` runtime blocks for review) | Low |
| `tasselli.access.country.denied` (one signal per country and level per hour, carrying the count) | Low |
| `tasselli.access.gate.late` (gate ran after routing, authentication or a started response; once per process) | Medium |
| `tasselli.access.gate.missing` (an identity endpoint saw no gate marker) | High |

New-country and impossible-travel detection do not exist today, and this
proposal adds none (see [Location conditions](#location-conditions)).
Metrics add `tasselli.access.country.unknown` so a failing resolver is visible.

Metrics: `tasselli.access.decisions{point,outcome,reason}`,
`tasselli.access.unknown_address`, `tasselli.access.zone_store.errors`.

### HTTP and wire changes

`AuthenticationStateV2` gains, written only when the access policy is
registered:

```json
"access": {
  "zone": { "id": "main-office", "displayName": "Main office" },
  "reason": "outsideZone",
  "rememberedFactor": { "active": true, "expiresAt": "2026-12-11T09:00:00Z" },
  "relaxations": ["rememberedFactor"]
}
```

`zone` is null outside every zone. No zone network is ever on the wire.
`reason` is null unless the session is refused at tenant entry; then it is
`outsideZone`, `unknownAddress`, `rule`, `block` or `country`. That is the
only place a reason reaches a client: every refusal answer, before or after
a session exists, carries its code and no reason.

Before a session exists a Deny is the generic `Authentication.AccessDenied`
or the route's wrong-credential answer (see the Deny response rule in
[Country conditions, deny only (0.34)](#country-conditions-deny-only-034)).
The second-factor login answer gains `reason`, whose only value is `policy`
(never `outsideZone`, which would tell an unauthenticated caller where the
zones are), and, when the client may ask for it,
`rememberFactorOffered: true`. No zone name before the session exists.
Second-factor completion accepts `rememberFactor: boolean`.

Admin routes, all `RequireTasselliAssurance(MultiFactor, 5 minutes)` and a
product permission the host names (Tasselli does not decide who is a tenant
admin):

| Route | Body |
| --- | --- |
| `GET /access/zones?tenantId=` | list |
| `PUT /access/zones/{id}?tenantId=` | `{ displayName, networks }` |
| `DELETE /access/zones/{id}?tenantId=` | |
| `GET /access/rules?tenantId=` | list, with the tenant's country lists |
| `GET`, `PUT`, `DELETE /access/rules/{id}?tenantId=` | `AccessRule` JSON |
| `GET`, `PUT /access/tenant-settings?tenantId=` | `{ acceptRelaxations }`; only with `AllowTenantRelaxation` |
| `POST /access/zones/test` | `{ address }`: which zones and rules match, for the admin's own check |
| `DELETE /remembered-factors` | the user's own grants |
| `GET /access/blocks`, `PUT`, `DELETE /access/blocks/{id}` | `{ networks, reason, expiresAt }` or `{ networks, reason, permanent: true }`; host only, with a host permission distinct from tenant admin |

Host zones, rules, standing blocks and host country lists are options only,
not editable over HTTP; runtime blocks are the one host-scoped write. A tenant
deny zone is `PUT /access/zones/{id}?tenantId=` with `kind: "deny"`; tenant
country lists go through `/access/rules`. Block writes audit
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
(`BffPeers`, refused private ranges, `tasselli.access.address.dominant`). It
carries the remembered-factor
cookie as a BFF-held credential, and maps the new `reason` on
`secondFactorRequired`. `SecurityPanel` shows "Recognized network: Main
office" or "Outside your organization's networks", the remembered device with
its expiry and a "Forget this device" action, and the login second-factor step
shows "A second factor is required from this network". New strings in
`messages.ts` and `messages-it.ts`.

### Persistence and migration impact

New EF mappings in `Tasselli.Authentication.EntityFrameworkCore`, applied by
the host, migrations generated by the host (Tasselli ships none):

- `authentication_network_zone`: authority, tenant id (empty string for none,
  so the unique index needs no filter), zone id, display name, networks as a
  JSON text column (at most 64 x 64 characters), version, updated at (UTC
  ticks). Unique (authority, tenant id, zone id).
- `authentication_access_rule`: same keys plus rule JSON and version. A
  tenant's `acceptRelaxations` setting is one row of kind `settings` per
  tenant (0.35.0).
- Runtime blocks use `authentication_network_zone` with kind `block` and the
  extra columns reason, author key, nullable expires at and permanent; expired
  rows are deleted 30 days after expiry (the audit keeps the history). Tenant
  deny zones use kind `deny` with their tenant id; tenant country lists are
  rule JSON. Standing blocks and host country lists are not persisted.
- `authentication_remembered_factor`: as in
  [The remembered factor inside a zone](#the-remembered-factor-inside-a-zone); index (account key,
  expires at) and unique secret hash.

Host zones and rules stay in options. Tenant zones are cached per tenant with
a 30-second refresh and an optimistic version; a read failure fails closed.
With an `IAccessZoneSource` the store holds no tenant zones; the source's
snapshots are cached and validated the same way (see [Zones](#zones)).
Under a database per tenant (`Tasselli.Tenancy.EntityFrameworkCore`) the
tables live with the identity tables in the host database, not the tenant one,
because login and refresh run before a tenant is routed. Subject erasure and
retention extend to the remembered-factor table. No change to existing tables;
`AuthenticationStateV2` stays version 2.

### Test plan

- Unit: address resolution matrix (forwarding on/off, proof valid/invalid,
  infrastructure peer, scope id, mapped IPv4, null); zone validation limits,
  `/0`, private ranges, overlap; precedence folding (deny wins, shortest age,
  host plus tenant, order independence); custom `IIdentityPolicyProvider`
  plus rules (rules still apply); `BffPeers` required at start and a valid
  secret from a peer outside it; tenant zone namespace, tenant `Login` rule
  refused, relaxation options refusing tenant references.
- Login paths: password, TOTP, passkey second factor, discoverable passkey,
  OIDC callback, email link, recovery, impersonation start, decoy subject
  (same answer and timing class as real); the strictest decision across the
  primary and factor steps, an address change between them, discoverable
  passkey checked after the subject resolves; the synthetic
  `InvalidCredentials` spent in the windows and absent from lockout state.
- Remembered factor: issue conditions, every rejection reason, each epoch
  bump, zone edit, eviction at the cap, outside-zone use, session time equals
  the older instant, explicit `maximumAge` still asks.
- Refresh and step-up re-evaluation, revocation reason, refresh refused
  without revocation when the store is down, a remembered session refused by
  tenant MFA without `AllowTenantRelaxation`, tenant entry audit throttling,
  the dominant-address signal.
- Stores on SQLite and PostgreSQL in tests, including concurrent zone writes
  with optimistic versions and concurrent grant use; DDL checked and run live
  on SQL Server 2022.
- Source blocks: refused overlaps, expiry cap and expiry at the instant,
  every anonymous route answering its wrong-credential shape, no account
  window spent, refresh revocation, snapshot staleness then 503, `block.hit`
  aggregation per block and hour, audit of add and remove; `Permanent` within
  the cap and in the weekly signal.
- Standing blocks: one invalid entry fails startup, overlap refused, lookup
  against 10,000 mixed IPv4 and IPv6 entries with a build-time budget, stable
  snapshot hash and its change on a list change.
- Tenant deny zones: never at login or anonymous routes, refresh drops only
  that tenant's context, no host zone reference.
- Gate position: auto-install puts address resolution and the gate before
  every `Program.cs` middleware and after correlation; startup fails when
  correlation is registered after access; each late branch (endpoint set, authenticate result present,
  response started) logs once, signals once and throws in Development; every
  listed endpoint answers 503 without the marker; no marker check without
  access features.
- Countries: missing resolver fails startup; deny list lets unknown through,
  allow list denies unknown, errors and timeouts as unknown, cache TTL, tenant
  lists absent at login, a country never lifting a factor, `policy` as the
  only pre-session reason, `country.denied` aggregation.
- Kit contract: state with and without `access`, malformed `access` gives
  `Bff.InvalidBackendResponse`, `secondFactorRequired` with `reason`, the
  remembered-factor cookie never reaching page script, `SecurityPanel`
  component tests in both locales.

### Delivery plan

- **0.34.0**: address source declaration, zones (host options and the tenant
  store), rules with strictening outcomes only (`RequireMultiFactor`,
  `RequireFreshStepUp`, `Deny`), evaluation at login, refresh, tenant entry and
  step-up, audit, `tasselli.access.` signals, `/state.access` without relaxations, admin
  routes, manual and standing source blocks, tenant deny zones, deny-only
  country conditions, the auto-installed gate with late and missing
  detection, Kit state parsing and panel display.
- **0.35.0**: `RememberedFactor` and `ZoneStepUpMaximumAge`, both behind the
  acknowledgement option, plus the Kit remembered-device UI.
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
| Shared NAT or VPN egress | Zone covers a coffee shop or a commercial VPN | Zones are an administrator assertion; validation caps width (IPv4 at least `/16`, IPv6 at least `/48`; wider only with `AllowWideZones`). Relaxations stay bounded and keep MFA enrolled. |
| Compromised in-office device | Attacker inside the zone | Zones never lower below Primary plus an enrolled factor. Remembered factor is per device token, revocable, capped in days. Step-up for sensitive endpoints still needs a live factor. |
| Session cookie stolen, replayed from outside | Session used outside the zone | Refresh re-evaluation, on by default (see [Session behavior when the address changes](#session-behavior-when-the-address-changes)) and tenant-entry evaluation; zone-bound relaxations are lost outside the zone. |
| Zone list tampering by a tenant admin | Admin widens a zone to `0.0.0.0/1` | Tenant zones and rules only add friction; no tenant rule can unlock a relaxation, and a host relaxation applies in a tenant only after that tenant opts in, which `AllowTenantRelaxation` must allow. Zone writes need fresh MultiFactor step-up, are audited with old and new values, and raise a detection signal. |
| IPv6 privacy addresses | Office user misses the zone every day | Zones match prefixes, recommended `/48` or `/56`; evaluation never uses a single `/128` unless written. |
| BFF to backend hop | BFF secret leak lets anyone assert any address | BFF secret is already 32 to 4096 characters and stripped. With `AddressSource = BffAuthenticated` and any zone, `TasselliAccessOptions.BffPeers` is required (start fails without it) and a forwarded address counts only when the TCP peer that carried it is in `BffPeers`, so a leaked secret alone asserts nothing. |
| Password oracle | A zone Deny after password reveals the password was right | The single Deny response rule in [Country conditions, deny only (0.34)](#country-conditions-deny-only-034); decoys take the same path. |
| Zone name disclosure | Unauthenticated caller learns "Main office" exists | Pre-session answers carry a reason code only; names appear in the authenticated `/state`. |
| Credential stuffing or lockout abuse from known sources | Repeated guesses, victims' attempt windows spent | Manual source blocks refuse the request before any credential or account read. |
| Block aimed at the operator's own infrastructure or a customer office | Every user or a whole customer locked out | Validation refuses overlap with host zones, `BffPeers` and `InfrastructureNetworks`; every block has an author, a reason, a capped expiry and an audit row. |
| Forgotten block | A reassigned address stays blocked for months | Runtime expiry is required and capped at 90 days; `Permanent` runtime blocks are listed weekly; standing blocks change only by reviewed deploy. |
| Silent change of a standing list | Deploy widens or empties the list unnoticed | Daily audit and signal snapshot with the count and a hash of the active list. |
| Access gate placed late or not at all | Blocks and countries checked after routing, authentication or body logging, or never | A startup filter installs the gate outermost by default; a late gate logs and signals once (throws in Development); identity endpoints refuse without the gate's marker. |
| Country spoofing through a VPN or proxy | Country conditions bypassed trivially | Countries only deny, as a noise filter: a country never grants `Allow`, never skips a factor and never relaxes anything. |

## Drawbacks

- An IP address is not an identity. A zone is an administrator assertion, and
  a shared NAT or VPN egress inside a zone admits everyone behind it. The
  width limits reduce this; they do not remove it.
- There is no per-request address check. A session whose login presented a
  live factor keeps working outside the zone until it expires or is revoked,
  unless a Deny rule covers refresh.
- Native clients that reach the API through a load balancer without a BFF are
  outside every zone.
- A gate placed by hand is checked on the first request, not at startup, and
  middleware placed before it is invisible to the check.
- Routes without a session depend on the block store: matching uses a
  snapshot, and after 5 minutes without the store those routes answer 503.
- Standing blocks change only by deploy.
- The change adds options, three tables the host must migrate, admin routes
  and a `/state` member that the Kit parses.

## Rationale and alternatives

- The access policy is a separate seam composed after `MfaPolicy`, not a
  field of it, so a custom `IIdentityPolicyProvider` cannot drop zone rules.
  See [Composition with existing policy](#composition-with-existing-policy).
- Rules only add friction. Relaxations are separate, named options that need
  an acknowledgement, and ship one release after the strictening half (see
  [Delivery plan](#delivery-plan)).
- Re-evaluation happens at refresh, step-up and tenant entry, not per
  request: a per-request check would break mobile and roaming users and add
  a store read to every request. Refresh re-evaluation is on by default
  because it is the only check that bounds a stolen remembered or
  Deny-covered session outside the zone (see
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
- The remembered factor lasts 7 days by default and 30 at most. Microsoft's
  equivalent allows up to 365 days, which is too weak for a security-first
  default.
- Zone widths stay at IPv4 `/16` and IPv6 `/48` at least, because a wider
  zone mostly covers networks the administrator does not control; the two
  host-only escapes keep the unusual case possible and visible.
- A block alerts once per hour, not per hit: a blocked source is already
  handled, and per-hit alerts would let it flood the alert sinks.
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
the application; Cloudflare's IP access rules also match an ASN. They know nothing about the account, its factors or
its session. The edge is the preferred enforcement point for blocks;
Tasselli's own check is the last line.

### Where Tasselli differs

- It fails closed on an untrusted address. A missing, unproven or
  infrastructure address is outside every zone, and `AllowOnlyCountries`
  denies an address it cannot resolve.
- A network never replaces an enrolled factor with password only. Zones,
  rules and countries only add friction. The one zone-bound relaxation of
  0.35.0, the remembered factor, still needs an enrolled factor verified on
  that device inside the same zone, expires at a fixed time and never
  satisfies a step-up.
- It bundles no GeoIP or ASN database. Countries reach the policy only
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
