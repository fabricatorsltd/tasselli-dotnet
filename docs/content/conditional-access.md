# Control access by network zone, source block and country

Available since **0.34.0**. You name the networks you trust, such as an office
or a VPN egress, and write rules that add friction depending on where the
request comes from: a second factor, a fresh step-up, or a refusal. You can
also block a source that is guessing passwords and deny whole countries. The
policy runs at login, session refresh, tenant entry and step-up, not on every
request. In 0.34.0 rules only add friction. A rule never lets a request skip a
factor it would otherwise present.

## What it does

- **Zone:** a named set of networks, such as `main-office`. A host declares its
  zones in options. A tenant administrator can add zones for one tenant.
- **Rule:** an outcome (`RequireMultiFactor`, `RequireFreshStepUp` or `Deny`)
  at one or more access points, selected by where the address is, the subject's
  roles and, at login, the login method.
- **Block:** a set of networks refused on every route without a session, at
  login and at refresh, before any credential or account is read.
- **Country condition:** a deny list or an allow-only list of countries, which
  your own `ICountryResolver` answers. Tasselli bundles no geolocation data.
- **Gate:** a piece of middleware that resolves the client address and the
  block decision once per request. The gate refuses nothing: each route reads
  the decision and answers in its own shape.

An IP address is not an identity, and it reaches Tasselli second-hand through
your proxy or BFF. So a missing or untrusted address is outside every zone, and
access rules never make a login weaker than it is today. See
[limits and residual risks](doc:conditional-access#limits-and-residual-risks).

## Register it

`AddTasselliAccess` registers the policy, as `AddTasselliActionConfirmation`
registers action confirmation, and installs the gate at the front of the
pipeline. It needs a store for runtime blocks and tenant data, so call
`AddTasselliAccessStore<TContext>` too. Call `AddTasselliAccess` after
`AddTasselliCredentials` and after the request correlation registration.

```csharp
using System.Collections.Immutable;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

builder.Services.AddDbContextFactory<AppDbContext>(options =>
    options.UseNpgsql(connectionString));
builder.Services.AddScoped(provider =>
    provider.GetRequiredService<IDbContextFactory<AppDbContext>>()
        .CreateDbContext());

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
builder.Services.AddTasselliAccessStore<AppDbContext>();

app.MapTasselliIdentity();
app.MapTasselliAccess(); // the admin routes
```

With these options:

- The address is the one the BFF forwards with a valid secret, and only when
  the BFF connects from `10.20.0.0/24`. A request without that proof has no
  address, and no address is outside every zone.
- A user signing in from the office matches no rule. Login works as before: a
  user with an enrolled factor still presents it.
- A user signing in from anywhere else matches `mfa-outside-office`. A user
  without a factor is treated as MFA required for this login: a restricted
  setup session, or `Authentication.MfaSetupRequired` when
  `RestrictSetupRequiredSessions` is off.
- A user with the `admin` role is refused outside the office, at login and at
  step-up. At login the refusal comes after the second factor, or looks like a
  wrong password for a user without one.
- A request from `198.51.100.0/24` is refused on every identity route without a
  session before any credential or account is read, with the answer that route
  gives a wrong credential. At refresh it gets 401 `Authentication.InvalidSession`
  without its token being read, and nothing is revoked.

`AddTasselliAccess` fails at start unless you declare the address source and
register an `IAccessPolicyStore`. See [start checks](doc:conditional-access#start-checks).
It also replaces the `CredentialService` registration of `AddTasselliCredentials`
with a factory that passes the access coverage, so personal access tokens are
checked at issue (see [personal access tokens](doc:conditional-access#personal-access-tokens)).

`AddTasselliAccessStore<TContext>` registers the Entity Framework store over a
context that has an `IDbContextFactory<TContext>`. The host also registers the
`InteractiveSessionOptions` authority and an `IAuthenticationStateProtector`,
which `AddTasselliSessionHttp` registers. The store uses an `ICountryResolver`
and an `IAccessZoneSource` when you register them.

### Map the tables

Tasselli ships no migrations. The context you pass to `AddTasselliAccessStore`
maps, under one optional schema:

```csharp
modelBuilder.ApplyConfiguration(new NetworkZoneConfiguration("security"));
modelBuilder.ApplyConfiguration(new AccessRuleConfiguration("security"));
modelBuilder.ApplyConfiguration(new AuthenticationAuditConfiguration("security"));
modelBuilder.ApplyConfiguration(new AuthenticationAuditAccessConfiguration("security"));
// When the access context captures IP addresses (CaptureIpAddress), also:
modelBuilder.ApplyConfiguration(new AuthenticationAuditAccessSourceConfiguration("security"));
// With the access chain on, also:
modelBuilder.ApplyTasselliAccessChainTables("security");
```

When the access chain is on and its identity context is another one, that
identity context (the one `AddTasselliAccessChain<TIdentity>` uses) maps
`AuthenticationAuditAccessConfiguration` too, so the sealer, the export and the
verification recompute the hash the access event wrote. Start checks both
contexts, without a connection, and fails naming the missing mapping.

Generate your migration with your EF tooling. The upgrade adds four tables to
your database: `authentication_network_zones`, `authentication_access_rules`,
`authentication_audit_access` and `authentication_audit_access_sources`. See
[persistence and erasure](doc:conditional-access#persistence-and-erasure).

### Place the gate

By default `AddTasselliAccess` adds a startup filter that puts the address
resolution and the gate outside everything in `Program.cs`, after request
correlation, so they run before `UseRouting`, authentication and
`UseTasselliActionConfirmation`. It does this whether or not you configure a
zone, a block or a country, because runtime blocks and tenant deny zones are
created over HTTP later and must never find the gate missing.

Set `AutoInstallGate = false` to place it yourself. Then call
`UseTasselliAccessGate()` as the first middleware, and call `UseRouting()`
explicitly right after it, because `WebApplication` inserts routing first
otherwise and every request finds the gate late:

```csharp
builder.Services.AddTasselliAccess(access =>
{
    access.AutoInstallGate = false;
    // ...
});

var app = builder.Build();
app.UseTasselliAccessGate();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
```

A second call, or a call while `AutoInstallGate` is on, is harmless: the first
gate wins. ASP.NET Core does not expose the built pipeline, so a gate that runs
late is detected on the first request, not at start. On each request the gate
checks whether routing ran, authentication ran or the response started. Any of
them writes one error log per process, raises `tasselli.access.gate.late`, and
makes every evaluation point of that request answer 503
`Authentication.AccessPolicyUnavailable`, in production too. In Development the
request throws with the fix.

Middleware placed before the gate is invisible to this check. The gate refuses
nothing, so middleware that runs before the routes, your own body logging
included, still runs for a blocked request. The edge is the better place to
drop volume.

## Say where the client address comes from

`AddressSource` has no default. Declare one, or start fails.

| Source | The address is | Use it when |
| --- | --- | --- |
| `SocketPeer` | The connection's remote address | Clients reach the API directly. The `Network` options must not enable BFF forwarding |
| `BffAuthenticated` | The visitor address that a BFF proved with the shared secret, only from a socket peer in `BffPeers` | The Kit BFF or your own BFF calls the API |

Under `BffAuthenticated`, `BffPeers` is required and lists the BFF's socket
peers. The BFF middleware replaces the connection address, so the gate reads
`BffClientIpFeature.Peer`, which records the original peer. A forwarded address
counts only when the peer that carried it is in `BffPeers`, so a leaked BFF
secret alone asserts nothing. A request without a valid proof has no address.
`BffClientIp` carries the forwarding options; when it is null the gate binds the
`Network` section that `UseBffClientIp(configuration)` reads. Start fails under
`BffAuthenticated` when those options do not enable forwarding. `UseBffClientIp`
is idempotent, so pass the same options to both calls, or set `BffClientIp` and
drop your own call.

- **Forwarded headers are refused.** Neither source reads `X-Forwarded-For`.
  Start fails when `ASPNETCORE_FORWARDEDHEADERS_ENABLED` is on, because the web
  host defaults would then install the forwarded-headers middleware outside
  every startup filter.
- **The BFF must strip `X-Original-For`.** A request that carries `X-Original-For`
  (or the `OriginalForHeaderName` you set with `Configure<ForwardedHeadersOptions>`)
  has a peer that a forwarded-headers middleware replaced. Every evaluation
  point answers 503 for it and raises `tasselli.access.gate.late`. Make the
  BFF drop that header from client requests.
- **Infrastructure networks never match.** An address inside
  `InfrastructureNetworks`, one with a scope id, or one that does not parse is
  no address. Declare your own proxies and load balancers there.
- **Width limits.** Start refuses an `InfrastructureNetworks` or `BffPeers` entry
  wider than IPv4 `/8` or IPv6 `/32`.
- **IPv4-mapped IPv6** is read as IPv4.

Blocks only deny, so they have one more source. When the address is null but the
gate knows the socket peer (the peer under `SocketPeer`, or a peer outside
`BffPeers` under `BffAuthenticated`), blocks match that peer. Zone rules and
country conditions still see null.

Under `SocketPeer` the gate runs before any host `UseBffClientIp`. If BFF
forwarding is active anyway, a point that finds it logs an error, raises
`tasselli.access.gate.late` once per process and treats the address as null.

Native clients: use `SocketPeer` only when the API is reached directly. Behind a
load balancer without a BFF, every native request is outside every zone unless
you place the load balancer in `InfrastructureNetworks` and accept that.

## Describe zones and rules

### Zones

```csharp
new NetworkZone("main-office", "Main office", ["203.0.113.0/24"])
{
    TenantReferable = true,
}
```

| Property | Rule |
| --- | --- |
| `Id` | 1 to 64 characters of `[a-z0-9-]`, no `:` |
| `DisplayName` | 1 to 80 characters, plain text |
| `Networks` | 1 to 64 CIDR entries, canonical base address, no `/0`, no `%` scope |
| Width | At least IPv4 `/16` and IPv6 `/48`; down to `/8` and `/32` only with `AllowWideZones` |
| Private ranges | RFC 1918, `100.64.0.0/10`, loopback, link-local, `fc00::/7`, NAT64 `64:ff9b::/96` and 6to4 `2002::/16` only with `AllowPrivateRanges`, because a translated address names the translator, not the client |
| Overlap | None with `InfrastructureNetworks` |
| Count | At most 32 host zones, 16 per tenant |

A host zone is referenced by its bare `Id`. A tenant zone is `t:{tenantId}:{id}`,
split at the last colon because a tenant id may contain `:`. A source block is
`b:{id}`. Host zones are invisible to tenants unless you set `TenantReferable`.
Invalid options fail start with `OptionsValidationException`
(`Authentication.InvalidNetworkZone`); the admin routes answer 400.

### Rules and outcomes

```csharp
new AccessRule("recent-factor-for-finance", AccessPoint.StepUp | AccessPoint.TenantEntry,
    AccessOutcome.RequireFreshStepUp)
{
    Zone = ZoneCondition.OutsideZone,
    ZoneId = "main-office",
    TenantRoles = ["finance"],
    StepUpMaximumAge = TimeSpan.FromMinutes(2),
}
```

| Member | Meaning |
| --- | --- |
| `Id` | 1 to 64 characters of `[a-z0-9-]`, unique among the rules of its owner |
| `Points` | One or more of `Login`, `Refresh`, `TenantEntry`, `StepUp`, `Anonymous` |
| `Outcome` | `Allow`, `RequireMultiFactor`, `RequireFreshStepUp` or `Deny` |
| `Zone` and `ZoneId` | `Any`, `InsideAny`, `OutsideAll`, `InsideZone`, `OutsideZone`; the last two name a zone |
| `SubjectRoles` | Up to 50 roles, each 1 to 128 characters; empty matches every subject |
| `TenantRoles` | Up to 50 roles in the tenant of the point; needs a point other than `Login` and `Anonymous` |
| `Methods` | `Password`, `Passkey`, `ExternalProvider`, `EmailLink`; the `Login` point only, `None` matches any |
| `StepUpMaximumAge` | `RequireFreshStepUp` only, 30 seconds up to `StepUpMaximumAge` of the identity options |

Limits: 64 host rules and 32 rules per tenant. `OutsideAll` and `OutsideZone`
match a request with no address. A rule with `SubjectRoles` never matches a
request without a subject, so at `Anonymous` only rules without roles apply.
A rule that names `Anonymous` may only `Deny`, because a request without a
session has no factor to ask for. `Methods` names primary login methods only: a
rule cannot condition on TOTP, recovery or a step-up method.

Where a session exists (refresh, step-up, tenant entry, impersonation, action
confirmation) the roles come from the session principal
(`ISessionPrincipalSource`). Where none exists yet (login, the session `/login`,
token issuance) they come from `IAuthenticationFactsSource.GetPrincipalAsync`.
A null principal denies, so an outage fails closed. Tenant roles come from
`GetTenantAsync`, after the membership check. A host rule at the `Login` point
that names `SubjectRoles` needs `AddTasselliIdentity`, which reads the roles of a
subject; start fails without it.

### How outcomes combine

Precedence does not depend on rule order. Tasselli collects every matching rule
and takes the strongest outcome: `Allow` < `RequireMultiFactor` <
`RequireFreshStepUp` < `Deny`. Among `RequireFreshStepUp` rules the shortest age
wins, and the reported rule id is the lowest id among the winners. Host and
tenant rules fold the same way, so a tenant cannot override a host `Deny`. No
matching rule is `Allow`, which means no extra friction. `Allow` never relaxes
anything.

An access rule is a separate seam composed after `MfaPolicy`. A custom
`IIdentityPolicyProvider` or `IStrongAuthenticationAuthority` cannot drop it,
because the access decision is folded in after they answer.

## Block a source

A block is a set of networks that is refused on every route without a session,
at login and at refresh, before any credential, account, token or attempt window
is read. It behaves like an implicit host `Deny` rule at
`Anonymous | Login | Refresh`. The `StepUp` and `TenantEntry` points do not
check blocks, so a session that exists when a block is added keeps working on
protected endpoints until its next refresh, or until its access token expires.

**Standing blocks** are in options. They have no expiry and no count cap, so they
fit lists of thousands of CIDRs, and they change only by deploy. Start validates
every entry with the runtime rules and one invalid entry fails start. Tasselli
merges the entries per address family into sorted, coalesced ranges searched by
binary search, so a lookup costs O(log n) per request. A standing hit reports
the block id `standing`, because merged ranges no longer know their entry. At
start and every 24 hours the access audit and the `tasselli.access.block.standing`
signal record the count, the build time and a SHA-256 of the canonical sorted
list, so a silent change shows up. Start also logs the count and the build time
at Information, and a warning above 100,000 entries.

**Runtime blocks** are written over HTTP by a caller that `AuthorizeHostAdmin`
admits (see [administer the policy](doc:conditional-access#administer-the-policy-over-http)):

```http
PUT /auth/identity/access/blocks/stuffing-2026-12-13
Content-Type: application/json

{ "networks": ["198.51.100.0/24"], "reason": "Credential stuffing", "expiresAt": "2026-12-20T00:00:00Z" }
```

| Rule | Value |
| --- | --- |
| `Id` | As a zone id, in its own `b:` reference space |
| `Reason` | 1 to 200 characters of plain text |
| `expiresAt` | Required, in the future and at most 90 days after the write |
| `permanent: true` | Replaces `expiresAt`: no expiry, audited, listed weekly by `tasselli.access.block.permanent` |
| Count | At most 256 runtime blocks in force, permanent ones included; an expired block no longer counts |
| Networks | 1 to 64 entries, no `/0`, at least IPv4 `/16` unless `AllowWideZones`; a single IPv4 address is allowed; an IPv6 block is at least a `/64`, because a client rotates freely inside its `/64` |
| Overlap | None with a host zone, `BffPeers` or `InfrastructureNetworks` (`Authentication.InvalidNetworkZone`) |

The author is the signed-in subject, set by the server and never read from the
body. An expired block stops matching at once, and Tasselli deletes it 30 days
after expiry. The audit keeps the history.

Matching is in memory over a snapshot that each node refreshes every 30 seconds.
The node that took the write refreshes at once. If the snapshot is older than 5
minutes, which means the store has been unreachable that long, routes without a
session answer 503 `Authentication.AccessPolicyUnavailable` and `/refresh` answers
503 too. The block table shares the database with the identity tables, so an
outage that long already fails login.

What a blocked request gets:

- On a route without a session, the answer that route gives a wrong credential
  or an unknown account (see [routes without a session](doc:conditional-access#routes-without-a-session)).
  A blocked request spends no account window.
- At `/refresh`, 401 `Authentication.InvalidSession`, without the token being
  read. Nothing is revoked, so the session works again when the block ends.
- A blocked caller sees no reason.

Do not rely on a block alone to absorb volume. Drop that traffic at the edge and
let this check be the last line.

## Let tenants add friction

With `AllowTenantZones` on, tenants keep their own zones, rules and country
lists, written through the admin routes by a caller that
`AuthorizeTenantAdmin` admits. It needs an `IAccessTenantSnapshots`, which
`AddTasselliAccessStore` registers. Tenant data only adds friction. A tenant
rule cannot override a host `Deny`, and it cannot name another tenant's zone or
an unmarked host zone.

- **Tenant zones** follow the zone rules above, referenced as `t:{tenantId}:{id}`.
- **Tenant rules** may use `TenantEntry`, `StepUp` and `Refresh` only. A tenant
  must not shape every tenant's login, so `Login` and `Anonymous` are refused
  (`Authentication.InvalidAccessRule`).
- **Deny zones.** `PUT /access/zones/{id}?tenantId=` with `"kind": "deny"` marks
  a tenant zone that refuses entry, step-up and refresh from inside it, within
  that tenant only. At refresh a tenant deny clears the session's selected
  context. It never revokes the session family, so one tenant cannot end a
  user's sessions in other tenants.
- **Host zone references.** A tenant rule may reference a host zone only if you
  set `TenantReferable`. An unknown id and an unmarked host zone give the same
  `Authentication.InvalidAccessRule`, so a tenant administrator cannot probe
  which host zones exist.
- **Zone source.** A product that already owns its tenants' network data
  registers an `IAccessZoneSource` instead of the store for tenant zones:

  ```csharp
  public interface IAccessZoneSource
  {
      // Null or default: unavailable. Empty: no zones, also for an unknown tenant.
      ValueTask<ImmutableArray<TenantNetworkZone>?> GetZonesAsync(string tenantId, CancellationToken ct);
  }
  ```

  The source returns bare ids and `TenantNetworkZone(Zone, Deny)`. Tasselli adds
  the `t:{tenantId}:` prefix, and an id that contains `:` is invalid. With a
  source the tenant zone routes are not mapped, and the store refuses to write
  zones. Rules and country lists stay in the Tasselli store. Tasselli validates
  every snapshot with the store's rules, gives the call a 1-second budget, reads
  it only for a tenant whose membership the caller already passed, and keeps the
  last good snapshot for 5 minutes. After that, or with no good snapshot yet, the
  tenant fails closed with 503. A change is audited once across nodes and
  restarts: the SHA-256 of the last audited snapshot is stored per tenant in
  `authentication_access_rules` under the reserved rule id `:source-hash`.
- **Dangling references.** Deleting a tenant zone that a rule of the tenant
  references is refused with `Authentication.InvalidNetworkZone`. A host zone that
  loses `TenantReferable`, or a source that stops returning a zone, makes the
  tenant's snapshot invalid: that tenant answers 503, Tasselli logs it, and
  `tasselli.access.zone.dangling` (High) fires once per tenant and hour. The hosted
  service logs a warning for each tenant rule that names a host zone that is gone
  or not marked `TenantReferable`.
- **Tenant lists are cached per tenant for 30 seconds.** A read failure of the
  store fails that tenant closed at once.
- **Raising a signal.** A change to an allow zone that adds more than one IPv4 `/24`
  or one IPv6 `/48`, or that brings in a network wider than the default minimum
  (only `AllowWideZones` admits one), raises `tasselli.access.zone.widened`. See
  [operate it](doc:conditional-access#operate-it) for what the allowance means.

Under a database per tenant (`Tasselli.Tenancy.EntityFrameworkCore`) the access
tables live with the identity tables in the host database, not the tenant one,
because login and refresh run before a tenant is routed.

## Add country conditions

`Countries` holds the host lists, and a tenant has its own in the store. A list
needs an `ICountryResolver`, which you supply:

```csharp
public interface ICountryResolver
{
    ValueTask<string?> ResolveAsync(IPAddress address, CancellationToken ct);
}
```

A configured list without a resolver fails start. The store refuses to write a
non-empty tenant list without one, because a tenant `AllowOnlyCountries` with no
resolver would answer 503 for the whole tenant.

```csharp
access.Countries = new CountryConditions(
    DenyCountries: ["KP"],
    AllowOnlyCountries: []);
```

Codes are uppercase ISO 3166-1 alpha-2, at most 250 per list. Tasselli calls the
resolver only when a route asks for the decision, so product requests never
resolve a country. It caches results for 10 minutes per IPv4 address and per
IPv6 `/64`, at most 100,000 entries, and allows the resolver 200 ms. A lookup has
three results: a country, no country (the resolver answered null, or the address
is null), or a failed resolution (an error or a timeout). A failed resolution is
not cached.

| List | A known country | No country | Failed resolution |
| --- | --- | --- | --- |
| `DenyCountries` | Denied when in the list | Passes | Passes |
| `AllowOnlyCountries` (not empty) | Denied unless in the list | Denied | 503 `Authentication.AccessPolicyUnavailable` at every point, nothing revoked |

The two fail in opposite directions on purpose. A deny list is a noise filter
whose gaps leave the other controls in place. An allow list claims that only
these countries may enter, which an address that cannot be resolved must not be
able to bypass. A country match only ever produces `Deny`. It never grants
`Allow`, never skips a factor and never relaxes anything. A VPN or proxy defeats
it, so treat it as a filter.

Host lists apply on routes without a session, at login, refresh, tenant entry
and step-up. Tenant lists apply only at tenant entry, step-up and refresh in that
tenant. A tenant may set `AllowOnlyCountries`: it only shuts out that tenant's own
users, every change is audited with the old and new lists, and
`GET /access/countries?tenantId=` shows the active lists to its administrators.

The audit and the signals name the country by code, no country as `unknown` and a
failed resolution as `unresolved`.

## Where the policy runs

Each point below is evaluated before the request redeems a proof, mints a token,
spends an attempt or writes. A decision that cannot be read answers 503
`Authentication.AccessPolicyUnavailable`. Without the gate every point answers
503, logs an error and raises `tasselli.access.gate.missing`, once per process.
It never proceeds unchecked. A host that does not call `AddTasselliAccess` keeps
today's behavior.

### Routes without a session

Every route without a session reads the gate's `Anonymous` decision before it
reads its body, an account or an attempt window. This covers the login routes
(`/login/{profile}/*`: password, second factor, recovery, passkey, email link
request and redemption, and the OIDC callback under `/login/browser/oidc`),
`/passkey-login/*`, the session `/login` and the password reset routes. A
refused request gets the
route's own wrong-credential answer, so a block says nothing more than a wrong
password does:

| Route | Answer to a block or an `Anonymous` deny |
| --- | --- |
| Password login | `Authentication.InvalidCredentials` |
| Second factor, passkey, recovery, email link redemption | `Authentication.InvalidProof` |
| Session `/login` (`/auth/session/{profile}/login`) | `Authentication.InvalidProof` |
| OIDC callback | `Authentication.ExternalRejected` |
| Email link and password reset requests | The padded 202, held for the route's minimum duration |
| `/refresh` | 401 `Authentication.InvalidSession`, token unread, nothing revoked |

Host country conditions on these routes answer the same way. Your own
`Anonymous` rules may only deny.

### Login

The `Login` point runs in the login flow, after the password or other primary
step, with the subject known. Three ideas hold everywhere:

- **There is no distinct deny code.** A subject with an enrolled factor gets the
  `Deny` after the factor, as the existing 403 `Authentication.AccessDenied` with
  no reason. A subject without a factor gets `Authentication.InvalidCredentials`
  with the body and timing of a wrong password, so a zone deny never confirms a
  password. The synthetic failure is spent in the attempt-limit windows exactly
  like a real one. It writes no persistent failed-login state and no
  `Authentication.PasswordRejected` row; `Authentication.AccessEvaluated` records
  the real reason.
- **`RequireMultiFactor`** for a subject without a factor treats the subject as MFA
  required for this login: a restricted setup session when
  `RestrictSetupRequiredSessions`, otherwise `Authentication.MfaSetupRequired`.
  `AllowedFactors` still applies. For a subject with a factor nothing changes: the
  second factor is already required. `RequireFreshStepUp` at login folds to
  `RequireMultiFactor`.
- **The strictest result applies.** Evaluation runs at the primary step and again
  at factor completion, and the continuation keeps the strictest decision so far.
  A continuation stored before the upgrade has no decision, so its factor step is
  evaluated alone.

Other login shapes:

| Login | Where it is evaluated | Deny answer |
| --- | --- | --- |
| Password | Inside password verification, after a correct password and before the name windows are given back | As above |
| Passkey (discoverable) | After the assertion resolves the subject, before the session | 403 `Authentication.AccessDenied`, since the passkey is the factor. Under `RequireMultiFactor` (or `RequireFreshStepUp`), a passkey without user verification is a Primary login and answers 400 `Authentication.AssuranceInsufficient` |
| Email link | The redeeming request's address, not the requesting one | `Authentication.InvalidProof` with the body of a rejected link; the link is spent; no failed-login state |
| OIDC | The callback request (the user's browser through the BFF), never the provider's address. Provider `amr` still does not count as local MFA | `Authentication.ExternalRejected` for a subject without a factor; an unreadable policy answers the same, and the metric records it as unavailable |
| Session `/login` | A `Login` point of its own, with the proof's subject, once the proof is spent and the session store has created the session; a refusal revokes that session before any login hook runs | 403 `Authentication.AccessDenied`. A factor outcome on a Primary proof answers 401 `Authentication.MfaLoginRequired` for a subject with a factor and 403 `Authentication.MfaSetupRequired` for one without |
| Decoy subject | Exactly as a real one | The ordinary failure |

A host `Login` rule applies to a decoy subject exactly as to a real one, so the
answer and its timing class do not tell them apart.

### Refresh and elevation

With `ReevaluateOnRefresh` on (the default) every refresh evaluates the host
rules and, for the session's selected context, that tenant's. The decision is made
inside `RefreshAsync`, after the principal is read and before the token rotates,
so a refusal never leaves a rotated token behind. Turning it off is a weaker
choice: refresh re-evaluation is the only check that bounds a stolen session
outside the zone. Source blocks still refuse a refresh when it is off.

| Decision at refresh | Result |
| --- | --- |
| Source block | 401 `Authentication.InvalidSession` before the token is read; nothing revoked |
| Host `Deny` | The session family is revoked; 401 `Authentication.InvalidSession`; `Authentication.SessionRevoked` is audited next to `Authentication.AccessEvaluated`; the session ends with `SessionEndReasons.AccessPolicy` |
| Host `RequireMultiFactor` or `RequireFreshStepUp` on a session below MultiFactor | The family is revoked, the end is published, 401 `Authentication.MfaLoginRequired` with no reason: the client signs in again with a factor |
| Tenant `Deny`, or a tenant factor on a session below MultiFactor | The session's selected context is cleared. The refresh succeeds and no context assertion is issued |
| Failed country resolution, unreadable store or source | 503; nothing rotates and nothing is revoked, so the client retries with the same token |
| `Allow` | Nothing changes |

Exemptions and retries:

- **A restricted setup session is exempt from the host factor outcome.** It is
  what `RequireMultiFactor` gives a subject without a factor at login, it can
  only enroll one, and `SetupSessionLifetime` caps it. Revoking it would send a
  slow enrollment back to login. After an enrollment the session rises to
  MultiFactor only when the first factor was proven again for it; otherwise the
  restriction is lifted and the session stays Primary, so the next refresh under
  that rule revokes it with `MfaLoginRequired` and the new login reaches
  MultiFactor.
- **A session that meets MultiFactor meets a tenant's factor** as it meets the
  host's, and keeps its context. Only host outcomes end or refuse a session.
- **A retry within `RetryWindow`** answers with the grant the store saved at the
  rotation. Tasselli clears the context of any such grant that is not the one
  access judged at this refresh, and the route issues no assertion for it.
- **The decision is durable.** Once a decision exists, its audit row, the revoke,
  the session end and the security event are not cancelled with the request. A
  revoke never waits on its `AccessEvaluated` row: a row that cannot be written is
  counted on `tasselli.access.audit.errors` and logged, and the session still ends.
  A refresh that would rotate, or a proof that `/elevate` would redeem, whose row
  cannot be written answers 503 instead.

`POST /auth/session/{profile}/elevate` evaluates the `StepUp` point after the
`ElevationLifetime` check (so a host with elevation off answers 403
`Authentication.ElevationUnavailable` to everyone) and before the proof is
consumed. `Deny` answers 403 `Authentication.AccessDenied` and the proof stays
unspent. A factor outcome changes nothing there: the level and the age are
measured where an endpoint requires them, and that check counts the elevation
window too.

### Step-up and tenant entry

The `StepUp` point runs where a proof is minted (`/step-up/*/complete` and the
`/reauthentication/*` routes), and where an endpoint requirement is checked
(the assurance wrapper). Minting applies `Deny` (403 `Authentication.AccessDenied`)
and `RequireMultiFactor` for a subject with no factor to give
(`Authentication.MfaSetupRequired`). The wrapper folds the access decision into the
endpoint's requirement:

- `RequireMultiFactor` raises the required level to MultiFactor.
- `RequireFreshStepUp(age)` is one more entry in the fold, so the effective
  maximum age is `min(endpoint age, StepUpMaximumAge, rule age)`. An elevation
  window accepted under `allowElevation` is measured against the same age. A
  `RecentProviderSession` proof counts its age from the provider's `auth_time`,
  so a rule age shorter than `ReauthenticationMaximumSessionAge` refuses an older
  provider session.
- `Deny` answers 403 `Authentication.AccessDenied`, and an unreadable policy 503,
  before any proof is redeemed. The proof stays unspent, so the client does not
  read the answer as "no window, send the proof with the write".

An endpoint with `AcceptTasselliStepUp` alone is a `StepUp` point too, with or
without a proof. The level and age that a factor outcome asks are kept for the
request as a floor that every later assurance check folds in: the proof the
request redeems, `RequireCurrentAssuranceAsync` and its elevation window, and
factor management. So `DELETE /factors/{id}` and `POST /factors/recovery-codes`
meet the rule. A subject with no factor is held to the floor's age alone where
it redeems a proof, and to the host policy alone for its first enrollment, so a
factor rule never makes a first factor impossible to enroll.

**Which tenant a point evaluates.** Tasselli does not know whether a product
context is a tenant, so the tenant comes from the caller where it can:

- `RequireTasselliAssurance(level, maximumAge, allowElevation, tenant)` takes a
  `Func<HttpContext, string?>` that reads the tenant id from the request exactly
  as the handler reads it. The wrapper evaluates that tenant's `TenantEntry` and
  `StepUp` rules before it redeems a proof. The endpoint fails to build when more
  than one tenant delegate applies to it, from the endpoint or its groups, and
  when `AddTasselliIdentity`, which reads the subject's tenant membership, is not
  registered. A null result falls back to the selected context. An empty id
  answers 400 `Authentication.InvalidInput`.
- `RequireTasselliTenantMfaAsync(tenantId)` evaluates the tenant's `TenantEntry`
  and `StepUp` rules. An age the request's assurance does not meet answers 401
  `Authentication.StepUpRequired`. On an endpoint without
  `RequireTasselliAssurance` or `AcceptTasselliStepUp`, the call redeems an
  `X-Tasselli-Step-Up` proof itself when one is present and a `StepUp` rule
  matched (the tenant's or the host's), once per request and after its membership
  check. A client that gets `StepUpRequired` there can always retry with a proof.
  See [send a step-up proof with a request](doc:identity-http#send-a-step-up-proof-with-a-request).
- Action confirmation uses the tenant the action's `Resolve` admitted.
- Only where none of these gives a tenant (the minting routes, `/elevate`, the
  wrapper without the overload, an action without a tenant, refresh) and
  `AllowTenantZones` is on, the session's selected context id stands in. A user
  can clear the context or select a more lenient tenant there.

Membership is checked before any tenant store or source read. A tenant the subject
does not belong to answers 403 `Authentication.AccessDenied`, so an outage never
tells a caller that a tenant exists. Your own `IAccessPolicyEvaluator` is given no
tenant at any session point; it folds what it knows into one decision.

**Tenant entry** is evaluated inside `RequireTasselliTenantMfaAsync(tenantId)` and
at `POST /session-context`, with the tenant's rules and tenant roles. A `Deny`, and
a context the claims source admits but the product knows no tenant facts for,
answer 403 `Authentication.AccessDenied`. A `RequireMultiFactor` on a Primary
session answers 401 `Authentication.MfaLoginRequired` with no reason. The client
reads the reason from `access.reason` of `GET /state?tenantId=`.

### Action confirmation

Challenge issuance and `POST /action-confirmations/verify`
are `StepUp` points, with the tenant the action's `Resolve` admitted. At issuance
the access decision enters the fold of the action's assurance, so the challenge's
`assurance` member shows what verification will demand. A `Deny` answers 403
`Authentication.AccessDenied` and creates no challenge, so no challenge window is
spent. Verification evaluates again on its own request, before it compares the
phrase or redeems a proof: a `Deny` spends no attempt and redeems no proof, and a
stricter outcome than the stored one is enforced. The ticket check and
`ConsumeTasselliActionTicketAsync` do not evaluate again. A ticket is bound to the
session and lives at most `TicketLifetime`, and refresh re-evaluation still ends
the session. A `Deny` zone therefore refuses the next challenge and verification,
and never refuses a ticket already minted. If the action has no assurance
requirement of its own, a factor rule's requirement applies (MultiFactor, with the
rule's age).

### Impersonation start

`POST /impersonation/{profile}` is a `StepUp` point
evaluated twice. The route's assurance wrapper evaluates the staff member alone.
The handler then evaluates again with the target before the session is created: the
subject is the target with its roles, the actor the staff with theirs, and a host
rule matches once against each role set with the strictest outcome applying. No
tenant applies at the handler's pass, so tenant rules do not match there; the
wrapper's staff-only pass, like any assurance check of the session, uses the
selected context under `AllowTenantZones`. `Deny` answers 403
`Authentication.AccessDenied`. A factor outcome the staff authentication (the
redeemed proof, else a stronger elevation, else the login) does not meet answers
401 `Authentication.StepUpRequired`. A factor rule that matches only for the
target is unknown to the wrapper's pass, so the wrapper can redeem the staff's
proof and the handler still answer 401: that proof is spent, and a retry with a
fresh proof that meets the rule starts the impersonation. The access check comes
before the decoy check.
The staff member's own address is evaluated at start, at refresh and at every
assurance check of an `AllowImpersonation()` endpoint.

### Personal access tokens

API credentials are excluded from evaluation:
`CredentialNetworkPolicy` stays their network control. One check joins the two in
`CredentialService.IssueAsync`, for a token whose owner is a user. A host rule
covers the owner when its outcome is `Deny`, its points include `Login`,
`Refresh` or `StepUp`, its zone condition is `OutsideAll` or `OutsideZone`, and
its `SubjectRoles` are empty or intersect the owner's roles. Rules that deny
inside a zone do not count. For a covered owner, `CredentialNetworkMode.Unrestricted`
is refused, and so is an `AllowList` that holds any network outside the host zones
the covering rules admit (`0.0.0.0/0` and `::/0` included). Both throw
`Credentials.InvalidNetworkPolicy`, so your product asks for an `AllowList` inside
the office networks. An owner whose authority is not
`InteractiveSessionOptions.Authority`, whose `SubjectId` is not a GUID, or whose
principal facts are null is refused the same way, but only while a host rule could
cover some owner. Workload owners are never checked. Tokens issued before the
rule existed keep working until they expire or are revoked. Tokens are never
checked against blocks or country conditions, at issuance or at use. Coverage
reads host rules only: tenant zones and rules never constrain a personal access
token.

MCP requests are authorized by the host's authentication and policy, so access
rules never run on them (see [MCP](doc:mcp)). A host that admits Tasselli API
credentials there gets their network policy and the refusal above. A host that
admits other tokens applies its own network control.

## Administer the policy over HTTP

`MapTasselliAccess(prefix = "/auth/identity")` maps the admin routes. It needs
`AddTasselliIdentity`, `AddTasselliAccess` and an `IAccessPolicyStore`, and throws
at mapping without `AuthorizeHostAdmin` and, with `AllowTenantZones`, without
`AuthorizeTenantAdmin`. Tasselli does not decide who administers a tenant or the
host, so it calls your predicates:

```csharp
access.AuthorizeTenantAdmin = (http, tenantId, ct) =>
    tenants.IsAdminAsync(http.User, tenantId, ct);
access.AuthorizeHostAdmin = (http, ct) =>
    ValueTask.FromResult(http.User.IsInRole("security-admin"));
```

Every route needs a session, MultiFactor authentication no older than 5 minutes
and is refused in impersonation with 409 `Impersonation.ActorRefused` and
`ImpersonationActions.AccessAdministration` (`tasselli.access-administration`).
Responses are a `ResultEnvelope` with `Cache-Control: no-store` under the identity
CORS policy, which now allows `PUT`.

| Route | Body | Needs |
| --- | --- | --- |
| `GET /access/zones?tenantId=` | | `AuthorizeTenantAdmin` |
| `PUT /access/zones/{id}?tenantId=` | `{ displayName, networks, kind }`, `kind` is `zone` (default) or `deny` | `AuthorizeTenantAdmin`; unmapped with an `IAccessZoneSource` |
| `DELETE /access/zones/{id}?tenantId=` | | as above; refused while a rule references the zone |
| `GET /access/rules?tenantId=` | The tenant's rules; reserved rows never appear | `AuthorizeTenantAdmin` |
| `GET`, `PUT`, `DELETE /access/rules/{id}?tenantId=` | `{ points, outcome, zone, zoneId, subjectRoles, tenantRoles, methods, stepUpMaximumAgeSeconds }` | `AuthorizeTenantAdmin` |
| `GET`, `PUT /access/countries?tenantId=` | `{ denyCountries, allowOnlyCountries }` | `AuthorizeTenantAdmin` |
| `GET /access/blocks`, `PUT`, `DELETE /access/blocks/{id}` | `{ networks, reason, expiresAt }` or `{ networks, reason, permanent: true }` | `AuthorizeHostAdmin` |
| `POST /access/zones/test` (with or without `?tenantId=`) | `{ address }` | `AuthorizeTenantAdmin` with a tenant, `AuthorizeHostAdmin` without |

The tenant routes are mapped only with `AllowTenantZones`. The zone test route is
mapped only when an `IAuthenticationAttemptLimiter` is registered.

- **Tenant admin check.** A tenant route calls `AuthorizeTenantAdmin` before it
  reads or writes anything. A refused caller and an unknown tenant answer the same
  403 `Authentication.AccessDenied`. A missing, empty, repeated or malformed
  `tenantId` answers 400 `Authentication.InvalidInput` before any policy is read.
- **The host admin escape hatch.** On the tenant routes, a caller whom
  `AuthorizeHostAdmin` also admits is held to the host's access rules alone, so a
  tenant rule can never lock the host out of the routes that remove it. The host
  routes (the block routes and the zone test without `tenantId`) hold a host
  administrator to the host rules alone too, so a tenant rule of the selected
  context never applies there. A caller
  who is a tenant administrator only stays bound by the tenant's `TenantEntry` and
  `StepUp` rules. A tenant that adds a `Deny` rule for every point locks its own
  administrators out, and the host can remove it.
- **Validation.** Input errors answer 400 `Authentication.InvalidNetworkZone` or
  `Authentication.InvalidAccessRule`, never 500. Rule and zone ids are lowercase
  `[a-z0-9-]`. A rule names zones as `t:{tenantId}:{id}` for the tenant's own and
  as a bare id for a `TenantReferable` host zone. Points, outcomes, zone
  conditions and methods are names (`"stepUp"`, `"requireMultiFactor"`) in ASCII
  letters only.
- **Writes.** Each write takes a claim row, validates the whole stored result,
  writes the rows and the audit event in one transaction, and records the signed-in
  subject as the author. A store that cannot be read answers 503
  `Authentication.AccessPolicyUnavailable`. Another node follows within its 30
  second refresh.
- **The zone test route** reports which zones and rules match an address, never the
  address itself, from the policy as stored now. With a tenant it reports that
  tenant's zones and rules and the `TenantReferable` host zones by id. Without one
  it reports host zones, host rules and the matching block. It allows
  `ZoneTestLimit` per signed-in subject (30 a minute by default, one budget for
  every `tenantId`) and answers 429 `Authentication.AttemptsExceeded` above it. An
  invalid address spends an attempt too, so the route cannot sweep the address
  space.

Host zones, host rules, standing blocks and host country lists are options only
and are not editable over HTTP. Runtime blocks are the one host-scoped write.

## Read the zone from a client

When access is registered, `GET /state` gains an `access` member, set by the
identity route from the request's address and omitted otherwise:

```json
"access": {
  "zone": { "id": "main-office", "displayName": "Main office" },
  "reason": null
}
```

`zone` is null outside every host zone, for an unknown address, and when the gate
cannot be trusted for the request; `/state` never answers 503 for this and is not
counted or audited as a decision. No network is ever on the wire. `reason` is null
unless you read `GET /state?tenantId=` and the policy refuses this session's entry
to that tenant: then it is `outsideZone`, `unknownAddress`, `rule` or `country`.
Blocks are host-only and never apply at tenant entry. That is the only place a
reason reaches a client: every refusal answer, before or after a session exists,
carries its code and no reason. No zone name appears before the session exists, so
an unauthenticated caller learns nothing about which rule matched its address.
See [read the authentication state](doc:identity-http#read-the-authentication-state).

## Audit

Access events are `authentication_audit` rows with a detail row in
`authentication_audit_access`: the event kind, access point, outcome, reason, rule,
zone, tenant and block ids, a country, the hour bounds and counts of an hourly
refusal row, and the canonical JSON of a change. It enters the event's chain hash
under its own tag, only when it exists, so hashes and exports sealed before 0.34.0
do not change (see [the audit trail](doc:audit-trail)).

| Code | Written when |
| --- | --- |
| `Authentication.AccessEvaluated` | A login, refresh, step-up or tenant-entry decision that is not `Allow`; and the hourly refusal rows |
| `Authentication.NetworkZoneChanged`, `Authentication.AccessRuleChanged` | A zone, rule or country list is written; the actor, the tenant or host, the old and new values in full |
| `Authentication.SourceBlockAdded`, `Authentication.SourceBlockRemoved` | A runtime block is written or removed; author, reason, networks and expiry |
| `Authentication.StandingBlocksSnapshot` | At start and every 24 hours; count, build time in milliseconds and list hash |

A plain `Allow` is never audited, and metrics count every decision.

**Throttled rows.** A decision that is not `Allow` and refuses nothing (at refresh a
host or tenant factor the session meets, or a host factor a restricted setup session
is left to meet; at a step-up check or a tenant entry a factor the session's own
login meets, with no proof in play) is written at most once per access point,
session, tenant and outcome per clock hour. The throttle lives in memory on each
node, so such a row never hides a refusal. Refusals, revocations, cleared contexts
and a factor outcome met only with a proof are always written. A row that cannot be
written for a decision that lets the request go on answers 503 before anything is
redeemed, minted or stored. A refusal is still answered as the refusal.

**Refused-hour rows.** A block or a host country denial on a route without a session
has no subject. Each node counts them in memory per block or country and hour, and
its hosted service writes one `AccessEvaluated` row per block or country when the
hour closes, and flushes the open hour when the host stops (the flush instant is the
hour end). The row is never updated, as the hash chain requires. It has a null
account key and actor key, no access-context row, and hashes only the block id or
the country, the hour bounds, the hit count and an overflow count. Source partitions
go in the side table `authentication_audit_access_sources`, outside the hash:

- They are written only when `AccessContextOptions.CaptureIpAddress` is on (off by
  default), protected with the access context's data protector, and deleted after
  the shorter of 30 days and `AccessContextOptions.Retention`.
- The row keeps the 10 partitions with the most hits. A key counts at most 1,000
  partitions per hour and a node at most 100,000, and hits from further partitions
  only raise the overflow count.
- A standing hit reports the block id `standing`.
- A node that stops without `StopAsync` loses its open hour from the audit. The
  metrics still have it. A row whose write fails is tried again at the next minute;
  after three failed flushes it is dropped and counted.

See [the audit trail](doc:audit-trail) for the grants SQL of the four tables.

## Signals and metrics

Tasselli writes these detection signals through `ISecuritySignalWriter`. The
`tasselli.` prefix is reserved, so a product cannot forge them. The dispatcher
deduplicates by rule, placement key and hour, so a block or a country gives one
alert per hour, and the alert's update count counts signals, not hits.

| Rule | Severity | Raised when |
| --- | --- | --- |
| `tasselli.access.deny` | Medium | A policy `Deny` followed a valid factor |
| `tasselli.access.zone.widened` | High | A zone change adds more than one IPv4 `/24` or one IPv6 `/48`, or uses `AllowWideZones` |
| `tasselli.access.address.unknown` | High | More than 5% of requests had no address over 10 minutes (under `BffAuthenticated` only requests whose peer is in `BffPeers` count, at least 20 requests) |
| `tasselli.access.address.dominant` | High | One address outside every host zone and `BffPeers` carries more than half of the distinct subjects over 10 minutes, with at least 20 subjects: a proxy collapsing every client into its own address |
| `tasselli.access.block.hit` | Low | The first hit of a block in an hour; `PlacementKey` `b:{id}`, no source partition |
| `tasselli.access.block.standing` | Low | Daily: count and hash of the standing list |
| `tasselli.access.block.permanent` | Low | Weekly: the ids of permanent runtime blocks, for review |
| `tasselli.access.country.denied` | Low | The first denial of a country and level in an hour; `PlacementKey` `country:{code or unknown or unresolved}:{host or tenant id}` |
| `tasselli.access.gate.late` | Medium | The gate ran after routing, authentication or a started response, or met `X-Original-For`; once per process |
| `tasselli.access.gate.missing` | High | An evaluation point saw no gate; once per process |
| `tasselli.access.zone.dangling` | High | A tenant rule references a zone that no longer resolves; once per tenant and hour |

An office NAT inside a host zone, and the BFF peers, never count toward
`address.dominant`. The 10-minute windows of the two address rules live in memory
on each node, and a signal's `Detail` carries no network list and no secret.

The `Tasselli.Authentication` meter adds:

| Instrument | Tags | Counts |
| --- | --- | --- |
| `tasselli.access.decisions` | `point`, `outcome`, `reason` | Every decision a point asks for. `point` is `login`, `refresh`, `tenant_entry`, `step_up` or `anonymous`; `outcome` is `allow`, `require_multi_factor`, `require_fresh_step_up`, `deny` or `unavailable`; `reason` is `none`, `outside_zone`, `unknown_address`, `rule`, `block` or `country` |
| `tasselli.access.unknown_address` | `bff_peer` | Requests the gate left without an address |
| `tasselli.access.zone_store.errors` | none | Failed reads of the zone store or the zone source |
| `tasselli.access.block.hits` | `block` | Decisions a block refused; `standing` for every standing block |
| `tasselli.access.country.denials` | `country` | Country denials, by code, `unknown` or `unresolved` |
| `tasselli.access.country.unknown` | `result` (`unknown` or `unresolved`) | Country decisions with no known country, so a failing resolver is visible |
| `tasselli.access.audit.errors` | `operation` | Failed access audit writes: `refused_hours`, `sources`, `standing_snapshot`, `references`, `purge`, `prune`, `permanent` for the hosted work, and `access_evaluated` for the refresh and elevate points |
| `tasselli.access.refusals.dropped` | `reason` | Hourly refusal counts that were not kept: `keys` (the node's key bound), `pending` (closed rows kept for a retry beyond their bound) and `attempts` (a row that failed three flushes) |

No tag carries a subject, an address, a network or rule text. Alert on a rising
`tasselli.access.audit.errors` or `tasselli.access.refusals.dropped`: a refusal
that cannot be audited is the gap an attacker would use. See also
[signals and metrics of action confirmation](doc:action-confirmation#signals-and-metrics)
and [detection](doc:intrusion-detection).

## Start checks

`AddTasselliAccess` validates at start and fails, naming the problem, when:

- `AddressSource` is `Undeclared`.
- `BffAuthenticated` has no `BffPeers`, or its BFF options do not enable
  forwarding or are not valid.
- `SocketPeer` meets BFF forwarding options.
- `ASPNETCORE_FORWARDEDHEADERS_ENABLED` is on.
- `InfrastructureNetworks` or `BffPeers` holds a network wider than IPv4 `/8` or
  IPv6 `/32`.
- The policy is invalid: zones, rules, standing blocks or country lists.
- No `IAccessPolicyStore` is registered.
- A country list has no `ICountryResolver`.
- `AllowTenantZones` has no `IAccessTenantSnapshots`.
- A filter marked `IRequestCorrelationStartupFilter` is registered after
  `AddTasselliAccess`, so correlation would run inside the gate. Register
  correlation first, or place the gate yourself.
- The registered `CredentialService` holds no access coverage, for example because
  `AddTasselliAccess` ran before `AddTasselliCredentials`.
- The registered store writes the access audit through a context that does not map
  `AuthenticationAuditAccessConfiguration`.
- A host rule at the `Login` point names `SubjectRoles` without
  `AddTasselliIdentity`.

`AddTasselliAccessStore<TContext>` fails when `TContext` does not map the tables
above, when the access chain contexts miss the detail mapping, when IP capture is
on and the source table is not mapped, and without `AddTasselliAccess`.
`MapTasselliAccess` throws without `AddTasselliIdentity`, `AddTasselliAccess`, an
`IAccessPolicyStore`, `AuthorizeHostAdmin` or, with `AllowTenantZones`,
`AuthorizeTenantAdmin`. Two tenant delegates on one endpoint, or a tenant
delegate without `AddTasselliIdentity`, fail the endpoint build.

Some conditions are logged at run time instead of failing start:

- A runtime block that overlaps a host zone, a BFF peer or an infrastructure
  network is logged as an error once per block id when the refresh reads it, and
  the whole runtime list is refused. The previous list stays, and after 5 minutes
  routes without a session answer 503. Delete the block or change its networks.
- A tenant rule that names a host zone that is gone or not `TenantReferable` is
  logged as a warning, and that tenant answers 503.
- A store registered without the hosted store of `AddTasselliAccessStore` logs a
  warning: no hourly rows, standing snapshots or purges are written.

## Persistence and erasure

| Table | Holds |
| --- | --- |
| `authentication_network_zones` | Tenant zones (kind `zone`), tenant deny zones (`deny`) and runtime blocks (`block`, empty tenant id, bare block id, reason, author key, expiry, permanent flag), with a version and the update time in UTC ticks |
| `authentication_access_rules` | Tenant rules, and reserved rows whose id contains `:`, which a rule id cannot: the country lists (`:countries`), the last audited zone source hash (`:source-hash`) and the write claims (`:lock`, `:blocks`). Reserved rows are not rules: `GET /access/rules` never lists them and they do not count toward the 32-rule limit |
| `authentication_audit_access` | One detail row per access audit event, keyed by the audit row id |
| `authentication_audit_access_sources` | The source partitions of hourly refusal rows: audit row id, protected payload, expiry. Outside the hash |

Host zones, host rules, standing blocks and host country lists are not persisted.
Tasselli ships no migration, so generate yours after you map the four tables.
Existing tables do not change. To upgrade, map the tables, generate the migration
and deploy it with the new code. Until the tables exist, the runtime block read
fails and, after 5 minutes, routes without a session answer 503.

Subject erasure deletes the zone test limit rows (`access.zone-test.subject`),
sets the author key of a runtime block to null when its author is the erased
subject, and keeps audit and detail rows, as it does for every audit table. See
[subject erasure](doc:subject-erasure#what-happens-to-each-table).

## Operate it

- **The hosted work.** `AddTasselliAccess` registers two hosted services. One loads
  the runtime blocks at start and every 30 seconds, and keeps the previous list
  when a read fails. The other, on a one-minute tick, writes the hourly refusal
  rows, the daily standing snapshot and the weekly permanent list, purges runtime
  blocks 30 days after expiry, prunes expired side rows and raises the address,
  block and country signals. Each waits for one database call at start: the first
  block read and the standing snapshot write, and a failed read or write never
  fails start. Everything else waits for the first tick. A database that hangs
  therefore delays start by those two calls and nothing else, up to your command
  timeout and the host startup timeout.
- **A first block load that never succeeds** turns the block lookup unavailable 5
  minutes after start, so routes without a session answer 503 rather than run
  without blocks.
- **The widening allowance is per write.** `tasselli.access.zone.widened` compares a
  change with the zone's previous networks and tolerates up to one IPv4 `/24` or one
  IPv6 `/48` of added space. An administrator who grows a zone by one `/24` at a
  time raises nothing. Review the `NetworkZoneChanged` rows, which hold old and new
  values in full.
- **Removing a deny zone raises no signal,** and neither does a change to a deny
  zone, because it only adds friction. The audit has the change.
- **A recovery-code session cannot replace a lost factor from outside** under a
  factor rule. Factor removal and recovery-code regeneration meet the floor, which
  asks MultiFactor, and a session started with a recovery code has Recovery
  assurance. A person who lost every factor signs in with a recovery code from
  inside a zone, or gets a staff reset. A subject with no factor can still enroll a
  first factor from anywhere.
- **Accept-only routes are step-up points.** The factor enrollment, factor removal
  and recovery code routes declare `AcceptTasselliStepUp` alone, so they are
  `StepUp` points too. In an impersonation session a staff `Deny` answers 403
  before the 409 `Impersonation.ActorRefused`.
- **Several nodes.** Block counters, the access audit throttle and the address
  windows are per node. A multi-node host writes one refused-hour row per node and
  hour, and zone and block changes take up to 30 seconds to reach other nodes.
- **A tenant that locks itself out.** The host administrator removes the rule
  through the same route, held to the host rules alone.
- **Drop volume at the edge.** The gate's block check is a last line. Prefer your
  WAF or CDN for large lists.

## Limits and residual risks

- An IP address is not an identity. A zone is an administrator assertion, and a
  shared NAT or VPN egress inside a zone admits everyone behind it. Width limits
  reduce this and do not remove it.
- There is no per-request address check. A session whose login presented a live
  factor keeps working outside the zone until it expires or is revoked, unless a
  `Deny` rule covers `Refresh`.
- Native clients that reach the API through a load balancer without a BFF are
  outside every zone.
- A gate that you place by hand is checked on the first request, not at start.
- Routes without a session depend on the block store: after 5 minutes without it
  they answer 503.
- Standing blocks change only by deploy.
- A ticket that action confirmation minted is not checked against the zone when
  used, within its `TicketLifetime`.
- The session `/login` judges the proof after the session store started the
  session, and revokes it on a refusal before any login hook runs, so a refused
  login may already have evicted the subject's oldest session at
  `MaximumSessions`.
- Blocks are not checked at the `StepUp` and `TenantEntry` points: a session that
  exists when a block is added keeps working on protected endpoints until its next
  refresh or until its access token expires.
- A zone `Deny` for a subject without a factor answers like a wrong password, so a
  user with the right password who is refused for the network sees a wrong-password
  message and may reset a password that was correct.
- Where an endpoint passes no tenant, a tenant's `StepUp` rules follow the selected
  session context, which the user controls.
- Counters for blocked requests and the address signals are per node.
- Country conditions are a filter: a VPN or proxy defeats them.
- Relaxations, a remembered second factor and a longer step-up inside a zone, are
  not part of 0.34.0.

## Integration checks

1. `AddressSource` is declared, and `BffPeers` lists your BFF's socket peers.
2. `ASPNETCORE_FORWARDEDHEADERS_ENABLED` is off, and the BFF strips a client
   `X-Original-For`.
3. A request from outside every zone matches `OutsideAll`: send one with no BFF
   proof and confirm the rule applies.
4. A runtime block written over HTTP refuses the next request from that address on
   the node that took the write, and the other nodes within 30 seconds.
5. A blocked request to `/login/browser/password` answers the same body and about
   the same time as a wrong password.
6. `POST /access/zones/test` reports the zone you expect for an address inside it.
7. `tasselli.access.decisions` counts a decision for every point you rely on, and
   `tasselli.access.audit.errors` stays at zero.
8. The access chain, if you run one, verifies after the first `AccessEvaluated` row.
