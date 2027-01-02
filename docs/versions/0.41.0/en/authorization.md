# Authorize capabilities without imposing a product identity model

Status: supplied. Consumers bind current product authorization explicitly;
publication does not grant permissions or change a deployed product.

## Ownership

`Tasselli.Kernel.Security.Authorization` supplies immutable capability
definitions, an exact-match catalog, actor/resource contracts, a current
authorization port and a checker. This layer has no ASP.NET, DI, EF or identity
provider reference. Use it from HTTP hosts, workers or application services.

`Tasselli.Kernel.AspNetCore` adds policies and endpoint requirements.
`Tasselli.Observability.AspNetCore` contributes the first protected feature:
response diagnostic timing. No additional production dependency is needed;
Observability's HTTP adapter now references Kernel.AspNetCore.

Tasselli owns `tasselli.diagnostics.read`. The catalog describes the
operation; it grants nobody access. Products own roles, persisted assignments,
tenant/company membership, licensing, delegation, audit and any operator UI/CLI.
There is no universal Admin/Owner role, wildcard grant or assignment writer.
Session/credential management capabilities are not invented here: their exact
resource and ownership semantics need a separate design.

Identifiers are stable, lowercase dotted segments with lowercase letters,
digits and hyphens, with a letter first in each segment. Matching is ordinal.
Definitions include an explicit owner and description. The immutable registry
rejects duplicate IDs, including conflicting owners. The trusted host approves
definitions; an owner label is not publisher verification or a security proof.

## Product adapters

Register one approved catalog per host:

```csharp
services.AddTasselliAuthorization(
    new PermissionDefinition(
        "acme.helpdesk.ticket.read",
        "acme.helpdesk",
        "Read an admitted ticket."));
services.AddScoped<IPermissionRequestBinder, ProductPermissionBinder>();
services.AddScoped<IPermissionAuthorizer, ProductPermissionAuthorizer>();
```

Implement both adapters against current, trusted product state:

- `IPermissionRequestBinder.BindAsync` receives the authenticated principal and
  ASP.NET resource (`HttpContext` for HTTP policies). Resolve authority, stable
  subject ID, human/workload kind and resource scope on the server. Reject
  revoked users/sessions, ambiguous identities, inadmissible recovery/setup
  sessions and mismatched authorities. Return null to deny. Never bind an actor
  from an arbitrary owner ID, query parameter or unverified forwarding header.
- `IPermissionAuthorizer.IsGrantedAsync` receives the exact catalog definition,
  actor and optional resource. Read current grants and enforce resource
  ownership, tenancy, license and product constraints. Never treat token roles,
  OAuth scopes or the fact that a definition exists as an implicit grant.

There is no permission decision cache. Scoped adapters are resolved for each
request; the same session observes revocation on its next authorization check.
Missing adapters, unknown IDs, wildcards, invalid bindings and explicit denial
deny. Cancellation propagates. A failing authorization store cannot become an
allow decision; normal product exception handling applies. The checker does not
turn a failed store into an anonymous identity or cache a last-known allow.

For endpoints, keep authentication/authorization middleware and compose other
requirements normally:

```csharp
app.UseAuthentication();
app.UseAuthorization();
app.MapGet("/tickets/{id}", ReadTicket)
    .RequireTasselliPermission("acme.helpdesk.ticket.read")
    .RequireAuthorization("RecentMfa");
```

A permission does not establish MFA assurance, recent authentication or resource
ownership. The additional policy and product checks still have to succeed.
Consumers may enforce assurance in their adapters, in independent ASP.NET
requirements or with
[`RequireTasselliAssurance`](/tasselli-dotnet/0.41.0/en/authorization#combine-permission-and-assurance).
Machine scope ceilings are additional restrictions, not aliases for user
grants. Explicit scheme selection remains the host's responsibility.

Workers can construct `PermissionCatalog` and `PermissionChecker` directly and
pass a server-verified `PermissionActor`, exact ID and `PermissionResource`.
The checker validates bounded keys but cannot establish their provenance.
Resource `Kind`, `Id` and optional `Scope` are opaque product keys, not a
tenant model. A product must not silently ignore resource scope or actor kind.

## Several modules, one host

A host registers
exactly one IPermissionAuthorizer. Pick one of two shapes.

**One grants-as-data authorizer (recommended).** Each module declares its
permission IDs with Owner set to the module, for example
`new PermissionDefinition("acme.sales.order.read", "acme.sales", "Read an
order.")`. A single product authorizer reads current grants for exact IDs
from the product store. This covers most products: roles, assignments and
tenancy stay in one place, and modules add only definitions.

**An owner-keyed router, for modules with their own logic.** Register one
authorizer per owner:

```csharp
services.AddTasselliAuthorization(SalesPermissions.All);
services.AddScoped<IPermissionRequestBinder, ProductPermissionBinder>();
services.AddTasselliPermissionOwner<SalesAuthorizer>("acme.sales");
services.AddTasselliPermissionOwner<PayrollAuthorizer>("acme.payroll");
// Optional and explicit: owners without a dedicated authorizer.
services.AddTasselliPermissionFallback<ProductGrantAuthorizer>();
```

PermissionOwnerRouter matches PermissionDefinition.Owner exactly and ordinally;
`acme.sales.reports` does not reach the `acme.sales` authorizer. Each module
authorizer only ever receives requests for its own owner, and its answer is
final: the fallback is not consulted when the dedicated authorizer denies.
Without a dedicated authorizer or a fallback the request is denied. The
`tasselli` owner (tasselli.diagnostics.read) also needs its own authorizer
or the fallback. Registering an owner twice, a second fallback, or a plain
IPermissionAuthorizer next to the router fails at startup. There is no chain
in which any authorizer's yes is enough, because a permissive module could
then grant another module's permissions. The router is a plain
IPermissionAuthorizer in Tasselli.Kernel, so workers can construct it
directly.

**Grades are separate IDs.** Tasselli has no levels concept. Model read and
edit as distinct IDs, such as `acme.sales.order.read` and
`acme.sales.order.edit`, and let the authorizer decide that an edit grant also
satisfies read. A hidden section is simply the absence of any grant.

## Combine permission and assurance

A permission does not establish MFA or a recent
authentication. Declare both on the endpoint, in one chain:

```csharp
app.MapPost("/payouts/{id}/approve", ApprovePayout)
    .RequireTasselliPermission("acme.billing.payout.approve")
    .RequireTasselliAssurance(
        AuthenticationAssurance.MultiFactor,
        TimeSpan.FromMinutes(10),
        allowElevation: true)
    .WithTasselliDenials();

app.MapPost("/account/factors/setup", BeginSetup)
    .AllowRestrictedSession(SessionRestrictionKind.SetupRequired)
    .AcceptTasselliStepUp();
```

- `RequireTasselliAssurance(level, maximumAge, allowElevation)` requires a
  TasselliSession whose own authentication, or a step-up proof sent in the
  `X-Tasselli-Step-Up` header, meets `level` within `maximumAge` and the
  host's step-up policy. The endpoint can only tighten the policy: both levels
  must be met and the shorter age wins. `allowElevation: true` also accepts the
  session's [elevation window](/tasselli-dotnet/0.41.0/en/strong-authentication#session-elevation).
  Level is Primary, MultiFactor or PhishingResistant and the age 10 seconds to
  1 day; another value throws `ArgumentOutOfRangeException` when the route is
  mapped.
- `RequireTasselliAssurance(level, maximumAge, allowElevation, tenant)`
  also takes a `Func<HttpContext, string?>` that reads the tenant id exactly as the
  handler does, so the wrapper evaluates that tenant's access rules before it
  redeems a proof. With `AddTasselliAccess`, the access decision joins the fold
  (the strictest level, the shortest age), and a `Deny` answers 403 before any
  proof is redeemed. See [conditional access](/tasselli-dotnet/0.41.0/en/conditional-access#step-up-and-tenant-entry).
- `AcceptTasselliStepUp()` redeems a proof sent in the header without
  requiring one, so downstream `StrongAuthenticationService` calls, such as
  factor enrollment, see its assurance.
- `AllowRestrictedSession(kinds)` admits restricted sessions of the listed
  kinds, or of every kind when none is listed. A kind can be `PasswordChangeRequired`, produced by
  `RequireChangeAtLogin`; an endpoint that lists no kinds admits it too, and a
  product endpoint that does not opt in answers 403
  `Authentication.SessionRestricted`.
- `AllowImpersonation()` lets the endpoint's assurance gate run inside a
  [staff impersonation session](/tasselli-dotnet/0.41.0/en/strong-authentication#impersonate-a-user-as-staff).
  Without it, every assurance gate on the endpoint answers 409
  `Impersonation.ActorRefused` (action `tasselli.step-up`) in that session,
  because the staff member's fresh MultiFactor authentication would otherwise
  satisfy a step-up gate such as a payout change as the target. This covers the
  wrapper and a handler that calls `RequireCurrentAssuranceAsync` itself. The
  gate then compares the staff member's copied authentication, and still
  accepts no step-up proof. Endpoints with no assurance requirement stay your
  decision: read `SessionIdentity.Session.Actor`, which is null outside
  impersonation.
- Several assurance entries on one endpoint, for example on a group and on the
  endpoint, fold into one requirement: the strictest level, the shortest age,
  and elevation only when every entry allows it. The proof is still redeemed
  once.
- Schemes do not fold into a stricter one: an endpoint with `RequireApiScope` or a
  credential policy, inside a group with the policy of the session, opens with the API
  key alone. Keep the two kinds of caller in
  [separate groups](/tasselli-dotnet/0.41.0/en/identity-http#a-complete-host-with-password-sign-in).

The step-up header is `TasselliAssuranceOptions.StepUpHeader`. It is the only name: a
request that carries only `X-Identity-Step-Up` counts as carrying no proof, so an
endpoint with a requirement answers 401 `Authentication.StepUpRequired` and an
accept-only endpoint runs without the overlay.

An authentication too old for the requirement answers 401
`Authentication.StepUpRequired` when the account holds a TOTP or a passkey a
step-up can use, and `Authentication.ReauthenticationRequired` when only a
password or provider reauthentication, or a new login, can resolve it (see [which proof resolves which code](/tasselli-dotnet/0.41.0/en/identity-http#send-a-step-up-proof-with-a-request)).

The proof is redeemed after the authorization middleware admitted the request,
so a permission denial or a restricted session never spends it. An
authentic proof below the requirement is spent and the request is answered as
one without a proof. Both
conventions need `AddTasselliAssurance`, which `AddTasselliIdentity`
calls; without it the request throws `InvalidOperationException`. The client
side, the header and the response codes are in
[the identity routes guide](/tasselli-dotnet/0.41.0/en/identity-http#send-a-step-up-proof-with-a-request).

An endpoint that declares `RequireTasselliActionConfirmation` is the exception:
the assurance wrapper stands aside and the action's filter enforces the folded
requirement of the policy, these entries and the host step-up policy, so the proof is
redeemed at the verification route and never from `X-Tasselli-Step-Up`. `AcceptTasselliStepUp`
on such an endpoint or its groups fails at start. See
[confirm a sensitive action](/tasselli-dotnet/0.41.0/en/action-confirmation).

Denials keep their current shape unless the endpoint opts in.
`WithTasselliDenials()` together with `AddTasselliAuthorizationResults()`
answers that endpoint's challenges and forbids with a `ResultEnvelope`:
`Authentication.InvalidSession` (401) or `Authentication.SessionRestricted`
(403) when the session scheme rejected the request, `Authentication.Unauthorized`
(401) otherwise, the error of a `TasselliAuthorizationFailureReason`, or
`Authorization.Forbidden` (403). An API key whose
[admission check is unavailable](/tasselli-dotnet/0.41.0/en/request-security#api-keys) answers 503 with
`Retry-After` instead of any of them. No `WWW-Authenticate` header is sent on those
endpoints. Every other endpoint, the `/auth/session/*` routes included, keeps
its body: the session routes still answer the flat `{ "code": ..., "traceId": ... }`
shape, and API-key and MCP endpoints keep their challenges. The assurance
wrapper writes its own denials as a `ResultEnvelope` on every endpoint, or with
`TasselliAssuranceOptions.WriteDenial` when the host sets it.

In an impersonation session the wrapper also answers 409 `Impersonation.ActorRefused`
as a `ResultEnvelope`, and the service-level check throws the same error, which
`UseTasselliExceptionHandler` answers as a 409 envelope.

Tenant MFA is not an endpoint requirement: Tasselli enforces it only where
the product calls `RequireTasselliTenantMfaAsync`, usually in tenant
admission. See [tenant MFA](/tasselli-dotnet/0.41.0/en/identity-http#enforce-tenant-mfa).

## Gate diagnostic timing

```csharp
services.AddTasselliAuthorization();
services.AddScoped<IPermissionRequestBinder, ProductPermissionBinder>();
services.AddScoped<IPermissionAuthorizer, ProductPermissionAuthorizer>();
services.AddTasselliHttpDiagnostics();
services.AddTasselliDiagnosticDisclosure(options =>
{
    options.Enabled = true;
    options.AllowedEnvironments = [Environments.Development];
});

// Place before authentication/authorization to measure their work.
app.UseTasselliRequestDiagnostics(options =>
    options.JsonHeaderName = "X-Product-Timing");
app.UseAuthentication();
app.UseAuthorization();
```

Import Kernel.AspNetCore, Kernel.Security.Authorization and
Observability.AspNetCore. Enable disclosure deliberately: defaults are disabled
with an empty environment allowlist. Environment names match exactly. Both an
allowed environment and current `tasselli.diagnostics.read` are required;
Development, a BFF connector, Owner or token scope alone is insufficient.
Configuration is snapshotted at host composition; live user grants remain
product-owned. Authentication must actually run on the measured route.

The public middleware selects this policy and disables the low-level
Development bypass, even if its customization callback attempts to replace
them. JSON/header customization remains available. Denial emits no timing,
trace ID or optional timing JSON and does not invoke the JSON payload factory.
Allowed timing responses have `Cache-Control: no-store`. Products must preserve
this at their BFF/proxy and avoid caching/replaying authorized timing headers.
Internal metrics continue regardless of response disclosure. Totals/phases use
one monotonic snapshot before asynchronous authorization checks.

A quiet policy predicate controls optional response
enrichment. It preserves the frozen environment gate, named policy requirements,
registered handlers/evaluator and current product binder/checker, but avoids
calling ASP.NET's denial-logging service on every ordinary response. Additional
assurance requirements on the named policy continue to apply; actual protected
endpoints retain the ordinary authorization service. Put product restrictions
in policy requirements/handlers or the live permission adapters, rather than
only in a replacement IAuthorizationService decorator.
The high-level middleware still prevents customization callbacks from bypassing
its gate. False yields no headers and no authorization-failure event; actual
endpoint denials retain normal authorization logging. Explicit caching and
validators suppress diagnostic disclosure without changing the cache policy;
see [observability](/tasselli-dotnet/0.41.0/en/observability).

The older `UseTasselliRequestDiagnosticsWithPolicy` remains a low-level compatibility
API for existing product-owned policies. Its default Development exposure is
**off**. Explicit `ExposeInDevelopment = true` discloses diagnostics in
Development without checking the `DisclosurePolicy`; it must not be used as the public permission gate. A custom `DisclosurePolicy`
must itself enforce the product's environment and authorization restrictions.
Default Development timings stay hidden until a host opts in.

Hiding diagnostic headers does not remove observable network response times or
prove password verification constant-time. Credential verification, enumeration
controls and rate limits remain independent authentication requirements.

## Existing permission binding

A host that already persists a diagnostics grant, such as
`example.diagnostics.read`, does not rename it in place or invalidate
sessions. Its adapter can explicitly map Tasselli's operation
`tasselli.diagnostics.read` to that existing product grant while preserving
the current environment, session assurance and identity checks. This is a
consumer binding, not a Tasselli legacy fallback. The host's deployment CLI,
catalog and audit remain product-owned; adoption is a separate increment.

## Acceptance

Tests exercise exact/duplicate/invalid catalogs, independent worker contracts,
current authorization without caching, invalid actors/resources, cancellation
and store failure. Real ASP.NET TestServer requests cover absent adapters,
anonymous/role/scope-only denial, third-party definitions, unknown operations,
environment gates, disabled defaults, same-session revocation and independent
assurance policies. Independent NuGet consumers compile the public contracts
and reject missing authorization. No database tables or migrations are added.

Historical acceptance of the initial authorization increment on 2026-11-16: **559 SDK-only tests plus all 14 real PostgreSQL
tests passed (573 distinct tests)**. Locked restore, unused imports, style,
analyzers, formatting/layout and Release build pass with zero warnings/errors.
All 30 local NuGet archives pass independent consumers and installed-tool checks;
the headless documentation export is validated. The release workflow separately
requires successful CI on the exact tagged source; downstream adoption remains
an explicit consumer operation.
