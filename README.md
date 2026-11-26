# Tasselli

Tasselli, a product by fabricators, is a shared, domain-agnostic .NET kernel published as
versioned NuGet packages. Extracted from a product backend and owned as an internal product so consumers upgrade
deliberately instead of chasing another product's source (ADR-003, in the `fabchat` repo).

Version **0.29.0** renames the product to Tasselli. Every package, namespace, type,
extension method, tool, wire name and telemetry name that carried `Fabricators` or
`Foundation` now carries `Tasselli`, with no period that accepts both. Stored format
labels and values keep their old bytes, so existing data, hash chains and links keep
working. Versions 0.28.0 and earlier shipped as `Fabricators.*` packages; see
[the changelog](CHANGELOG.md) for the full list of renamed names. It also
identifies every user by an immutable Guid (a breaking change), adds full subject
erasure, per-account limits on reset and email-link mail and the other items in
the [capability status](docs/feature-status.md), and needs a migration for the
new one-time intent subject index.

Version **0.28.0** adds, each opt-in, intrusion detection in three new packages
(`Tasselli.Detection`, `Tasselli.Detection.EntityFrameworkCore`,
`Tasselli.Detection.AspNetCore`) and the `tasselli-drill` tool: decoy accounts and
decoy API credentials that never get a session, honeypot routes, security
alerts with webhook and mail sinks, and a security drill for test environments.
A schema migration is needed only for the detection tables a host maps; see
[the intrusion detection guide](docs/content/intrusion-detection.md) and
[the security drill guide](docs/content/security-drill.md). Tasselli is now
licensed under the Mozilla Public License 2.0.

Version **0.27.0** adds, each opt-in, an operation audit trail with a hash
chain, signed checkpoints, offline verification and export, and an access
context for authentication events; see
[the audit trail guide](docs/content/audit-trail.md).

Version **0.26.0** adds, each opt-in, a runtime password and MFA policy from a
product provider, password, second factor, email-link and browser OIDC login
routes over a server-side login continuation, password change and reset routes,
known but blocked accounts, transient logins, a post-login hook, a security
event observer, signed session assertions for a stateless BFF, staff
impersonation and staff-issued password resets. It removes `LegacyStepUpHeader`
and needs a schema migration before deployment; see "Upgrade from 0.25.0" in
[the identity routes guide](docs/content/identity-http.md#upgrade-from-0250).

Version **0.25.0** adds opt-in password credentials (protected Argon2id
storage, enumeration-safe login verification, attempt limits, reauthentication,
import and a reset service), a Tasselli MFA policy with identity routes for
factors, step-up, passkey login and the authentication state, and endpoint
assurance with opt-in `ResultEnvelope` denials. A host that opts into nothing
keeps its schema and wire output; see "Upgrade to 0.25.0" in
[the changelog](CHANGELOG.md).

Version **0.24.0** adds session elevation after a fresh step-up, a durable mail
outbox with a dispatcher, a delivery log and opt-in redacted previews, mail
template layouts with text derived from HTML and combined template packages for
modular hosts. It needs a schema migration for mail and changes some behaviors:
the `/elevate` route is mapped on every host and session responses gain two
fields; see "Upgrade to 0.24.0" in [the changelog](CHANGELOG.md).

Version **0.23.0** adds `List-Unsubscribe` headers on outgoing mail, mail
templates shipped as JSON with a read-only store and a database sync,
configurable translation catalog bounds, a zoned calendar-day clock and a key
ring probe before clearing factor summaries. It needs no schema change but
changes three behaviors; see "Upgrade to 0.23.0" in [the changelog](CHANGELOG.md).

Version **0.22.1** adds a `TasselliExceptionLogging` policy (`Full`,
`Redacted` or `None`) to `UseTasselliExceptionHandler`, answers a client-error
404 instead of rethrowing it when the response body is buffered, and adds
`CountPendingFactorSummariesAsync` and `ClearFactorSummariesAsync` to finish and
check the factor summary backfill.

Version **0.22.0** adds restricted sessions, trusted factor resets with an audit
actor key, bulk factor summaries, owner-keyed permission routing, request
correlation, app-only Graph and Gmail system senders with inline images,
single-use emailed intents, durable action limits and localized mail templates.
It needs a schema migration and drops incoming trace context by default; see
"Upgrade to 0.22.0" in [the changelog](CHANGELOG.md).

Version **0.21.4** requires signed, well-formed ID tokens in web and runtime
OIDC flows, with `azp` equal to the client ID for several audiences. IdPs that
send unsigned or malformed tokens are now rejected.

Version **0.21.3** closes `MapTasselliRealtime` connections when the
authentication ticket expires and requires `azp` on native OIDC tokens when
`ValidAuthorizedParties` is configured. Both are behavior changes.

Version **0.21.2** exposes optional signed Microsoft `xms_edov` and Apple
`is_private_email` claims on validated OIDC identities. Existing constructors
and `EmailVerified` are unchanged.

Version **0.21.1** supports Microsoft multi-tenant login, explicitly allowlisted
public BFF origins per flow and reusable SSRF/endpoint-pinning HTTP clients.

Version **0.21.0** adds generic OIDC/OAuth code-flow drivers with startup and
tenant-runtime provider configuration, revision-bound intents and credentials,
approved OAuth profile adapters and authenticated BFF callbacks. Existing login,
session and native-provider defaults are unchanged. See the
[runtime provider guide](docs/content/runtime-external-login.md) and
[the changelog](CHANGELOG.md). These APIs are not in published 0.20.0.

Version **0.20.0** adds explicit per-provider OIDC scopes and optional signed
profile data for web and native completion; see [the changelog](CHANGELOG.md)
and [the scope/profile guide](docs/content/oidc-scopes-profile.md). These additions
are not included in 0.19.0. Existing default scopes remain `openid email`.

Version **0.18.0** adds [shared module persistence](docs/platform-integrations.md#shared-module-persistence)
and [presentation response controls](docs/content/presentation-localization.md#response-controls).
Both are explicit opt-ins; published presentation defaults and host pagination remain
unchanged. These APIs are not included in the published 0.17.0 packages.

The 0.18.0 [JSON timestamp fix](docs/content/runtime-defaults.md) also preserves
explicit DateTimeOffset response offsets, including values prepared for `x-timezone`.
Input still normalizes to UTC; UTC-only output is an explicit option and non-UTC
DateTime output remains invalid. Products with durable signed/fingerprinted JSON
should retain UTC-only output explicitly when adopting the new serializer defaults.

Version **0.17.0** adds configurable rendering budgets and exact MIME/provider
byte limits, with no automatic splitting. Queues, pacing, mailing lists, consent
and unsubscribe handling belong to the consumer. See the
[mail size policy](docs/connected-mail.md#rendering-and-message-size-policy).
These additions are not included in the published 0.16.0 packages.

Version **0.16.0** preserves cache policies during diagnostic disclosure and removes
expected-denial authorization log noise while retaining live permission checks.
It keeps EF/hosting failures, supplies safe SMTP cause diagnostics, supports
bounded large-digest rendering/composition and supports configurable locale/timezone
override semantics. See [capability status](docs/feature-status.md),
[observability](docs/content/observability.md) and
[presentation](docs/content/presentation-localization.md).

Version **0.15.0** adds shared [page/range/cursor pagination](docs/content/pagination.md)
and its optional HTTP query adapter, retaining the published `PagedResult<T>`.
These new APIs are not in published 0.14.0. The [action-confirmation assessment](docs/content/action-confirmation.md)
separates existing wire/authentication primitives from a proposed generic
confirmation protocol; that protocol is not implemented by this increment.
The same release adds dedicated same-identity OIDC reauthentication,
policy-admitted fresh TOTP/passkey step-up from existing sessions and explicit
UTC/invariant runtime defaults. See the [reauthentication contract](docs/content/action-confirmation.md)
and [runtime contract](docs/content/runtime-defaults.md). Consumer adoption remains
deliberate; runtime catalog storage and product action enforcement are not supplied.

Version **0.14.0** adds [public capability authorization](docs/content/authorization.md)
and permission/environment-gated diagnostic disclosure. Roles and assignments
remain product-owned. Version **0.13.0** does not include these APIs; consumer
upgrades remain explicit. Implicit Development timing is disabled starting in
0.14.0; use the public gate or an explicit existing product policy.

Version **0.13.0** adds shared secret protection, an EF-backed Data Protection key ring,
SMTP verification/runtime credential updates, and host compatibility controls for
templates, timing, OpenAPI and worker logging. See [secret protection](docs/secret-protection.md)
and [host compatibility](docs/host-compatibility.md). Existing encrypted-record
migrations remain product-owned; Tasselli has no legacy decryption fallback.

Version **0.12.0** integrates reviewed handler/endpoint/module composition,
stable dependency updates on the .NET/EF 10 line, default parsed-template and
metadata caches, and explicit per-connection SMTP certificate policies. See the
[dependency baseline](docs/dependency-baseline.md) and
[cache policies](docs/content/caching.md).

Version **0.11.0** separates new-session assurance from ongoing session admission,
so activating MFA can protect subsequent logins while preserving existing sessions.
Explicit degraded recovery sessions remain subject to product-sensitive-operation gates.

Version **0.10.0** adds personal API tokens, confidential machine client exchange,
short-lived access tokens, live admission and trusted per-request IPv4/IPv6 allowlists.
Products own authorized transactional persistence; see [API credentials](docs/api-credentials.md).

Version **0.9.0** adds
`Tasselli.Authentication.OpenIdConnect`, using the official ASP.NET Core OIDC
handler, mandatory durable intent/product-completion ports and Google, Apple and
explicit Microsoft directory profiles. See [external login](docs/oidc-login.md).
Consumers upgrade through explicit versions and product-owned admission adapters.

Version **0.8.0** adds `Tasselli.Mailing` and
`Tasselli.Mailing.MicrosoftGraph`, connection-bound SMTP/Graph sending and future
reader contracts. See [connected mail](docs/connected-mail.md) for required authority/
token sources, error semantics and compatibility. Consumers upgrade through explicit versions.
Since 0.22.0, `Tasselli.Mailing.Google` adds app-only Gmail API sending from one
Google Workspace mailbox; the [transactional mail guide](docs/content/transactional-mail.md)
covers it with the app-only Graph sender.

Version **0.7.1** separates routine factor
maintenance from session revocation, adds revocation of every other session and
opt-in encrypted login information. Published 0.7.0 retains its original behavior.
See the [session policy and metadata contract](docs/mobile-authentication.md).

Version **0.7.0** adds optional strong-authentication
and headless documentation packages, including a shared opaque-token session
lifecycle for browser/PWA and Capacitor. See [advanced authentication](docs/advanced-authentication.md)
and the [capability status register](docs/feature-status.md).

Version **0.6.0** adds optional adapters as separate packages, selected by
the trusted product host. Installing one does not configure a host deployment.

## Packages

| Package | Contains | Depends on |
|---------|----------|------------|
| `Tasselli.Kernel` | `Result`/`Error`, error polymorphism, domain events, permission catalog, pagination, machine-consumer identity/claims | nothing (no ASP.NET, DI, or EF) |
| `Tasselli.Kernel.AspNetCore` | Result-to-HTTP mapping, enforced antiforgery, authenticated BFF client IP, API-key authentication, scope authorization, rate-limit partitioning, approved-assembly `IEndpoint` mapping, dependency-ordered `IModule` composition, exception handler, presentation | `Tasselli.Kernel`, ASP.NET Core |
| `Tasselli.Application` | CQRS markers, repositories, batch-upsert and API-consumer contracts, provider-neutral ports for cache, sessions, strong authentication, OIDC, mail, templates, scheduling, secrets, realtime and localization | `Tasselli.Kernel` |
| `Tasselli.Infrastructure` | EF repositories/upserts, module model hook (`IModuleModel`), domain-event dispatch, API-key storage/cache/rotation, refresh sessions with SHA-256 token hashing, Argon2id password hashing, EF mail-template store, FusionCache | `Tasselli.Application`, `Tasselli.Caching.FusionCache`, EF Core, FusionCache, Argon2 |

Packages version together while `MAJOR` is `0`. Version lives in `Directory.Build.props`.

| Optional package | Responsibility |
| --- | --- |
| `Tasselli.Authentication` | Provider-neutral strong authentication, interactive sessions, API and machine credentials, one-time intents |
| `Tasselli.Authentication.AspNetCore` | Native passkeys, protected authentication state, session HTTP endpoints and credential bearer authentication |
| `Tasselli.Authentication.EntityFrameworkCore` | Transactional EF storage for authentication, sessions, one-time intents, audit and action limits |
| `Tasselli.Authentication.OpenIdConnect` | OIDC/OAuth code-flow bridges on the official handler, runtime provider configuration, Google/Apple/Microsoft profiles |
| `Tasselli.Security.DataProtection` | Purpose-bound secret protection and certificate-protected Data Protection registration |
| `Tasselli.Security.DataProtection.EntityFrameworkCore` | EF-backed Data Protection key ring in host-owned contexts and migrations |
| `Tasselli.Caching.FusionCache` | Existing cache port without an EF dependency; trusted scoped keys |
| `Tasselli.Observability` | Serilog JSON logs, trace correlation and optional OTLP; works in workers |
| `Tasselli.Observability.AspNetCore` | HTTP instrumentation and policy-controlled response timing |
| `Tasselli.Observability.EntityFrameworkCore` | Request-local command timing without collecting SQL/parameters |
| `Tasselli.OpenApi` | Swashbuckle generation and Scalar UI with production policy gates |
| `Tasselli.Realtime.SignalR` | Optional authenticated transport for product-owned notifications |
| `Tasselli.Scheduling.Cronos` | Explicit timezone/UTC next-occurrence calculation |
| `Tasselli.Mailing` | Connection-bound mail dispatch, connection verification and bounded MIME composition |
| `Tasselli.Mailing.MailKit` | Validated SMTP submission with required TLS by default |
| `Tasselli.Mailing.MicrosoftGraph` | Connection-authorized and app-only Microsoft Graph MIME sending |
| `Tasselli.Mailing.Google` | App-only Gmail API sending from one Google Workspace mailbox |
| `Tasselli.Templating.Scriban` | Bounded JSON-only template rendering and HTML input escaping |
| `Tasselli.Validation` | FluentValidation and explicit approved-assembly Scrutor registration |
| `Tasselli.Mcp.Contracts` | Provider-free capability, contribution and mandatory authority contracts |
| `Tasselli.Mcp` | Typed progressive discovery/dispatch over the official MCP SDK |
| `Tasselli.Mcp.AspNetCore` | Authenticated stateless Streamable HTTP transport |
| `Tasselli.DeveloperMcp` | Separate readonly documentation server, packaged as a stdio .NET tool |
| `Tasselli.Authoring` | Selected StyleCop rules and copied formatter templates |
| `Tasselli.Authoring.Tool` | Roslyn source-layout checker, packaged as a .NET tool |
| `Tasselli.Documentation` | Headless versioned documentation contracts and deterministic bundle compilation |
| `Tasselli.Documentation.Tool` | Documentation bundle and API metadata exporter, packaged as a .NET tool |

See [integration usage, boundaries and status](docs/platform-integrations.md).
Application ports remain free of provider types. Existing Infrastructure cache
callers retain their public facade; new cache-only consumers avoid EF entirely.

## Developer documentation

Read the published documentation at [fabricators docs](https://docs.fabricators.dev/).
Start with [your first API](https://docs.fabricators.dev/tasselli/guides/first-api/),
then choose the authentication, mail or persistence integration you need.
Canonical Markdown remains in this repository; the [overview](docs/content/overview.md)
and [content manifest](docs/documentation.json) define the published learning paths.
Their `doc:` links resolve in the generated bundle. The bundle contains authored
guides and metadata-derived API reference pages, with explicit missing-summary coverage.

`Tasselli.Documentation` defines the portable Markdown/JSON contract and
validation. `Tasselli.Documentation.Tool` exports versioned navigation, page
headings, search data, API signatures, source examples/hashes, authoring schema
and an agent index. No documentation UI or product frontend is included.

After a Release build, generate into a **new** destination:

```sh
dotnet run --project tools/Tasselli.Documentation.Tool -c Release --no-build -- . docs/documentation.json artifacts/documentation/0.29.0
```

See the [content/renderer contract](docs/content/documentation.md). The shared
portal uses docsp and Cloudflare Workers Static Assets. Its
[manual publication procedure](https://docs.fabricators.dev/)
imports the verified bundle, checks links and deploys with Wrangler. Publishing
documentation is part of release completion; retain the original release asset
when applying later editorial corrections. CI deployment remains a follow-up.
The shared runner verifies generated content, independent runnable tutorials,
an installed NuGet tool and deterministic exports.

The current source targets **.NET 10** and requires the SDK selected by `global.json`.
Consumers must target .NET 10 or later. The 0.4.0 source version is a breaking upgrade from
0.3.x: it also removes implicit trust in raw Cloudflare IP headers, including the retained
`ResolveClientKey(context, behindCloudflare)` overload. Configure authenticated BFF forwarding
before resolving IP partitions. The package version in source is not evidence of publication.

## Browser request security

Use the [request-security integration guide](docs/request-security.md) to wire antiforgery
enforcement and the BFF trust boundary into a product host. Installing the package alone does
not change a consumer's middleware pipeline or its SvelteKit BFF.

- JSON writes require an enforcing gate after authorization; `UseAntiforgery()` alone is insufficient.
- Anonymous cookie-based writes opt in with `RequireAntiforgery()`; reviewed machine/webhook
  routes opt out with `DisableAntiforgery()` and retain their own authentication.
- Every rate-limit, audit and login-abuse consumer reads the resolved address through
  `GetClientIp()` / `GetClientIpPartition()`, never raw CF or forwarded headers.
- BFF IP forwarding requires explicit enablement and an authenticated, overwritten IP header.
  Forwarding proof is stripped before downstream middleware, even when forwarding is disabled.

Product-specific
login, lockout thresholds, cookies, BFF token re-minting, and room authorization stay in consumers.

## Extensibility

The kernel stays closed to edits when a product adds error shapes:

- **New error category / HTTP status.** A product declares an `Error` subtype with a stable
  `Code` and registers its status through `ErrorHttpStatus.Configure` (consulted before the
  generic default table; return `null` to fall through). No enum edit.
- **Serializing a product error's extra members.** Register the subtype with
  `ErrorPolymorphism.Register(...)` and call `options.AddErrorPolymorphism()` once during JSON
  setup. Registration is mandatory: STJ fails serialization on an unregistered `Error` subtype.

## Consuming (cross-org)

Install stable releases from nuget.org with an explicit package version. For
prereleases, use GitHub Packages under `fabricatorsltd` and pin the prerelease
version. The configuration below applies to GitHub Packages, which requires
authentication even for public packages. A consuming repository in another
organization needs an authorized package-read credential supplied at runtime.

[Istruzioni in italiano](README.it.md).

```xml
<!-- nuget.config -->
<configuration>
  <packageSources>
    <add key="fabricatorsltd" value="https://nuget.pkg.github.com/fabricatorsltd/index.json" />
  </packageSources>
  <packageSourceCredentials>
    <fabricatorsltd>
      <add key="Username" value="%GITHUB_ACTOR%" />
      <add key="ClearTextPassword" value="%FABRICATORS_PACKAGES_TOKEN%" />
    </fabricatorsltd>
  </packageSourceCredentials>
</configuration>
```

## Machine consumers

Version 0.3.1 adds storage-backed API keys for service-to-service calls. Plaintext
keys are generated from 256 bits of random data, returned once by `IApiKeyManager`,
and stored only as SHA-256 hashes. A consumer may have two active keys during a
rotation overlap. Authentication produces stable consumer, key and scope claims.

The consuming service owns the tables and migration. Apply both configurations
from its `DbContext`:

```csharp
modelBuilder.ApplyConfiguration(new ApiConsumerConfiguration("security"));
modelBuilder.ApplyConfiguration(new ApiKeyRecordConfiguration("security"));
```

Register the provider against that context's sets, then use the scheme as a named
scheme on machine endpoints:

```csharp
builder.Services.AddTasselliApiKeys<MirrorDbContext>(
    static db => db.ApiConsumers,
    static db => db.ApiKeys);
builder.Services.AddAuthentication()
    .AddApiKey(ApiKeyDefaults.AuthenticationScheme, static _ => { });
builder.Services.AddApiScopeAuthorization();

app.MapGet("/v1/football/fixtures", GetFixtures)
    .RequireApiScope("sport:football:read");
```

`AddTasselliApiKeys` registers a hosted lifecycle that hydrates the snapshot
before host startup completes, refreshes it on `RefreshInterval`, and persists
coalesced `LastUsedUtc` observations off the request path. A failed initial
hydration stops startup. Later store failures may use the last good snapshot only
until `MaximumStaleAge`; after that all key resolution fails closed. In a
replicated API, explicit issue/revoke invalidation is local to the process and the
other replicas converge on their next refresh.

The EF configurations intentionally do not ship a migration: each service applies
them to its own context, schema and migration history. Key issuance and revocation
are administrative operations; do not expose them from an unauthenticated API.

## Human sessions

Version 0.7.0 adds a complete opt-in opaque-token session adapter with cookie
and native bearer transports, atomic proof exchange/refresh, authoritative request
validation and revocation. See [browser and Capacitor sessions](docs/mobile-authentication.md)
for composition, routes and product acceptance. The storage API below is the
separate legacy stack; its sessions/counter are not automatically migrated.

Beside the machine-consumer path, Tasselli ships the storage side of a
human login: Argon2id password hashing, opaque rotating refresh-token families,
and the session counter that makes revocation bite inside an access token's TTL.

The consuming service owns the tables and the migration, as it does for API keys:

```csharp
modelBuilder.ApplyConfiguration(new RefreshSessionRecordConfiguration("security"));
modelBuilder.ApplyConfiguration(new UserSessionCounterConfiguration("security"));
```

```csharp
builder.Services.AddTasselliUserSessions<MirrorDbContext>(
    static db => db.RefreshSessions,
    static db => db.UserSessionCounters);
```

The counter and the session rows must live in one database, because a revocation
that kills a family without moving the counter leaves the access token issued
from it valid until it expires, and `IUserSessionStore` makes that one
transaction. The store is the counter's sole owner: nothing else may write it.

Consumed rows are retained until they expire, because a row that is present and
used is the replay signal. Pruning is the service's own maintenance job and must
not run inside that window.

In that legacy stack, `IAccessTokenIssuer` is deliberately not implemented. Signing a JWT needs a
token-handler dependency this package does not take, so the product supplies the
issuer and stamps `TasselliClaimTypes.SessionVersion` from
`GetSessionVersionAsync`. Comparing that claim on the request path is not shipped
either: it needs a kernel resolver and snapshot machinery like `IApiKeyResolver`'s.

Timestamps are mapped as `DateTimeOffset`, which SQL Server and PostgreSQL
compare natively. A provider that cannot translate a `DateTimeOffset` comparison
needs a value converter to a sortable primitive layered on top of the shipped
configuration; SQLite is the known case.

## Build

The only required runtime is the .NET SDK selected by `global.json`.
Use `scripts\verify.cmd` on Windows or `./scripts/verify.sh` on Linux/macOS.
Both launch the same C# verification runner; no Python, Node or PowerShell install
is required. The direct cross-platform command is:

```sh
dotnet run --project build/Tasselli.Build -p:RestoreLockedMode=true -- verify
```

Verification includes locked restore, source formatting/analyzers, member layout,
Release build/tests, packaging and consumers created outside the checkout. It also
installs the packed tools and checks positive/negative authoring examples and
documentation exports.
CI runs the complete documentation export and determinism checks only on macOS
and retains the versioned Markdown/JSON bundle as
`tasselli-documentation-<commit SHA>` for 14 days. Download it from that CI
run's artifacts. Windows/Linux use `verify --skip-documentation`: documentation
unit tests and installed-tool startup checks remain enabled on every platform.
Local `verify` still includes the complete export by default.
Set `DOTNET_HOST_PATH` when selecting a specific SDK executable.

Publishing is automated: push a `v*` tag matching the `Directory.Build.props` version.
The `Publish` workflow requires successful main-branch CI on that exact commit,
then restores, builds, packs and pushes to the `fabricatorsltd` feed. Formatting,
tests and independent consumer checks run once in main CI. Manual publication also
requires a release tag and the same successful-CI gate. A tag arriving before CI
finishes defers publication to the CI completion event; no publishing runner polls
or waits for CI.

## License

Tasselli is licensed under the Mozilla Public License 2.0. See [LICENSE](LICENSE).
Every package declares the `MPL-2.0` license expression.
