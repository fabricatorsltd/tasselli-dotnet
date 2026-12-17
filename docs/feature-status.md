# Tasselli capability status

Release candidate: **0.35.0**. Consumer upgrades and product deployment remain
explicit operations; a package version alone does not establish either.

## SQL Server verification

Verified locally on 2026-12-01 against a live **SQL Server 2022** (RTM-CU28,
16.0.4325.4, official `mcr.microsoft.com/mssql/server:2022-latest` image, x64
under Rosetta on a macOS arm64 host) with the default durability (delayed
durability off): all 116 `Category=Postgres` integration tests pass on it.
Counts by area: authentication, sessions, step-up, impersonation, login
continuation and access chain 36; session listing 3; email confirmation 5;
password credentials, limits and the write participant 11; one-time intents,
OIDC native and external intents, the login intent stores and the primitive
tables 8; subject erasure 5; operation audit trail 5; intrusion detection
(decoy registry, signal store, alert dispatcher, retention and sweep) 22; mail
outbox, templates and erasure 17; secret protection key rings and module
persistence 4. The same 116 pass on PostgreSQL 16. The 15 action confirmation
store and audit detail tests added since have not yet run on SQL Server.

Run them from a clean checkout with a locked restore and a disposable server:

```sh
TASSELLI_TEST_SQLSERVER='<connection string>' ./scripts/verify.sh sqlserver
```

The command restores the integration test project in locked mode, runs the
`Category=Postgres` tests with the SQL Server provider and fails when the
filter selects no test. If `TASSELLI_TEST_POSTGRES` is also set, the command
ignores it. Each test creates its own database, so the login needs the right to
create databases.

Provider differences: the tests are the PostgreSQL tests with the provider
chosen by environment variable, plus these provider-specific changes: the
detection tests that pinned PostgreSQL array parameter counts and the sweep
chunk size expect the padded SQL Server counts; the legacy user id spelling
test expects the case-insensitive default collation to revoke the uppercase
spelling (one row) on SQL Server and none on PostgreSQL; the module persistence
test model sets a key to `ValueGeneratedNever`. The two racing-login tests
freeze the retry clock so a slow database cannot spend the 5 second commit
budget; the attempt cap still bounds them and the budget has its own test.
Other editions, case-sensitive collations and Azure SQL are not verified.

CI status: the `sqlserver` job is configured but has not run. It runs on
pushes to `main`, pull requests and manual dispatch, so a branch push alone
does not start it; confirmation is the first successful run of that job.

Version **0.35.0** adds document presence (RFC 0003): `AddTasselliPresence`
with an EF or single-instance memory store, host `IPresenceAuthorizer` and
`IPresenceScopeSource` ports, beat, leave and read routes and a hub with
content-free `changed` notices. It adds mail attachments by value or by
reference, a tenant mail outbox dispatcher and tenant mail erasure over every
database of an `ITenantDatabaseRouter`, and Microsoft Graph large mail as a
draft with upload sessions (RFC 0004). Observability reads the standard
`OTEL_*` variables per signal and adds opt-in runtime and database telemetry
(RFC 0005); `OtlpEndpoint` is now a base URI, so a host that set a signal path
such as `/v1/traces` removes it. Native apps get a device key factor (RFC 0006):
a P-256 key in the Secure Enclave or the Android Keystore that signs for
step-up, action confirmation and an optional login second factor. Breaking
changes include the mail connection ports and `MailAccessToken`, which take a
database index, a `MailOutboxOptions.Lease` default of 10 minutes with a
stricter rule, and `FactorResetScope.All`, which now covers device keys.
Schema change: Tasselli ships no migrations, and the host generates its own for
the new table `presence_entries` (only with presence) and the nullable
`DeviceKeyCount` column of `authentication_accounts`. Mail attachments and the
tenant dispatcher change no table. See [the changelog](../CHANGELOG.md).

Version **0.34.0** adds action confirmation (RFC 0001): an endpoint marked with
`RequireTasselliActionConfirmation` answers a no-store 403 challenge until the
person types a phrase, authenticates again or both, and the handler spends a
one-use ticket in its own transaction. It adds conditional access (RFC 0002):
named network zones, rules that require a second factor, a fresh step-up or a
refusal at login, refresh, step-up and tenant entry, source blocks and country
conditions through a host resolver. Relaxations are off unless the host sets
them: a remembered second factor, inside a zone or, with
`AcknowledgeAnyNetworkLogin`, on any network (`RememberedFactor`), a longer
step-up age in listed zones (`ZoneStepUp`), and a tenant opt-in to both with
`AllowTenantRelaxation`. It also adds
factor rename and the last use of a factor, and makes `ConfirmationMode` and
`RequireAuthConfirmationError` obsolete. Schema change: Tasselli ships no
migrations, and the host generates its own for the new tables
`authentication_action_confirmations` and `authentication_audit_action` (action
confirmation) and `authentication_network_zones`, `authentication_access_rules`,
`authentication_audit_access` and, with `CaptureIpAddress`,
`authentication_audit_access_sources` (conditional access, only with
`AddTasselliAccess`), plus `authentication_remembered_factors` only with
`RememberedFactor`, whose audit rows go to `authentication_audit_access`. See
[the changelog](../CHANGELOG.md).

Version **0.33.3** adds `NativePasskeyOptions.BrowserAndroidOrigins`, an opt-in
exact-match list of `android:apk-key-hash:` origins that browser and BFF
sessions accept in passkey enrollment, sign-in, second factor and step-up, for
an Android app that shows the site in a WebView. Empty by default. The client
data was observed on an Android emulator, not on a physical phone. No schema
change. See [the changelog](../CHANGELOG.md).

Version **0.33.2** adds an opt-in per provider, `ReauthenticationFreshness =
RecentSession` with `ReauthenticationMaximumSessionAge`, that accepts a recent
provider session instead of a fresh login for providers that cannot force one,
such as Google. `auth_time` stays mandatory; the proof carries
`RecentProviderSession` and the audit code is
`Authentication.VerifiedRecentSession`. The default keeps 0.33.1 behaviour. It
also fixes the response padding of reset, email link and email confirmation
requests, which ended on a timer tick and so kept the request's own work time
modulo the tick; it now ends at the minimum unless the work takes longer. The
4 ms margin was measured on macOS; the 20 ms Windows margin has not been
measured. No schema change. See [the changelog](../CHANGELOG.md).

Version **0.33.1** fixes provider reauthentication: `returnPath` may carry a
query, checked as a local path of at most 512 characters with no `//`, `\`,
`#`, control character or encoding of them; the Google profile takes the bare
issuer `accounts.google.com` as `https://accounts.google.com`, in tokens and in
stored links; and a callback refused for a missing `auth_time` logs a warning.
`UseBffClientIp` registered twice no longer drops the authenticated address. No
schema change. See [the changelog](../CHANGELOG.md).

Version **0.33.0** adds provider reauthentication for provider-only users
(`AddTasselliIdentityOidcReauthentication`, browser and native routes, a Primary
step-up proof that lets a factor enrollment raise the session to MultiFactor)
and `ILoginProviderLinks.FindLinkAsync`. The subject erasure keys queued mail
by its subject (`MailOutboxItem.Subject`, the `SubjectKey` column) and counts
rows of another subject at a named spelling as `Protected`, skips 1 or 2
character preview texts (`PreviewTextsSkipped`) and logins the resolver maps to
another account (`LoginsSkipped`), can stop later product participants after a
failure (`StopProductsAfterFailure`) and shows participants the earlier stores.
Breaking: a run is `Incomplete` while a detection rerun is owed, when
`AccountRecreated` is true and when a declared store is not reported;
`AddTasselliDetectionErasure` needs `AddTasselliSecurityAlerts` registered
first; hosts generate the `mail_outbox` migration for `SubjectKey` or ignore the
column. Audit retention picks the capture switch it keeps as the capture policy
does. See [the changelog](../CHANGELOG.md).

Version **0.32.0** adds notifications (inbox store, dispatcher with realtime,
mail and digest delivery, one-click unsubscribe, security notifications and
erasure), the `Tasselli.Notifications.AspNetCore` and
`Tasselli.Tenancy.EntityFrameworkCore` packages, audit field keys and display
hints (payload format 2), audit partitions per company and database with a
tenant sealer, the audit read and reveal API, and audit retention by
checkpoint; the capability rows below give the scope of each. Behavior
changes: hub connections close on revocation, audit export and verify pass
only under an enforced `RequireTasselliAssurance` requirement, and
`AddTasselliAuditSealer` refuses to start next to a host router. Breaking for
native clients: an enrollment under a fresh primary proof replaces the
session's tokens. Hosts generate migrations for the audit indexes, the wider
inspection `Format`, `audit_retirements` and the notification tables they map,
and apply the new grants. Bundles of retired chains need the 0.32
`tasselli-audit` tool. See [the changelog](../CHANGELOG.md). Local candidate
verification covers 1038 unit tests.

Version **0.31.0** defaults the Google and Microsoft `OidcProvider.Scopes` to
`openid email profile`, so their signed `name` claim reaches
`OidcExternalIdentity.DisplayName`, and Google's `picture` claim `PictureUrl`;
Apple keeps `openid email`.
Breaking: the Google and Microsoft consent screens now also ask for the basic
profile; hosts that want the previous request set `Scopes = ["openid", "email"]`.
No schema change. See [the changelog](../CHANGELOG.md). Local candidate
verification covers 255 unit tests, 2984 integration tests (123 skipped in the
default run), and 116 PostgreSQL tests.

Version **0.30.0** adds email confirmation by a subject-bound link or a grouped
six-character code (`MapTasselliEmailConfirmation`, with
`IOneTimeIntentStore.ReplaceForSubjectAsync` for atomic resend), session
listing next to session revocation and a step-up proof for revocation past the
sign-in age, and login through Tasselli for runtime external providers with
`IExternalAccountAdmission`, EF login intent stores and configuration client
secret sources. Breaking: subject erasure fails a run whose registered OIDC or
runtime login intent store its context does not map. SQL Server 2022 is
verified locally as described above. Hosts that map the new login intent tables
generate a migration. See [the changelog](../CHANGELOG.md). Local candidate
verification covers 255 unit tests, 2984 integration tests (123 skipped in the
default run), and 116 tests on each of PostgreSQL 16 and SQL Server 2022.

Version **0.29.1** fixes one-time token parsing: password reset
and email-link login completion answer 400 `Authentication.InvalidProof`
instead of 500 for a token with a non-canonical base64url character, and
`OneTimeIntentService.ConsumeAsync` and `IsWellFormed` no longer throw
`FormatException`. No schema change. See [the changelog](../CHANGELOG.md).
Local candidate verification covers 255 unit tests, 2860 integration tests
(114 skipped in the default run), and 107 PostgreSQL tests.

Version **0.29.0** renames the
product to Tasselli: packages, namespaces, types, extension methods, tools, wire
names and telemetry names that carried `Fabricators` or `Foundation` now carry
`Tasselli`. Stored format labels and values keep their old bytes. It also
identifies every user by an immutable Guid and serves authentication state
version 2 (breaking: a 0.28 session whose user id is not lowercase Guid text
answers 401, and clients that accept only state version 1 must change), and adds
full subject erasure with an optional gate and a legacy key eraser, per-account
limits on reset and email-link mail (on by default), a password write
participant, fresh admission reads, a session policy carried by a product
restriction, opt-in Recovery-level factor replacement, per-route restriction
kinds, slot subject tags for detection signals, masked personal data in new mail
previews by default, the `TAS0101` analyzer and the `tasselli-audit` offline
verifier, and fixes the 0.28 audit verifier that could accept an export with its
tail removed. Hosts that map the one-time intents generate a migration for the
new subject index. See [the changelog](../CHANGELOG.md).
Local candidate verification covers 255 unit tests, 2854 integration tests
(114 skipped in the default run), and 107 PostgreSQL tests.

Version **0.28.0** adds, each opt-in, phase 1 of intrusion detection
(`Tasselli.Detection`, `Tasselli.Detection.EntityFrameworkCore`,
`Tasselli.Detection.AspNetCore` and the `tasselli-drill` tool): decoy accounts and
decoy API credentials that never get a session, an attempt observer seam on the
authentication services, honeypot routes, security alerts with a durable
delivery outbox and webhook and mail sinks, a decoy sweep, and a security drill
for test environments. A migration is needed only for the detection tables a
host maps. See [intrusion detection](content/intrusion-detection.md) and
[security drill](content/security-drill.md). Tasselli is now licensed under
the Mozilla Public License 2.0. Phases 2 and 3 are not included. The SDK-only
suites pass **2881 tests** (251 in Tasselli.Tests, 2630 of 2727 in
Integrations.Tests, 97 skipped). The 89 PostgreSQL cases, 20 of them new, pass
against a local PostgreSQL 16, and a live SQL Server remains unverified.

Version **0.27.0** adds, each opt-in, an operation audit trail for FDA 21 CFR
Part 11 section 11.10(e) (`Tasselli.Auditing`,
`Tasselli.Auditing.EntityFrameworkCore`, `Tasselli.Auditing.AspNetCore`),
an access context and access chain for authentication events, account names in
authenticators, an OIDC registration handle for unlinked identities, issuer and
context on password reset links, `ImpersonationEnded` events for store
cascades, a batched continuation purge, revocation of outstanding one-time
intents and a `Blocked` status on reset completion. A migration is needed only
for the audit tables a host maps. See [audit trail](content/audit-trail.md).
The SDK-only suites pass **2193 tests**; 2 attack tests remain skipped as
recorded open findings. The 69 PostgreSQL cases, 12 of them new, pass against a
local PostgreSQL 16, and a live SQL Server remains unverified.

Version **0.26.0** finishes
the identity surface. It adds, each opt-in: a runtime password and MFA policy
from a product `IIdentityPolicyProvider`, a re-check of existing passwords at
login with a `PasswordChangeRequired` session (`RequireChangeAtLogin`), a
server-side login continuation, routes for password login, the second factor,
email-link login, OIDC login for browsers, password change and reset and
unlinking a login provider, known but blocked accounts, transient logins, a
post-login hook, a security event observer, signed session assertions for a
stateless BFF, staff impersonation and staff-issued password resets by mail. It
also removes `LegacyStepUpHeader`, maps three more error codes in
`ClientError` and retries account commits that lose only to another completion.
The migration must be applied before 0.26.0 is deployed. See
[upgrade from 0.25.0](content/identity-http.md#upgrade-from-0250). The
SDK-only suites pass **1988 tests**; 2 attack tests remain skipped as recorded
open findings. The 57 PostgreSQL cases, 9 of them new, pass against a local
PostgreSQL 16, and a live SQL Server remains unverified.

Version **0.25.0** adds opt-in password credentials (protected Argon2id storage
in `authentication_passwords`, enumeration-safe login verification,
reauthentication to a Primary proof, attempt limits, a verification gate,
import of existing hashes and a reset service without routes), a Tasselli
MFA policy over product facts with `AddTasselliIdentity` and
`MapTasselliIdentity`, endpoint assurance with the `X-Tasselli-Step-Up`
header, opt-in `ResultEnvelope` denials and `Retry-After` for exceptions that
carry it. A host that opts into nothing keeps its schema, wire output and
binaries. The SDK-only
suites pass **1672 tests**; 2 attack tests remain skipped as recorded open
findings. The 48 PostgreSQL cases, 6 of them new for passwords, pass against a
local PostgreSQL 16, and a live SQL Server remains unverified.

Version **0.24.0** adds session elevation, which lets one fresh step-up cover
sensitive calls for 1 to 15 minutes, a durable mail outbox with a dispatcher for
SQLite, PostgreSQL and SQL Server, a delivery log, opt-in redacted previews,
mail template layouts with text derived from HTML,
`PackagedMailTemplates.Combine` for one template package per module, transport
names on submissions and failures, a binary secret protector and a legacy secret reader. The
mail schema changes: `mail_templates.TextSource` becomes nullable and gains
`LayoutKey`, and the outbox adds four tables; session elevation needs no schema
change. `/elevate` is mapped on every host and answers 403 until configured,
session responses gain `elevatedUntil` and `elevatedAssurance`, a missing
template throws `MailTemplateNotFoundException` and a cancelled Scriban render
throws `OperationCanceledException`. The complete test suites pass **1563
SDK-only and 42 real PostgreSQL cases (1607 distinct tests)**; 2 attack tests
remain skipped as recorded open findings. Gmail Message-ID preservation and a
live SQL Server remain unverified.

Version **0.23.0** adds RFC 2369 `List-Unsubscribe` and RFC 8058 one-click
headers for SMTP, Graph and Gmail, mail templates shipped as JSON with a
read-only store and an EF sync, configurable translation catalog bounds under
hard caps, `IZonedClock` with `AddTasselliZonedClock` for calendar days in one
business zone and
`ProbeKeyRingAsync` before clearing factor summaries. No schema change. A second
`AddTasselliMailTemplates` call throws, `ClearFactorSummariesAsync` throws
without clearing when a payload does not decrypt, and with `Redacted` or `None`
an exception after the response started, or a handler failure, no longer
reaches ASP.NET Core or Kestrel logs: the request is aborted, or answered with
an empty 500, and Tasselli sets `error.type` on the metric and span. The
complete test suites pass **1478 SDK-only and 28 real PostgreSQL cases (1508
distinct tests)**; 2 attack tests remain skipped as recorded open findings. DKIM coverage of the unsubscribe
headers and a live SQL Server remain deployment steps.

Version **0.22.1** adds `TasselliExceptionLogging` to
`UseTasselliExceptionHandler`: `Full` keeps the default ASP.NET Core log,
`Redacted` logs only exception types, `traceId` and stack traces, and `None` logs
nothing itself; both suppress the ASP.NET Core handler log, its diagnostic event
and the `error.type` metric tag. An exception thrown after the response started,
or by the handler, is still logged in full. A client-error 404 is now answered instead of rethrown when
the response body is buffered. `CountPendingFactorSummariesAsync` and the
key-ordered `ClearFactorSummariesAsync` let operators finish the factor summary
backfill after the last 0.21.x node stops. The complete test suites pass **1403
SDK-only and 28 real PostgreSQL cases (1433 distinct tests)**; 2 attack tests
remain skipped as recorded open findings.

Version **0.22.0** adds restricted setup and enrollment-only sessions, trusted
factor resets recorded with an opaque audit actor, bulk factor summaries, an
owner-keyed permission router, request correlation with trusted W3C trace
context, app-only Graph and Gmail system senders with inline images, single-use
emailed intents, durable windowed action limits and localized database mail
templates. A schema migration is required before deploying, incoming trace
context is dropped by default, error bodies gain `traceId` and a second mail
transport registration fails at startup. The complete test suites pass **1393
SDK-only and 27 real PostgreSQL cases (1422 distinct tests)**; 2 attack tests
remain skipped as recorded open findings. Live Graph and Gmail delivery,
domain-wide delegation and a live SQL Server remain deployment steps.

Version **0.21.4** requires web and runtime OIDC ID tokens to carry a verified
signature with an allowed algorithm, a well-formed payload (fractional
timestamps allowed, native still integers) and, for several audiences, `azp`
equal to the client ID. The runtime handler rejects front-channel `id_token` and
`access_token`, and Microsoft multi-tenant validation rejects unsigned tokens.
IdPs sending such tokens now fail before the intent is consumed. The complete
test suites pass **1107 SDK-only and 20 real PostgreSQL cases (1129 distinct
tests)**; 2 attack tests remain skipped as recorded open findings.

Version **0.21.3** closes `MapTasselliRealtime` connections when the
authentication ticket's `ExpiresUtc` passes, for any scheme that sets it.
TasselliSession tickets expire with the presented access token through the new
`SessionState.TokenExpiresAt`, so a revoked session's socket survives at most one
access lifetime; clients reconnect with fresh credentials and rejoin groups.
Native OIDC tokens now require `azp` whenever `ValidAuthorizedParties` is
configured. Both are behavior changes. The complete test suites pass **925
SDK-only and 20 real PostgreSQL cases (945 distinct tests)**. Immediate socket
close on revocation is not provided.

Version **0.21.2** exposes optional signed `xms_edov` and `is_private_email` ID
token claims as `EmailDomainOwnerVerified` and `IsPrivateEmail` on web, native
and runtime OIDC identities; OAuth identities leave them null. Malformed or
duplicate values reject login before the intent is consumed, so a provider
sending another shape (for example `"True"`, a number or an array) now fails
logins that 0.21.1 accepted, mainly with custom runtime OIDC issuers. Each value
is meaningful only for its defining issuer (Microsoft or Apple), never account
authority, and `EmailVerified` is unchanged. Local release
verification passes **920 SDK-only tests**; the 19 real PostgreSQL cases
(939 distinct tests) were skipped without a local database. Enabling `xms_edov`
in an Entra app registration remains a product deployment step.

Version **0.21.1** supports explicit Microsoft `common`, `organizations` and
`consumers` modes through the official issuer/key validators plus strict signed
tenant and raw-JWK issuer binding. Multiple public frontend/BFF origins are
explicitly allowlisted and bound to protected browser-flow state. Consumers can
reuse the closed HTTP SSRF/endpoint-pinning client policy, including guards
against Host/SNI overrides and HTTP/3 bypasses. Existing identity keys remain
product-owned; the BFF must preserve intent, nonce and correlation cookies.
The complete test suites pass **880 SDK-only and 19 real PostgreSQL cases
(899 distinct tests)**. Live provider consent, app consoles and downstream
consumer activation remain separate acceptance gates.

Version **0.20.0** adds explicit per-provider OIDC scopes, preserving the default
`openid email`, and optional signed `DisplayName`/`PictureUrl` values in web and
native completion. Profile data never grants identity/linking authority, and
Tasselli fetches neither UserInfo nor pictures. See
[scope/profile configuration](content/oidc-scopes-profile.md). Since 0.31.0
Google and Microsoft default to `openid email profile`.
Local release verification: **781 SDK-only tests and all 18 real PostgreSQL tests
pass (799 distinct tests)**. The full source/unused-import/style/analyzer/layout
gate, 30 independent NuGet consumers/tools and 61-page documentation export pass.
Controlled issuer tests cover all three provider profiles; live provider/device
acceptance and downstream consumer activation remain separate.

Generic OIDC/OAuth provider registration and tenant-runtime definitions are
supplied in **0.21.0**, not in 0.20.0. Both startup and per-tenant runtime paths use durable intent
and product admission ports. See the [integration guide](content/runtime-external-login.md),
[Italian guide](translations/it/runtime-external-login.md) and
[design boundaries](engineering/external-provider-extensibility.md).
Local 0.21.0 release verification: **838 SDK-only tests and all 19 real PostgreSQL tests
pass (857 distinct tests)**, including 58 new runtime-provider/transport/durable-
intent cases. The source/unused-import/style/analyzer/layout gate, 30 independent
NuGet consumers/tools and 62-page documentation export pass. Live provider registration and downstream consumer upgrades remain separate.

Version **0.19.0** adds native OIDC challenges/token exchange,
per-client audiences/authorized parties and nonce conventions, authenticated BFF
origin/prefix transport, request-zone JSON output, independent date/number policies,
presentation ordering/background guards and non-strict malformed-header fallback.
Defaults remain unchanged; live-provider/device/consumer acceptance is pending.
See [external login](oidc-login.md#native-token-exchange-and-authenticated-bffs-0190)
and [presentation](content/presentation-localization.md#request-zone-json-and-hostbackground-controls-0190).
Local verification: **750 SDK-only tests plus 18 real PostgreSQL tests pass
(768 distinct tests)**. This includes native replay/races, current reauthentication
admission, signing-key rollover, public BFF callbacks and request-zone isolation.
Zero-warning build, source/analyzer/unused-import gates, all 30 independent package
consumers/tools and deterministic 54-page documentation pass. Nine release-gate
fixtures and a read-only probe against the successful 0.18.0 release CI pass.
Publication admits only a matching tag and successful main CI for the exact commit.

Version 0.18.0 adds an opt-in module-facing context factory and composition-
aware EF model cache, plus independent presentation header/Vary and error-response
controls. Presentation response defaults and host pagination remain unchanged. JSON
output now preserves explicit DateTimeOffset offsets, with UTC-only output opt-in;
strict UTC input and DateTime-kind rules remain. See
[module persistence](platform-integrations.md#shared-module-persistence) and
[presentation controls](content/presentation-localization.md#response-controls).

Local 0.18.0 verification: **707 SDK-only tests and all 17 real PostgreSQL
tests pass (724 distinct tests)**, including shared-context transactions/rollback,
composition-key isolation and HTTP presentation controls. Zero-warning build,
source/analyzer/unused-import gates, 30 independent package consumers/tools and
deterministic documentation export also pass. Host pagination remains unchanged.

Version 0.17.0: configurable trusted render budgets, separate exact MIME byte
limits for SMTP/Graph, optional connection tightening, SMTP SIZE and Graph Base64
request enforcement. No automatic splitting, queue/pacing, campaign, mailing-list
or consent/unsubscribe management; those decisions remain consumer-owned. See
[mail size policy](connected-mail.md#rendering-and-message-size-policy).

Version 0.17.0 local verification: **683 SDK-only tests plus all 16 real PostgreSQL
tests pass (699 distinct tests)**. Exact SMTP/HTTP fixtures cover MIME encoding,
provider ceilings, Base64 expansion, connection authority and no automatic split.
The source gate also passes zero-warning build, formatting/analyzers/unused imports,
30 independent package consumers/tools and deterministic 54-page documentation.
Serilog host tests share one collection to isolate their process-global logger.
Live mailbox delivery and consumer activation remain separate acceptance gates.

Version 0.16.0 consumer-compatibility work: quiet optional timing admission,
cache-policy preservation, retained EF/hosting failures, safe SMTP diagnostics,
bounded large-digest composition and configurable locale/timezone override
semantics.
These changes are supplied in 0.16.0 and are not part of 0.15.0.

Version 0.16.0 local verification: **662 SDK-only tests plus all 16 real PostgreSQL
tests pass (678 distinct tests)**. The full source gate also passes zero-warning
build, unused-import/style/analyzer/layout checks, 30 independent package
consumers/tools and deterministic documentation export. Real SMTP/TLS fixtures
verify retained safe failure causes; actual EF command failure verifies SQL
context with default parameter redaction. Consumer adoption remains separate.

Version 0.15.0 local acceptance (2026-11-17): **636 SDK-only tests and all 16 real
PostgreSQL tests pass (652 distinct tests)**, including same-identity fresh OIDC,
existing-session factor step-up, primary proof concurrency/audit rollback, UTC
and culture independence, scoped presentation and tenant catalog composition.
The full gate passes zero-warning Release build, style/analyzers/unused imports,
layout, 30 package archives/independent consumers, three installed tools and
deterministic documentation export (54 pages). Separate consumer processes check
it-IT/Europe-Rome, en-US/Los-Angeles and tr-TR/Auckland technical serialization.
Live IdPs, physical authenticators and product catalog storage/BFF adoption remain
explicit acceptance boundaries. Local checks do not imply consumer adoption;
the release workflow separately verifies the exact commit before publication.

| Capability | State | Evidence / remaining boundary |
| --- | --- | --- |
| Module-facing shared context factory and composition-aware EF models | Supplied in 0.18.0 | Scoped host adapter, immutable ordered revision/variant fingerprints and design-time keys; transaction/authorization/schema ownership remains explicit |
| Configurable presentation headers, Vary and error representation | Supplied in 0.18.0 | Current defaults retained, sanitized custom-error metadata and strict malformed input; no automatic timestamp or host pagination migration |
| Configurable rendering and MIME/provider byte budgets | Supplied in 0.17.0 | Exact encoded SMTP/HTTP fixtures, host/connection/provider limits and typed size rejection; no automatic split; a sending queue arrives with the 0.24.0 mail outbox; not in 0.16.0 |
| Shared page, positional-range and cursor pagination | Supplied in 0.15.0 | [Pagination](content/pagination.md); bounded pure contracts/optional HTTP adapter, look-ahead results/optional long counts and legacy PagedResult compatibility; consumer adoption remains explicit |
| Provider token retention and revocation: a token sink after a completed login or link, Apple and Google native code redemption, client secrets per OAuth client id and one revocation call for Apple, Google, runtime drivers and keyed adapters | Supplied in 0.36.0 | [Keep and revoke provider tokens](oidc-login.md#keep-and-revoke-provider-tokens-0360), [native login and Apple account deletion](mobile-authentication.md#keep-provider-tokens-from-a-native-login-0360) and [revocation adapters](content/runtime-external-login.md#revoke-provider-tokens-with-a-keyed-adapter); opt-in `TokenRetention`, `IProviderTokenSink`, `ProviderTokenSubject`, `IProviderTokenRevocation`, `IProviderTokenRevocationAdapter`, `OidcNativeClient.CodeRedemptionClientId` and `ClientSecretsByClient`; Microsoft answers `Unsupported` and its native code redemption is refused at start; the Apple bundle id exchange (iOS) and the Google web client exchange (iOS and Android) are recorded live (2026-12-17) and tested against a controlled issuer, so run one exchange against your own app before you rely on it; three `tasselli.provider-token.*` signals and four counters; design in [RFC 0009](rfcs/0009-provider-tokens.md) |
| Provider grant store: the Tasselli-owned encrypted table of provider revocation material, one row per account and OAuth client, bound to the local subject, revoked on subject erasure and on unlink with retries | Supplied in 0.36.0 | [The grant store](oidc-login.md#let-tasselli-keep-and-revoke-the-grants) and [subject erasure](content/subject-erasure.md); opt-in `AddTasselliProviderGrantStore<TContext>`, `ProviderGrantConfiguration` (`provider_grants`), `IProviderGrantStore`, `SecurityEvent.ProviderId`, the erasure participant `tasselli.provider-grants`, the hosted pruner and four `Authentication.ProviderGrant*` audit codes; tested on SQLite, with PostgreSQL variants written for `scripts/verify.sh postgres` and not yet run, and the SQL Server DDL checked, not yet run live; unreadable rows are only deleted by an erasure; Tasselli ships no migration; design in [RFC 0009](rfcs/0009-provider-tokens.md) |
| Mail attachments by value or by reference, with an allowlist, file name rules and a node-wide memory budget | Supplied in 0.35.0 | [Attachments](connected-mail.md#attachments); up to 10 files per `OutgoingMail` or `MailOutboxItem`, PDF, XML, text, CSV, PNG and JPEG by default plus host-added types, a reference resolved through `IMailAttachmentSource` and checked against the SHA-256 pinned at enqueue, outbox payload version 2 that records the database of each item, and `MaximumInFlightBytes` for referenced bytes; no schema change; the content of a file (CSV formulas, script in XML, JavaScript in PDF) stays the product's responsibility; design in [RFC 0004](rfcs/0004-mail-attachments-tenant-outbox.md) |
| Microsoft Graph large mail as a draft with upload sessions | Supplied in 0.35.0 | [Large mail over Graph](connected-mail.md#large-mail-over-microsoft-graph); opt-in `GraphMailOptions.LargeMessages` for connected Graph and the app-only sender, needs `Mail.ReadWrite` scoped to the sending mailboxes, drafts, ordered upload ranges and a best-effort duplicate check; checked against a loopback fake, not against a live tenant by the automated suite; design in [RFC 0004](rfcs/0004-mail-attachments-tenant-outbox.md) |
| Mail outbox dispatch and erasure over every database of a tenant router, with an explicit database index on connections and tokens | Supplied in 0.35.0 | [Tenant dispatcher](content/background-work.md#dispatch-the-outbox-of-every-tenant-database); `AddTasselliTenantMailOutboxDispatcher`, `ITenantMailOutbox`, a work hint, pauses per database and sender, `AddTasselliTenantMailErasure` with one report entry per database, `DatabaseIndex` on `MailConnection`, `MailAccessToken` and the connection ports, and the `Tasselli.Mailing` meter; a rolling deploy must upgrade dispatcher nodes first; design in [RFC 0004](rfcs/0004-mail-attachments-tenant-outbox.md) |
| Device key factor for native apps: a P-256 key in the Secure Enclave or the Android Keystore that signs a fixed message for step-up, action confirmation and an optional login second factor, scoped to its native client | Supplied in 0.35.0 | [Device keys](content/native-app.md#use-a-device-key-as-a-factor); `AddTasselliDeviceKeys`, `StrongAuthenticationMethods.DeviceKey`, four enrollment and step-up routes and two login routes; MultiFactor, never PhishingResistant and never a sign-in on its own; attestation is a host port and off by default; audit codes, three `tasselli.device-key.*` signals and two `tasselli.device_key.*` counters; physical Face ID, Touch ID and Android prompt behavior stays with the product |
| Network zones, source blocks and country conditions with a conditional access policy at login, refresh, tenant entry and step-up | Supplied in 0.34.0 | [Conditional access](content/conditional-access.md); strictening rules only (`RequireMultiFactor`, `RequireFreshStepUp`, `Deny`), standing and runtime source blocks, tenant deny zones, deny-only and allow-only country lists through a host `ICountryResolver`, four new tables for the host to migrate; opt-in relaxations behind acknowledgements, a remembered second factor (in a zone or on any network, a fifth table) and a longer step-up inside a zone, with a tenant opt-in; design in [RFC 0002](rfcs/0002-conditional-access.md) |
| Generic action confirmation with typed resource names and recent authentication | Supplied in 0.34.0 | [Action confirmation](content/action-confirmation.md); `RequireTasselliActionConfirmation`, a challenge, a verification route and a one-use ticket consumed in the handler's transaction; minimal API endpoints only; `ConfirmationMode` and `RequireAuthConfirmationError` are obsolete and removed in 0.36.0; design in [RFC 0001](rfcs/0001-action-confirmation.md) |
| OIDC-only recent reauthentication without a local password | Supplied in 0.15.0 | [Dedicated reauthentication](content/action-confirmation.md#oidc-only-users-dedicated-reauthentication); explicit issuer capability, current product admission, fresh signed auth_time and same linked identity; no implicit MFA/session replacement; live-provider and consumer acceptance pending |
| UTC instants and invariant technical culture | Supplied in 0.15.0; output-offset fix in 0.18.0 | Explicit process/JSON defaults, UTC-normalized input and strict numbers; preserve explicit DateTimeOffset output offsets with an opt-in UTC-only policy; non-UTC DateTime output stays invalid; no implicit request-zone conversion or DateOnly change |
| Scoped locale/timezone presentation and runtime translation catalog ports | Supplied in 0.15.0 | [Presentation contract](content/presentation-localization.md); configurable locale and timezone headers, no ambient culture mutation, app catalog plus tenant override composition and scoped revisions; product storage/publication, BFF/frontend and distributed invalidation remain consumer work |
| Configurable translation catalog bounds | Supplied in 0.23.0 | [Catalog bounds](content/presentation-localization.md#catalog-bounds); `TranslationCatalogOptions` with the previous limits as defaults, fixed hard caps enforced by the composer and an options-taking `Compose` overload; catalog storage and cache sizing remain product work |
| Calendar days in a zone | Supplied in 0.23.0 | [Zoned clock](content/presentation-localization.md#calendar-days-in-a-zone); `IZonedClock`/`ZonedClock` with exclusive day end, skipped and repeated midnight tests, singleton `AddTasselliZonedClock` registration in one business zone that request headers never move |
| Public permission catalog, trusted binding and live authorization port | Supplied in 0.14.0 | [Public authorization](content/authorization.md); no product role/store or implicit claim grants |
| Owner-keyed permission router | Supplied in 0.22.0 | [Public authorization](content/authorization.md#several-modules-one-host); exact owner match, deny without coverage, explicit fallback that never overrides a dedicated denial, duplicate/plain-authorizer startup failures; grants-as-data remains the recommended default |
| Permission/environment-gated diagnostic timing | Supplied in 0.14.0 | Disabled defaults, exact environment, missing-adapter/anonymous/revocation and independent-assurance HTTP tests; consumer adoption pending |
| Kernel/Application, HTTP security, machine keys and refresh-session storage | Released | Existing suite retained |
| Cache, observability, timing, OpenAPI, SignalR, cron calculation, SMTP/templates, validation | Released in 0.6.0 | [Release register](platform-integrations.md); product composition remains explicit |
| Progressive MCP and separate readonly developer server | Released in 0.6.0 | Installed-tool protocol tests; embedded reviewed catalog |
| Authoring analyzers, layout tooling, Windows/Linux/macOS scripts | Released in 0.6.0 | Shared .NET verification runner |
| Passkey/FIDO2 backend adapter | Supplied in 0.7.0 | Native ASP.NET Core 10 verifier; software registration/assertion and invalid-origin/RP/UV/signature tests |
| TOTP enrollment, MFA, one-use recovery and step-up | Supplied in 0.7.0 | RFC vectors, encrypted durable state, replay/attempt budgets and policy/binding tests |
| Transactional authentication/session persistence | Supplied in 0.7.0 | Real SQLite/PostgreSQL CAS, row locks, concurrency and audit rollback; populated-schema upgrades generated by EF; products own migrations |
| Real Touch ID, Face ID, Windows Hello and physical security-key acceptance | Pending | Supported browser/device testing is separate from backend software fixtures |
| Browser/PWA and Capacitor iOS/Android backend profiles | Supplied in 0.7.0 | Cookie/CSRF and native bearer/binding HTTP tests; approved Android signing origins, AASA/DAL metadata and explicit CORS; client bridges/device acceptance pending |
| Common login-proof → session → protected request → refresh → revocation lifecycle | Supplied in 0.7.0 | Atomic exchange/rotation, bounded retry recovery, replay isolation, live directory/policy and both epochs; [mobile contract](mobile-authentication.md) |
| Trusted security-event invalidation and pruning | Supplied in 0.7.0 | Stable event-ID deduplication; fresh login survives event redelivery; bounded cleanup retains unexpired replay evidence |
| Preserve sessions on routine MFA changes | Supplied in 0.7.1 | Separate credential revision fences pending proofs; explicit global effect remains available; 0.7.0 retains unconditional invalidation |
| Revoke every other session and enforce management policy | Supplied in 0.7.1 | Authenticated family is preserved, other users isolated, pending proofs fenced; assurance/freshness/permission and PostgreSQL race/rollback tests |
| Optional encrypted login information | Supplied in 0.7.1 | Server-observed user agent/IP, client labels and consent-declared unverified GPS; off by default, ownership/validation/rollback and additive 0.7.0 upgrade tests |
| Opaque audit actor on authentication audit rows | Supplied in 0.22.0 | [Strong authentication](content/strong-authentication.md#audit-actor); bounded charset rejects emails and names; additive nullable column with 0.21.4 upgrade tests; no public audit sink |
| Trusted subject factor reset | Supplied in 0.22.0 | [Strong authentication](content/strong-authentication.md#reset-a-subjects-factors); one CAS commit and audit, event-ID replay, session invalidation, enrollment/removal race and PostgreSQL concurrency tests; operator authorization stays with the host |
| Bulk factor summaries for up to 500 users | Supplied in 0.22.0 | [Strong authentication](content/strong-authentication.md#read-factor-summaries-in-bulk); single-command and zero-decryption tests, bounds/validation, drift rejection, legacy fallback and backfill with 0.21.4 upgrade tests |
| Key ring probe before clearing factor summaries | Supplied in 0.23.0 | [Strong authentication](content/strong-authentication.md#read-factor-summaries-in-bulk); `ProbeKeyRingAsync` samples payloads in key order, counting invalid base64url as failed, and `ClearFactorSummariesAsync` decrypts each batch before clearing, throwing without changes on a failure; both stream rows one at a time |
| Restricted setup and enrollment-only sessions | Supplied in 0.22.0 | [Strong authentication](content/strong-authentication.md#restricted-sessions); handler-level default deny for plain, custom and permission policies on browser and native profiles, refresh persistence, capped lifetime, live principal tightening and explicit lift tests; host enrollment endpoints opt in |
| Session elevation after a fresh step-up | Supplied in 0.24.0 | [Strong authentication](content/strong-authentication.md#session-elevation); off by default, a 1 to 15 minute window from the proof's authentication time capped by the absolute expiry, StepUp proofs only and never recovery codes, one audit and an idempotent repeat, kept by refresh and dropped by a factor change, a restriction or a tighter policy, `RequireCurrentAssuranceAsync(false)` for owner-style actions, browser and native HTTP tests; copying the window into the actor and choosing which calls accept it remain host decisions |
| Product identity endpoints, risk admission, protected key ring and OIDC assurance mapping | Product integration required | Mandatory authority/directory contracts; no permissive fallback; shared session endpoints supplied; since 0.25.0 opt-in [identity routes](content/identity-http.md) for factors, step-up, password reauthentication and passkey login, and since 0.26.0 opt-in routes for password, second-factor, email-link and OIDC login, reset and unlink, with product screens, account linking and registration still product-owned |
| Google, Apple and explicit Microsoft directory OIDC bridge/profiles | Supplied in 0.9.0 | [OIDC guide](oidc-login.md); 22 OIDC/Apple signing tests, official handler, durable-intent/product-completion ports, PKCE/form POST and controlled HTTPS issuer fixtures; no product sessions, generic Microsoft multitenant aliases or live-provider claim |
| Provider-neutral mail connections and token-source ports | Supplied in 0.8.0 | Current authority, scoped DI, sender/capability/revision/audience checks; product owns OAuth consent, acquisition/cache/protected storage and refresh fencing |
| Microsoft Graph sending alongside connected SMTP | Supplied in 0.8.0 | [Connected mail](connected-mail.md); MIME, delegated/application modes, SMTP password/XOAUTH2 and explicit acceptance/failure/unknown outcomes; compatibility retained |
| Request correlation and trusted W3C trace context | Supplied in 0.22.0 | [Observability](content/observability.md#correlate-requests); `traceId` in every Tasselli error body, `X-Tasselli-TraceId` on every response, TraceId log scope, `None`/`Trusted`/`Any` incoming trace policy defaulting to `None` with CIDR or shared-secret trust; mTLS client-certificate trust is not provided |
| Exception log containment after the response started | Supplied in 0.23.0 | [Observability](content/observability.md#correlate-requests); with `Redacted` or `None`, ExceptionHandlerMiddleware events 1 and 3 and Kestrel event 13 no longer carry the exception, the request is aborted or answered with an empty 500, with `error.type` and Error span status set by Tasselli; host `IExceptionHandler`, earlier middleware, response callbacks and OpenTelemetry `RecordException` remain host filtering |
| App-only Graph system sender and inline images | Supplied in 0.22.0 | [Connected mail](connected-mail.md#app-only-microsoft-graph-sender); one mailbox with enforced AllowedSenders, certificate or secret client credentials with single-flight cache, bounded `error.code`, CID-referenced PNG/JPEG/GIF parts for SMTP and Graph; tenant mailbox scoping and live delivery remain deployment steps |
| App-only Google Workspace system sender | Supplied in 0.22.0 | [Transactional mail guide](content/transactional-mail.md); `Tasselli.Mailing.Google`, one delegated mailbox with enforced AllowedSenders, RS256 JWT bearer grant limited to `gmail.send` sharing the Graph single-flight token cache, raw MIME media upload within the 35 MiB Gmail limit, bounded error reason and Gmail message ID; domain-wide delegation, DKIM and live delivery remain deployment steps |
| List-Unsubscribe and one-click headers | Supplied in 0.23.0 | [Transactional mail guide](content/transactional-mail.md#add-a-list-unsubscribe-header); RFC 2369 and RFC 8058 headers for SMTP, Graph and Gmail, https-only bounded URL and bare mailbox validated before sending; DKIM coverage depends on the sending provider, Exchange Online drops `List-Unsubscribe-Post` (see [List-Unsubscribe through Microsoft 365](content/transactional-mail.md#list-unsubscribe-through-microsoft-365)) and the unsubscribe endpoint is product-owned (notification mail has its own since 0.32.0, see [One-click unsubscribe](content/notifications.md#one-click-unsubscribe)) |
| Single-use emailed intents | Supplied in 0.22.0 | [One-time intents](content/one-time-intents.md); selector plus 256-bit secret, digest-only storage, constant-time comparison, one conditional consume update with purpose and credential-version binding, optional finish phase, SQLite and PostgreSQL concurrency tests; request throttling, mail delivery and account lookup remain product-owned |
| Durable windowed action limits | Supplied in 0.22.0 | [Action limits](content/action-limits.md); sliding windows acquired in a database transaction that is committed before Tasselli-owned actions or mail sends, ordered row locks, all-or-nothing acquisition with `RetryAfterError`, bounded keys, partitions only inside an HMAC-SHA256 under a required host key, no hand-written SQL, SQLite and PostgreSQL concurrency and deadlock tests, SQL Server DDL checked without a live server; HTTP endpoint rate limiting remains separate |
| Localized database mail templates | Supplied in 0.22.0 | [Mail templates](content/mail-templates.md); rows keyed by app, key and locale, content-hash revisions, mandatory allowlist with explicit parent and default fallback, one bounded lookup per render, rendering into `OutgoingMail` with CID inline images, migration note for an existing template table; provider-neutral store run on SQLite and PostgreSQL with SQL Server DDL and command checks but no live SQL Server test; template editing authorization remains product-owned |
| Packaged mail templates and database sync | Supplied in 0.23.0 | [Mail templates](content/mail-templates.md#ship-templates-with-the-application); validated JSON format 1 from embedded resources or an `IFileProvider`, read-only store, `SyncAsync` with `InsertMissing` or `ReplaceChanged` and conditional replacement counting concurrent changes as `Conflicted`, on SQLite, with the SQL Server read and insert checked without a live server |
| Durable mail outbox and delivery log | Supplied in 0.24.0 | [Outbox](content/background-work.md#persist-before-delivery) and [delivery log](content/background-work.md#read-and-map-the-delivery-log); enqueue in the caller's transaction, one conditional claim per row on SQLite, PostgreSQL and SQL Server, render once with a stable Message-ID, deduplication markers and supersede keys, back-off and per-sender pause, no resend after submission started unless `ResendUnknownOutcome` is set, encrypted payloads bound to the routing columns, one log row per attempt with the transport name, `customize` hooks verified by EF model-diff tests for mapping existing tables, a PostgreSQL test with 4 dispatchers that submit each item once; Gmail Message-ID preservation and a live SQL Server are not verified |
| Redacted mail previews | Supplied in 0.24.0 | [Redacted previews](content/background-work.md#store-redacted-previews); off by default, links and secret-named members masked (since 0.29.0 also personal-named members and the item's addresses, `MaskPersonalData` on by default), refused when a masked value or token part appears in raw, encoded or decoded form, encrypted for `RetentionDays`; free-text members whose name matches no `SecretNameParts` entry are not masked |
| Mail template layouts and derived text | Supplied in 0.24.0 | [Layouts](content/mail-templates.md#wrap-mail-in-a-layout) and [derived text](content/mail-templates.md#derive-the-text-from-html); two-pass rendering with the layout resolved through the template's locale chain, `ApplyLayoutAsync`, host-registered layout images, `HtmlMailTextDeriver` registered by every mail registration, 0.23.0 revisions kept for content without a layout; layout rows must wait until no 0.23.x node runs |
| Combined packaged mail templates | Supplied in 0.24.0 | [Mail templates](content/mail-templates.md#ship-templates-with-the-application); `PackagedMailTemplates.Combine` merges one package per module and rejects a duplicate (app, key, locale), compared without case, or more than 16384 templates in total |
| Password credentials, verification and import | Supplied in 0.25.0 | [Passwords](content/passwords.md); hash encrypted per account key, one verification per admitted attempt against the stored or a dummy hash (`DummyHash` sets its parameters) with equal store reads and audit rows, pair, name, network and subject limits committed before verification with the name attempt given back on a verified password, process-wide verification gate, CAS rehash, `IfAbsent` import without version changes, SQLite tests and PostgreSQL concurrency tests; the login and second-factor routes were host-owned in 0.25.0; see the 0.26.0 rows |
| Password reset service | Supplied in 0.25.0 | [Reset a password](content/passwords.md#reset-a-password); single-use link bound to the credential version, padded and enumeration-safe request, only the network limit reported, eligibility rechecked, metrics on the `Tasselli.Authentication` meter; request and completion routes and mail content were host-owned in 0.25.0; routes since 0.26.0, mail content stays with the host |
| Tasselli identity policy and routes | Supplied in 0.25.0 | [Identity routes](content/identity-http.md); MFA by global, role and tenant rules over `IAuthenticationFactsSource`, SetupRequired sessions with a lift after enrollment, factor, step-up, password reauthentication and discoverable passkey login routes on both profiles, authentication state version 1 (version 2 since 0.29.0), identity CORS policy; non-discoverable passkey login and tenant enforcement outside `RequireTasselliTenantMfaAsync` remain host-owned |
| Endpoint assurance and opt-in denials | Supplied in 0.25.0 | [Combine permission and assurance](content/authorization.md#combine-permission-and-assurance); proof redeemed after authorization and once per request, folded group and endpoint requirements, actor seam and overlay with a binding check, `ResultEnvelope` denials only on marked endpoints with `/auth/session/*`, API-key and MCP bodies unchanged |
| Runtime password and MFA policy | Supplied in 0.26.0 | [Set the password policy](content/passwords.md#set-the-password-policy); `IIdentityPolicyProvider` resolved per check and cached per request scope, default provider over `IOptionsMonitor`, rune-counted length with 8 for subjects with an allowed second factor and 12 otherwise, `IPasswordCandidateCheck`, `AllowedFactors`; no breach corpus is shipped |
| Policy tightening without lockout | Supplied in 0.26.0 | [Tighten the policy](content/passwords.md#tighten-the-policy-without-locking-anyone-out); `RequireChangeAtLogin` marks the account at a correct login, `PasswordChangeRequired` restricted sessions, change route that revokes other sessions in one transaction, fail-open re-check; enable only after every node runs 0.26.0 |
| Login continuation and login routes | Supplied in 0.26.0 | [Map the login routes](content/identity-http.md#map-the-login-routes); server-side continuation with an account-version epoch checked at every step, attempt, pair and subject limits, lost-response replay by `requestId`, retry of account commits that lose to another completion, `MapTasselliLogin` and `MapTasselliPasswordRoutes`; SQL Server concurrency untested |
| Email-link and OIDC login through Tasselli | Supplied in 0.26.0 | [Email link](content/identity-http.md#sign-in-by-email-link) and [OIDC login](oidc-login.md#sign-in-through-tasselli); same-client binding by default, padded enumeration-safe request, `ILoginProviderLinks`, continuation cookie for Apple's cross-site POST; browsers only for OIDC, native OIDC stays product-owned |
| Blocked accounts and unlinking a provider | Supplied in 0.26.0 | [Blocked accounts](content/passwords.md#report-a-blocked-account) and [unlink](content/identity-http.md#unlink-a-login-provider); the block is answered only after a correct password and every factor, refusal of the last login method by the port |
| Session assertions for a stateless BFF | Supplied in 0.26.0 | [Verify the session assertion](content/bff-authentication.md#verify-the-session-assertion-in-the-bff); ES256 JWS from host-held P-256 keys, JWKS and introspection routes, context selection, never authorizes an API call; key rotation is a host procedure |
| Staff impersonation and staff-issued reset | Supplied in 0.26.0 | [Impersonate a user](content/strong-authentication.md#impersonate-a-user-as-staff) and [staff reset](content/passwords.md#issue-a-staff-reset); fresh MultiFactor staff start, product authorizer at start and refresh, staff session replaced and revoked, actor visible everywhere, step-up and credential changes refused, mail-only reset; impersonation ends that store cascades cause emit `ImpersonationEnded` after the commit since 0.27.0 (third-party stores without the reporting members stay audit-only) |
| Operation audit trail (21 CFR Part 11 section 11.10(e)) | Supplied in 0.27.0 | [Audit trail](content/audit-trail.md); opt-in packages, capture through `SaveChanges`, hash chain with ES256 checkpoints, offline verification, JSON Lines and CSV export, export and verify routes with step-up; not captured: bulk `ExecuteUpdate`/`ExecuteDelete`, raw SQL, database cascades, many-to-many join rows; electronic signatures are not supplied; the `TAS0101` analyzer and the `tasselli-audit` CLI arrive in 0.29.0; SQL Server checked by DDL text only |
| Access context and access chain | Supplied in 0.27.0 | [Access context](content/access-context.md) and [chain the access events](content/audit-trail.md#chain-the-access-events); opt-in IP, user agent and consented, precision-reduced location with retention and erasure; per-partition chain of authentication events with backfill |
| Decoy accounts | Supplied in 0.28.0 | [Register decoys](content/intrusion-detection.md#register-decoys) and [provision decoys](content/intrusion-detection.md#provision-decoys-and-plant-credentials); sealed registry, a decoy never gets a session and a correct decoy password answers like a wrong one, attempt observer seam, escrow export and recovery; the product implements the account writer and persona source and skips decoys in its own lists; not run against a live SQL Server, phase 2 and 3 not included |
| Decoy API credentials | Supplied in 0.28.0 | [Provision decoys](content/intrusion-detection.md#provision-decoys-and-plant-credentials); planted credential entries presented as a catalog hit raise a signal and never authenticate; the optional product credential row is the product's to write; SQL Server not run live |
| Honeypot routes | Supplied in 0.28.0 | [Add honeypots](content/intrusion-detection.md#add-honeypots); per-source threshold and aggregate summary, optional login budget spending; paths that a mapped endpoint serves are refused |
| Security alerts with webhook and mail sinks | Supplied in 0.28.0 | [Register alerts and sinks](content/intrusion-detection.md#register-alerts-and-sinks), [webhook sink](content/intrusion-detection.md#webhook-sink) and [mail sink](content/intrusion-detection.md#mail-sink); sealed signals, deduplication, soft caps across nodes, durable outbox, Standard Webhooks signatures, hourly mail digest per node; delivery is at least once and needs a host shutdown timeout of 90 seconds; SQL Server not run live |
| Decoy sweep | Supplied in 0.28.0 | [The decoy sweep](content/intrusion-detection.md#the-decoy-sweep); recovers decoy login attempts from `authentication_audit` after a lost signal, database-per-tenant mode through `AddTasselliDetectionDatabases`; SQL Server not run live |
| Security drill and tasselli-drill | Supplied in 0.28.0 | [Security drill](content/security-drill.md) and [tasselli-drill](content/security-drill.md#run-the-drill-from-the-command-line); test environments only, closed in production; leaves throwaway rows and sends marked alerts; the timing test of the decoy answers is opt-in and not part of the default run; phase 2 and 3 not included |
| Immutable Guid user ids | Supplied in 0.29.0 | [User ids](content/strong-authentication.md#user-ids) and [upgrade from 0.28](content/strong-authentication.md#upgrade-from-028); `AuthenticationSubject(Authority, Guid UserId)`, replaceable `IUserIdGenerator` (random version 4 by default, time-ordered version 7 optional), lowercase `"D"` text on the wire and in stored text columns, authentication state version 2; breaking: a 0.28 session or stored row whose user id is not lowercase `"D"` text is refused, no remap tool, no migration |
| Full subject erasure | Supplied in 0.29.0 | [Erase a data subject](content/subject-erasure.md); `ISubjectEraser` over identity, mail, detection and legacy session stages plus product participants, one `Authentication.SubjectErased` event, audit chains kept and verifying, retry by `ErasureId`, fail-closed decoy check, optional `ISubjectErasureGate`; stores outside the identity erasure context, decorated stores and held undecryptable previews are known limitations; no schema change |
| Erasure of rows under a pre-0.29 user id | Supplied in 0.29.0 | [Erase rows left under a pre-0.29 user id](content/subject-erasure.md#erase-rows-left-under-a-pre-029-user-id); opt-in `ILegacySubjectEraser` for product migration jobs, required product authorizer, identity and tenant binding before any write, no route or CLI |
| Per-account reset and email-link mail limits | Supplied in 0.29.0 | [Limits and the client IP](content/passwords.md#limits-and-the-client-ip); `ResetAccountLimits` and `TasselliEmailLinkOptions.AccountLimits`, 10 per hour and 30 per day by default, silent like an unknown login, counted on the `Tasselli.Authentication` meter; staff-issued reset has no limit; rows go to the existing action limit table |
| Password write participant | Supplied in 0.29.0 | [Write product rows with the password](content/passwords.md#write-product-rows-with-the-password); EF store only, runs inside the password write transaction for set, reset and import, a refusal rolls everything back and answers 409 `Authentication.PasswordWriteRefused`; SQLite and PostgreSQL tests |
| One-time intent revocation by subject index | Supplied in 0.29.0 | [Revoke outstanding links](content/one-time-intents.md#revoke-outstanding-links); non-unique index on `one_time_intents (Authority, UserId)`; products generate the migration, upgrade tests on SQLite and PostgreSQL show only that index |
| Fresh admission reads | Supplied in 0.29.0 | [Re-read the principal facts within a request](content/identity-http.md#re-read-the-principal-facts-within-a-request); `AdmissionReads.Always` reads the principal facts at every admission check; default `PerRequest` unchanged |
| Session policy carried by a product restriction | Supplied in 0.29.0 | [Carry a session policy with the restriction](content/strong-authentication.md#carry-a-session-policy-with-the-restriction); tighten only, field by field, resolved per request and never stored, applies to impersonation sessions of the restricted subject |
| Recovery-level factor replacement | Supplied in 0.29.0 | [Replace a lost factor from a recovery session](content/strong-authentication.md#replace-a-lost-factor-from-a-recovery-session-0290); off by default, removal guard, atomic TOTP swap, other sessions revoked; with it on, a password plus one leaked recovery code is a full MFA takeover |
| Per-route restriction kinds | Supplied in 0.29.0 | [Choose the restriction kinds per route](content/identity-http.md#choose-the-restriction-kinds-per-route); `TasselliIdentityRouteOptions.RepairKinds` and `SetupKinds`, defaults unchanged, validated when the routes are mapped |
| Slot subject tags for detection signals | Supplied in 0.29.0 | [What a database dump shows](content/intrusion-detection.md#what-a-database-dump-shows); eight slot tags per bucket and a random placement tag, 0.28 rows still read until their retention ends; no mixed 0.28 and 0.29 fleet; bucket row count and distinct tag count still show in a dump |
| Offline audit export verifier and bulk write analyzer | Supplied in 0.29.0 | [Verify an export](content/audit-trail.md#verify-an-export) and [what is not captured](content/audit-trail.md#what-is-not-captured); `tasselli-audit verify` for `Records` and `Access` bundles with exit codes 0, 1 and 2, no database mode; `TAS0101` warns on `ExecuteUpdate`/`ExecuteDelete` over audited records, raw SQL not checked; the 0.28 verifier accepted an export with its tail removed, fixed in 0.29.0 |
| Notification inbox and store | Supplied in 0.32.0 | [Notifications](content/notifications.md); registered types and grants, eleven tables the host maps and migrates, `INotificationWriter` in the caller's transaction, `IInboxPublisher`, texts in the recipients' locales with a catalog fallback chain, inbox reads with `JoinedAt` visibility, keyset paging, read marks, preferences and digest settings; run on SQLite and PostgreSQL, and the `Category=Postgres` notification tests on SQL Server 2022; the three ports, the catalogs and the screens stay product-owned |
| Notification message formatter | Supplied in 0.32.0 | [Notification message formatter](content/presentation-localization.md#notification-message-formatter); named placeholders, `plural` with `=N` and CLDR cardinal categories for 16 languages (CLDR 49), ICU `DOUBLE_OPTIONAL` apostrophes, plain text with no I/O; dates, numbers, `select` and ordinals are not supported |
| Notification dispatcher | Supplied in 0.32.0 | [Dispatch](content/notifications.md#dispatch); one pass per database of the router, conditional claims keyed by delivery id and lease token, at-most-once realtime notices, mail fan-out in pages through `IMailOutbox` with deduplication keys, retention purge; no double send across two dispatchers on PostgreSQL and SQL Server; needs the `mail_outbox_markers` table in the outbox context |
| Notification digest | Supplied in 0.32.0 | [Digest](content/notifications.md#digest); Daily or Weekly per subject and scope in the directory's time zone, two short transactions with savepoints, sorted attach, roll-over, claim before load; a pending digest keeps the subject's authority and user id in plain text until it ends |
| Notification routes and hub | Supplied in 0.32.0 | [HTTP routes](content/notifications.md#http-routes) and [Realtime hub](content/notifications.md#realtime-hub); `MapTasselliNotifications` for the signed-in caller, `MapTasselliNotificationHub` with `Watch(scope)` and groups named by a SHA-256; a hub send reaches the connections of the node that runs the pass, so several nodes need the product's SignalR backplane |
| One-click unsubscribe for notification mail | Supplied in 0.32.0 | [One-click unsubscribe](content/notifications.md#one-click-unsubscribe); `MapTasselliNotificationUnsubscribe`, signed 82-character tokens with key rotation, targets that outlive the notifications, a replay rule that never overwrites a newer choice, one empty 200 answer for every outcome; the path must be answered outside SvelteKit by a Kit forwarder or a proxy, DKIM coverage depends on the sender, Exchange Online drops `List-Unsubscribe-Post`, and a route on a Cloudflare custom domain is not verified |
| Security notifications | Supplied in 0.32.0 | [Security notifications](content/notifications.md#security-notifications); nine mandatory types and two opt-in impersonation types from the post-login hook and the security event observer, best effort with counted failures, texts overridable per key; Tasselli does not notify the old address when an email changes |
| Notification erasure | Supplied in 0.32.0 | [Erasure](content/notifications.md#erasure); a stage that runs twice around the identity stage, deletes the notifications addressed to the subject in every router database, redacts the ones the subject wrote and reports per database |
| Document presence | Supplied in 0.35.0 | [Document presence](content/presence.md); `AddTasselliPresence` with an EF or single-instance memory store, `IPresenceAuthorizer` and `IPresenceScopeSource` ports, presence groups for asymmetric visibility, `MapTasselliPresence` beat, leave and read routes behind a rate limit partitioned per session, `MapTasselliPresenceHub` with `Watch` and content-free `changed` notices, a sweep on every instance, removal on session end through `ISessionEndCleanup` (idle and absolute expiry publish no session end), no writes in impersonation, one table (`presence_entries`) the host maps and migrates; run on SQLite and PostgreSQL, and live on SQL Server 2022; design in [RFC 0003](rfcs/0003-document-presence.md) |
| Immediate close of hub connections on revocation | Supplied in 0.32.0 | [Immediate close on revocation](content/strong-authentication.md#immediate-close-on-revocation) and [realtime hubs through the BFF](content/bff-authentication.md#serve-realtime-hubs-through-the-bff); a registry fed by `ISessionEndChannel` and a periodic re-authentication every 60 seconds by default; several hub processes need a distributed channel; replaces the 0.21.3 limit that immediate close was not provided |
| Post-login hook and security event observer | Supplied in 0.26.0 | [React to logins and security events](content/strong-authentication.md#react-to-logins-and-security-events); after commit, best effort, counted failures; `SecondFactorLimitReached` is not included |
| Incoming Graph/IMAP mailbox reading | Contracts supplied in 0.8.0; adapters planned | Confirmed first increment includes contracts only; no reader, synchronization, attachment fetch or webhook worker is implemented |
| Reusable documentation contract/exporter | Supplied in 0.7.0 | Bounded explicit inputs, deterministic Markdown/JSON assets and installed-tool checks |
| First Tasselli documentation corpus | Supplied in 0.7.0 | 13 authored pages plus generated reference for 25 declared packages; source examples reuse tested fixtures |
| Complete public API explanatory coverage | Incomplete | Missing XML summaries are counted explicitly; no generated prose invented |
| Documentation visual renderer | Planned | Future frontend agent; Cloudflare primary reference alongside Stripe/rfw |
| Rich interactive docs, OpenAPI import and SDK-language examples | Planned | Versioned renderer/content extensions; Swashbuckle remains the HTTP contract source |
| New full bundle served through developer MCP | Planned | Current MCP retains its embedded catalog; do not claim automatic adoption |
| Third-party app documentation composition and access filtering | Planned | Reuse Tasselli contract with publisher/app IDs and server-side filtering of all indexes |

Run the complete verification gate from the repository root. Published v0.7.1
contains 25 packages; version 0.8.0 has 27, with two new mail
packages. Existing release tags remain unchanged. A consumer's pinned runtime dependencies
and frontend are separate work; no consumer upgrade is implied.

Published 0.7.0 evidence: 329 SDK-only tests and four real PostgreSQL tests passed
locally and in CI. Version 0.7.1 adds session retention, management policy,
HTTP metadata and concurrency/schema acceptance. Local verification passes 343
SDK-only tests and all 11 PostgreSQL tests (354 distinct tests), with PostgreSQL
16 covering the populated 0.7.0 upgrade and DDL rollback. The complete gate also verifies
locked restore, info-level analyzers, unused imports, formatting/layout,
zero-warning Release build, 25 package archives, independent consumers, three
installed tools and deterministic documentation exports. See the verification
output for current test/symbol counts. CI validates each pushed commit separately;
physical/native mobile acceptance has not run. Missing explanatory API summaries
remain reported separately from metadata coverage.

Version 0.8.0 local acceptance passes **377 SDK-only tests plus all 11 real
PostgreSQL tests (388 distinct tests)**. The complete gate passes locked restore,
formatting, info-level analyzers/unused imports/layout, a zero-warning Release build,
all **27 package archives**, independent consumers/installed tools and deterministic
documentation exports. CI validates the pushed source and tag separately.

Version **0.9.0** local acceptance passes **399 SDK-only tests plus all 11 real
PostgreSQL tests (410 distinct tests)**, including 22 new OIDC/Apple signing tests.
Locked restore, info-level style/analyzers/unused imports, formatting/layout,
zero-warning Release build, all **28 package archives**, independent consumers,
three installed tools and deterministic documentation export pass. CI verifies each
pushed source/tag separately; consumer adoption and product integration remain explicit.
