# Choose packages by responsibility

Use the smallest dependency surface needed by each layer. Pin an explicit release and keep its packages aligned. Installing an
adapter does not configure middleware, credentials, data, jobs or access policy.

Stable releases are available from nuget.org. Use the fabricators GitHub
Packages feed for prereleases. See [package sources](/tasselli-dotnet/0.41.0/en/getting-started#configure-package-sources).
The packages carry no provenance attestation: nuget.org signs each package again, so the
digest of an attestation made before the upload would not match the file you download.

## Start with the code's role

| Layer | Package | Boundary |
| --- | --- | --- |
| Domain/shared values | `Tasselli.Kernel` | Results/errors and identity primitives; no DI, EF or ASP.NET dependency |
| Use cases/contracts | `Tasselli.Application` | CQRS and provider-neutral ports; product orchestration remains yours |
| HTTP host | `Tasselli.Kernel.AspNetCore` | Explicit HTTP/session-adjacent security bindings, endpoints, module composition and presentation |
| Relational integration | `Tasselli.Infrastructure` | EF repositories/model contributions/factories and existing compatibility adapters |

The [package map](/tasselli-dotnet/0.41.0/en/package-map) shows every package and what it uses.
For a first host, use the [API tutorial](/tasselli-dotnet/0.41.0/en/first-api). A console/cache integration
can start with [the independent consumer](/tasselli-dotnet/0.41.0/en/getting-started). Add an EF provider
only in the integration layer that actually needs it.

## Add a capability

| Capability | Package(s) | Integration path |
| --- | --- | --- |
| Strong authentication and local sessions | `Tasselli.Authentication`, `Tasselli.Authentication.AspNetCore`, `Tasselli.Authentication.EntityFrameworkCore` | [Choose authentication](/tasselli-dotnet/0.41.0/en/authentication-paths) |
| Google/Apple/Microsoft sign-in | `Tasselli.Authentication.OpenIdConnect` | [BFF and OIDC](/tasselli-dotnet/0.41.0/en/bff-authentication) |
| Signed calls between the services of a product | `Tasselli.Authentication.AspNetCore` | [Sign the calls between your services](/tasselli-dotnet/0.41.0/en/signed-calls) |
| Operation audit trail | `Tasselli.Auditing`, `Tasselli.Auditing.EntityFrameworkCore`, `Tasselli.Auditing.AspNetCore` | [Reference](/tasselli-dotnet/0.41.0/en/api.tasselli.auditing) |
| Per-tenant databases | `Tasselli.Tenancy.EntityFrameworkCore` | [Tenant databases](/tasselli-dotnet/0.41.0/en/tenant-databases) |
| Catalog of the tenants with a database each, and the router over it | `Tasselli.Tenancy.Catalog.EntityFrameworkCore` | [A database per tenant](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant) |
| Rows of many tenants in one database | `Tasselli.Tenancy.Rows.EntityFrameworkCore` | [Keep each tenant's data apart](/tasselli-dotnet/0.41.0/en/tenant-isolation) |
| Recovery after a restore, backup health check and file check | `Tasselli.Recovery`, `Tasselli.Recovery.EntityFrameworkCore` | [Recover after a restore](/tasselli-dotnet/0.41.0/en/recovery-after-restore) |
| Notification inbox routes, hub and one-click unsubscribe route | `Tasselli.Notifications.AspNetCore` | [Notifications](/tasselli-dotnet/0.41.0/en/notifications#http-routes) |
| Document presence routes and hub, with the service and stores in `Tasselli.Infrastructure` | `Tasselli.Presence.AspNetCore` | [Document presence](/tasselli-dotnet/0.41.0/en/presence#http-routes) |
| Search across modules and usage memory routes, with the services and stores in `Tasselli.Infrastructure` | `Tasselli.Search.AspNetCore` | [Search and usage memory](/tasselli-dotnet/0.41.0/en/search#register-search) |
| Outbound webhooks to tenants | `Tasselli.Webhooks`, `Tasselli.Webhooks.EntityFrameworkCore`, `Tasselli.Webhooks.AspNetCore` | [Send webhooks to your tenants](/tasselli-dotnet/0.41.0/en/outbound-webhooks) |
| Inbound webhook verification and receipts | `Tasselli.Webhooks`, `Tasselli.Webhooks.AspNetCore`, `Tasselli.Webhooks.EntityFrameworkCore` | [Receive webhooks](/tasselli-dotnet/0.41.0/en/inbound-webhooks) |
| Requests run once with an `Idempotency-Key` | `Tasselli.Authentication.AspNetCore`, `Tasselli.Infrastructure` | [Run a request once](/tasselli-dotnet/0.41.0/en/idempotency-key) |
| Workflows drawn at run time: definitions, the store that moves entities, and the routes of an editor | `Tasselli.Workflows`, `Tasselli.Workflows.EntityFrameworkCore`, `Tasselli.Workflows.AspNetCore` | [Let administrators draw your workflows](/tasselli-dotnet/0.41.0/en/workflows) |
| Intrusion detection | `Tasselli.Detection`, `Tasselli.Detection.EntityFrameworkCore`, `Tasselli.Detection.AspNetCore` | [Decoys and alerts](/tasselli-dotnet/0.41.0/en/intrusion-detection) |
| Security drill CLI | `Tasselli.Detection.Drill.Tool` | [Drill](/tasselli-dotnet/0.41.0/en/security-drill) |
| Offline audit export verification CLI | `Tasselli.Auditing.Tool` | [Verify an export](/tasselli-dotnet/0.41.0/en/audit-trail#verify-an-export) |
| Protected persisted secrets | `Tasselli.Security.DataProtection`, `Tasselli.Security.DataProtection.EntityFrameworkCore` | [Key ring and runtime secrets](/tasselli-dotnet/0.41.0/en/secret-protection) |
| Opaque tokens with an expiry and protected cursors | `Tasselli.Security.DataProtection` | [Opaque tokens](/tasselli-dotnet/0.41.0/en/opaque-tokens) |
| Cache without EF | `Tasselli.Caching.FusionCache` | [Scope and invalidation](/tasselli-dotnet/0.41.0/en/caching) |
| Structured logs and OTLP | `Tasselli.Observability` | [Observability](/tasselli-dotnet/0.41.0/en/observability) |
| HTTP/EF timing | `Tasselli.Observability.AspNetCore`, `Tasselli.Observability.EntityFrameworkCore` | [Disclosure authorization](/tasselli-dotnet/0.41.0/en/authorization) |
| OpenAPI and Scalar | `Tasselli.OpenApi` | [First API](/tasselli-dotnet/0.41.0/en/first-api) |
| Realtime transport | `Tasselli.Realtime.SignalR` | [Reference](/tasselli-dotnet/0.41.0/en/api.tasselli.realtime.signalr) |
| Cron calculation | `Tasselli.Scheduling.Cronos` | [Background work](/tasselli-dotnet/0.41.0/en/background-work) |
| Connection dispatch and SMTP/Graph sending | `Tasselli.Mailing`, `Tasselli.Mailing.MailKit`, `Tasselli.Mailing.MicrosoftGraph` | [Outgoing mail](/tasselli-dotnet/0.41.0/en/mail-setup) |
| Reading IMAP mailboxes | `Tasselli.Mailing`, `Tasselli.Mailing.MailKit` | [Read a connected mailbox](/tasselli-dotnet/0.41.0/en/reading-mailboxes) |
| Gmail API sending, from one system mailbox or connected mailboxes | `Tasselli.Mailing.Google` | [Transactional mail](/tasselli-dotnet/0.41.0/en/transactional-mail), [connected Gmail](/tasselli-dotnet/0.41.0/en/connected-mail#gmail-mailboxes) |
| Mailboxes connected by consent | `Tasselli.Authentication.OpenIdConnect`, `Tasselli.Mailing`, and `Tasselli.Infrastructure` to store them | [Connect a mailbox by consent](/tasselli-dotnet/0.41.0/en/connecting-mailboxes) |
| Reading connected calendars, publishing to one of its own | `Tasselli.Calendars`, and `Tasselli.Calendars.Google` or `Tasselli.Calendars.MicrosoftGraph`; `Tasselli.Authentication.OpenIdConnect` to connect them, `Tasselli.Infrastructure` to store the consents | [Connect and read a calendar](/tasselli-dotnet/0.41.0/en/connecting-calendars), [publish events](/tasselli-dotnet/0.41.0/en/connecting-calendars#publish-events-to-a-calendar-of-its-own) |
| A push to one phone through Apple or Google, or to one browser | `Tasselli.Push` | [Send a push to a phone](/tasselli-dotnet/0.41.0/en/sending-push) |
| A page to try a push by hand, in development only | `Tasselli.Push.AspNetCore` | [Try a push](/tasselli-dotnet/0.41.0/en/sending-push#try-a-push) |
| Phones kept in your database behind opaque handles, with sending limits | `Tasselli.Push.EntityFrameworkCore` | [Keep phones behind handles](/tasselli-dotnet/0.41.0/en/sending-push#keep-phones-behind-handles) |
| Reviewed JSON-data templates | `Tasselli.Templating.Scriban` | [Mail composition](/tasselli-dotnet/0.41.0/en/connected-mail) |
| Validators and handler decorators | `Tasselli.Validation` | [Authoring](/tasselli-dotnet/0.41.0/en/authoring) |
| Progressive application MCP | `Tasselli.Mcp.Contracts`, `Tasselli.Mcp`, `Tasselli.Mcp.AspNetCore` | [MCP boundaries](/tasselli-dotnet/0.41.0/en/mcp) |
| Developer documentation MCP | `Tasselli.DeveloperMcp` tool | [MCP setup](/tasselli-dotnet/0.41.0/en/mcp) |
| Test helpers, for test projects only | `Tasselli.Testing` | [Test your product](/tasselli-dotnet/0.41.0/en/testing) |
| Source conventions | `Tasselli.Authoring`, `Tasselli.Authoring.Tool` | [Checks for contributors](/tasselli-dotnet/0.41.0/en/authoring) |
| Documentation export | `Tasselli.Documentation`, `Tasselli.Documentation.Tool` | [Content contract](/tasselli-dotnet/0.41.0/en/documentation) |

Consult the
[compiled reference](/tasselli-dotnet/0.41.0/en/api-reference) for exact public contracts.

## Ship the native library

`Tasselli.Infrastructure` depends on the `libsodium` package, which
`Argon2idPasswordHasher` uses. Every host that references it ships a native
file, with or without passwords. See the
[supported platforms](/tasselli-dotnet/0.41.0/en/passwords#run-the-hasher-on-your-platform).

- **Publish.** A publish for one platform adds one file: 583 KB on linux-x64,
  463 KB on win-x64, 1.7 MB on macOS. A portable publish adds the files of all
  platforms, 17.1 MB.
- **Single file.** The library stays beside the executable. Ship both, or set
  `IncludeNativeLibrariesForSelfExtract`, which puts it inside the executable
  and extracts it to disk at start.
- **Trimming.** The hasher works in a trimmed single file, tried on osx-arm64
  only. The [limits on trimming](/tasselli-dotnet/0.41.0/en/production#not-supported) for the rest of
  the host still apply.
- **Licence.** libsodium has the ISC licence, which asks for its copyright and
  permission notice in every copy. The Tasselli packages do not contain the
  file, but your application does: include the `LICENSE` file of the `libsodium`
  package in your notices. Visual Studio may ask you to accept the licence.
- **Security fixes.** The version Tasselli declares is a minimum. To take a
  fixed libsodium without waiting for a Tasselli release, reference a later
  version of the package. The hasher checks the library it loads. Follow the
  libsodium releases yourself: on 2026-12-21 the OSV database had no advisory
  for this package, although CVE-2025-69277 exists for the library, so an audit
  that relies on such a database can miss a flaw.
- **NSec.** The host gets one version of libsodium. NSec 25.4 allows only
  1.0.20.x, so restore reports NU1608, an error where warnings are errors. Move
  to NSec 26.4 or later.

## Keep product ownership visible

Tasselli does not own your customer directory, Company/Party model, accounting,
licenses, tenant provisioning or business recurrence. User registration, linking,
the lists of mailboxes and calendars and who may use them, outbox orchestration and effective tenant permissions
remain product integrations behind explicit ports.

The mailbox reader does not include a polling job, a webhook or a message store.
Cron calculation does not include durable scheduling. Generic confirmation DTOs
do not enforce a destructive action. These are deliberate boundaries, not
services enabled merely by adding a package.

## Upgrade deliberately

Read the changelog, update central versions/lockfiles and run your consumer's
build, real-provider/database tests and runtime acceptance checks. Do not rewrite
applied migrations or assume unchanged app bytes/receipts after a dependency
upgrade. [Troubleshooting](/tasselli-dotnet/0.41.0/en/troubleshooting#upgrading-a-consumer) covers the
verification sequence; the API reference and guides use the selected release.
