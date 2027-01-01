# Choose packages by responsibility

Use the smallest dependency surface needed by each layer. Pin an explicit release and keep its packages aligned. Installing an
adapter does not configure middleware, credentials, data, jobs or access policy.

Stable releases are available from nuget.org. Use the fabricators GitHub
Packages feed for prereleases. See [package sources](doc:getting-started#configure-package-sources).
The packages carry no provenance attestation: nuget.org signs each package again, so the
digest of an attestation made before the upload would not match the file you download.

## Start with the code's role

| Layer | Package | Boundary |
| --- | --- | --- |
| Domain/shared values | `Tasselli.Kernel` | Results/errors and identity primitives; no DI, EF or ASP.NET dependency |
| Use cases/contracts | `Tasselli.Application` | CQRS and provider-neutral ports; product orchestration remains yours |
| HTTP host | `Tasselli.Kernel.AspNetCore` | Explicit HTTP/session-adjacent security bindings, endpoints, module composition and presentation |
| Relational integration | `Tasselli.Infrastructure` | EF repositories/model contributions/factories and existing compatibility adapters |

The [package map](doc:package-map) shows every package and what it uses.
For a first host, use the [API tutorial](doc:first-api). A console/cache integration
can start with [the independent consumer](doc:getting-started). Add an EF provider
only in the integration layer that actually needs it.

## Add a capability

| Capability | Package(s) | Integration path |
| --- | --- | --- |
| Strong authentication and local sessions | `Tasselli.Authentication`, `Tasselli.Authentication.AspNetCore`, `Tasselli.Authentication.EntityFrameworkCore` | [Choose authentication](doc:authentication-paths) |
| Google/Apple/Microsoft sign-in | `Tasselli.Authentication.OpenIdConnect` | [BFF and OIDC](doc:bff-authentication) |
| Signed calls between the services of a product | `Tasselli.Authentication.AspNetCore` | [Sign the calls between your services](doc:signed-calls) |
| Operation audit trail | `Tasselli.Auditing`, `Tasselli.Auditing.EntityFrameworkCore`, `Tasselli.Auditing.AspNetCore` | [Reference](doc:api.tasselli.auditing) |
| Per-tenant databases | `Tasselli.Tenancy.EntityFrameworkCore` | [Tenant databases](doc:tenant-databases) |
| Catalog of the tenants with a database each, and the router over it | `Tasselli.Tenancy.Catalog.EntityFrameworkCore` | [A database per tenant](doc:tenant-databases#a-database-per-tenant) |
| Rows of many tenants in one database | `Tasselli.Tenancy.Rows.EntityFrameworkCore` | [Keep each tenant's data apart](doc:tenant-isolation) |
| Recovery after a restore, backup health check and file check | `Tasselli.Recovery`, `Tasselli.Recovery.EntityFrameworkCore` | [Recover after a restore](doc:recovery-after-restore) |
| Notification inbox routes, hub and one-click unsubscribe route | `Tasselli.Notifications.AspNetCore` | [Notifications](doc:notifications#http-routes) |
| Document presence routes and hub, with the service and stores in `Tasselli.Infrastructure` | `Tasselli.Presence.AspNetCore` | [Document presence](doc:presence#http-routes) |
| Search across modules and usage memory routes, with the services and stores in `Tasselli.Infrastructure` | `Tasselli.Search.AspNetCore` | [Search and usage memory](doc:search#register-search) |
| Outbound webhooks to tenants | `Tasselli.Webhooks`, `Tasselli.Webhooks.EntityFrameworkCore`, `Tasselli.Webhooks.AspNetCore` | [Send webhooks to your tenants](doc:outbound-webhooks) |
| Inbound webhook verification and receipts | `Tasselli.Webhooks`, `Tasselli.Webhooks.AspNetCore`, `Tasselli.Webhooks.EntityFrameworkCore` | [Receive webhooks](doc:inbound-webhooks) |
| Requests run once with an `Idempotency-Key` | `Tasselli.Authentication.AspNetCore`, `Tasselli.Infrastructure` | [Run a request once](doc:idempotency-key) |
| Workflows drawn at run time: definitions, the store that moves entities, and the routes of an editor | `Tasselli.Workflows`, `Tasselli.Workflows.EntityFrameworkCore`, `Tasselli.Workflows.AspNetCore` | [Let administrators draw your workflows](doc:workflows) |
| Intrusion detection | `Tasselli.Detection`, `Tasselli.Detection.EntityFrameworkCore`, `Tasselli.Detection.AspNetCore` | [Decoys and alerts](doc:intrusion-detection) |
| Security drill CLI | `Tasselli.Detection.Drill.Tool` | [Drill](doc:security-drill) |
| Offline audit export verification CLI | `Tasselli.Auditing.Tool` | [Verify an export](doc:audit-trail#verify-an-export) |
| Protected persisted secrets | `Tasselli.Security.DataProtection`, `Tasselli.Security.DataProtection.EntityFrameworkCore` | [Key ring and runtime secrets](doc:secret-protection) |
| Opaque tokens with an expiry and protected cursors | `Tasselli.Security.DataProtection` | [Opaque tokens](doc:opaque-tokens) |
| Cache without EF | `Tasselli.Caching.FusionCache` | [Scope and invalidation](doc:caching) |
| Structured logs and OTLP | `Tasselli.Observability` | [Observability](doc:observability) |
| HTTP/EF timing | `Tasselli.Observability.AspNetCore`, `Tasselli.Observability.EntityFrameworkCore` | [Disclosure authorization](doc:authorization) |
| OpenAPI and Scalar | `Tasselli.OpenApi` | [First API](doc:first-api) |
| Realtime transport | `Tasselli.Realtime.SignalR` | [Reference](doc:api.tasselli.realtime.signalr) |
| Cron calculation | `Tasselli.Scheduling.Cronos` | [Background work](doc:background-work) |
| Connection dispatch and SMTP/Graph sending | `Tasselli.Mailing`, `Tasselli.Mailing.MailKit`, `Tasselli.Mailing.MicrosoftGraph` | [Outgoing mail](doc:mail-setup) |
| Reading IMAP mailboxes | `Tasselli.Mailing`, `Tasselli.Mailing.MailKit` | [Read a connected mailbox](doc:reading-mailboxes) |
| Gmail API sending, from one system mailbox or connected mailboxes | `Tasselli.Mailing.Google` | [Transactional mail](doc:transactional-mail), [connected Gmail](doc:connected-mail#gmail-mailboxes) |
| Mailboxes connected by consent | `Tasselli.Authentication.OpenIdConnect`, `Tasselli.Mailing`, and `Tasselli.Infrastructure` to store them | [Connect a mailbox by consent](doc:connecting-mailboxes) |
| Reading connected calendars, publishing to one of its own | `Tasselli.Calendars`, and `Tasselli.Calendars.Google` or `Tasselli.Calendars.MicrosoftGraph`; `Tasselli.Authentication.OpenIdConnect` to connect them, `Tasselli.Infrastructure` to store the consents | [Connect and read a calendar](doc:connecting-calendars), [publish events](doc:connecting-calendars#publish-events-to-a-calendar-of-its-own) |
| A push to one phone through Apple or Google, or to one browser | `Tasselli.Push` | [Send a push to a phone](doc:sending-push) |
| A page to try a push by hand, in development only | `Tasselli.Push.AspNetCore` | [Try a push](doc:sending-push#try-a-push) |
| Phones kept in your database behind opaque handles, with sending limits | `Tasselli.Push.EntityFrameworkCore` | [Keep phones behind handles](doc:sending-push#keep-phones-behind-handles) |
| Reviewed JSON-data templates | `Tasselli.Templating.Scriban` | [Mail composition](doc:connected-mail) |
| Validators and handler decorators | `Tasselli.Validation` | [Authoring](doc:authoring) |
| Progressive application MCP | `Tasselli.Mcp.Contracts`, `Tasselli.Mcp`, `Tasselli.Mcp.AspNetCore` | [MCP boundaries](doc:mcp) |
| Developer documentation MCP | `Tasselli.DeveloperMcp` tool | [MCP setup](doc:mcp) |
| Test helpers, for test projects only | `Tasselli.Testing` | [Test your product](doc:testing) |
| Source conventions | `Tasselli.Authoring`, `Tasselli.Authoring.Tool` | [Checks for contributors](doc:authoring) |
| Documentation export | `Tasselli.Documentation`, `Tasselli.Documentation.Tool` | [Content contract](doc:documentation) |

Consult the
[compiled reference](doc:api-reference) for exact public contracts.

## Ship the native library

`Tasselli.Infrastructure` depends on the `libsodium` package, which
`Argon2idPasswordHasher` uses. Every host that references it ships a native
file, with or without passwords. See the
[supported platforms](doc:passwords#run-the-hasher-on-your-platform).

- **Publish.** A publish for one platform adds one file: 583 KB on linux-x64,
  463 KB on win-x64, 1.7 MB on macOS. A portable publish adds the files of all
  platforms, 17.1 MB.
- **Single file.** The library stays beside the executable. Ship both, or set
  `IncludeNativeLibrariesForSelfExtract`, which puts it inside the executable
  and extracts it to disk at start.
- **Trimming.** The hasher works in a trimmed single file, tried on osx-arm64
  only. The [limits on trimming](doc:production#not-supported) for the rest of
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
upgrade. [Troubleshooting](doc:troubleshooting#upgrading-a-consumer) covers the
verification sequence; the API reference and guides use the selected release.
