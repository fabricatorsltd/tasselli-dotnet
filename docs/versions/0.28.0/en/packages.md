# Choose packages by responsibility

Use the smallest dependency surface needed by each layer. The current family is
0.28.0; pin an explicit release and keep its packages aligned. Installing an
adapter does not configure middleware, credentials, data, jobs or access policy.

## Start with the code's role

| Layer | Package | Boundary |
| --- | --- | --- |
| Domain/shared values | `Fabricators.Kernel` | Results/errors and identity primitives; no DI, EF or ASP.NET dependency |
| Use cases/contracts | `Fabricators.Application` | CQRS and provider-neutral ports; product orchestration remains yours |
| HTTP host | `Fabricators.Kernel.AspNetCore` | Explicit HTTP/session-adjacent security bindings, endpoints, module composition and presentation |
| Relational integration | `Fabricators.Infrastructure` | EF repositories/model contributions/factories and existing compatibility adapters |

For a first host, use the [API tutorial](/dotnet-foundation/0.28.0/en/first-api). A console/cache integration
can start with [the independent consumer](/dotnet-foundation/0.28.0/en/getting-started). Add an EF provider
only in the integration layer that actually needs it.

## Add a capability

| Capability | Package(s) | Integration path |
| --- | --- | --- |
| Strong authentication and local sessions | `Fabricators.Authentication`, `Fabricators.Authentication.AspNetCore`, `Fabricators.Authentication.EntityFrameworkCore` | [Choose authentication](/dotnet-foundation/0.28.0/en/authentication-paths) |
| Google/Apple/Microsoft sign-in | `Fabricators.Authentication.OpenIdConnect` | [BFF and OIDC](/dotnet-foundation/0.28.0/en/bff-authentication) |
| Operation audit trail (since 0.27.0) | `Fabricators.Auditing`, `Fabricators.Auditing.EntityFrameworkCore`, `Fabricators.Auditing.AspNetCore` | [Reference](/dotnet-foundation/0.28.0/en/api.fabricators.auditing) |
| Intrusion detection (since 0.28.0) | `Fabricators.Detection`, `Fabricators.Detection.EntityFrameworkCore`, `Fabricators.Detection.AspNetCore` | [Decoys and alerts](/dotnet-foundation/0.28.0/en/intrusion-detection) |
| Security drill CLI (since 0.28.0) | `Fabricators.Detection.Drill.Tool` | [Drill](/dotnet-foundation/0.28.0/en/security-drill) |
| Protected persisted secrets | `Fabricators.Security.DataProtection`, `Fabricators.Security.DataProtection.EntityFrameworkCore` | [Key ring and runtime secrets](/dotnet-foundation/0.28.0/en/secret-protection) |
| Cache without EF | `Fabricators.Caching.FusionCache` | [Scope and invalidation](/dotnet-foundation/0.28.0/en/caching) |
| Structured logs and OTLP | `Fabricators.Observability` | [Observability](/dotnet-foundation/0.28.0/en/observability) |
| HTTP/EF timing | `Fabricators.Observability.AspNetCore`, `Fabricators.Observability.EntityFrameworkCore` | [Disclosure authorization](/dotnet-foundation/0.28.0/en/authorization) |
| OpenAPI and Scalar | `Fabricators.OpenApi` | [First API](/dotnet-foundation/0.28.0/en/first-api) |
| Realtime transport | `Fabricators.Realtime.SignalR` | [Reference](/dotnet-foundation/0.28.0/en/api.fabricators.realtime.signalr) |
| Cron calculation | `Fabricators.Scheduling.Cronos` | [Background work](/dotnet-foundation/0.28.0/en/background-work) |
| Connection dispatch and SMTP/Graph sending | `Fabricators.Mailing`, `Fabricators.Mailing.MailKit`, `Fabricators.Mailing.MicrosoftGraph` | [Outgoing mail](/dotnet-foundation/0.28.0/en/mail-setup) |
| Gmail API system sending (since 0.22.0) | `Fabricators.Mailing.Google` | [Transactional mail](/dotnet-foundation/0.28.0/en/transactional-mail) |
| Reviewed JSON-data templates | `Fabricators.Templating.Scriban` | [Mail composition](/dotnet-foundation/0.28.0/en/connected-mail) |
| Validators and handler decorators | `Fabricators.Validation` | [Authoring](/dotnet-foundation/0.28.0/en/authoring) |
| Progressive application MCP | `Fabricators.Mcp.Contracts`, `Fabricators.Mcp`, `Fabricators.Mcp.AspNetCore` | [MCP boundaries](/dotnet-foundation/0.28.0/en/mcp) |
| Developer documentation MCP | `Fabricators.DeveloperMcp` tool | [MCP setup](/dotnet-foundation/0.28.0/en/mcp) |
| Source conventions | `Fabricators.Authoring`, `Fabricators.Authoring.Tool` | [Checks for contributors](/dotnet-foundation/0.28.0/en/authoring) |
| Documentation export | `Fabricators.Documentation`, `Fabricators.Documentation.Tool` | [Content contract](/dotnet-foundation/0.28.0/en/documentation) |

Consult the
[compiled reference](/dotnet-foundation/0.28.0/en/api-reference) for exact public contracts.

## Keep product ownership visible

Foundation does not own your customer directory, Company/Party model, accounting,
licenses, tenant provisioning or business recurrence. User registration, linking,
mail OAuth storage/refresh, outbox orchestration and effective tenant permissions
remain product integrations behind explicit ports.

Incoming Graph/IMAP reader contracts do not include a polling/webhook engine.
Cron calculation does not include durable scheduling. Generic confirmation DTOs
do not enforce a destructive action. These are deliberate boundaries, not
services enabled merely by adding a package.

## Upgrade deliberately

Read the changelog, update central versions/lockfiles and run your consumer's
build, real-provider/database tests and runtime acceptance checks. Do not rewrite
applied migrations or assume unchanged app bytes/receipts after a dependency
upgrade. [Troubleshooting](/dotnet-foundation/0.28.0/en/troubleshooting#upgrading-a-consumer) covers the
verification sequence; the API reference and guides use the selected release.
