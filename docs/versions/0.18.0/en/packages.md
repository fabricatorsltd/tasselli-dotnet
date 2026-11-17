# Choose packages by responsibility

Start with the smallest dependency surface your code needs. Domain code should
not reference a transport or database provider just to return an error or publish
a domain event.

## Core layers

| Package | Use it for | Boundary |
| --- | --- | --- |
| Fabricators.Kernel | Results, errors, value objects, domain events and identity primitives | No DI, EF or ASP.NET dependency |
| Fabricators.Application | CQRS, repository and provider-neutral service ports | Product orchestration contracts |
| Fabricators.Kernel.AspNetCore | HTTP errors, antiforgery, authenticated forwarded IP, API-key scheme and scopes, approved-assembly endpoints, ordered modules | Explicit middleware and policies |
| Fabricators.Infrastructure | EF repositories/upserts, module model hook, API-key and refresh-session persistence | Consumer context and migrations |

## Released optional adapters

Release 0.13.0 also provides `Fabricators.Security.DataProtection` and
`Fabricators.Security.DataProtection.EntityFrameworkCore`; see
[secret protection and runtime SMTP](/dotnet-foundation/0.18.0/en/secret-protection). These adapters are
not included in the published 0.12.0 feed.

| Responsibility | Package |
| --- | --- |
| EF-free cache implementation | Fabricators.Caching.FusionCache |
| Worker logs and telemetry | Fabricators.Observability |
| HTTP diagnostics | Fabricators.Observability.AspNetCore |
| Database command duration | Fabricators.Observability.EntityFrameworkCore |
| OpenAPI and Scalar | Fabricators.OpenApi |
| Notification transport | Fabricators.Realtime.SignalR |
| Cron next-occurrence calculation | Fabricators.Scheduling.Cronos |
| SMTP submission | Fabricators.Mailing.MailKit |
| Reviewed JSON-data templates | Fabricators.Templating.Scriban |
| Selected validator and handler registration | Fabricators.Validation |
| MCP contribution ports | Fabricators.Mcp.Contracts |
| Progressive MCP dispatch | Fabricators.Mcp |
| Protected Streamable HTTP | Fabricators.Mcp.AspNetCore |
| Developer documentation server | Fabricators.DeveloperMcp |
| Analyzer profile | Fabricators.Authoring |
| Layout-checking tool | Fabricators.Authoring.Tool |

## Authentication and documentation in 0.7.0

Fabricators.Authentication and its ASP.NET Core and EF adapters implement
strong authentication and the shared session lifecycle. Fabricators.Documentation and
Fabricators.Documentation.Tool provide this headless documentation pipeline.
These optional packages are supplied together in 0.7.0; they were absent in 0.6.0.

## Connected mail in 0.8.0

Fabricators.Mailing adds connection dispatch and shared MIME composition.
Fabricators.Mailing.MicrosoftGraph provides a separate Graph sender; the MailKit
adapter adds connection-bound SMTP password/XOAUTH2 while retaining old APIs.
Application owns the provider-free connection/token/reader ports. Incoming readers,
OAuth consent/acquisition/storage and product outbox orchestration remain separate.
Read the [connection and outcome contract](/dotnet-foundation/0.18.0/en/connected-mail)
before composing the adapters.

## Product ownership

Keep Company, Party, licenses and accounting rules in the product. Keep generic
provider integration and security primitives in foundation. Product apps contribute
through reviewed contracts; they do not scan arbitrary assemblies, install
process-global providers or invent their own identity authority.

See [generated Kernel API](/dotnet-foundation/0.18.0/en/api.fabricators.kernel),
[Application API](/dotnet-foundation/0.18.0/en/api.fabricators.application) and
[cache API](/dotnet-foundation/0.18.0/en/api.fabricators.caching.fusioncache).

## API credentials in 0.10.0

Application contains pure credential ports. Authentication provides personal/M2M
credential services; Authentication.AspNetCore provides bearer and client_credentials
transport. Read the [ownership and IP contract](/dotnet-foundation/0.18.0/en/api-credentials).
