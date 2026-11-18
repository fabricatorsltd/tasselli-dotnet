# Read the API reference

The package pages in this section describe the compiled public API of version
0.21.3. Use them alongside a task guide: signatures identify available contracts,
while guides explain ordering, authority, ownership and failure behavior.

## Find the right package

| Task | Guide | Reference |
| --- | --- | --- |
| Start an HTTP host | [First API](/dotnet-foundation/0.21.3/en/first-api) | [Kernel ASP.NET Core](/dotnet-foundation/0.21.3/en/api.fabricators.kernel.aspnetcore), [OpenAPI](/dotnet-foundation/0.21.3/en/api.fabricators.openapi) |
| Browser/native sessions | [Choose authentication](/dotnet-foundation/0.21.3/en/authentication-paths) | [Authentication](/dotnet-foundation/0.21.3/en/api.fabricators.authentication), [HTTP adapter](/dotnet-foundation/0.21.3/en/api.fabricators.authentication.aspnetcore) |
| Provider sign-in | [BFF integration](/dotnet-foundation/0.21.3/en/bff-authentication) | [OIDC adapter](/dotnet-foundation/0.21.3/en/api.fabricators.authentication.openidconnect) |
| Runtime outgoing mail | [Mail setup](/dotnet-foundation/0.21.3/en/mail-setup) | [MailKit](/dotnet-foundation/0.21.3/en/api.fabricators.mailing.mailkit), [Graph](/dotnet-foundation/0.21.3/en/api.fabricators.mailing.microsoftgraph) |
| Module model/factory | [Persistence composition](/dotnet-foundation/0.21.3/en/module-persistence) | [Infrastructure](/dotnet-foundation/0.21.3/en/api.fabricators.infrastructure) |
| Locale, timezone and JSON | [Presentation](/dotnet-foundation/0.21.3/en/presentation-localization) | [Kernel](/dotnet-foundation/0.21.3/en/api.fabricators.kernel), [HTTP registration](/dotnet-foundation/0.21.3/en/api.fabricators.kernel.aspnetcore) |

## Interpret what is generated

Each package page lists compiler-resolved kinds and signatures, available XML
summaries, parameter descriptions and return documentation. An empty description
means no authored summary exists; the generator does not invent behavior. A type
appearing here does not mean every surrounding product workflow is implemented.

For example, mailbox reader contracts exist without incoming synchronization,
and confirmation errors exist without a generic destructive-action endpoint.
Check the guide's availability and ownership statements before building on a DTO.

## Keep versions aligned

The package family versions together while major is zero. Keep the reference,
NuGet dependencies and running host on the intended release. Preserve older
version routes when publishing a new portal version; a link to a previous contract
must not silently open the newest one.

The versioned catalog, API, search and example JSON downloads are available under
`/foundation/releases/0.21.3/`. They are public documentation data, not an
application authorization endpoint. See [the export contract](/dotnet-foundation/0.21.3/en/documentation)
for schemas, hashes and renderer responsibilities.
