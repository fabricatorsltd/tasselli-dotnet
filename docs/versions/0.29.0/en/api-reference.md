# Read the API reference

The package pages in this section describe the compiled public API of version
0.29.0. Use them alongside a task guide: signatures identify available contracts,
while guides explain ordering, authority, ownership and failure behavior.

## Find the right package

| Task | Guide | Reference |
| --- | --- | --- |
| Start an HTTP host | [First API](/tasselli-dotnet/0.29.0/en/first-api) | [Kernel ASP.NET Core](/tasselli-dotnet/0.29.0/en/api.tasselli.kernel.aspnetcore), [OpenAPI](/tasselli-dotnet/0.29.0/en/api.tasselli.openapi) |
| Browser/native sessions | [Choose authentication](/tasselli-dotnet/0.29.0/en/authentication-paths) | [Authentication](/tasselli-dotnet/0.29.0/en/api.tasselli.authentication), [HTTP adapter](/tasselli-dotnet/0.29.0/en/api.tasselli.authentication.aspnetcore) |
| Provider sign-in | [BFF integration](/tasselli-dotnet/0.29.0/en/bff-authentication) | [OIDC adapter](/tasselli-dotnet/0.29.0/en/api.tasselli.authentication.openidconnect) |
| Runtime outgoing mail | [Mail setup](/tasselli-dotnet/0.29.0/en/mail-setup) | [MailKit](/tasselli-dotnet/0.29.0/en/api.tasselli.mailing.mailkit), [Graph](/tasselli-dotnet/0.29.0/en/api.tasselli.mailing.microsoftgraph) |
| Module model/factory | [Persistence composition](/tasselli-dotnet/0.29.0/en/module-persistence) | [Infrastructure](/tasselli-dotnet/0.29.0/en/api.tasselli.infrastructure) |
| Locale, timezone and JSON | [Presentation](/tasselli-dotnet/0.29.0/en/presentation-localization) | [Kernel](/tasselli-dotnet/0.29.0/en/api.tasselli.kernel), [HTTP registration](/tasselli-dotnet/0.29.0/en/api.tasselli.kernel.aspnetcore) |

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
`/tasselli/releases/0.29.0/`. They are public documentation data, not an
application authorization endpoint. See [the export contract](/tasselli-dotnet/0.29.0/en/documentation)
for schemas, hashes and renderer responsibilities.
