# Tasselli

Reusable .NET building blocks for application backends (tassel.li).

[Italiano](README.it.md)

Tasselli helps you assemble APIs and workers from small NuGet packages.
Start with shared primitives or provider-neutral contracts, then add the adapters
you need. Your application owns its domain, policies, database migrations and deployment.

## Packages

| Area | Packages and capabilities |
| --- | --- |
| Core | `Tasselli.Kernel` for results and errors, `Tasselli.Application` for application contracts |
| Web and persistence | `Tasselli.Kernel.AspNetCore` for endpoints and HTTP integration, `Tasselli.Infrastructure` for EF Core persistence |
| Identity and security | `Tasselli.Authentication`, `Tasselli.Security.DataProtection`, `Tasselli.Auditing` and `Tasselli.Detection` |
| Integrations and tooling | Caching, mail, templates, observability, realtime, scheduling, validation, OpenAPI, MCP and documentation tools |

See the [package guide](docs/content/packages.md) for the full catalog.

## Quickstart

With the .NET SDK and the default nuget.org source, create a console app and add the kernel:

```sh
dotnet new console -n TasselliQuickstart
cd TasselliQuickstart
dotnet add package Tasselli.Kernel
```

Replace `Program.cs` with the following, then run `dotnet run`:

```csharp
using Tasselli.Kernel.Common;

var result = Result.Success("Hello from Tasselli");
Console.WriteLine(result.Value);
```

## Compatibility

Tasselli targets .NET 10. The kernel needs no database. EF Core support varies by
module across PostgreSQL, SQL Server and SQLite. See the
[provider coverage table](docs/engineering/persistence-rules.md) before choosing a store.

## Documentation

- [Documentation portal](https://docs.fabricators.dev/)
- [Getting started and package sources](docs/content/getting-started.md)
- [Build your first API](docs/content/first-api.md)
- [Source guides](docs/content/overview.md) and [capability status](docs/feature-status.md)
- [Release and upgrade notes](CHANGELOG.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to propose a change and verify it.

### Build

Use the SDK in [global.json](global.json). Run `./scripts/verify.sh` on Linux or macOS,
or `scripts\verify.cmd` on Windows. The gate checks formatting, builds, tests, packages,
independent consumers and documentation export. [CI](.github/workflows/ci.yaml) runs
the full export and determinism checks on macOS and keeps documentation tests and
tool startup checks on Linux and Windows.

## Security

Report vulnerabilities privately to [support@tassel.li](mailto:support@tassel.li). See [SECURITY.md](SECURITY.md) for supported versions and what to include.

## License

[Mozilla Public License 2.0 (MPL-2.0)](LICENSE).
