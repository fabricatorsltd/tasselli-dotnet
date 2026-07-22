# Fabricators .NET Foundation

Shared, domain-agnostic .NET kernel for Fabricators products, published as versioned NuGet
packages. Consumers upgrade
deliberately instead of chasing another product's source (ADR-003, in the `fabchat` repo).

## Packages

| Package | Contains | Depends on |
|---------|----------|------------|
| `Fabricators.Kernel` | `Result`/`Error`, `ErrorType`, error polymorphism registry, domain events, `AggregateRoot`, `Email` | nothing (no ASP.NET, DI, or EF) |
| `Fabricators.Kernel.AspNetCore` | `Result`-to-HTTP mapping, `ErrorHttpStatus` hook, `IModule` | `Fabricators.Kernel`, ASP.NET Core |
| `Fabricators.Application` | CQRS markers/handlers, `IRepository<T>`, `ICacheService`, `ITimeZoneContext` | `Fabricators.Kernel` |
| `Fabricators.Infrastructure` | `EfRepositoryBase`, `FusionCacheService`, `IDomainEventsDispatcher` | `Fabricators.Application`, EF Core, FusionCache |

All four version together while `MAJOR` is `0`. Version lives in `Directory.Build.props`.

## Extensibility

The kernel stays closed to edits when a product adds error shapes:

- **New error category / HTTP status.** A product declares an `Error` subtype with a stable
  `Code` and registers its status through `ErrorHttpStatus.Configure` (consulted before the
  generic default table; return `null` to fall through). No enum edit.
- **Serializing a product error's extra members.** Register the subtype with
  `ErrorPolymorphism.Register(...)` and call `options.AddErrorPolymorphism()` once during JSON
  setup. Registration is mandatory: STJ fails serialization on an unregistered `Error` subtype.

## Consuming (cross-org)

Packages are on GitHub Packages under `fabricatorsltd`. GitHub Packages requires auth for
NuGet even for public packages, and a consuming repo in another org cannot use its automatic
`GITHUB_TOKEN`, so authenticate with a read-scoped PAT or a GitHub App token. Never commit the
token: reference it through an env var in `nuget.config`.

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

## Build

```
dotnet build -c Release
dotnet test  -c Release
```

Publishing is automated: push a `v*` tag (matching the `Directory.Build.props` version) and
the `Publish` workflow builds, tests, packs, and pushes to the `fabricatorsltd` feed.
