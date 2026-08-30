# fabricators .NET foundation

Shared, domain-agnostic .NET kernel for fabricators products, published as versioned NuGet
packages. Consumers upgrade
deliberately instead of chasing another product's source (ADR-003, in the `fabchat` repo).

## Packages

| Package | Contains | Depends on |
|---------|----------|------------|
| `Fabricators.Kernel` | `Result`/`Error`, error polymorphism, domain events, machine-consumer identity/claims | nothing (no ASP.NET, DI, or EF) |
| `Fabricators.Kernel.AspNetCore` | Result-to-HTTP mapping, API-key authentication, scope authorization, rate-limit partitioning | `Fabricators.Kernel`, ASP.NET Core |
| `Fabricators.Application` | CQRS markers, repositories, batch-upsert and API-consumer contracts | `Fabricators.Kernel` |
| `Fabricators.Infrastructure` | EF repositories/upserts, domain-event dispatch, API-key storage/cache/rotation, FusionCache | `Fabricators.Application`, EF Core, FusionCache |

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
builder.Services.AddFabricatorsApiKeys<MirrorDbContext>(
    static db => db.ApiConsumers,
    static db => db.ApiKeys);
builder.Services.AddAuthentication()
    .AddApiKey(ApiKeyDefaults.AuthenticationScheme, static _ => { });
builder.Services.AddApiScopeAuthorization();

app.MapGet("/v1/football/fixtures", GetFixtures)
    .RequireApiScope("sport:football:read");
```

`AddFabricatorsApiKeys` registers a hosted lifecycle that hydrates the snapshot
before host startup completes, refreshes it on `RefreshInterval`, and persists
coalesced `LastUsedUtc` observations off the request path. A failed initial
hydration stops startup. Later store failures may use the last good snapshot only
until `MaximumStaleAge`; after that all key resolution fails closed. In a
replicated API, explicit issue/revoke invalidation is local to the process and the
other replicas converge on their next refresh.

The EF configurations intentionally do not ship a migration: each service applies
them to its own context, schema and migration history. Key issuance and revocation
are administrative operations; do not expose them from an unauthenticated API.

## Build

```
dotnet build -c Release
dotnet test  -c Release
```

Publishing is automated: push a `v*` tag (matching the `Directory.Build.props` version) and
the `Publish` workflow builds, tests, packs, and pushes to the `fabricatorsltd` feed.
