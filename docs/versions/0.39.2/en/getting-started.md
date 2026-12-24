# Install your first Tasselli packages

Goal: restore an explicitly versioned package and use the cache port in a console
application. The same port can later be injected into a worker or API.

## Prerequisites

Use .NET 10. Source contributors use the exact SDK in global.json.

## Configure package sources

Use nuget.org for stable Tasselli releases and their public dependencies. The
consumer example uses the default nuget.org source.

For a prerelease, use GitHub Packages under `fabricatorsltd` and pin the
explicit prerelease version instead. GitHub Packages requires authentication
even when package metadata is public. Obtain an approved package-read
credential from your organization's secret provider. Keep it out of repository
files, shell history and command arguments.

For the prerelease configuration, map Tasselli.* to the fabricators feed and
public dependencies to nuget.org. Supply credentials at runtime through NuGet's
credential provider or NuGetPackageSourceCredentials_fabricators. The source name
must match your configuration. Never interpolate a token into a command argument.

```xml
<configuration>
  <packageSources>
    <clear />
    <add key="fabricators"
         value="https://nuget.pkg.github.com/fabricatorsltd/index.json" />
    <add key="public" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="fabricators"><package pattern="Tasselli.*" /></packageSource>
    <packageSource key="public"><package pattern="*" /></packageSource>
  </packageSourceMapping>
</configuration>
```

## Create and restore the consumer

```sh
dotnet new console --framework net10.0
dotnet add package Tasselli.Caching.FusionCache --version 0.39.2
```

Replace Program.cs with this complete example. The verification runner compiles
and executes this exact source against NuGet packages outside the checkout,
without project references.

```csharp
using Tasselli.Application.Services;
using Tasselli.Caching.FusionCache;
using Microsoft.Extensions.Options;
using ZiggyCreatures.Caching.Fusion;

using var cacheProvider = new FusionCache(Options.Create(new FusionCacheOptions()));
ICacheService cache = new FusionCacheService(cacheProvider);
await cache.SetAsync("quickstart:message", "Hello from the cache", TimeSpan.FromMinutes(1));
string? message = await cache.GetOrDefaultAsync<string>("quickstart:message");
Console.WriteLine(message);
```

Expected output: `Hello from the cache`. This is process-local storage; restarting
the process loses the value. No database, ASP.NET host or external cache is required.

## Move into a real host

Register AddTasselliCache in the trusted host and inject ICacheService. Derive
tenant, company and app identifiers from authorized server context. Do not accept
cache scope from an arbitrary JSON body. The default is local cache; shared cache
and invalidation across replicas require explicit deployment configuration:
AddTasselliCache uses the IFusionCache the host registered with AddFusionCache,
before or after it, and adds a local one only when there is none. Tasselli then
shares the host's default cache, so a host-wide clear removes its entries too.

Next: [create your first API](/tasselli-dotnet/0.39.2/en/first-api), [select adapters](/tasselli-dotnet/0.39.2/en/packages)
and [cache safely](/tasselli-dotnet/0.39.2/en/caching).
