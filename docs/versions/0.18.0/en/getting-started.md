# Install your first foundation packages

Goal: restore an explicitly versioned package and use the cache port in a console
application. The same port can later be injected into a worker or API.

## Prerequisites

Use .NET 10. Source contributors use the exact SDK in global.json. GitHub Packages
requires authentication even when package metadata is public. Obtain an approved
package-read credential from your organization's secret provider; do not put its
value in repository files, shell history or this documentation.

## Configure package sources

Use NuGet source mapping: Fabricators.* belongs to the fabricators feed and public
dependencies belong to nuget.org. Supply credentials at runtime through NuGet's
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
    <packageSource key="fabricators"><package pattern="Fabricators.*" /></packageSource>
    <packageSource key="public"><package pattern="*" /></packageSource>
  </packageSourceMapping>
</configuration>
```

## Create and restore the consumer

```sh
dotnet new console --framework net10.0
dotnet add package Fabricators.Caching.FusionCache --version 0.18.0
dotnet add package Fabricators.Mcp.Contracts --version 0.18.0
```

The following example is the repository's independent package-consumer fixture.
The verification runner compiles and executes it against packed NuGet archives
outside the checkout, without project references.

```csharp
using Fabricators.Application.Services;
using Fabricators.Caching.FusionCache;
using Fabricators.Mcp.Contracts;
using Fabricators.Kernel.Common;
using Fabricators.Kernel.Common.Pagination;
using Microsoft.Extensions.Options;
using ZiggyCreatures.Caching.Fusion;
using System.Globalization;
using System.Text.Json;
if (args.Length == 1)
    CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(args[0]);
var jsonDefaults = new JsonSerializerOptions(JsonSerializerDefaults.Web);
FoundationRuntime.ConfigureJson(jsonDefaults);
var technical = JsonSerializer.Serialize(new
{
    amount = 1234.56m,
    at = new DateTimeOffset(2026, 11, 16, 14, 0, 0, TimeSpan.FromHours(2))
}, jsonDefaults);
if (technical != "{\"amount\":1234.56,\"at\":\"2026-11-16T14:00:00+02:00\"}")
    throw new Exception("Technical serialization changed with culture/timezone.");
var utcJsonDefaults = new JsonSerializerOptions(JsonSerializerDefaults.Web);
FoundationRuntime.ConfigureJson(utcJsonDefaults, new JsonTimeOptions { NormalizeOutputToUtc = true });
if (JsonSerializer.Serialize(new DateTimeOffset(2026, 11, 16, 14, 0, 0, TimeSpan.FromHours(2)), utcJsonDefaults)
    != "\"2026-11-16T12:00:00+00:00\"")
    throw new Exception("Explicit UTC-only timestamp output was not applied.");
FoundationRuntime.UseInvariantCulture();
if (CultureInfo.CurrentCulture != CultureInfo.InvariantCulture
    || CultureInfo.CurrentUICulture != CultureInfo.InvariantCulture
    || await Task.Run(() => 1234.56m.ToString()) != "1234.56")
    throw new Exception("Invariant process defaults did not reach workers.");
using var fusion = new FusionCache(Options.Create(new FusionCacheOptions()));
ICacheService cache = new FusionCacheService(fusion);
var key = new CacheScope("tenant", "company", "maker.app").Key("probe");
await cache.SetAsync(key, "ok", TimeSpan.FromSeconds(30));
if (await cache.GetOrDefaultAsync<string>(key) != "ok") throw new Exception();
Console.WriteLine(typeof(IMcpToolContribution).FullName);
Console.WriteLine(typeof(Fabricators.Application.Mailing.IMailboxReader).FullName);
Result<PaginationRequest> parsed = PaginationParser.Parse(new(Page: 2, PageSize: 2));
var pageRequest = (PageRequest)parsed.Value;
var rangeRequest = (RangeRequest)PaginationParser.Parse(new(From: 2, To: 4)).Value;
if (pageRequest.Offset != rangeRequest.Offset)
    throw new Exception("Pagination bounds differ.");
var page = OffsetPage<int>.FromWindow(pageRequest, [3, 4, 5]);
if (!page.HasMore || page.TotalCount is not null || page.Items.Count != 2)
    throw new Exception("Pagination look-ahead failed.");
var cursorRequest = (CursorRequest)PaginationParser.Parse(new(Limit: 2)).Value;
var cursorPage = CursorPage<int>.FromWindow(cursorRequest, [3, 4, 5],
    value => "row-" + value);
if (cursorPage.NextCursor != "row-4") throw new Exception("Cursor skipped a row.");
```

Expected result: the cache round trip returns "ok" and the program prints the
fully qualified MCP contribution interface name. The extra contracts reference
also verifies that this consumer does not acquire EF or ASP.NET dependencies.

## Move into a real host

Register AddFabricatorsCache in the trusted host and inject ICacheService. Derive
tenant, company and app identifiers from authorized server context. Do not accept
cache scope from an arbitrary JSON body. The default is local cache; shared cache
and invalidation across replicas require explicit deployment configuration.

Next: [select adapters](/dotnet-foundation/0.18.0/en/packages) and [cache safely](/dotnet-foundation/0.18.0/en/caching).
