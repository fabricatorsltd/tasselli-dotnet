# Installa i tuoi primi pacchetti Foundation

Ripristina un pacchetto indicando la versione e usa l'interfaccia della cache
in un'applicazione console. Potrai iniettare la stessa interfaccia in un worker
o in un'API.

## Prerequisiti

Usa .NET 10. Se contribuisci al codice sorgente, usa la versione esatta dell'SDK
indicata in global.json. GitHub Packages richiede l'autenticazione anche se i
metadati del pacchetto sono pubblici. Ottieni una credenziale autorizzata per la
lettura dei pacchetti dal gestore di segreti della tua organizzazione e tienila
fuori dal repository, dalla cronologia della shell e dalla documentazione.

## Configura le origini dei pacchetti

Configura il mapping delle origini NuGet. Assegna Fabricators.* al feed fabricators
e le dipendenze pubbliche a nuget.org. Fornisci le credenziali a runtime tramite
il provider di credenziali di NuGet o NuGetPackageSourceCredentials_fabricators. Il
nome dell'origine deve corrispondere alla configurazione. Tieni il token fuori
dagli argomenti dei comandi.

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

## Crea l'applicazione e ripristina i pacchetti

```sh
dotnet new console --framework net10.0
dotnet add package Fabricators.Caching.FusionCache --version 0.18.0
dotnet add package Fabricators.Mcp.Contracts --version 0.18.0
```

L'esempio seguente è il programma di test indipendente che il repository usa per
verificare i pacchetti. Il runner di verifica lo compila e lo esegue con gli
archivi NuGet, fuori dal checkout e senza riferimenti a progetti.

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

Il valore atteso dopo la scrittura e la lettura della cache è "ok". Il programma
stampa il nome completo dell'interfaccia di contributo MCP. Il riferimento
aggiuntivo ai contratti verifica anche che l'applicazione possa usare i pacchetti
senza introdurre dipendenze da EF o ASP.NET.

## Integra la cache in un host

Registra AddFabricatorsCache nell'host attendibile e inietta ICacheService. Ricava
gli identificativi di tenant, azienda e app dal contesto autorizzato sul server,
senza accettare l'ambito della cache da un corpo JSON arbitrario. La cache è locale
per impostazione predefinita. Configura esplicitamente la condivisione della cache
e l'invalidazione tra repliche nel deployment.

Prosegui con [la scelta degli adattatori](/dotnet-foundation/0.18.0/en/packages) e [l'uso sicuro della cache](/dotnet-foundation/0.18.0/en/caching).
