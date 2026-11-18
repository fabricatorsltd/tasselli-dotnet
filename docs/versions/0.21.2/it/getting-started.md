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
dotnet add package Fabricators.Caching.FusionCache --version 0.21.2
```

Sostituisci Program.cs con questo esempio completo. Il runner di verifica
compila ed esegue esattamente questo sorgente con i pacchetti NuGet, fuori dal
checkout e senza riferimenti a progetti.

```csharp
using Fabricators.Application.Services;
using Fabricators.Caching.FusionCache;
using Microsoft.Extensions.Options;
using ZiggyCreatures.Caching.Fusion;

using var cacheProvider = new FusionCache(Options.Create(new FusionCacheOptions()));
ICacheService cache = new FusionCacheService(cacheProvider);
await cache.SetAsync("quickstart:message", "Hello from the cache", TimeSpan.FromMinutes(1));
string? message = await cache.GetOrDefaultAsync<string>("quickstart:message");
Console.WriteLine(message);
```

L'output atteso è `Hello from the cache`. La cache è locale al processo. Al riavvio
il valore si perde. Puoi eseguire l'esempio senza database, host ASP.NET o cache
esterna.

## Integra la cache in un host

Registra AddFabricatorsCache nell'host attendibile e inietta ICacheService. Ricava
gli identificativi di tenant, azienda e app dal contesto autorizzato sul server,
senza accettare l'ambito della cache da un corpo JSON arbitrario. La cache è locale
per impostazione predefinita. Configura esplicitamente la condivisione della cache
e l'invalidazione tra repliche nel deployment.

Prosegui con [la tua prima API](/dotnet-foundation/0.21.2/en/first-api), [la scelta degli adattatori](/dotnet-foundation/0.21.2/en/packages)
e [l'uso sicuro della cache](/dotnet-foundation/0.21.2/en/caching).
