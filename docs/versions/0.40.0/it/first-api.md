# Crea la tua prima API

Realizza un piccolo servizio HTTP .NET 10 con JSON in cultura invariante, log
strutturati e un documento OpenAPI. Il tutorial usa i pacchetti pubblicati della
versione 0.40.0. Puoi seguirlo senza database, provider di identità, collector o
frontend.

## Prima di iniziare

Installa un SDK .NET 10 e completa [la configurazione del feed NuGet](/tasselli-dotnet/0.40.0/en/getting-started#configure-package-sources).
Conserva la credenziale per la lettura dei pacchetti nel provider di credenziali
o nell'ambiente di esecuzione. L'applicazione usa pacchetti NuGet e può essere
creata senza il repository dei sorgenti.

## Crea l'applicazione

```sh
dotnet new web --framework net10.0 --name FirstApi
dotnet add FirstApi package Tasselli.Kernel.AspNetCore --version 0.40.0
dotnet add FirstApi package Tasselli.OpenApi --version 0.40.0
dotnet add FirstApi package Tasselli.Observability --version 0.40.0
```

Sostituisci `FirstApi/Program.cs` con il programma completo qui sotto.

```csharp
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;
using Tasselli.Observability;
using Tasselli.OpenApi;
using Microsoft.AspNetCore.Builder;

TasselliRuntime.UseInvariantCulture();
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddTasselliRuntimeDefaults();
builder.Services.AddTasselliOpenApi("First Tasselli API");
builder.AddTasselliObservability(options =>
{
    options.ServiceName = "first-api";
    options.ServiceVersion = "1.0.0";
});

await using var app = builder.Build();
app.MapGet("/hello", () => new
{
    service = "first-api",
    amount = 1234.56m,
    timestamp = TimeProvider.System.GetUtcNow(),
});
app.MapTasselliOpenApi();
await app.RunAsync();
```

Il processo imposta la cultura invariante prima di creare l'host. Il JSON a
runtime richiede valori numerici JSON e timestamp con offset esplicito. Le
preferenze di visualizzazione sono indipendenti. Il nome del servizio nei log
identifica questa applicazione. La versione del pacchetto identifica la sua
dipendenza da Tasselli.

## Avvia e prova l'API

```sh
dotnet run --project FirstApi --no-launch-profile -- --urls http://localhost:5200 --environment Development
```

Apri `/hello` all'indirizzo `http://localhost:5200` o invia la richiesta con un
client HTTP. La risposta contiene `service: "first-api"`, il numero JSON
`1234.56` e il timestamp corrente con offset. Il timestamp varia. I separatori
e l'interpretazione dei decimali sono indipendenti dalla lingua del computer.

Apri `/openapi/v1.json` per lo schema leggibile dalle macchine e `/scalar` per
l'interfaccia del riferimento API. Il documento include `GET /hello`. La console
dell'applicazione mostra i log in JSON strutturato con l'identità del servizio
configurata.

Il runner di verifica compila questo stesso sorgente come applicazione
indipendente che usa i pacchetti, quindi prova JSON, OpenAPI e Scalar con richieste
HTTP reali. L'endpoint è pubblico e serve a mostrare il funzionamento del servizio.
L'esempio lascia al prodotto l'autenticazione e il modello dei tenant.

## Comportamento in produzione

Ferma il processo e riavvialo con `--environment Production`. `/hello` continua
a funzionare. Per esporre OpenAPI e Scalar serve una scelta esplicita. L'impostazione
predefinita protegge schema e interfaccia. Se li abiliti in produzione, proteggili
entrambi con la stessa policy di prodotto, oppure
[pubblicali per tutti](/tasselli-dotnet/0.40.0/en/host-compatibility#publish-a-written-contract).

L'esempio non invia telemetria a un collector esterno. Quando vuoi abilitarla,
configura un endpoint OTLP attendibile. Consulta [l'osservabilità](/tasselli-dotnet/0.40.0/en/observability).
Per verificare i log puoi lasciare disattivate le misurazioni nelle risposte, che
richiedono [ambiente e permessi dedicati](/tasselli-dotnet/0.40.0/en/authorization).

## Aggiungi una funzionalità alla volta

| Esigenza | Prosegui con |
| --- | --- |
| Accesso da browser, PWA o Capacitor | [Scelta del percorso di autenticazione](/tasselli-dotnet/0.40.0/en/authentication-paths) |
| Lingua e fuso orario del client | [Impostazioni di runtime](/tasselli-dotnet/0.40.0/en/runtime-defaults) e [presentazione](/tasselli-dotnet/0.40.0/en/presentation-localization) |
| Invio tramite SMTP o Microsoft 365 | [Configurazione della posta in uscita](/tasselli-dotnet/0.40.0/en/mail-setup) |
| Più moduli con un modello EF condiviso | [Composizione della persistenza](/tasselli-dotnet/0.40.0/en/module-persistence) |
| Modelli di lettura in cache | [Uso sicuro della cache](/tasselli-dotnet/0.40.0/en/caching) |

Consulta [le responsabilità dei pacchetti](/tasselli-dotnet/0.40.0/en/packages). Quando aggiungi
un adattatore, il prodotto continua a gestire utenti, tabelle, permessi, job in
background e flussi di lavoro.
