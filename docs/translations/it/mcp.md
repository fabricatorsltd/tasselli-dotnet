# Esporre funzionalità tramite MCP

Tieni separati la documentazione per sviluppatori e le operazioni
dell'applicazione su server diversi. Hanno identità, confini di fiducia e
policy di accesso ai dati differenti.

## Server della documentazione per sviluppatori

Tasselli.DeveloperMcp è uno strumento .NET stdio di sola lettura. Espone un
catalogo di documentazione incorporato e verificato. Non può ispezionare file
locali arbitrari, risolvere segreti di runtime o agire sui dati dei clienti. Il
catalogo incorporato esistente non è ancora stato sostituito dal nuovo
pacchetto completo della documentazione.

## Server dell'applicazione

Tasselli.Mcp usa l'SDK MCP ufficiale. I contributi tipizzati dichiarano i
descrittori delle funzionalità e i contratti di esecuzione. La discovery e il
dispatch progressivi mantengono piccola la superficie esterna degli strumenti:
individua le funzionalità pertinenti, poi chiamane una con argomenti tipizzati
espliciti. Limita i risultati della discovery; non riversare all'avvio nel
contesto del client ogni schema dell'app.

Il prodotto deve fornire il collegamento al chiamante e l'autorizzazione degli
strumenti. Ricontrolla i diritti al momento del dispatch, compresi attivazione
dell'app, licenze, ambito tenant o azienda, quote, assurance richiesta e
approvazioni. La discovery non è una concessione di autorizzazione.

## Trasporto

Tasselli.Mcp.AspNetCore mappa un HTTP Streamable autenticato e senza stato.
Configura l'autenticazione e le policy dell'host prima di mapparlo. Un
connettore non è un'app nativa fidata solo perché può ottenere un token OAuth.

## Telemetria

Disponibile dalla **0.35.0**. Tasselli si sottoscrive al meter e alla sorgente
`Tasselli.Mcp` e al meter e alla sorgente `Experimental.ModelContextProtocol`
dell'SDK MCP in ogni host che chiama `AddTasselliObservability` (vedi
[osservabilità](doc:observability#know-what-tasselli-records)). Nessuna
telemetria registra una stringa fornita dal chiamante: i nomi degli strumenti
sono id di catalogo oppure `unknown` e ogni altro tag appartiene a un insieme
chiuso.

### Span

| Span | Tag |
| --- | --- |
| `execute_tool {tool}`, figlio dello span `tools/call call_tool` dell'SDK | `gen_ai.operation.name` = `execute_tool`; `gen_ai.tool.name`; `tasselli.mcp.caller.kind`; `error.type` in caso di errore |
| `tasselli.mcp.catalog.search` | `tasselli.mcp.caller.kind`, `tasselli.mcp.search.result_count`; `error.type` in caso di errore |
| `tasselli.mcp.transport` | `tasselli.mcp.transport.outcome`, `tasselli.mcp.caller.kind`; `error.type` in caso di errore |

`tasselli.mcp.caller.kind` vale `anonymous`, `session`, `credential` o `other`;
il tipo deriva solo dal principal, mai da tenant, client, account o ambito.
`tasselli.mcp.transport.outcome` vale `allowed`, `unauthenticated`,
`forbidden`, `body_too_large` o `failed`. `error.type` è un codice di rifiuto
(`Mcp.InvalidArguments`, `Mcp.ToolUnavailable`, `Mcp.ContractChanged`,
`Mcp.OperationKeyRequired`, `Mcp.ResultTooLarge` e, per le ricerche,
`Mcp.InvalidSearch` e `Mcp.CatalogChanged`) oppure il nome completo del tipo
di eccezione. Ogni rifiuto ora lascia uno span in errore, una metrica e un log
Warning.

**Rinominati nella 0.35.0.** Lo span `mcp.tool.call` ora è
`execute_tool {tool}` e il tag `mcp.tool.name` ora è `gen_ai.tool.name`, come
nelle convenzioni OpenTelemetry per gli strumenti di AI generativa. Il tag
viene impostato prima dell'autorizzazione, quindi una chiamata rifiutata porta
il suo id di catalogo oppure `unknown`. Aggiorna le query sulle tracce e i
dashboard che usano i vecchi nomi.

I warning sono `MCP tool {ToolId} refused with {Reason}`,
`MCP tool {ToolId} failed with {ErrorType}`,
`MCP catalog search refused with {Reason}` e
`MCP catalog search failed with {ErrorType}`. Una chiamata annullata non
scrive nulla.

### Metriche

| Strumento | Unità | Tag |
| --- | --- | --- |
| `tasselli.mcp.tool.calls` | `{call}` | `gen_ai.tool.name`, `tasselli.mcp.caller.kind`, `tasselli.mcp.call.outcome` (`success`, `refused`, `failed`, `cancelled`), `error.type` |
| `tasselli.mcp.tool.call.duration` | `s` | gli stessi |
| `tasselli.mcp.tool.result.size` | `By` | `gen_ai.tool.name`, `tasselli.mcp.caller.kind` |
| `tasselli.mcp.refusals` | `{refusal}` | `tasselli.mcp.operation` (`call`, `search`, `transport`), `tasselli.mcp.refusal.reason`, `tasselli.mcp.caller.kind` e, per le chiamate, lo strumento |
| `tasselli.mcp.catalog.searches` | `{search}` | `tasselli.mcp.caller.kind`, `tasselli.mcp.call.outcome`, `error.type` |
| `tasselli.mcp.transport.requests` | `{request}` | `tasselli.mcp.caller.kind`, `tasselli.mcp.transport.outcome` |

L'istogramma della durata delle chiamate ha bucket da 10 ms a 300 s.

**Cardinalità.** Il tag dello strumento assume un valore per ogni strumento
del catalogo, al massimo 10000 più `unknown`. Con un catalogo grande,
eliminalo con una view sugli stessi provider OpenTelemetry; non aggiungere una
seconda configurazione:

```csharp
builder.Services
    .AddOpenTelemetry()
    .WithMetrics(metrics =>
        metrics.AddView(
            instrument =>
                instrument.Meter.Name == "Tasselli.Mcp"
                && instrument.Name is "tasselli.mcp.tool.calls"
                    or "tasselli.mcp.tool.call.duration"
                    or "tasselli.mcp.tool.result.size"
                ? new MetricStreamConfiguration
                {
                    TagKeys =
                    [
                        "tasselli.mcp.caller.kind",
                        "tasselli.mcp.call.outcome",
                        "error.type",
                    ],
                }
                : null));
```

Gli span mantengono il nome dello strumento.

### La telemetria dell'SDK

L'SDK aggiunge `mcp.server.operation.duration` e `mcp.server.session.duration`
e i propri span. I suoi tag includono `mcp.session.id` e `jsonrpc.request.id`,
e la sua descrizione di stato coincide con il codice `Mcp.*` di un rifiuto.
Entrambi i valori identificano una sessione o una richiesta, non una persona;
eliminali nella tua pipeline se la tua policy li considera identificativi.

### Rifiuti di autenticazione

`AddTasselliMcpHttp` avvolge l'`IPolicyEvaluator` registrato. Quando la
decisione per un endpoint MCP è challenge o forbid, registra uno span
`tasselli.mcp.transport` con esito `unauthenticated` o `forbidden`, il tipo di
chiamante e `error.type`, più un conteggio in `tasselli.mcp.transport.requests`
e uno in `tasselli.mcp.refusals`. La risposta non cambia. I gestori dei
risultati di autorizzazione dell'host possono essere registrati in qualsiasi
ordine, e `AddTasselliAuthorizationResults` può venire prima o dopo; i rifiuti
vengono comunque registrati.

Due limiti:

- Un `IPolicyEvaluator` dell'host registrato **dopo** `AddTasselliMcpHttp`
  sostituisce il decoratore. La sua risposta resta e la telemetria va persa.
  Registra il tuo per primo.
- Un rifiuto scritto da un middleware personalizzato prima di
  `UseAuthorization` non è coperto.

## Contratto dei contributi

Le nostre app e quelle di terze parti seguono le stesse regole di
contribuzione. Mantieni stabili gli ID degli strumenti e con prefisso
publisher/app, convalida input limitati, restituisci errori sicuri e registra
nell'audit il lavoro rilevante al confine della transazione proprietaria.

Approfondisci con le [porte MCP](doc:api.tasselli.mcp.contracts),
l'[API del dispatcher](doc:api.tasselli.mcp) e i
[requisiti di autenticazione forte](doc:strong-authentication).
