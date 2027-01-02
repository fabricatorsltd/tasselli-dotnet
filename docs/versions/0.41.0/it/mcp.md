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

### Scope di uno strumento

`RequiredScopes` fa parte del contratto che un client legge. Tasselli lo controlla
solo quando il tuo `IMcpCallerBinder` dice quali scope ha il chiamante. Ogni scope di
una credenziale o di una chiave API è un claim a sé, e le due usano tipi di claim diversi:

```csharp
public Task<McpCaller> BindAsync(ClaimsPrincipal principal, CancellationToken ct) =>
    Task.FromResult(new McpCaller(principal, ScopeKeyOf(principal))
    {
        GrantedScopes = ScopesOf(principal),
    });

private static ImmutableArray<string>? ScopesOf(ClaimsPrincipal principal)
{
    bool Has(string type) => principal.HasClaim(claim => claim.Type == type);
    ImmutableArray<string> Values(string type) =>
        [.. principal.FindAll(type).Select(claim => claim.Value)];

    // AddTasselliCredentialBearer: personal and service credentials.
    if (Has(CredentialHttpDefaults.IdClaim))
    {
        return Values(CredentialHttpDefaults.ScopeClaim);
    }
    // The API keys of consumers.
    if (Has(TasselliClaimTypes.KeyId))
    {
        return Values(TasselliClaimTypes.Scope);
    }
    // A session has no scopes. Any other caller is granted none.
    return Has(InteractiveSessionDefaults.SessionIdClaim) ? null : [];
}
```

Uno strumento i cui `RequiredScopes` non sono tutti in `GrantedScopes` resta allora
fuori dalla ricerca e risponde `Mcp.ToolUnavailable` a una chiamata; sugli altri
decide ancora `IMcpToolAuthorization`. `GrantedScopes` null significa che nessuno ha
controllato gli scope e che il controllo è tuo, quindi restituisci null solo per un tipo
di chiamante che non ha scope, qui una sessione. A ogni altro chiamante dai un elenco:
vuoto significa nessuno scope, e restano solo gli strumenti senza `RequiredScopes`.
Aggiungi un caso per ogni altro schema che il tuo endpoint accetta.

### Costo di una ricerca

Una ricerca interroga `IMcpToolAuthorization` una volta per ogni strumento trovato,
qualunque sia la dimensione della pagina, perché la revisione copre tutti gli
strumenti che il chiamante può vedere. Registra la porta con `AddScoped`, leggi i
diritti del chiamante una volta e rispondi dalla memoria. Non conservarli per la
richiesta successiva, che deve vedere un diritto revocato. Limita anche la frequenza
dell'endpoint, come sotto.

## Trasporto

Tasselli.Mcp.AspNetCore mappa un HTTP Streamable autenticato e senza stato.
Configura l'autenticazione e le policy dell'host prima di mapparlo. Un
connettore non è un'app nativa fidata solo perché può ottenere un token OAuth.

La specifica MCP chiede a un server di controllare l'header `Origin`, che un browser
invia e gli altri client no. Tasselli non conosce le tue origini, quindi rifiuta le
altre prima dell'endpoint, soprattutto quando la policy accetta un cookie:

```csharp
string[] origins = ["https://assistant.example.com"];
app.Use((http, next) =>
{
    string? origin = http.Request.Headers.Origin;
    if (
        http.Request.Path.StartsWithSegments("/mcp")
        && origin is not null
        && !origins.Contains(origin)
    )
    {
        http.Response.StatusCode = StatusCodes.Status403Forbidden;
        return Task.CompletedTask;
    }
    return next(http);
});
app.UseRateLimiter(); // after UseRouting, or the policy does not apply
app.MapTasselliMcp("/mcp", "mcp").RequireRateLimiting("mcp");
```

## Telemetria

Tasselli si sottoscrive al meter e alla sorgente
`Tasselli.Mcp` e al meter e alla sorgente `Experimental.ModelContextProtocol`
dell'SDK MCP in ogni host che chiama `AddTasselliObservability` (vedi
[osservabilità](/tasselli-dotnet/0.41.0/en/observability#know-what-tasselli-records)). Nessuna
telemetria registra una stringa fornita dal chiamante: i nomi degli strumenti
sono id di catalogo oppure `unknown` e ogni altro tag appartiene a un insieme
chiuso. Gli span e le metriche dell'SDK vengono filtrati con la stessa regola,
come descritto in "La telemetria dell'SDK".

### Span

| Span | Tag |
| --- | --- |
| `execute_tool {tool}`, figlio dello span `tools/call call_tool` dell'SDK | `gen_ai.operation.name` = `execute_tool`; `gen_ai.tool.name`; `tasselli.mcp.caller.kind`; `error.type` in caso di errore |
| `tasselli.mcp.catalog.search` | `tasselli.mcp.caller.kind`, `tasselli.mcp.search.result_count`; `error.type` in caso di errore |
| `tasselli.mcp.transport` | `tasselli.mcp.transport.outcome`, `tasselli.mcp.caller.kind`; `error.type` in caso di errore |

`tasselli.mcp.caller.kind` vale `anonymous`, `session`, `credential` o `other`;
il tipo deriva solo dal principal, mai da tenant, client, account o ambito.
`tasselli.mcp.transport.outcome` vale `allowed`, `unauthenticated`,
`forbidden`, `body_too_large`, `failed` o `cancelled`. `cancelled` indica che
il client se n'è andato durante la richiesta; non è un errore e non scrive
log. `error.type` è un codice di rifiuto (`Mcp.InvalidArguments`,
`Mcp.ToolUnavailable`, `Mcp.ContractChanged`, `Mcp.OperationKeyRequired`,
`Mcp.ResultTooLarge` e, per le ricerche, `Mcp.InvalidSearch` e
`Mcp.CatalogChanged`), un esito di trasporto per una richiesta rifiutata,
oppure il nome del tipo di eccezione senza namespace, come
`InvalidOperationException`. Ogni rifiuto ora lascia uno span in errore, una
metrica e un log Warning.

Lo span è `execute_tool {tool}` e il tag è `gen_ai.tool.name`, come nelle
convenzioni OpenTelemetry per gli strumenti di AI generativa. Il tag viene
impostato prima dell'autorizzazione, quindi una chiamata rifiutata porta il suo
id di catalogo oppure `unknown`.

I warning sono `MCP tool {ToolId} refused with {Reason}`,
`MCP tool {ToolId} failed with {ErrorType}`,
`MCP catalog search refused with {Reason}` e
`MCP catalog search failed with {ErrorType}` e, per una richiesta di
trasporto rifiutata, `MCP transport request refused with {Reason}`, dove il
motivo è l'esito del trasporto. Una chiamata annullata non scrive nulla.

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
L'istogramma della dimensione dei risultati ha bucket da 256 B fino a
262144 B, il limite dei risultati; un risultato rifiutato perché troppo grande
finisce oltre l'ultimo bucket.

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
e i propri span. Così com'è, l'SDK vi inserisce ciò che il chiamante ha
inviato: il nome dello span è `{method} {nome dello strumento o del prompt}`, e
il nome dello strumento, il nome del prompt, l'URI della risorsa, l'id della
richiesta e il messaggio di errore o l'output dello strumento finiscono nei tag
e nella descrizione di stato. `AddTasselliObservability` filtra entrambi prima
di qualsiasi exporter:

- Gli span mantengono solo `mcp.method.name`, `gen_ai.tool.name`,
  `gen_ai.operation.name`, `mcp.protocol.version`, `network.transport`,
  `network.protocol.name`, `error.type` e `rpc.response.status_code`. Un
  metodo o una versione del protocollo che l'SDK non definisce diventa
  `_OTHER`; uno strumento diverso da `search_tools` o `call_tool` diventa
  `unknown`. Il nome dello span viene
  ricostruito da questi valori, ad esempio `tools/call call_tool`. Uno span in
  errore mantiene lo stato senza descrizione. `mcp.session.id`,
  `jsonrpc.request.id`, `gen_ai.prompt.name` e `mcp.resource.uri` vengono
  rimossi.
- Le metriche mantengono solo `gen_ai.operation.name`, `network.transport`,
  `network.protocol.name`, `error.type` e `rpc.response.status_code`. Una
  view non può mappare i valori, quindi `mcp.method.name`, `gen_ai.tool.name`
  e `mcp.protocol.version` vengono tolti dalle metriche: l'SDK
  registra un metodo sconosciuto con il testo del chiamante. Le chiamate agli
  strumenti restano distinguibili con `gen_ai.operation.name` =
  `execute_tool`.
- I log la cui categoria inizia con `ModelContextProtocol` mantengono
  nell'export OTLP solo categoria, livello, id dell'evento e id di traccia.
  A ogni livello l'SDK scrive nome e versione del client, il metodo, l'id della
  richiesta e messaggi di eccezione che citano il nome dello strumento, quindi
  corpo, messaggio formattato, attributi ed eccezione vengono rimossi. La
  console e gli altri sink Serilog ricevono comunque l'evento intero.

I filtri agiscono solo nei provider che configura `AddTasselliObservability`;
una seconda configurazione OpenTelemetry non li riceve. Il filtro dei log vale
solo per gli exporter di log aggiunti dopo `AddTasselliObservability` sullo
stesso provider, e un exporter aggiunto prima riceve il record intero; con
l'export OTLP dei log disattivato Tasselli non aggiunge alcun filtro, perché
non esporta log.

### Contesto di traccia del chiamante

L'SDK prosegue la traccia indicata in `params._meta.traceparent` e
`tracestate`. Così qualsiasi chiamante potrebbe unirsi alle nostre tracce,
scegliere la decisione di campionamento e mettere il testo del suo
`tracestate` su ogni span sottostante. `MapTasselliMcp` rimuove `traceparent`,
`tracestate`, `baggage`, `Correlation-Context` e `Request-Id` da
`params._meta` prima che l'SDK legga il corpo, quindi lo span dell'SDK si
annida sotto `tasselli.mcp.transport` e segue la traccia e la
[policy di fiducia](/tasselli-dotnet/0.41.0/en/observability#trust-incoming-trace-context) della
richiesta HTTP. Quella policy vale solo quando l'host registra la correlazione
delle richieste, con `AddTasselliRequestCorrelation` o
`AddTasselliHttpDiagnostics`; senza, il propagatore predefinito di ASP.NET Core
accetta le intestazioni `traceparent` e `baggage` del chiamante. Gli altri campi
di `_meta` restano. Per lasciare che i chiamanti proseguano la loro traccia, ad
esempio un agente che gestisci tu:

```csharp
app.MapTasselliMcp("/mcp", "mcp", trustCallerTraceContext: true);
```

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
  Registra il tuo per primo. All'avvio l'host scrive un Warning quando
  succede.
- Un rifiuto scritto da un middleware personalizzato prima di
  `UseAuthorization` non è coperto.

## Contratto dei contributi

Le nostre app e quelle di terze parti seguono le stesse regole di
contribuzione. Mantieni stabili gli ID degli strumenti e con prefisso
publisher/app, convalida input limitati, restituisci errori sicuri e registra
nell'audit il lavoro rilevante al confine della transazione proprietaria.

Approfondisci con le [porte MCP](/tasselli-dotnet/0.41.0/en/api.tasselli.mcp.contracts),
l'[API del dispatcher](/tasselli-dotnet/0.41.0/en/api.tasselli.mcp) e i
[requisiti di autenticazione forte](/tasselli-dotnet/0.41.0/en/strong-authentication).
