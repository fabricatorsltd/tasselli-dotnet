# Analizzare i tempi delle richieste al backend

Correla log strutturati e tracce ed esponi il contributo del server a un
futuro pannello sulle prestazioni della pagina senza divulgare query SQL o
input sensibili.

## Configurare l'host

AddTasselliObservability configura il formato JSON compatto di Serilog,
la correlazione delle tracce e le risorse OpenTelemetry. Fornisci ServiceName
e ServiceVersion. Ogni exporter OTLP si attiva con OtlpEndpoint o con le
variabili `OTEL_*` standard; vedi
[scegliere dove vanno i dati di telemetria](/tasselli-dotnet/0.41.0/en/observability#choose-where-telemetry-goes).
Un worker che produce log può usare questo pacchetto indipendentemente dagli
adattatori ASP.NET o EF.

AddTasselliHttpDiagnostics e UseTasselliRequestDiagnosticsWithPolicy aggiungono
misurazioni delle richieste. L'interceptor EF facoltativo misura la durata
dei comandi senza raccogliere testo SQL o parametri. Aggiungi span di dominio
per le operazioni di prodotto significative ed escludi dai nomi degli span
il contenuto dei documenti, le credenziali e gli identificatori dei clienti.

## Correlare le richieste

Ogni risposta di un host che chiama
AddTasselliHttpDiagnostics o AddTasselliRequestCorrelation contiene
`X-Tasselli-TraceId`; anche `UseTasselliRequestDiagnosticsWithPolicy` la imposta
sulle risposte che gestisce. Ogni corpo di errore di Tasselli contiene lo stesso
valore nel membro di primo livello `traceId`. Il valore è il trace id W3C di 32
caratteri esadecimali dell'activity corrente. Se la richiesta non ha una traccia
W3C, si usa `HttpContext.TraceIdentifier`. Il middleware di correlazione lo
fissa con `TasselliTraceId.Pin` all'inizio della richiesta, così un handler
eseguito sotto un'altra traccia non può rendere diversi corpo e intestazione.
Mostralo nelle pagine di errore e
chiedi agli utenti di citarlo, come un Ray ID di Cloudflare. Identifica una sola
traccia e non contiene dati dell'utente.

| Corpo di errore | Forma |
| --- | --- |
| Errori di `ToApiResult`, inclusa la convalida | `{ "isSuccess": false, "value": null, "error": { ... }, "traceId": "..." }` |
| Challenge e forbid della chiave API, rifiuto antiforgery | la stessa envelope |
| `UseTasselliExceptionHandler` | la stessa envelope, 500 `General.Unexpected`, 4xx `General.BadRequest` o l'errore di una `IClientErrorException` |
| Rifiuti di sessione, credenziali, OIDC e presentazione | il membro `code` o `error` esistente più `traceId` |

Per le eccezioni non gestite chiama `app.UseTasselliExceptionHandler()` come
primo elemento della pipeline. Il corpo non contiene mai il messaggio o il tipo
dell'eccezione. Per impostazione predefinita ASP.NET Core continua a registrare
nei log l'eccezione completa, messaggio incluso. Passa
`new TasselliExceptionHandlerOptions { Logging = TasselliExceptionLogging.Redacted }`
per registrare invece un Error il cui messaggio contiene solo i tipi
dell'eccezione e delle eccezioni interne, il `traceId` e i relativi stack trace,
oppure `TasselliExceptionLogging.None` per non registrare nulla. L'evento
Redacted viene scritto dentro lo scope di logging della richiesta, quindi le
proprietà dello scope, come il percorso della richiesta, restano associate.
Entrambi sopprimono la diagnostica del gestore delle
eccezioni di ASP.NET Core: il suo log, il suo evento diagnostico
`HandledException` e il tag `error.type` sulle metriche delle richieste.
Entrambi tengono inoltre lontane da ASP.NET Core e dal server
due eccezioni che
altrimenti verrebbero registrate per intero, messaggio incluso
(`Microsoft.AspNetCore.Diagnostics.ExceptionHandlerMiddleware` eventi 1
`UnhandledException` e 3 `Exception`, `Microsoft.AspNetCore.Server.Kestrel`
evento 13 `ApplicationError`, in ASP.NET Core 10):

- Un'eccezione generata dopo l'avvio della risposta interrompe la richiesta,
  quindi il client vede una risposta troncata come in modalità Full. Redacted la
  registra come `Unhandled exception {ExceptionTypes} in trace {TraceId} after
  the response started; request aborted`. L'eccezione non arriva più
  all'hosting, quindi lo span del server e la metrica della richiesta mantengono
  lo stato già inviato, di solito 200. Tasselli imposta su entrambi
  `error.type` al nome completo del tipo dell'eccezione e assegna allo span lo
  stato Error, senza mai il messaggio.
- Un errore del gestore Tasselli stesso risponde con un 500 vuoto, oppure
  interrompe la richiesta se il gestore ha già avviato la risposta, come fa
  Kestrel in modalità Full, con le intestazioni `no-store` e `no-cache` del
  gestore delle eccezioni di ASP.NET Core. Redacted registra `Exception handler
  failed with {ExceptionTypes}` accanto all'eccezione originale redatta. La
  metrica e lo span ricevono lo stesso `error.type` e lo stato Error per
  l'eccezione originale.

Nel percorso dopo l'avvio della risposta, un abort del client, cioè una
`OperationCanceledException` o una `IOException` dopo l'attivazione di
`RequestAborted`, arriva comunque ad ASP.NET Core, che lo registra a livello
Debug senza l'eccezione. Il log delle richieste di
`UseTasselliRequestDiagnosticsWithPolicy` continua a registrare il nome del tipo
dell'eccezione, come Error. A parte quelle intestazioni di cache, la risposta è la
stessa in ogni modalità.

Un client può chiudere la connessione con un reset a metà del corpo di una
richiesta. Il server può segnalarlo al codice che legge il corpo un istante prima
che si attivi `RequestAborted`. In ogni modalità Tasselli allora lo aspetta, al
massimo per un secondo, così ASP.NET Core vede un abort del client: lo registra a
livello Debug, con stato 499 se la risposta non era iniziata. Se non segue nessun
abort, l'eccezione è non gestita come le altre.

Alcune richieste possono ancora finire come eccezione non gestita anche se il client
se n'è andato: con HTTP/1.1, quelle il cui client chiude la connessione senza reset
prima che il corpo sia arrivato tutto; con HTTP/2, di rado, quelle che il client
annulla tenendo aperta la connessione.

Non coperti: un servizio `IExceptionHandler` registrato da te, un middleware
posto prima di `UseTasselliExceptionHandler`, le callback
`Response.OnStarting` e `Response.OnCompleted`, che Kestrel esegue e registra da
sé come evento 13 con l'eccezione completa, e gli eventi di eccezione che il tracing OpenTelemetry
registra quando abiliti `RecordException`. Se uno di questi può contenere dati
personali, scarta quelle voci nella pipeline di logging, per esempio nella
callback Serilog di `AddTasselliObservability`:

```csharp
builder.AddTasselliObservability(
    options => options.ServiceName = "orders",
    logger => logger.Filter.ByExcluding(entry =>
        entry.Exception is not null
        && entry.Properties.TryGetValue("SourceContext", out LogEventPropertyValue? source)
        && source is ScalarValue { Value: string category }
        && (category.StartsWith("Microsoft.AspNetCore.Diagnostics", StringComparison.Ordinal)
            || category.StartsWith("Microsoft.AspNetCore.Server", StringComparison.Ordinal))));
```

Il filtro scarta l'intera voce, non solo il messaggio, quindi mantieni Redacted
per conservare l'evento Tasselli per le eccezioni che il gestore vede.
Un'eccezione che implementa `IClientErrorException` con un `ClientError` non
null riceve quell'errore e il relativo stato invece di un 500. Un 404 prodotto
da un errore di questo tipo riceve risposta anche quando il corpo della risposta
è bufferizzato.
`StrongAuthenticationException` lo fa solo per due codici, ovunque vengano
generati: 403 `Authentication.SessionRestricted`, per esempio da
`SessionIdentity.RequireUnrestricted` o `LiftRestrictionAsync`, e 401
`Authentication.StepUpRequired`, per esempio da `RequireAssurance`, come negli
endpoint delle sessioni. Ogni altro codice resta un 500. Il challenge del bearer delle credenziali mantiene il corpo
401 vuoto; l'intestazione lo identifica comunque.

Tasselli mantiene `X-Tasselli-TraceId` invece dell'intestazione W3C
`traceresponse`. `traceresponse` è ancora una bozza di Trace Context Level 2,
espone lo span id del server e il flag di campionamento, e i BFF esistenti
leggono già l'intestazione di Tasselli. L'intestazione non dipende più
dall'esposizione dei dati diagnostici: un trace id non dà accesso alla
telemetria. Una cache condivisa che memorizza una risposta ripropone anche il
trace id della richiesta che l'ha popolata, quindi correla con cautela le pagine
servite dalla cache.

Ogni richiesta apre uno scope di log con `TraceId` impostato sullo stesso
valore, e l'enricher di Serilog aggiunge `TraceId` e `SpanId` a ogni evento. I
record di log OpenTelemetry contengono nativamente il trace id. Tasselli
mantiene `IncludeScopes` disabilitato per OTLP perché lo scope di hosting di
ASP.NET Core contiene il percorso grezzo della richiesta.

Il lavoro in coda viene eseguito più tardi, in una traccia propria o senza traccia. Dove
lo chiedi, la sua riga conserva il trace id della richiesta, così l'id vi porta: vedi la
[posta](/tasselli-dotnet/0.41.0/en/background-work#find-the-mail-of-a-request), le
[notifiche](/tasselli-dotnet/0.41.0/en/notifications#find-the-notifications-of-a-request) e i
[webhook](/tasselli-dotnet/0.41.0/en/outbound-webhooks#find-the-webhooks-of-a-request).

## Fidarsi del contesto di traccia in ingresso

ASP.NET Core crea l'activity della richiesta da `traceparent`, `tracestate` e
`baggage` prima che venga eseguito qualsiasi middleware. ASP.NET Core da solo si
fida di ogni chiamante, quindi un browser o un attaccante può scegliere il trace
id, forzare il campionamento e iniettare baggage. Tasselli sostituisce il
`DistributedContextPropagator` di hosting e applica
`RequestCorrelationOptions.IncomingTraceContext`:

| Modalità | Comportamento |
| --- | --- |
| `None` (predefinita) | ogni richiesta avvia una nuova traccia radice |
| `Trusted` | continua la propria traccia solo un peer TCP in `TrustedNetworks` o un chiamante che presenta `TrustedClientSecret` |
| `Any` | ogni chiamante continua la propria traccia, come in ASP.NET Core da solo |

Il valore predefinito è `None` perché un parent non attendibile permette al
chiamante di unire le nostre tracce alle sue, decidere il campionamento e
allegare baggage che il codice a valle potrebbe registrare nei log. Un
`traceparent` non attendibile, malformato o ripetuto viene scartato, e
Tasselli rimuove dalla richiesta `traceparent`, `tracestate`, `baggage`,
`Correlation-Context` e `Request-Id`, oltre a ogni intestazione letta dal
propagator OpenTelemetry predefinito corrente. La rimozione impedisce alla
strumentazione OpenTelemetry di ASP.NET Core di rileggere un parent. È accettato solo il
formato W3C versione `00` con id minuscoli diversi da zero; un `tracestate` più
lungo di 512 caratteri viene scartato.

`TrustedNetworks` elenca reti CIDR, e `/0` viene rifiutato. Le reti vengono
confrontate con il peer TCP prima dei middleware di inoltro, quindi
`X-Forwarded-For` e `X-Bff-Client-IP` non concedono mai la fiducia. Fidati di un
proxy solo se sovrascrive `traceparent` con il proprio. Se il BFF e il traffico
pubblico condividono un ingress, un load balancer o un sidecar, la rete
corrisponde a ogni chiamante: usa invece il secret. Più reti che insieme coprono
l'intero spazio di indirizzi, come due reti `/1`, non vengono rifiutate. "Client
autenticato" indica il secret condiviso in `TrustedClientSecretHeaderName`
(predefinita `X-Tasselli-Trace-Secret`), confrontato in tempo costante quando
viene creata l'activity. Gli schemi di autenticazione di ASP.NET Core vengono
eseguiti dopo, quindi non possono decidere la fiducia. Tasselli rimuove questa
intestazione da ogni richiesta, quindi `X-Bff-Secret`, necessaria a
`UseBffClientIp`, viene rifiutata all'avvio; deve differire anche da un
`SecretHeaderName` rinominato. Un propagator che legge intestazioni non elencate
in `Fields` non viene ripulito del tutto. Un chiamante attendibile decide anche il campionamento
tramite i flag di `traceparent`.

`RecordUntrustedParent` aggiunge il parent scartato come link dello span e
imposta `tasselli.trace.untrusted_parent` sul nuovo span radice. È disattivato
per impostazione predefinita perché gli id collegati sono controllati dal
chiamante. Registrare un altro `DistributedContextPropagator` dopo Tasselli
causa un errore all'avvio, salvo in modalità `Any`.

```csharp
builder.Services.AddTasselliHttpDiagnostics();
builder.Services.AddTasselliRequestCorrelation(options =>
{
    options.IncomingTraceContext = TraceContextTrust.Trusted;
    options.TrustedNetworks = ["10.0.4.0/24"];
});
```

Dopo l'aggiornamento, un BFF SvelteKit che genera il proprio `traceparent` deve
essere reso attendibile in questo modo. Altrimenti l'API avvia una nuova traccia
e l'id mostrato dal BFF differisce da `X-Tasselli-TraceId`.

## Ordine del gate di accesso

`AddTasselliAccess` installa la risoluzione dell'indirizzo e il gate dopo la
correlazione delle richieste, quindi i log del gate riportano l'id di traccia.
Registrare un filtro marcato `IRequestCorrelationStartupFilter` dopo
`AddTasselliAccess` fa fallire l'avvio (vedi
[i controlli all'avvio](/tasselli-dotnet/0.41.0/en/conditional-access#start-checks)).

## Contratto dei tempi di risposta

Server-Timing descrive il lavoro del backend fino **all'inizio della
risposta**. Lo streaming completo della risposta, il rendering nel browser e
il caricamento della pagina richiedono altre misurazioni. Le misurazioni di
cache e database possono sovrapporsi. Consideralo prima di sommarle alla durata
della richiesta.

Il frontend può correlare una traccia autorizzata con le proprie misure di
richiesta, idratazione e rendering, da cui ricava il grafico finale sui tempi
di caricamento. Timing-Allow-Origin tra origini diverse e la propagazione
tramite BFF richiedono una policy esplicita del prodotto.

## Controllare l'esposizione dei dati diagnostici

I tempi restano nascosti per impostazione predefinita, anche in
Development. Usa il [controllo pubblico di autorizzazione](/tasselli-dotnet/0.41.0/en/authorization)
per richiedere sia l'abilitazione esplicita nell'ambiente sia il permesso
diagnostico corrente. Per compatibilità, l'API di basso livello conserva una
deroga esplicita per Development o una `DisclosurePolicy` definita dal
prodotto. Una singola intestazione del chiamante o un singolo ruolo non basta per
abilitare la diagnostica. Mantieni `Cache-Control: no-store` nel BFF o nel proxy
e tieni la telemetria interna indipendente dall'esposizione nella risposta.

Il controllo pubblico valuta la policy registrata senza
generare un log di errore di autorizzazione o bloccare la richiesta in caso
di normale rifiuto dell'esposizione. L'autorizzazione dell'endpoint continua
a usare le policy ASP.NET e a registrare i rifiuti. I requisiti aggiuntivi
della policy e gli adattatori che verificano i permessi correnti continuano a
valere. Il middleware di basso livello accetta anche `DisclosurePredicate`.
Quando è presente, un risultato false esclude la deroga di Development e la
policy precedente.

L'intestazione del trace id è sempre presente; vedi
[correlare le richieste](/tasselli-dotnet/0.41.0/en/observability#correlate-requests). Il
middleware omette le intestazioni di timing e JSON se la risposta dichiara direttive di cache o
riconvalida, oppure contiene validatori o metadati della cache. Mantiene le
intestazioni esistenti, incluse quelle per la cache CDN pubblica. Mantiene una
policy no-store già presente e la aggiunge quando l'esposizione è consentita e
la risposta è priva di una policy di cache. Posiziona la diagnostica all'esterno
dei componenti che scrivono nella cache delle risposte, affinché il callback
OnStarting legga la loro policy finale. Il BFF deve preservare questo confine ed
escludere i tempi privati dalle risposte pubbliche memorizzate in cache.

Vengono conservati gli errori dei comandi EF e dell'host,
incluse le eccezioni all'avvio. Per impostazione predefinita, le query SQL
riuscite e gli eventi ASP.NET grezzi di inizio e fine richiesta restano
soppressi. Tasselli fornisce eventi di completamento con dati filtrati.
`ObservabilityOptions.IncludeFrameworkRequestLogs` abilita esplicitamente gli
eventi grezzi quando servono all'host. Possono contenere URL completi e
duplicare i log di completamento. Per i comandi SQL falliti rimane attivo
l'oscuramento predefinito dei parametri di EF. I valori letterali nelle query
SQL e EnableSensitiveDataLogging possono comunque esporre dati. La pulizia
del testo SQL resta a carico del prodotto.

## Scegliere dove vanno i dati di telemetria

`AddTasselliObservability` risolve ogni segnale
(tracce, metriche, log) una sola volta, quando lo chiami, a partire dalla
configurazione del builder. Le fonti di configurazione che aggiungi dopo la
chiamata non vengono viste: aggiungi prima variabili d'ambiente, file e
segreti. Per ogni segnale vince la prima regola applicabile:

1. `OTEL_SDK_DISABLED=true`, oppure `OTEL_TRACES_EXPORTER=none`,
   `OTEL_METRICS_EXPORTER=none` o `OTEL_LOGS_EXPORTER=none` (senza distinzione
   tra maiuscole e minuscole) disattiva quel segnale, anche se `OtlpEndpoint`
   è impostato.
2. `ObservabilityOptions.OtlpEndpoint`.
3. `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`, `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT`
   o `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT`. Tasselli usa il valore esattamente
   come è scritto e non aggiunge alcun percorso.
4. `OTEL_EXPORTER_OTLP_ENDPOINT`, gestita dall'SDK OpenTelemetry.
5. Nulla: il segnale non ha exporter. Serilog scrive allora sui provider di
   logging solo se l'esportazione dei log è attiva.

Un endpoint deve essere un URI assoluto `http` o `https` senza informazioni
utente, query o frammento, altrimenti l'avvio genera un'eccezione, così nessuna
credenziale viaggia nell'endpoint e il percorso del segnale aggiunto
all'endpoint resta intatto. Invia le credenziali con
`OTEL_EXPORTER_OTLP_HEADERS`. Le variabili abilitano l'esportazione: una
piattaforma che ne inietta una avvia l'invio di log, tracce e metriche a
quell'indirizzo. `ServiceName` ripiega su `OTEL_SERVICE_NAME` se lo lasci vuoto.
Intestazioni, protocollo, timeout, compressione e certificati restano all'SDK,
con le sue variabili `OTEL_EXPORTER_OTLP_*`, e il campionatore resta
`TraceSamplingRatio`.

Il campionatore segue lo span padre e applica `TraceSamplingRatio` a una
radice. Senza `AddTasselliHttpDiagnostics`, ASP.NET Core avvia comunque una
propria activity per la richiesta, fuori da OpenTelemetry e mai registrata;
Tasselli la tratta come una radice, quindi i suoi span di flusso e
MCP vengono esportati secondo il rapporto invece di andare persi. Quando
quell'activity prosegue il `traceparent` di un chiamante, decide ancora il flag
di campionamento del chiamante. L'activity stessa non viene mai esportata,
quindi lo span Tasselli più alto di una richiesta del genere punta a un padre
che il backend non ha.

> **Intestazioni della piattaforma.** L'SDK applica
> `OTEL_EXPORTER_OTLP_HEADERS` anche quando imposti `OtlpEndpoint`, quindi le
> credenziali che una piattaforma destinava al proprio collector arrivano al
> tuo. Tasselli non le legge né le registra. Se imposti `OtlpEndpoint`,
> imposta o svuota anche quella variabile.

All'avvio dell'host Tasselli scrive un evento Information per segnale,
categoria `Tasselli.Observability`:

```text
Telemetry export for traces is on, from OTEL_EXPORTER_OTLP_ENDPOINT, to https://collector.internal:4317.
Telemetry export for logs is off: no endpoint.
```

Il motivo di un segnale disattivato è `no endpoint`, `OTEL_SDK_DISABLED` o
`OTEL_<SIGNAL>_EXPORTER=none`. L'evento indica la fonte e l'host, mai un
percorso o un'intestazione. Controllalo a ogni modifica della distribuzione. Dice
dove va la telemetria, non che è arrivata: una porta che parla l'altro protocollo
non mostra errori nel log dell'host.

Un endpoint `http` il cui host non è loopback scrive anche un evento Warning per
endpoint, perché le intestazioni OTLP gli arrivano in chiaro:

```text
Telemetry export to http://collector.internal:4317 is not encrypted: the OTLP headers are sent in cleartext.
```

Un cluster che esporta in `http` semplice verso un nome DNS di servizio, come
`http://otel-collector:4317`, scrive questo Warning a ogni avvio.

### `OtlpEndpoint` è un URI di base

`OtlpEndpoint` ha il significato di `OTEL_EXPORTER_OTLP_ENDPOINT`. Il protocollo
è gRPC se non ne scegli un altro, quindi punta entrambi alla porta gRPC del
collector, di solito la 4317; l'URI viene usato così com'è. Per OTLP su HTTP, di
solito sulla porta 4318, imposta `OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf`:
Tasselli allora aggiunge `v1/traces`, `v1/metrics` e `v1/logs`.

Non scrivere il percorso del segnale nell'opzione, altrimenti su HTTP ogni
segnale viene inviato a `.../v1/traces/v1/traces`:

```csharp
options.OtlpEndpoint = new Uri("http://collector:4317");
```

### Il messaggio formattato

`IncludeFormattedMessage` è disattivata per impostazione predefinita. I valori
degli argomenti escono già come attributi del log; con l'opzione il corpo li
ripete in forma di testo, come li rende Serilog (gli argomenti stringa
mantengono le virgolette: `hello "world"`). Una regola del collector che
elimina o calcola l'hash di un attributo in base al nome non rimuove più il
valore. Lascia l'opzione disattivata dove esistono regole di questo tipo.

I log dell'SDK MCP escono senza corpo, attributi né eccezione, con o senza
l'opzione (vedi la [telemetria MCP](/tasselli-dotnet/0.41.0/en/mcp#telemetry)). La rimozione vale solo
per gli exporter di log aggiunti dopo `AddTasselliObservability` sullo stesso
provider: un exporter aggiunto prima riceve il record intero.

## Aggiungere telemetria di runtime e del database

Ogni opzione qui sotto è disattivata per impostazione predefinita: un host che
non ne imposta nessuna non vede cambiamenti.

| Opzione | Aggiunge |
| --- | --- |
| `IncludeRuntimeMetrics` | il meter .NET `System.Runtime`: CPU, memoria, GC, thread pool, contesa sui lock e numero di eccezioni. Nessun dato delle richieste. |
| `IncludeDatabaseTraces` | gli span `Tasselli.Database` dell'interceptor EF Core |
| `IncludeDatabaseMetrics` | il meter `Microsoft.EntityFrameworkCore` |
| `DatabaseProviders` | span e metriche del driver: `Npgsql`, `SqlClient` o entrambi (flag) |
| `AdditionalDatabaseSources`, `AdditionalDatabaseMeters` | le sorgenti di activity e i meter di un altro driver, filtrati come quelli noti. I nomi non devono essere vuoti, hanno al massimo 200 caratteri e sono nomi interi, confrontati senza distinguere maiuscole e minuscole come fa OpenTelemetry: un nome con `*` o `?` ferma l'avvio. |

### Span dei comandi

Installa `Tasselli.Observability.EntityFrameworkCore` e registra
l'interceptor per **ogni** DbContext dell'host il cui lavoro deve comparire
nelle tracce: i contesti di identità, detection, notifiche e audit, e ogni
contesto dei moduli. Un contesto che costruisci a mano, per esempio da una
factory, richiede `UseTasselliDatabaseTracing()` nelle sue opzioni.

```csharp
builder.AddTasselliObservability(options =>
{
    options.ServiceName = "orders";
    options.IncludeDatabaseTraces = true;
    options.IncludeDatabaseMetrics = true;
    options.IncludeRuntimeMetrics = true;
    options.DatabaseProviders = DatabaseProviderTelemetry.Npgsql;
});
builder.Services.AddTasselliDatabaseTracing<OrdersContext>();
```

Ogni comando, `SaveChanges` e operazione di massa ottiene uno span da
`DatabaseActivityInterceptor`. I suoi tag sono `db.system.name` (`sqlite`,
`postgresql`, `microsoft.sql_server` oppure `other_sql`), `db.operation.name`
(`SELECT`, `UPDATE` o `DELETE`, quando EF Core lo sa) e, in caso di errore,
`error.type`. Uno span fallito ha stato Error e nessuna descrizione. Non
contiene mai testo SQL, parametri o eventi di eccezione.

Lo span inizia quando EF Core ha costruito il comando, quindi gli span del
driver vi si annidano anche quando il contesto ha altri interceptor. Per un
comando non-query o scalare copre anche l'apertura della connessione, e
un'apertura fallita lo chiude con `error.type`. Chiamare
`AddTasselliDatabaseTracing` o `UseTasselliDatabaseTracing` più volte per lo
stesso contesto, aggiungere una propria istanza di
`DatabaseActivityInterceptor` o un interceptor che sostituisce il comando in
`CommandInitialized` registra comunque uno span per comando.

Quando qualcosa lancia un'eccezione dopo l'inizio dello span e prima che EF
Core esegua il comando, per esempio il `CommandInitialized` di un interceptor
successivo, nessun evento di EF Core lo segnala. Lo span si chiude allora con
`error.type` `abandoned` e stato Error quando EF Core chiude o elimina la
connessione, oppure quando parte il comando successivo su di essa, quindi la
sua durata arriva fino a quel momento. Con il pooling dei DbContext EF Core
chiude la connessione senza un evento `ConnectionClosing`, e non chiude mai una
connessione fornita dall'host: lì lo span si chiude al comando successivo su
quella connessione. In una chiamata sincrona resta anche `Activity.Current` su
quel thread fino ad allora. Una connessione che non viene più usata e che EF
Core non chiude né elimina lascia lo span aperto.

### Per provider

| Provider | Span dei comandi | Span e metriche del driver |
| --- | --- | --- |
| SQLite | sì | nessuno: il driver non ha telemetria |
| PostgreSQL | sì | imposta `DatabaseProviders = Npgsql`: sorgente e meter `Npgsql` |
| SQL Server | sì | imposta `DatabaseProviders = SqlClient`: `OpenTelemetry.Instrumentation.SqlClient` 1.22.0, dipendenza di `Tasselli.Observability` |
| Altro | sì | indica sorgente e meter in `AdditionalDatabaseSources` e `AdditionalDatabaseMeters` |

Il meter di EF Core ha `microsoft.entityframeworkcore.active_dbcontexts`,
`queries`, `savechanges`, `compiled_query_cache_hits`,
`compiled_query_cache_misses`, `execution_strategy_operation_failures` e
`optimistic_concurrency_failures`, senza tag. Dopo le view di Tasselli,
Npgsql riporta `db.client.operation.duration` (tag `db.system.name`,
`server.address`, `server.port`) e `db.client.connection.count` (tag
`db.client.connection.state`).

### Il filtro del driver

Gli span del driver possono citare SQL e valori, quindi un filtro viene
eseguito prima degli exporter che aggiunge Tasselli. Si registra solo quando
un'opzione del database è attiva.

- Uno span del driver conserva solo questi tag: `db.system.name`,
  `db.system`, `db.operation.name`, `db.operation`, `db.collection.name`,
  `db.response.status_code`, `db.operation.batch.size`, `server.address`,
  `server.port` e `error.type`. Il suo nome viene ricostruito da questi.
- Uno span del driver fallito non viene esportato: uno con evento o tag di
  eccezione, descrizione di stato o stato Error. Lo span del comando mostra
  comunque l'errore. L'evento `received-first-response` di Npgsql viene
  conservato.
- Le metriche del driver conservano gli stessi tag più
  `db.client.connection.state`. I nomi del pool e della data source non
  escono dal processo.

Il filtro **non protegge** in questi casi, quindi evitali:

- Un exporter o un `ActivityListener` registrato prima di
  `AddTasselliObservability`, o fuori dai provider OpenTelemetry, vede gli
  span del driver senza filtro.
- Un processor che aggiungi dopo quello di Tasselli e ignora `Recorded` può
  ancora leggere gli eventi di uno span fallito.
- Una view di metriche che aggiungi sullo stesso strumento del driver crea un
  secondo flusso, con i tag che quella view conserva.
- Con l'esportazione OTLP delle metriche spenta, un meter del driver a cui ti
  iscrivi tu sul provider principale, per nome o con un carattere jolly, è
  filtrato dalla view, ma i suoi exemplar seguono la tua impostazione e portano
  i tag che la view toglie (vedi
  [Una sola pipeline](/tasselli-dotnet/0.41.0/en/observability#one-pipeline)). Con l'esportazione
  accesa, quell'iscrizione viene scartata.

Gli span dei comandi non dipendono da nessuno di questi casi.

### Una sola pipeline

Chiama `AddTasselliObservability` una volta sola e non aggiungere una seconda
configurazione OpenTelemetry o un secondo exporter per gli stessi segnali. Una
seconda configurazione duplica la telemetria e aggira il filtro e le liste di
tag consentiti. Per estendere la pipeline, chiama
`AddOpenTelemetry().WithMetrics(...)` o `.WithTracing(...)` dopo Tasselli
sullo stesso builder: configura gli stessi provider.

Un exemplar è una singola misura campione che l'SDK tiene accanto a un punto
di una metrica, con il suo orario, i suoi tag e gli id di trace e di span della
richiesta che l'ha prodotta. Una dashboard lo usa per passare da un picco di
latenza a una trace che lo ha causato. Tasselli lascia a te la scelta, nel modo
standard di OpenTelemetry: imposta `OTEL_METRICS_EXEMPLAR_FILTER`
(`always_on`, `trace_based` o `always_off`), oppure chiama `SetExemplarFilter`
nel tuo `WithMetrics` dopo Tasselli. Senza nessuno dei due vale il default
dell'SDK (`AlwaysOff` in OpenTelemetry .NET 1.22.0), mentre il default della
specifica è `trace_based`.

Un exemplar porta i tag che una view toglie come attributi filtrati. Per questo
le metriche i cui tag vengono tolti dalle view di Tasselli non portano mai
exemplar, qualunque sia la tua scelta: `System.Net.Http` e
`System.Net.NameResolution` con `RedactOutboundHttpDestinations` attivo, i meter
dei driver di database e il meter dell'SDK MCP
(`Experimental.ModelContextProtocol`). Con l'esportazione OTLP delle metriche
accesa, Tasselli le esporta da un secondo meter provider con gli exemplar
spenti. Ha le view di Tasselli e l'intervallo di esportazione, e legge
endpoint, protocollo e header OTLP e gli attributi della resource
dall'ambiente o dalla configurazione, come il provider principale. Viene
costruito insieme al provider principale, e svuotato e rilasciato quando l'host
rilascia il provider principale; un `ForceFlush` del provider principale non lo
raggiunge. Senza `RedactOutboundHttpDestinations` nessuna view toglie un tag
dell'HTTP in uscita, quindi quei due meter restano sul provider principale e
seguono la tua impostazione.

Il secondo provider esporta solo con l'exporter OTLP delle metriche di Tasselli.
Finché esiste, il provider principale scarta quei meter: un reader o un exporter
che aggiungi a esso, come Prometheus, non li riceve, e una tua iscrizione a essi
lì, come `AddHttpClientInstrumentation`, viene scartata invece di essere
esportata due volte, a meno che una tua view corrisponda anche allo strumento,
come una view solo sui bucket di `http.client.request.duration`: quella view
crea comunque un suo stream sul provider principale, con tutti i tag e con gli
exemplar. Le tue view, le opzioni dell'exporter che imposti nel codice o tramite
DI (`ConfigureOtlpExporter`, `services.Configure<OtlpExporterOptions>`, gli
header impostati così) e i tuoi resource detector raggiungono solo il provider
principale, quindi gli header di autenticazione OTLP impostati in DI invece che
nell'ambiente o nella configurazione non vengono inviati con le esportazioni del
secondo provider. Con l'esportazione OTLP delle metriche spenta il secondo
provider non esiste: Tasselli non si iscrive a quei meter, e una tua iscrizione
sul provider principale è filtrata dalle stesse view.

## Tenere le destinazioni in uscita fuori dalla telemetria

`AddTasselliObservability` registra sempre le chiamate HttpClient in uscita.
Toglie `url.full` e gli altri tag dell'URL dai loro span, ma host e porta
restano: negli span, nelle metriche di `System.Net.Http`, nell'evento di
eccezione di una richiesta fallita e nella metrica `dns.lookup.duration` di
`System.Net.NameResolution`. In un host che chiama URL scelti dai suoi tenant o
clienti, come i [webhook in uscita](/tasselli-dotnet/0.41.0/en/outbound-webhooks#operations-and-security),
questo mostra i loro nomi host a chiunque legga la tua telemetria e aggiunge
una serie di metriche per ogni destinazione.

`RedactOutboundHttpDestinations` li toglie. È disattivata per impostazione
predefinita, quindi un host che non la imposta non vede cambiamenti. Attivala
in ogni host che chiama URL scelti da tenant o clienti.

```csharp
builder.AddTasselliObservability(options =>
{
    options.ServiceName = "orders";
    options.RedactOutboundHttpDestinations = true;
});
```

Con l'opzione:

- Gli span client della sorgente `System.Net.Http` perdono `server.address`,
  `server.port`, `network.peer.address` e `network.peer.port`, e ogni tag
  dell'URL. Conservano il metodo, il codice di stato, la versione del
  protocollo, `error.type` e lo stato; una descrizione dello stato viene tolta.
- L'evento `exception` che .NET aggiunge a una richiesta fallita conserva
  `exception.type`. I suoi `exception.message` ed `exception.stacktrace` sono
  vuoti, perché entrambi citano host e porta. Uno span il cui evento di
  eccezione contiene ancora testo, aggiunto da altro codice, non viene
  esportato.
- Le metriche di `System.Net.Http` conservano solo `http.request.method`,
  `http.response.status_code`, `http.connection.state`,
  `network.protocol.version`, `url.scheme` ed `error.type`, più le chiavi che
  elenchi in `KeepOutboundHttpMetricTags`, come i tag che aggiungi con
  l'arricchimento delle metriche di HttpClient; gli altri tag vengono tolti. La
  registrazione lancia `ArgumentException` per una chiave vuota o ripetuta e per
  una chiave di destinazione, come `server.address` o `url.full`. I bucket degli
  istogrammi non cambiano; per cambiarli, vedi il caso della view qui sotto.
- Le metriche di `System.Net.NameResolution` non vengono esportate.

Gli span server di ASP.NET Core, gli span del database e ogni altra sorgente
conservano i loro tag.

L'opzione **non protegge** in questi casi:

- Copre span e metriche, non i log. Gli handler di logging di
  `IHttpClientFactory` scrivono l'URI della richiesta, host e percorso
  compresi, nelle categorie `System.Net.Http.HttpClient`. Toglili con
  `RemoveAllLoggers()` sul builder del client, o filtra quelle categorie, se i
  tuoi log escono dal processo.
- Un exporter o un processor registrato prima di `AddTasselliObservability`, o
  fuori dai provider OpenTelemetry, vede i tag dello span prima che vengano
  tolti.
- Una view di metriche che aggiungi su uno strumento di `System.Net.Http` o di
  `System.Net.NameResolution` crea un secondo flusso, con i tag che quella view
  conserva. Una view che imposta solo i bucket dell'istogramma conserva ogni
  tag, `server.address` compreso: dalle gli stessi `TagKeys` dell'elenco qui
  sopra.
- Con l'esportazione OTLP delle metriche spenta,
  `AddHttpClientInstrumentation` o `AddMeter("System.Net.Http")` nel tuo
  `WithMetrics` iscrive il meter sul provider principale. La view toglie la
  destinazione dai suoi punti, ma i suoi exemplar seguono la tua impostazione e
  portano `server.address` e `server.port` (vedi
  [Una sola pipeline](/tasselli-dotnet/0.41.0/en/observability#one-pipeline)). Con l'esportazione
  accesa, quell'iscrizione viene scartata.
- `KeepOutboundHttpMetricTags` rifiuta le chiavi di destinazione che conosce,
  non ogni chiave che potrebbe contenerne una. Una chiave che aggiungi e che
  porta l'host con un altro nome, come `url.domain`, `destination.address` o
  `server.socket.address`, lo esporta.
- Solo la telemetria OpenTelemetry viene ripulita. Gli eventi
  `DiagnosticListener` ed `EventSource` di `System.Net.Http` portano la
  richiesta, URL completo compreso, quindi un agente APM o un profiler che vi
  si iscrive vede la destinazione e il percorso.
- Le sorgenti sperimentali `Experimental.System.Net.Http.Connections`,
  `Experimental.System.Net.NameResolution` e `Experimental.System.Net.Sockets`
  portano l'host e l'indirizzo del peer. Tasselli non le aggiunge; un host che
  le aggiunge esporta la destinazione.

Il testo dell'eccezione viene sostituito da un `ActivityListener`, mentre
l'evento viene creato: da quando il tracer provider viene costruito finché non
viene eliminato, vale per ogni activity di `System.Net.Http` nel processo.

## Sapere cosa registra Tasselli

Tasselli si sottoscrive a questi meter e a queste sorgenti di activity in ogni
host che chiama `AddTasselliObservability`. Un nome il cui pacchetto non è
caricato dall'host non produce nulla. Un test fa fallire la build quando un
meter o una sorgente di Tasselli esiste ma non è sottoscritto.

| Nome | Meter | Sorgente |
| --- | --- | --- |
| `Tasselli.Observability` | `tasselli.http.response_start.duration` (ms; tag `http.route`, `http.response.status_code`) | |
| `Tasselli.Auditing` | `tasselli.audit.*` | sì |
| `Tasselli.Authentication` | contatori dei flussi di accesso, sessione, access context, conferma delle azioni e cancellazione, come `tasselli.access.decisions` e `tasselli.erasure.runs` | sì |
| `Tasselli.Detection` | `tasselli.detection.*` | |
| `Tasselli.Mailing` | `tasselli.mail.*` (vedi [meter della posta](/tasselli-dotnet/0.41.0/en/background-work#mail-meter)) | |
| `Tasselli.Notifications` | `tasselli.notifications.*` | sì |
| `Tasselli.Push` | `tasselli.push.sends`, tag `platform` e `outcome` (vedi [push](/tasselli-dotnet/0.41.0/en/sending-push#operations)) | |
| `Tasselli.Realtime` | `tasselli.realtime.*` | sì |
| `Tasselli.Search` | `tasselli.search.*` (vedi [osservabilità della ricerca](/tasselli-dotnet/0.41.0/en/search#observability)) | sì |
| `Tasselli.Tenancy` | `tasselli.tenancy.identity_mismatch`: controlli che hanno trovato un database di un tenant senza l'identità indicata dal catalogo | |
| `Tasselli.Usage` | `tasselli.usage.*` (vedi [osservabilità della ricerca](/tasselli-dotnet/0.41.0/en/search#observability)) | |
| `Tasselli.Webhooks` | `tasselli.webhooks.*` (vedi [metriche dei webhook](/tasselli-dotnet/0.41.0/en/outbound-webhooks#audit-signals-and-metrics)) | |
| `Tasselli.Workflows` | `tasselli.workflows.recipients.skipped`: campi destinatario vuoti, o con un indirizzo che la outbox della posta rifiuta, quando una mossa è stata eseguita (tag `effect`: `notify` o `mail`) | |
| `Tasselli.Mcp` | `tasselli.mcp.*` (vedi [telemetria MCP](/tasselli-dotnet/0.41.0/en/mcp#telemetry)) | sì |
| `Experimental.ModelContextProtocol` | le metriche dell'SDK MCP, con il testo del chiamante filtrato da span e metriche (vedi [telemetria MCP](/tasselli-dotnet/0.41.0/en/mcp#telemetry)) | sì |

Questi flussi di metriche si aggiungono a quelli che un host già esporta. Valuta il costo del tuo backend di metriche prima del
rilascio.

I contatori non hanno unità, salvo dove indicato. Due strumenti su cui
creare allarmi: `tasselli.audit.oldest_pending_age` (gauge, `s`) è da quanto
tempo la voce di audit più vecchia attende il suo sigillo, quindi cresce quando
il sealer è fermo, e `tasselli.audit.verification_failures` conta i problemi di
verifica. `tasselli.audit.seal_lag` (istogramma, `s`) è il tempo che passa da
quando una voce viene registrata a quando viene sigillata; viene registrato solo
quando una voce è sigillata. I
fallimenti delle notifiche sono `tasselli.notifications.realtime.failed`,
`mail.failed`, `mail.errors`, `security.failed`, `digest.failed`,
`digest.errors`, `push.failed` e `push.errors`, con il solo tipo di errore come tag.

### Span dei flussi

Ogni span qui sotto è sempre attivo. In caso di errore ha stato Error senza
descrizione, più `error.type`. I cicli in background emettono uno span solo
quando trovano lavoro.

| Sorgente | Span | Tag |
| --- | --- | --- |
| `Tasselli.Authentication` | `tasselli.authentication.login` | `tasselli.login.step`, `.method`, `.factor`, `.outcome`, `tasselli.error.code` |
| | `tasselli.authentication.refresh` | `tasselli.refresh.outcome` |
| | `tasselli.authentication.step_up` | `tasselli.step_up.phase`, `.method`, `.assurance` |
| | `tasselli.authentication.erasure` | `tasselli.erasure.kind`, `.status`, `.stores`, `.stores_failed`, `.error_code` |
| `Tasselli.Auditing` | `tasselli.audit.seal` | `tasselli.audit.sealed`, `.batches` |
| | `tasselli.audit.checkpoint` | `tasselli.audit.final`, `.anchors`, `.written` |
| | `tasselli.audit.verify` | `tasselli.audit.input`, `.entries_checked`, `.checkpoints_verified`, `.issues`, `.first_issue` |
| `Tasselli.Notifications` | `tasselli.notifications.publish` | `tasselli.notification.trusted`, `.type`, `.duplicate` |
| | `tasselli.notifications.realtime_delivery` | `tasselli.notifications.claimed`, `.sent` |
| | `tasselli.notifications.mail_fan_out` | `tasselli.notifications.found` |
| | `tasselli.notifications.push_fan_out` | `tasselli.notifications.found` |
| | `tasselli.notifications.push_delivery` | `tasselli.notifications.claimed`, `.sent` |
| | `tasselli.notifications.push_removal` | `tasselli.notifications.claimed`, `.sent` |
| `Tasselli.Realtime` | `tasselli.realtime.connect` | `tasselli.realtime.registration`, `.outcome` |
| | `tasselli.realtime.session_check` | `tasselli.realtime.outcome` |
| | `tasselli.realtime.session_end` | `tasselli.realtime.aborted`, `.raised` |

Non sono strumentati: i servizi di link via email, reimpostazione della
password e conferma dell'email, i digest, l'invio della posta, i passaggi di
conservazione e gli endpoint di annullamento dell'iscrizione.

### Contatori delle chiavi del dispositivo

Il meter `Tasselli.Authentication` pubblica due contatori per il
[fattore chiave del dispositivo](/tasselli-dotnet/0.41.0/en/native-app#use-a-device-key-as-a-factor). Lo span
`step_up` qui sopra porta la fase `device-key` per il suo completamento.

| Strumento | Tag e valori |
| --- | --- |
| `tasselli.device_key.enrollments` | `outcome`: `enrolled`, `invalid`, `attestation_rejected`, `unavailable` |
| `tasselli.device_key.verifications` | `purpose`: `step-up`, `action`, `login`; `outcome`: `verified`, `invalid`, `unavailable` |

Un completamento di registrazione conta una volta: `attestation_rejected` per
un'attestazione mancante o rifiutata, `unavailable` quando il verificatore di
attestazione è fallito o scaduto, `invalid` per ogni altro rifiuto (una chiave, una firma
o una challenge errate, un limite) ed `enrolled` in caso di successo. Un controllo di
firma conta una volta per completamento: `purpose` è `action` per una prova legata a una
challenge di azione quando la challenge è stata letta, e `step-up` altrimenti, quindi una
verifica rafforzata rifiutata prima di leggere la challenge conta come `step-up`;
`unavailable` è un metodo che la sessione non
può usare e `invalid` è ogni altro rifiuto, compresa una firma che fallisce. Un avvio non
viene contato. Nessun id di chiave, soggetto o client è mai un tag o compare in una riga di
log.

### Contatori dell'approvazione con la chiave del dispositivo

Le [approvazioni](/tasselli-dotnet/0.41.0/en/strong-authentication#approve-a-browser-request-with-a-device-key)
aggiungono questi contatori al meter `Tasselli.Authentication`.

| Strumento | Tag e valori |
| --- | --- |
| `tasselli.device_key_approval.requests` | `purpose`: `sign-in`, `step-up`, `action`, `account-change` |
| `tasselli.device_key_approval.outcomes` | `purpose` come sopra; `outcome`: `approved`, `redeemed`, `refused`, `reported`, `mismatch`, `expired` |
| `tasselli.device_key_approval.location` | `outcome`: `resolved`, `none`, `failed` |
| `tasselli.device_key_approval.wakes` | `outcome`: `sent`, `forgotten`, `asleep`, `limited`, `failed`, `expired`, `withdrawn`, `dropped` |

`requests` conta i codici avviati da un browser. `refused` è un rifiuto `cancelled`
nell'app, `reported` uno `notMe` e `mismatch` l'ultimo numero errato. `expired` è
contato quando un browser interroga un codice dopo la scadenza, una volta per
approvazione per processo. Un'approvazione conta `approved` e poi anche `redeemed`,
oppure `expired` quando non è mai stata riscattata. Un codice sostituito da uno più
recente, o mai interrogato dopo la scadenza, non ha un esito, quindi la somma degli
esiti non corrisponde alle richieste. Nessun id, numero, id della chiave, soggetto,
posizione o handle del push è mai un tag o compare in una riga di log.

`location` conta solo su un host con un `IApproximateLocationResolver`, una volta per
approvazione avviata. `none` è un browser senza un indirizzo pubblico, o un indirizzo
senza posizione; `failed` è un'eccezione, un timeout o un valore non valido.

`wakes` conta solo su un host con
[il push](/tasselli-dotnet/0.41.0/en/strong-authentication#wake-the-app-for-an-approval), una volta per
telefono. `sent` è stato consegnato, il che non dice che sia arrivato. `forgotten` è un
handle non più valido, `asleep` un telefono che non si può raggiungere, `limited` un
rifiuto perché erano troppi, `failed` un risveglio fallito due volte, `expired` uno con
meno di 10 secondi rimasti, `withdrawn` uno il cui handle è stato tolto, o la cui persona
ha messo in pausa i risvegli, mentre attendeva, e `dropped` uno per cui la coda non aveva posto. Un'approvazione
che non sveglia nessuno, per il limite o la pausa della persona, non è contata. Un errore
scrive anche un avviso nel log con il tipo dell'errore e lo stato HTTP.

All'accesso ogni polling è uno span `tasselli.authentication.login` con
`tasselli.login.step` `second_factor` e `tasselli.login.factor` `DeviceKeyApproval`; un
polling ancora in attesa ha l'esito `second_factor_required`. Conta i login dagli span
con `signed_in`.

### Metriche delle chiamate firmate

Un ricevente di [chiamate firmate](/tasselli-dotnet/0.41.0/en/signed-calls#take-signed-calls) aggiunge due
strumenti al meter `Tasselli.Authentication`.

| Strumento | Tag e valori |
| --- | --- |
| `tasselli.signed_calls.requests` | `outcome`: `verified`, oppure il motivo `unsigned`, `malformed`, `https`, `method`, `body`, `unknown-key`, `signature`, `receiver`, `age`, `context`; anche `repeated`, `unrecorded`; `caller`: un nome configurato o `unknown` |
| `tasselli.signed_calls.age` (istogramma, `s`) | `caller` |

L'età è registrata per ogni chiamata con una firma giusta, anche per una troppo
vecchia. È negativa quando l'orologio del chiamante è avanti, quindi mostra un orologio
che si sposta prima che le chiamate falliscano. Le richieste su un percorso aperto non
sono contate.

Una chiamata verificata a un endpoint con
[`RefuseRepeatedSignedCall`](/tasselli-dotnet/0.41.0/en/signed-calls#refuse-a-copy) conta una seconda volta
quando viene rifiutata: `repeated` per una copia, e `unrecorded` quando non è stato
possibile annotarla.

### Contatore della pulizia delle identità

`AddTasselliIdentityCleanup` (vedi [pulizia](/tasselli-dotnet/0.41.0/en/one-time-intents#clean-up)) aggiunge un
contatore al meter `Tasselli.Authentication`.

| Strumento | Tag e valori |
| --- | --- |
| `tasselli.identity_cleanup.failures` | `store`: `login_continuations`, `one_time_intents`, `oidc_login_intents`, `external_login_intents`, `action_limits` |

Conta ogni pulizia di uno store che è fallita. La riga di log indica lo store e il tipo
di errore, mai il messaggio.

### Contatore delle modifiche dell'account

In modalità `FreshFactor` (vedi
[richiedi un fattore recente per le modifiche dell'account](/tasselli-dotnet/0.41.0/en/strong-authentication#require-a-fresh-factor-for-account-changes))
il meter `Tasselli.Authentication` conta ogni controllo di modifica
dell'account di un soggetto con un fattore.

| Strumento | Tag e valori |
| --- | --- |
| `tasselli.account_change.checks` | `operation`: `password`, `enroll`, `remove`, `recovery_codes`; `outcome`: `allowed`, `proof_required`, `cooldown` |

Una registrazione conta il suo esito positivo una sola volta, al completamento,
e un rifiuto dove avviene, all'avvio o al completamento. `proof_required` è
una modifica senza una prova che soddisfi il livello e l'età, e `cooldown` una
rimozione rifiutata dal periodo di attesa dei fattori recenti. La modalità
`Session`, la regola di bootstrap e una registrazione di sostituzione Recovery
non contano nulla. Nessun id di soggetto o di fattore è mai un tag.

### Contatori dei token del provider

Il meter `Tasselli.Authentication` pubblica quattro contatori per
[conservare e revocare i token del provider](/tasselli-dotnet/0.41.0/en/oidc-login#keep-and-revoke-provider-tokens).
I primi due esistono solo in un host che imposta `TokenRetention` su un provider o chiama
`IProviderTokenRevocation`, gli ultimi due solo in un host che registra
[lo store dei grant](/tasselli-dotnet/0.41.0/en/oidc-login#let-tasselli-keep-and-revoke-the-grants).

| Strumento | Tag e valori |
| --- | --- |
| `tasselli.provider_tokens.captures` | `origin`: `redirect`, `native-code`; `outcome`: `delivered`, `no-token`, `no-id-token`, `invalid`, `rejected`, `mismatch`, `audience-missing`, `secret-unavailable`, `unavailable`, `sink-failed` |
| `tasselli.provider_tokens.revocations` | `strategy`: `rfc7009`, `adapter`, `none`; `outcome`: `revoked`, `already-invalid`, `unsupported`, `rejected`, `unavailable` |
| `tasselli.provider_grants.pending` | Un contatore up-down senza tag: righe dello store dei grant in attesa di revoca, come questo nodo le ha viste cambiare |
| `tasselli.provider_grants.unbound_link` | Senza tag: token di un Link che lo store dei grant ha rifiutato perché il completamento non indicava alcun soggetto |

Una cattura conta una volta per ogni login o collegamento completato di un provider con
conservazione, e una riautenticazione non conta nulla. `delivered` significa che ogni sink
è tornato; `sink-failed` significa che un sink ha lanciato un'eccezione o che nessuno era
registrato quando la cattura è girata. `no-token` significa che la risposta non aveva nulla
da conservare, come per un utente Google di ritorno o un access token di breve durata con
`Revocation`; viene registrato a livello information e gli altri fallimenti a livello
warning. `invalid` viene contato una volta per ogni membro scartato (un token o un elenco
di scope fuori dai limiti), quindi una cattura può contare `invalid` e finire comunque
`delivered`. Gli esiti nativi sono spiegati in
[riscattare il codice di autorizzazione di Apple](/tasselli-dotnet/0.41.0/en/mobile-authentication#redeem-the-apple-authorization-code).
`rejected` è un provider che ha rifiutato lo scambio del codice, `unavailable` un guasto di
rete, il budget di 10 secondi, un 429 o un 5xx, e `mismatch` un codice riscattato in un ID
token di un altro account.

Una revoca conta una volta per chiamata. La strategia è `adapter` quando per il provider o
il driver è registrato un adapter con chiave, `none` per un provider che non può revocare
(Microsoft, un driver senza endpoint né adapter, un provider fisso sconosciuto) e `rfc7009`
negli altri casi. L'esito è il risultato in minuscolo: vedi
[revocare un token del provider](/tasselli-dotnet/0.41.0/en/oidc-login#revoke-a-provider-token). Un allarme su
`unavailable` o `rejected` sorveglia le revoche che il tuo codice di cancellazione e di
scollegamento deve ancora eseguire. Nessun id di provider, id di client, soggetto, token o
descrizione di errore è mai un tag. I log portano l'id del provider e un codice di esito, e
mai un token, un codice, un id di client, un soggetto o il testo di un'eccezione.

### Tenere i dati personali fuori dai tag

I valori dei tag appartengono a insiemi chiusi: esiti, tipi, conteggi, id di
catalogo e tipi di errore. Mai un indirizzo email, un id di soggetto o di
tenant, un token, un percorso, una query o testo libero. Un test controlla
ogni span dei flussi rispetto a un'unica lista di tag consentiti. Se aggiungi
uno span o una metrica, segui la stessa regola: un tag che non puoi
enumerare non appartiene alla telemetria.

## Inviare la telemetria a Prometheus, Tempo e Loki

La [configurazione del collector](https://github.com/fabricatorsltd/tasselli-dotnet/blob/main/docs/assets/observability/otel-collector.yaml)
riceve OTLP e instrada ogni segnale. Esegui con essa la distribuzione contrib
dell'OpenTelemetry Collector, poi punta l'host al collector:

```bash
OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4317
```

```yaml
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
      http:
        endpoint: 0.0.0.0:4318
processors:
  memory_limiter:
    check_interval: 1s
    limit_mib: 512
  batch: {}
exporters:
  prometheus:
    endpoint: 0.0.0.0:8889
    add_metric_suffixes: true
    resource_to_telemetry_conversion:
      enabled: true
  otlp/tempo:
    endpoint: tempo:4317
    tls:
      insecure: true
  otlphttp/loki:
    endpoint: http://loki:3100/otlp
service:
  pipelines:
    metrics:
      receivers: [otlp]
      processors: [memory_limiter, batch]
      exporters: [prometheus]
    traces:
      receivers: [otlp]
      processors: [memory_limiter, batch]
      exporters: [otlp/tempo]
    logs:
      receivers: [otlp]
      processors: [memory_limiter, batch]
      exporters: [otlphttp/loki]
```

Il file nel repository aggiunge commenti e una
[configurazione di scraping di Prometheus](https://github.com/fabricatorsltd/tasselli-dotnet/blob/main/docs/assets/observability/prometheus.yml).
L'impostazione TLS `insecure` vale solo per una rete locale.

### I nomi in Prometheus

Il dashboard e le regole di allarme dipendono dal modo in cui i nomi delle
metriche arrivano in Prometheus. Presuppongono la traduzione dell'exporter
Prometheus del collector con `add_metric_suffixes: true` (la strategia
OpenTelemetry-Prometheus "con suffissi"):

- i punti nei nomi e nelle etichette diventano trattini bassi;
- l'unità viene aggiunta: `s` dà `_seconds`, `ms` dà `_milliseconds`, `By` dà
  `_bytes`; le unità tra parentesi graffe, come `{call}`, vengono eliminate;
- i contatori terminano con `_total`; gli istogrammi aggiungono `_bucket`,
  `_sum` e `_count`;
- gli attributi della risorsa diventano etichette grazie a
  `resource_to_telemetry_conversion`, quindi filtri su `service_name`.

Così `tasselli.audit.seal_lag` (`s`) diventa
`tasselli_audit_seal_lag_seconds_bucket`, `tasselli.mcp.tool.calls` diventa
`tasselli_mcp_tool_calls_total` e `dotnet.thread_pool.queue.length` diventa
`dotnet_thread_pool_queue_length`. Lascia la temporalità OTLP sul valore
cumulativo predefinito.

Se cambi strategia, per esempio per conservare i punti originali, le query
smettono di corrispondere e devi riscriverle.

### Prometheus 3 senza collector

Prometheus 3 può ricevere direttamente metriche OTLP, quindi un host che ha
bisogno solo delle metriche non richiede un collector. Avvia Prometheus con
`--web.enable-otlp-receiver`, mantieni la traduzione predefinita (escape con
trattini bassi e suffissi, gli stessi nomi di sopra), promuovi gli attributi
della risorsa su cui filtra il dashboard e punta solo il segnale delle
metriche:

```yaml
otlp:
  promote_resource_attributes: [service.name, service.version]
```

```bash
OTEL_EXPORTER_OTLP_METRICS_ENDPOINT=http://prometheus:9090/api/v1/otlp/v1/metrics
OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
```

Usa la variabile generale del protocollo: l'esportatore ignora
`OTEL_EXPORTER_OTLP_METRICS_PROTOCOL` e parlerebbe gRPC. Tasselli usa una
variabile di endpoint di segnale così com'è, quindi il percorso resta intatto. Verifica i nomi delle opzioni sulla versione di
Prometheus che esegui.

### Dashboard e allarmi

- [Dashboard Grafana](https://github.com/fabricatorsltd/tasselli-dotnet/blob/main/docs/assets/observability/tasselli-dashboard.json):
  tempo fino all'inizio della risposta e rapporto di 5xx, saturazione del
  runtime (CPU, working set, GC, coda del thread pool, contesa sui lock,
  eccezioni), ritardo di sigillatura dell'audit e fallimenti di verifica,
  fallimenti delle notifiche, chiamate, rifiuti e durata MCP. Importalo e
  scegli l'origine dati Prometheus.
- [Regole di allarme](https://github.com/fabricatorsltd/tasselli-dotnet/blob/main/docs/assets/observability/tasselli-alerts.yaml):
  caricale con `rule_files`. Le soglie sono punti di partenza.

I pannelli di latenza ed errori richiedono
`UseTasselliRequestDiagnosticsWithPolicy`, perché Tasselli non aggiunge le
metriche server di ASP.NET Core. I pannelli di saturazione richiedono
`IncludeRuntimeMetrics`. Questi file sono stati scritti sui nomi delle metriche
presenti nel codice e non sono stati eseguiti su un Prometheus e un Grafana
reali: controlla ogni pannello dopo l'importazione.

## Strumenti della posta

L'outbox della posta e il flusso Graph per mail grandi pubblicano
contatori e un istogramma sul meter `Tasselli.Mailing`, come
`tasselli.mail.outbox.completed` (tag `state`) e
`tasselli.mail.attachments.failed` (tag `reason`). `AddTasselliObservability`
sottoscrive il meter; un host con una propria configurazione OpenTelemetry aggiunge
`AddMeter("Tasselli.Mailing")`. I tag sono nomi di enum limitati; nessuno contiene
un indice di database, un tenant, un mittente, un indirizzo, un riferimento o il
nome di un file. Il [meter della posta](/tasselli-dotnet/0.41.0/en/background-work#mail-meter) elenca ogni
strumento.

## Strumenti dei calendari

I [calendari collegati](/tasselli-dotnet/0.41.0/en/connecting-calendars) pubblicano contatori sul meter
`Tasselli.Calendars`, come `tasselli.calendars.failures` (tag `provider` e `failure`).
`AddTasselliObservability` lo sottoscrive; un host con una propria configurazione
OpenTelemetry aggiunge `AddMeter("Tasselli.Calendars")`. Il
[meter dei calendari](/tasselli-dotnet/0.41.0/en/background-work#calendar-meter) elenca ogni strumento.

## Verificare la distribuzione

Controlla i log strutturati in locale, quindi verifica l'identità della risorsa
e la propagazione delle tracce sul collector effettivo. La suite di accettazione
loopback di Tasselli copre l'ambiente locale. Verifica separatamente il
collector, le policy di rete e le impostazioni di conservazione del cliente.

Approfondisci con l'[API di osservabilità](/tasselli-dotnet/0.41.0/en/api.tasselli.observability)
e l'[API di diagnostica HTTP](/tasselli-dotnet/0.41.0/en/api.tasselli.observability.aspnetcore).
