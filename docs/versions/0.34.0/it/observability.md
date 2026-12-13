# Analizzare i tempi delle richieste al backend

Correla log strutturati e tracce ed esponi il contributo del server a un
futuro pannello sulle prestazioni della pagina senza divulgare query SQL o
input sensibili.

## Configurare l'host

AddTasselliObservability configura il formato JSON compatto di Serilog,
la correlazione delle tracce e le risorse OpenTelemetry. Fornisci ServiceName
e ServiceVersion. Gli exporter OTLP si attivano solo quando configuri
esplicitamente OtlpEndpoint. Un worker che produce log può usare questo
pacchetto indipendentemente dagli adattatori ASP.NET o EF.

AddTasselliHttpDiagnostics e UseTasselliRequestDiagnosticsWithPolicy aggiungono
misurazioni delle richieste. L'interceptor EF facoltativo misura la durata
dei comandi senza raccogliere testo SQL o parametri. Aggiungi span di dominio
per le operazioni di prodotto significative ed escludi dai nomi degli span
il contenuto dei documenti, le credenziali e gli identificatori dei clienti.

## Correlare le richieste

Disponibile dalla **0.22.0**. Ogni risposta di un host che chiama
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
Dalla **0.23.0** entrambi tengono inoltre lontane da ASP.NET Core e dal server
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
dell'eccezione. A parte quelle intestazioni di cache, la risposta è la stessa in
ogni modalità.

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

Dalla 0.34.0 `AddTasselliAccess` installa la risoluzione dell'indirizzo e il
gate dopo la correlazione delle richieste, quindi i log del gate riportano l'id
di traccia. Registrare un filtro marcato `IRequestCorrelationStartupFilter` dopo
`AddTasselliAccess` fa fallire l'avvio (vedi
[i controlli all'avvio](/tasselli-dotnet/0.34.0/en/conditional-access#start-checks)).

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

Dalla 0.14.0, i tempi restano nascosti per impostazione predefinita, anche in
Development. Usa il [controllo pubblico di autorizzazione](/tasselli-dotnet/0.34.0/en/authorization)
per richiedere sia l'abilitazione esplicita nell'ambiente sia il permesso
diagnostico corrente. Per compatibilità, l'API di basso livello conserva una
deroga esplicita per Development o una `DisclosurePolicy` definita dal
prodotto. La release 0.13.0 abilitava l'esposizione in Development per
impostazione predefinita. La modifica al sorgente cambia tale impostazione.
Una singola intestazione del chiamante o un singolo ruolo non basta per
abilitare la diagnostica. Mantieni `Cache-Control: no-store` nel BFF o nel proxy
e tieni la telemetria interna indipendente dall'esposizione nella risposta.

Dalla **0.16.0**, il controllo pubblico valuta la policy registrata senza
generare un log di errore di autorizzazione o bloccare la richiesta in caso
di normale rifiuto dell'esposizione. L'autorizzazione dell'endpoint continua
a usare le policy ASP.NET e a registrare i rifiuti. I requisiti aggiuntivi
della policy e gli adattatori che verificano i permessi correnti continuano a
valere. Il middleware di basso livello accetta anche `DisclosurePredicate`.
Quando è presente, un risultato false esclude la deroga di Development e la
policy precedente.

L'intestazione del trace id è sempre presente; vedi
[correlare le richieste](/tasselli-dotnet/0.34.0/en/observability#correlate-requests). Il
middleware omette le intestazioni di timing e JSON se la risposta dichiara direttive di cache o
riconvalida, oppure contiene validatori o metadati della cache. Mantiene le
intestazioni esistenti, incluse quelle per la cache CDN pubblica. Mantiene una
policy no-store già presente e la aggiunge quando l'esposizione è consentita e
la risposta è priva di una policy di cache. Posiziona la diagnostica all'esterno
dei componenti che scrivono nella cache delle risposte, affinché il callback
OnStarting legga la loro policy finale. Il BFF deve preservare questo confine ed
escludere i tempi privati dalle risposte pubbliche memorizzate in cache.

Dalla 0.16.0 vengono conservati gli errori dei comandi EF e dell'host,
incluse le eccezioni all'avvio. Per impostazione predefinita, le query SQL
riuscite e gli eventi ASP.NET grezzi di inizio e fine richiesta restano
soppressi. Tasselli fornisce eventi di completamento con dati filtrati.
`ObservabilityOptions.IncludeFrameworkRequestLogs` abilita esplicitamente gli
eventi grezzi quando servono all'host. Possono contenere URL completi e
duplicare i log di completamento. Per i comandi SQL falliti rimane attivo
l'oscuramento predefinito dei parametri di EF. I valori letterali nelle query
SQL e EnableSensitiveDataLogging possono comunque esporre dati. La pulizia
del testo SQL resta a carico del prodotto.

## Verificare la distribuzione

Controlla i log strutturati in locale, quindi verifica l'identità della risorsa
e la propagazione delle tracce sul collector effettivo. La suite di accettazione
loopback di Tasselli copre l'ambiente locale. Verifica separatamente il
collector, le policy di rete e le impostazioni di conservazione del cliente.

Approfondisci con l'[API di osservabilità](/tasselli-dotnet/0.34.0/en/api.tasselli.observability)
e l'[API di diagnostica HTTP](/tasselli-dotnet/0.34.0/en/api.tasselli.observability.aspnetcore).
