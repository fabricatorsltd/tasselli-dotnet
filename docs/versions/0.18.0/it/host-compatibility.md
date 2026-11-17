# Adattare gli host esistenti e pianificare le migrazioni

Funzionalità **rilasciata in Foundation 0.13.0**. L'installazione di
questi pacchetti non modifica il codice o il database dell'applicazione the consumer.

## Il prodotto gestisce i record cifrati esistenti

Foundation non aggiunge profili crittografici legacy e non prova una
seconda catena di scopi dopo un errore di decifratura. Il prodotto che
migra record esistenti gestisce il lettore precedente, il discriminatore
del formato, la transazione di migrazione, lo stato di avanzamento, i
nuovi tentativi e il piano di rollback. Deve conservare le voci del
key ring e i certificati con cui sono cifrate finché tutti i record
dipendenti sono stati migrati.

Durante la transizione, the consumer conserva il proprio protector OAuth esistente,
con un singolo scopo. the consumer decifra esplicitamente il vecchio payload e
lo protegge con il nuovo ambito di Foundation. Sostituisci il lettore solo quando i record
sono leggibili nel nuovo formato. Evita di classificare i record con
un fallback di decifratura generico.

L'adattatore di persistenza del key ring usa il formato standard
Microsoft. Quando lo adotti, conserva la tabella delle chiavi, il
discriminatore applicativo e i certificati richiesti. In questo modo
i protector esistenti restano utilizzabili. Catene di scopi diverse
rimangono incompatibili. I cookie esistenti mantengono i propri scopi.
Vedi [protezione dei segreti](/dotnet-foundation/0.18.0/en/secret-protection)
per le regole su archiviazione e certificati.

Il solo nome Development dell'ambiente non permette di salvare chiavi
in chiaro. Occorre anche impostare `AllowUnencryptedKeysInDevelopment`,
che ha valore predefinito false. Negli stack di sviluppo condivisi che
richiedono chiavi cifrate, mantieni false e fornisci il certificato,
anche quando ASP.NET segnala Development.

## Relay SMTP in chiaro con autorizzazione esplicita

`SmtpSecurity.StartTls` rimane l'impostazione predefinita e richiede TLS.
`Tls` richiede TLS implicito. Nessuna delle due modalità passa
automaticamente al trasporto in chiaro. `UnencryptedLoopback` continua
ad accettare solo un indirizzo IP loopback letterale.

Per un relay in chiaro esplicitamente autorizzato, anche con nomi DNS
Docker, usa questa configurazione.

```csharp
var options = new SmtpOptions
{
    Host = "smtp",
    Port = 25,
    Security = SmtpSecurity.UnencryptedTrustedRelay
};
```

Questa modalità invia deliberatamente senza TLS. L'accesso anonimo
al relay non richiede un'altra impostazione. Per impostazione
predefinita, password e token OAuth sono rifiutati **in entrambe** le
modalità in chiaro, incluso il loopback, prima di trasmettere le
credenziali. Anche OAuth con connessione rifiuta il profilo prima di
acquisire un token. L'invio di credenziali senza TLS richiede
l'impostazione separata dell'host attendibile
`AllowCredentialsOverUnencryptedConnection = true`. La scelta del
trasporto in chiaro o l'allentamento della convalida dei certificati
non concede implicitamente tale permesso. Per i modi TLS questa
eccezione non serve.

Il trasporto non deduce l'attendibilità della rete dal DNS o da un
indirizzo privato e non aggiunge downgrade opportunistici. Il prodotto
sceglie il relay e definisce la policy di rete. Accetta le impostazioni
SMTP grezze solo da richieste autenticate e autorizzate. Le policy di
convalida dei certificati valgono solo nelle modalità che usano TLS.

L'invio SMTP autonomo e quello associato alla connessione classificano
gli errori di trasporto con `MailSubmissionException`, escludendo
eccezioni interne o risposte grezze di MailKit. Un errore di
autenticazione è AuthenticationRequired. Un rifiuto esplicito e
permanente è Rejected. Una disconnessione dopo l'inizio dell'invio
è UnknownOutcome e un nuovo tentativo può duplicare il messaggio.
Le sonde di connessione continuano a escludere del tutto MAIL/RCPT/DATA.

## Template che eseguono già l'escape dei valori

Il valore esistente `TemplateOutputKind.Html` continua a codificare le
stringhe di input automaticamente. Cambiare il valore predefinito
esporrebbe senza avviso i template che vi fanno affidamento. Per un
template attendibile il cui autore controlla già l'escape, scegli
esplicitamente questa modalità.

```csharp
string body = await renderer.RenderAsync(
    "<p>{{ name | html.escape }}</p>",
    data,
    TemplateOutputKind.HtmlExplicitEscaping,
    cancellationToken);
```

La modalità passa al template valori grezzi e rende disponibile
`html.escape` tramite `HtmlEncoder.Default`. Il template può così
continuare a gestire l'escape senza eseguirlo due volte. Il template deve
eseguire l'escape di ogni valore non attendibile da inserire nell'HTML.
L'inserimento grezzo è intenzionale. La convalida degli URL e l'escape
JavaScript richiedono controlli distinti dall'escape HTML. Solo autori
di template attendibili possono selezionare la modalità. L'output
testuale resta identico. Mantieni attivo `html.escape` globalmente.
La cache di parsing condivide solo la sintassi. Dati di rendering,
funzioni e modalità di codifica rimangono isolati per chiamata.

Il prodotto sceglie questa modalità per i singoli template migrati
oppure li migra alla codifica automatica. Foundation non modifica i
template salvati e non sceglie la modalità in base alla presenza di
`html.escape` nel sorgente.

## Fasi temporali con nome e pannelli di sviluppo esistenti

Colloca la diagnostica all'esterno delle fasi da misurare. I checkpoint
misurano l'esecuzione in avanti della pipeline dal checkpoint
precedente. Il primo parte dall'ingresso nella diagnostica. La
misurazione dell'endpoint va dall'ultimo checkpoint all'inizio della
risposta.

```csharp
app.UseFabricatorsRequestDiagnostics(options =>
{
    options.DisclosurePolicy = "diagnostics.read";
    options.ExposeInDevelopment = false;
});
app.UseAuthentication();
app.UseAuthorization();
app.StampFoundationTimingPhase("auth");
// Resolve the authorized product scope here.
app.StampFoundationTimingPhase("scope");
```

`RequestMeasurements.Current` offre anche `MeasurePhase(name)` e
`RecordPhase(name, duration)` per operazioni di dominio con limiti.
I nomi sono identificatori statici attendibili. Usano lettere ASCII
minuscole, cifre, trattini e underscore, iniziano con una lettera,
hanno al massimo 32 caratteri e possono essere al massimo 32 nomi
distinti per richiesta. I nomi standard backend/total/endpoint/db/cache
sono riservati. Misurazioni ripetute e concorrenti di una fase
accumulano conteggio e durata senza attraversare gli scope delle richieste.

I valori totali, dell'endpoint e delle fasi con nome vengono fissati
insieme da un unico timestamp monotono all'avvio della risposta, prima
di qualsiasi controllo asincrono della policy di visibilità. L'adattatore
JSON riceve la stessa istantanea. Il lavoro per la verifica di visibilità
non può aumentare la durata dell'endpoint lasciando il totale fermo a
un istante precedente.

Server-Timing include backend, il suo alias total, endpoint, le fasi
con nome e gli aggregati per database e cache. Database, cache e scope
manuali possono sovrapporsi ad altre fasi. Sommarli non restituisce
la durata effettiva. Le misurazioni terminano all'avvio della risposta,
prima della fine di un eventuale streaming o del caricamento della
pagina nel browser.

Il campo facoltativo `RequestDiagnosticsOptions.JsonHeaderName` emette
un report JSON soggetto allo stesso controllo di visibilità. Chi usa il
pacchetto può impostare `JsonPayloadFactory` per adattare il report ai
nomi dei campi di un frontend esistente, per esempio il contratto
`x-qa-timing`. Foundation non fornisce header o payload specifici per the consumer.
I nomi degli header devono essere token ASCII con prefisso X. I payload
JSON oltre 8192 caratteri vengono omessi. La callback viene eseguita solo
dopo l'autorizzazione alla visibilità. Tieni segreti, identificatori e
percorsi grezzi delle richieste fuori dalla callback.

La visibilità in produzione richiede ancora una policy di autorizzazione.
Era già supportata nella 0.12.0. Nella 0.13.0 era disponibile per
impostazione predefinita in Development. La 0.14.0 la disabilita per
impostazione predefinita. Per i nuovi host, usa il
[controllo pubblico di permessi e ambiente](/dotnet-foundation/0.18.0/en/authorization).
Spetta a chi integra il pacchetto decidere se il BFF inoltra gli header e
se possono essere esposti tra origini diverse.

## Percorsi OpenAPI e filtri applicativi

```csharp
services.AddFoundationOpenApi("Product API", configure: swagger =>
    swagger.OperationFilter<ProductGatingFilter>());
app.MapFoundationOpenApi(options =>
{
    options.DocumentRoutePattern = "/swagger/{documentName}/swagger.json";
    options.UiRoutePrefix = "/reference";
    options.AuthorizationPolicy = "docs.read";
});
```

Scalar usa la stessa route configurata per il documento. I punti di
accesso al documento e all'interfaccia sono entrambi soggetti alla
policy configurata, anche in Development quando la policy è presente.
In assenza di una policy, il mapping in produzione resta disabilitato.
I valori predefiniti per chi usa già i pacchetti rimangono
`/openapi/{documentName}.json` e `/scalar`. Registra i filtri tramite
la callback SwaggerGen. Il prodotto gestisce i metadati di sicurezza
degli endpoint e l'implementazione dei filtri. the consumer deve adattare i propri
filtri all'API Swashbuckle 11 selezionata in the consumer. Foundation non li importa.

## Logging nelle API e nei worker classici

`AddFoundationObservability` supporta sia `IHostApplicationBuilder`
sia il classico `IHostBuilder`. Le chiamate esistenti a
`AddFabricatorsObservability` rimangono supportate. La base selezionata
include già Serilog.Extensions.Hosting 10 e OpenTelemetry 1.21.
Non serve un ulteriore downgrade delle dipendenze.

```csharp
new HostBuilder().AddFoundationObservability(
    (context, options) =>
    {
        options.ServiceName = "product-worker";
        options.EnableConsoleSink = false;
    },
    (context, logger) => logger.ReadFrom.Configuration(context.Configuration));
```

Il sink console JSON compatto predefinito è attivo finché non viene
disabilitato esplicitamente. Disabilitalo quando il prodotto dichiara
già un proprio sink console nella configurazione. Configura il logger
tramite la callback di Foundation per evitare di registrare un secondo
provider Serilog separato. La correlazione delle tracce e il filtro dei
log sensibili del framework valgono per entrambi gli stili di host.
La configurazione OTLP facoltativa usa gli stessi metadati di servizio
e la stessa registrazione del provider.

## Verifiche e attività di adozione

La suite di verifica esercita SMTP basato su un nome host con un relay
locale reale, l'oscuramento degli errori SMTP grezzi, la codifica
esplicita e predefinita dei template, gli endpoint OpenAPI personalizzati
protetti, i filtri delle operazioni del prodotto, le fasi temporali con
nome e la visibilità JSON, gli host worker classici e moderni e un host
indipendente che usa i pacchetti ed emette una sola riga su console.
La configurazione DNS e di rete del relay privato e le migrazioni dei
record e dei template di the consumer fanno parte della distribuzione del prodotto.
Questi test non dimostrano che siano già state distribuite.
