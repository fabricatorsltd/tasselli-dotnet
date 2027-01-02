# Adattare gli host esistenti e pianificare le migrazioni

Funzionalità rilasciata. L'installazione di
questi pacchetti non modifica il codice o il database dell'applicazione
che li usa.

## Il prodotto gestisce i record cifrati esistenti

Tasselli non aggiunge profili crittografici legacy e non prova una
seconda catena di scopi dopo un errore di decifratura. Il prodotto che
migra record esistenti gestisce il lettore precedente, il discriminatore
del formato, la transazione di migrazione, lo stato di avanzamento, i
nuovi tentativi e il piano di rollback. Deve conservare le voci del
key ring e i certificati con cui sono cifrate finché tutti i record
dipendenti sono stati migrati.

Durante la transizione, l'applicazione conserva il proprio protector
OAuth, decifra esplicitamente il vecchio payload e lo protegge con il
nuovo ambito di Tasselli. Sostituisci il lettore solo quando i record
sono leggibili nel nuovo formato. Evita di classificare i record con
un fallback di decifratura generico.

L'adattatore di persistenza del key ring usa il formato standard
Microsoft. Quando lo adotti, conserva la tabella delle chiavi, il
discriminatore applicativo e i certificati richiesti. In questo modo
i protector esistenti restano utilizzabili. Catene di scopi diverse
rimangono incompatibili. I cookie esistenti mantengono i propri scopi.
Vedi [protezione dei segreti](/tasselli-dotnet/0.41.0/en/secret-protection)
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
oppure li migra alla codifica automatica. Tasselli non modifica i
template salvati e non sceglie la modalità in base alla presenza di
`html.escape` nel sorgente.

## Fasi temporali con nome e pannelli di sviluppo esistenti

Colloca la diagnostica all'esterno delle fasi da misurare. I checkpoint
misurano l'esecuzione in avanti della pipeline dal checkpoint
precedente. Il primo parte dall'ingresso nella diagnostica. La
misurazione dell'endpoint va dall'ultimo checkpoint all'inizio della
risposta.

```csharp
app.UseTasselliRequestDiagnosticsWithPolicy(options =>
{
    options.DisclosurePolicy = "diagnostics.read";
    options.ExposeInDevelopment = false;
});
app.UseAuthentication();
app.UseAuthorization();
app.StampTasselliTimingPhase("auth");
// Resolve the authorized product scope here.
app.StampTasselliTimingPhase("scope");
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
di un header di timing esistente. Tasselli non fornisce header o payload specifici di un prodotto.
I nomi degli header devono essere token ASCII con prefisso X. I payload
JSON oltre 8192 caratteri vengono omessi. La callback viene eseguita solo
dopo l'autorizzazione alla visibilità. Tieni segreti, identificatori e
percorsi grezzi delle richieste fuori dalla callback.

La visibilità in produzione richiede ancora una policy di autorizzazione.
La visibilità predefinita delle risposte è disattivata, anche in Development.
Per i nuovi host, usa il
[controllo pubblico di permessi e ambiente](/tasselli-dotnet/0.41.0/en/authorization).
Spetta a chi integra il pacchetto decidere se il BFF inoltra gli header e
se possono essere esposti tra origini diverse.

## Percorsi OpenAPI e filtri applicativi

```csharp
services.AddTasselliOpenApi("Product API", configure: swagger =>
    swagger.OperationFilter<ProductGatingFilter>());
app.MapTasselliOpenApi(options =>
{
    options.DocumentRoutePattern = "/swagger/{documentName}/swagger.json";
    options.UiRoutePrefix = "/reference";
    options.AuthorizationPolicy = "docs.read";
});
```

Scalar usa la stessa route configurata per il documento. I punti di
accesso al documento e all'interfaccia sono entrambi soggetti alla
policy configurata, anche in Development quando la policy è presente.
In assenza di una policy, il mapping in produzione resta disabilitato, a meno
che l'host non imposti `AllowAnonymous`.
I valori predefiniti per chi usa già i pacchetti rimangono
`/openapi/{documentName}.json` e `/scalar`. Registra i filtri tramite
la callback SwaggerGen. Il prodotto gestisce i metadati di sicurezza
degli endpoint e l'implementazione dei filtri. L'host deve adattare i propri
filtri all'API Swashbuckle 11 selezionata. Tasselli non li importa.

### Pubblicare un contratto scritto a mano

Un host che scrive a mano il proprio documento OpenAPI lo dà a `MapTasselliOpenApi`:

```csharp
string contract = Path.Combine(app.Environment.ContentRootPath, "contract.yaml");
app.MapTasselliOpenApi(options =>
{
    options.Documents.Add(
        WrittenOpenApiDocument.FromYaml("v1", File.ReadAllBytes(contract), "Orders API"));
    options.AllowAnonymous = true;
    options.IsolatedPage = true;
    options.TestRequests = !app.Environment.IsProduction();
});
```

- **Servito così com'è.** Tasselli non analizza, non controlla e non converte il documento,
  quindi OpenAPI 3.1 resta 3.1. `FromJson` accetta JSON. I byte vengono letti una volta: un
  file modificato richiede un riavvio. `dotnet publish` lascia fuori un file YAML: includilo
  nel progetto con `CopyToPublishDirectory`.
- **Al posto di quello generato.** Con uno o più documenti scritti a mano quello generato
  non viene pubblicato, e l'host non ha bisogno di `AddTasselliOpenApi`. La pagina elenca
  ogni documento scritto a mano.
- **Indirizzo.** Il nome prende il posto di `{documentName}` in `DocumentRoutePattern`. Quando
  il modello termina con `.json`, un documento YAML termina con `.yaml`: qui
  `/openapi/v1.yaml`.
- **Chi può leggerlo.** I documenti scritti a mano seguono la stessa regola di quello
  generato: fuori da Development richiedono `AuthorizationPolicy` o `AllowAnonymous`.
- **Pagina di un documento.** `/scalar/v1` mostra un documento pubblicato, scritto a mano o
  generato. Qualsiasi altro nome risponde 404.

Ognuna di queste opzioni funziona anche da sola, e con il documento generato:

| Opzione | Predefinito | Effetto |
| --- | --- | --- |
| `AllowAnonymous` | `false` | Chiunque può leggere i documenti e la pagina, in ogni ambiente e con una fallback policy. Non insieme a `AuthorizationPolicy` |
| `IsolatedPage` | `false` | La pagina non carica nulla da un'altra origine: niente font remoti, telemetria, assistente o link al client ospitato |
| `TestRequests` | `true` | `false` nasconde le richieste di prova sulla pagina |

Prima di aprire una pubblicazione, leggi il documento come farebbe un estraneo: uno generato
elenca ogni route dell'host, comprese quelle interne. Un `Documents` vuoto significa quello
generato, quindi un host che carica i file da una cartella deve fermarsi quando non ne trova.
Gli endpoint portano `IAllowAnonymous`, quindi un tuo middleware che chiede una chiave deve
guardare i metadati dell'endpoint. I limiti di frequenza restano all'host.

`IsolatedPage` invia una `Content-Security-Policy` con un nonce nuovo a ogni risposta.
Conosci i suoi limiti:

- Le richieste di prova raggiungono solo l'origine della pagina. Quando `servers` nel
  documento indica un'altra origine, il browser le blocca, e blocca anche la richiesta del
  token di un flusso OAuth.
- Immagini e riferimenti presso altre origini non vengono caricati.
- Gli stili richiedono `'unsafe-inline'`, perché la pagina li scrive mentre è in esecuzione.
- Sostituisce una policy impostata dal tuo middleware prima dell'esecuzione della pagina.
  Una impostata o aggiunta dopo dal tuo host o da un proxy non conosce il nonce e ferma la
  pagina: lì lascia fuori questo indirizzo.

Nascondere le richieste di prova cambia solo la pagina. L'API accetta le stesse chiamate da
qualsiasi altro client, quindi la protezione restano i suoi controlli.

## Logging nelle API e nei worker classici

`AddTasselliObservability` supporta sia `IHostApplicationBuilder`
sia il classico `IHostBuilder`. Le chiamate esistenti a
`AddTasselliObservability` rimangono supportate. La base selezionata
include già Serilog.Extensions.Hosting 10 e OpenTelemetry 1.21.
Non serve un ulteriore downgrade delle dipendenze.

```csharp
new HostBuilder().AddTasselliObservability(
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
tramite la callback di Tasselli per evitare di registrare un secondo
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
record e dei template dell'host fanno parte della distribuzione del prodotto.
Questi test non dimostrano che siano già state distribuite.
