# Pianificare attività e inviare posta in modo affidabile

Tasselli fornisce adattatori per il calcolo, il rendering e il trasporto e
una outbox della posta con un dispatcher, un registro degli invii
e anteprime oscurate. Ricorrenze di dominio, campagne e consenso dei
destinatari spettano al prodotto.

## Calcolare un'occorrenza

CronScheduleCalculator.Next accetta un'espressione cron a cinque campi, un
fuso orario di sistema esplicito e un istante di riferimento UTC. Restituisce
in UTC la prima occorrenza strettamente successiva a quell'istante. Nel
contratto di pianificazione del prodotto definisci come gestire l'ora legale,
gli aggiornamenti dei dati sui fusi orari e le ricorrenze a fine mese.

Le settimane e i mesi alterni e l'anticipo per generare le bozze di fattura
sono regole di dominio. Per mantenere la ricorrenza delle fatture ed evitare
bozze duplicate servono meccanismi oltre al timer cron.

## Salvare prima di inviare

Scrivi la modifica di dominio e la mail nella stessa transazione del database,
poi lascia che un worker la invii fuori da quella transazione. Tasselli
fornisce questa outbox; un prodotto che mantiene una propria outbox
segue le stesse regole: acquisisce un lease sull'elemento, ricontrolla i
permessi correnti, genera il contenuto, lo invia, salva l'esito e non tiene mai
aperta la transazione di dominio durante l'invio SMTP o HTTP.

### Mappare la outbox e registrarla

La outbox vive nel tuo `DbContext` e funziona su SQLite, PostgreSQL e SQL
Server. Applica le configurazioni, poi genera una migrazione; Tasselli non ne
distribuisce.

```csharp
protected override void OnModelCreating(ModelBuilder modelBuilder)
{
    modelBuilder.ApplyConfiguration(new MailTemplateConfiguration("mail"));
    modelBuilder.ApplyConfiguration(new MailOutboxConfiguration("mail"));
    modelBuilder.ApplyConfiguration(new MailOutboxMarkerConfiguration("mail"));
    modelBuilder.ApplyConfiguration(new MailDeliveryLogConfiguration("mail"));
    modelBuilder.ApplyConfiguration(new MailPreviewConfiguration("mail"));
}
```

```csharp
builder.Services.AddTasselliDataProtectionEf<AppDbContext>(environment, options =>
{
    options.ApplicationName = "app";
    options.KeyEncryptionCertificate = certificate;
});
builder.Services.AddTasselliMailTemplates(options =>
{
    options.Locales.Add("en");
    options.Locales.Add("it");
    options.DefaultLocale = "en";
});
builder.Services.AddTasselliMailTemplateStore<AppDbContext>();
builder.Services.AddTasselliGraphSystemMail(configureGraph);
builder.Services.AddTasselliMailOutbox<AppDbContext>(options =>
{
    options.MessageIdDomain = "mail.example.com";
    options.DefaultFrom = "Example <noreply@example.com>";
});
builder.Services.AddTasselliMailOutboxDispatcher<AppDbContext>();
builder.Services.Configure<HostOptions>(options =>
    options.ShutdownTimeout = TimeSpan.FromSeconds(120)
);
```

- `AddTasselliMailOutbox` registra `IMailOutboxWriter`, `IMailOutbox`,
  `IMailDeliveryLog`, `IMailPreviewReader`, il renderer predefinito e il
  classificatore predefinito. I payload sono cifrati con
  `IBinarySecretProtector`, che `AddTasselliDataProtection` registra.
- `AddTasselliMailOutboxDispatcher` aggiunge il dispatcher ospitato e
  richiede `DefaultFrom`. Gli host solo API che si limitano ad accodare lo
  omettono.
- Un elemento senza `Sender` usa l'`IMailTransport` di sistema; un elemento con
  `Sender` usa `IConnectedMailTransport` con quell'id di connessione.
- Il dispatcher non annulla mai un invio quando l'host si arresta. Imposta
  `HostOptions.ShutdownTimeout` ad almeno `SubmitTimeout` più 30 secondi, il
  tempo che il dispatcher concede per registrare il risultato. Il valore
  predefinito di .NET è 30 secondi e `SubmitTimeout` vale 60 per impostazione
  predefinita. Un arresto durante la generazione rilascia l'elemento
  invariato, e non ne inizia un'altra. Concedi almeno 65 secondi quando un tuo
  renderer o resolver della lingua può ignorare il suo token: l'arresto lo aspetta
  fino al suo limite.

### Accodare nella tua transazione

`IMailOutboxWriter.EnqueueAsync` aggiunge righe tracciate al tuo contesto. Il
tuo `SaveChanges` scrive la mail insieme alla modifica di dominio, oppure
annulla entrambe. Le colonne che aggiungi nell'hook `customize` della
configurazione sono shadow property che imposti sul record restituito:

```csharp
MailOutboxEnqueueResult queued = await writer.EnqueueAsync(
    new MailOutboxItem("app", "welcome", user.Email, model)
    {
        CorrelationKey = "signup:" + user.Id,
        Context = contextJson,
        Subject = new AuthenticationSubject(authority, user.Id),
    },
    db,
    ct
);
if (queued.Record is { } record)
{
    db.Entry(record).Property("SendingTeamId").CurrentValue = teamId;
}
await db.SaveChangesAsync(ct);
```

`IMailOutbox.EnqueueAndSaveAsync` fa lo stesso in un proprio contesto. Ogni
elemento riceve il Message-ID `{id:N}@{MessageIdDomain}`, che ogni tentativo
riusa. `Context` contiene al massimo 2000 caratteri di dati di prodotto non
segreti; arriva a `IMailOutboxLocaleResolver`, al renderer e all'observer.

Imposta `Subject` sull'account a cui è destinata la posta ogni volta che lo
conosci: la posta dell'account, come il reset della password e
i link di accesso via email, e la posta di prodotto per un utente. La riga
salva solo la sua chiave di account, nella colonna `SubjectKey`, e la
[cancellazione dell'interessato](/tasselli-dotnet/0.41.0/en/subject-erasure#before-you-call-it)
trova poi la posta con quella chiave anche quando non conosci più l'indirizzo,
e non la oscura mai per grafia per un altro soggetto. La posta delle notifiche
e dei digest lo imposta già. Un soggetto non valido (authority vuota, id utente
vuoto) viene rifiutato con `ArgumentException`. Prendi `Subject` solo dai tuoi
registri di chi è il destinatario della posta: un `Subject` sbagliato fa sì che
la cancellazione di quell'altro soggetto elimini o oscuri la posta, mentre la
cancellazione del destinatario reale la lascia intatta e la conta in `Protected`.

La outbox mappa una colonna nullable `SubjectKey` (64
caratteri) e il suo indice: genera la migrazione, che contiene un `AddColumn` e
un `CreateIndex` su `mail_outbox`. Un host che non può ancora aggiungere la
colonna chiama `Ignore(r => r.SubjectKey)` nell'hook `customize`; così non
salva alcuna chiave e la cancellazione trova la sua posta solo per grafia.

### Trovare la posta di una richiesta

Il dispatcher invia una mail più tardi, fuori dalla traccia della richiesta che l'ha
accodata. Un'altra chiamata sul modello, dopo la mappatura della outbox, conserva sulla
riga il trace id della richiesta:

```csharp
modelBuilder.ApplyConfiguration(new MailOutboxConfiguration("mail"));
modelBuilder.ApplyTasselliMailTraceId();
```

Genera la migrazione: aggiunge a `mail_outbox` la colonna nullable `TraceId` (32
caratteri) e il suo indice. Applicala prima di distribuire il codice con la chiamata, e
su una tabella grande costruisci l'indice online. L'`X-Tasselli-TraceId` citato da un
utente porta allora alla posta, e `MailOutboxEntry.TraceId` porta da una mail ai log
della sua richiesta:

```csharp
OffsetPage<MailOutboxEntry> mails = await outbox.QueryAsync(
    new MailOutboxFilter { TraceId = traceId },
    page,
    ct
);
```

- **Ciò che viene salvato** è il trace id W3C dell'activity corrente al momento
  dell'accodamento, e nient'altro della traccia. Anche una richiesta non campionata dà
  il suo id. Un lavoro in background dà il proprio, e il codice senza un'activity W3C
  non ne dà nessuno.
- **Un duplicato** lascia la prima riga com'è, quindi una richiesta ripetuta non trova
  nulla con il proprio id.
- **La mail di una notifica** prende
  l'[id della notifica](/tasselli-dotnet/0.41.0/en/notifications#find-the-notifications-of-a-request), o nessuno
  quando quella colonna non è mappata. Un digest ha molte origini, quindi la sua mail non
  ne ha. Nessuna delle due prende la traccia del worker che la crea.
- **Le righe senza id**, precedenti alla chiamata o scritte da un nodo di una versione
  più vecchia, restano come sono: nulla viene riempito dopo.
- **L'id resta nell'host.** Nessuna intestazione e nessun testo di una mail lo contiene,
  e l'elemento che ricevono un renderer o un resolver del locale ha null al suo posto.
  La cancellazione lo azzera sulle righe che conserva, e alla fine della retention
  sparisce con la riga.
- **La ricerca legge tutto il database**, come ogni filtro di questa tabella, che non ha
  un tenant. In un database condiviso un id può restituire la posta di più tenant.
- **È una chiave di ricerca, mai un permesso.** Se non
  [scegli di chi accettare il contesto di traccia](/tasselli-dotnet/0.41.0/en/observability#trust-incoming-trace-context),
  ogni chiamante può scegliere il trace id della propria richiesta.

Senza la chiamata non viene salvato nulla, e una query con `TraceId` genera una
`InvalidOperationException` che la nomina. La chiamata genera un errore quando esiste
già una tua colonna `TraceId`; senza la chiamata quella colonna resta tua. Un tuo
`IMailOutbox` deve applicare il filtro e un tuo `IMailOutboxWriter` deve salvare l'id:
nessun errore segnala che uno dei due non lo fa. Quel writer non può vedere da quale
notifica viene una mail. Lascia null l'id della posta creata dal worker delle notifiche:
lì l'activity corrente è quella del worker.

### Allegare file a una mail in coda

`MailOutboxItem.Attachments` accetta gli stessi record `MailAttachment`
di un invio diretto (vedi [gli allegati](/tasselli-dotnet/0.41.0/en/connected-mail#attachments) per
l'allowlist, i nomi dei file e i limiti). Dentro la transazione che chiude il
periodo, con il PDF e l'export CSV di quella revisione salvati nella stessa
transazione:

```csharp
var item = new MailOutboxItem("reports", "report.ready", contact.Email, model)
{
    CorrelationKey = $"report:{report.Id}:{report.Revision}",
    Attachments =
    [
        MailAttachment.FromReference("R-2026-0142.pdf", "application/pdf",
            new("report.pdf", report.Id, report.Revision, pdf.Length, pdf.Sha256Hex)),
        MailAttachment.FromReference("R-2026-0142.csv", "text/csv",
            new("report.csv", report.Id, report.Revision, csv.Length, csv.Sha256Hex)),
    ],
};
await writer.EnqueueAsync(item, db, ct);
await db.SaveChangesAsync(ct);
```

Registra `AddTasselliMailAttachments` quando cambi l'allowlist o i limiti, e la
tua `IMailAttachmentSource` per i riferimenti:

```csharp
builder.Services.AddTasselliMailAttachments(options =>
{
    options.MaximumTotalBytes = 20 * 1024 * 1024;
});
builder.Services.AddSingleton<IMailAttachmentSource, ReportAttachmentSource>();
```

- **Per valore o per riferimento.** `MailAttachment.FromContent` salva i byte nel
  payload cifrato del modello, fino a 8 MiB per elemento
  (`MailAttachment.MaximumStoredContentBytes`); l'intero payload deve comunque
  rientrare in `MaximumPayloadBytes`, 12 MiB per impostazione predefinita, che
  lascia circa 7 MiB per i file accanto a un modello di 1 MiB e 4 MiB di
  immagini. I file più grandi vanno per riferimento. Un riferimento salva solo
  `(kind, record id, revision)`, la lunghezza e lo SHA-256, e la tua sorgente
  restituisce i byte quando la mail viene inviata.
- **Durevoli prima della riga.** Il dispatcher può acquisire la riga un attimo
  dopo il commit, quindi salva i byte referenziati nella stessa transazione o
  confermali prima.
- **Rifiuti del writer.** `EnqueueAsync` genera `MailAttachmentException` con
  `NotAllowed` quando gli allegati violano la policy (numero, nomi, tipi di
  media, limiti, riferimenti) e con `TooLarge` quando i byte per valore superano
  8 MiB. Con un `ITenantDatabaseRouter` registrato genera anche
  `InvalidOperationException` quando il router non conosce il contesto, perché
  l'elemento deve registrare il database in cui è stato scritto.
- **Risoluzione.** Il dispatcher risolve i riferimenti dopo il rendering e prima
  che l'elemento passi a `Submitting`, come errore di `Prepare`, quindi un errore
  di risoluzione non è mai un esito sconosciuto. Il payload generato non contiene
  byte degli allegati, quindi ogni tentativo risolve di nuovo e il digest li
  fissa: un nuovo tentativo, un reinvio o un nuovo accodamento inviano i byte
  fissati all'accodamento, oppure nulla. Se il report salvato è cambiato dopo
  l'accodamento l'elemento fallisce con `AttachmentMismatch`; se la mail non
  rientra nel trasporto del mittente fallisce con `MessageTooLarge`.
- **Memoria.** I byte referenziati restano in memoria durante l'invio, entro il
  budget per nodo `MailAttachmentOptions.MaximumInFlightBytes` (256 MiB per
  impostazione predefinita). Un elemento che non ottiene memoria attende al
  massimo metà del lease rimanente e poi torna `Pending`, pronto dopo
  `PollInterval`, senza consumare un tentativo. Il picco per elemento è più alto
  della lunghezza riservata: comporre il MIME aggiunge copie base64, circa tre
  volte i byte degli allegati in tutto, quindi lascia margine sopra
  `MaximumInFlightBytes`.
- **Anteprime e cancellazione.** L'anteprima contiene solo il corpo generato e non
  elenca né salva mai gli allegati. Vedi [cancellare la posta dell'interessato](/tasselli-dotnet/0.41.0/en/background-work#erase-a-subjects-mail).

I motivi di errore salvati sulla riga e passati all'observer sono
`AttachmentNotAllowed`, `AttachmentMissing`, `AttachmentMismatch`,
`AttachmentTooLarge` e `AttachmentUnavailable`, accanto a quelli esistenti.
`MailFailure` non ottiene nuovi valori, quindi un classificatore personalizzato
che fa uno switch su di esso mantiene il suo comportamento.

### Deduplicare e sostituire

- **Deduplicazione.** Un elemento con una `DeduplicationKey` scrive anche un
  marcatore. Un secondo elemento con la stessa chiave restituisce `Duplicate`.
  Un marcatore può rappresentare più mail: `AddMarkerAsync(key, db)` ne scrive
  uno senza elemento, e `ExistingMarkersAsync(keys, db)` legge quali chiavi
  esistono già e le restituisce come le hai scritte, così una collation senza
  distinzione tra maiuscole e minuscole non fa mai collidere un inserimento
  successivo. I marcatori salvati corrispondono secondo la collation della
  colonna, mentre quelli aggiunti ma non ancora salvati corrispondono senza
  distinzione tra maiuscole e minuscole. Un duplicato concorrente emerge come
  `DbUpdateException` dal tuo `SaveChanges`; su PostgreSQL questo interrompe la
  transazione, quindi riprova l'intera transazione oppure usa
  `EnqueueAndSaveAsync`, che segnala la concorrenza come `Duplicate`. I
  marcatori non vengono mai eliminati se non imposti `MarkerRetention`.
- **Sostituzione.** Gli elementi che condividono una `SupersedeKey` si
  sostituiscono a vicenda finché uno non viene inviato. Ne sopravvive
  esattamente uno: il più recente per data di creazione, poi per id
  nell'ordinamento dei Guid proprio del database. Accodare dentro una
  transazione sostituisce subito gli elementi Pending più vecchi; il dispatcher
  ricontrolla prima di inviare e prima di registrare qualsiasi errore.

### Cosa fa il dispatcher

A ogni ciclo il dispatcher acquisisce fino a `BatchSize` elementi pronti con un
aggiornamento condizionale per riga, così più dispatcher su più nodi possono
condividere la tabella. Per ogni elemento genera il contenuto una sola volta,
salva il risultato cifrato, porta l'elemento in `Submitting` e lo invia. Ogni
tentativo successivo invia lo stesso contenuto.

Il resolver della lingua e il renderer hanno insieme 30 secondi per ogni elemento.
Poi il loro token viene annullato e il dispatcher prosegue senza di loro: l'elemento
termina `Failed` con `RenderFailed`, senza nuovi tentativi, e gli altri vengono inviati.
Il renderer Scriban ferma un template ancora in esecuzione al suo passo successivo e dà
un secondo a ogni ricerca di un'espressione regolare.

Ciò che termina entro un secondo dal limite conta ancora. Una mail restituita in quel
momento viene inviata, e un errore passa al
[classificatore](/tasselli-dotnet/0.41.0/en/background-work#classify-failures). Quello predefinito ritenta un
errore di database, di timeout o di I/O, come quello di una query fermata dal token:
l'elemento viene generato di nuovo dopo la sua attesa, fino a `MaxAttempts` volte e per
al massimo 30 secondi ognuna.

Un testo lento di un cliente blocca allora gli altri elementi che lo usano: restano
`Pending`, per tutti i nodi, e non consumano tentativi. Gli elementi che attendono hanno
lo stesso database, app, mittente e template, e:

- la stessa lingua e la stessa [variante](/tasselli-dotnet/0.41.0/en/mail-templates#variants-in-the-outbox),
  quando il rendering ha indicato una variante. Vale anche quando il tempo finisce in un
  testo o in un layout comune usato con essa;
- lo stesso `Context`, quando non è stata indicata una variante e l'elemento ne ha uno.
  Dai a ogni cliente un valore suo, perché i clienti con lo stesso valore attendono
  insieme.

Ogni altro testo può essere di tutti e non viene mai bloccato: ogni elemento lento
prende i suoi 30 secondi, e la posta che lo segue viene inviata dopo.

La prima attesa è di un minuto e ognuna delle successive consecutive dura il doppio,
fino a un'ora; ogni nodo conta per sé. Dopo un'attesa vengono provati insieme fino a
`Parallelism` elementi. Un rendering che termina in tempo ma dura più di cinque secondi
viene inviato, e il suo testo attende un minuto, che non allunga l'attesa seguente. Uno
più veloce riporta l'attesa seguente a un minuto, e così un'ora trascorsa dalla fine
dell'ultima attesa.

Ogni testo lento ritarda quindi ogni volta la posta degli altri di circa 30 secondi, e
più testi lenti di un cliente si sommano. La posta che condivide un testo bloccato
attende per tutto il tempo, una volta per ogni elemento lento. Un testo che correggi
viene usato alla fine della sua attesa. Il nodo scrive nel log un avviso per ogni
attesa, con la chiave del template e l'id dell'elemento. Un'anteprima lenta blocca solo
le anteprime del suo testo.

Un tuo `IMailOutboxRenderer` o `IMailOutboxLocaleResolver` deve rispettare il token.
Uno che lo ignora continua in background, in uno scope di servizi condiviso solo da
loro due, e ciò che restituisce viene scartato. Finché non termina:

- la sua variante non viene più generata, nemmeno dopo la sua attesa; se non ne ha
  indicata una, non lo è nessun elemento con lo stesso mittente e lo stesso template;
- quando quattro testi di un mittente sono in questo stato, non viene generato altro
  per quel mittente in quel database e in quell'app, e quando lo sono sedici del nodo
  non viene generato più nulla. Le anteprime contano solo per i sedici. Ogni caso scrive
  nel log un solo avviso con gli id degli elementi e le chiavi dei template. Gli
  elementi già generati vengono comunque inviati.

Lo stesso vale finché i servizi di quello scope impiegano più dei 30 secondi a chiudersi,
ma una mail generata in tempo viene inviata.

Una riga che ha già un `RenderedPayload` non passa dal rendering, anche se è stata
inserita così, quindi un controllo dentro un `IMailOutboxRenderer` personalizzato,
come un limite per destinatario, non viene eseguito per quella riga. Entrambi i
contenuti di una riga sono cifrati con la chiave di protezione della posta e legati
al suo id, quindi può produrli solo il codice che può usare quella chiave. A un
processo meno fidato che inserisce righe non dare accesso alla chiave. Se deve
accodare posta da sé, la chiave gli serve per il modello: allora fai rifiutare al
database ogni inserimento o aggiornamento di quel processo che salva un
`RenderedPayload` non nullo. Non negare la colonna stessa, perché l'accodamento vi
scrive null.

Gli elementi lasciati da un nodo che si è fermato vengono recuperati alla
scadenza del loro `Lease`: un elemento acquisito viene acquisito di nuovo, e uno
in `Submitting` diventa un esito sconosciuto. Il dispatcher li cerca all'avvio e
poi ogni 30 secondi, al primo polling successivo, quindi un recupero può iniziare
fino a 30 secondi dopo il polling seguente. Finché ne restano altri in attesa li
cerca di nuovo a ogni batch, e li acquisisce prima degli elementi in attesa. Una
ricerca fallita viene ritentata al polling successivo, poi ogni 30 secondi finché
continua a fallire. `DispatchOnceAsync` li cerca sempre.

| Risultato | Stato dell'elemento | Observer |
| --- | --- | --- |
| Accettato dal trasporto | `Accepted`; i payload vengono eliminati | nessuno |
| Retry con tentativi rimasti | `Pending` dopo un'attesa | nessuno |
| Fail, oppure Retry senza tentativi rimasti | `Failed` | `OnFailedAsync` |
| Esito sconosciuto | `UnknownOutcome` | `OnUnknownOutcomeAsync` |
| Un elemento più recente con la stessa chiave di sostituzione | `Superseded` | nessuno |

L'attesa raddoppia da `BackOffBase` fino a `BackOffMax`, con una componente
casuale del 20%, e rispetta un Retry-After fino a `MaxRetryAfter`. Un 429, un
SMTP 421 o un Retry-After esplicito mettono in pausa quel mittente sul nodo; gli
altri mittenti proseguono (con il dispatcher per tenant, la pausa vale per quel
mittente in quel database). Ogni tentativo di invio scrive una riga nel registro
degli invii.

Un mittente non occupa i posti degli altri. Il mittente è il `Sender` dell'elemento,
cioè una casella collegata, oppure il trasporto di sistema quando è null:

- **Turni.** Un batch prende un elemento di ogni mittente, poi un secondo di ognuno, e
  così via, e li invia in quell'ordine. Un mittente da solo riempie comunque il batch.
  Quando lunghi arretrati di caselle collegate riempiono la lettura degli elementi
  pronti, fino a 9 altre letture cercano altri mittenti oltre quegli arretrati.
  L'arretrato del trasporto di sistema non viene superato: usa una
  [corsia](/tasselli-dotnet/0.41.0/en/background-work#keep-places-for-urgent-mail) per la posta che non può
  aspettare dietro una tua newsletter.
- **Timeout.** Dopo tre invii di fila che hanno esaurito il tempo, il mittente è in
  pausa sul nodo per `BackOffBase`, e ogni timeout successivo raddoppia la pausa, fino
  a 5 minuti o a `MaxRetryAfter` quando è più breve. Con un `Parallelism` più alto
  contano anche gli invii già in corso, quindi la prima pausa può essere più lunga.
  Qualsiasi altra risposta del server azzera il conteggio. Gli elementi in attesa non
  consumano tentativi.
- **Che cosa aspetta ancora.** Un batch finisce con il suo invio più lento, quindi un
  server che risponde appena prima di `SubmitTimeout` rallenta gli altri senza una
  pausa. Abbassa `SubmitTimeout` o alza `Parallelism` quando i clienti collegano server
  propri.

### Riservare posti alla posta urgente

Il dispatcher prende per primi gli elementi pronti da più tempo, quindi un avviso di
sicurezza accodato dopo una newsletter numerosa la aspetta tutta. Una corsia riserva
posti in ogni batch agli elementi che indichi per chiave di template o app id:

```csharp
builder.Services.AddTasselliMailOutbox<AppDbContext>(options =>
{
    options.MessageIdDomain = "mail.example.com";
    options.DefaultFrom = "Example <noreply@example.com>";
    options.Lanes.Add(new MailOutboxLane
    {
        TemplateKeys = { "password.reset", "security.alert" },
        Reserved = 3,
    });
});
```

- **Quali elementi.** Un elemento appartiene a una corsia quando il suo app id è in
  `AppIds` o la sua chiave di template è in `TemplateKeys`. Un elemento di due
  corsie attende in entrambe, occupa un solo posto e viene inviato una volta sola.
- **Posti.** Con `BatchSize` 10 e la corsia qui sopra, un batch prende fino a 3
  avvisi e fino a 7 altri elementi, in ogni gruppo prima i lease scaduti e i mittenti
  a turno, e invia per primi gli avvisi. I posti che non servono a un gruppo vanno all'altro, quindi
  un arretrato da una parte non trattiene mai l'altra. Un elemento senza corsia
  viene sempre inviato: i posti `Reserved` di tutte le corsie sommano a meno di
  `BatchSize`, altrimenti l'avvio fallisce.
- **Quanto aspetta un avviso.** `Reserved` conta i posti in un batch, non gli invii
  contemporanei. Un nuovo avviso aspetta il batch in corso, al massimo circa
  `ceil(BatchSize / Parallelism)` volte `SubmitTimeout` più la generazione e la lettura
  degli allegati, e poi gli avvisi pronti prima di lui. Un `BatchSize` più basso o un
  `Parallelism` più alto accorciano l'attesa.
- **Pause.** Un mittente limitato dal provider, o i cui invii vanno in timeout, è in
  pausa in ogni corsia, quindi una
  pausa del trasporto di sistema trattiene anche i suoi avvisi. Dai alla posta
  urgente un `Sender` proprio quando la posta massiva può esaurire il limite del
  provider. Gli elementi di un mittente in pausa non vengono letti finché la pausa non
  finisce, quindi un loro lungo arretrato non lascia posti vuoti.
- **Modifiche e deploy.** La riga non salva nulla sulle corsie: non richiedono
  migrazioni e valgono per la posta già in coda. Ogni acquisizione resta un solo
  aggiornamento condizionale per riga, quindi nodi con corsie diverse non inviano mai
  un elemento due volte.
- **Database dei tenant.** Il dispatcher per tenant applica le corsie al batch di ogni
  database.

Ogni corsia aggiunge una lettura a ogni batch, e una seconda a un batch che cerca
anche i lease scaduti. La lettura degli elementi pronti segue l'indice
`(State, DueUtcTicks)` e controlla l'app id e la chiave di template di ogni riga
finché ne ha abbastanza, quindi una corsia con poca posta scorre tutto l'arretrato
pronto. Allo stesso modo, cercare oltre l'arretrato di un mittente in pausa o di una
casella collegata molto attiva scorre quell'arretrato: invia una spedizione molto
grande in più parti con `NotBefore`.

Indica in una corsia la posta urgente, non quella massiva. Con la posta massiva in
una corsia è la lettura di tutta l'altra posta a scorrere quell'arretrato, e un
indice non la aiuta, perché cerca le righe che non corrispondono a nessuna corsia.

Se i tuoi arretrati diventano grandi, aggiungi un indice sulla colonna che le corsie
indicano e genera la migrazione. Una corsia che indica sia app id sia chiavi di
template ha bisogno di un indice per ciascuna colonna:

```csharp
modelBuilder.ApplyConfiguration(new MailOutboxConfiguration("mail", customize: b =>
    b.HasIndex(r => new { r.State, r.TemplateKey, r.DueUtcTicks })));
```

Su SQL Server senza `READ_COMMITTED_SNAPSHOT`, una corsia con poca posta può anche
attendere le transazioni che hanno accodato elementi e non sono ancora confermate,
perché la sua lettura arriva alle righe pronte più recenti. Una lettura che va in
timeout chiude il batch per tutte le corsie, con un errore nel log, e un polling
successivo riprova.

### Classificare gli errori

`IMailFailureClassifier` riceve ogni errore con la sua fase (`Prepare`,
`Render` o `Submit`), tranne un [rifiuto del renderer](/tasselli-dotnet/0.41.0/en/background-work#refuse-a-mail-while-rendering),
e decide `Retry`, `Fail` o `Unknown`. Il classificatore
predefinito riprova gli errori di database, timeout e I/O durante la
generazione e un template mancante, fa fallire gli altri errori di generazione,
compresa un'espressione regolare che ha esaurito il suo tempo,
e i payload illeggibili, mantiene sconosciuto un `UnknownOutcome` del
trasporto, fa fallire `Rejected` e `MessageTooLarge` e riprova ogni altro
errore del trasporto. Fa fallire anche un allegato non ammesso, che
non corrisponde al suo digest o troppo grande, riprova uno che la sorgente non
può ancora restituire (`AttachmentUnavailable`) e riprova uno mancante solo al
primo tentativo dell'elemento (`AttachmentMissing`), a meno che non sia
registrata alcuna `IMailAttachmentSource`, nel qual caso fallisce subito.

Una `MailSubmissionException` con `Hold` impostato, diversa da `UnknownOutcome`,
significa che la mail aspetta una persona, come per un
[consenso terminato](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#when-a-consent-ends). Il
classificatore predefinito la riprova ogni 15 minuti, oppure ogni `MaxRetryAfter`
se è più breve, senza consumare tentativi, e solo il primo di questi viene registrato nel log. Un tuo classificatore fa lo
stesso con `MailFailureVerdict.SpendsAttempt = false`; uno che ignora `Hold`
tratta l'errore come ogni altro.

Dopo che l'elemento ha raggiunto `Submitting`, il dispatcher accetta un `Retry`
solo per un errore che indica con certezza che non è stato inviato nulla:

- una `MailSubmissionException` il cui `Failure` è `Unavailable`,
  `InvalidConfiguration`, `AuthenticationRequired`, `AccessDenied`,
  `Throttled`, `Rejected` o `MessageTooLarge`.

Ogni altro verdetto dopo l'avvio dell'invio, compresi un `Fail` o un valore non
valido, diventa `Unknown`, quindi un classificatore personalizzato non può
indebolire il comportamento predefinito che esclude un nuovo invio. Anche una
`OperationCanceledException` semplice è sconosciuta: un timeout HTTP può
scattare dopo che il messaggio è partito. Un trasporto che sa che non è stato
inviato nulla genera una `MailSubmissionException` con uno degli errori
elencati sopra. Un verdetto senza motivo, con una decisione non definita o con
un'attesa negativa viene sostituito dal verdetto del classificatore
predefinito, e il `RetryAfter` di un verdetto sconosciuto ritarda un nuovo
invio automatico.

### Rifiutare una mail durante la generazione

Un `IMailOutboxRenderer` personalizzato che non deve inviare un elemento, perché il
destinatario ha superato un limite o l'indirizzo è bloccato, genera una
`MailOutboxRejectedException` con un codice breve. Registralo dopo
`AddTasselliMailOutbox`:

```csharp
public sealed class LimitedRenderer(
    TemplateMailOutboxRenderer templates,
    RecipientLimits limits
) : IMailOutboxRenderer
{
    public async Task<MailOutboxRendering> RenderAsync(
        MailOutboxEntry entry,
        JsonElement model,
        string? locale,
        ImmutableArray<MailInlineImage> itemImages,
        CancellationToken ct
    )
    {
        if (!await limits.AllowsAsync(entry.Id, entry.Recipient, ct))
        {
            throw new MailOutboxRejectedException("RecipientLimit");
        }
        return await templates.RenderAsync(entry, model, locale, itemImages, ct);
    }
}
```

```csharp
builder.Services.AddScoped<TemplateMailOutboxRenderer>();
builder.Services.AddScoped<IMailOutboxRenderer, LimitedRenderer>();
```

- **Definitivo.** L'elemento termina `Failed` in quel tentativo. Non viene
  ritentato e il classificatore registrato non viene interpellato. I payload
  vengono eliminati, l'observer riceve `OnFailedAsync` con il codice come `Reason`
  e senza `Failure`, e il registro degli invii riceve una riga `Failed` con il
  codice in `Error`.
- **Dove vale.** Generata dal renderer o da un `IMailOutboxLocaleResolver`,
  direttamente o come eccezione interna di un altro errore, per esempio quello di un
  motore di template. Generata durante l'invio, è un errore qualsiasi.
- **Il codice** ha da 1 a 64 lettere ASCII, cifre, `.`, `-` o `_`; qualsiasi altro
  valore, compreso un indirizzo, è una `ArgumentException`. La riga di log del
  dispatcher riporta l'id dell'elemento e lo stato, non il destinatario.
- **Le precedenze restano le stesse.** Quando esiste un elemento più recente con la
  stessa chiave di sostituzione, l'elemento termina `Superseded` e l'observer non
  viene chiamato. Quando un tentativo precedente ha un esito sconosciuto, la mail
  potrebbe essere stata recapitata: l'elemento termina `UnknownOutcome` con il
  codice e l'observer riceve `OnUnknownOutcomeAsync`.
- **Conta per `entry.Id`, non per chiamata.** Un contenuto già salvato viene inviato
  così com'è, quindi un nuovo tentativo dopo un invio fallito non interpella di nuovo
  il renderer. Il renderer viene chiamato ancora quando si ritenta un errore di
  generazione, quando il testo dell'elemento ha dovuto attendere, quando il nodo si è
  fermato prima di salvare il contenuto e, con le anteprime attive, una volta dopo
  l'invio. Un rifiuto per l'anteprima salta solo l'anteprima.

### Gestire gli esiti sconosciuti

Per impostazione predefinita un esito sconosciuto non viene mai reinviato. Un
operatore può chiamare `RequeueUnknownAsync(id)` per inviarlo di nuovo con lo
stesso Message-ID, oppure `AbandonUnknownAsync(id)` per segnarlo `Failed`. Un
nuovo accodamento dopo la scadenza del payload restituisce `PayloadPurged`.

`ResendUnknownOutcome = true` reinvia automaticamente finché restano
tentativi, con lo stesso Message-ID e lo stesso contenuto salvato. Ogni
tentativo registra comunque `UnknownOutcome`, e un elemento che esaurisce i
tentativi resta `UnknownOutcome`. Un elemento che ha avuto anche un solo
tentativo sconosciuto non termina mai `Failed`. Il rischio residuo di questa
opzione:

- Un destinatario può ricevere la mail due volte. Nessun provider di caselle
  garantisce la deduplicazione per Message-ID.
- Un nodo lento ma attivo può sopravvivere al proprio lease, e un altro nodo
  può reinviare in parallelo. `Lease` deve essere almeno il doppio di
  `SubmitTimeout` più dieci volte `MailAttachmentOptions.SourceTimeout` più
  `MaxClockSkew`, il che rende il caso raro, non impossibile.
- Microsoft Graph mantiene sul filo il Message-ID del chiamante (verificato con
  un canary reale). Il percorso della Gmail API non è verificato; il registro
  salva in ogni caso l'id del messaggio del provider.

Dopo un ripristino del database, il [recupero](/tasselli-dotnet/0.41.0/en/recovery-after-restore#held-mail) trattiene come
`UnknownOutcome` la posta che forse è già stata inviata.

### Osservare gli errori

`IMailOutboxObserver` riceve gli elementi `Failed` e `UnknownOutcome` dentro la
transazione del dispatcher. Aggiungi modifiche tracciate al contesto ricevuto;
il dispatcher le salva e le conferma insieme allo stato dell'elemento e alla
riga del registro. Se l'observer genera un'eccezione, lo stato viene confermato
senza le sue modifiche e la chiamata viene riproposta durante la manutenzione,
quindi l'observer viene eseguito almeno una volta. Dopo `MaxObserverAttempts`
chiamate fallite (10 per impostazione predefinita) la chiamata viene abbandonata
e viene registrato solo l'id dell'elemento. Un elemento sostituito non viene mai
consegnato all'observer, nemmeno se è stato sostituito tra l'acquisizione e
l'invio.

Un `IMailOutboxRenderer` personalizzato deve prendere ogni segreto dal modello
che riceve. Il controllo delle fughe nelle anteprime conosce solo i valori di
quel modello, quindi un valore che il renderer carica altrove non viene mai
cercato.

### Leggere e mappare il registro degli invii

`IMailDeliveryLog` salva una riga per tentativo con `Accepted`, `Failed` o
`UnknownOutcome` e la interroga dal più recente, al massimo 100 righe per
pagina. `Transport` contiene `MailTransportNames.Smtp`, `Graph` o `Gmail`,
oppure il nome impostato da un trasporto personalizzato. Il testo viene
troncato alle lunghezze che mappi.

Una tabella esistente può essere mappata così com'è. Rinomina le colonne,
converti i tick con `TicksAsDateTimeOffset` (solo SQL Server e PostgreSQL) e
usa `Ignore()` sulle colonne facoltative che non vuoi; un filtro su una colonna
ignorata genera un'eccezione.

```csharp
modelBuilder.ApplyConfiguration(new MailDeliveryLogConfiguration(
    "mail", "EmailRows", optionalIndexes: false, customize: b =>
    {
        b.Property(r => r.Recipient).HasColumnName("ToEmail");
        b.Property(r => r.TemplateKey).HasMaxLength(50);
        b.Property(r => r.Locale).HasMaxLength(5);
        b.Property(r => r.Status).HasConversion<byte>().HasColumnType("tinyint");
        b.Property(r => r.AttemptedUtcTicks).HasColumnName("CreatedAt")
            .HasConversion(MailDeliveryLogConfiguration.TicksAsDateTimeOffset);
        b.HasIndex(r => r.AttemptedUtcTicks).HasDatabaseName("IX_EmailRows_CreatedAt");
        b.Property(r => r.OutboxItemId).HasColumnName("OutboxMessageId");
        b.Property(r => r.Transport).HasConversion(transportCode).HasColumnType("tinyint");
        b.Ignore(r => r.AppId);
        // Ignore the other optional columns the table does not have.
    }));
modelBuilder.ApplyConfiguration(new MailOutboxMarkerConfiguration(
    "mail", "MailDeliveryKeys", b =>
    {
        b.Ignore(r => r.ItemId);
        b.Ignore(r => r.ExpiresUtcTicks);
        b.Property(r => r.CreatedUtcTicks).HasColumnName("CreatedAt")
            .HasConversion(MailOutboxMarkerConfiguration.TicksAsDateTimeOffset);
    }));
```

Quando la outbox e il registro compaiono nella stessa query `UNION`, mappa le
loro colonne di tick con lo stesso convertitore da entrambi i lati. Una colonna
convertita da un lato e un `bigint` semplice dall'altro viene tradotta, ma
fallisce sul server. `DueUtcTicks` e `LeaseExpiresUtcTicks` devono restare tick
su SQLite; altrimenti il dispatcher genera un'eccezione prima di acquisire
qualsiasi elemento.

### Salvare anteprime oscurate

Le anteprime sono disattivate per impostazione predefinita. Con
`MailPreviewOptions.Enabled`, il dispatcher genera di nuovo ogni mail accettata
con un modello oscurato e salva il risultato cifrato per `RetentionDays`.
`IMailPreviewReader.ReadAsync(itemId)` la restituisce. L'oscuramento, in caso di
dubbio, oscura:

- ogni valore sotto una proprietà il cui nome contiene una delle
  `SecretNameParts` (`url`, `link`, `href`, `token`, `code`, `secret`,
  `password`, `pass`, `passcode`, `pin`, `key`, `otp`, `verification`, `reset`,
  `invite`). Diventa `MaskedText` per il locale, `[redacted]` per impostazione
  predefinita;
- ogni stringa che contiene `://` o inizia con `tel:`, `sms:`, `data:`,
  `javascript:`, `mailto:` o `www.`, intera e ovunque si trovi. Dentro `href` e
  `src` diventa `MaskedLinkValue` (`#`); nel testo visibile diventa
  `MaskedLinkText` per il locale.

Le altre stringhe restano. L'anteprima viene rifiutata quando un valore
oscurato, o una sua parte, compare ancora. Le parti provengono solo dai valori
dei link oscurati e dai valori con nome segreto: ogni frammento di 16 o più
caratteri con una cifra, separato su `/`, `?`, `&`, `=`, `#`, `:` e spazi. La
ricerca copre le forme grezza, codificata HTML, codificata URL ed escape JSON,
e il contenuto decodificato HTML e URL, senza distinzione tra maiuscole e
minuscole. Gli indirizzi email e i valori `mailto:` vengono oscurati ma non
cercati, perché gli indirizzi dei destinatari compaiono legittimamente nei
corpi.

Il rischio residuo: un segreto o un codice breve in un membro di testo libero il
cui nome non corrisponde a nessuna voce di `SecretNameParts` non viene né
oscurato né cercato, e un valore derivato da un segreto, come una sua
sottostringa, non viene rilevato. Dai a questi membri un nome adatto, oppure
aggiungi il loro nome a `SecretNameParts`. La parte `pin` corrisponde anche a
nomi come `Shipping`; rimuovila se oscura troppo.

Le nuove anteprime mascherano anche i dati personali per
impostazione predefinita. Con `MaskPersonalData` attivo, Tasselli sostituisce
i valori delle proprietà i cui nomi corrispondono a `PersonalNameParts`
(`name`, `email`, `phone`, `address`, `recipient`, `user`) e gli indirizzi
del messaggio, compresi i nomi visualizzati e le copie. Sostituisce anche
le occorrenze rimaste dopo il rendering. Non oscura valori derivati o nomi
scritti direttamente nel template. Personalizza `PersonalNameParts` secondo
il modello. Se disattivi l'opzione, le nuove anteprime conservano cifrati
indirizzi e valori personali, da anonimizzare con la cancellazione
dell'interessato. Le anteprime salvate restano invariate fino alla scadenza.

### Cancellare la posta dell'interessato

`AddTasselliMailErasure<TContext>()` include outbox, log di consegna, marker
e anteprime nella [cancellazione dell'interessato](/tasselli-dotnet/0.41.0/en/subject-erasure).
Le righe vengono trovate con la chiave di account del soggetto e, quando non
hanno chiave, con le grafie esatte fornite nella richiesta; una riga con la
chiave di un altro soggetto non viene mai toccata ed è contata in
`Protected`. Le righe non
inviate vengono eliminate. Quelle inviate o forse inviate mantengono la
scadenza. Il destinatario diventa `erased@erased.invalid`, i payload vengono
rimossi, la chiave di account viene azzerata e gli errori diventano `erased:<ErasureId>`, come
l'oggetto (`Subject`) nel log di consegna. Il [trace id](/tasselli-dotnet/0.41.0/en/background-work#find-the-mail-of-a-request)
della richiesta viene azzerato. Anche ciò che hai scritto sull'elemento
sparisce: `CorrelationKey`, `Context`, `SupersedeKey` e `DeduplicationKey` diventano
null, e così la `CorrelationKey` del log di consegna, quindi nessuna delle due tabelle
si può più cercare con quei valori. Il marcatore di ognuno di questi elementi viene
eliminato, trovato con il suo `ItemId` o, in una tabella che non lo mappa, con la
`DeduplicationKey` dell'elemento. Quando nessuno dei due è mappato, il marcatore resta e
lo elimini tu; anche le colonne shadow che hai aggiunto le azzeri tu. Una
riconsegna all'observer di una riga oscurata riceve il segnaposto come destinatario,
senza chiave di correlazione né contesto. Per una riga
`UnknownOutcome` così trattata, `RequeueUnknownAsync` risponde
`PayloadPurged`. Le righe in transito vengono riprese dopo la scadenza del
lease. Nella posta in coda ad altri destinatari si rimuovono le voci Cc, Bcc e
Reply-To dell'interessato e si mantiene l'invio, con i suoi allegati.

Eliminare od oscurare una riga rimuove con il payload i byte degli allegati per
valore. La cancellazione non legge i nomi dei file né i byte per valore: un file
nella posta in coda di un altro destinatario che cita l'interessato resta finché
quella riga non viene inviata ed eliminata dopo `CompletedRetention`. I byte
referenziati appartengono al tuo prodotto, quindi li cancella un tuo
partecipante. Con un database per tenant registra invece
`AddTasselliTenantMailErasure()`: esegue questi passi su ogni database del router
e riporta una voce per database, per esempio `mail:3`, sotto il partecipante
`tasselli.mail`. Un database che fallisce viene riportato `Failed` e il successivo
viene eseguito comunque; ripeti la cancellazione con lo stesso `ErasureId`.
L'avvio fallisce quando è registrato anche `AddTasselliMailErasure<TContext>`, e
quando è registrato accanto a `AddTasselliTenantMailOutboxDispatcher`, che
lascerebbe non cancellati gli altri database dei tenant.

### Opzioni

| Opzione | Predefinito | Regola |
| --- | --- | --- |
| `MessageIdDomain` | obbligatorio | nome host |
| `DefaultFrom` | obbligatorio per il dispatcher | |
| `BatchSize`, `Parallelism` | 10, 1 | 1-100, 1-16 |
| `Lanes` | vuoto | al massimo 8, ognuna con fino a 32 app id e 32 chiavi di template; `Reserved` almeno 1, in tutto meno di `BatchSize` |
| `PollInterval`, `SubmitTimeout` | 5 s, 60 s | |
| `Lease`, `MaxClockSkew` | 10 min, 30 s | `Lease` almeno `2 * SubmitTimeout + 10 * SourceTimeout + MaxClockSkew`, 7,5 min con i valori predefiniti; al massimo 1 h |
| `MaxAttempts` | 6 | 1-50 |
| `BackOffBase`, `BackOffMax`, `MaxRetryAfter` | 30 s, 1 h, 1 h | 24 h o meno |
| `ResendUnknownOutcome` | false | |
| `CompletedRetention`, `UnknownPayloadRetention` | 30 g, 7 g | |
| `MarkerRetention`, `DeliveryLogRetention` | null (mai eliminati) | 1-3650 g se impostati |
| `MaximumModelBytes`, `MaximumPayloadBytes` | 1 MiB, 12 MiB | payload 6-16 MiB |
| `ProtectionAuthority` | `mail` | |
| `MaintenanceInterval`, `PurgeBatchSize` | 5 min, 500 | `PurgeBatchSize` regola anche i batch di cancellazione |
| `MaxObserverAttempts` | 10 | 1-100 |

Un elemento `UnknownOutcome` mantiene il payload per `UnknownPayloadRetention`,
così può essere accodato di nuovo, e viene eliminato con gli altri elementi
completati dopo `CompletedRetention`.

`MailOutboxOptions` valida `Lease` rispetto a
`MailAttachmentOptions.SourceTimeout` configurato, 30 secondi per impostazione
predefinita. L'attesa di memoria dura fino a metà del lease rimanente e le
letture vengono dopo, quindi anche con il `Lease` minimo valido una sorgente
lenta può far scadere il lease prima che l'elemento passi a `Submitting`. Quel
passaggio è condizionato a un lease attivo, quindi rifiuta in modo sicuro: nulla
viene inviato due volte, l'elemento viene acquisito di nuovo più tardi e quel
tentativo è consumato. Aumenta `Lease` quando le tue sorgenti di allegati sono
lente.

### Isolamento e pool di connessioni

Ogni acquisizione e ogni marcatura sono una sola istruzione con chiave sull'id
dell'elemento e sul token del lease, quindi la correttezza non dipende dal
livello di isolamento. Una connessione SQL Server in pool lasciata a
`SERIALIZABLE` da altro codice mantiene corrette le istruzioni, ma può tenere i
lock di intervallo più a lungo e causare deadlock; il dispatcher tratta
un'acquisizione persa come saltata e riprova una marcatura fino a tre volte.

Il dispatcher non tiene connessioni mentre prepara o invia una mail, e le sue istruzioni
usano al massimo `Parallelism` connessioni alla volta (1 per impostazione predefinita, al
massimo 16). Condivide comunque il pool con le tue richieste, quindi richieste che
esauriscono il pool possono ritardare una marcatura dopo un invio. Per separarli,
registra il dispatcher con un tipo di contesto proprio sullo stesso database, con una
stringa di connessione diversa. Il provider gli dà allora un altro pool:

```csharp
public class AppDbContext : DbContext
{
    public AppDbContext(DbContextOptions<AppDbContext> options) : base(options) { }
    protected AppDbContext(DbContextOptions options) : base(options) { }
    // OnModelCreating maps the outbox, as above.
}

public sealed class MailDispatchDbContext(DbContextOptions<MailDispatchDbContext> options)
    : AppDbContext(options);
```

```csharp
string mail = new NpgsqlConnectionStringBuilder(connectionString)
{
    ApplicationName = "app-mail",
    MaxPoolSize = 5,
}.ConnectionString;
builder.Services.AddDbContextFactory<MailDispatchDbContext>(options => options.UseNpgsql(mail));
builder.Services.AddTasselliMailOutbox<AppDbContext>(configureOutbox);
builder.Services.AddTasselliMailOutboxDispatcher<MailDispatchDbContext>();
```

- Questa registrazione sostituisce `AddTasselliMailOutboxDispatcher<AppDbContext>()`. Con
  entrambe, uno dei due dispatcher usa ancora il pool condiviso.
- Tieni la dimensione massima del pool pari o superiore a `Parallelism`.
- `IMailOutbox`, `IMailPreviewReader` e la cancellazione restano su `AppDbContext`, e anche
  le migrazioni: passa `--context AppDbContext` a `dotnet ef`. Il dispatcher scrive il
  registro delle consegne e le anteprime con il proprio contesto, che li mappa perché
  deriva dal tuo.
- Si spostano solo le istruzioni del dispatcher. I template, il tuo renderer, la sorgente
  degli allegati e gli altri servizi usano il contesto che chiedono.
- Un `IMailOutboxObserver` riceve il contesto del dispatcher. Ciò che hai registrato per
  `AppDbContext` non raggiunge l'altro tipo. Se l'observer scrive record sottoposti ad
  audit, aggiungi `UseTasselliAuditTrail(provider)` alle opzioni del nuovo contesto, non
  un secondo `AddTasselliAuditTrail`, che elencherebbe due volte le stesse chain. Se
  scrive [righe di un tenant](/tasselli-dotnet/0.41.0/en/tenant-isolation#what-the-rows-enforce), chiama anche
  `AddTasselliTenantRows<MailDispatchDbContext>()`.
- Con un solo database per tutti i tenant, il dispatcher non ha un tenant quando salva,
  qualunque contesto usi. Un observer che scrive righe di un tenant quindi le salva da sé,
  dentro il tenant; il salvataggio fa parte della transazione del dispatcher. Se le
  aggiunge soltanto, il salvataggio fallisce e vale come una chiamata fallita
  dell'observer. Qui il tuo codice ha messo l'id del tenant nel `Context` dell'elemento:

  ```csharp
  public Task OnFailedAsync(MailOutboxOutcome outcome, DbContext context, CancellationToken cancellationToken) =>
      tenants.RunAsync(outcome.Context!, async token =>
      {
          context.Add(new Complaint { Reason = outcome.Reason });
          await context.SaveChangesAsync(token);
      }, cancellationToken);
  ```

- Conta il nuovo pool nel [limite di connessioni](/tasselli-dotnet/0.41.0/en/production#database-connections):
  chiama anche `AddTasselliConnectionLimitCheck<MailDispatchDbContext>()`.
- `AddTasselliTenantMailOutboxDispatcher` non ha questa opzione. Apre ogni database con
  la connessione del suo tenant, quindi condivide solo il pool di quel tenant.

`ProbeKeyRingAsync(sampleSize)` decifra i payload salvati. Eseguilo prima di
cambiare il nome applicativo, il certificato o l'archivio delle chiavi di Data
Protection; un payload illeggibile fa fallire il suo elemento con
`PayloadUnreadable`.

### Dare alla outbox un key ring proprio

La outbox protegge i payload e le anteprime con l'`IBinarySecretProtector`
registrato, come gli altri moduli. `AddTasselliMailOutboxProtector` gliene dà un
altro, per esempio su un key ring che solo i processi che gestiscono la posta
possono aprire:

```csharp
builder.Services.AddTasselliMailOutboxProtector(_ =>
    new DataProtectionSecretProtector(
        DataProtectionProvider.Create(
            new DirectoryInfo("/var/lib/app/mail-keys"),
            protection => protection
                .SetApplicationName("app-mail")
                .ProtectKeysWithCertificate(mailCertificate)
        )
    )
);
```

Da quel momento lo usano il writer, entrambi i dispatcher, `IMailOutbox`,
`ITenantMailOutbox`, le anteprime e la cancellazione della posta, mentre ogni altro
modulo mantiene quello registrato. Quest'ultimo resta obbligatorio, anche in un
processo che gestisce solo la posta. Registra lo stesso protettore della outbox in
ogni processo che accoda, invia, legge le anteprime o cancella la posta. Il codice
che costruisce `EfMailOutbox`, `EfMailPreviewStore` o `MailOutboxDispatcher` con
`new` lo passa come `outboxProtector`: senza, usano quello registrato, e un
dispatcher diverso dal writer termina ogni elemento come `Failed`. Tasselli
non controlla l'archivio di questo key ring, come fa `AddTasselliDataProtection` per
quello principale: conserva le chiavi cifrate, su un archivio che tutti quei
processi condividono e che sopravvive a un deploy. `ProtectionAuthority` non lo
sostituisce: separa gli scopi dentro un solo key ring.

Tasselli non prova mai una seconda chiave, quindi ciò che ha scritto un altro
protettore è illeggibile. Svuota la outbox prima del passaggio, in entrambe le
direzioni:

1. Ferma tutto ciò che accoda e lascia che il dispatcher invii il resto. Invia o
   annulla gli elementi che attendono un `NotBefore`, e riaccoda o abbandona quelli
   `UnknownOutcome`, che conservano il loro payload.
2. Controlla che non resti alcun payload: `ProbeKeyRingAsync(1)` restituisce
   `Sampled` 0, su ogni database dei tenant.
3. Elimina le righe di `mail_previews`, oppure attendi che scadano. Un'anteprima che
   il nuovo protettore non può aprire viene letta come null e lascia `Incomplete`
   una cancellazione dell'interessato.
4. Ferma ogni processo e riavviali tutti con il nuovo protettore. Un deploy
   progressivo mescola i due.

Un elemento non inviato prima del passaggio termina `Failed` con
`PayloadUnreadable`, i suoi payload vengono eliminati e la mail è persa.

### Inviare la outbox di ogni database dei tenant

Un host con un database per tenant scrive la riga
della outbox dentro la transazione del tenant, perché
`IMailOutboxWriter.EnqueueAsync` funziona su qualsiasi contesto.
`AddTasselliTenantMailOutboxDispatcher<TContext>` invia quelle righe: passa ogni
database del [catalogo dei tenant](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant)
con `TenantDatabasePasses`, come fa il dispatcher delle notifiche. Applica
`MailOutboxConfiguration` e la mappatura dei marcatori al contesto di tenant
che il dispatcher apre.

```csharp
builder.Services.AddTasselliMailOutbox<TenantDb>(options =>
{
    options.MessageIdDomain = "mail.example.com";
    options.DefaultFrom = "Example <noreply@example.com>";
});
builder.Services.AddTasselliTenantMailOutboxDispatcher<TenantDb>(options =>
{
    options.DatabaseParallelism = 4;
});
```

Usalo al posto di `AddTasselliMailOutboxDispatcher<TContext>`. Il router elenca
anche il database degli account, quindi due cicli lo passerebbero: l'avvio
fallisce quando sono registrati entrambi i dispatcher. La chiamata richiede un
`ITenantDatabaseRouter`, `RequireTenantDatabaseAccess(Application)` e
`DefaultFrom`. Riusa `MailOutboxOptions` (`BatchSize`, `Parallelism`, `Lease`,
attesa tra i tentativi, conservazione e `PollInterval`) e aggiunge:

| `MailOutboxTenantDispatcherOptions` | Predefinito | Regola |
| --- | --- | --- |
| `DatabaseParallelism` | 4 | da 1 a 256 database passati contemporaneamente |
| `IdleInterval` | 30 s | il limite dell'intervallo, che raddoppia finché un database non trova lavoro; da `PollInterval` a 1 giorno |

Ogni passata gestisce un database: apre un contesto con
`router.OpenAsync(database, Application)`, acquisisce al massimo `BatchSize`
elementi pronti e li elabora con `Parallelism`, poi esegue la manutenzione di
quel database quando il suo `MaintenanceInterval` è scaduto. Alla prima passata
dopo ogni 30 secondi recupera le righe scadute di quel database prima di
acquisire quelle pronte, quindi su un database inattivo anche un recupero attende
la passata successiva, fino a `IdleInterval`. Un database il cui contesto non mappa la outbox
viene registrato nel log una volta e saltato; un database la cui passata genera
un'eccezione viene saltato per il `FailureDelay` delle passate, e gli altri
database proseguono. Un database che ha acquisito un elemento, o che ha
contrassegnato un batch pieno di righe `Submitting` scadute, viene passato di
nuovo subito, dopo gli altri database pronti, quindi un tenant occupato non può
affamare gli altri: con `D` database pronti, uno attende al massimo
`ceil(D / DatabaseParallelism)` durate di batch. Un batch dura al massimo circa
`ceil(BatchSize / Parallelism)` volte `SubmitTimeout`, più il rendering e le
chiamate alla sorgente degli allegati. Il costo del polling cresce con il numero
di database; vedi [le passate su ogni database](/tasselli-dotnet/0.41.0/en/tenant-databases#passes-over-every-database).

- **Segnale di lavoro.** `AddTasselliTenantMailOutboxDispatcher` collega un
  `TenantDatabaseWorkHintInterceptor<MailOutboxRecord>` a `TContext`, quindi un
  salvataggio che conferma righe della outbox passa subito quel database sul nodo
  che scrive. Un secondo tipo di contesto, come un contesto degli account, lo
  ottiene con `AddTasselliTenantMailOutboxWorkHint<TOtherContext>()` dopo il
  dispatcher; per opzioni di contesto costruite a mano aggiungi come interceptor
  il `MailOutboxWorkHintForwarder` registrato. Gli altri nodi si affidano al
  polling.
- **Pause.** Un mittente limitato viene messo in pausa per nodo e in memoria, con
  chiave `(indice del database, mittente)`. Una pausa per il trasporto di sistema
  (nessun mittente) è condivisa da tutti i database, perché usano tutti la stessa
  casella; una pausa per una connessione vale solo per la connessione di quel
  tenant.
- **Posta connessa.** Il dispatcher passa l'indice del database della passata a
  `IMailConnectionAuthority`, a `IConnectedMailTransport` e alla tua
  `IMailAttachmentSource`; vedi [l'indice del database](/tasselli-dotnet/0.41.0/en/connected-mail#database-index).
  `MailOutboxEntry.DatabaseIndex` e `MailFailureContext.DatabaseIndex` lo portano
  al renderer, al resolver della lingua, al classificatore e all'observer, e
  `MailDispatchContext.DatabaseIndex` lo conserva per il codice che apre il
  database da sé.
- **Tenant sospesi.** La loro posta, e la manutenzione del loro database,
  attendono la ripresa, con i limiti di età degli elementi.
- **Più nodi.** Ogni cambio di stato è un'istruzione condizionale, quindi
  dispatcher su più nodi possono condividere un database di tenant senza inviare
  due volte.
- **Accodare fuori dalla richiesta del tenant.** `ITenantMailOutbox.For(TenantDatabase)`
  restituisce una `IMailOutbox` su un database, `EnqueueAndSaveAsync` compreso,
  che salva in un contesto aperto lì dal router. Usala da un job che non è in uno
  scope di tenant.

```csharp
IMailOutbox outbox = tenantOutbox.For(database);
await outbox.EnqueueAndSaveAsync(item, ct);
```

Ogni nuovo elemento registra l'indice del database in cui è stato scritto, e il
dispatcher rifiuta un payload il cui indice registrato è diverso dal database in
cui ha letto la riga (`PayloadUnreadable`). Un payload copiato tra database non
viene mai inviato, e nessun riferimento viene risolto nel database sbagliato. Su un
host con un solo database, nessun indice e indice 0 sono la stessa cosa: una mail messa
in coda prima di registrare `AddTasselliSingleTenantDatabase`, o uno store che lo
registra, viene ancora inviata. Aggiorna tutti gli host che condividono l'outbox prima
che uno di loro lo faccia. Svuota l'outbox prima di aggiungere un router su più database.

### Meter della posta

Il meter `Tasselli.Mailing` pubblica questi strumenti. I tag sono nomi di enum
limitati e nomi di trasporto; nessuno contiene un indice di database, un tenant,
un mittente, un indirizzo, un riferimento o un nome di file.

| Strumento | Tipo | Tag | Conta |
| --- | --- | --- | --- |
| `tasselli.mail.outbox.claimed` | counter | nessuno | Elementi acquisiti per un tentativo di invio |
| `tasselli.mail.outbox.completed` | counter | `state` | Elementi terminati, per nome di `MailOutboxState` |
| `tasselli.mail.outbox.sender_paused` | counter | nessuno | Pause del mittente impostate dopo un invio fallito |
| `tasselli.mail.attachments.resolved` | counter | nessuno | Allegati risolti per riferimento |
| `tasselli.mail.attachments.failed` | counter | `reason` | Allegati che non è stato possibile risolvere: un nome di `MailAttachmentFailure`, oppure `Busy` quando il budget di memoria è rimasto pieno |
| `tasselli.mail.attachments.bytes` | histogram, `By` | nessuno | Dimensione di ogni allegato risolto per riferimento |
| `tasselli.mail.graph.large_messages` | counter | `outcome` | Posta grande su Graph per `Sent`, `AlreadySent` o `Failed` |
| `tasselli.mail.graph.drafts_deleted` | counter | nessuno | Bozze Graph di tentativi precedenti o falliti che sono state eliminate |
| `tasselli.mail.mailbox.calls` | counter | `provider` | Chiamate di lettura delle caselle per una connessione nota |
| `tasselli.mail.mailbox.messages` | counter | `provider` | Messaggi elencati nelle pagine lette |
| `tasselli.mail.mailbox.bytes` | counter, `By` | `provider` | Byte letti da allegati e messaggi originali |
| `tasselli.mail.mailbox.failures` | counter | `provider`, `failure` | Chiamate di lettura e download falliti, per nome di `MailFailure` |
| `tasselli.mail.mailbox.flows` | counter | `provider`, `outcome` | Flussi che collegano una casella |
| `tasselli.mail.mailbox.renewals` | counter | `provider`, `outcome` | Rinnovi delle caselle collegate |
| `tasselli.mail.mailbox.consents_ended` | counter | `provider` | Consensi che un rinnovo ha trovato terminati |
| `tasselli.mail.mailbox.revocations` | counter | `provider`, `outcome` | Tentativi di chiudere presso il provider il consenso di una casella scollegata |

`AddTasselliObservability` lo sottoscrive; un host con una propria
configurazione OpenTelemetry aggiunge `AddMeter("Tasselli.Mailing")`. Un
`attachments.failed` in crescita con `Busy` indica che la memoria per gli
allegati del nodo è troppo piccola per la posta che accodi; `Mismatch` indica
che una revisione salvata è cambiata dopo l'accodamento. I log riportano l'id
dell'elemento, l'indice del database, il tentativo, lo stato e i tipi di
eccezione, mai un indirizzo, un nome di file o un riferimento.

## Meter dei calendari

Il meter `Tasselli.Calendars` pubblica questi strumenti dei
[calendari collegati](/tasselli-dotnet/0.41.0/en/connecting-calendars). Nessun tag indica una connessione, un
calendario, un evento o un database.

| Strumento | Tipo | Tag | Conta |
| --- | --- | --- | --- |
| `tasselli.calendars.calls` | counter | `provider` | Chiamate di lettura dei calendari per una connessione nota |
| `tasselli.calendars.events` | counter | `provider` | Eventi restituiti dalle finestre lette |
| `tasselli.calendars.failures` | counter | `provider`, `failure` | Chiamate di lettura dei calendari fallite, per nome di `CalendarFailure` |
| `tasselli.calendars.publish_calls` | counter | `provider` | Chiamate di pubblicazione nei calendari per una connessione nota |
| `tasselli.calendars.publish_failures` | counter | `provider`, `failure` | Chiamate di pubblicazione fallite, per nome di `CalendarFailure` |
| `tasselli.calendars.flows` | counter | `provider`, `outcome` | Flussi che collegano i calendari |
| `tasselli.calendars.renewals` | counter | `provider`, `outcome` | Rinnovi dei calendari collegati |
| `tasselli.calendars.consents_ended` | counter | `provider` | Consensi che un rinnovo ha trovato terminati |
| `tasselli.calendars.revocations` | counter | `provider`, `outcome` | Tentativi di chiudere presso il provider il consenso di calendari scollegati |

Gli strumenti di lettura e pubblicazione hanno in `provider` il nome di
`CalendarProvider`, gli altri l'id del tuo provider. `AddTasselliObservability` sottoscrive il meter; un host con una propria
configurazione OpenTelemetry aggiunge `AddMeter("Tasselli.Calendars")`.

Il passaggio in background di `AddTasselliCalendarGrants` gira su ogni nodo, all'avvio e
ogni cinque minuti. Revoca i consensi dei calendari scollegati e rinnova quelli non
rinnovati da 30 giorni.

## Eseguire il rendering di template revisionati

ITemplateRenderer accetta sorgenti Scriban revisionati e dati JSON. Le
variabili sconosciute generano un errore, le stringhe in modalità HTML sono
sottoposte a escape e si applicano limiti di output ed esecuzione. I template
non possono accedere a servizi CLR arbitrari o includere file locali. L'HTML
revisionato rimane contenuto attendibile. Per template non attendibili serve
un ambiente isolato adatto. Quando il suo token viene annullato, il rendering si ferma
al passo successivo del template, e ogni ricerca di un'espressione regolare ha un
secondo: passa un token che scade in tempo quando lo chiami fuori dall'outbox della
posta. Intanto la chiamata blocca il suo thread, e un passo che cerca in un testo molto
lungo può richiedere qualche secondo in più.

## Interpretare il successo SMTP

IMailTransport.SubmitAsync indica che il server SMTP ha accettato il messaggio.
La consegna nella casella del destinatario è un passaggio successivo. STARTTLS
è obbligatorio per impostazione predefinita. Il TLS implicito va configurato
esplicitamente. L'invio in chiaro a un relay attendibile identificato per nome
e la convalida meno restrittiva dei certificati richiedono policy esplicite
distinte per ogni connessione. Entrambe richiedono una scelta deliberata.
Mantieni la convalida rigorosa per le normali connessioni ai provider.
Consulta la
[policy di attendibilità e certificati SMTP](/tasselli-dotnet/0.41.0/en/connected-mail#smtp-certificate-policy)
e la [configurazione a runtime](/tasselli-dotnet/0.41.0/en/secret-protection).

Usa un MessageId stabile per la tracciabilità. Per promettere una consegna
exactly-once servono garanzie aggiuntive. Una disconnessione dopo l'accettazione
da parte del server produce un esito incerto. Il worker deve registrare
questa incertezza.

Per una configurazione completa, segui la guida
[Posta in uscita](/tasselli-dotnet/0.41.0/en/mail-setup).

Approfondisci con l'[API di Cronos](/tasselli-dotnet/0.41.0/en/api.tasselli.scheduling.cronos),
l'[API di MailKit](/tasselli-dotnet/0.41.0/en/api.tasselli.mailing.mailkit)
e l'[API dei template](/tasselli-dotnet/0.41.0/en/api.tasselli.templating.scriban).
