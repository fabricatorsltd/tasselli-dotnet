# Pianificare attività e inviare posta in modo affidabile

Tasselli fornisce adattatori per il calcolo, il rendering e il trasporto e,
dalla 0.24.0, una outbox della posta con un dispatcher, un registro degli invii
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
poi lascia che un worker la invii fuori da quella transazione. Dalla 0.24.0
Tasselli fornisce questa outbox; un prodotto che mantiene una propria outbox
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
  invariato.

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
conosci (dalla 0.33.0): la posta dell'account, come il reset della password e
i link di accesso via email, e la posta di prodotto per un utente. La riga
salva solo la sua chiave di account, nella colonna `SubjectKey`, e la
[cancellazione dell'interessato](/tasselli-dotnet/0.33.1/en/subject-erasure#before-you-call-it)
trova poi la posta con quella chiave anche quando non conosci più l'indirizzo,
e non la oscura mai per grafia per un altro soggetto. La posta delle notifiche
e dei digest lo imposta già. Un soggetto non valido (authority vuota, id utente
vuoto) viene rifiutato con `ArgumentException`. Prendi `Subject` solo dai tuoi
registri di chi è il destinatario della posta: un `Subject` sbagliato fa sì che
la cancellazione di quell'altro soggetto elimini o oscuri la posta, mentre la
cancellazione del destinatario reale la lascia intatta e la conta in `Protected`.

L'aggiornamento alla 0.33.0 mappa la nuova colonna nullable `SubjectKey` (64
caratteri) e il suo indice: genera la migrazione, che contiene un `AddColumn` e
un `CreateIndex` su `mail_outbox`. Un host che non può ancora aggiungere la
colonna chiama `Ignore(r => r.SubjectKey)` nell'hook `customize`; così non
salva alcuna chiave e la cancellazione trova la sua posta solo per grafia.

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
altri mittenti proseguono. Ogni tentativo di invio scrive una riga nel registro
degli invii.

### Classificare gli errori

`IMailFailureClassifier` riceve ogni errore con la sua fase (`Prepare`,
`Render` o `Submit`) e decide `Retry`, `Fail` o `Unknown`. Il classificatore
predefinito riprova gli errori di database, timeout e I/O durante la
generazione e un template mancante, fa fallire gli altri errori di generazione
e i payload illeggibili, mantiene sconosciuto un `UnknownOutcome` del
trasporto, fa fallire `Rejected` e `MessageTooLarge` e riprova ogni altro
errore del trasporto.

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
  `SubmitTimeout` più `MaxClockSkew`, il che rende il caso raro, non
  impossibile.
- Microsoft Graph mantiene sul filo il Message-ID del chiamante (verificato con
  un canary reale). Il percorso della Gmail API non è verificato; il registro
  salva in ogni caso l'id del messaggio del provider.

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

Dalla 0.29.0 le nuove anteprime mascherano anche i dati personali per
impostazione predefinita. Con `MaskPersonalData` attivo, Tasselli sostituisce
i valori delle proprietà i cui nomi corrispondono a `PersonalNameParts`
(`name`, `email`, `phone`, `address`, `recipient`, `user`) e gli indirizzi
del messaggio, compresi i nomi visualizzati e le copie. Sostituisce anche
le occorrenze rimaste dopo il rendering. Non oscura valori derivati o nomi
scritti direttamente nel template. Personalizza `PersonalNameParts` secondo
il modello. Se disattivi l'opzione, le nuove anteprime conservano cifrati
indirizzi e valori personali, da anonimizzare con la cancellazione
dell'interessato. Le anteprime già scritte restano invariate fino alla scadenza.

### Cancellare la posta dell'interessato

`AddTasselliMailErasure<TContext>()` include outbox, log di consegna, marker
e anteprime nella [cancellazione dell'interessato](/tasselli-dotnet/0.33.1/en/subject-erasure).
Le righe vengono trovate con la chiave di account del soggetto e, quando non
hanno chiave, con le grafie esatte fornite nella richiesta; una riga con la
chiave di un altro soggetto non viene mai toccata ed è contata in
`Protected`. Le righe non
inviate vengono eliminate. Quelle inviate o forse inviate mantengono la
scadenza. Il destinatario diventa `erased@erased.invalid`, i payload vengono
rimossi, la chiave di account viene azzerata e gli errori diventano `erased:<ErasureId>`. Per una riga
`UnknownOutcome` così trattata, `RequeueUnknownAsync` risponde
`PayloadPurged`. Le righe in transito vengono riprese dopo la scadenza del
lease. Nella posta in coda ad altri destinatari si rimuovono le voci Cc, Bcc e
Reply-To dell'interessato e si mantiene l'invio.

### Opzioni

| Opzione | Predefinito | Regola |
| --- | --- | --- |
| `MessageIdDomain` | obbligatorio | nome host |
| `DefaultFrom` | obbligatorio per il dispatcher | |
| `BatchSize`, `Parallelism` | 10, 1 | 1-100, 1-16 |
| `PollInterval`, `SubmitTimeout` | 5 s, 60 s | |
| `Lease`, `MaxClockSkew` | 5 min, 30 s | `Lease` almeno `2 * SubmitTimeout + MaxClockSkew` |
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

### Isolamento e pool di connessioni

Ogni acquisizione e ogni marcatura sono una sola istruzione con chiave sull'id
dell'elemento e sul token del lease, quindi la correttezza non dipende dal
livello di isolamento. Una connessione SQL Server in pool lasciata a
`SERIALIZABLE` da altro codice mantiene corrette le istruzioni, ma può tenere i
lock di intervallo più a lungo e causare deadlock; il dispatcher tratta
un'acquisizione persa come saltata e riprova una marcatura fino a tre volte.
Assegna al dispatcher un pool di connessioni proprio: registralo con un tipo di
contesto la cui stringa di connessione è diversa, per esempio per
`Application Name`.

`ProbeKeyRingAsync(sampleSize)` decifra i payload salvati. Eseguilo prima di
cambiare il nome applicativo, il certificato o l'archivio delle chiavi di Data
Protection; un payload illeggibile fa fallire il suo elemento con
`PayloadUnreadable`.

## Eseguire il rendering di template revisionati

ITemplateRenderer accetta sorgenti Scriban revisionati e dati JSON. Le
variabili sconosciute generano un errore, le stringhe in modalità HTML sono
sottoposte a escape e si applicano limiti di output ed esecuzione. I template
non possono accedere a servizi CLR arbitrari o includere file locali. L'HTML
revisionato rimane contenuto attendibile. Per template non attendibili serve
un ambiente isolato adatto.

## Interpretare il successo SMTP

IMailTransport.SubmitAsync indica che il server SMTP ha accettato il messaggio.
La consegna nella casella del destinatario è un passaggio successivo. STARTTLS
è obbligatorio per impostazione predefinita. Il TLS implicito va configurato
esplicitamente. L'invio in chiaro a un relay attendibile identificato per nome
e la convalida meno restrittiva dei certificati richiedono policy esplicite
distinte per ogni connessione. Entrambe richiedono una scelta deliberata.
Mantieni la convalida rigorosa per le normali connessioni ai provider.
Consulta la
[policy di attendibilità e certificati SMTP](/tasselli-dotnet/0.33.1/en/connected-mail#smtp-certificate-policy)
e la [configurazione a runtime](/tasselli-dotnet/0.33.1/en/secret-protection).

Usa un MessageId stabile per la tracciabilità. Per promettere una consegna
exactly-once servono garanzie aggiuntive. Una disconnessione dopo l'accettazione
da parte del server produce un esito incerto. Il worker deve registrare
questa incertezza.

Per una configurazione completa, segui la guida
[Posta in uscita](/tasselli-dotnet/0.33.1/en/mail-setup).

Approfondisci con l'[API di Cronos](/tasselli-dotnet/0.33.1/en/api.tasselli.scheduling.cronos),
l'[API di MailKit](/tasselli-dotnet/0.33.1/en/api.tasselli.mailing.mailkit)
e l'[API dei template](/tasselli-dotnet/0.33.1/en/api.tasselli.templating.scriban).
