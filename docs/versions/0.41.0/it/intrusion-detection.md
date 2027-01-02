# Rilevare un'intrusione con decoy e avvisi

Usa il rilevamento delle intrusioni per accorgerti subito che qualcuno sta
usando dati che solo un ladro possiede. Tasselli pianta account decoy e
credenziali API decoy, controlla le richieste a percorsi che nessun client
legittimo visita e consegna ogni rilevamento a un webhook o a una casella di
posta, lontano dalla macchina che un attaccante può controllare. Un decoy ha
quasi zero falsi positivi, perché nulla di legittimo lo usa mai.

Il rilevamento non sostituisce la prevenzione. I limiti sui tentativi, il
binding della sessione e la policy multi-fattore continuano a fermare gli
attacchi; il rilevamento accorcia il tempo tra un furto e la tua risposta. Non
può nemmeno vedere un attaccante che controlla l'host dell'applicazione e le sue
chiavi (vedi [il modello di minaccia](/tasselli-dotnet/0.41.0/en/intrusion-detection#threat-model)).

Ogni parte è facoltativa. Un host che non registra nulla mantiene il proprio
schema, l'output sul wire e i propri binari. Puoi adottarlo per fasi:

1. Avvisi con un sink. Nessun codice di prodotto, un database, tre tabelle.
2. Route honeypot. Richiedono solo gli avvisi.
3. Account decoy e credenziali decoy. Richiedono due porte del prodotto e la
   tabella del registro.
4. Un'[esercitazione](/tasselli-dotnet/0.41.0/en/security-drill) nel tuo ambiente di test che dimostra
   il percorso dell'avviso da un capo all'altro.

## Cosa ottieni

| Funzione | Scatta quando | Cosa registri |
| --- | --- | --- |
| Account decoy | Un login, un link per email, un reset della password, un'azione dello staff, un login con provider o un avvio di sessione nomina un decoy | `AddTasselliDecoys` |
| Credenziali API decoy | Un token piantato viene presentato allo schema bearer o all'endpoint client-credentials | `AddTasselliDecoys`, poi `IssueCredentialAsync` |
| Route honeypot | Una richiesta raggiunge un percorso come `/.env` o `/wp-login.php` | `UseTasselliHoneypots` |
| Avvisi | Qualsiasi segnale sopra | `AddTasselliSecurityAlerts` e uno o più sink |
| Esercitazione | La esegui tu, solo in un ambiente di test | `AddTasselliSecurityDrill`, `MapTasselliSecurityDrill` |

Un **segnale** è un singolo rilevamento, conservato come evidenza per il
periodo di conservazione. Un **avviso** è ciò che riceve un sink: segnali
accorpati da una chiave di deduplicazione e da una finestra, con un conteggio.
Un **placement** è il luogo dove vive un decoy, di solito un tenant: una chiave
da 1 a 128 caratteri tratti da `[a-z0-9._-]`, come `tenant.4f1c` o
`export.2026-11`. Un **sink** è una destinazione con nome per gli avvisi.

## Scegliere i pacchetti

| Pacchetto | Contenuto |
| --- | --- |
| `Tasselli.Detection` | Registro e catalogo, provisioner, scrittore dei segnali, sigillatura, router predefinito, sink di posta |
| `Tasselli.Detection.EntityFrameworkCore` | Mapping delle tabelle, store del registro e dei segnali, l'outbox degli avvisi e il dispatcher, lo sweep dei decoy, `AddTasselliSecurityAlerts`, `AddTasselliDecoys` |
| `Tasselli.Detection.AspNetCore` | `UseTasselliHoneypots`, il sink webhook, la route dell'esercitazione |
| `tasselli-drill` (strumento) | Una riga di comando per la route dell'esercitazione, vedi [l'esercitazione](/tasselli-dotnet/0.41.0/en/security-drill) |

I contratti stanno in `Tasselli.Application` sotto
`Tasselli.Application.Security.Detection`, e il punto di aggancio dei
tentativi sotto `Tasselli.Application.Security.StrongAuthentication`.
Installa i tre pacchetti alla stessa versione.

## Creare le chiavi

Il rilevamento usa due chiavi. Ognuna è di almeno 32 byte casuali. Sono
separate così puoi eseguire gli avvisi senza decoy.

| Chiave | Opzione | Protegge |
| --- | --- | --- |
| Chiave di rilevamento | `DetectionOptions.Key` | Sigilla segnali e consegne e fa da chiave per ogni tag e valore di deduplicazione |
| Chiave dei decoy | `DecoyOptions.Key` | Cifra il registro dei decoy e deriva i valori dei decoy |

Tieni entrambe nel tuo secret store. Non metterle mai nel database che
proteggono, e non derivarle mai dal key ring di Data Protection: una chiave
salvata accanto ai dati che sigilla non protegge da un dump del database. Una
chiave mancante o troppo corta fa fallire la registrazione o l'avvio con
`Detection.KeyMissing`.

```bash
# One key: 32 random bytes, base64 encoded
openssl rand -base64 32
```

L'export del registro è cifrato per i **destinatari dell'escrow**, quindi resta
leggibile quando la chiave dei decoy va persa. Crea una coppia di chiavi P-256,
tieni la chiave privata offline e dai a Tasselli solo la chiave pubblica:

```bash
openssl ecparam -name prime256v1 -genkey -noout -out escrow-private.pem
openssl ec -in escrow-private.pem -pubout -out escrow-public.pem
```

## Mappare le tabelle di rilevamento

Il rilevamento salva le proprie righe tramite EF Core. Tasselli fornisce i
mapping e nessuna migrazione: la generi con il tuo tooling. Si consiglia un
database separato con credenziali proprie (vedi
[cosa mostra un dump del database](/tasselli-dotnet/0.41.0/en/intrusion-detection#what-a-database-dump-shows)); un tipo di
contesto separato è il modo più semplice per ottenerlo.

```csharp
public sealed class DetectionDbContext(DbContextOptions<DetectionDbContext> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.AddTasselliSecurityAlertTables("detection");
        modelBuilder.AddTasselliDecoyRegistryTable("detection");
    }
}
```

- `AddTasselliSecurityAlertTables` mappa `security_signals`,
  `security_alert_markers` e `security_alert_deliveries`.
- `AddTasselliDecoyRegistryTable` mappa `security_decoy_registry`. Ti serve
  solo per i decoy.
- Le entità del rilevamento sono `internal`. Non compaiono nei test del tuo
  modello, non puoi interrogarle tramite un tuo `DbSet`, e un contesto che le
  mappa non può usare un modello compilato (`dotnet ef dbcontext optimize`),
  perché il modello generato non può nominare un tipo internal di un altro
  assembly. Tieni il contesto del rilevamento fuori dai tuoi modelli compilati.
  Tabelle, colonne e indici seguono le convenzioni degli altri store di
  Tasselli: nomi in snake_case, uno schema facoltativo, istanti come tick UTC,
  nessuna chiave esterna verso le tue tabelle.
- Il contesto richiede un `IDbContextFactory<TContext>`. Registralo con
  `AddDbContextFactory`.
- Le tabelle funzionano su SQLite, PostgreSQL e SQL Server. I test di Tasselli
  girano su tutti e tre, con SQL Server 2022.

## Registrare avvisi e sink

`AddTasselliSecurityAlerts` registra lo scrittore dei segnali, l'outbox degli
avvisi e il dispatcher, il router predefinito e il job di conservazione.
Aggiungi uno o più sink nella stessa chiamata:

```csharp
builder.Services.AddDbContextFactory<DetectionDbContext>(options =>
    options.UseNpgsql(builder.Configuration.GetConnectionString("Detection")));

builder.Services.AddTasselliSecurityAlerts<DetectionDbContext>(
    options =>
    {
        options.Key = [.. Convert.FromBase64String(builder.Configuration["Detection:Key"]!)];
    },
    sinks => sinks
        .AddWebhookSink("soc", webhook =>
        {
            webhook.Endpoint = new Uri("https://alerts.example.com/hooks/tasselli");
            webhook.Secrets = [builder.Configuration["Detection:WebhookSecret"]!];
        })
        .AddMailSink("oncall", mail =>
        {
            mail.Recipients = ["security@example.com"];
            mail.Sender = "alerts@example.com";
        })
);
```

`AddWebhookSink` sta in `Tasselli.Detection.AspNetCore` e `AddMailSink` in
`Tasselli.Detection`. Il nome di un sink è di 1-64 caratteri tratti da
`[a-z0-9._-]` e unico per host; un nome non valido o duplicato lancia
un'eccezione alla registrazione.

| Opzione | Predefinito | Significato |
| --- | --- | --- |
| `Key` | nessuno | La chiave di rilevamento, di almeno 32 byte |
| `BucketSize` | 1 ora | Il bucket temporale di tag e colonne in chiaro: un numero intero di minuti che divide un'ora, da 5 minuti a 1 ora |
| `QueueCapacity` | 10.000 | Coda in memoria per gravità, da 1 a 100.000 |
| `FlushInterval` | 1 secondo | Ogni quanto i segnali in coda vengono scritti, da 50 millisecondi a 30 secondi |
| `MaxAlertsPerSourcePerHour` | 20 | Avvisi per origine e ora prima della soppressione |
| `MaxAlertsPerPlacementPerHour` | 50 | Avvisi per placement e ora prima della soppressione |
| `MaxSourcesPerDecoyPerHour` | 10 | Origini distinte per decoy e ora, poi un solo riepilogo |
| `MaxDrillAlertsPerRun` | 50 | Avvisi per esecuzione dell'esercitazione |
| `SignalRetention` | 180 giorni | Per quanto tempo si conservano i segnali, da 7 giorni a 2 anni |
| `SourcePrecision` | `Full` | `Full` oppure `Truncated` (IPv4 tagliato a `/24` prima della sigillatura) |
| `MaxDeliveryAge` | 24 ore | Una consegna più vecchia di così viene marcata come fallita; almeno `BucketSize` |

### Come viaggia un avviso

`ISecuritySignalWriter.TryWrite` accoda in una coda in memoria e ritorna. Non
blocca mai e non tocca mai il database, quindi un percorso di login può
chiamarlo. Un job in background scrive i segnali in coda in una transazione a
ogni `FlushInterval`, li deduplica, applica i limiti e crea una riga di
consegna per ogni sink di destinazione. Un dispatcher, che non registri
separatamente, consegna le righe con semantica at-least-once: riprova con un
backoff che parte da 1 secondo e raddoppia fino a 15 minuti, e marca una
consegna come fallita dopo `MaxDeliveryAge`. Ogni sink ha un ciclo proprio, quindi
una destinazione che non risponde ritarda solo i propri avvisi. Per ogni gruppo di 20
il dispatcher legge i 60 avvisi in attesa da più tempo e i 60 più recenti, e prende
prima i più gravi tra questi. Alcuni posti del gruppo vanno ai più vecchi, così ogni
avviso parte.

I segnali in coda e non ancora scritti si perdono se il processo va in crash. Di
norma sono meno di un secondo di segnali. Per il percorso della password lo
sweep dei decoy li recupera (vedi [lo sweep dei decoy](/tasselli-dotnet/0.41.0/en/intrusion-detection#the-decoy-sweep)).

Un campo del segnale ha un limite in byte: `Detail` 400 byte, la regola 64, il
placement 128, l'origine 64 e le chiavi del soggetto e dell'attore 128.
`TryWrite` taglia il testo influenzabile dall'attaccante su un confine UTF-8 e
non scarta mai il segnale per questo.

### Impostare il timeout di arresto dell'host

Il dispatcher concede a una chiamata a un sink fino a 60 secondi e agli
aggiornamenti finali dello stato di consegna sul database fino a 30 in più. Imposta il timeout di arresto dell'host ad
**almeno 90 secondi**, altrimenti una consegna in corso quando l'host si ferma
può essere interrotta e inviata di nuovo:

```csharp
builder.Services.Configure<HostOptions>(options =>
    options.ShutdownTimeout = TimeSpan.FromSeconds(90));
```

### Sink webhook

Il sink webhook invia un messaggio JSON per ogni avviso e lo firma nel layout
Standard Webhooks.

| Opzione | Predefinito | Significato |
| --- | --- | --- |
| `Endpoint` | nessuno | Un URL `https` assoluto senza credenziali né frammento |
| `Secrets` | nessuno | Da 1 a 3 segreti, ciascuno `whsec_` e il base64 di almeno 32 byte |
| `Timeout` | 10 secondi | Sopra zero e al massimo **50 secondi** |
| `IncludeSourceAddress` | `true` | Inserisce l'indirizzo del client nel payload |

- Il sink possiede il proprio `HttpClient`. Non è costruito da
  `IHttpClientFactory`, quindi gli handler che aggiungi a ogni client della
  factory (policy di retry o di resilienza, service discovery, logging degli
  URL) non sono nel suo percorso, e una POST non viene mai ritentata alle spalle
  del dispatcher. Non segue mai i redirect: un redirect è un fallimento
  permanente.
- Il timeout è al massimo di 50 secondi perché il dispatcher annulla la chiamata a
  un sink dopo 60. Un valore più grande fa fallire la registrazione.
- Una risposta `2xx` è consegnata. `408`, `429`, `5xx`, un timeout e un errore di
  connessione vengono ritentati, e `Retry-After` è rispettato (al massimo
  un'ora). Qualsiasi altro stato è permanente.

Il payload:

```json
{
  "id": "msg_3f1c...",
  "alertId": "0b5c...",
  "update": false,
  "type": "tasselli.security.alert",
  "rule": "decoy.login.attempt",
  "severity": "High",
  "firstSeenAt": "2026-11-24T10:15:03Z",
  "lastSeenAt": "2026-11-24T10:15:03Z",
  "count": 1,
  "placement": "tenant.4f1c",
  "source": "ip:203.0.113.9",
  "drill": false,
  "tasselliVersion": "0.29.0"
}
```

`source` compare solo con `IncludeSourceAddress`; `detail` e `drillRunId`
compaiono quando hanno un valore. Un avviso di aggiornamento ha un proprio `id`
e lo stesso `alertId` dell'avviso che aggiorna. Gli header portano `webhook-id`,
`webhook-timestamp` e `webhook-signature`: un elenco separato da spazi di `v1,`
e dell'HMAC-SHA256 in base64 di `id.timestamp.body` sotto ogni segreto attivo.
Verifica come descrive la specifica
[Standard Webhooks](https://www.standardwebhooks.com): rifiuta un timestamp
distante più di 5 minuti e ricorda gli id per 10 minuti. Un ricevente .NET può
chiamare `StandardWebhookSigner.Verify` di `Tasselli.Kernel`
([Firmare e verificare Standard Webhooks](/tasselli-dotnet/0.41.0/en/webhook-signing)), lo stesso
codice con cui firma il sink. Un nuovo tentativo dello stesso messaggio riusa
l'id con un nuovo timestamp e una nuova firma.

Ruota un segreto aggiungendo il nuovo (fino a tre sono attivi e tutti
firmano), aggiornando il ricevente e poi rimuovendo il vecchio.

### Sink di posta

Il sink di posta invia tramite l'`IMailTransport` di sistema, quindi funziona
con ogni transport che Tasselli distribuisce. Non scrive mai nelle tue tabelle
`mail_outbox`: altrimenti la posta degli avvisi starebbe accanto ai dati che
un ladro può scaricare con un dump.

| Opzione | Predefinito | Significato |
| --- | --- | --- |
| `Recipients` | nessuno | Almeno una casella semplice |
| `Sender` | nessuno | Una casella semplice; il dominio ha al massimo 180 caratteri |
| `MaxMailsPerHour` | 10 | Email all'ora **e per nodo**, poi un solo digest all'ora; gli avvisi Critical hanno un conteggio proprio con lo stesso limite |
| `IncludeSourceAddress` | `false` | Inserisce l'indirizzo del client nell'email |
| `Culture` | `en` | Il template incluso, `en` o `it` |

Gli avvisi meno gravi non consumano mai il conteggio di quelli Critical: un avviso
Critical parte subito anche quando gli altri hanno esaurito l'ora. Oltre
`MaxMailsPerHour` avvisi Critical in un'ora, i successivi attendono il digest, che
li elenca per primi. Il segreto di un solo decoy usato da molte reti ne genera fino a
`MaxSourcesPerDecoyPerHour`, 10 per impostazione predefinita come `MaxMailsPerHour`:
imposta il limite delle email più alto, così l'avviso di un altro decoy parte ancora
subito.

I conteggi orari vivono in memoria su ogni nodo, quindi un nodo invia fino a due
volte `MaxMailsPerHour` prima del digest e una flotta di N nodi N volte tanto. Gli
avvisi dell'esercitazione portano il prefisso `[DRILL]` nell'oggetto e non vengono
contati.

Un'email dall'esito sconosciuto, per esempio perché il server l'ha accettata ma ha
risposto troppo tardi, parte di nuovo: un avviso arriva almeno una volta, e in
questo caso più volte. L'attesa prima della copia successiva raddoppia fino a un'ora,
da un minuto per un avviso singolo e da 5 minuti per un digest. Ogni nodo conta per
conto proprio, e da capo dopo un riavvio. Un avviso singolo viene abbandonato quando la
copia successiva arriverebbe dopo `MaxDeliveryAge`, quindi fino a un'ora prima. Un
digest parte di nuovo finché un invio riesce o il nodo si riavvia, e gli avvisi
trattenuti nel frattempo aspettano la sua copia successiva. Con un server SMTP lento,
aumenta `SmtpOptions.TimeoutMilliseconds`, 10 secondi per impostazione predefinita; il
dispatcher interrompe un sink dopo 60 secondi.

### Instradamento

Il router predefinito invia ogni avviso a ogni sink. Per instradare per regola o
gravità, registra il tuo `ISecurityAlertRouter`:

```csharp
public sealed class SeverityRouter : ISecurityAlertRouter
{
    private static readonly ImmutableArray<string> ForCritical = ["soc", "oncall"];
    private static readonly ImmutableArray<string> ForOthers = ["soc"];

    public ValueTask<ImmutableArray<string>> RouteAsync(
        SecurityAlert alert,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult(alert.Severity == SecuritySeverity.Critical ? ForCritical : ForOthers);
}

builder.Services.AddSingleton<ISecurityAlertRouter, SeverityRouter>();
```

Il router gira dentro la transazione di flush. **Non deve fare I/O e non deve
bloccare**: nessuna chiamata al database, nessuna chiamata HTTP, nessun lock che
un altro thread possa detenere. Sceglie solo nomi tra i sink che hai registrato.

Invia gli avvisi di inganno solo ai sink dell'operatore. Un router che invia un
avviso `decoy.*` a un sink di proprietà di un tenant rivela agli amministratori
di quel tenant quali account sono decoy. Il rilevamento non ha regole con
ambito tenant, quindi non instradare verso alcun sink di tenant.

L'instradamento per gravità ha un costo: la colonna `Sink` di
`security_alert_deliveries` è salvata in chiaro, quindi chi legge la tabella
ricava la classe di gravità di una consegna dal sink a cui è andata. Instrada
per gravità solo se accetti questo.

## Registrare i decoy

Un account decoy è una vera riga di account che nessuna persona possiede. Una
credenziale API decoy è un token plausibile che pianti dove guarda solo chi ha
rubato i dati. Entrambi richiedono il registro, due porte del tuo prodotto e i
destinatari dell'escrow.

```csharp
builder.Services.AddScoped<IDecoyAccountWriter, AppDecoyAccountWriter>();
builder.Services.AddScoped<IDecoyPersonaSource, AppDecoyPersonaSource>();

builder.Services.AddDbContextFactory<AppDbContext>(options =>
    options.UseNpgsql(builder.Configuration.GetConnectionString("App")));

builder.Services.AddTasselliDecoys<AppDbContext>(options =>
{
    options.Key = [.. Convert.FromBase64String(builder.Configuration["Decoys:Key"]!)];
    options.EscrowRecipients = [File.ReadAllText("escrow-public.pem")];
    options.ProvisioningActorKey = "system.provisioning";
});
```

Mantieni `HostOptions.ServicesStartConcurrently` a `false` (il valore
predefinito): la registrazione dei decoy si basa sull'avvio sequenziale dei
servizi ospitati, così i gate e il primo caricamento del registro finiscono
prima che parta il job di provisioning.

`TIdentityContext` è il contesto che mappa `authentication_audit`. Lo sweep dei
decoy lo legge tramite un `IDbContextFactory<TIdentityContext>` che registri tu
(come sopra). Chiama prima `AddTasselliSecurityAlerts`: il registro vive nel
contesto del rilevamento ed è letto tramite la sua factory.

| Opzione | Predefinito | Significato |
| --- | --- | --- |
| `Key` | nessuno | La chiave dei decoy, di almeno 32 byte |
| `RetiredKeys` | nessuno | Chiavi dei decoy precedenti, provate per id di chiave fino a un rekey |
| `EscrowRecipients` | nessuno | Almeno una chiave pubblica P-256 in PEM |
| `DomainMode` | `OperatorDomains` | `OperatorDomains` oppure `TenantDomain` |
| `ProvisioningActorKey` | nessuno | La chiave dell'attore di sistema che già hai, vedi sotto |
| `Crackable` | `false` | Dà ai decoy password violabili; richiede `AllNodesConfirmed` |
| `AllNodesConfirmed` | `false` | Dichiari che ogni nodo ha i decoy registrati |
| `CreateCredentialRow` | `true` | Crea anche una riga di prodotto per ogni credenziale piantata |
| `MaxPerPlacement` | 16 | Decoy per placement, da 1 a 64 |
| `MaxGlobalExclusion` | 1.000 | La lista di esclusione globale più grande, da 1 a 1.500 |
| `RefreshInterval` | 60 secondi | Ogni quanto ogni nodo ricarica gli shard del registro cambiati, da 1 secondo a 1 ora |
| `ProvisionSpread` | 14 giorni | Il periodo in cui i decoy vengono creati in momenti casuali |
| `ValidateCrackableAtStartup` | `true` | Estrae 100 candidati e rifiuta di avviarsi se meno di 10 passano |
| `EnrollSecondFactor` | `false` | Riservato. Un valore `true` viene rifiutato |

`ProvisioningActorKey` deve essere la chiave che il tuo prodotto già scrive per
i veri account creati dal sistema, per esempio il suo service principal di
provisioning. Una chiave dedicata "decoy" marcherebbe ogni decoy, e la chiave di
una persona reale fabbricherebbe un'azione di quella persona in una traccia
validata. Un prodotto senza account creati dal sistema non ha una chiave
plausibile, e lì gli account decoy portano un indizio residuo (vedi
[indizi residui](/tasselli-dotnet/0.41.0/en/intrusion-detection#residual-tells)).

`DecoyEntry.Environment`, `DecoyEntry.EnvironmentRetired`, `DecoyEnvironmentUse`
e `IDecoyPersonaSource.EnvironmentFor` sono riservati, così il contratto non
cambia quando una versione futura aggiungerà gli ambienti decoy. Sono
inerti: lascia `EnvironmentFor` al valore predefinito.

### Controlli di avvio

La registrazione controlla le opzioni. L'avvio controlla tutto ciò che dipende
dalle tue altre registrazioni, prima che il registro venga caricato, così un
host che non può servire i decoy non arriva mai al suo primo login:

| Errore | Causa |
| --- | --- |
| `Detection.KeyMissing` | La chiave dei decoy, o una chiave ritirata, manca o è più corta di 32 byte |
| `Detection.NodesNotConfirmed` | `Crackable` o `TenantDomain` senza `AllNodesConfirmed` |
| `Detection.PaddingRequired` | Il login con link per email o il reset della password girano con una durata minima pari a zero |
| `Detection.CrackableUnavailable` | Meno di 10 candidati violabili su 100 superano la tua policy delle password |

Altri fallimenti nominano ciò che manca: lo scrittore degli account, la sorgente
delle persone, `AddTasselliSecurityAlerts`, `AddTasselliPasswords`, il
mapping del registro, un `StrongAuthenticationOptions.Authority`, destinatari
dell'escrow che si leggano come chiavi pubbliche P-256, una chiave dell'attore di
1-128 lettere ASCII, cifre e `.`, `_`, `:`, `-`. Imposta un
`EmailLink.MinimumDuration` e un `ResetMinimumDuration` diversi da zero: il
padding nasconde che un decoy salta l'intent e la mail.

Tasselli scrive nel log un warning all'avvio quando i contesti del rilevamento e
dell'identità usano lo stesso database.

Con `Crackable`, `ValidateCrackableAtStartup` estrae 100 candidati e chiama ogni
`IPasswordCandidateCheck` registrato per ciascuno. Se quel controllo interroga un
servizio esterno di password compromesse, sono fino a 100 richieste in uscita
all'avvio. Imposta l'opzione a `false` per validare invece quando un decoy viene
predisposto.

### Flotte miste

Un nodo che non conosce i decoy, durante un deploy progressivo,
invierebbe una vera email di reset o di login a un indirizzo decoy, e
concederebbe una sessione per un decoy la cui password è stata violata. Una
password decoy casuale non può essere verificata, quindi il valore predefinito
(`Crackable = false`, `OperatorDomains`) è sicuro in una flotta mista.
`Crackable` e `TenantDomain` rifiutano entrambi di avviarsi finché non imposti
`AllNodesConfirmed`, che è la tua dichiarazione che ogni nodo ha
i decoy registrati. Impostarlo a torto riapre quella falla.

### Implementare lo scrittore degli account

`IDecoyAccountWriter` crea ed elimina le righe del prodotto di un decoy. Il
provisioner prende l'id utente di un decoy pianificato dall'`IUserIdGenerator` che
registri per i tuoi utenti (vedi [Id utente](/tasselli-dotnet/0.41.0/en/strong-authentication#user-ids)),
passando il momento di creazione pianificato, così l'id ha la stessa versione e la
stessa forma di ogni altro id che il tuo prodotto crea. Un generatore ordinato nel
tempo mette il momento pianificato nell'id, e il provisioner chiama `CreateAsync` a
quel momento. Salva l'id, quindi il generatore gira una sola volta per decoy.

```csharp
public sealed class AppDecoyAccountWriter(AppDbContext db) : IDecoyAccountWriter
{
    public async Task CreateAsync(DecoyAccountSpec spec, CancellationToken cancellationToken)
    {
        db.Users.Add(new AppUser
        {
            Id = spec.Subject.UserId,
            TenantId = TenantOf(spec.PlacementKey),
            Email = spec.Login,
            DisplayName = spec.DisplayName,
        });
        await db.SaveChangesAsync(cancellationToken);
    }

    public async Task DeleteAsync(DecoyAccountSpec spec, CancellationToken cancellationToken)
    {
        Guid id = spec.Subject.UserId;
        await db.Users.Where(user => user.Id == id).ExecuteDeleteAsync(cancellationToken);
    }
}
```

I tuoi obblighi, che Tasselli non può controllare:

- Inserisci la riga attraverso lo stesso percorso di salvataggio di un vero
  account creato dal sistema: appartenenza al tenant, nessun ruolo, nessun
  grant.
- Non inviare nessun invito, messaggio di benvenuto né altra email.
- Tieni lontane dalla riga la sincronizzazione della directory, i domain claim e
  funzioni simili: non devono possederla, deprovisionarla né riassegnarla.
  Escludi i decoy da quelle funzioni, oppure non mettere decoy nei tenant che le
  usano.
- Se fai l'audit della tua entità utente (`IsAuditedRecord`), crea e cancella la
  riga con lo stesso attore e lo stesso motivo di `IAuditScope.RunAs` che usi per
  i veri account creati dal sistema. Le tabelle del rilevamento non sono mai
  sottoposte ad audit.
- `DeleteAsync` può girare di nuovo per una riga già sparita, quando un ritiro si
  sovrappone a una creazione. Tratta una riga mancante come cancellata.
- Fai in modo che il tuo `ISessionPrincipalSource` restituisca un decoy come un
  utente ordinario con un array `Roles` **vuoto, non default**. Una risposta
  null, un array default o un soggetto non corrispondente fa lanciare
  un'eccezione al servizio di sessione prima della transazione dello store,
  quindi `/login` risponderebbe a un id decoy in modo misurabilmente diverso da
  un id di utente reale.
- Facoltativamente, `CreateCredentialAsync` e `DeleteCredentialAsync` salvano la
  riga di prodotto di una credenziale piantata. Imposta `Audience` e `Scopes` a
  valori che emetti e `OwnerVersion` alla versione corrente del proprietario.

### Implementare la sorgente delle persone

`IDecoyPersonaSource` fornisce una persona plausibile e il dominio di login.
Genera i nomi; non usare mai il nome di una persona reale. `Create` deve
restituire la stessa persona per lo stesso seed: il provisioner lo richiama
quando ritira il decoy, e ne ricava il nome visualizzato che riceve
`DeleteAsync`.

```csharp
public sealed class AppDecoyPersonaSource(TenantDirectory tenants) : IDecoyPersonaSource
{
    public DecoyPersona Create(ReadOnlySpan<byte> seed, string placementKey) =>
        Personas.FromSeed(seed);

    public string Domain(ReadOnlySpan<byte> seed, string placementKey, DecoyDomainMode mode) =>
        mode == DecoyDomainMode.TenantDomain
            ? tenants.VerifiedDomain(placementKey)
            : "mail.example.com";

    public DecoyDomainMode? ModeFor(string placementKey) =>
        tenants.AllowsDeceptionData(placementKey) ? DecoyDomainMode.TenantDomain : null;
}
```

`DecoyPersona` porta un nome, un cognome e una parte locale del login. Chiudi la
parte locale con un suffisso di 2-4 cifre: un login indovinato allora quasi mai
colpisce un decoy per caso, ed è molto improbabile che l'indirizzo di una persona reale
coincida con quello di un decoy.

### Scegliere una modalità di dominio

| Modalità | Dominio di login | La posta che fuoriesce arriva a |
| --- | --- | --- |
| `OperatorDomains` (predefinita) | Un dominio che possiedi | Te |
| `TenantDomain` | Un dominio che il tenant ha verificato con il tuo prodotto | Il tenant: il suo catch-all o il suo team IT |

Con `TenantDomain` il decoy somiglia a un collega, cosa adatta a un tenant
aziendale. Inserisce anche un'identità falsa in dati che il cliente controlla,
quindi serve prima l'accordo del cliente, nel contratto o nell'accordo sul
trattamento dei dati. Tasselli non decide se quella clausola esista. Inserisci
il controllo in `ModeFor`, come sopra.

- `Domain` deve restituire solo un dominio che il tenant ha verificato. Il
  provisioner rifiuta anche un elenco incluso di provider di posta pubblici e
  qualsiasi dominio che il tuo hook `IsPublicMailDomain` segnala, con
  `Detection.DomainRefused`.
- `DomainMode` imposta il valore predefinito dell'host; `ModeFor(placementKey)`
  lo sostituisce per singolo placement. Il controllo `AllNodesConfirmed` vale
  per ogni placement che si risolve in `TenantDomain`.
- Un cambio di modalità riguarda solo i decoy creati dopo.
- Il tuo prodotto non deve mai rifiutare un intero dominio come dominio decoy:
  chiunque potrebbe allora marcare ogni utente di quel dominio.
- Un decoy su un dominio estraneo dentro un tenant aziendale è un indizio
  residuo, quindi preferisci `TenantDomain` per quei tenant, con l'accordo.

## Predisporre i decoy e piantare le credenziali

Predisponi dai tuoi flussi, per esempio quando crei un tenant:

```csharp
ImmutableArray<DecoyEntry> planned = await provisioner.EnsureAccountsAsync(
    "tenant.4f1c",
    count: 3,
    cancellationToken
);
```

`EnsureAccountsAsync` è idempotente: fa in modo che il placement contenga
`count` decoy, fino a `MaxPerPlacement` (`Detection.PlacementFull` oltre), per
una chiave di placement del set di caratteri ammesso
(`Detection.InvalidPlacement` altrimenti).

- Ogni decoy mancante è **pianificato** in un momento casuale entro
  `ProvisionSpread` e non prima di un `RefreshInterval` da adesso, così i decoy
  di un tenant non compaiono come una raffica di righe con orari ravvicinati. Un
  job in background crea le righe di prodotto e imposta la password al momento
  pianificato. Nulla è retrodatato: la riga di prodotto, le righe di Tasselli
  e le righe di audit portano l'orario reale di creazione.
- La voce del registro è scritta per prima, e le righe di prodotto seguono un
  `RefreshInterval` dopo, così ogni nodo conosce un decoy prima che le sue righe
  esistano.
- La voce del registro registra il proprio stato in `DecoyEntry.Generation`: `0`
  pianificata (nessuna riga di prodotto, `CreatedAt` è il momento pianificato),
  `1` creata, `2` in ritiro (le righe vengono cancellate) e `3` una credenziale
  piantata senza riga di prodotto. I conteggi di prodotto vedono solo lo stato
  `1`.
- La password è una stringa casuale di almeno 24 caratteri, di più se la tua
  policy lo richiede, oppure con
  `Crackable = true` una parola di dizionario alterata da regole che la tua
  policy delle password e ogni `IPasswordCandidateCheck` accettano. Un decoy
  violabile dimostra un dump più un cracking offline, ma solo contro un
  attaccante che usa dizionario più regole (vedi
  [il modello di minaccia](/tasselli-dotnet/0.41.0/en/intrusion-detection#threat-model)). La stima,
  **non verificata**: un rig GPU, una lista di 10^6 parole e un insieme di 10^3
  regole, cioè 10^9 tentativi per account, contro Argon2id ai parametri che hai
  configurato a 10^3-10^4 tentativi al secondo. Sono da 1 a 12 giorni per decoy.
  La velocità di Argon2id dipende dal costo di memoria, e un rig dieci volte più
  grande divide il tempo per dieci.

Pianta una credenziale dove guarda solo chi ha rubato i dati:

```csharp
PlantedCredential planted = await provisioner.IssueCredentialAsync(
    "tenant.4f1c",
    CredentialKind.PersonalAccessToken,
    label: "deploy .env in the infrastructure repository",
    cancellationToken
);
// planted.Secret is the value to place in the file. Store nothing else.
```

Il selettore e il segreto hanno i formati delle credenziali reali. Il segreto è
restituito da questa chiamata e da `RedisplayCredentialAsync`, ed è altrimenti
conservato solo dentro il registro cifrato. L'etichetta (al massimo 200
caratteri) registra dove l'hai piantata.

- Pianta nei posti che legge chi ruba i dati: file `.env` e `appsettings.*.json`
  in repository privati e artefatti di deploy, variabili di CI, voci di password
  manager con nomi da account di servizio, archivi di backup, pagine di wiki
  interne e bucket di object storage. Pianta dove nulla di legittimo legge. Un
  decoy dentro il database del prodotto non vale nulla, perché un dump lo mostra
  già.
- Con `CreateCredentialRow` il job crea anche una riga di prodotto, così chi
  possiede sia il file sia il dump vede una riga coerente. Il suo hash salvato è
  quello di un diverso segreto casuale, quindi un mancato riscontro nel catalogo
  non può mai autenticare il valore piantato.
- Il nome in quella riga viene da un elenco di dieci in Tasselli, e il proprietario di un token personale è un account decoy dello
  stesso posizionamento, quando ce n'è uno. Il tuo `CreateCredentialAsync` può
  salvare entrambi come farebbe il tuo prodotto: imposta `Name` e `Owner` insieme
  ad `Audience` e `Scopes`. Il rilevamento non legge nessuno dei due.
- Una credenziale non viene mai riemessa. La sua riga scade come una vera, e il
  rilevamento si basa sul selettore prima di qualsiasi controllo di validità,
  quindi un decoy scaduto scatta comunque quando viene presentato. Per
  rinnovare l'esca, emetti un nuovo decoy e piantalo.

## Far ignorare i decoy al tuo prodotto

Un decoy è una riga reale. Tutto ciò che il tuo prodotto fa con gli utenti deve
trattarlo come assente:

| Dove | Cosa fare |
| --- | --- |
| Elenchi, ricerca, directory ed export | Escludi i decoy con `IDecoyCatalog.GetExclusions` |
| Conteggi, statistiche, posti di fatturazione e licenze | Conta in SQL, poi sottrai `IDecoyCatalog.Count(kind, placementFilter)` |
| Campagne di posta, notifiche, pulizia degli account inattivi | Salta i decoy |
| Analytics ed export verso i responsabili del trattamento | Escludi i decoy |
| Creazione di un utente che collide con un indirizzo esistente | Rispondi come di consueto e solleva `decoy.collision` |
| Observer di `ISecurityEventObserver` | Salta i decoy; vedi sotto |
| Observer di `IAccessContextObserver` | Salta i decoy per chiave dell'account |
| L'export dell'audit e la verifica della catena dell'[audit trail](/tasselli-dotnet/0.41.0/en/audit-trail) | Non filtrare: la catena deve restare verificabile e chi esporta è un auditor con un permesso |
| `IAccessHistory` | Nessuna modifica: restituisce lo storico di un decoy solo a chi indica il soggetto decoy |
| Export e cancellazione dei dati dell'interessato | Salta i decoy: un decoy non è un interessato |

I flussi di Tasselli saltano già i decoy: nessuna email va a un decoy, il
reset e l'impersonificazione dello staff sono rifiutati o silenziosi, e nessuna
sessione parte mai. Tasselli non espone alcun elenco di utenti.

Escludi da un elenco:

```csharp
DecoyExclusions decoys = catalog.GetExclusions(tenantPlacement);
List<Guid> hidden = [.. decoys.UserIdsAs(id => Guid.Parse(id))];

List<AppUser> users = await db.Users
    .Where(user => user.TenantId == tenantId && !hidden.Contains(user.Id))
    .ToListAsync(cancellationToken);
```

`UserIdsAs<TKey>` fa il parsing una volta per versione del registro e mette il
risultato in cache, per i prodotti le cui chiavi sono `Guid` o `long` invece di
stringhe. `GetExclusions` restituisce al massimo `MaxPerPlacement` valori per
tipo, quindi una query per tenant resta piccola. `GetAllExclusions` restituisce
ogni decoy e lancia `Detection.ExclusionTooLarge` oltre `MaxGlobalExclusion`;
usalo per niente più di un'istruzione a livello di piattaforma, e conta le cifre
a livello di piattaforma con `Count`. Un elenco che una sola istruzione filtra,
`UserIds` e `Logins` insieme per esempio, conta come un solo budget, perché SQL
Server accetta al massimo 2.100 parametri per istruzione.

Su EF Core 10.0.16, SQLite e SQL Server inviano un parametro scalare per
elemento, con il padding che Tasselli conta: esatto fino a 5 elementi, poi
multipli di 10 fino a 200, di 50 fino a 1.000 e di 100 oltre. PostgreSQL invia
un parametro array per lista. L'istruzione più grande che il budget consente è
di 1.500 parametri.

Conta con una sottrazione:

```csharp
int real = await db.Users.CountAsync(user => user.TenantId == tenantId, cancellationToken);
int shown = real - catalog.Count(DecoyKind.Account, placement => placement == tenantPlacement);
```

Le collisioni trasformano un oracolo in un rilevatore. Quando la creazione di un
utente incontra un indirizzo esistente, interroga il catalogo prima di
rispondere:

```csharp
if (catalog.IsDecoyLogin(address))
{
    signals.TryWrite(new SecuritySignal(
        Guid.NewGuid(),
        SecurityRules.DecoyCollision,
        SecuritySeverity.High,
        clock.GetUtcNow()
    ) { PlacementKey = tenantPlacement });
}
return Conflict(); // the ordinary answer
```

Un amministratore del tenant che sonda indirizzi fa allora scattare un avviso e
non impara nulla. Se l'indirizzo di una persona reale collide con un decoy,
ritira quel decoy.

### Observer che inviano email o notificano

`ISecurityEventObserver` vede gli eventi dei decoy: l'evento di provisioning
`PasswordSet`, e `PasswordResetIssued` quando lo staff emette un reset per un
decoy (il servizio esegue l'intero percorso e salta solo il token e l'email). Un
observer che invia email, notifica o apre un ticket deve saltare i decoy:

```csharp
public sealed class ResetNotice(IDecoyCatalog catalog, ResetMailer mailer) : ISecurityEventObserver
{
    public async Task OnEventAsync(SecurityEvent securityEvent, CancellationToken cancellationToken)
    {
        if (securityEvent.Kind == SecurityEventKind.PasswordResetIssued
            && !catalog.IsDecoySubject(securityEvent.Subject))
        {
            await mailer.NotifyAsync(securityEvent.Subject, cancellationToken);
        }
    }
}
```

`IAccessContextObserver` riceve le righe `PasswordRejected` del decoy, con
chiave solo `AccountKey`. Usa `catalog.IsDecoyAccountKey(accessEvent.AccountKey)`.

## Cosa fa scattare un avviso

Ogni percorso di login interroga il catalogo in memoria dopo le stesse letture e
gli stessi controlli che fa per qualsiasi account, e in caso di corrispondenza
passa un tentativo allo scrittore dei segnali. La risposta che vede il client è
quella di un normale fallimento, con lo stesso stato, lo stesso corpo e gli
stessi limiti.

| Percorso | Il client riceve | Regola | Gravità |
| --- | --- | --- | --- |
| Password, password errata | Il normale fallimento | `decoy.login.attempt` | High |
| Password, password decoy corretta | Lo stesso fallimento: nessuna sessione, nessun rehash | `decoy.login.verified` | Critical |
| Secondo fattore | La risposta di codice non valido | `decoy.second-factor.attempt` | Critical |
| Richiesta di link per email | `202`, con padding, nessun intent, nessuna email | `decoy.email-link.request` | High |
| Link per email riscattato | Un rifiuto | `decoy.email-link.redeemed` | Critical |
| Richiesta di reset della password | `202`, con padding, nessun token, nessuna email | `decoy.reset.request` | High |
| Reset della password riscattato | La risposta per un principal non risolvibile | `decoy.reset.redeemed` | Critical |
| Reset dello staff | Ritorna come per qualsiasi soggetto, nessuna email | `decoy.staff.reset` | High |
| Impersonificazione dello staff | Il rifiuto di un bersaglio non ammesso | `decoy.staff.impersonation` | High |
| Login con provider, soggetto decoy risolto | `Authentication.ExternalRejected` | `decoy.oidc.resolved` | High |
| Login con provider, il claim email coincide con un login decoy | Invariato: l'handle di registrazione e `NotLinked` | `decoy.oidc.email` | Medium |
| Login con passkey | La risposta normale | `decoy.passkey.resolved` | Critical |
| Credenziale API presentata (una volta per decoy, gravità e partizione di rete del client ogni ora) | `Denied`, come per qualsiasi selettore sconosciuto | `decoy.credential.presented` | Critical se il segreto corrisponde, altrimenti High |
| Avvio di sessione con una prova valida | `Authentication.InvalidSession`; la sessione viene revocata subito | `decoy.session.refused` | Critical |
| Avvio di sessione con una prova non valida | Il rifiuto proprio dello store | `decoy.session.probe` | High |
| Hook di collisione del prodotto | La tua risposta normale | `decoy.collision` | High |
| Cancellazione dell'interessato di un decoy | Come per un soggetto senza nulla da cancellare; nessuna riga del decoy cambia | `decoy.erasure.attempt` (dettaglio: l'`ErasureId`) | High |
| Percorso honeypot | La risposta propria del tuo host | `honeypot.hits` | Low |
| Ticket d'azione di un'altra sessione o di un altro soggetto | Una nuova challenge, o 404 quando la risorsa non esiste più | `tasselli.action.ticket.foreign` | High |
| Ticket d'azione già consumato inviato con un'altra richiesta | Una nuova challenge, o 404 quando la risorsa non esiste più | `tasselli.action.ticket.replay` | High |
| Ticket d'azione con selettore noto e segreto sbagliato | Una nuova challenge | `tasselli.action.ticket.secret` | Medium |
| Challenge d'azione bloccata da frasi errate | 429 `Authentication.ActionConfirmationLimit` | `tasselli.action.locked` | Medium |
| Handler d'azione terminato senza consumare il ticket | La risposta propria dell'handler | `tasselli.action.unconsumed` | High |
| `X-Tasselli-Action-Expected` su un endpoint senza azione (una volta per partizione di rete del client ogni ora) | 400 `Authentication.ActionConfirmationNotConfigured` | `tasselli.action.not-configured` (dettaglio: il pattern della route) | Medium |
| Finestra delle challenge raggiunta per un soggetto e un'azione | 429 `Authentication.ActionConfirmationLimit` | `tasselli.action.challenge.limit` | Low |
| Firma ben formata che fallisce per una chiave del dispositivo registrata, in verifica rafforzata o al login | 400 `Authentication.InvalidProof` | `tasselli.device-key.signature` | Medium |
| Id di una chiave del dispositivo di un altro soggetto o client in verifica rafforzata o al login | 403 `Authentication.MethodUnavailable` | `tasselli.device-key.foreign` | High |
| Evidenza di attestazione della chiave del dispositivo mancante con `Required`, o rifiutata | 400 `Authentication.AttestationRejected` | `tasselli.device-key.attestation` | Medium |
| Il verificatore di attestazione della chiave del dispositivo lancia un'eccezione, supera il suo tempo massimo o restituisce un verdetto non valido | 503 `Authentication.AttestationUnavailable` | `tasselli.device-key.attestation-unavailable` | Low |
| Modifica dell'account senza alcuna prova di modifica dell'account in modalità `FreshFactor`, da `SignalAfter` in poi | 401 `Authentication.AccountChangeProofRequired` | `tasselli.account-change.refused` | Low |
| Codice TOTP di una verifica rafforzata oltre il limite della sua sessione o del suo soggetto (una volta per soggetto e ora) | 429 `Authentication.AttemptsExceeded` | `tasselli.step-up.limit` | Medium |
| Codice di autorizzazione nativo riscattato in un ID token di un altro emittente o soggetto | Il login già completato resta; i token vengono scartati | `tasselli.provider-token.subject-mismatch` | High |
| Un provider rifiuta l'autenticazione del client di una revoca di token del provider | Un risultato `Rejected` con `ProviderError` `invalid_client` | `tasselli.provider-token.revocation-rejected` | Medium |
| Lo store dei grant del provider elimina un grant che non ha revocato, o trova una riga che non riesce a leggere | La cancellazione, lo scollegamento o la pulizia proseguono; la riga viene eliminata o conservata come descritto | `tasselli.provider-token.abandoned` | Medium |
| Una consegna webhook risolve un indirizzo non pubblico per un URL che aveva superato il controllo alla creazione o alla modifica (una volta per sottoscrizione e ora) | Il tentativo è `Unreachable` e viene ritentato | `tasselli.webhook.address-refused` | Medium |
| Creazione o modifica di una sottoscrizione webhook rifiutata per il suo URL (una volta per scope e ora) | 400 `Webhooks.InvalidUrl` | `tasselli.webhook.url-refused` | Low |
| Un webhook in ingresso con una firma mancante, malformata o sbagliata (una volta per receiver e partizione di rete del client ogni ora) | 401 `Webhooks.InvalidSignature` | `tasselli.webhook.receiver.signature-invalid` | Low |
| Un webhook in ingresso con una firma valida e un timestamp fuori tolleranza (una volta per receiver ogni ora) | 401 `Webhooks.InvalidSignature` | `tasselli.webhook.receiver.stale` | Low |
| Una chiamata firmata di un altro servizio con una firma sbagliata o un id di chiave sconosciuto (una volta per chiamante e rete del mittente ogni ora) | 401 `SignedCalls.Unauthorized` | `tasselli.signed-call.invalid` | Medium |
| Una chiamata firmata con una firma giusta fuori dalla sua finestra di tempo (una volta per chiamante e rete del mittente ogni ora) | 401 `SignedCalls.Unauthorized` | `tasselli.signed-call.stale` | Low |
| Un file di chiavi delle [chiamate firmate](/tasselli-dotnet/0.41.0/en/signed-calls#change-a-key) ha un difetto da un'ora | Il servizio va avanti con le chiavi che ha | `tasselli.signed-call.keys` | Medium |

Note:

- Una password decoy corretta prende il ramo della password errata. È voluto:
  una sessione funzionante per un decoy sarebbe un membro di un tenant reale, e
  qualsiasi lacuna di autorizzazione esporrebbe dati. Il valore sta nel segnale
  Critical; l'attaccante non impara nulla.
- Il controllo di avvio della sessione (l'ultima barriera) vive nel servizio
  di sessione che ogni route chiama, dopo ogni fattore, quindi
  un percorso che gli altri hanno mancato non produce comunque mai una sessione.
  Una chiamata diretta al servizio pubblico con una prova decoy valida revoca la
  sessione, lancia `Authentication.InvalidSession`, non esegue mai un hook
  post-login, non emette nessun evento di sicurezza e solleva
  `decoy.session.refused`. `POST /login` con un id decoy e una prova priva di
  senso riceve esattamente la risposta e le scritture di un id di utente reale e
  solleva solo `decoy.session.probe`.
- Le righe reset-redeemed ed email-link-redeemed non possono verificarsi quando
  ogni nodo conosce i decoy, perché nessun link viene mai emesso a un decoy. Esistono per una
  flotta mista.
- I limiti sui tentativi vengono consumati per un decoy esattamente come per un
  account reale.
- `decoy.*`, `honeypot.*` e `fab.*` sono prefissi di regola riservati. Le tue
  regole usano altri prefissi, tranne `decoy.collision`.
- Le righe `tasselli.action.*` sono emesse dalla [conferma delle azioni](/tasselli-dotnet/0.41.0/en/action-confirmation#signals-and-metrics),
  non dai decoy, e portano il nome dell'azione come dettaglio.
- I segnali `tasselli.access.*` vengono dall'[accesso condizionale](/tasselli-dotnet/0.41.0/en/conditional-access#signals-and-metrics):
  rifiuti della policy, zone allargate, indirizzi sconosciuti o dominanti, colpi di blocchi
  di origine e di paesi, un gate mancante o in ritardo e zone di tenant pendenti. Non portano
  né un decoy né una partizione di origine.
- I segnali `tasselli.device-key.*` sono descritti in
  [segnali delle chiavi del dispositivo](/tasselli-dotnet/0.41.0/en/intrusion-detection#device-key-signals).
- I segnali `tasselli.provider-token.*` sono descritti in
  [segnali dei token del provider](/tasselli-dotnet/0.41.0/en/intrusion-detection#provider-token-signals).
- Il punto di aggancio dei tentativi, `IAuthenticationAttemptObserver`, è
  pubblico. Viene chiamato solo per le corrispondenze con i decoy.
  Un'implementazione gira sul percorso della richiesta, non deve fare I/O e deve
  essere un singleton. Un avviso durevole passa da `ISecuritySignalWriter` e da
  un sink, mai da un observer, perché un observer è best effort e può
  perdere una chiamata.

### Segnali delle chiavi del dispositivo

Il [fattore chiave del dispositivo](/tasselli-dotnet/0.41.0/en/native-app#use-a-device-key-as-a-factor)
emette quattro segnali tramite `ISecuritySignalWriter`, quando ne è registrato uno. Ognuno
viene emesso al massimo una volta per soggetto e regola in un'ora di orologio, per
processo, ed è best effort: un writer guasto non cambia mai la risposta. Il segnale porta
la chiave del soggetto e un testo di dettaglio fisso, e mai un id di chiave, un id di
client o un indirizzo.

| Regola | Gravità | Emessa quando |
| --- | --- | --- |
| `tasselli.device-key.signature` | Medium | Una firma che è un ASN.1 DER valido, ma non si verifica, viene inviata per una chiave registrata in verifica rafforzata o al login |
| `tasselli.device-key.foreign` | High | L'avvio di una verifica rafforzata o di un login nomina un id di chiave che esiste ma non è di questa sessione: su un altro client del soggetto o su un altro account |
| `tasselli.device-key.attestation` | Medium | L'evidenza di attestazione di una registrazione manca con `Required` o è rifiutata dal verificatore |
| `tasselli.device-key.attestation-unavailable` | Low | Il verificatore di attestazione di una registrazione lancia un'eccezione, supera il suo tempo massimo o restituisce un verdetto non valido; la riga di audit `Authentication.DeviceKeyAttestationUnavailable` è scritta una volta per ogni richiesta fallita |

Una chiave genuina della piattaforma non produce mai una firma ben formata che
fallisce, quindi la prima regola indica un client modificato o un key store non
corrispondente. La seconda richiede un client che conosce un id di chiave che non
possiede. Un id di chiave che nessuno possiede non è estraneo: risponde 403
`Authentication.MethodUnavailable` senza nessun segnale. Un verificatore che fallisce o
scade è un'interruzione, non un rifiuto, e non emette alcun segnale. I codici di audit e
i contatori corrispondenti sono nella
[guida all'app nativa](/tasselli-dotnet/0.41.0/en/native-app#read-what-the-server-records).

### Segnali dell'approvazione con la chiave del dispositivo

Le [approvazioni](/tasselli-dotnet/0.41.0/en/strong-authentication#approve-a-browser-request-with-a-device-key)
alzano tre segnali, con le stesse regole dei segnali della chiave del dispositivo: al
massimo una volta per soggetto e regola in un'ora di orologio, per processo, best
effort, senza id dell'approvazione, numero o id della chiave.

| Regola | Gravità | Alzata quando |
| --- | --- | --- |
| `tasselli.device-key-approval.reported` | High | La persona rifiuta una richiesta con "Non sono stato io". Il dettaglio nomina il paese della richiesta quando l'host [lo cerca](/tasselli-dotnet/0.41.0/en/strong-authentication#approve-a-browser-request-with-a-device-key) |
| `tasselli.device-key-approval.mismatch` | Medium | L'ultimo numero errato rifiuta una richiesta |
| `tasselli.device-key-approval.foreign` | Low | Una sessione dell'app nomina l'approvazione di un altro soggetto. Il segnale porta il soggetto della sessione che ha agito, non il proprietario del codice |

`reported` significa che molto probabilmente qualcun altro ha la password o la sessione
della persona: per che cosa fare vedi
[approva una richiesta del browser con una chiave del dispositivo](/tasselli-dotnet/0.41.0/en/strong-authentication#approve-a-browser-request-with-a-device-key).
Un `begin` con l'id di una chiave di un altro client o account alza
`tasselli.device-key.foreign`, e una firma che non si verifica alza
`tasselli.device-key.signature`, come alla verifica rafforzata.

### Segnale delle modifiche dell'account

In modalità `FreshFactor` (vedi
[richiedi un fattore recente per le modifiche dell'account](/tasselli-dotnet/0.41.0/en/strong-authentication#require-a-fresh-factor-for-account-changes)),
`tasselli.account-change.refused` (Low) viene generato quando un cambio di
password, una registrazione, una rimozione o nuovi codici di recupero arrivano
per un soggetto con un fattore senza alcuna prova di modifica dell'account: lo
schema di un cookie di sessione rubato. Una prova debole o vecchia non lo
genera. Viene generato al massimo una volta per soggetto in un'ora di
orologio, per processo, tramite `ISecuritySignalWriter` quando ne è registrato
uno, con la chiave del soggetto e un testo di dettaglio fisso. Resta spento
finché `TasselliAccountChangeOptions.SignalAfter` è null ed è soppresso prima di
quell'istante: impostalo quando ogni client invia la prova, altrimenti ogni
client non ancora aggiornato lo genera a ogni modifica.

### Segnali dei token del provider

[Conservare e revocare i token del provider](/tasselli-dotnet/0.41.0/en/oidc-login#keep-and-revoke-provider-tokens)
emette tre segnali tramite `ISecuritySignalWriter`, quando ne è registrato uno. Tutti
sono best effort: un writer guasto non cambia mai l'esito. Il testo di dettaglio è
`provider=` seguito dall'id del provider (il terzo segnale aggiunge ` reason=` e un codice),
e mai un token, un codice, un id di client o un soggetto. Valgono comunque la
[deduplicazione e i limiti](/tasselli-dotnet/0.41.0/en/intrusion-detection#deduplication-and-caps) del writer.

| Regola | Gravità | Emessa quando |
| --- | --- | --- |
| `tasselli.provider-token.subject-mismatch` | High | Un codice di autorizzazione nativo, riscattato presso il provider, restituisce un ID token il cui emittente o soggetto differisce da quello dell'ID token nativo validato. Emessa a ogni occorrenza; l'esito del contatore è `mismatch` |
| `tasselli.provider-token.revocation-rejected` | Medium | Un provider rifiuta con `invalid_client` l'autenticazione del client di una revoca. Emessa al massimo una volta per provider in un'ora mobile, per processo |
| `tasselli.provider-token.abandoned` | Medium | [Lo store dei grant](/tasselli-dotnet/0.41.0/en/oidc-login#let-tasselli-keep-and-revoke-the-grants) ha eliminato un grant che non ha revocato, oppure il pruner ha trovato una riga che non riesce a leggere. Il `reason` è `unsupported` (il provider non può revocare, o il client non può più autenticarsi), `exhausted` (i tentativi di scollegamento o di riga non associata sono finiti), `erasure` (`DeleteUnrevokedOnErasure`) o `unreadable` (una riga che non si decifra, eliminata da una cancellazione o conservata dal pruner). Emessa per ogni riga, con la chiave del soggetto quando la riga era associata |

La prima regola indica un codice iniettato da un altro account: la richiesta portava un ID
token valido per una persona e un codice per un'altra. Tasselli scarta i token, e il login
già completato resta, perché si basa solo sull'ID token validato. Un host che la vede per
la propria app deve anche controllare che l'app invii il codice della stessa chiamata Sign
in with Apple dell'identity token. La seconda regola è un segnale operativo, non un
attacco: un client secret scaduto o ruotato, oppure un id di client che il provider non
conosce, come un JWT secret di Apple oltre la sua durata. Apple risponde 200 per un id di
client che esiste nello stesso team ma è quello sbagliato, quindi quell'errore non emette
nulla; invia l'`OAuthClientId` che hai salvato senza modificarlo. I contatori
corrispondenti sono nella [guida all'osservabilità](/tasselli-dotnet/0.41.0/en/observability#provider-token-counters).

## Aggiungere gli honeypot

Una route honeypot è un percorso che nessun client legittimo richiede. Il
middleware registra l'accesso, poi chiama il middleware successivo, così la
gestione del not-found del tuo host risponde e la risposta è la stessa di
quando il middleware non c'è.

```csharp
app.UseTasselliHoneypots(options =>
{
    options.TrustedClientAddress = true;
    options.IgnoredSources = ["ip:203.0.113.7"];
});
```

Mettilo dopo il middleware che risolve l'indirizzo del client
(`UseBffClientIp` o il middleware degli header inoltrati).

| Opzione | Predefinito | Significato |
| --- | --- | --- |
| `Paths` | vedi sotto | Percorsi esatti, o prefissi che terminano con `*`, senza distinzione tra maiuscole e minuscole; le barre ripetute e finali sono ignorate, e `%2F` conta come una barra |
| `TrustedClientAddress` | `false` | Confermi che l'indirizzo del client è quello del client reale |
| `MaxTrackedSources` | 10.000 | Origini tracciate per nodo, la meno recente viene eliminata |
| `Window` | 10 minuti | La finestra scorrevole della soglia |
| `Threshold` | 3 | Accessi per origine nella finestra prima che i budget vengano consumati |
| `AggregateWindow` | 1 ora | La finestra di `honeypot.hits` per origine e del riepilogo globale |
| `IgnoredSources` | nessuno | Partizioni di rete mai conteggiate |

I percorsi predefiniti sono `/.env`, `/.git/config`, `/.git/HEAD`, `/wp-admin*`,
`/wp-login.php`, `/xmlrpc.php`, `/phpmyadmin*`, `/.aws/credentials`,
`/server-status` e `/actuator/env`. Impostare `Paths` sostituisce l'elenco.

- L'avvio lancia un'eccezione quando un percorso corrisponde a un endpoint già
  mappato. Gli endpoint di fallback e catch-all vengono ignorati: in una
  single-page app, una richiesta honeypot ricade sull'app shell come qualsiasi
  altro percorso sconosciuto.
- Gli endpoint che mappi **dopo** `UseTasselliHoneypots` vengono controllati
  quando l'applicazione è partita. Un conflitto trovato allora è **persistente**:
  Tasselli scrive nel log un messaggio critico e ogni richiesta fallisce finché non
  riavvii con il conflitto risolto. Mappa i tuoi endpoint prima di chiamare
  `UseTasselliHoneypots`, oppure tieni i percorsi honeypot lontani da tutto ciò
  che mappi dopo.
- Gli accessi sono conteggiati in memoria, per nodo, senza scritture sul
  database. Con N nodi dietro un load balancer un'origine può raggiungere N
  volte `Threshold` accessi prima che ogni nodo la segnali.
- Con `TrustedClientAddress`, un'origine che supera `Threshold` fa sì che un
  worker in background consumi i suoi budget di login di rete, una volta per
  origine e finestra, tramite le chiavi di `LoginNetworkKeys` (registrate da
  `AddTasselliIdentity`). Un client dietro un indirizzo condiviso (un NAT
  aziendale) condivide quel budget, la stessa esposizione dei login falliti di
  oggi. Lascia l'opzione a `false` quando davanti c'è un proxy di cui non ti
  fidi: gli accessi vanno allora a un unico aggregato globale e non consumano
  nulla.
- I segnali sono `honeypot.hits` (Low), una volta quando un'origine supera per la
  prima volta la soglia in una finestra di aggregazione, e un riepilogo globale
  orario, `honeypot.summary`. Un honeypot non solleva mai un segnale High o Critical e non è pensato
  per far squillare nessuno.

## Provare con l'esercitazione

L'esercitazione fa scattare ogni regola esercitabile attraverso la tua pipeline
reale in un ambiente di test e attende che ogni avviso sia consegnato a ogni
sink instradato. Eseguila in CI o prima di un rilascio per dimostrare che l'intero
percorso funziona, compreso l'ultimo passo nel tuo sink. Leggi
[la guida all'esercitazione](/tasselli-dotnet/0.41.0/en/security-drill) prima di registrarla: si rifiuta
di girare in produzione, ma il blocco è la tua configurazione.

## Operare

### Gestire un avviso

Tratta un avviso Critical come un incidente. Un decoy che viene tentato ti dice
che un dump o un file di segreti è in mani altrui, o che una persona sta
sfogliando righe grezze. L'avviso porta la regola, la gravità, il placement, il
conteggio e (quando il sink lo include) l'indirizzo di origine. L'id della voce
del decoy sta dentro il segnale sigillato, non nell'avviso.

Per ogni regola, chiediti cosa tocca legittimamente un decoy: un amministratore
che lavora da risultati grezzi di query, uno script eseguito su dati di
produzione copiati in un sistema di test, uno strumento di deploy che legge un
file piantato. Ognuno di questi casi è in sé un riscontro, e un caso che non
sai spiegare è un'intrusione.

### Deduplicazione e limiti

Gli avvisi sono deduplicati per decoy e origine per un'ora, e `honeypot.hits`
per origine per un'ora. Il primo avviso è immediato; gli accessi successivi
aumentano il conteggio di quell'avviso. Alla fine della finestra, Tasselli
invia un **avviso di aggiornamento** con il conteggio totale se è cresciuto. Un
avviso di aggiornamento riporta la fine della finestra come `lastSeenAt`: il
marcatore non conserva un orario esatto. Il conteggio si ferma a 2.147.483.647,
il numero più grande che la sua colonna contiene, e i segnali successivi vengono
salvati come sempre.

La gravità fa parte della chiave, quindi un segnale più grave del primo dell'ora
genera un avviso proprio. Un segnale senza posizionamento, senza origine e senza
decoy, come la segnalazione di una chiave del dispositivo, è raggruppato per
account: ogni account genera il proprio avviso.

Le regole segnate "una volta per partizione di rete del client ogni ora" salvano
un segnale per ora di orologio su ogni nodo, quindi il conteggio del loro avviso
non cresce con le ripetizioni. Per una credenziale decoy e per l'header dell'azione attesa, un
nodo segue 4.096 di questi segnali all'ora. Oltre, le reti che non ha ancora visto
condividono un solo segnale per regola, e per decoy e gravità, fino alla fine
dell'ora: il primo uso di una credenziale piantata viene segnalato anche allora.
Dentro un'esecuzione dell'esercitazione ogni uso di una credenziale decoy viene
segnalato.

I limiti impediscono a un'ondata di riempire la tua outbox o la tua casella di
posta. Ogni classe ha un proprio contatore orario, quindi una classe non
consuma mai la quota di un'altra:

- per origine, `MaxAlertsPerSourcePerHour`;
- per placement, `MaxAlertsPerPlacementPerHour`, così un solo attaccante non può
  esaurire un limite globale tra i tenant;
- per decoy, `MaxSourcesPerDecoyPerHour` avvisi individuali, poi un riepilogo;
- per regola, per i segnali che nominano solo un account: un decimo del limite della
  gravità, quindi 20 avvisi di una regola High, poi un riepilogo. Gli avvisi di
  aggiornamento senza placement e senza origine hanno un contatore proprio con lo stesso
  limite. Una sola di
  queste regole non può consumare gli avvisi della sua gravità;
- per gravità: Info e Low 60 ciascuno, Medium 120, High 200 e Critical 200;
- per esecuzione dell'esercitazione, `MaxDrillAlertsPerRun`, che non tocca mai i
  contatori di produzione.

I limiti sono contati anche per gravità, quindi una sola origine può sollevare
fino a cinque volte `MaxAlertsPerSourcePerHour` tra le gravità. Sono esatti su
un nodo e **morbidi tra i nodi**: i nodi contano in modo indipendente, quindi
una flotta di nodi può superare un limite di un piccolo multiplo prima che i
contatori convergano.

Un segnale soppresso viene comunque salvato. Un riepilogo
`tasselli.alerts.suppressed` per ora e gravità riporta il conteggio, e i riepiloghi
sono esenti da ogni limite. Una coda è limitata per gravità, quindi
un'ondata di Low non può affamare un avviso Critical.

### Cosa mostra un dump del database

Le tabelle del rilevamento non contengono nessun orario esatto né nessun
identificativo leggibile. Una riga conserva in chiaro un bucket orario, tag
HMAC che cambiano a ogni bucket, un id casuale e un corpo sigillato con AES-GCM
che contiene l'orario esatto, la regola, la gravità, l'origine, la chiave del
soggetto, la chiave dell'attore e il dettaglio. Ogni riga di segnale ha la
stessa dimensione, qualunque sia la regola. Ogni segnale prende a caso uno degli
otto tag del soggetto del suo bucket, quindi i segnali di un soggetto in un'ora
si distribuiscono su più tag, e il tag di placement è casuale. Un dump dice a
chi ha rubato i dati quanti segnali esistono in una certa ora, e l'anonymity set
è il numero di autenticazioni fallite in quell'ora. Su un prodotto con pochi
fallimenti all'ora quell'insieme è piccolo, e i conteggi che restano in chiaro
possono ridurlo ancora (vedi le debolezze residue del modello di minaccia).

Un database separato, con credenziali proprie, tiene queste righe fuori da un
dump del tuo database di identità e fuori dalla portata di chi ha un accesso in
lettura attivo. È consigliato, non obbligatorio. Tasselli scrive nel log un warning
una volta quando entrambi i contesti usano lo stesso database.

### Ruotare la chiave di rilevamento

La chiave di rilevamento **non supporta le chiavi ritirate**. Ruotarla rende
illeggibile ogni riga sigillata con la vecchia chiave: segnali e consegne non
possono essere decifrati, l'eraser non trova i vecchi tag di un soggetto, e una
consegna ancora in sospeso fallisce come illeggibile. Pianifica la rotazione
come una pulizia:

1. Attendi che nessuna consegna sia in sospeso, oppure accetta che gli avvisi in
   sospeso vadano persi.
2. Distribuisci la nuova chiave a ogni nodo in una volta. I nodi che hanno
   ancora la vecchia chiave scrivono righe che la nuova chiave non può leggere.
3. Cancella le righe di `security_signals`, `security_alert_markers` e
   `security_alert_deliveries` sigillate con la vecchia chiave, oppure lascia
   che le rimuova il job di conservazione alla loro scadenza. Sono illeggibili
   comunque.

Se una richiesta di cancellazione dei dati di un interessato copre un periodo
precedente a una rotazione, cancella le vecchie righe invece di affidarti a
`ISecuritySignalEraser`.

Una rotazione, o qualsiasi pulizia dei segnali, ha un effetto collaterale sullo
sweep dei decoy. Dopo un riavvio lo sweep legge una finestra di
`SignalRetention` di `authentication_audit` e solleva un segnale per ogni
fallimento di un decoy che non ha un segnale corrispondente. I segnali che la
nuova chiave non può leggere, o che hai cancellato, non corrispondono a nulla,
quindi il primo sweep dopo il riavvio solleva di nuovo `decoy.login.attempt` per
ogni fallimento di un decoy ancora dentro la finestra. I limiti e la
deduplicazione contengono gli avvisi, ma aspettati un'ondata. Ruota quando la
finestra contiene pochi fallimenti di decoy, e avvisa chi risponde agli
incidenti.

### Ruotare la chiave dei decoy

La chiave dei decoy può essere ruotata, perché il registro conserva le vecchie
chiavi finché `RekeyAsync` non ricifra ogni shard. I segreti piantati e i valori
dei decoy sono dentro il registro e sopravvivono alla rotazione.

1. Metti in pausa la predisposizione e il ritiro: non chiamare
   `EnsureAccountsAsync`, `IssueCredentialAsync` o `RetireAsync`. Un claim di job
   che si sovrappone a un rekey può duplicare per un momento una voce e si
   ripara da solo, ma evitalo.
2. Imposta la nuova chiave come `DecoyOptions.Key` e sposta la vecchia in
   `RetiredKeys`. Distribuisci a ogni nodo e attendi che ogni nodo giri per
   almeno un `RefreshInterval` con la nuova configurazione.
3. Chiama `IDecoyProvisioner.RekeyAsync` una sola volta, su un solo nodo. Si
   rifiuta quando il nodo stesso si è avviato meno di un `RefreshInterval` fa, e
   ritorna solo dopo aver riletto ogni shard con la chiave corrente; altrimenti
   lancia `Detection.RegistryConflict`. Tieni la vecchia chiave ritirata e
   richiamalo.
4. Dopo il ritorno, distribuisci una configurazione senza la vecchia chiave.

Uno scrittore rifiuta di scrivere uno shard che è sotto una chiave che non ha né
come corrente né come ritirata, quindi un nodo che ha saltato il passo 2 non può
sovrascrivere i nuovi dati.

### Esportare l'escrow e recuperare da una chiave persa

Esporta il registro con una cadenza regolare e dopo ogni esecuzione di
predisposizione che ti sta a cuore. Il file è cifrato per `EscrowRecipients`,
mai per la chiave dei decoy:

```csharp
await using FileStream output = File.Create("decoy-registry.escrow");
await provisioner.ExportRegistryAsync(output, cancellationToken);
```

Se la chiave dei decoy va persa, i nodi non riconoscono più i decoy: uno shard
che non si decifra resta al suo snapshot precedente (nessuno dopo un riavvio),
viene scritto nel log come warning e conteggiato su
`tasselli.detection.registry_reloads` con esito `failed`. Un nodo che si
riavvia senza il registro tratta ogni decoy come un account ordinario, e un
decoy con una password violata (`Crackable`) potrebbe allora ricevere una
sessione. Agisci quindi prima di riavviare i nodi, in quest'ordine:

1. Decifra l'ultimo export dell'escrow con la chiave privata di un destinatario:

   ```csharp
   using ECDiffieHellman recipient = ECDiffieHellman.Create();
   recipient.ImportFromPem(File.ReadAllText("escrow-private.pem"));

   ImmutableArray<DecoyEntry> entries = DecoyRegistryEscrow.Decrypt(
       File.ReadAllBytes("decoy-registry.escrow"),
       recipient
   );
   ```

   `Decrypt` restituisce ogni voce, segreti piantati inclusi, così sai quali
   righe utente esistono e quali segreti hai piantato.
2. Cancella le righe di prodotto di ogni voce di account e di ogni voce di
   credenziale, tramite il tuo `IDecoyAccountWriter.DeleteAsync` e
   `DeleteCredentialAsync`, e revoca gli intent monouso in sospeso di ogni decoy
   con `OneTimeIntentService.RevokeForSubjectAsync(subject, null)`. Non puoi
   usare `RetireAsync`: richiede il registro che hai perso.
3. Cancella ogni riga di `security_decoy_registry` e imposta una nuova chiave dei
   decoy. Con la tabella vuota i 64 shard vengono creati di nuovo all'avvio.
4. Riavvia i nodi e predisponi un nuovo insieme di decoy. Pianta nuove
   credenziali: chi ha rubato i dati e possiede un vecchio segreto piantato può
   ancora presentarlo, e non scatta più.

Un file di escrow **non ha nessuna autenticazione del mittente**: chiunque
possieda la chiave pubblica può scrivere un file valido. Fidati solo di un file
che hai esportato tu stesso e spostato su un canale di cui ti fidi, e tratta il
testo in chiaro come un segreto.

### Ritirare un decoy

`RetireAsync(entryId)` marca la voce come in ritiro, revoca gli intent monouso
del decoy (così un link inviato da un nodo che non conosce i decoy non
può essere riscattato), cancella le righe di prodotto in ordine inverso di
creazione e rimuove la voce. Uno store che non può revocare per soggetto conta
la chiamata su `tasselli.detection.retire_revocation_unsupported` e il ritiro
continua. Un decoy ritirato non c'è più: un tentativo successivo sul suo login è
un normale login fallito.

### Lo sweep dei decoy

La coda perde i segnali non ancora scritti quando un processo va in crash. Per il
percorso della password la riga di `authentication_audit` è durevole, quindi uno
sweep recupera la perdita: ogni 5 minuti legge le righe
`Authentication.PasswordRejected` dei decoy dopo il proprio high-water mark, le
confronta con i segnali salvati tramite tag (compreso il bucket vicino entro 5
secondi da un confine), e scrive `decoy.login.attempt` (High, mai Critical) per
una riga senza segnale. Il conteggio dei recuperi è
`tasselli.detection.sweep_recovered`. Lo sweep recupera solo le righe
`PasswordRejected`. Le richieste di link per email e di reset e le presentazioni
di credenziali non scrivono nessuna riga di questo tipo (un link per email
rifiutato scrive una riga `Authentication.EmailLinkRejected`, che lo sweep non
legge), quindi la loro finestra di perdita resta.

Lo sweep legge con `AccountKey IN (...)` sulle chiavi account dei decoy in
blocchi da 1.000 e sull'indice esistente `(AccountKey, OccurredUtcTicks)`:
40.000 decoy costano 40 query per passaggio. Con un database di identità per
tenant, lo sweep costa un passaggio per database di tenant, quindi **T tenant con K decoy ciascuno costano `T x ceil(K/1000)` query per passaggio**. In quella
forma, tieni piccolo K per tenant. Richiede un `IDbContextFactory<TIdentityContext>` o un catalogo (vedi sotto).

### Database per tenant

Quando ogni tenant ha il proprio database di identità, il registro resta nel
database del rilevamento, lo scrittore degli account crea le righe nel database
del tenant e lo sweep visita ogni database di tenant. Dagli l'elenco:

```csharp
builder.Services.AddTasselliDetectionDatabases(new TenantDatabaseCatalog());

public sealed class TenantDatabaseCatalog : IDetectionDatabaseCatalog
{
    public async IAsyncEnumerable<string> TenantKeysAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        foreach (string tenant in await LoadTenantKeysAsync(cancellationToken))
        {
            yield return tenant;
        }
    }

    public ValueTask<DbContext> CreateIdentityContextAsync(
        string tenantKey,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult<DbContext>(CreateContextFor(tenantKey));
}
```

Lo sweep esegue il dispose di ogni contesto. Una forma a database unico non richiede un
catalogo.

### Conservazione

`SignalRetention` (180 giorni per impostazione predefinita) limita i segnali. Un
job in background elimina segnali e marcatori in base al loro bucket di
scadenza, ogni 10 minuti e a lotti limitati. Le consegne concluse (consegnate o
fallite) vanno via un giorno dopo il loro bucket di creazione, perché il corpo
sigillato contiene l'indirizzo di origine. Le consegne in sospeso sono limitate
dai limiti e da `MaxDeliveryAge`.

### Cancellare i dati di una persona

L'indirizzo di un attaccante è un dato personale. Anche una persona reale può
essere il soggetto di un segnale: i segnali che il tuo host scrive tramite
`ISecuritySignalWriter` per quella persona. La
[cancellazione dell'interessato](/tasselli-dotnet/0.41.0/en/subject-erasure) esegue questo passo per
te; per chiamarlo da solo:

```csharp
SecuritySignalErasure erased = await eraser.EraseSubjectAsync(
    subject,
    actorKeys: ["staff-ada"],
    cancellationToken
);
```

`ISecuritySignalEraser.EraseSubjectAsync` calcola i tag del soggetto per ogni
bucket dentro la conservazione (gli otto tag di slot e il tag unico delle righe salvate
prima dei tag di slot), legge i segnali corrispondenti in blocchi di
al massimo 1.000 tag, paginando per chiave, e prima toglie origine e dettaglio
da ogni consegna degli alert che quei segnali hanno generato, in qualsiasi
stato. Poi **elimina** i segnali del soggetto. I segnali che non si decifrano
vengono contati come `Unreadable` e lasciati. Le chiavi attore indicate vengono
tolte da ogni altro segnale dentro la conservazione, decifrandoli tutti. Il
risultato conta le righe eliminate, quelle oscurate (consegne e attori) e
quelle illeggibili; una seconda chiamata non trova altro.

La chiamata chiede prima al catalogo dei decoy, dopo averlo ricaricato su
questo nodo, se il soggetto è un decoy. Quando il catalogo non può rispondere
(il primo caricamento non è finito, il ricaricamento lancia un'eccezione o uno
shard fallisce) la chiamata lancia `Detection.DecoyCheckUnavailable` prima di
qualsiasi scrittura. Per il soggetto di un **decoy** i segnali sono prove di
intrusione, quindi restano con regola, severità e orario, e vengono tolti solo
origine, dettaglio e attore. Una persona reale che ha fatto scattare un decoy è
un interessato, ma i segnali riportano come soggetto il decoy, quindi
l'indirizzo di origine e la chiave attore di quella persona si trovano in
segnali associati al decoy: cancella per il soggetto del decoy per toglierli,
il che ripulisce anche ogni altro tentativo su quel decoy, oppure lascia che
li limiti `SignalRetention`.

Gli indirizzi di origine dentro altri segnali non sono cancellabili per
soggetto; sono limitati da `SignalRetention` e, se lo imposti,
`SourcePrecision = Truncated`. I segnali ancora in coda in memoria su qualsiasi
nodo vengono scritti dopo la chiamata: eseguila di nuovo dopo `FlushInterval`
più il massimo scarto di orologio tra i tuoi nodi.

### Eseguire più nodi

Ogni nodo esegue la coda dei segnali, il dispatcher e lo sweep. Il dispatcher
assegna in lease ogni consegna con un compare-and-swap, quindi due nodi non
consegnano mai la stessa riga nello stesso momento, e un lease che scade mentre
un sink sta ancora lavorando lascia che un altro nodo la invii di nuovo: rendi
idempotente il tuo ricevente sull'`id` dell'avviso. Un dispatcher che non trova
nulla da consegnare interroga ogni secondo all'inizio, poi attende sempre più a
lungo fino a 15 secondi, o fino al prossimo nuovo tentativo o alla scadenza di un
lease se arrivano prima, ma mai meno di un secondo. Viene svegliato subito da un avviso che il suo stesso nodo conferma;
un avviso confermato da un altro nodo attende al massimo 15 secondi per questo.
Il registro è suddiviso in
64 righe e ogni nodo ricarica gli shard cambiati a ogni `RefreshInterval`, così
un nuovo decoy è riconosciuto da ogni nodo entro un intervallo. Il conteggio
degli honeypot, il limite del digest delle email e i limiti sono per nodo, come
questa guida segnala dove compaiono.

## Privacy e aspetti legali

- I dati dell'attaccante sono dati personali ai sensi del GDPR. La base
  giuridica sta a te sceglierla e dichiararla nella tua informativa sulla
  privacy. L'art. 6(1)(f) con il considerando 49, la sicurezza della tua rete e
  delle tue informazioni, è quella usuale.
- Le partizioni di rete sono salvate solo dentro corpi sigillati, per
  `SignalRetention`. Imposta `SourcePrecision = Truncated` quando non ti serve la
  parte host. Un webhook invia l'origine solo con `IncludeSourceAddress`, e
  un'email non lo fa mai per impostazione predefinita.
- Tasselli non ricava da sé alcuna posizione da un indirizzo. Su un host che registra un
  `IApproximateLocationResolver`, il segnale di un'approvazione rifiutata con la chiave
  del dispositivo nomina il paese.
- Le persone dei decoy sono generate. Non mettere mai il nome di una persona
  reale in una sorgente delle persone.
- `TenantDomain` colloca identità false in dati che il tuo cliente controlla.
  Ti serve l'accordo del cliente, nel contratto o nell'accordo sul trattamento
  dei dati, prima di abilitarlo per quel tenant, e Tasselli non può
  controllare che tu lo abbia. La posta che raggiunge un indirizzo decoy su un
  dominio del tenant è vista dal tenant, per esempio da una regola catch-all.
- Un decoy non è un interessato: non richiede export, cancellazione né consenso.
- Nessun segreto, password, token o login completo compare in alcun log o
  metrica, e `ToString` è oscurato su ogni record.

## Modello di minaccia

| # | Minaccia | Rilevata da | Limite |
| --- | --- | --- | --- |
| T-1 | Un dump del database, poi l'uso di un account preso da esso | Un tentativo su un decoy (High), una password decoy violata (Critical, facoltativo) | Chi ha rubato i dati e usa solo account reali; la densità dei decoy fissa le probabilità |
| T-2 | Un dump e un cracking offline | `decoy.login.verified` | Solo con `Crackable`, e solo contro un attaccante che usa dizionario più regole |
| T-3 | Un file di segreti, una variabile di CI, un repository o un backup trapelati | `decoy.credential.presented` | Solo dove hai piantato una credenziale decoy |
| T-4 | Un insider o una sessione dello staff rubata che agisce sui dati | `decoy.staff.*`, `decoy.collision` | Un insider che possiede le chiavi |
| T-5 | Scansione di Internet | Aggregati honeypot (Low) e i limiti di rete | Non è un avviso |
| T-6 | Compromissione dell'host dell'applicazione: memoria, ambiente, secret store | Non tramite inganno. Gli avvisi già consegnati sopravvivono | Rischio residuo dichiarato |
| T-7 | Correlazione tramite dump delle righe del rilevamento con `authentication_audit`, e accesso in lettura attivo che osserva le scritture | Orari esatti solo sigillati, bucket orari in chiaro, tag per bucket, id casuali, un database separato | Un dump mostra il numero di segnali di un bucket e gli altri conteggi elencati tra le debolezze residue; su un database condiviso una riga che compare è visibile in diretta |
| T-8 | Inondazione di avvisi | Code per gravità, limiti per origine, placement, decoy, gravità e, per i segnali che nominano solo un account, regola, con un secondo contatore per gli avvisi di aggiornamento; riepiloghi esenti, il digest delle email con un conteggio proprio per gli avvisi Critical | Abbastanza origini, placement o decoy diversi possono riempire il limite di una gravità; ciò che lo supera viene salvato e ti arriva come un solo riepilogo |
| T-9 | Soppressione cancellando le righe in sospeso o alterando i contatori dei limiti | Consegna entro pochi secondi; lo sweep ricrea i segnali del percorso della password; il riepilogo è esente dai limiti | La finestra prima della consegna. Chi scrive nel database del rilevamento è considerato fidato: con un contatore alterato un avviso nuovo, anche Critical, è solo parte del riepilogo |
| T-10 | Un webhook contraffatto | Firme, una finestra di timestamp, memoria degli id | Furto del segreto (T-6) |
| T-11 | Fingerprinting dei decoy | Stesse risposte, tempi e limiti degli account reali; il tuo formato di id; password conformi alla policy; righe `PasswordSet` sotto la chiave del tuo attore di sistema; creazione distribuita nel tempo | Gli indizi residui qui sotto |
| T-12 | Un amministratore del tenant che enumera i decoy | Esclusione dai tuoi elenchi, una risposta di collisione invariata più un avviso, nessun rifiuto a livello di dominio, avvisi di inganno non instradati ai tenant | Un amministratore con un dump è T-1 |
| T-13 | Un honeypot usato per bloccare un indirizzo condiviso | Una sola acquisizione di budget per origine e finestra, solo con `TrustedClientAddress` | La stessa esposizione dei login falliti |
| T-14 | L'esercitazione contro la produzione | Il blocco, un rifiuto in fase di mapping, un token legato alla richiesta con memoria dei replay | Un host di produzione configurato come `Development` e a cui è data la chiave dell'esercitazione |
| T-15 | Una chiave salvata nel database sottoposto a dump | Chiavi solo dal tuo secret store | Errore dell'operatore |
| T-16 | Una flotta mista con un nodo che non conosce i decoy | `Crackable` e `TenantDomain` rifiutati finché non c'è `AllNodesConfirmed`; il controllo di avvio sui nodi che conoscono i decoy | Un nodo che non conosce i decoy può ancora concedere una sessione per un decoy violato se confermi a torto |

### Debolezze residue

Sono note e accettate. Pianifica tenendone conto:

- **Cancellazione dell'intera tabella o rollback del registro.** Cancellare ogni
  riga di `security_decoy_registry`, o ripristinare una vecchia copia, seguito da
  un riavvio di ogni nodo, rende i decoy sconosciuti e non può essere rilevato
  senza un riferimento fuori dal database. L'export dell'escrow è quel
  riferimento: confronta il registro con il tuo ultimo export dopo qualsiasi
  incidente al database. Il [recupero dopo un ripristino](/tasselli-dotnet/0.41.0/en/recovery-after-restore) non lo fa
  per te. Prima che ogni nodo si riavvii, un rollback è anche
  invisibile ai nodi che già hanno lo snapshot.
- **Una riga di secondo fattore in una flotta mista.** Un codice valido di secondo
  fattore di un decoy scrive `Authentication.Verified` invece di un rifiuto e può
  far avanzare l'ultimo step accettato. Richiede una continuation per un decoy,
  che una flotta che conosce i decoy non crea mai, quindi è raggiungibile solo in una flotta
  mista.
- **Conteggi che restano in un dump.** I tag di slot distribuiscono i segnali
  di un soggetto solo dentro un bucket: il numero di righe di un tag non ripete
  più i login falliti del soggetto, ma il bucket orario resta in chiaro. Le
  regole di Tasselli sono regole decoy, honeypot e di riepilogo, quindi, a meno
  che il tuo prodotto non scriva segnali propri, il numero di righe di segnale
  in un bucket è il numero di tentativi sui decoy in quell'ora più le eventuali
  righe honeypot e di riepilogo. In un'ora senza quelle righe, gli account i cui
  login falliti sommano a quel numero includono il decoy, e quando esiste un
  solo insieme del genere lo indica. Anche il numero di tag distinti in un
  bucket è in chiaro, un soggetto con un solo segnale in un bucket ha un tag con
  una riga, e le righe salvate prima dei tag di slot tengono un tag del soggetto per
  soggetto e bucket, e un tag di placement legato a placement e bucket, finché
  `SignalRetention` non le elimina. Il marker di deduplicazione di
  un alert conserva il numero di occorrenze di un decoy e di un'origine in
  quell'ora, che ripete i login falliti di quel decoy da una sola origine: è un
  limite noto. Chi ha un dump delle tabelle del
  rilevamento e un dump del database di identità può abbinare questi conteggi ai
  login falliti per chiave dell'account nella stessa ora, e un conteggio unico in
  quell'ora indica l'account decoy. Se le tabelle del rilevamento stanno nel
  database di identità (il caso del warning all'avvio), basta un solo dump.
  Tieni le tabelle del rilevamento in un database separato con credenziali
  proprie.
- **Tempi dei decoy sul percorso delle credenziali API.** Una credenziale
  piantata viene rifiutata dopo lo stesso hashing e gli stessi confronti di una
  sconosciuta o sbagliata, ma la sua richiesta segnala anche il tentativo e
  mette in coda un segnale. Misurato su loopback con una sola connessione
  keep-alive e circa 10.000 richieste per braccio, il rifiuto di una credenziale
  piantata ha richiesto in mediana tra 0,5 e 0,9 microsecondi in più (su circa
  51-61 microsecondi per richiesta), una differenza che un test statistico rileva
  con quel numero di campioni. Il jitter di rete di solito è molto più grande,
  ma chi può inviare molte richieste da vicino all'host potrebbe distinguere una
  credenziale piantata. Ogni richiesta che la misura presenta il segreto
  piantato e solleva `decoy.credential.presented`.
- **Le differenze di tempo sulla password seguono l'account.** Una password
  decoy sbagliata o corretta, a cui si risponde come a una sbagliata, esegue le stesse istruzioni di una
  password sbagliata per un account reale: tre blocchi e aggiornamenti dei
  limiti di tentativi, la lettura dell'account e della password, una verifica
  Argon2id contro l'hash memorizzato e una riga
  `Authentication.PasswordRejected`. In più c'è solo una scrittura in una coda
  in memoria. Le piccole differenze tra due account specifici, decine di
  microsecondi su un login di circa 5 millisecondi (SQLite, loopback, una sola
  connessione keep-alive), hanno seguito l'account quando i ruoli di decoy e di
  account reale sono stati scambiati, e sono comparse anche tra due account
  normali. Non sono un indizio di decoy: gli id utente e i login dei decoy usano
  il tuo formato, quindi le loro righe sono memorizzate come quelle di qualsiasi
  account reale.
- **Ordinamento `xmin` su un database PostgreSQL condiviso.** PostgreSQL marca
  ogni riga con il proprio id di transazione, che ordina le righe tra le tabelle
  anche se Tasselli non salva alcun orario esatto. Chi ha un accesso attivo o
  una copia a livello di file di un database condiviso può abbinare un segnale a
  un login fallito tramite quell'ordine. Un database separato lo elimina.
- **La colonna `Sink`.** È salvata in chiaro, quindi instradare per gravità dice
  a chi legge la gravità di una consegna.
- **L'impersonificazione di un decoy costa due letture in più.** L'impersonificazione
  dello staff di un bersaglio decoy legge il principal due volte in più rispetto
  a un bersaglio reale rifiutato. Solo lo staff vi arriva, e la differenza è
  accettata.
- **Limiti morbidi e contatori per nodo.** I limiti degli avvisi, la soglia degli
  honeypot e il limite del digest delle email sono per nodo.
- **Una sessione decoy riprodotta** solleva `decoy.session.probe` (High) invece di
  `decoy.session.refused`, quindi riporta una gravità inferiore al dovuto.
- **Il router.** Un router che fa I/O o blocca ferma la transazione di flush e
  ritarda ogni avviso. Tasselli non può controllarlo.
- **Un avvio di sessione con prova valida.** Il decoy conserva una riga
  `SessionCreated` e una riga `SessionRevoked` a pochi millisecondi di distanza,
  e la risposta con prova valida differisce da un percorso che non raggiunge mai
  il controllo di avvio. Entrambi sono indizi di ultima istanza, accettati
  perché l'alternativa è una sessione per chi ha rubato i dati.
- **La finestra del crash.** I segnali non ancora scritti si perdono in caso di
  crash; solo il percorso della password viene recuperato.

### Indizi residui

Chi ha un dump e lo studia con attenzione può ancora distinguere un decoy in
questi casi:

- Un decoy non fa mai login: ha una riga `PasswordSet` e mai una riga
  `SessionCreated`. I veri account creati dallo staff e mai attivati appaiono
  uguali. I prodotti senza tali account non dovrebbero usare account decoy, oppure
  devono accettare l'indizio.
- I decoy sono creati da un job. `ProvisionSpread` mescola i tempi con la
  normale creazione di account solo dove gli account vengono creati con
  regolarità.
- La chiave dell'attore della riga `PasswordSet`, quando il tuo prodotto non ha
  account creati dal sistema.
- Su `OperatorDomains`, il dominio di login, dentro un tenant aziendale.
- Il nome e il proprietario della riga di una credenziale piantata, se il tuo
  [writer degli account](/tasselli-dotnet/0.41.0/en/intrusion-detection#provision-decoys-and-plant-credentials) non
  li sostituisce.
- Tasselli non offre attività simulata. Falsi login scriverebbero righe
  fuorvianti in una traccia di audit validata.

Un decoy non sostituisce mai i tuoi controlli. È una trappola, e una trappola è
utile solo se qualcuno legge l'avviso.

## Errori e metriche

Errori del rilevamento:

| Codice | Causa |
| --- | --- |
| `Detection.KeyMissing` | Una chiave di rilevamento, dei decoy o ritirata manca o è più corta di 32 byte |
| `Detection.DomainRefused` | Un placement `TenantDomain` si è risolto in un dominio di posta pubblico |
| `Detection.InvalidPlacement` | Una chiave di placement fuori da `[a-z0-9._-]{1,128}` |
| `Detection.PlacementFull` | Il placement contiene già `MaxPerPlacement` decoy |
| `Detection.RegistryConflict` | Uno shard del registro continuava a cambiare sotto scrittori concorrenti, oppure un rekey è partito troppo presto o ha trovato uno shard sotto un'altra chiave |
| `Detection.ExclusionTooLarge` | La lista di esclusione globale supera `MaxGlobalExclusion` |
| `Detection.CrackableUnavailable` | Troppo pochi candidati violabili superano la tua policy delle password |
| `Detection.NodesNotConfirmed` | `Crackable` o `TenantDomain` senza `AllNodesConfirmed` |
| `Detection.PaddingRequired` | Il login con link per email o il reset della password girano con una durata minima pari a zero |
| `Detection.DrillRefused` | L'esercitazione è disabilitata o l'ambiente non è ammesso |
| `Detection.DrillFailed` | Un'esecuzione dell'esercitazione non ha visto consegnato ogni avviso atteso |
| `Detection.DecoyCheckUnavailable` | L'eraser dei segnali non ha potuto confermare se il soggetto è un decoy; nulla è stato cancellato |

Il meter `Tasselli.Detection` pubblica:

| Strumento | Significato |
| --- | --- |
| `tasselli.detection.signals` | Segnali presi dalla coda per la scrittura, per gravità e classe di regola |
| `tasselli.detection.signals_dropped` | Segnali rifiutati perché la coda era piena o perché non validi |
| `tasselli.detection.alerts_suppressed` | Avvisi soppressi da un limite, per classe di limite |
| `tasselli.detection.deliveries` | Tentativi di consegna, per sink ed esito |
| `tasselli.detection.delivery_lag` | Secondi dalla creazione di un avviso alla sua consegna (istogramma) |
| `tasselli.detection.honeypot_hits` | Richieste a percorsi honeypot |
| `tasselli.detection.registry_reloads` | Ricaricamenti degli shard del registro, per esito (`reloaded`, `failed`) |
| `tasselli.detection.sweep_recovered` | Tentativi sui decoy recuperati dallo sweep |
| `tasselli.detection.retire_revocation_unsupported` | Ritiri il cui store non può revocare gli intent per soggetto |

Il meter `Tasselli.Authentication` aggiunge
`tasselli.authentication.attempt_observer_failures` (observer e ricerche
nel catalogo che hanno lanciato un'eccezione),
`tasselli.authentication.decoy_revoke_failures` (sessioni decoy che il
controllo di avvio non ha potuto revocare; il login è stato
rifiutato comunque) e `tasselli.authentication.undecodable_totp_secrets`
(verifiche TOTP rifiutate perché il segreto salvato non è Base32 valido). La conferma delle azioni aggiunge `tasselli.action.challenges`,
`tasselli.action.verifications` e `tasselli.action.consumptions`, ciascuno con il tag
dell'azione e, rispettivamente, del motivo, dell'esito e dello stato (vedi
[conferma un'azione sensibile](/tasselli-dotnet/0.41.0/en/action-confirmation#signals-and-metrics)). L'accesso
condizionale aggiunge i contatori `tasselli.access.*` (vedi
[segnali e metriche](/tasselli-dotnet/0.41.0/en/conditional-access#signals-and-metrics)). Le chiavi del
dispositivo aggiungono `tasselli.device_key.enrollments` e
`tasselli.device_key.verifications` (vedi
[contatori delle chiavi del dispositivo](/tasselli-dotnet/0.41.0/en/observability#device-key-counters)).

Le metriche non portano mai un'origine, un login, un soggetto o una regola
decoy: il tag della regola è `deception` per ogni regola `decoy.*`, quindi un
backend di metriche non è un oracolo per i decoy. Genera un avviso su un
`registry_reloads` diverso da zero con esito `failed`, su un `decoy_revoke_failures`
diverso da zero, su un `delivery_lag` in crescita, sulle consegne con esito
fallito e su `signals_dropped`.

Prossimo passo: [dimostra tutto con l'esercitazione](/tasselli-dotnet/0.41.0/en/security-drill), poi
[l'audit trail](/tasselli-dotnet/0.41.0/en/audit-trail) e [l'access context](/tasselli-dotnet/0.41.0/en/access-context).
