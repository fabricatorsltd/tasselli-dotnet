# Registrare da dove arrivano gli accessi

Usa l'access context per conservare i dati del client degli eventi di
autenticazione: indirizzo IP, user agent, etichette del client e una posizione
dichiarata dal client. Puoi mostrarli in una pagina "attività recente",
passarli allo staff che indaga su un account o usarli per i tuoi avvisi. È una
funzione di sicurezza del modulo di autenticazione. Non richiede l'[audit
trail](/tasselli-dotnet/0.34.0/en/audit-trail), e l'audit trail non richiede l'access context.
Disponibile dalla **0.27.0**.

I dati sono descrittivi. Tasselli non li usa mai per consentire, negare o
alzare il livello di garanzia di una richiesta, e non sono una prova di identità
né di garanzia. La [policy di accesso condizionale](/tasselli-dotnet/0.34.0/en/conditional-access) (0.34.0)
legge l'indirizzo attendibile in tempo reale della richiesta, mai queste righe.

## Registrare l'access context

Referenzia `Tasselli.Authentication.EntityFrameworkCore`, applica il mapping
e genera la migrazione con il tuo tooling EF. Tasselli non ne fornisce
nessuna, e la migrazione aggiunge una sola tabella,
`authentication_access_context`:

```csharp
modelBuilder.ApplyConfiguration(new AuthenticationAccessContextConfiguration("security"));
```

Registra le opzioni e lo store accanto alle altre registrazioni di
autenticazione, e aggiungi il middleware alla pipeline delle richieste:

```csharp
builder.Services.AddTasselliAccessContext(options =>
{
    options.CaptureIpAddress = true;
    options.CaptureUserAgent = true;
    options.Retention = TimeSpan.FromDays(90);
});
builder.Services.AddTasselliAccessContextStore<AppDbContext>();

app.UseTasselliAccessContext();
```

- `AddTasselliAccessContext` registra l'accessor della richiesta
  (`IAccessContextAccessor`) e valida `AccessContextOptions` all'avvio.
- `AddTasselliAccessContextStore<TContext>` registra `IAccessContextStore` e
  `IAccessHistory` sulle tabelle di autenticazione forte. Fallisce all'avvio
  se manca `AddTasselliAccessContext`.
- `UseTasselliAccessContext` lancia un'eccezione all'avvio se manca
  `AddTasselliAccessContext`. Mettilo dopo il middleware che risolve
  l'indirizzo del client (`UseBffClientIp` o il middleware degli header
  inoltrati): legge la stessa risoluzione attendibile, `GetClientIp`, e mai gli
  header inoltrati grezzi.
- Lo store di autenticazione forte scrive una riga
  `authentication_access_context` accanto a ogni riga `authentication_audit`,
  nella stessa transazione, quando il contesto mappa la tabella e almeno un
  campo è stato catturato. Senza il mapping gli eventi vengono comunque scritti
  e nessun dato del client viene salvato.
- Fuori da una richiesta avviata da `UseTasselliAccessContext`, per esempio
  nel lavoro in background, l'accessor è vuoto e non viene scritta nessuna
  riga. Il middleware svuota l'accessor a fine richiesta, quindi il lavoro che
  avvii da una richiesta e non attendi non vede mai l'indirizzo di quella
  richiesta.

## Scegliere cosa catturare

Ogni cattura è disattivata per impostazione predefinita.

| Opzione | Predefinito | Cattura |
| --- | --- | --- |
| `CaptureIpAddress` | `false` | L'IP attendibile del client da `GetClientIp` |
| `CaptureUserAgent` | `false` | L'header `User-Agent`, tagliato a 512 caratteri |
| `CaptureClientLabels` | `false` | Nome del dispositivo e versione del client dichiarati al login |
| `CaptureLocation` | `false` | La posizione dichiarata dal client, solo con consenso (vedi sotto) |
| `IpPrecision` | `Full` | `Full` oppure `Truncated` (IPv4 `/24`, IPv6 `/48`) |
| `LocationPrecision` | `Rounded` | `Rounded` oppure `Exact` |
| `LocationDecimalPlaces` | `2` | Cifre decimali di `Rounded`, da 0 a 6 |
| `Retention` | 180 giorni | Per quanto tempo si conserva una riga, da 1 a 3650 giorni |

`Full` è il valore predefinito perché un'indagine richiede l'indirizzo
completo; i 180 giorni di conservazione limitano per quanto tempo resta.
Scegli `Truncated` quando la tua finalità non richiede la parte host. Una
combinazione non valida fa fallire l'avvio.

### Relazione con i flag di cattura della sessione

`SessionHttpOptions` ha flag propri: `CaptureUserAgent`, `CaptureIpAddress`,
`CaptureDeviceInformation` e `CaptureClientLocation`. Riempiono le
informazioni di login salvate con la sessione stessa. Le opzioni dell'access
context sono separate: attivare un gruppo non attiva l'altro.

| Cosa vuoi | Imposta |
| --- | --- |
| IP o user agent su ogni evento | `AccessContextOptions.CaptureIpAddress` o `CaptureUserAgent` |
| IP o user agent sulla sessione | `SessionHttpOptions.CaptureIpAddress` o `CaptureUserAgent` |
| Nome del dispositivo e versione del client su ogni evento, dalle route HTTP di login | `SessionHttpOptions.CaptureDeviceInformation` e `AccessContextOptions.CaptureClientLabels` |
| Posizione su ogni evento, dalle route HTTP di login | `SessionHttpOptions.CaptureClientLocation` e `AccessContextOptions.CaptureLocation` |

Il transport HTTP rifiuta le informazioni di login che portano etichette o una
posizione se il suo flag non è attivo, quindi servono entrambi i flag. Etichette
e posizione arrivano all'access context solo all'avvio di una sessione:
Tasselli le legge dalle informazioni di login validate di quella chiamata.
Un tentativo di password fallito, uno step-up o un refresh registrano
l'indirizzo IP e lo user agent, non etichette né posizione.

## Posizione e consenso

Una posizione è una coppia di coordinate, una precisione in metri e un istante
di rilevazione che il client dichiara con `ConsentReported = true`. Tasselli
la salva e basta:

- È dichiarata dal client e non verificata. Trattala come un indizio, mai come
  prova di dove si trovi qualcuno.
- Non viene mai ricavata da un indirizzo IP. Tasselli non ha nessuna
  geolocalizzazione da IP.
- Tasselli non la usa mai per una decisione di autorizzazione o di rischio.
- Una posizione senza `ConsentReported` viene rifiutata con
  `Authentication.InvalidLoginInformation`, così come coordinate fuori
  intervallo, una precisione sopra i 100 km e un istante di rilevazione più di
  5 minuti nel futuro o più vecchio di un giorno.
- `ClientReportedLocation.ConsentReference` (al massimo 128 caratteri) contiene
  l'id o la versione del tuo record di consenso, così puoi risalire al consenso
  in seguito. Tasselli non salva record di consenso: il testo, le versioni e
  la revoca del consenso sono del prodotto.

## Ridurre la precisione

Con `LocationPrecision.Rounded`, Tasselli arrotonda latitudine e longitudine
a `LocationDecimalPlaces` cifre prima di salvarle (2 cifre sono circa 1,1 km
all'equatore) e porta `AccuracyMeters` almeno all'errore di arrotondamento,
così la precisione salvata non dichiara mai più di quanto le coordinate
conservino. Imposta `LocationPrecision.Exact` solo con una finalità scritta nel
registro dei trattamenti.

## Conservazione e pulizia

Ogni riga scade dopo `Retention` dall'evento. La riga dell'evento in
`authentication_audit` resta; se ne vanno solo i dati del client. Niente
pulisce da solo: la pianificazione spetta all'host, per esempio da un job in
background.

```csharp
int deleted;
do
{
    deleted = await store.PruneAccessContextAsync(clock.GetUtcNow(), 500, cancellationToken);
} while (deleted > 0);
```

`PruneAccessContextAsync(now, batchSize, cancellationToken)` elimina fino a
`batchSize` righe scadute (da 1 a 1000) e restituisce il conteggio, quindi
chiamalo finché restituisce 0. Risolvi `IAccessContextStore` da uno scope. Una
riga scaduta è già nascosta dallo storico, che sia stata eliminata o no.

Il contesto protetto è cifrato con il protector di stato dell'autenticazione,
quindi la tabella non contiene nessun indirizzo leggibile. Ogni riga conserva
anche un commitment, un hash calcolato sul contesto e su un salt casuale che
vive solo dentro il payload cifrato. Permette alla [access
chain](/tasselli-dotnet/0.34.0/en/audit-trail) di restare verificabile dopo che la riga è sparita, e
una volta eliminata la riga il salt non c'è più, quindi l'hash non può essere
ricondotto per tentativi a un indirizzo.

## Cancellare su richiesta

Per cancellare prima della fine della conservazione, per esempio dopo una
richiesta di un interessato:

```csharp
int removed = await store.EraseAccessContextAsync(
    subject,
    actorKey: staffKey,
    clock.GetUtcNow(),
    cancellationToken
);
```

`EraseAccessContextAsync` elimina ogni riga di access context di quel soggetto
e scrive un evento `Authentication.AccessContextErased` nella stessa
transazione. L'evento di cancellazione non porta dati del client, quindi non
salva l'indirizzo di chi ha fatto la richiesta sotto il soggetto. Gli eventi
restano, e la chiamata restituisce il numero di righe eliminate. `actorKey` è
il membro dello staff che l'ha richiesta, oppure `null`.

## Cancellare un interessato

`EraseAccessContextAsync` copre una sola tabella. Per cancellare o oscurare
tutto ciò che Tasselli conserva su una persona, chiama `ISubjectEraser`: vedi
[cancellare un interessato](/tasselli-dotnet/0.34.0/en/subject-erasure), che tratta anche la
cancellazione reversibile dietro un gate.

## Cancellare righe lasciate con un id utente precedente alla 0.29

Il codice di migrazione del prodotto cancella con `ILegacySubjectEraser` le
righe che un soggetto registrato di nuovo ha lasciato con il suo vecchio id
utente testuale: vedi [cancellare righe lasciate con un id utente precedente
alla 0.29](/tasselli-dotnet/0.34.0/en/subject-erasure#erase-rows-left-under-a-pre-029-user-id).

## Leggere lo storico

`IAccessHistory.ListAsync` restituisce gli eventi di autenticazione di un
soggetto, dal più recente, con i dati del client ancora conservati:

```csharp
CursorPage<AccessHistoryItem> page = await history.ListAsync(
    subject,
    new AccessHistoryQuery(cursorRequest),
    cancellationToken
);
foreach (AccessHistoryItem item in page.Items)
{
    Console.WriteLine($"{item.OccurredAt:u} {item.EventCode} {item.Client?.IpAddress}");
}
```

- `cursorRequest` viene da `PaginationParser.Parse` con una policy a cursore,
  come in [paginazione](/tasselli-dotnet/0.34.0/en/pagination). Passa `page.NextCursor` come `After`
  per la pagina successiva. Una pagina contiene al massimo 100 elementi
  (`AccessHistoryQuery.MaximumLimit`); un limite maggiore lancia
  un'eccezione.
- `Client` è `null` quando non è stato catturato nulla, dopo la fine della
  conservazione e dopo una cancellazione.
- I dati del client appartengono alla persona al dispositivo. Quando qualcun
  altro ha agito sull'account (una sessione di impersonificazione, una revoca o
  un reset dello staff, un export fatto impersonificando), la riga di contesto
  è indicizzata e cifrata sotto quell'attore (`AccountKey` è la chiave
  dell'attore): non compare mai nello storico dell'account, la cancellazione
  dell'attore e la retention la rimuovono, e la cancellazione dell'account non
  la tocca. Nessuno storico la elenca, perché uno storico elenca gli eventi del
  proprio account. Una chiave dell'attore più lunga di 64 caratteri non entra
  nella colonna, e allora non si conservano dati del client.
- Lo storico elenca gli eventi il cui account è il soggetto. Un login fallito
  per un account sconosciuto non ha soggetto e non compare nello storico di
  nessuno.
- Chi può leggere uno storico lo decidi tu. Tasselli non controlla chi
  chiama: la pagina dell'account legge lo storico del soggetto connesso, e una
  pagina per lo staff richiede un [permesso](/tasselli-dotnet/0.34.0/en/authorization) che definisci tu.

## Reagire agli eventi

Registra `IAccessContextObserver` per eseguire le tue regole, come una mail per
un nuovo dispositivo o un nuovo paese:

```csharp
public sealed class NewDeviceAlert(KnownDevices devices) : IAccessContextObserver
{
    public async Task OnAccessAsync(AccessContextEvent accessEvent, CancellationToken cancellationToken)
    {
        if (accessEvent.EventCode == "Authentication.SessionCreated"
            && accessEvent.AccountKey is { } account
            && accessEvent.Client is { } client
            && await devices.IsNewAsync(account, client, cancellationToken))
        {
            await devices.NotifyAsync(account, cancellationToken);
        }
    }
}

builder.Services.AddSingleton<IAccessContextObserver, NewDeviceAlert>();
```

Lo store chiama ogni observer una volta per evento, dopo il commit della
transazione e nell'ordine di registrazione. Il meccanismo è best effort:
un'eccezione viene ignorata e contata su
`tasselli.access_context.observer_failures` (meter
`Tasselli.Authentication`), e un crash tra il commit e l'observer perde la
chiamata. La riga `authentication_audit` è la registrazione durevole.
L'observer vede ogni evento che lo store scrive, con `Client` a `null` quando
non è stato catturato nulla. Tasselli non fornisce regole di rischio.

L'observer è un feed, non un percorso di avviso. Una chiamata persa è persa
per sempre, quindi non costruirci sopra avvisi durevoli. Per avvisare su
account decoy, credenziali piantate e percorsi honeypot, registra
il [rilevamento delle intrusioni](/tasselli-dotnet/0.34.0/en/intrusion-detection): i suoi segnali sono messi in
coda, scritti entro circa un secondo, conservati sigillati e consegnati dalla
loro outbox durevole a un webhook o a una casella di posta. Un segnale ancora in
coda al momento di un crash va perso, salvo che lo sweep dei decoy recupera i
fallimenti di password. Se il tuo observer invia mail o notifiche, salta gli
account decoy con `IDecoyCatalog.IsDecoyAccountKey(accessEvent.AccountKey)`,
perché l'observer vede le righe `PasswordRejected` dei decoy identificate solo
dalla chiave dell'account.

## Base giuridica per conservare i dati

La base giuridica la scegli tu, come prodotto, e la dichiari
nell'informativa privacy. Tasselli fornisce i meccanismi: opzioni di cattura
disattivate per impostazione predefinita, riduzione della precisione, un limite
di conservazione e una chiamata di cancellazione.

Se un'installazione deve conservare i dati oltre una richiesta di
cancellazione, la base dipende dal motivo:

- L'art. 17, par. 3, lett. b) del GDPR copre solo un obbligo previsto dal diritto
  dell'Unione o di uno Stato membro. Si applica dove le GMP dell'UE (direttiva
  (UE) 2017/1572 e Allegato 11) richiedono l'audit trail. Non discende dal solo
  21 CFR Part 11 statunitense.
- Altrimenti la base abituale è l'art. 17, par. 3, lett. e), l'accertamento,
  l'esercizio o la difesa di un diritto in sede giudiziaria, oppure un
  legittimo interesse documentato.

Avanti: [l'audit trail delle operazioni](/tasselli-dotnet/0.34.0/en/audit-trail) e
l'[autenticazione forte](/tasselli-dotnet/0.34.0/en/strong-authentication).
