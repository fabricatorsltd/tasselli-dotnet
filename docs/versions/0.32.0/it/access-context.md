# Registrare da dove arrivano gli accessi

Usa l'access context per conservare i dati del client degli eventi di
autenticazione: indirizzo IP, user agent, etichette del client e una posizione
dichiarata dal client. Puoi mostrarli in una pagina "attività recente",
passarli allo staff che indaga su un account o usarli per i tuoi avvisi. È una
funzione di sicurezza del modulo di autenticazione. Non richiede l'[audit
trail](/tasselli-dotnet/0.32.0/en/audit-trail), e l'audit trail non richiede l'access context.
Disponibile dalla **0.27.0**.

I dati sono descrittivi. Tasselli non li usa mai per consentire, negare o
alzare il livello di garanzia di una richiesta, e non sono una prova di identità
né di garanzia.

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
chain](/tasselli-dotnet/0.32.0/en/audit-trail) di restare verificabile dopo che la riga è sparita, e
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
tutto ciò che Tasselli conserva su una persona, chiama `ISubjectEraser`. È una
chiamata di libreria: Tasselli non mappa alcuna route. Disponibile dalla
**0.29.0**.

Registralo con un partecipante per ogni pacchetto che usi. La fase di identità
è obbligatoria, perché scrive l'evento di cancellazione:

```csharp
builder.Services.AddTasselliSubjectErasure();
builder.Services.AddTasselliIdentityErasure<AppDbContext>();
builder.Services.AddTasselliMailErasure<AppDbContext>();              // Tasselli.Infrastructure
builder.Services.AddTasselliNotificationErasure();                    // Tasselli.Infrastructure, every router database
builder.Services.AddTasselliDetectionErasure<DetectionDbContext>();   // Tasselli.Detection.EntityFrameworkCore
builder.Services.AddTasselliLegacySessionErasure<AppDbContext>();     // legacy refresh sessions
builder.Services.AddTasselliSubjectErasureParticipant<UserErasure>(); // your own stores
```

`AddTasselliIdentityErasure` usa lo store di autenticazione forte che hai
registrato con `AddStrongAuthenticationStore` sullo stesso contesto, così
l'evento riceve le sue righe della catena di accesso e la sua partizione come
ogni altro evento. L'avvio fallisce senza di esso, e fallisce quando uno dei
tuoi partecipanti dichiara la fase riservata `Identity`.

### Prima di chiamarlo

Il tuo codice ha tre doveri che Tasselli non può verificare:

- **Autorizza chi chiama.** Richiedi un permesso dedicato alla cancellazione e
  uno step-up recente. In self-service prendi il soggetto dal principal
  autenticato, mai dal corpo della richiesta. Passa la chiave attore della
  persona presente; durante un'impersonificazione è il membro dello staff.
- **Rendi prima il soggetto sconosciuto.** Il tuo resolver e la tua sorgente
  di principal devono rispondere null per il soggetto prima della chiamata.
  `Blocked` non basta: a un soggetto bloccato vengono ancora inviati link email
  e vengono scritte righe di audit. Un login di un soggetto che risolvi ancora
  ricrea l'account; il report allora imposta `AccountRecreated`.
- **Prendi ogni campo della richiesta dai tuoi dati.** `Logins`,
  `MailAddresses`, `MailMarkerKeys`, `ActorKeys`, `LegacyTokenUserId` e
  `PreviewTexts` decidono cosa viene eliminato. Un valore sbagliato azzera i
  limiti di tentativi di un'altra persona o oscura la posta di un'altra
  persona. `LegacyTokenUserId` deve essere uguale all'id utente del soggetto;
  qualsiasi altro valore viene rifiutato con `Erasure.InvalidRequest`.

```csharp
SubjectErasureReport report = await eraser.EraseAsync(
    new SubjectErasureRequest(subject, actorKey)
    {
        ErasureId = request.ErasureId,                // reuse it to finish an incomplete run
        Logins = ["ada@example.com", "ada"],          // at most 16
        MailAddresses = ["ada@example.com"],          // exact spellings you mailed, at most 16
        MailMarkerKeys = ["welcome:" + userId],       // at most 64
        ActorKeys = ["staff-ada"],                    // keys the subject used as staff, at most 16
        PreviewTexts = ["Ada Lovelace"],              // names to replace in existing previews, at most 8
        LegacyTokenUserId = userId,                   // only when you map RefreshSessions
    },
    cancellationToken
);
```

Una richiesta non valida risponde `Refused` con `Erasure.InvalidRequest`
prima di leggere qualsiasi store. Lo stesso vale per un `ErasureId` che
identifica già un altro evento di audit.

### Cosa succede a ogni tabella

| Dati | Azione |
| --- | --- |
| Account, fattori, password, id delle credenziali passkey, continuazioni | Eliminati |
| Intenti di login OIDC e dei provider runtime che portano il soggetto in un contesto Reauthenticate (dalla 0.30.0) | Eliminati; `Failed` con `Erasure.StoreUnreachable` quando l'`IOidcLoginIntentStore` o l'`IExternalLoginIntentStore` registrato li tiene fuori dal contesto di identità |
| Sessioni e token del soggetto, e sessioni di impersonificazione che aveva su altri account | Eliminati |
| Challenge | Ogni payload decifrato e confrontato; quelli del soggetto eliminati |
| Intent monouso, consumati o no | Eliminati; `Failed` con `Erasure.StoreUnreachable` quando lo store di intent registrato li tiene fuori dal contesto di identità |
| Limiti di tentativi con chiave sul soggetto o su un login indicato | Eliminati per ogni finestra configurata ora; `Failed` con `Erasure.StoreUnreachable` quando l'action limiter registrato li tiene fuori dal contesto di identità |
| Limiti di tentativi con chiave su login o soggetto e rete (`*.pair`) | Conservati fino alla scadenza: la rete non è nota |
| Righe di access context del soggetto e delle sue chiavi attore | Eliminate, senza un secondo evento; `Failed` con `Erasure.StoreUnreachable` quando lo store di access context registrato è su un altro contesto |
| Segnali di detection del soggetto | Eliminati dopo aver tolto sorgente e dettaglio dalle consegne dei loro alert |
| Altri segnali che nominano una delle `ActorKeys` | Attore tolto |
| Posta non inviata (`Pending`, `Failed`, `Superseded`, `Cancelled`) | Eliminata |
| Posta inviata o forse inviata (`Accepted`, `UnknownOutcome`, `Pending` ritentata) | Conservata fino alla sua retention; destinatario sostituito con `erased@erased.invalid`, payload rimossi |
| Testi di errore di quelle righe e del log delle consegne | Sostituiti con `erased:<ErasureId>` |
| Anteprime di quelle righe | Anonimizzate: indirizzi e `PreviewTexts` sostituiti, scadenza invariata |
| Il soggetto in Cc, Ccn o Rispondi-a della posta in coda di altre persone | Tolto, nome visualizzato compreso; la posta viene comunque inviata. Le voci sono confrontate come testo (ignorando maiuscole, spazi interni, virgolette, commenti, parentesi angolari e punti finali), quindi sparisce anche una grafia che i parser di posta leggono in modo diverso; una voce che nessun parser legge ma che contiene ancora la parte locale del soggetto resta ed è contata `Unreadable`. Viene tolta anche una voce il cui nome visualizzato contiene l'indirizzo del soggetto (`"ada@example.com" <bob@example.com>`), quindi quel destinatario perde la copia |
| Notifiche indirizzate al soggetto, con tutto ciò che ne dipende, in ogni database elencato dal router (dalla 0.32.0) | Eliminate |
| Notifiche scritte dal soggetto, che lo menzionano o che lo nominano come staff nella chiave sorgente | Conservate; autore, menzione e riferimento nella chiave sorgente rimossi, `MailAddresses` e `PreviewTexts` sostituiti in titoli e testi, parametri svuotati, link conservato; snapshot dell'indirizzo delle consegne uguali a `MailAddresses` rimossi |
| Letture, watermark, preferenze, impostazioni del digest, digest, righe dei destinatari e target di disiscrizione delle notifiche del soggetto | Eliminati |
| `RefreshSessions` e `UserSessionCounters` legacy | Eliminati per `LegacyTokenUserId` |
| `authentication_audit`, catena di accesso | Conservati; viene aggiunto un evento `Authentication.SubjectErased` |
| Voci dell'audit trail (registro delle modifiche) | Conservate fino al ritiro della loro chain; le chiavi attore restano calcolabili dall'id utente (vedi [l'audit trail](/tasselli-dotnet/0.32.0/en/audit-trail#erasure-and-the-audit-trail)) |

Il token `erased:<ErasureId>` rimanda all'evento di cancellazione, il cui `Id`
è l'`ErasureId`. Chi può leggere `authentication_audit` e conosce l'id utente
può collegarlo al soggetto, quindi è una pseudonimizzazione, non
un'anonimizzazione.

L'evento contiene la chiave del soggetto solo quando righe di audit precedenti
la contengono già, e la chiave attore; nessun indirizzo, login o conteggio. Per
una cancellazione in self-service di un soggetto senza righe di audit, passa
una chiave attore fissa come `self-service`.

### Ordine, ripetizioni e report

La posta viene eseguita per prima, così la posta in attesa non parte mentre
girano le fasi più lente; poi le notifiche (una voce del report per database,
vedi [Cancellazione](/tasselli-dotnet/0.32.0/en/notifications#erasure)), detection, sessioni legacy e
i tuoi partecipanti; poi la fase di identità elimina le sue righe e scrive
l'evento in una sola transazione; infine notifiche e posta vengono eseguite di
nuovo per ciò che è stato scritto o accodato nel frattempo. Ogni fase viene eseguita anche se una precedente è
fallita, e ogni fase è idempotente.

Il report contiene conteggi per partecipante e store, mai chiavi, indirizzi o
testi. `Status` è `Completed`, `Incomplete` o `Refused`. Esegui di nuovo una
cancellazione `Incomplete` con lo stesso `ErasureId`: completa il resto e non
scrive un secondo evento (`EventWritten` è false). Un nuovo `ErasureId` è una
nuova cancellazione con il suo evento. Un'esecuzione è `Incomplete` quando uno
store è fallito, quando c'era posta in volo (`Pending`) o quando delle righe
non si decifrano (`Unreadable`). Una riga di posta la cui anteprima non si
decifra conserva il destinatario, così una ripetizione ritrova l'anteprima; i
suoi payload vengono rimossi, il testo di errore sostituito e non viene più
inviata. La riga viene comunque eliminata `CompletedRetention` dopo il suo
completamento, mentre l'anteprima vive fino alla propria scadenza; dopo
l'eliminazione nessuna esecuzione ritrova quell'anteprima. Quando
un'esecuzione riporta `mail_previews` con `Unreadable`, elimina a mano quelle
anteprime: nessuna chiave configurata le legge.

La fase di identità cancella intent, limiti di tentativi e righe di access
context nel contesto che passi ad `AddTasselliIdentityErasure`. Quando lo store
di intent, l'action limiter o lo store di access context che hai registrato
tiene le sue righe altrove (un altro contesto, o uno store tuo), la fase di
identità non può raggiungerle: la voce di quello store è `Failed` con
`Erasure.StoreUnreachable` e l'esecuzione resta `Incomplete`. Mappa quelle
tabelle nel contesto della cancellazione di identità, oppure registra gli store
su di esso. Il controllo accetta solo gli store EF di Tasselli su quel
contesto: anche un decoratore che registri attorno a uno di essi risulta non
raggiungibile, e ogni esecuzione resta `Incomplete`. È un limite noto della
0.29; registra lo store di Tasselli senza decoratore quando ti servono
esecuzioni `Completed`.

Ogni challenge che non si decifra (una chiave ruotata o persa) viene contato
`Unreadable` a ogni esecuzione: finché non arriva un pruner dei challenge, una
riga così lascia ogni cancellazione `Incomplete`. Elimina i challenge non
decifrabili dopo averli controllati.

I segnali ancora in coda in memoria su qualsiasi nodo vengono scritti dopo la
fase di detection. Lo store di detection riporta `RerunAfter`: esegui di nuovo
la cancellazione con lo stesso `ErasureId` dopo quel ritardo più il massimo
scarto di orologio tra i tuoi nodi.

### I tuoi partecipanti

Implementa `ISubjectErasureParticipant` per ogni store che possiedi (la tua
tabella utenti, la tua posta, limiti di tentativi del prodotto, tutto ciò che
ha come chiave il tuo id utente):

- dichiara in `Stores` gli store che riporti; il report contiene una voce per
  ogni store dichiarato a ogni esecuzione;
- sii idempotente per `ErasureId` e non lanciare eccezioni per "niente
  trovato";
- lancia un'eccezione in caso di errore: l'esecuzione registra `Failed` e
  prosegue, e non copia mai il messaggio dell'eccezione;
- non scrivere mai righe in `authentication_audit`;
- elimina con `ExecuteDelete` e registra una tua bozza di audit senza i valori
  personali, oppure marca quei campi `Protected`: una cancellazione tracciata
  tramite un contesto con l'interceptor di audit copia i valori della riga
  nell'audit trail;
- se il tuo resolver di partizione ricava un tenant dalla chiave del soggetto
  tramite i tuoi dati, conserva quella corrispondenza finché `EraseAsync` non
  restituisce `Completed`, così l'evento finisce nella catena del tenant del
  soggetto;
- con un database per tenant, registra un partecipante di posta e uno di
  prodotto per ogni contesto di tenant, oppure uno che scorre i tuoi tenant;
- oscura le colonne shadow che hai aggiunto all'outbox o al log delle
  consegne.

Il [partecipante di scrittura della password](/tasselli-dotnet/0.32.0/en/passwords) non viene
chiamato: eliminare la password non è una scrittura della password. Chiudi i
token API personali anche nel tuo partecipante alla cancellazione.

### Decoy

Un decoy non viene mai cancellato. La cancellazione cerca il soggetto nel
catalogo dei decoy dopo averlo ricaricato su questo nodo; quando il catalogo
non può confermare la risposta, l'esecuzione termina `Incomplete` con un solo
store `tasselli.decoys` `Failed` e nulla toccato. Per un decoy l'esecuzione
risponde esattamente come per un soggetto senza nulla da cancellare, non
modifica alcuna riga, non chiama mai i tuoi partecipanti, scrive l'evento di
cancellazione e accoda un segnale `decoy.erasure.attempt` il cui dettaglio è
l'`ErasureId`. La fase di detection fa per un decoy la stessa ricerca aggiornata
nel catalogo che fa per un soggetto reale. Quando il catalogo non può
controllare un login o un indirizzo richiesto, l'esecuzione termina allo stesso
modo, senza toccare nulla.

### Cosa resta

| Residuo | Limite |
| --- | --- |
| Righe pair dei limiti di tentativi | La tua finestra pair più lunga, al massimo 366 giorni; indicala nel registro dei trattamenti |
| Limiti di tentativi sotto una finestra cambiata o una chiave di partizione ruotata | La loro scadenza |
| Grafie di destinatario, chiavi marker o testi che non hai indicato | Il tuo partecipante |
| Dati personali in modelli, oggetti, contesti o chiavi della posta di altre persone | Fino all'invio o alla pulizia |
| Anteprime di posta altrui che citano il soggetto, nomi che non hai passato | Retention delle anteprime, al massimo 365 giorni |
| Anteprime della posta del soggetto la cui riga di outbox è già stata eliminata, compresa una riga trattenuta per un'anteprima non decifrabile | Retention delle anteprime, al massimo 365 giorni; le nuove anteprime mascherano per impostazione predefinita gli indirizzi dell'elemento |
| Segnali sotto una chiave di detection ruotata | Contati come `Unreadable`; eliminali come indica la guida di detection |
| Un'asserzione BFF emessa prima della fase di identità | `AccessLifetime`, al massimo 15 minuti |
| Challenge | Nessuna pulizia automatica per ora: ogni cancellazione decifra l'intera tabella |

Tieni disattivato il logging dei dati sensibili di EF in produzione: la
cancellazione passa indirizzi e login come parametri delle query.

## Pianificare una cancellazione reversibile

Un prodotto che mette in coda le cancellazioni (una richiesta con un periodo di
grazia, annullabile finché non viene presa in carico) registra un gate, così
che la cancellazione si rifiuti di distruggere alcunché finché il prodotto non
ha confermato la presa in carico che chiude il recupero:

```csharp
builder.Services.AddTasselliSubjectErasureGate<DeletionRequestGate>();
```

La riga della richiesta, i suoi stati, il periodo di grazia, lo scheduler, chi
può annullare e l'istantanea degli indirizzi restano nel tuo prodotto. Prendi
in carico con un solo aggiornamento condizionale `Pending -> Erasing` che salva
un nuovo `ErasureId` ed esegue il commit; annulla con lo stesso tipo di
aggiornamento `Pending -> Cancelled`, così ne vince esattamente uno. Quando
confermi la presa in carico, rendi anche il soggetto sconosciuto al tuo
resolver.

`ISubjectErasureGate.FindClaimAsync` legge dati confermati con una sua lettura
breve e restituisce la presa in carico, oppure null. La cancellazione conferma
solo una presa in carico la cui autorità, id utente ed `ErasureId` sono uguali
a quelli della richiesta e il cui stato è `Erasing` o `Erased`. Qualsiasi altra
risposta, compresa un'eccezione o una chiamata che supera
`SubjectErasureOptions.GateTimeout` (10 secondi predefiniti), risponde
`Refused` con `Erasure.NotConfirmed` prima di qualsiasi scrittura. Il gate
viene chiamato a ogni esecuzione, ripetizioni comprese; `Erased` lascia
procedere la ripetizione per la detection. Il gate protegge solo gli host che
lo registrano.

## Cancellare righe lasciate con un id utente precedente alla 0.29

Un soggetto registrato di nuovo con un Guid può aver lasciato righe con il suo
vecchio id utente testuale ([aggiornamento dalla
0.28](/tasselli-dotnet/0.32.0/en/strong-authentication#upgrade-from-028) indica quali utenti
ricevono una chiave nuova). Il codice di migrazione del prodotto le cancella
con `ILegacySubjectEraser`, registrato da
`AddTasselliLegacySubjectErasure<TContext>()`. L'avvio fallisce senza il tuo
`ILegacySubjectErasureAuthorizer`, che conferma esattamente autorità, testo
legacy, id utente sostitutivo, partizione del tenant ed `ErasureId` dal tuo
record di nuova registrazione confermato. Il testo legacy viene usato
esattamente come salvato: mai ripulito dagli spazi, convertito di maiuscole o
analizzato, e un testo Guid canonico risponde `Erasure.NotLegacy`. Una riga di
account con la vecchia chiave deve nominare esattamente quel testo, e la catena
di accesso e il tuo resolver di partizione devono concordare con il tenant che
indichi; altrimenti la chiamata viene rifiutata senza scrivere nulla. Vengono
toccate solo le righe che risultano appartenere alla vecchia chiave o alla
coppia esatta; nulla con la chiave di un id utente attuale.

`MailAddresses` e `Logins` vengono applicati così come sono, e un soggetto
registrato di nuovo spesso conserva indirizzo e login. Indica solo indirizzi e
login che il soggetto attuale non usa più: altrimenti la cancellazione legacy
elimina la sua posta in attesa, oscura la sua posta inviata e azzera i suoi
limiti di tentativi sul login.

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
  come in [paginazione](/tasselli-dotnet/0.32.0/en/pagination). Passa `page.NextCursor` come `After`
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
  pagina per lo staff richiede un [permesso](/tasselli-dotnet/0.32.0/en/authorization) che definisci tu.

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
il [rilevamento delle intrusioni](/tasselli-dotnet/0.32.0/en/intrusion-detection): i suoi segnali sono messi in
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

Avanti: [l'audit trail delle operazioni](/tasselli-dotnet/0.32.0/en/audit-trail) e
l'[autenticazione forte](/tasselli-dotnet/0.32.0/en/strong-authentication).
