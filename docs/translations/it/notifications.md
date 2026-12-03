# Contratti delle notifiche

Prevista per la **0.32.0**. Questa pagina elenca i contratti di
`Tasselli.Application.Notifications`: le porte che il prodotto implementa, il
registro dei tipi, la grammatica delle chiavi, le opzioni e i codici di errore,
e lo store di `Tasselli.Infrastructure.Notifications`: le tabelle, il writer,
le letture dell'inbox e la memorizzazione delle preferenze, le route HTTP,
l'hub realtime e il dispatcher che consegna le notifiche, mail di digest
compresa, e la route di disiscrizione con un clic. La pagina diventa la guida
completa prima del rilascio.

Gli esistenti `IRealtimePublisher`, `NotificationAudience` e `RealtimeNotice`
sono tipi di instradamento realtime e non cambiano; i nuovi tipi si chiamano
`Inbox...` e `Notification...`.

## Registrare tipi e concessioni

Ogni tipo che il prodotto pubblica viene registrato all'avvio, con le chiavi
del catalogo di traduzioni del titolo e del testo, e concesso alle app
publisher che possono pubblicarlo:

```csharp
services.AddTasselliNotificationTypes(types => types
    .Add("helpdesk.ticket.assigned", t => t
        .Catalog(appId: "helpdesk", titleKey: "notify.ticket.assigned.title", textKey: "notify.ticket.assigned.text")
        .Category("tickets")
        .Defaults(inApp: InboxSetting.On, mail: InboxSetting.Daily)
        .Allow(InboxChannel.InApp, InboxChannel.Mail)
        .Sample(JsonSerializer.SerializeToElement(new { name = "Ada" })))
    .Grant("helpdesk", "helpdesk."));
```

- `AddTasselliNotificationTypes` si trova in `Tasselli.Infrastructure`. Ogni
  chiamata lancia subito `ArgumentException` per una chiave, una concessione,
  una chiave di catalogo, una categoria, un valore predefinito o un esempio non
  validi. L'host può chiamarla più volte; all'avvio costruisce un solo
  `NotificationTypeRegistry` da tutte le chiamate e si ferma se una chiave è
  registrata due volte o se un tipo non è coperto da alcuna concessione.
- `Allow` per impostazione predefinita abilita solo l'in-app. Senza
  `Defaults`, un canale abilitato parte da On (in-app) o Immediate (mail) e un
  canale che il tipo non abilita è sempre Off. L'in-app accetta On e Off; la
  mail accetta Immediate, Daily, Weekly e Off.
- `Mandatory()` blocca i canali abilitati: in-app On, mail Immediate, mai in
  un digest. Un valore predefinito diverso viene rifiutato.
- `Sample` fornisce i parametri che il controllo dei pattern all'avvio
  formatta; i loro nomi sono i parametri dichiarati.

## Chiavi e scope

| Elemento | Regola |
| --- | --- |
| Chiave del tipo | Da 3 a 160 caratteri, almeno due segmenti minuscoli separati da `.`; ogni segmento inizia con una lettera o una cifra, poi lettere, cifre, `_` o `-`. `digest` quindi non è mai una chiave di tipo |
| Tipi riservati | `tasselli.` è il prefisso di Tasselli; `Add` e `Grant` lo rifiutano |
| Prefisso della concessione | Uno o più segmenti di tipo, ciascuno seguito da `.` (`helpdesk.`, `helpdesk.tickets.`); una concessione copre le chiavi che iniziano con esso |
| App publisher | La grammatica degli identificatori dei template mail: `[a-z0-9][a-z0-9._-]{0,127}` |
| Scope | Da 1 a 200 lettere ASCII, cifre, `.`, `_`, `:`, `/` o `-`, opaco per Tasselli |
| Scope riservati | `tasselli:` con qualsiasi combinazione di maiuscole e minuscole; `tasselli:account` contiene le notifiche di sicurezza di Tasselli |
| Chiavi di origine e di gruppo | Da 1 a 200 caratteri, non vuote, senza caratteri di controllo o di formato né surrogati spaiati |
| Parametri | Un oggetto di al massimo 20 valori stringa o interi sicuri in 2048 byte UTF-8; i nomi seguono `[A-Za-z_][A-Za-z0-9_]{0,63}`. I byte sono quelli del testo JSON così come arriva, spazi ed escape inclusi, e lo store conserva quel testo |

`NotificationKeys` espone ogni regola e i limiti come costanti.

## Porte

Il prodotto implementa tre porte. Tasselli non mette in cache nessuna delle
loro risposte.

| Porta | Risponde con |
| --- | --- |
| `IInboxAccess` | Il lettore di uno scope (soggetto, gruppi con `JoinedAt`, locale), l'espansione dei gruppi, quali soggetti o elementi sono visibili ora (`VisibleToAsync`, `VisibleItemsAsync`), i locale dei gruppi, i tipi visibili e gli scope selezionabili |
| `IInboxCatalogScope` | Il tenant del catalogo i cui override valgono per i tipi del prodotto in uno scope; null per i soli cataloghi di base |
| `IInboxRecipientDirectory` | Indirizzo (null: nessuna mail), locale e fuso orario IANA per soggetto |

Un membro di un gruppo vede le notifiche create a partire dall'istante in cui
è entrato nel gruppo.

## Pubblicazione

`InboxPublication(Scope, PublisherApp, Type, Audience, SourceKey)` porta un
tono, i parametri, un link, un attore (escluso dal pubblico), al massimo 8
menzioni e una durata facoltativa. `InboxAudience.ForSubject` e
`InboxAudience.ForGroup` costruiscono il pubblico. `IInboxPublisher` pubblica
e salva nel proprio contesto e risponde `Duplicate = true` per una chiave di
origine già pubblicata dalla stessa app nello stesso scope.

## Opzioni

| Opzione | Predefinito | Intervallo |
| --- | --- | --- |
| `NotificationOptions.DefaultLifetime` | 90 giorni | Da 1 a 365 giorni |
| `NotificationOptions.AllowedLinkOrigins` | vuota: solo link relativi | Origini `https` senza percorso né informazioni utente |
| `NotificationOptions.Locales`, `DefaultLocale` | `en`, `en` | Al massimo 16 locale, tra cui il predefinito, ciascuno con una regola del plurale |
| `NotificationOptions.PluralRules` | `InboxPluralRules.Cldr` | Regole per ogni locale configurato |
| `NotificationOptions.CatalogAuthority` | `app` | Da 1 a 128 caratteri, l'autorità passata a `ITranslationCatalogSource` |
| `NotificationOptions.CatalogCacheDuration` | 30 secondi | Da 0 (nessuna cache) a 1 ora |
| `NotificationOptions.CatalogTimeout` | 2 secondi | Da 100 ms a 30 secondi |
| `NotificationOptions.MaxGroupRecipients` | 10 000 | Da 1 a 1 000 000 soggetti raggiunti da una pubblicazione di gruppo |
| `NotificationOptions.PublishBudget` | null: disattivato | `Max` da 1 a 1000 per `Window` da 1 secondo a 366 giorni, per app publisher |
| `NotificationOptions.UnsubscribeKeys` | vuoto | al massimo 8 `NotificationUnsubscribeKey(Id, Secret)`, id da 1 a 255 e distinti, segreti di almeno 32 byte; obbligatorio quando un tipo non obbligatorio consente la posta |
| `NotificationOptions.UnsubscribeTokenLifetime` | 180 giorni | da 7 a 365 giorni |
| `NotificationOptions.PreferencesUrl` | null: la GET della route di disiscrizione risponde 404 | un percorso locale con un solo `/` iniziale o un URL `https` senza credenziali, ASCII stampabile, al massimo 2048 caratteri |

L'host si ferma all'avvio quando un'opzione è fuori intervallo.

## Codici di errore

| Codice | Significato |
| --- | --- |
| `Notifications.WrongStore` | Il contesto che pubblica non è il database a cui lo scope instrada |
| `Notifications.NotFound` | Nessun lettore, nessun database o nessuna notifica visibile |
| `Notifications.Mandatory` | Una scrittura di preferenza su un tipo obbligatorio |
| `Notifications.InvalidSetting` | Un'impostazione che il canale non accetta, o un valore del digest fuori intervallo |
| `Notifications.Denied` | L'hub ha rifiutato lo scope; il client si ferma |
| `Notifications.Unavailable` | Una porta del prodotto ha fallito o è scaduta; il client riprova |

`NotificationException` porta uno di questi codici (o `ActionLimit.Exceeded`).
`UseTasselliExceptionHandler` risponde a `Notifications.NotFound` con 404, a
`Notifications.Mandatory` con 409, a `Notifications.InvalidSetting` con 400 e
ad `ActionLimit.Exceeded` con 429 e `Retry-After`; `Notifications.WrongStore`
è un errore di programmazione e resta un 500.

## Store

`AddTasselliNotifications<TContext>()` registra il writer, `IInboxPublisher`,
`INotificationInbox`, il registro dei tipi con il suo controllo all'avvio
(anche senza tipi registrati) e, a meno che l'host non registri un proprio
router, `AddTasselliSingleTenantDatabase<TContext>()`. L'host mappa le undici
tabelle in ogni database che contiene notifiche e genera le migrazioni, come
per l'outbox delle mail:

```csharp
protected override void OnModelCreating(ModelBuilder modelBuilder) =>
    modelBuilder.ApplyTasselliNotifications(schema: "notify");

services.AddSingleton<ITranslationCatalogSource, ProductCatalogs>();
services.AddTasselliNotifications<AppDbContext>(options =>
{
    options.Locales = ["en", "it"];
    options.CatalogAuthority = "helpdesk";
});
```

Ogni tabella ha una propria classe di configurazione che riceve
`(schema, table, customize)`, per esempio `new NotificationConfiguration("notify",
"notifications", row => ...)`; `customize` viene eseguito per ultimo e può
aggiungere colonne shadow.

| Tabella | Contiene |
| --- | --- |
| `notifications` | Una riga per pubblicazione; univoca su scope, app publisher e chiave di origine |
| `notification_texts` | Titolo e testo per locale memorizzato, con la revisione del catalogo |
| `notification_mentions` | I soggetti menzionati |
| `notification_reads` | Le letture singole per soggetto |
| `notification_read_marks` | I watermark di "segna tutto come letto" per soggetto e scope |
| `notification_deliveries` | Una riga per canale, presa in carico dal dispatcher |
| `notification_recipients` | I destinatari mail di una consegna |
| `notification_digests` | Le mail di digest per soggetto, scope e periodo; l'autorità e l'id utente del soggetto finché il digest non finisce |
| `notification_preferences` | Le impostazioni memorizzate per soggetto, scope, tipo e canale |
| `notification_digest_settings` | Interruttore, ora e giorno della settimana del digest per soggetto e scope |
| `notification_unsubscribe_targets` | I bersagli dei token di disiscrizione; un bersaglio digest memorizza un tipo vuoto, così il suo indice univoco vale su ogni provider |

Le colonne dei soggetti contengono la chiave dell'account di
`AuthenticationRules.SubjectKey`. Gli istanti sono tick UTC. Le tabelle girano
su SQLite e PostgreSQL nei test e su SQL Server 2022 tramite la suite
`Category=Postgres`; il DDL di SQL Server è verificato senza indici filtrati.

### Pubblicare

`INotificationWriter` aggiunge una pubblicazione al contesto del chiamante;
nulla viene salvato finché il chiamante non salva, così la notifica viene
confermata o annullata insieme alla modifica di business. `PrepareAsync`
risolve i testi prima che la transazione si apra; una pubblicazione preparata
vale un minuto, dopo il quale `PublishAsync` risolve di nuovo i testi.
`IInboxPublisher.PublishAndSaveAsync` apre da sé un contesto sul database dello
scope e risponde `Duplicate = true` quando ha vinto una pubblicazione
concorrente con la stessa chiave di origine. Risolve i testi prima di aprire
quel contesto, quindi una pubblicazione ripetuta legge comunque i cataloghi una
volta prima che il duplicato venga trovato.

`PublishAsync` verifica, in quest'ordine:

1. La forma: scope, app publisher, chiave di origine, un tipo registrato e
   concesso all'app, parametri, link, attore, al massimo 8 menzioni, durata e
   nessun gruppo nello scope dell'account. Un errore lancia
   `ArgumentException` e non aggiunge nulla. I tipi sotto `tasselli.` e gli
   scope sotto `tasselli:` sono rifiutati: solo il publisher di sicurezza di
   Tasselli li raggiunge. `Grant` rifiuta l'app publisher `tasselli` con
   qualsiasi combinazione di maiuscole e minuscole.
2. La guardia dello store: `ITenantDatabaseRouter.IndexOfAsync(context)` deve
   coincidere con il database dello scope (il database dell'account per
   `tasselli:account`); altrimenti `Notifications.WrongStore` e non si
   aggiunge nulla.
3. La chiave di origine tra le righe aggiunte e quelle memorizzate: una
   corrispondenza restituisce `Duplicate = true` prima di qualsiasi lettura di
   catalogo o uso del budget.
4. I testi, se non preparati. Un `IInboxCatalogScope` che risponde con un
   tenant vuoto lancia `InvalidOperationException`; null significa solo
   cataloghi di base.
5. `PublishBudget`, se impostato: oltre il budget lancia
   `ActionLimit.Exceeded` prima di aggiungere qualcosa. Una pubblicazione il
   cui pattern predefinito fallisce non consuma budget, e gli avvisi di
   sicurezza di Tasselli non lo consumano mai. Il budget è per app publisher,
   non per scope: uno scope molto attivo può usare tutto il budget di un'app,
   un compromesso accettato che mantiene il limitatore su una sola chiave.
   L'`IActionLimiter` registrato memorizza l'acquisizione nel proprio storage,
   quindi non viene annullata con la transazione del chiamante.
6. Le righe: la notifica, i suoi testi e le menzioni, e una consegna in attesa
   per ogni canale che il tipo abilita.

Un link è un percorso che inizia con un solo `/` (senza `//`, `\`, caratteri di
controllo o di formato), oppure un URL `https` senza informazioni utente la cui
origine è in `AllowedLinkOrigins`.

### Testi

I testi sono memorizzati nel locale predefinito più i locale dei destinatari:
il locale della directory per un pubblico soggetto, oppure
`IInboxAccess.GroupLocalesAsync` per un gruppo, al massimo 16 in tutto. Per
ogni locale vince il primo successo: il pattern del tenant (il tenant di
`IInboxCatalogScope`), il pattern di base, poi gli stessi due per ogni locale
genitore; un locale che finisce sul testo del predefinito non memorizza una
riga propria. Un catalogo o una chiave mancanti, un pattern malformato o un
parametro che il pattern non può usare passano al candidato successivo e
incrementano la metrica `tasselli.notifications.text_fallbacks` con il tipo e
il locale, mai un valore. Solo il pattern di base del locale predefinito fa
fallire la pubblicazione, con `InvalidOperationException`: un parametro
necessario che il publisher non ha passato, un pattern distribuito rotto o
un'interruzione del catalogo senza alcuno snapshot. I tipi di Tasselli leggono
sempre il catalogo di base, così un tenant non può riscrivere un avviso di
sicurezza.

Gli snapshot dei cataloghi restano in cache nel processo per autorità, app,
tenant e locale per `CatalogCacheDuration`. Quando la sorgente lancia
un'eccezione o supera `CatalogTimeout`, viene servito l'ultimo snapshot valido
di qualsiasi età e `tasselli.notifications.stale_catalogs` lo conta.

All'avvio l'host formatta i pattern di base di ogni tipo registrato in ogni
locale configurato con il `Sample` del tipo. Un errore nel locale predefinito
ferma l'avvio; uno in un altro locale registra un avviso e incrementa
`tasselli.notifications.start_check_warnings`, perché le pubblicazioni
ripiegano. Il controllo segnala anche un parametro dichiarato nel campione che
nessun pattern usa, segno di un apostrofo che ha inghiottito un segnaposto. Una
sorgente di cataloghi che carica in modo pigro può rispondere diversamente in
seguito; il controllo non copre quel caso.

I pattern usano il formattatore dei messaggi (segnaposto con nome e selezione
del plurale, vedi [presentazione e localizzazione](doc:presentation-localization#formatter-dei-messaggi-di-notifica))
con `NotificationOptions.PluralRules`, per impostazione predefinita la tabella
CLDR generata; l'host si ferma all'avvio quando un locale configurato non ha
una regola del plurale.

### Leggere

`INotificationInbox` serve uno scope del prodotto unito allo scope
dell'account. Ogni chiamata risolve prima il lettore tramite `IInboxAccess`;
uno scope malformato o `tasselli:`, un lettore null o uno scope che il router
non conosce lanciano `Notifications.NotFound` prima che qualsiasi database
venga aperto.

- Visibile: non scaduta; il soggetto del lettore, oppure un gruppo del lettore
  con la notifica creata a partire dal `JoinedAt` del gruppo; non scritta dal
  lettore; attiva in-app per il lettore (un Off memorizzato silenzia un tipo,
  un tipo con predefinito Off compare una volta attivato, un tipo obbligatorio
  ignora le preferenze e un tipo senza il canale in-app non compare mai). Al massimo 256 gruppi, un solo predicato di al massimo 512 parametri di
  gruppo più pochi parametri fissi; le esclusioni dei tipi registrati sono
  costanti SQL, quindi il numero di parametri non cresce con il registro e
  resta sotto i 2100 di SQL Server. Una riga di gruppo nello scope
  dell'account non è mai visibile.
- `ListAsync`: dalla più recente per istante di creazione, con l'id che
  scioglie i pareggi sul provider, da 1 a 50 per pagina. Il cursore contiene
  una posizione per indice di database, così lo store dello scope e lo store
  dell'account scorrono in modo indipendente. `Unread` conta fino a 999.
- `MarkReadAsync`: una riga di lettura nel database che contiene la notifica,
  idempotente; un id non visibile lancia `Notifications.NotFound`.
- `ReadAllAsync`: un watermark sulla riga visibile più recente dello scope e
  uno su quella dello scope dell'account. Una notifica confermata più tardi con
  un istante di creazione precedente risulta letta; la finestra è limitata
  dalla transazione del publisher.
- `PreferencesAsync`, `SetPreferenceAsync`, `SetDigestAsync`: le impostazioni
  del digest (attivo, 08:00, lunedì senza una riga) e i tipi del prodotto
  registrati che `VisibleTypesAsync` consente. Una scrittura su un tipo
  obbligatorio lancia `Notifications.Mandatory`; un'impostazione che il canale
  non accetta, un'ora fuori da 0 a 23 o un giorno fuori da 1 a 7 lanciano
  `Notifications.InvalidSetting`.


### Database per tenant

Un host con un database per tenant registra il proprio `ITenantDatabaseRouter`
prima di `AddTasselliNotifications`, una sola volta per notifiche e audit.
Ogni database elencato dal router mappa le undici tabelle, compreso il
database dell'account; il database dell'account può usare un tipo di
`DbContext` diverso da quello dei database dei tenant, perché il router
restituisce semplici istanze di `DbContext`.

- `ForScopeAsync` associa uno scope del prodotto a un solo database, quindi le
  stringhe di scope devono essere uniche tra i tenant. Una risposta null è
  `Notifications.NotFound` nelle letture.
- `IndexOfAsync` indica su quale database si trova il contesto del chiamante,
  in base alla risoluzione del tenant del prodotto (per esempio un tag che
  imposta sui contesti che apre). Lo scrittore rifiuta con
  `Notifications.WrongStore`, prima di aggiungere qualsiasi cosa, un contesto
  che il router non sa collocare (null), un contesto su un database diverso da
  quello dello scope e una pubblicazione `tasselli:account` su un database
  diverso da `AccountDatabase`.
- Le letture aprono il database dello scope e quello dell'account con
  `TenantDatabaseAccess.Application`, solo dopo aver risolto il lettore.
  L'elenco li unisce dalla più recente; a parità di istante di creazione viene
  prima la riga dello scope, e il cursore tiene una posizione per indice di
  database, così un database che esaurisce le righe lascia scorrere l'altro.
  Segna come letta scrive nel database che contiene la notifica; leggi tutto
  scrive un watermark in ciascuno.
- Gli indici sono non negativi, unici e stabili tra i riavvii: il cursore e il
  dispatcher identificano un database con il suo indice.

Un database dell'account con un altro tipo di contesto riceve il segnale di
lavoro del dispatcher tramite `AddTasselliNotificationWorkHint<TOtherContext>()`
(vedi [Consegna](doc:notifications#dispatch)).
Anche i contesti del router hanno bisogno del segnale: un contesto che il
router costruisce in `OpenAsync` aggiunge alle sue opzioni il
`NotificationWorkHintForwarder` registrato, altrimenti le pubblicazioni tramite
`IInboxPublisher.PublishAndSaveAsync` e il publisher di sicurezza di Tasselli,
che aprono il loro contesto tramite il router, attendono il prossimo polling
del database (fino a 30 secondi).

Un database il cui passaggio fallisce viene saltato per 30 secondi, un ritardo
fisso e non un'opzione; un segnale di lavoro non lo accorcia, e gli altri
database mantengono intanto il proprio ritmo.

### Cancellazione

`AddTasselliNotificationErasure()` aggiunge la fase delle notifiche alla
cancellazione del soggetto (vedi
[Cancellare un interessato](doc:access-context#erase-a-data-subject)).
Chiamalo dopo `AddTasselliNotifications` e `AddTasselliSubjectErasure`:

```csharp
builder.Services.AddTasselliNotificationErasure();
```

La fase (`SubjectErasureStage.Notifications`, 150) viene eseguita dopo il primo
passaggio della posta e prima della detection, e di nuovo dopo la fase di
identità, prima dell'ultimo passaggio della posta, così una notifica scritta
nel frattempo da un partecipante del prodotto o da un avviso di sicurezza viene
rimossa nella stessa esecuzione. Ogni passaggio apre ogni database elencato da
`AllAsync`, compreso il database dell'account, con
`TenantDatabaseAccess.Application`, e trova il soggetto dalla sua chiave
dell'account:

| Righe | Azione |
| --- | --- |
| Notifiche indirizzate al soggetto | Eliminate con testi, menzioni, letture, consegne (compreso lo snapshot dell'indirizzo) e righe dei destinatari |
| Notifiche scritte dal soggetto (`Actor`, o un valore di `ActorKeys`) o che lo menzionano | Conservate: autore rimosso, ogni valore di `MailAddresses` sostituito con `erased@erased.invalid` e ogni valore di `PreviewTexts` con `[redacted]` in titoli e testi (tagliati a 160 e 1000 caratteri), parametri impostati a `{}`, la riga di menzione del soggetto eliminata; il link resta, perché lo controlla il tuo prodotto |
| Notifiche `tasselli:account` la cui chiave sorgente nomina il soggetto come membro dello staff di un'impersonificazione (la sua chiave dell'account, o lo SHA-256 di uno degli `ActorKeys`) | Conservate e oscurate come sopra; quella chiave nella chiave sorgente sostituita con un token casuale `erased-` |
| Snapshot dell'indirizzo delle consegne uguali a uno dei `MailAddresses` | Rimossi |
| Letture, watermark di lettura, preferenze, impostazioni del digest, digest, righe dei destinatari e target di disiscrizione del soggetto | Eliminati |

Le chiavi attore vengono confrontate senza distinguere maiuscole e minuscole.
Le notifiche di gruppo che non menzionano il soggetto non vengono toccate. La
posta che il dispatcher ha già messo in coda viene cancellata dalla fase della
posta, per indirizzo.

Il report contiene una voce per database, `notifications:<index>`: `Deleted`
conta le righe eliminate, `Redacted` le notifiche oscurate più gli snapshot
dell'indirizzo rimossi, sommati sui due passaggi. Un blocco di oscuramento che
non cambierebbe nulla ferma quel database come `Partial`, e l'esecuzione è
`Incomplete`. Un database che fallisce (non si apre,
o un'istruzione lancia un'eccezione) risulta `Failed` con
`Erasure.ParticipantFailed` e viene registrato nel log con il suo indice; gli
altri database vengono comunque cancellati e l'esecuzione è `Incomplete`. Ogni
passo può essere ripetuto, quindi una nuova esecuzione con lo stesso
`ErasureId` completa il database fallito. Una notifica viene oscurata nello
stesso salvataggio che rimuove l'autore ed elimina la menzione, così un errore
non lascia mai una riga che la nuova esecuzione non sa ritrovare.
Un'esecuzione su un decoy apre ogni database in entrambi i passaggi ed esegue
le stesse ricerche, non
scrive nulla e riporta zero. Una cancellazione legacy cerca solo la chiave
dell'account legacy.

Il tuo prodotto rende il soggetto sconosciuto a `IInboxAccess` e alla
directory dei destinatari prima di chiamare l'eraser. Una notifica pubblicata
dopo il secondo passaggio viene rimossa da una nuova esecuzione.

## Route HTTP

`Tasselli.Notifications.AspNetCore` mappa la inbox per il chiamante
autenticato:

```csharp
builder.Services.AddRateLimiter(options =>
    options.AddPolicy("inbox", http => /* una partizione per soggetto */));
app.MapTasselliNotifications("/notifications", "notifications", "inbox");
```

I nomi delle policy di autorizzazione e di limitazione delle richieste sono
obbligatori: un nome vuoto lancia `ArgumentException`, e un host senza
`AddTasselliNotifications` o un `IInboxAccess` lancia
`InvalidOperationException` durante il mapping. Usa una partizione per soggetto
per la policy della inbox. Ogni scrittura diversa da GET, HEAD e OPTIONS passa
il controllo di scrittura del browser del gestore di sessione
(`X-Session-CSRF`) prima che la route venga eseguita; una scrittura del
browser senza di esso risponde 401. Il corpo di una scrittura deve essere un
oggetto JSON di al massimo 8 KiB; un corpo più grande, un altro tipo di
contenuto o un JSON malformato rispondono 400 `Notifications.InvalidSetting`,
come un valore della query ripetuto, `scope` compreso, su ogni route.
`scope` è un valore della query; uno scope mancante, vuoto, malformato o
`tasselli:` risponde 404.

| Metodo e percorso | Corpo | Risposta |
| --- | --- | --- |
| `GET /notifications?scope=&after=&limit=` | | 200 `{ items: [{ id, type, tone, title, text, link, locale, createdAt, read }], unread, unreadCapped, nextAfter }`; `limit` da 1 a 50, predefinito 20; `after` è il `nextAfter` precedente; 400 `Notifications.InvalidSetting` per un `limit` fuori intervallo o non numerico, un `after` malformato o un valore della query ripetuto |
| `GET /notifications/unread?scope=` | | 200 `{ unread, capped }`, fino a 999 |
| `POST /notifications/{id}/read?scope=` | `{}` | 204, idempotente; 404 se non visibile o non è un id |
| `POST /notifications/read-all?scope=` | `{}` | 204 |
| `GET /notifications/scopes` | | 200 `{ scopes: [{ scope, label }] }` da `IInboxAccess.ScopesAsync` |
| `GET /notifications/preferences?scope=` | | 200 `{ digest: { enabled, hour, weekday }, types: [{ type, category, mandatory, channels: { inApp, mail } }] }` |
| `PUT /notifications/preferences/{type}?scope=` | `{ channel, setting }` | 204; 400 `Notifications.InvalidSetting`; 409 `Notifications.Mandatory`; 404 per un tipo non visibile |
| `PUT /notifications/preferences/digest?scope=` | `{ enabled, hour, weekday }` | 204; 400 fuori intervallo |

`tone` è `info`, `success`, `warning` o `error`; `channel` è `inApp` o `mail`;
`setting` è `on` o `off` per `inApp` e `immediate`, `daily`, `weekly` o `off`
per `mail`. Altre grafie e i numeri rispondono 400. Un corpo 200 è il `value`
dell'envelope dei risultati di Tasselli (`{ "isSuccess": true, "value": ... }`);
un errore è l'envelope con `error.code` e `traceId`. Le risposte portano
`Cache-Control: no-store`.

## Disiscrizione con un clic

La posta di un tipo non obbligatorio, immediata o di digest, porta l'header
`List-Unsubscribe` della RFC 2369 con un URL https e l'header
`List-Unsubscribe-Post: List-Unsubscribe=One-Click` della RFC 8058. La posta
obbligatoria, avvisi di sicurezza di Tasselli compresi, non porta nessuno dei
due. L'URL è `PublicUnsubscribeOrigin` (o `PublicOrigin`) + `UnsubscribePath`
+ un token, e lo serve:

```csharp
builder.Services.AddTasselliNotifications<AppDbContext>(options =>
    options.UnsubscribeKeys =
    [
        new(1, [.. Convert.FromBase64String(secrets["notifications:unsubscribe:1"])]),
    ]);
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddPolicy("unsubscribe", http => /* una partizione per indirizzo del client */);
});
app.UseRateLimiter();
app.MapTasselliNotificationUnsubscribe(
    NotificationUnsubscribeEndpoints.DefaultPattern, // "/notifications/unsubscribe/{token}"
    "unsubscribe");
```

La route è anonima, non ha il controllo antiforgery e richiede la policy di
rate limiting indicata. La mappatura lancia `ArgumentException` per una policy
vuota o un pattern che non finisce con `/{token}`, e
`InvalidOperationException` senza `AddTasselliNotifications` o senza una
chiave.

| Metodo | Richiesta | Risposta |
| --- | --- | --- |
| `POST` | `application/x-www-form-urlencoded` o `multipart/form-data`, al massimo 8 KiB (boundary e header delle parti compresi), con esattamente un campo `List-Unsubscribe` uguale a `One-Click` | 200 con corpo vuoto, qualunque sia l'esito |
| `GET` | | 303 verso `PreferencesUrl` se impostato, altrimenti 404; non cambia nulla e non legge il token |

Ogni risposta, rifiuti compresi, porta `Cache-Control: no-store`,
`Referrer-Policy: no-referrer` e `X-Robots-Tag: noindex`. Un content type
sbagliato, un corpo più grande, un campo mancante, ripetuto o diverso, un token
non valido e un errore dello store rispondono tutti lo stesso 200 vuoto, così
la risposta non dice nulla del token. Il tempo di risposta non è reso
uniforme. Con il rate limiter, imposta `RejectionStatusCode` a 429 e un
`Retry-After`: i forwarder del kit inoltrano un 429 e trasformano gli altri
stati nel 200 vuoto, quindi un rifiuto lasciato al 503 predefinito arriva al
provider di posta come un successo e quella disiscrizione va persa. Le POST
con un clic arrivano dai server dei provider di posta, pochi indirizzi che
portano i clic di tutti i destinatari: dimensiona il limite per quel volume
per indirizzo, o partiziona per qualcosa di diverso dall'indirizzo, mai per
un valore del corpo della richiesta.

**Dove deve puntare l'URL.** I provider di posta inviano il form senza
l'`Origin` dell'app e senza cookie, cosa che SvelteKit rifiuta prima di ogni
hook. Fai puntare l'URL a un percorso che non passa da SvelteKit: il
pre-handler del server Node del kit (`startNodeServer({ unsubscribe })`), il
suo Worker di disiscrizione, o una regola del proxy che manda al backend solo
il prefisso. Il prefisso predefinito del kit è `/notifications/unsubscribe/`,
lo `UnsubscribePath` predefinito. I forwarder impostano `X-Bff-Secret` e
`X-Bff-Client-IP`; con il middleware dell'IP client del BFF il rate limiter
vede l'indirizzo di ogni client. Un proxy che non può impostare gli header ha
bisogno di un proprio limite per client sul prefisso.

**Token.** `u1.` + base64url(payload) + `.` + base64url(HMAC-SHA256), 82
caratteri. Il payload di 26 byte contiene l'id della chiave, l'indice dello
store del database (`TenantDatabase.Index`), l'id di una riga di
`notification_unsubscribe_targets` e l'istante di emissione in secondi Unix;
nessun soggetto, indirizzo, scope o tipo. Un token è accettato solo nella sua
grafia canonica, firmato da una chiave configurata con il suo id, emesso al
massimo 5 minuti avanti rispetto all'orologio e da meno di
`UnsubscribeTokenLifetime`, se nomina uno store che il router conosce e una
riga target non scaduta.

**Chiavi e rotazione.** Tieni ogni segreto (almeno 32 byte casuali) nel secret
store. La prima chiave firma e tutte verificano. Per ruotare, metti la nuova
chiave per prima, tieni la vecchia dopo di lei per `UnsubscribeTokenLifetime`,
poi toglila; la posta firmata con una chiave tolta smette di funzionare.
L'avvio fallisce senza una chiave quando un tipo non obbligatorio consente la
posta, e in quel caso l'avvio del dispatcher fallisce senza
`PublicUnsubscribeOrigin` o `PublicOrigin`.

**Effetto.** Un target di tipo imposta a Off l'impostazione di posta del
soggetto per quel tipo nello scope; un target di digest spegne l'interruttore
del digest dello scope e mantiene ora, giorno della settimana e ogni
impostazione per tipo. Nient'altro cambia: nessuna impostazione in-app, nessun
altro scope, nessun tipo obbligatorio, nessuna lettura, nessun accesso. Un tipo
rimosso, obbligatorio o che non invia più posta resta com'è. L'effetto è
idempotente e ogni scrittura è condizionata sul database, quindi non
sovrascrive mai una scelta più recente:

- un token di tipo emesso prima dell'ultimo aggiornamento della riga di
  preferenza viene ignorato;
- un token di digest emesso prima dell'ultimo cambio dell'interruttore viene
  ignorato, mentre una modifica dell'ora o del giorno non lo annulla.

Un digest il cui interruttore è spento quando arriva il suo istante è
Skipped, così una disiscrizione ferma anche il digest già in attesa. Una
preferenza o un'impostazione del digest viene inserita solo finché la riga
target esiste, nella stessa transazione, e la cancellazione del soggetto
elimina prima i target, così una disiscrizione in corsa con una cancellazione
non scrive nulla per il soggetto cancellato.

Così una mail vecchia non può annullare una scelta successiva di riattivare la
posta. L'istante di emissione ha la precisione di un secondo, e un token
emesso nello stesso secondo di una scrittura successiva conta come emesso
prima.

**Target.** Una riga per (soggetto, scope, tipo) e una per il digest di
(soggetto, scope), riusata da ogni mail verso di essa, scritta prima che la
mail venga accodata: una lettura per lotto di 50 destinatari immediati (o per
digest), un inserimento delle righe mancanti e un aggiornamento condizionato
delle righe la cui scadenza cade meno di 30 giorni oltre la scadenza del nuovo
token, che la sposta 60 giorni oltre. Così un target molto usato viene scritto
circa una volta al mese e la sua scadenza non scende mai. Una riga che la
conservazione ha eliminato durante un lotto viene inserita di nuovo, così
nessuna mail nomina un target eliminato. Aumentare `UnsubscribeTokenLifetime`
in seguito non estende le righe esistenti: la loro scadenza si sposta solo
quando una nuova mail raggiunge la soglia, quindi il link di una mail
precedente può smettere di funzionare prima della fine della durata più
lunga. Le righe
sopravvivono a notifiche, destinatari e digest che la conservazione elimina,
così un link funziona per tutta la sua durata, e vengono eliminate alla loro
scadenza.

**Log.** Il percorso contiene il token. Tasselli non lo scrive mai nei log: le
sue tracce usano il template della route e la route registra solo tipi di
errore. Il log di hosting di ASP.NET Core
(`Microsoft.AspNetCore.Hosting.Diagnostics`) e i proxy scrivono il percorso
grezzo: oscura lì il percorso sotto il prefisso, o abbassa quella categoria.

**DKIM.** La firma deve coprire `List-Unsubscribe` e `List-Unsubscribe-Post`
(RFC 8058 sezione 3.1); dipende dal mittente. Exchange Online scarta
`List-Unsubscribe-Post` (vedi la guida alla posta transazionale), quindi il
clic singolo funziona solo con mittenti che lo mantengono.

Metriche: `tasselli.notifications.unsubscribes` con il tag dell'esito
(`Applied`, `Unchanged`, `Superseded`, `Refused`) e
`tasselli.notifications.unsubscribe.refused_bodies`, mai un identificativo.

## Hub in tempo reale

```csharp
builder.Services.AddTasselliNotificationHub();
app.MapTasselliNotificationHub("/hubs/notifications", "notifications");
```

`AddTasselliNotificationHub` usa la registrazione dell'hub di
`AddTasselliRealtime`: errori dettagliati disattivati, messaggi da 64 KiB, il
registro di chiusura immediata e la riautenticazione periodica. L'hub chiude una
connessione quando la sua autenticazione scade. Una route o una policy vuota
lancia `ArgumentException`; un host senza `AddTasselliNotificationHub`,
`AddTasselliNotifications` (le sue opzioni danno il nome ai gruppi) o un
`IInboxAccess` lancia `InvalidOperationException` durante il mapping.

Una connessione non entra in nessun gruppo finché non invoca `Watch(scope)`.
`Watch` risolve il lettore, lascia i gruppi del `Watch` precedente ed entra nel
gruppo del soggetto nello scope, nel gruppo del soggetto in `tasselli:account`
e in un gruppo per ogni gruppo del lettore. I nomi dei gruppi sono
`InboxRealtimeGroups.Name`: uno SHA-256 di `NotificationOptions.CatalogAuthority`,
dello scope, del tipo di destinatario e della chiave del destinatario
memorizzata, mai inviato al client. Gli avvisi arrivano come evento `inbox` con
`{ v }`, un valore casuale che il client ignora.

`AddTasselliNotificationHub` registra anche l'`IInboxRealtimeChannel` con cui
il dispatcher invia, a meno che l'host non ne abbia registrato uno proprio
prima, o lo sostituisca con `AddSingleton`:
invia `inbox` con `{ v }` al gruppo che `Watch` ha aperto per lo scope, il
tipo di destinatario e la chiave del destinatario della notifica, così chi
osserva un altro scope o gruppo non riceve nulla. Un invio raggiunge le
connessioni del nodo che esegue il passaggio; con più nodi l'hub richiede il
backplane SignalR del prodotto.

| Esito | L'errore di invocazione che il client legge | Azione del client |
| --- | --- | --- |
| Scope malformato o `tasselli:`, lettore null | `An unexpected error occurred invoking 'Watch' on the server. HubException: Notifications.Denied` | Fermarsi |
| Un secondo `Watch` entro 2 secondi, una porta del lettore che lancia un'eccezione o impiega più di 5 secondi | `An unexpected error occurred invoking 'Watch' on the server. HubException: Notifications.Unavailable` | Riprovare con jitter |

Entrambi i rifiuti lasciano i gruppi precedenti. Una porta del lettore che
lancia un'eccezione o scade viene registrata come avviso con il solo tipo
dell'eccezione. Un lettore con un soggetto o un gruppo non validi interrompe la
connessione. Confronta il codice alla fine del messaggio.

## Consegna

`AddTasselliNotificationDispatcher<TContext>()` registra il dispatcher in
background sopra `AddTasselliNotifications<TContext>()`. Esegue un passaggio
per ogni database del router (`TenantDatabasePasses`, al massimo
`Parallelism` database alla volta) e aggiunge a `TContext` un segnale di
lavoro: un salvataggio che conferma righe di consegna fa passare subito quel
database sul nodo che pubblica. Gli altri nodi trovano il lavoro con il
polling, al massimo `IdleInterval` dopo.

Un database i cui contesti sono di un altro tipo di `DbContext`, come un
database dell'account (NT 5), riceve lo stesso segnale con
`AddTasselliNotificationWorkHint<TOtherContext>()`, chiamato dopo la
registrazione del dispatcher. Per opzioni di contesto costruite a mano,
aggiungi come interceptor il `NotificationWorkHintForwarder` registrato:

```csharp
services.AddTasselliNotificationWorkHint<AccountDbContext>();
// Oppure: options.AddInterceptors(
//     provider.GetRequiredService<NotificationWorkHintForwarder>());
```

```csharp
services.AddTasselliNotificationHub(); // il canale realtime
services.AddTasselliNotificationDispatcher<AppDbContext>(options =>
{
    options.PublicOrigin = "https://app.example.com";
    options.ProductName = "Helpdesk";
});
```

Ogni presa in carico e ogni transizione è un `ExecuteUpdate` condizionale
sull'id della consegna e, per la posta, sul suo token di lease, così più
dispatcher su più nodi condividono un database senza lock tenuti durante una
chiamata a una porta.

### Realtime

Un passaggio prende fino a `BatchSize` consegne realtime in attesa, ciascuna
con una sola istruzione da Pending a Done, poi invia un `InboxNotice` per ogni
riga presa tramite l'`IInboxRealtimeChannel` registrato, entro
`PublishTimeout`. L'avviso indica lo scope, il tipo di destinatario e la sua
chiave memorizzata per l'instradamento del canale; l'unico valore destinato al
client è `V`, un valore casuale a 64 bit nuovo per ogni avviso, mai un
contatore, un id o un tipo. Un invio fallito viene contato
(`tasselli.notifications.realtime.failed`) e mai ripetuto: il realtime arriva
al massimo una volta e il client rilegge l'inbox. Dopo un invio che va in
timeout (o un canale che ignora il token e supera `PublishTimeout`), il resto del gruppo viene contato come fallito senza invio, così un
canale bloccato non trattiene il passaggio. Un avviso più vecchio di
`RealtimeBacklog` diventa Dropped senza invio. Un host che esegue il
dispatcher senza l'hub (e senza un proprio canale) prende gli avvisi e li
conta (`tasselli.notifications.realtime.unsent`) senza inviarli.

### Posta

Un passaggio prende una consegna di posta (Pending, oppure Leased con il lease
scaduto), aggiunge un tentativo ed esegue una pagina della sua espansione; il
database viene ripassato subito finché l'espansione ha pagine. Una pagina:

1. Espande i destinatari fuori da ogni transazione: `IInboxAccess.ExpandAsync`
   a pagine di 200 per un gruppo, oppure il soggetto della pubblicazione, che
   il writer memorizza nel cursore della consegna. L'autore è escluso.
   `MaxGroupRecipients` chiude l'espansione: conta le righe di destinatario
   scritte dalle pagine precedenti più i membri di questa pagina, quindi i
   membri saltati prima (non visibili, posta Off, digest spento) non contano
   e l'espansione può leggere più membri del limite. Il limite di pagine più
   sotto conta le pagine lette, non le righe. Poi una chiamata a
   `VisibleToAsync` (diritti attuali e `JoinedAt`), una a
   `IInboxRecipientDirectory` (indirizzo, lingua, fuso orario) e una lettura
   delle preferenze e delle impostazioni del digest della pagina.
2. Sceglie la modalità di ogni soggetto: un tipo obbligatorio invia subito;
   altrimenti l'impostazione di posta memorizzata o il predefinito del tipo;
   Off salta; Daily o Weekly con il digest dello scope spento salta; Daily o
   Weekly con il digest acceso è un destinatario del digest, il cui periodo si
   calcola dal fuso orario che la directory ha restituito in questa pagina (UTC
   se sconosciuto).
3. In una transazione breve (A) inserisce le righe di digest che servono ai
   destinatari del digest della pagina e che non trova, poi in un'altra (B)
   rinnova il lease (controllato dal token), aggancia i destinatari del
   digest e inserisce le righe dei destinatari della pagina che non ha
   ancora (vedi Digest più sotto). Un nuovo tentativo trova le righe di
   quello precedente e ne riusa gli id.
4. Accoda i destinatari Immediate con `IMailOutbox.EnqueueAndSaveAsync` a
   gruppi di 50, rinnovando il lease prima di ogni gruppo, con
   `DeduplicationKey = "tn:" + recipientId`, il template
   `NotificationMailTemplates.NotificationKey` dell'app
   `NotificationMailTemplates.AppId`, il testo memorizzato nella prima lingua
   della catena di fallback della lingua della directory e un modello con
   `Title`, `Text`, `Link`, `Tone` e `ProductName`, mai i parametri. Un link
   relativo diventa assoluto con `PublicOrigin` e senza viene omesso. Per un
   tipo non obbligatorio vengono prima scritti i target di disiscrizione del
   lotto e ogni mail porta i suoi header di disiscrizione con un clic (vedi
   Disiscrizione con un clic). Un destinatario senza indirizzo, o con uno che l'outbox rifiuta, è Skipped;
   una chiave di deduplicazione già vista conta come inviata.
5. Memorizza il cursore successivo. Il cursore avanza solo dopo che la posta
   della pagina è stata accodata, così un'espansione che perde il lease o il
   nodo riparte dalla stessa pagina e l'outbox scarta la posta già inviata.

A cursore esaurito la consegna è Done; lo snapshot dell'indirizzo di una
notifica di sicurezza viene cancellato nella stessa istruzione.
Un'espansione ritentata più di 6 volte è Failed (`Notifications.Attempts`);
un'espansione che il dispatcher non può memorizzare (un cursore del prodotto
oltre 198 caratteri) è Failed (`Notifications.Expansion`), come
un'espansione che supera `MaxGroupRecipients + 1` pagine sotto un lease (un
cursore del prodotto che non finisce mai; ogni pagina deve contenere almeno
un membro). Ogni fine di una consegna cancella anche il cursore, che nomina
il soggetto di un destinatario singolo. Da lì i nuovi tentativi di posta
spettano all'outbox e arrivano a `IMailOutboxObserver`. I destinatari del
digest appartengono al loro digest, non alla consegna: restano Pending finché
la mail di digest non è inviata.

I cursori di `ExpandAsync` devono essere stabili per chiave: lo stesso cursore
indica la stessa posizione anche quando i membri entrano o escono, come un
cursore sulla chiave del membro. Un nuovo tentativo riespande la pagina dal
cursore memorizzato, e un cursore a offset spostato nel frattempo può saltare
un soggetto la cui riga di destinatario il primo tentativo aveva scritto;
quella riga diventa allora Skipped.

La garanzia di non inviare due volte la stessa mail poggia sui marker
dell'outbox: la tabella `mail_outbox_markers`
(`MailOutboxMarkerConfiguration`) deve essere mappata nel contesto
dell'outbox. Senza, ogni accodamento con una chiave di deduplicazione lancia
un'eccezione, così l'espansione fallisce in modo visibile e viene ritentata;
non invia mai senza il controllo.

Quando un tipo registrato consente la posta, l'avvio fallisce senza
`IMailOutbox`, `IInboxAccess` e `IInboxRecipientDirectory`.

### Digest

Un soggetto la cui impostazione di posta per il tipo è Daily o Weekly, con il
digest dello scope acceso, riceve una mail di digest per periodo invece di
una mail per notifica. I tipi obbligatori non vanno mai in un digest.

- **Periodo.** La prossima occorrenza, dopo l'esecuzione della pagina,
  dell'ora del digest del soggetto (Daily) o di quell'ora nel giorno ISO
  della settimana (Weekly, 1 è lunedì e 7 è domenica), nel fuso orario
  restituito dalla directory (UTC se sconosciuto). Un'ora locale che cade nel
  salto dell'ora legale passa al primo minuto valido; una che capita due
  volte prende la prima. La chiave del periodo è la data locale
  (`d:2026-12-03`) o la settimana ISO (`w:2026-W49`, quindi venerdì
  2027-01-01 è in `w:2026-W53`).
- **Transazione A.** Inserisce le righe di digest `(soggetto, scope,
  periodo)` mancanti in ordine crescente di chiave del soggetto, al massimo
  50 per transazione, in un unico blocco sotto un savepoint. Quando un'altra
  espansione ne ha inserita prima una, il blocco viene annullato fino al
  savepoint (su PostgreSQL un errore altrimenti interrompe l'intera
  transazione) e le righe vengono inserite una alla volta, ognuna sotto il
  proprio savepoint, leggendo la riga confermata in caso di conflitto. I
  savepoint automatici di EF sono disattivati dentro A, quindi una
  transazione non ne tiene mai più di 51, sotto le 64 sottotransazioni in
  cache di PostgreSQL. Su SQL Server con `XACT_ABORT ON` un conflitto rende
  la transazione non più utilizzabile, quindi il ritorno al savepoint lancia
  un'eccezione; l'espansione viene allora ritentata dopo il suo lease e
  trova le righe confermate. Le porte non vengono mai chiamate dentro A o B.
- **Transazione B (aggancio).** In ordine crescente di chiave del soggetto,
  così due espansioni bloccano le righe di digest nello stesso ordine e non
  possono andare in deadlock, un'istruzione controllata per soggetto
  aggiunge un elemento al suo digest finché quel digest è ancora Pending,
  poi la riga del destinatario viene scritta con l'id del digest. Su
  PostgreSQL e SQL Server la riga di digest aggiornata resta bloccata fino
  al commit di B, quindi una presa in carico di quella riga aspetta
  l'aggancio.
- **Passaggio al periodo successivo.** Un digest preso in carico o concluso
  dopo A non accetta agganci: il soggetto passa al periodo successivo, la cui
  riga viene creata come in A, e viene agganciato in una transazione
  successiva. Dopo tre periodi l'elemento viene inviato subito, come
  destinatario Immediate.
- **Prima la presa in carico, poi la lettura.** Un digest arrivato al suo
  istante viene preso in carico con un'istruzione controllata (da Pending, o Leased con il lease
  scaduto, a Leased, aggiungendo un tentativo); solo dopo si leggono le sue
  righe di destinatario, così ogni elemento agganciato prima della presa in
  carico è nella mail e nessuno può agganciarsi dopo.
- **Invio.** Gli elementi che il soggetto ha letto (singolarmente o con un
  watermark di lettura totale) o che sono scaduti vengono scartati, poi una
  chiamata a `IInboxAccess.VisibleItemsAsync` tiene gli elementi che il
  soggetto può vedere ora e una a `IInboxRecipientDirectory` fornisce
  indirizzo e lingua. Senza elementi rimasti, o senza indirizzo, il digest è
  Skipped. Altrimenti viene scritto il target di disiscrizione dal digest
  dello scope (vedi Disiscrizione con un clic), il lease viene rinnovato con
  il suo token (un digest
  che un altro nodo ha ripreso nel frattempo resta a quel nodo), poi una
  `IMailOutbox.EnqueueAndSaveAsync` con
  `DeduplicationKey = "td:" + digestId`, il template
  `NotificationMailTemplates.DigestKey` e un modello con `ProductName`,
  `Count`, `More` e al massimo 50 `Items` (dal più recente, ognuno con
  `Title`, `Text`, `Link` e `Tone`), mai i parametri, con gli header di
  disiscrizione con un clic del digest; un elemento senza un
  testo memorizzato resta fuori dalla mail e da `Count` e `More`, e la sua
  riga di destinatario diventa Skipped. Il digest diventa poi
  Done, con l'id della mail, e nella stessa transazione le sue righe di
  destinatario inviate diventano Done e tutte le altre Skipped, così nessun
  destinatario resta Pending sotto un digest concluso. Quelle righe vengono
  lette dopo la presa in carico e modificate per chiave primaria:
  un'istruzione filtrata sul digest dentro quella transazione farebbe una
  scansione su SQL Server e andrebbe in deadlock con un'espansione che
  inserisce righe di destinatario mentre aggancia.
- **Nuovi tentativi.** Un digest che fallisce viene ritentato dopo il suo
  lease; preso in carico più di 6 volte è Failed (`Notifications.Attempts`)
  e le sue righe di destinatario Skipped; una riga senza un soggetto valido
  è subito Failed (`Notifications.Subject`). Un digest che lancia
  un'eccezione conta su `tasselli.notifications.digest.errors` e il blocco
  prosegue con il successivo.
- **Identità memorizzata.** Una riga di digest conserva in chiaro
  l'autorità e l'id utente del soggetto (`SubjectAuthority`,
  `SubjectUserId`), perché le porte hanno bisogno del soggetto e la chiave
  del soggetto è un hash, come una consegna di posta a un singolo soggetto
  li conserva nel cursore. Restano dal primo aggancio alla fine del digest
  (Done, Skipped o Failed li cancella): fino a un giorno per un digest Daily
  e fino a 7 giorni per uno Weekly, più i nuovi tentativi di un invio che
  fallisce. La cancellazione di un soggetto elimina i suoi digest Pending
  per chiave del soggetto.
- **Impostazioni.** Un cambio di ora, giorno della settimana o interruttore
  vale dal prossimo aggancio; un digest Pending mantiene il suo istante di
  invio. Cambiare l'ora o il giorno lascia `enabled_changed_utc_ticks` com'è,
  così i link di disiscrizione dal digest delle mail precedenti restano
  validi.

Un digest arriva al suo istante senza un segnale di lavoro, quindi viene
inviato al massimo `IdleInterval` dopo quell'istante.

### Template di posta

`NotificationMailTemplates.Packaged` contiene i template
`tasselli.notification` e `tasselli.notification-digest` dell'app `tasselli`
in `en` e `it`. Servilo con lo
store dei template dell'host come ogni template incluso: uniscilo al pacchetto
del prodotto per `AddTasselliPackagedMailTemplateStore`, oppure sincronizzalo
nello store EF:

```csharp
await store.SyncAsync(
    NotificationMailTemplates.Packaged,
    MailTemplateSyncMode.InsertMissing,
    timeProvider.GetUtcNow(),
    cancellationToken
);
```

Risponde un solo store dei template, e ogni lingua della catena di fallback
viene cercata in ordine. Con `InsertMissing` una riga che l'operatore ha
memorizzato o modificato per una lingua resta e vince su quella inclusa; le
lingue senza una riga memorizzata ricevono la riga inclusa. Quindi, con una
riga `it` memorizzata e le righe incluse `en` e `it`, i destinatari italiani
ricevono il testo memorizzato e quelli inglesi quello incluso.
`ReplaceChanged` rimette le righe incluse sopra le modifiche.

### Conservazione

Ogni database esegue la pulizia ogni `MaintenanceInterval`, a blocchi di
`PurgeBatchSize`: le notifiche scadute con testi, menzioni, letture, consegne
e righe dei destinatari; le consegne realtime un giorno dopo la fine; i
digest conclusi dopo 30 giorni; i target di disiscrizione scaduti; le righe
di lettura coperte dal watermark di lettura totale del soggetto. I marker
dell'outbox seguono `MailOutboxOptions.MarkerRetention`, che di default non
pulisce mai; tienilo almeno pari alla durata della notifica più la finestra
dei tentativi (per esempio 120 giorni), così un tentativo tardivo non può
inviare due volte la stessa mail.

### Opzioni del dispatcher

| Opzione | Predefinito | Intervallo |
| --- | --- | --- |
| `BatchSize` | 50 | da 1 a 500 consegne realtime per passaggio |
| `Lease` | 2 minuti | da 30 secondi a 1 ora |
| `RealtimeBacklog` | 5 minuti | da 1 secondo a 1 giorno |
| `PublishTimeout` | 2 secondi | da 100 ms a 30 secondi per invio realtime |
| `Parallelism` | 4 | da 1 a 256 database alla volta |
| `PollInterval` | 1 secondo | almeno 10 ms; l'intervallo dopo lavoro o un segnale |
| `IdleInterval` | 30 secondi | da `PollInterval` a 1 giorno, il tetto del raddoppio a vuoto |
| `MaintenanceInterval` | 5 minuti | da 1 minuto a 1 giorno |
| `PurgeBatchSize` | 500 | da 1 a 10 000 |
| `PublicOrigin` | null: link relativi omessi dalla posta | un'origine `https` senza percorso né credenziali |
| `ProductName` | vuoto | al massimo 100 caratteri |
| `PublicUnsubscribeOrigin` | null: `PublicOrigin` | un'origine `https` senza percorso né credenziali; una delle due è obbligatoria quando un tipo non obbligatorio consente la posta |
| `UnsubscribePath` | `/notifications/unsubscribe/` | inizia e finisce con `/`, lettere, cifre, `-`, `.`, `_` e `~`, al massimo 128 caratteri; origine e percorso al massimo 430 caratteri |

Dimensionamento: un passaggio di un database inattivo esegue tre query di
presa in carico (realtime, posta e, quando un tipo non obbligatorio consente
la posta, digest), quindi 1 000 database inattivi con intervallo di 30
secondi sono circa 100 piccole query indicizzate al secondo per nodo.

Metriche sul meter `Tasselli.Notifications`:
`tasselli.notifications.realtime.sent`, `.realtime.failed`,
`.realtime.dropped`, `.realtime.unsent`, `.mail.enqueued`, `.mail.skipped`,
`.mail.leases_lost`, `.mail.errors`, `.mail.failed`, `.mail.recipient_caps`,
`.digest.sent`, `.digest.skipped`, `.digest.failed`, `.digest.errors`,
`.digest.roll_overs` (con il tag `result=immediate` quando un elemento
rinuncia al digest) e `.purged`. I log riportano solo tipi e codici di errore.

## Notifiche di sicurezza

`AddTasselliSecurityNotifications()`, sopra
`AddTasselliNotifications<TContext>()`, pubblica gli avvisi propri di Tasselli
alla persona interessata, nello scope dell'account `tasselli:account`, quindi
compaiono in ogni scope del prodotto. Ascolta come `IPostLoginHook` e come
`ISecurityEventObserver` e non cambia nulla nei flussi di autenticazione.
L'avvio fallisce senza `AddTasselliNotifications` e una seconda chiamata
lancia un'eccezione.

```csharp
services.AddTasselliNotifications<AppDbContext>();
services.AddTasselliSecurityNotifications(options =>
{
    options.SignedInMail = false;          // il default: signed-in solo in-app
    options.ImpersonationNotices = true;   // opt-in, spento per default
});
```

| Tipo (`SecurityNotificationTypes`) | Origine | Natura | Canali |
| --- | --- | --- | --- |
| `tasselli.security.signed-in` | `IPostLoginHook`; l'avvio di un'impersonificazione è saltato | Obbligatorio | In-app; posta con `SignedInMail` |
| `tasselli.security.password-changed` | `PasswordChanged`, `PasswordSet` | Obbligatorio | In-app e posta |
| `tasselli.security.password-reset` | `PasswordReset` | Obbligatorio | In-app e posta |
| `tasselli.security.password-reset-issued` | `PasswordResetIssued` (staff) | Obbligatorio | In-app e posta |
| `tasselli.security.factor-added` | `FactorEnrolled` | Obbligatorio | In-app e posta |
| `tasselli.security.factor-removed` | `FactorRemoved` | Obbligatorio | In-app e posta |
| `tasselli.security.recovery-codes-regenerated` | `RecoveryCodesRegenerated` | Obbligatorio | In-app e posta |
| `tasselli.security.factors-reset` | `FactorsReset` (staff) | Obbligatorio | In-app e posta |
| `tasselli.security.login-provider-unlinked` | `LoginProviderUnlinked` | Obbligatorio | In-app e posta |
| `tasselli.security.impersonation-started` | `ImpersonationStarted` | Opt-in, modificabile | In-app |
| `tasselli.security.impersonation-ended` | `ImpersonationEnded` | Opt-in, modificabile | In-app |

`PasswordImportedReplace` e `SessionAssuranceRaised` non pubblicano nulla.

| Opzione (`SecurityNotificationOptions`) | Default | Significato |
| --- | --- | --- |
| `Mail` | true | Posta per ogni tipo indicato "in-app e posta"; false li lascia solo in-app |
| `SignedInMail` | false | Posta anche per signed-in; richiede `Mail` |
| `ImpersonationNotices` | false | Registra i due tipi di impersonificazione |
| `PublishTimeout` | 2 secondi | da 100 ms a 30 secondi per avviso |

Le opzioni sono lette e verificate quando `AddTasselliSecurityNotifications`
viene eseguito; opzioni non valide lanciano lì `ArgumentException`.

**Obbligatori.** La persona non può silenziare i canali scelti dal prodotto e
la loro posta è sempre immediata, mai in un digest. L'elenco delle preferenze
non mostra i tipi obbligatori. I tipi di impersonificazione non sono
obbligatori: quando il prodotto li abilita partono su On, l'elenco delle
preferenze li mostra in ogni scope e l'impostazione della persona è salvata
una volta nello store dell'account e vale per ogni scope.

**Testi.** Il catalogo incluso dell'app `tasselli` contiene titoli e testi in
`en` e `it`, con le chiavi `<tipo>.title` e `<tipo>.text`. I testi sono letti
con tenant null, quindi un catalogo di tenant non li cambia mai. Un operatore
può sovrascrivere qualsiasi chiave nel catalogo base dell'app `tasselli`
(autorità `CatalogAuthority`); le chiavi che non fornisce mantengono il
pattern incluso, e i pattern inclusi rispondono da soli durante un'interruzione
del catalogo. I parametri sono il metodo di accesso (`LoginMethods`) per
signed-in e il fattore (`StrongAuthenticationMethods`) per i tipi dei fattori,
come intero `method`; nessun indirizzo, dispositivo, IP o nome dello staff.
Con un `DefaultLocale` diverso da `en` o `it` l'operatore deve fornire ogni
chiave nel catalogo base di quella lingua, altrimenti l'avvio fallisce.

**Indirizzo fissato.** Il publisher legge l'indirizzo del soggetto da
`IInboxRecipientDirectory` insieme ai testi e lo conserva sulla consegna di
posta, quindi la mail va all'indirizzo che l'account aveva al momento della
modifica, anche se cambia prima dell'invio; un avviso pubblicato senza
indirizzo non viene inviato per posta, anche se un indirizzo compare dopo. Il
dispatcher cancella l'indirizzo
quando la consegna è Done o Failed. Tasselli non gestisce i cambi di
indirizzo: quando una persona cambia email, il prodotto deve avvisare lui
stesso il vecchio indirizzo. `IInboxAccess.VisibleToAsync` e la directory
devono rispondere per `tasselli:account`; un soggetto nascosto dalla porta di
accesso non riceve posta.

**Budget e fallimenti.** Gli hook passano il token della richiesta; il
publisher lo ignora ed esegue ogni avviso in uno scope di servizi proprio con
un token proprio, limitato da `PublishTimeout`, così una disconnessione del
client non perde l'avviso e uno store lento non trattiene il login oltre il
budget. Uno store che ignora il suo token viene abbandonato allo scadere del
budget. Una pubblicazione abbandonata mantiene il suo scope di servizi e una
connessione al database finché lo store non risponde, quindi dimensiona il pool
di connessioni per le pubblicazioni che un database lento può lasciare in
sospeso. Al massimo 64 pubblicazioni sono in corso insieme, contando quelle
abbandonate allo scadere del budget il cui store non ha ancora risposto; un
avviso oltre il limite viene scartato e contato con l'errore `Saturated`. I
testi di sicurezza non attendono mai la sorgente del catalogo per più di
250 ms o di un quarto di `PublishTimeout`, se minore: una lettura per lingua
viene eseguita in background, nel frattempo rispondono i testi inclusi (sotto
l'ultimo catalogo valido dell'operatore) e una lettura fallita non viene
ritentata per 30 secondi. Il controllo all'avvio attende la sorgente fino a
`CatalogTimeout`, quindi un override malformato dell'operatore nella lingua
predefinita blocca l'avvio. Un fallimento o un timeout è contato su
`tasselli.notifications.security.failed` (tag: tipo e tipo di errore) e
registrato nei log senza identificativi, e la richiesta prosegue; la riga di
`authentication_audit` resta la traccia durevole.

**Ripetizioni.** Le chiavi di origine rendono un hook o un evento ripetuto un
duplicato: `session:<id sessione>` per signed-in e
`<tipo di evento>:<chiave del soggetto>:<tick di OccurredAt>` per gli eventi,
più la chiave del soggetto dello staff per i tipi di impersonificazione, così
due impersonificazioni terminate da una stessa cascata nello stesso istante
restano due avvisi.

La posta obbligatoria non ha l'intestazione `List-Unsubscribe` e i tipi opt-in
non inviano posta.
