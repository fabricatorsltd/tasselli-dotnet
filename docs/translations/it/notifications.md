# Contratti delle notifiche

Prevista per la **0.32.0**. Questa pagina elenca i contratti di
`Tasselli.Application.Notifications`: le porte che il prodotto implementa, il
registro dei tipi, la grammatica delle chiavi, le opzioni e i codici di errore,
e lo store di `Tasselli.Infrastructure.Notifications`: le tabelle, il writer,
le letture dell'inbox e la memorizzazione delle preferenze. Il dispatcher,
l'hub e le route HTTP che li usano non sono ancora in questa build; la pagina
diventa la guida completa quando arrivano.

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
| `notification_digests` | Le mail di digest per soggetto, scope e periodo |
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
(`X-Session-CSRF`) prima che la route venga eseguita, e il corpo di una
scrittura deve essere un oggetto JSON di al massimo 8 KiB. `scope` è un valore
della query; uno scope mancante, ripetuto, malformato o `tasselli:` risponde
404.

| Metodo e percorso | Corpo | Risposta |
| --- | --- | --- |
| `GET /notifications?scope=&after=&limit=` | | 200 `{ items: [{ id, type, tone, title, text, link, locale, createdAt, read }], unread, unreadCapped, nextAfter }`; `limit` da 1 a 50, predefinito 20; `after` è il `nextAfter` precedente |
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

| Esito | L'errore di invocazione che il client legge | Azione del client |
| --- | --- | --- |
| Scope malformato o `tasselli:`, lettore null | `An unexpected error occurred invoking 'Watch' on the server. HubException: Notifications.Denied` | Fermarsi |
| Un secondo `Watch` entro 2 secondi, una porta del lettore che lancia un'eccezione o impiega più di 5 secondi | `An unexpected error occurred invoking 'Watch' on the server. HubException: Notifications.Unavailable` | Riprovare con jitter |

Entrambi i rifiuti lasciano i gruppi precedenti. Un lettore con un soggetto o un
gruppo non validi interrompe la connessione. Confronta il codice alla fine del
messaggio.
