# Notifiche

Le notifiche danno a ogni persona un'inbox per
scope del prodotto con un conteggio dei non letti, posta immediata o raccolta in
un digest, un avviso in tempo reale quando arriva qualcosa di nuovo, una push
su telefoni e browser se la attivi, preferenze per tipo e canale e una disiscrizione con
un clic in ogni mail da cui una persona può uscire. Tasselli le memorizza e le consegna; il tuo
prodotto decide chi viene notificato, cosa dice il testo e che aspetto ha
l'inbox.

Questa guida segue l'ordine in cui la costruisci, a partire da
[come si compongono le parti](/tasselli-dotnet/0.41.0/en/notifications#how-it-fits-together) e dalla
[configurazione](/tasselli-dotnet/0.41.0/en/notifications#set-up): tipi, porte e store, pubblicazione,
lettura, consegna, disiscrizione, avvisi di sicurezza, database per tenant e
cancellazione. Finisce con una [lista di controllo prima della produzione](/tasselli-dotnet/0.41.0/en/notifications#go-live)
e il [riferimento](/tasselli-dotnet/0.41.0/en/notifications#reference).

Gli esistenti `IRealtimePublisher`, `NotificationAudience` e `RealtimeNotice`
sono tipi di instradamento realtime e non cambiano; i nuovi tipi si chiamano
`Inbox...` e `Notification...`.

## Come si compongono le parti

Cinque termini reggono il resto di questa guida.

| Termine | Significato |
| --- | --- |
| Scope | Un confine che il tuo prodotto possiede, come un'azienda o uno spazio di lavoro, scritto come stringa opaca. `tasselli:account` è lo scope di Tasselli per gli avvisi di sicurezza e viene unito a ogni scope che un'inbox legge |
| Tipo | Una chiave registrata come `helpdesk.ticket.assigned`, con una categoria, i valori predefiniti dei canali e le chiavi di catalogo di titolo e testo, a meno che [li porti ogni pubblicazione](/tasselli-dotnet/0.41.0/en/notifications#texts-in-the-publication) |
| App publisher | Il chiamante che pubblica, a cui sono concessi i prefissi di tipo che può usare |
| Pubblico | Un soggetto, oppure un gruppo che il tuo prodotto espande in soggetti |
| Canale | In-app (l'inbox e l'avviso in tempo reale), posta (immediata o digest) o [push](/tasselli-dotnet/0.41.0/en/notifications#push) su ogni telefono o browser |

Una pubblicazione viene scritta nella transazione del chiamante: la notifica, i
suoi testi nei locale dei destinatari e una consegna in attesa per ogni canale
che il tipo abilita. Un dispatcher che gira come servizio in background prende poi in
carico le consegne. Invia l'avviso in tempo reale, espande un gruppo, applica le
preferenze di ciascuna persona e accoda la posta tramite `IMailOutbox`. Le
letture dell'inbox (`INotificationInbox`, le route HTTP) e l'hub servono la
persona connessa; la route di disiscrizione serve un provider di posta.

| Pacchetto | Contiene |
| --- | --- |
| `Tasselli.Application` | I contratti e le porte in `Tasselli.Application.Notifications`, le opzioni, i codici di errore, il formattatore dei messaggi e le regole del plurale CLDR; nessuna persistenza |
| `Tasselli.Infrastructure` | La registrazione dei tipi, lo store, il writer, le letture dell'inbox, il dispatcher, la cancellazione delle notifiche e gli avvisi di sicurezza |
| `Tasselli.Notifications.AspNetCore` | Le route dell'inbox, l'hub in tempo reale e la route di disiscrizione con un clic |
| `Tasselli.Tenancy.EntityFrameworkCore` | Il router dei database per tenant che notifiche e audit trail condividono (vedi [database dei tenant](/tasselli-dotnet/0.41.0/en/tenant-databases)) |

Il tuo prodotto conserva quattro cose: le tre porte (chi può leggere, quale
tenant di catalogo vale, dove inviare la posta), i cataloghi di traduzione, le
route con le loro policy di autorizzazione e di rate limiting, e le schermate.
Il Kit SvelteKit serve le route dell'inbox al browser tramite
`@tasselli/sveltekit-bff/notifications` e risponde al prefisso di disiscrizione
con `@tasselli/sveltekit-bff/node-server` o
`@tasselli/sveltekit-bff/unsubscribe-worker` (vedi
[Disiscrizione con un clic](/tasselli-dotnet/0.41.0/en/notifications#one-click-unsubscribe)).

## Configurazione

1. Registra i tipi e le concessioni
   ([Registrare tipi e concessioni](/tasselli-dotnet/0.41.0/en/notifications#register-types-and-grants)).
2. Implementa `IInboxAccess`, `IInboxCatalogScope` e
   `IInboxRecipientDirectory` ([Porte](/tasselli-dotnet/0.41.0/en/notifications#ports)).
3. Mappa le undici tabelle in ogni database che contiene notifiche, genera la
   tua migrazione e chiama `AddTasselliNotifications<TContext>()`
   ([Store](/tasselli-dotnet/0.41.0/en/notifications#store)).
4. Aggiungi il dispatcher con `AddTasselliNotificationDispatcher<TContext>()`
   ([Consegna](/tasselli-dotnet/0.41.0/en/notifications#dispatch)). Senza di esso non parte nessun
   avviso in tempo reale né nessuna mail; l'inbox si legge comunque.
5. Mappa le route dell'inbox ([Route HTTP](/tasselli-dotnet/0.41.0/en/notifications#http-routes)) e,
   per una campanella in tempo reale, l'hub ([Hub in tempo reale](/tasselli-dotnet/0.41.0/en/notifications#realtime-hub)).
6. Quando un tipo non obbligatorio consente la posta, imposta le chiavi di
   disiscrizione e un'origine pubblica, mappa la route di disiscrizione e fai
   rispondere al suo prefisso fuori dalla tua applicazione web
   ([Disiscrizione con un clic](/tasselli-dotnet/0.41.0/en/notifications#one-click-unsubscribe)), e
   servi i template di posta ([Template di posta](/tasselli-dotnet/0.41.0/en/notifications#mail-templates)).
7. Facoltativo: [Push](/tasselli-dotnet/0.41.0/en/notifications#push),
   [Ritirare le notifiche](/tasselli-dotnet/0.41.0/en/notifications#withdraw-notifications),
   [Notifiche di sicurezza](/tasselli-dotnet/0.41.0/en/notifications#security-notifications),
   [Database per tenant](/tasselli-dotnet/0.41.0/en/notifications#per-tenant-databases) e
   [Cancellazione](/tasselli-dotnet/0.41.0/en/notifications#erasure).

Poi percorri la [lista di controllo prima della produzione](/tasselli-dotnet/0.41.0/en/notifications#go-live).

## Registrare tipi e concessioni

Ogni tipo che il prodotto pubblica viene registrato all'avvio, con le chiavi
del catalogo di traduzioni del titolo e del testo o con `PublisherTexts()`, e
concesso alle app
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
  canale che il tipo non abilita è sempre Off. L'in-app e la push accettano On
  e Off; la mail accetta Immediate, Daily, Weekly e Off.
- `InboxChannel.Push` parte da On dove è abilitato; il terzo argomento di
  `Defaults` dice altro. Cosa mostra il dispositivo è in
  [Push](/tasselli-dotnet/0.41.0/en/notifications#push).
- `Mandatory()` blocca i canali abilitati: in-app e push On, mail Immediate,
  mai in un digest. Un valore predefinito diverso viene rifiutato.
- `Sample` fornisce i parametri che il controllo dei pattern all'avvio
  formatta; i loro nomi sono i parametri dichiarati.
- `PublisherTexts()` al posto di `Catalog(...)` registra un tipo le cui
  [pubblicazioni portano i propri testi](/tasselli-dotnet/0.41.0/en/notifications#texts-in-the-publication).
  Un tipo con entrambi, o senza nessuno dei due, viene rifiutato.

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

Il prodotto implementa tre porte, e altre due per la
[push](/tasselli-dotnet/0.41.0/en/notifications#push). Tasselli non mette in cache nessuna delle loro
risposte.

| Porta | Risponde con |
| --- | --- |
| `IInboxAccess` | Il lettore di uno scope (soggetto, gruppi con `JoinedAt`, locale), l'espansione dei gruppi, quali soggetti o elementi sono visibili ora (`VisibleToAsync`, `VisibleItemsAsync`, `VisibleDigestItemsAsync`), i locale dei gruppi, i tipi visibili e gli scope selezionabili |
| `IInboxCatalogScope` | Il tenant del catalogo i cui override valgono per i tipi del prodotto in uno scope; null per i soli cataloghi di base |
| `IInboxRecipientDirectory` | Indirizzo (null: nessuna mail), locale e fuso orario IANA per soggetto |

Un membro di un gruppo vede le notifiche create a partire dall'istante in cui
è entrato nel gruppo.

## Store

`AddTasselliNotifications<TContext>()` registra il writer, `IInboxPublisher`,
`INotificationInbox`, il registro dei tipi con il suo controllo all'avvio
(anche senza tipi registrati) e, a meno che l'host non registri un proprio
router, come quello di `AddTasselliTenantDatabases`,
`AddTasselliSingleTenantDatabase<TContext>()`. L'host mappa le undici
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
| `notification_texts` | Titolo e testo per locale memorizzato, con la revisione del catalogo (null per i testi di una pubblicazione) |
| `notification_mentions` | I soggetti menzionati |
| `notification_reads` | Le letture singole e le rimozioni per soggetto |
| `notification_read_marks` | I watermark di "segna tutto come letto" per soggetto e scope |
| `notification_deliveries` | Una riga per canale, presa in carico dal dispatcher |
| `notification_recipients` | I destinatari mail di una consegna |
| `notification_digests` | Le mail di digest per soggetto, scope e periodo; l'autorità e l'id utente del soggetto finché il digest non finisce |
| `notification_preferences` | Le impostazioni memorizzate per soggetto, scope, tipo e canale |
| `notification_digest_settings` | Interruttore, ora e giorno della settimana del digest per soggetto e scope |
| `notification_unsubscribe_targets` | I bersagli dei token di disiscrizione; un bersaglio digest memorizza un tipo vuoto, così il suo indice univoco vale su ogni provider |

La [push](/tasselli-dotnet/0.41.0/en/notifications#push) aggiunge una dodicesima tabella,
`notification_pushes`, con una chiamata a parte. Un host senza push non la ha.
Altre due chiamate aggiungono a `notifications` una colonna nullable ciascuna: il
[trace id](/tasselli-dotnet/0.41.0/en/notifications#find-the-notifications-of-a-request) e la
[chiave di ritiro](/tasselli-dotnet/0.41.0/en/notifications#withdraw-notifications).

Le colonne dei soggetti contengono la chiave dell'account di
`AuthenticationRules.SubjectKey`. Gli istanti sono tick UTC. Le tabelle girano
su SQLite e PostgreSQL nei test e su SQL Server 2022 tramite la suite
`Category=Postgres`; il DDL di SQL Server è verificato senza indici filtrati.

## Pubblicare

Una pubblicazione è un evento per un pubblico in uno scope. Il writer la
aggiunge alla tua transazione, il publisher la salva per conto proprio e il
dispatcher la consegna dopo.

### Pubblicazione

`InboxPublication(Scope, PublisherApp, Type, Audience, SourceKey)` porta un
tono, i parametri, un link, un attore (escluso dal pubblico), al massimo 8
menzioni, una durata facoltativa e, per un tipo con `PublisherTexts`, i suoi
testi. `InboxAudience.ForSubject` e
`InboxAudience.ForGroup` costruiscono il pubblico. `IInboxPublisher` pubblica
e salva nel proprio contesto e risponde `Duplicate = true` per una chiave di
origine già pubblicata dalla stessa app nello stesso scope.

### Scrivere una pubblicazione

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
   concesso all'app, testi adatti al tipo, parametri, link, attore, al massimo
   8 menzioni, durata e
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
   cataloghi di base. Un tipo con `PublisherTexts` qui non interroga porte e
   non legge cataloghi.
5. `PublishBudget`, se impostato: oltre il budget lancia `ActionLimit.Exceeded`
   prima di aggiungere qualcosa. Una pubblicazione il cui pattern predefinito
   fallisce non consuma budget, e gli avvisi di sicurezza di Tasselli e le mosse
   dei workflow non lo consumano mai. Il budget è per app publisher, non per
   scope: uno scope molto attivo può usare tutto il budget di un'app, un
   compromesso accettato che mantiene il limitatore su una sola chiave.
   L'`IActionLimiter` registrato memorizza l'acquisizione nel proprio storage,
   quindi non viene annullata con la transazione del chiamante.
6. Le righe: la notifica, i suoi testi e le menzioni, e una consegna in attesa
   per ogni canale che il tipo abilita.

Un link è un percorso che inizia con un solo `/` (senza `//`, `\`, caratteri di
controllo o di formato), oppure un URL `https` senza informazioni utente la cui
origine è in `AllowedLinkOrigins`.

### Trovare le notifiche di una richiesta

Un'altra chiamata sul modello conserva su ogni notifica il trace id della richiesta:

```csharp
modelBuilder.ApplyTasselliNotifications(schema: "notify");
modelBuilder.ApplyTasselliNotificationTraceId();
```

Genera la migrazione: aggiunge a `notifications` la colonna nullable `TraceId` (32
caratteri) e il suo indice. Applicala prima di distribuire il codice con la chiamata, in
ogni database che contiene notifiche, e su una tabella grande costruisci l'indice online.
La colonna è una proprietà shadow, quindi la leggi nel tuo contesto:

```csharp
NotificationRecord[] found = await db.Set<NotificationRecord>()
    .Where(row => EF.Property<string?>(row, "TraceId") == traceId)
    .ToArrayAsync(ct);
```

- **Ciò che viene salvato** è il trace id W3C dell'activity corrente quando pubblichi,
  come per la [posta in coda](/tasselli-dotnet/0.41.0/en/background-work#find-the-mail-of-a-request). Una chiave
  sorgente già pubblicata conserva l'id della prima pubblicazione.
- **Una mail creata dalla notifica** ne prende l'id quando anche la outbox ha la colonna,
  e nessuno senza questa. Non prende mai la traccia del dispatcher.
- **Un digest** ha molte origini, quindi la sua mail non ha un id. Ogni notifica che
  contiene conserva il proprio.
- **Nessuno fuori dall'host lo vede.** L'inbox, le sue route e l'hub non lo
  restituiscono. La [cancellazione](/tasselli-dotnet/0.41.0/en/notifications#erasure) lo azzera sulle notifiche
  che conserva, e alla fine della durata sparisce con la notifica.

Senza la chiamata non viene salvato nulla e nessun errore lo segnala: le mail create dalle
notifiche semplicemente non hanno un id. La chiamata genera un errore quando esiste già
una tua colonna `TraceId`.

### Ritirare le notifiche

Un ordine viene annullato, e ciò che hai pubblicato su di esso non è più vero. Dai a ogni
pubblicazione che lo riguarda la stessa `WithdrawalKey`, e ritirale tutte con una chiamata.

Aggiungi un'altra chiamata al modello e genera la migrazione:

```csharp
modelBuilder.ApplyTasselliNotifications(schema: "notify");
modelBuilder.ApplyTasselliNotificationWithdrawal();
```

Aggiunge a `notifications` la colonna nullable `WithdrawalKey` (64 caratteri) e il suo
indice. Applicala prima di distribuire il codice con la chiamata, in ogni database che
contiene notifiche, e su una tabella grande crea l'indice online. Le notifiche che c'erano
già non hanno una chiave e non si possono ritirare.

```csharp
await writer.PublishAsync(
    new InboxPublication(scope, "shop", "shop.order.shipped", audience, $"shipped-{order.Id}")
    {
        WithdrawalKey = $"order-{order.Id}",
    },
    db, ct);

// Later, in the transaction that cancels the order:
order.Cancel();
await writer.WithdrawAsync(scope, "shop", $"order-{order.Id}", db, ct);
await db.SaveChangesAsync(ct);
```

`WithdrawAsync` funziona come una pubblicazione: modifica il tuo contesto, e non succede
nulla finché non salvi e confermi. Risponde quante notifiche ritira. Chiamarla due volte,
o per una chiave che non ha nulla, non cambia nulla. Raggiunge solo ciò che la stessa app
ha pubblicato nello stesso scope, e la chiave si confronta in modo esatto, maiuscole
comprese.

La chiave sorgente non può farlo: indica una sola pubblicazione, mentre la chiave di ritiro
indica ciò di cui parlano.

Quando il ritiro è confermato:

- **Inbox.** Le notifiche non sono più in nessun elenco e in nessun conteggio, anche quelle
  già lette. Le inbox aperte ricevono un avviso [realtime](/tasselli-dotnet/0.41.0/en/notifications#realtime) e
  leggono di nuovo.
- **Non ancora inviato.** Una mail, una voce di digest o una push in attesa non parte. Una
  mail che attende nell'outbox viene ripresa con `IMailOutbox.CancelAsync`; un tuo outbox
  che lì lancia `NotSupportedException` la invia comunque.
- **In corso di invio.** Ciò che sta partendo in quel momento può ancora uscire: una push a
  un dispositivo, una mail, o un blocco di al massimo 50 mail dirette all'outbox, che poi
  vengono riprese come sopra. Una mail resta nell'outbox se il processo si è fermato tra
  l'accodamento e la registrazione del suo id.
- **Inviato.** Una push già mandata viene
  [tolta dai dispositivi](/tasselli-dotnet/0.41.0/en/notifications#take-a-push-off-the-devices), per quanto il
  telefono lo permette. Una mail già consegnata non si richiama. Nemmeno una mail di digest
  già nell'outbox, perché porta anche altre notifiche.

Una pubblicazione dopo il ritiro è una notifica nuova, con la stessa chiave di ritiro e
anche con la stessa chiave sorgente, pure nello stesso salvataggio. Finché il ritiro non è
confermato la vecchia chiave sorgente è occupata: una pubblicazione che la usa da un'altra
transazione risponde `Duplicate = true`, e non viene ripetuta dopo. Tra le due decide
l'ordine delle conferme: una pubblicazione confermata dopo che il ritiro ha letto le righe
non viene ritirata.

La chiamata carica nel tuo contesto le notifiche della chiave, quindi una chiave indichi una
cosa sola, non un intero cliente. Se la cancellazione di un soggetto ne elimina una tra la
chiamata e il tuo salvataggio, il salvataggio lancia `DbUpdateConcurrencyException`. Esegui di
nuovo la transazione su un contesto nuovo, o dopo `db.ChangeTracker.Clear()`: il vecchio
contesto contiene ancora la riga eliminata. La conservazione non interferisce, perché con la
colonna aspetta un'ora dopo la scadenza di una notifica. La colonna contiene un hash
di scope, app e chiave. Senza la chiamata al modello, una pubblicazione con una chiave e
`WithdrawAsync` lanciano `InvalidOperationException`.

### Testi

Questa sezione riguarda i tipi con un catalogo; per gli altri vedi
[Testi nella pubblicazione](/tasselli-dotnet/0.41.0/en/notifications#texts-in-the-publication).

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
di qualsiasi età e `tasselli.notifications.stale_catalogs` lo conta. La cache
contiene al massimo 1.024 voci; oltre, vengono scartate prima quelle non
richieste negli ultimi 10 minuti, poi le meno usate di recente, e una chiave
scartata non ha un ultimo snapshot valido da servire se la sorgente poi fallisce.

All'avvio l'host formatta i pattern di base di ogni tipo con un catalogo in ogni
locale configurato con il `Sample` del tipo. Un errore nel locale predefinito
ferma l'avvio; uno in un altro locale registra un avviso e incrementa
`tasselli.notifications.start_check_warnings`, perché le pubblicazioni
ripiegano. Il controllo segnala anche un parametro dichiarato nel campione che
nessun pattern usa, segno di un apostrofo che ha inghiottito un segnaposto. Una
sorgente di cataloghi che carica in modo pigro può rispondere diversamente in
seguito; il controllo non copre quel caso. Le regole che i traduttori seguono
sono in [Scrivere pattern per i traduttori](/tasselli-dotnet/0.41.0/en/notifications#write-patterns-for-translators).

I pattern usano il formattatore dei messaggi (segnaposto con nome e selezione
del plurale, vedi [presentazione e localizzazione](/tasselli-dotnet/0.41.0/en/presentation-localization#notification-message-formatter))
con `NotificationOptions.PluralRules`, per impostazione predefinita la tabella
CLDR generata; l'host si ferma all'avvio quando un locale configurato non ha
una regola del plurale.

### Testi nella pubblicazione

Alcuni testi non stanno in un catalogo, perché vengono scritti mentre l'applicazione è in
funzione: per esempio un amministratore ne scrive uno per ogni passo di un flusso di
lavoro. Registra il tipo con `PublisherTexts()` e passa i testi con ogni pubblicazione:

```csharp
services.AddTasselliNotificationTypes(types => types
    .Add("helpdesk.workflow", t => t
        .PublisherTexts()
        .Allow(InboxChannel.InApp, InboxChannel.Mail))
    .Grant("helpdesk", "helpdesk."));

var publication = new InboxPublication(scope, "helpdesk", "helpdesk.workflow", audience, sourceKey)
{
    Texts =
    [
        new InboxPublicationText("en", "Closed: Printer on fire", "Ada closed the ticket."),
        new InboxPublicationText("it", "Chiuso: Stampante in fiamme", "Ada ha chiuso il ticket."),
    ],
};
```

- **Locale.** Un testo per ogni locale, ognuno tra quelli di `NotificationOptions.Locales`,
  e uno nel locale predefinito. Vengono memorizzati tutti, qualunque siano i locale dei
  destinatari. Chi legge in un locale senza testo riceve quello del locale genitore, poi
  quello predefinito.
- **Testo semplice.** Il writer non sostituisce segnaposto: `{name}` resta com'è. I
  `Params` sono memorizzati come per ogni tipo, ma non cambiano il testo. Scrivi i valori
  nel testo prima di pubblicare.
- **Limiti.** Come per un pattern formattato: un titolo è una riga di al massimo 160
  caratteri, un testo ne ha al massimo 1.000, i caratteri di controllo vengono tolti e un
  testo più lungo viene tagliato e finisce con `...`.
- **Rifiutati** con `ArgumentException`, prima di leggere qualsiasi cosa: una pubblicazione
  di questo tipo senza testi, senza il locale predefinito, con un locale non configurato o
  presente due volte, o con un titolo vuoto. Lo è anche una pubblicazione con testi per un
  tipo che ha un catalogo.

Preferenze, digest, segnale realtime e mail funzionano come per ogni tipo. Il controllo
all'avvio non ha pattern da verificare per esso. L'host registra comunque un
`ITranslationCatalogSource`, anche quando ogni tipo ha `PublisherTexts`.

### Scrivere pattern per i traduttori

I traduttori scrivono i pattern nel tuo catalogo, quindi le regole del
[formattatore dei messaggi di notifica](/tasselli-dotnet/0.41.0/en/presentation-localization#notification-message-formatter)
arrivano fino a loro. Dai loro queste indicazioni:

- Usa i segnaposto che il tipo dichiara e nessun altro. Il `Sample` di un tipo
  ne nomina i parametri; un pattern che richiede un parametro che il publisher
  non ha passato fa fallire la pubblicazione nel locale predefinito, mentre negli
  altri locale ripiega sul candidato successivo.
- Scrivi i plurali con `plural` e sempre con un ramo `other`, come in
  `{n, plural, one {# file} other {# file}}`. Un ramo esatto `=0` vince su una
  categoria. Le lingue con più di due categorie hanno bisogno di rami propri:
  non riusare la coppia dell'inglese.
- Un apostrofo davanti a un segnaposto lo inghiotte: in `l'{name}` apre un
  tratto tra apici. Scrivi `l''{name}` oppure usa l'apostrofo tipografico
  U+2019, che è testo semplice. Un apostrofo altrove, come in `dell'ordine`,
  non richiede escape. Il controllo all'avvio segnala un parametro dichiarato
  che nessun pattern usa.
- Esistono solo segnaposto con nome e `plural`: niente date, numeri, `select`
  o ordinali. Formatta una data o un numero nel tuo prodotto e passalo come
  stringa.
- Passa il numero di un plurale come numero JSON, non come stringa.
- I pattern sono testo semplice per l'interfaccia, e il template di posta li
  codifica per l'HTML. Un titolo è una riga di al massimo 160 caratteri e un
  testo mantiene gli a capo fino a 1000; un valore di parametro è tagliato a
  120 caratteri. Tieni markup e link fuori dal pattern: il link è un campo a
  parte.
- Il valore di un parametro entra nel testo così com'è, anche nella posta. Controlla un
  valore scritto da una persona, come un nome, dove la persona lo scrive: la lunghezza,
  e che non contenga un indirizzo web. Oppure pubblica un valore tuo.
- Fornisci le chiavi per ogni locale di `NotificationOptions.Locales`. Una
  chiave mancante ripiega sul locale padre, poi sul locale predefinito, e conta
  su `tasselli.notifications.text_fallbacks`.

Gli sviluppatori verificano il catalogo con il controllo all'avvio (vedi
[Testi](/tasselli-dotnet/0.41.0/en/notifications#texts)): formatta il `Sample` di ogni tipo in ogni
locale configurato, ferma l'avvio per il locale predefinito e avvisa per gli
altri.

## Leggere l'inbox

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
  dell'account non è mai visibile. Gli scope e le chiavi dei gruppi si confrontano in
  modo esatto, anche su un database che ignora le maiuscole, nella pagina, nel conteggio
  dei non letti e nei segni di lettura.
- `ListAsync`: dalla più recente per istante di creazione, con l'id che
  scioglie i pareggi sul provider, da 1 a 50 per pagina. Il cursore contiene
  una posizione per indice di database, così lo store dello scope e lo store
  dell'account scorrono in modo indipendente. `Unread` conta fino a 999.
- `MarkReadAsync`: una riga di lettura nel database che contiene la notifica,
  idempotente; un id non visibile lancia `Notifications.NotFound`.
- `RemoveAsync`: toglie una notifica visibile dall'inbox del lettore, per sempre. Gli altri
  di un gruppo la conservano. Da quel momento è come una già letta: nessun digest la porta
  e nessuna push in attesa parte, mentre una mail immediata parte comunque. Una push già
  mandata viene [tolta dai dispositivi](/tasselli-dotnet/0.41.0/en/notifications#take-a-push-off-the-devices) di quella
  persona, e lo si chiede dopo aver salvato la rimozione: se tra le due cose qualcosa fallisce, la
  chiamata lancia un'eccezione e una nuova chiamata lo chiede ancora. Rimuoverla di
  nuovo non cambia nulla; un id non visibile lancia `Notifications.NotFound`. Una
  obbligatoria lancia `Notifications.Mandatory` finché la persona non l'ha letta. Non
  serve una migrazione.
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
    options.AddPolicy("inbox", http => /* a partition per subject */));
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
| `POST /notifications/{id}/remove?scope=` | `{}` | 204, idempotente; 404 se non visibile o non è un id; 409 `Notifications.Mandatory` per una obbligatoria non ancora letta |
| `POST /notifications/read-all?scope=` | `{}` | 204 |
| `GET /notifications/scopes` | | 200 `{ scopes: [{ scope, label }] }` da `IInboxAccess.ScopesAsync` |
| `GET /notifications/preferences?scope=` | | 200 `{ digest: { enabled, hour, weekday }, types: [{ type, category, mandatory, channels: { inApp, mail } }] }` |
| `PUT /notifications/preferences/{type}?scope=` | `{ channel, setting }` | 204; 400 `Notifications.InvalidSetting`; 409 `Notifications.Mandatory`; 404 per un tipo non visibile |
| `PUT /notifications/preferences/digest?scope=` | `{ enabled, hour, weekday }` | 204; 400 fuori intervallo |

In una [impersonificazione dello staff](/tasselli-dotnet/0.41.0/en/strong-authentication#impersonate-a-user-as-staff)
le cinque scritture rispondono 409 `Impersonation.ActorRefused` con l'azione
`tasselli.notifications`; le letture funzionano.

`tone` è `info`, `success`, `warning` o `error`; `channel` è `inApp`, `mail`
o `push`; `setting` è `on` o `off` per `inApp` e `push`, e `immediate`, `daily`,
`weekly` o `off` per `mail`. `channels` ha anche `push` per un tipo che la
abilita, e solo per quello. Altre grafie e i numeri rispondono 400. Un corpo 200 è il `value`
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

Un browser raggiunge l'hub tramite il relay realtime del BFF (vedi
[Servire hub realtime tramite il BFF](/tasselli-dotnet/0.41.0/en/bff-authentication#serve-realtime-hubs-through-the-bff)),
e il Kit chiama `Watch(scope)` dopo ogni connessione. Un avviso inviato mentre
una connessione era interrotta va perso, quindi il client rilegge l'inbox dopo
ogni riconnessione. Un prodotto che non può usare il relay può leggere gli
stessi avvisi come server-sent events: `notifications.stream` del Kit apre una
connessione all'hub per ogni stream e ripubblica ogni avviso `inbox`.

## Consegna

`AddTasselliNotificationDispatcher<TContext>()` registra il dispatcher in
background sopra `AddTasselliNotifications<TContext>()`. Esegue un passaggio
per ogni database del router (`TenantDatabasePasses`, al massimo
`Parallelism` database alla volta) e aggiunge a `TContext` un segnale di
lavoro: un salvataggio che conferma righe di consegna fa passare subito quel
database sul nodo che pubblica. Gli altri nodi trovano il lavoro con il
polling, al massimo `IdleInterval` dopo.

Un database i cui contesti sono di un altro tipo di `DbContext`, come un
database dell'account, riceve lo stesso segnale con
`AddTasselliNotificationWorkHint<TOtherContext>()`, chiamato dopo la
registrazione del dispatcher. Per opzioni di contesto costruite a mano,
aggiungi come interceptor il `NotificationWorkHintForwarder` registrato:

```csharp
services.AddTasselliNotificationWorkHint<AccountDbContext>();
// Or: options.AddInterceptors(
//     provider.GetRequiredService<NotificationWorkHintForwarder>());
```

```csharp
services.AddTasselliNotificationHub(); // the realtime channel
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

Un passaggio prende fino a `BatchSize` consegne realtime in attesa, ciascuna con una sola
istruzione da Pending a Done (quella di un ritiro resta Leased finché non sono chieste le
[rimozioni](/tasselli-dotnet/0.41.0/en/notifications#take-a-push-off-the-devices) delle sue push), poi invia un
`InboxNotice` per ogni riga presa tramite l'`IInboxRealtimeChannel` registrato, entro
`PublishTimeout`. L'avviso indica lo scope, il tipo di destinatario e la sua chiave
memorizzata per l'instradamento del canale; l'unico valore destinato al client è `V`, un
valore casuale a 64 bit nuovo per ogni avviso, mai un contatore, un id o un tipo. Un invio
fallito viene contato (`tasselli.notifications.realtime.failed`) e mai ripetuto: il
realtime arriva al massimo una volta e il client rilegge l'inbox. Dopo un invio che va in
timeout (o un canale che ignora il token e supera `PublishTimeout`), il resto del gruppo
viene contato come fallito senza invio, così un canale bloccato non trattiene il passaggio.
Un avviso più vecchio di `RealtimeBacklog` diventa Dropped senza invio. Un host che esegue
il dispatcher senza l'hub (e senza un proprio canale) prende gli avvisi e li conta
(`tasselli.notifications.realtime.unsent`) senza inviarli.

### Posta

Un passaggio prende una consegna di posta (Pending, oppure Leased con il lease
scaduto), aggiunge un tentativo ed esegue una pagina della sua espansione; il
database viene ripassato subito finché l'espansione ha pagine. Una pagina di una
notifica obbligatoria va per prima in ogni passaggio, anche mentre è in corso un
gruppo numeroso. La mail attende poi nell'outbox con tutta l'altra posta: imposta
`MandatoryTemplateKey`, salva un template con quella chiave per l'app `tasselli` e
assegnale una [corsia](/tasselli-dotnet/0.41.0/en/background-work#keep-places-for-urgent-mail). Finché lo
store non ce l'ha, la mail non parte: l'outbox riprova con un avviso nel log e, dopo
`MaxAttempts`, l'elemento finisce Failed. Una pagina:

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
   ancora (vedi [Digest](/tasselli-dotnet/0.41.0/en/notifications#digest)). Un nuovo tentativo trova le righe di
   quello precedente e ne riusa gli id.
4. Accoda i destinatari Immediate a gruppi di 50, rinnovando il lease prima di
   ogni gruppo. L'outbox EF scrive un gruppo in una sola transazione e, se il
   gruppo fallisce, passa a una mail alla volta; con un tuo `IMailOutbox` o
   `IMailOutboxWriter` ogni destinatario è una chiamata a
   `EnqueueAndSaveAsync`, segnata prima della successiva. Ogni mail ha
   `DeduplicationKey = "tn:" + recipientId`, il template
   `NotificationMailTemplates.NotificationKey` dell'app
   `NotificationMailTemplates.AppId`, il testo memorizzato nella prima lingua
   della catena di fallback della lingua della directory e un modello con
   `Title`, `Text`, `Link`, `Tone` e `ProductName`, mai i parametri. Un link
   relativo diventa assoluto con `PublicOrigin` e senza viene omesso. Per un
   tipo non obbligatorio vengono prima scritti i target di disiscrizione del
   lotto e ogni mail porta i suoi header di disiscrizione con un clic (vedi
   [Disiscrizione con un clic](/tasselli-dotnet/0.41.0/en/notifications#one-click-unsubscribe)). Un destinatario senza indirizzo, o con uno che l'outbox rifiuta, è Skipped;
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
  watermark di lettura totale) o che sono scaduti vengono scartati, come quelli il
  cui tipo il soggetto ha intanto messo su Off per la posta. Poi una
  chiamata a `IInboxAccess.VisibleDigestItemsAsync` tiene gli elementi che il
  soggetto può vedere ora (ognuno arriva con tipo, origine e link; di base chiede a
  `VisibleItemsAsync`) e una a `IInboxRecipientDirectory` fornisce
  indirizzo e lingua. Senza elementi rimasti, o senza indirizzo, il digest è
  Skipped. Altrimenti viene scritto il target di disiscrizione dal digest
  dello scope (vedi [Disiscrizione con un clic](/tasselli-dotnet/0.41.0/en/notifications#one-click-unsubscribe)), il lease viene rinnovato con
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

### Push

Un tipo che abilita la push raggiunge ogni telefono e browser di una persona con il titolo, il
testo, il link e l'id della notifica, nella lingua di quella persona. Non cambia
nulla per un host in cui nessun tipo la abilita.

1. Abilita il canale sui tipi che ne hanno bisogno:

```csharp
.Add("helpdesk.ticket.assigned", t => t
    .Catalog("helpdesk", "notify.ticket.assigned.title", "notify.ticket.assigned.text")
    .Allow(InboxChannel.InApp, InboxChannel.Push)
    .PushTitleOnly())
```

2. Chiama `modelBuilder.ApplyTasselliNotificationPush(schema: "notify")` accanto a
   `ApplyTasselliNotifications`, in ogni database che contiene notifiche, database
   dell'account compreso, e genera la migrazione.
3. Registra le due porte come servizi:

| Porta | Cosa fa |
| --- | --- |
| `IInboxPushDevices` | `FindAsync` risponde con i dispositivi di una pagina di persone in uno scope, ciascuno come stringa tua; `ForgetAsync` ne rimuove uno che non esiste più |
| `IInboxPushSender` | Manda una `InboxPush` a un dispositivo e risponde `Sent`, `Gone`, `Retry` o `Refused` |

Per i telefoni e i browser tenuti da Tasselli chi invia è già pronto: vedi
[Mandare le notifiche ai telefoni](/tasselli-dotnet/0.41.0/en/sending-push#send-the-notifications-to-phones).

L'host non parte se un tipo abilita la push e manca una porta o la tabella. Un
database che all'avvio non si apre viene scritto nel log e non controllato.

**Cosa possono leggere gli altri.** Una push passa da Apple, da Google o dal
servizio push di un browser, che la riceve cifrata, e un dispositivo bloccato la mostra a chi lo ha in mano. Se non dici altro porta titolo e testo. Per
un tipo con contenuti riservati scegli una di queste:

- `PushTitleOnly()` lascia fuori il testo.
- `PushText(...)` mostra un testo fisso al posto di tutti e due, come "Hai un nuovo
  messaggio". Dai un `InboxPublicationText` per ogni locale; quello predefinito è
  obbligatorio.

L'id, il tipo e il link sono sempre nella push. Il link è quello della
pubblicazione, quindi tieni fuori segreti e nomi.

**Come viene mandata.** Il dispatcher legge il pubblico a pagine, come per la posta,
e scrive una riga per ogni dispositivo in `notification_pushes`. Ogni riga ha il suo
stato, quindi un nuovo tentativo dopo che un dispositivo è fallito non raggiunge di
nuovo gli altri. La scrittura delle righe e l'invio girano separati da realtime, posta,
digest e conservazione: un archivio dei dispositivi o un provider bloccato non li
trattiene.

- Prima di ogni invio, nuovi tentativi compresi, il dispatcher salta una notifica già
  letta, rimossa o [ritirata](/tasselli-dotnet/0.41.0/en/notifications#withdraw-notifications), una persona che ha
  spento la push, un dispositivo che `FindAsync` non restituisce più e una persona che non
  può più vedere la notifica. Chiede `IInboxAccess.VisibleToAsync` una volta per ogni
  notifica delle push che prende insieme, entro `PushTimeout`. Se fallisce non parte nulla, e la push si
  ritenta come dopo un `Retry`.
- Di un database partono insieme al massimo 20 push per nodo. Quando una
  finisce, altre iniziano entro un attimo. 5 di questi posti sono per le push più nuove mai tentate, così una nuova non
  aspetta dietro a molte bloccate. C'è un limite: Tasselli non sa a quale provider appartiene
  un dispositivo, quindi se le push nuove per un provider bloccato arrivano più in fretta di
  quanto scadano, possono riempire anche quei 5 posti e rallentare le altre. Un nuovo
  tentativo non ha un posto riservato: aspetta dietro alle push più vecchie. E a ogni
  `PushTimeout` il nodo smette di prendere push del database finché quelle in corso non
  finiscono, quindi una bloccata può trattenere le altre fino a circa un altro `PushTimeout`.
  Un `PushTimeout` più breve riduce tutto questo.
- Quando si scrivono le righe, le tue porte hanno un solo `PushTimeout` per ogni pagina di
  al massimo 200 persone. Una pagina che dura di più si ritenta dopo `Lease`.
- La tabella tiene lo SHA-256 della stringa del dispositivo, non la stringa. Quindi
  `FindAsync` deve rispondere sempre con lo stesso testo per lo stesso dispositivo.
- `Retry` e un invio che lancia o supera `PushTimeout` si ritentano dopo 15 secondi,
  poi ogni volta dopo il triplo, o dopo l'attesa indicata nella risposta quando è più
  lunga. I tentativi sono al massimo 6.
- `Gone` chiama `ForgetAsync` una volta. `Refused` chiude solo quella push.
- Una push viene scartata `PushMaxAge` dopo la pubblicazione, 1 ora se non dici
  altro, o quando la notifica scade. Lo stesso istante è l'`ExpiresAt` dell'invio.

Una push può arrivare due volte, per esempio se un processo si ferma tra l'invio e la
sua registrazione. Tutte e due portano lo stesso `NotificationId` e lo stesso
`CollapseId`, così il dispositivo o la tua app può sostituire la prima. Le
[notifiche di sicurezza](/tasselli-dotnet/0.41.0/en/notifications#security-notifications) di Tasselli non
vanno in push.

### Push urgenti

Alcune push aspettano la persona adesso e poco dopo non valgono più nulla, come la richiesta di
approvare un accesso. Dillo sul tipo:

```csharp
.Add("shop.signin.approve", t => t
    .PublisherTexts()
    .Allow(InboxChannel.Push)
    .PushUrgent())
```

- **Sul telefono.** La push chiede di superare una full immersion e il riepilogo programmato di un
  iPhone, e su Android e in un browser la tua app può darle un canale suo. Una parte tocca all'app:
  vedi [Mostrare una push urgente](/tasselli-dotnet/0.41.0/en/sending-push#show-an-urgent-push).
- **Nell'invio.** Non aspetta le push ordinarie che ha davanti. L'espansione prende la sua pagina
  per prima a ogni passaggio, e la manda un ciclo suo, con altri 20 posti per ogni database su un
  nodo. Questo ciclo gira solo quando un tipo è urgente. Restano due attese: una pagina
  dell'espansione già iniziata finisce prima, fino a un `PushTimeout` per una pagina obbligatoria e
  uno per una ordinaria se le tue porte si bloccano; e una push urgente il cui processo si è fermato
  viene ripresa dal ciclo ordinario, dopo `Lease`. Le push urgenti si aspettano tra loro.

Usala per ciò che succede adesso o entro un'ora, mai per novità o offerte. La prima volta che ne
arriva una, Apple spiega alla persona come funziona e le propone di spegnerla. La persona può farlo
in ogni momento, e da lì arriva come tutte le altre. Nulla te lo dice.

Urgente non vuol dire più breve: il tipo non ha un'età sua. `PushMaxAge` è un'opzione dell'host, per
tutti i suoi tipi. Se una richiesta vecchia non deve arrivare, abbassala per tutti, oppure
[ritira](/tasselli-dotnet/0.41.0/en/notifications#withdraw-notifications) la notifica quando la richiesta è finita.

Togli `PushUrgent` dall'ultimo tipo che lo ha solo quando nessuna push urgente aspetta: quelle
rimaste non partono.

Un tuo sender legge `InboxPush.Urgent`. I limiti di un handle contano anche le push urgenti.

### Togliere una push dai dispositivi

Una push resta nel centro notifiche di un telefono finché qualcuno non la toglie. Tasselli
chiede al telefono di toglierla quando:

- [ritiri](/tasselli-dotnet/0.41.0/en/notifications#withdraw-notifications) la notifica: sui dispositivi di tutti
  quelli che l'hanno ricevuta;
- una persona la rimuove con `RemoveAsync`, da un dispositivo qualsiasi o dal web: su tutti i
  dispositivi di quella persona.

Una notifica solo letta resta lì. Apple chiede al massimo due o tre push silenziose all'ora, e
le letture le consumerebbero.

È attivo per ogni host con la push. Il dispatcher chiama `IInboxPushSender.RemoveAsync` per
ogni push mandata, anche per una che stava partendo in quel momento. Un nuovo tentativo o
un arresto può ripetere la chiamata per la stessa push, quindi il tuo metodo deve
permetterlo. Con `AddTasselliPushNotifications` funziona per i telefoni dietro handle; un
tuo sender senza questo metodo risponde `Refused`, e la push resta. **Il resto lo deve fare
la tua app**: riceve una push silenziosa con la chiave `remove` e toglie la notifica. Il
codice è in [Togliere una notifica dal
telefono](/tasselli-dotnet/0.41.0/en/sending-push#take-a-notification-off-the-phone). Un'app che non conosce la
chiave potrebbe mostrare una notifica vuota: aggiorna prima l'app, oppure metti
`PushRemovalWindow` a zero, che spegne tutto questo.

**Non è garantito.** La nostra parte lo è: la richiesta è salvata nel database, insieme al
ritiro o prima che `RemoveAsync` ritorni, quindi un arresto non la perde. Una rimozione
viene ritentata come una push (6 tentativi) e finisce dopo un giorno. Cosa ne fa il telefono no:

| Dispositivo | Cosa può lasciare lì la notifica |
| --- | --- |
| iPhone | Il sistema decide quando svegliare l'app e può non farlo. Tiene solo la push silenziosa più recente tra quelle in attesa, quindi di più ritiri insieme può contarne uno. Non sveglia un'app che la persona ha chiuso a forza. |
| Android | Una push silenziosa ha priorità normale: un telefono che dorme la riceve quando si sveglia. |
| Browser | Non viene mandato nulla, perché una push che non mostra nulla può costare alla pagina la sua iscrizione. Una pagina aperta la chiude da sé. |

Fai quindi confrontare all'app il centro notifiche con l'inbox ogni volta che si apre.

Un iPhone spento o senza rete non riceve la rimozione più tardi. Apple tiene per lui una sola
push per app, e una rimozione potrebbe prendere il posto di una che la persona non ha ancora visto.

- Una push si può togliere per `PushRemovalWindow` dopo l'invio, 7 giorni se non dici altro. Per
  quel tempo la sua riga in `notification_pushes` tiene chi è la persona (autorità e id utente),
  che serve a `FindAsync`. Viene svuotata quando la rimozione finisce, e la riga viene eliminata
  alla fine della finestra.
- `FindAsync` viene chiamato di nuovo, quindi un telefono che la persona non ha più non riceve
  nulla. Chi può vedere la notifica e chi ha spento la push non si chiede: una rimozione non mostra
  nulla.
- Le rimozioni hanno un ciclo e 10 posti propri per ogni database su un nodo, quindi non prendono
  mai il posto di una push. Le 10 partono insieme, e le successive aspettano che siano finite tutte.
- Un ritiro segna le sue push 200 alla volta, quindi un gruppo grande non trattiene avvisi,
  push o altri ritiri. Se il database fallisce si riprova, finché il ritiro non ha un
  giorno.
- Quando `RemoveAsync` gira in un processo senza il dispatcher, la rimozione aspetta il
  passaggio successivo, al massimo `IdleInterval`. Se la chiamata fallisce, ripetila:
  chiede di nuovo la rimozione.
- Se un processo si ferma tra un invio e il suo segno, nessuno sa se la push è arrivata.
  Conta come una che può essere arrivata: se la sua notifica viene ritirata o rimossa,
  viene tolta anche lei, quando il `Lease` di quell'invio è finito, o al tentativo
  successivo se il provider ha chiesto di aspettare.
- Una push finita in timeout conta come non mandata. Se è arrivata lo stesso, resta lì.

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

Ogni database esegue la pulizia ogni `MaintenanceInterval`, a blocchi di `PurgeBatchSize`:
le notifiche scadute (un'ora dopo quando la [chiave di
ritiro](/tasselli-dotnet/0.41.0/en/notifications#withdraw-notifications) è mappata), e quelle ritirate un'ora dopo
la fine dell'ultima consegna, o un'ora dopo l'ultima rimozione, fino a circa due giorni più
tardi, se una push doveva essere [tolta da un
dispositivo](/tasselli-dotnet/0.41.0/en/notifications#take-a-push-off-the-devices), con testi, menzioni, letture,
consegne e righe dei destinatari; le consegne realtime un giorno dopo la fine; le push un
giorno dopo la scadenza, e quelle mandate alla fine di `PushRemovalWindow`; i digest
conclusi dopo 30 giorni; i target di disiscrizione scaduti; e, una volta al giorno per
database e nodo, le righe di lettura coperte dal watermark di lettura totale del soggetto.
I marker dell'outbox seguono `MailOutboxOptions.MarkerRetention`, che di default non
pulisce mai; tienilo almeno pari alla durata della notifica più la finestra dei tentativi
(per esempio 120 giorni), così un tentativo tardivo non può inviare due volte la stessa
mail.

## Disiscrizione con un clic

La posta di un tipo non obbligatorio, immediata o di digest, porta l'header
`List-Unsubscribe` della RFC 2369 con un URL https e l'header
`List-Unsubscribe-Post: List-Unsubscribe=One-Click` della RFC 8058. La posta
obbligatoria, avvisi di sicurezza di Tasselli compresi, non porta nessuno dei
due. L'URL è `PublicUnsubscribeOrigin` (o `PublicOrigin`) + `UnsubscribePath`
+ un token. Funziona grazie a tre parti: la route nel backend, un percorso
pubblico che raggiunge quella route senza passare dalla gestione dei form della
tua applicazione web, e un mittente che mantiene entrambi gli header in uscita.

### Mappare la route

```csharp
builder.Services.AddTasselliNotifications<AppDbContext>(options =>
    options.UnsubscribeKeys =
    [
        new(1, [.. Convert.FromBase64String(secrets["notifications:unsubscribe:1"])]),
    ]);
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddPolicy("unsubscribe", http => /* a partition per client address */);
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

### Dove deve puntare l'URL

I provider di posta inviano il form dai propri server, senza l'`Origin`
dell'app e senza cookie. SvelteKit rifiuta una POST così prima di ogni hook, e
disattivare il suo controllo dell'origine non è accettabile. Quindi l'URL nomina
un percorso a cui risponde qualcos'altro prima di SvelteKit, e quel qualcosa
inoltra alla route qui sopra. Ci sono tre configurazioni:

| Configurazione | Cosa risponde al prefisso pubblico | Quando usarla |
| --- | --- | --- |
| Node | `startNodeServer({ unsubscribe })` di `@tasselli/sveltekit-bff/node-server`, un pre-handler davanti ad adapter-node | L'app gira come server Node |
| Cloudflare Workers | `createUnsubscribeWorker` di `@tasselli/sveltekit-bff/unsubscribe-worker`, un Worker a sé su una route per il prefisso | L'app gira su Workers, il cui adapter non ha un entry personalizzato |
| Proxy | Un reverse proxy o una regola di edge che manda al backend solo il prefisso | Non usi nessun forwarder del Kit, o un proxy sta già davanti al backend |

Tre valori nominano lo stesso percorso e devono coincidere: `UnsubscribePath`
(ciò che l'URL della mail nomina), le opzioni `prefix` e `upstream` dei
forwarder e il pattern che dai a `MapTasselliNotificationUnsubscribe`. I valori
predefiniti sono `/notifications/unsubscribe/` e, per il pattern,
`/notifications/unsubscribe/{token}`. Cambiali insieme. Un proxy che non
riscrive i percorsi richiede che il prefisso pubblico e il pattern del backend
siano uguali.

I forwarder passano il metodo, il segmento del token (con il formato
controllato: `u1.`, poi 35 e 43 caratteri base64url), un `Content-Type` di
`application/x-www-form-urlencoded` o `multipart/form-data` e al massimo 8 KiB
di corpo. Aggiungono `X-Bff-Secret` e `X-Bff-Client-IP` e nient'altro: nessun
cookie, nessuna query string, nessun altro header. Ogni POST risponde con un
200 vuoto, tranne un 429 con `Retry-After` quando il backend limita il client.
Una GET non cambia nulla: il 303 del backend verso `PreferencesUrl` passa solo
quando il suo `Location` è un percorso locale o un URL `https` che non nomina
il backend, e qualsiasi altra cosa risponde 404. Imposta `PreferencesUrl` su
una pagina pubblica della tua app, mai su un host del backend.

La route resta anonima: il token è la sua unica credenziale. `X-Bff-Secret`
dimostra a `UseBffClientIp` l'indirizzo del client inoltrato; non protegge la
route, e una richiesta che arriva direttamente al backend con un token valido
ha lo stesso effetto.

Il rate limiter vede l'indirizzo del client che `UseBffClientIp` ricava.
Eseguilo prima di `UseRateLimiter` e imposta `Network:TrustBffClientIpHeader` e
`Network:BffClientIpSecret` sul segreto che i forwarder inviano come
`X-Bff-Secret` (vedi
[l'indirizzo client attendibile](/tasselli-dotnet/0.41.0/en/request-security#trusted-client-address)).
Senza, il limiter vede l'indirizzo del forwarder stesso, e un solo mittente può
esaurire il limite per tutti i destinatari.

### Distribuire su Node

Avvia l'app con il wrapper del Kit al posto di `build/index.js`, passando
`unsubscribe` con la configurazione del BFF. Il wrapper risponde al prefisso
prima dell'handler di adapter-node e inoltra al backend nominato in quella
configurazione.

- `prefix`, `upstream`, `tls` e `headers` sono opzioni di `unsubscribe`; i
  valori predefiniti coincidono con quelli del backend qui sopra.
- Dietro un reverse proxy, imposta `ADDRESS_HEADER` e `XFF_DEPTH` di
  adapter-node. Senza, ogni clic porta l'indirizzo del proxy e il limite del
  backend conta tutti i destinatari come un solo client. Una richiesta il cui
  header manca, o contiene meno indirizzi di `XFF_DEPTH`, non viene inoltrata:
  riceve lo stesso 200 vuoto e quella disiscrizione va persa.
- Il wrapper raggiunge il backend tramite la sua origine; un service binding
  non si può usare su Node. Quando `createBff` ha ricevuto una propria porta
  `send`, passa `tls` (o `realtime.tls`) e imposta `customSend`, altrimenti il
  wrapper esce con codice 1 all'avvio.
- Una build senza hub realtime passa `realtime: false`.

### Distribuire su Cloudflare Workers

adapter-cloudflare genera il Worker dell'app senza un entry personalizzato,
quindi pubblica il forwarder come Worker a sé, su una route per il prefisso del
tuo dominio personalizzato, per esempio
`app.example.com/notifications/unsubscribe/*`.

- Raggiunge il backend tramite il service binding che `BACKEND_BINDING` nomina,
  o all'origine del backend, e richiede le stesse variabili dell'app
  (`PUBLIC_ORIGIN`, l'origine del backend o il binding, `BFF_SECRET`, i locale).
- L'indirizzo del client è `CF-Connecting-IP`; una richiesta senza non viene
  inoltrata.
- Un host `*.workers.dev` non ha route. Un'app servita solo lì dà al Worker di
  disiscrizione un host proprio, e `PublicUnsubscribeOrigin` lo nomina.
- Non verificato: una route su un dominio personalizzato. Il forwarder è stato
  provato su un host `workers.dev` e in esecuzioni locali.

### Distribuire dietro un proxy

Un reverse proxy o una regola di edge può mandare al backend solo il prefisso.
L'URL della mail nomina l'origine pubblica, mai l'host del backend.

- Imposta `X-Bff-Secret` e `X-Bff-Client-IP` sulla richiesta inoltrata, a
  partire dall'indirizzo che si connette, e sostituisci qualsiasi valore inviato
  dal client. Il proxy tiene lo stesso segreto di `Network:BffClientIpSecret`,
  nel proprio secret store.
- Un proxy che non può aggiungere header ha bisogno di un proprio limite per
  client sul prefisso. Il limite del backend vede allora il proxy come un solo
  client, quindi allenta quella policy: una raffica di clic a cui si risponde con 429
  arriva al provider di posta come un fallimento e quelle disiscrizioni vanno
  perse.
- Non mettere il prefisso in cache. Le risposte portano `Cache-Control: no-store`.

### Verificare la distribuzione

Invia un token ben formato che nessuna chiave ha firmato (i forwarder rifiutano
un token malformato prima del backend) e leggi la risposta da fuori dalla tua
rete:

```bash
base=https://app.example.com/notifications/unsubscribe
token="u1.$(printf 'A%.0s' $(seq 35)).$(printf 'A%.0s' $(seq 43))"
curl -i -X POST --data 'List-Unsubscribe=One-Click' "$base/$token"
curl -i "$base/$token"
```

La POST risponde 200 con corpo vuoto e i tre header qui sopra; la GET risponde
303 verso `PreferencesUrl`, oppure 404 quando non è impostato. Non cambia nulla,
perché nessuna chiave ha firmato il token. Per provare che la richiesta ha
raggiunto la route, guarda `tasselli.notifications.unsubscribes` con esito
`Refused` salire di uno sul backend: se non si muove, ha risposto un forwarder
o l'applicazione web. Per provare un effetto, invia una mail di notifica a una
casella di prova, invia il form all'URL del suo header `List-Unsubscribe` e
leggi le preferenze: l'impostazione di posta del tipo è Off.

### Token

`u1.` + base64url(payload) + `.` + base64url(HMAC-SHA256), 82
caratteri. Il payload di 26 byte contiene l'id della chiave, l'indice dello
store del database (`TenantDatabase.Index`), l'id di una riga di
`notification_unsubscribe_targets` e l'istante di emissione in secondi Unix;
nessun soggetto, indirizzo, scope o tipo. Un token è accettato solo nella sua
grafia canonica, firmato da una chiave configurata con il suo id, emesso al
massimo 5 minuti avanti rispetto all'orologio e da meno di
`UnsubscribeTokenLifetime`, se nomina uno store che il router conosce e una
riga target non scaduta.

### Chiavi e rotazione

Tieni ogni segreto (almeno 32 byte casuali) nel secret
store. La prima chiave firma e tutte verificano. Per ruotare, metti la nuova
chiave per prima, tieni la vecchia dopo di lei per `UnsubscribeTokenLifetime`,
poi toglila; la posta firmata con una chiave tolta smette di funzionare.
L'avvio fallisce senza una chiave quando un tipo non obbligatorio consente la
posta, e in quel caso l'avvio del dispatcher fallisce senza
`PublicUnsubscribeOrigin` o `PublicOrigin`.

### Effetto

Un target di tipo imposta a Off l'impostazione di posta del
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

### Target

Una riga per (soggetto, scope, tipo) e una per il digest di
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

### Log

Il percorso contiene il token, quindi ogni posto che registra il percorso di una
richiesta contiene una credenziale finché il suo target non scade. Un token
trapelato può solo spegnere un tipo di posta o un digest per un soggetto in uno
scope (vedi Effetto qui sopra). Tasselli non lo scrive mai nei log: i suoi log
di richiesta e le sue tracce usano il template della route
(`/notifications/unsubscribe/{token}`), la route registra solo tipi di errore e
i log grezzi delle richieste del framework restano spenti a meno che tu imposti
`ObservabilityOptions.IncludeFrameworkRequestLogs` (vedi
[le regole di divulgazione](/tasselli-dotnet/0.41.0/en/observability#disclosure-is-intentional)). Ciò
che aggiungi tu sta a te oscurarlo:

- Il log di hosting di ASP.NET Core (`Microsoft.AspNetCore.Hosting.Diagnostics`)
  scrive il percorso grezzo a livello Information. Tienilo spento, oppure alza
  quella categoria a Warning, oppure oscura il percorso sotto il prefisso.
- L'HTTP logging e il W3C logging registrano il percorso quando i loro campi del
  percorso della richiesta sono attivi (`HttpLoggingFields.RequestPath`,
  `W3CLoggingFields.UriStem`): lasciali fuori per il prefisso.
- Reverse proxy, load balancer, CDN e firewall scrivono l'URL nei loro log di
  accesso: maschera il segmento dopo il prefisso, oppure togli il prefisso dal
  log.
- Su Workers, Workers Logs e Logpush registrano l'URL della richiesta del Worker
  di disiscrizione: oscuralo o escludilo. I forwarder non scrivono mai il
  percorso.
- Un agente di tracing o di APM che aggiungi può registrare l'URL completo o
  `url.path`.

### DKIM ed Exchange

La disiscrizione con un clic richiede che arrivino entrambi gli header, e Gmail
e Yahoo la contano solo quando una firma DKIM li copre entrambi. Il provider di
invio firma il messaggio, non Tasselli, quindi Tasselli non può garantirlo.

- Controlla il tag `h=` di un header `DKIM-Signature` consegnato: deve elencare
  `List-Unsubscribe` e `List-Unsubscribe-Post` (RFC 8058 sezione 3.1). Dipende
  dal mittente.
- Exchange Online (Microsoft 365 tramite Graph, e atteso anche con l'invio
  SMTP) scarta `List-Unsubscribe-Post` e firma un elenco fisso di header che non
  copre nessuno dei due, quindi il clic singolo funziona solo con mittenti che
  lo mantengono (vedi
  [List-Unsubscribe tramite Microsoft 365](/tasselli-dotnet/0.41.0/en/transactional-mail#list-unsubscribe-through-microsoft-365)).
- La posta di notifica porta un link https e nessun `mailto`. Dove l'header
  `List-Unsubscribe-Post` viene scartato, una casella che offre il link lo apre
  in un browser con una GET, che risponde 303 verso `PreferencesUrl` o 404 e non
  cambia nulla. Con Microsoft 365 come mittente, imposta `PreferencesUrl` in modo
  che il link porti a una pagina dove la persona può spegnere il tipo.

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
    options.SignedInMail = false;          // the default: signed-in is in-app only
    options.ImpersonationNotices = true;   // opt-in, off by default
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

**Stato di lettura.** Ogni sessione di una persona legge la stessa inbox e può
segnare un avviso come letto, compresa la sessione a cui si riferisce l'avviso di
accesso. Imposta `SignedInMail` quando la persona deve sapere di un accesso anche
fuori dal prodotto; l'audit trail conserva l'evento qualunque cosa succeda
all'avviso.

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

## Database per tenant

Un host con un database per tenant chiama
[`AddTasselliTenantDatabases`](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant)
prima di `AddTasselliNotifications`, una sola volta per tutte le funzionalità, o
[`AddTasselliTenantDatabaseSource`](/tasselli-dotnet/0.41.0/en/tenant-databases#your-own-list-of-tenants)
quando tiene un proprio elenco dei tenant.
Ogni database elencato dal router mappa le undici tabelle, compreso il
database dell'account; il database dell'account può usare un tipo di
`DbContext` diverso da quello dei database dei tenant, perché il router
restituisce semplici istanze di `DbContext`.

- Uno scope del prodotto appartiene al tenant con lo stesso id;
  `TenantCatalogOptions.TenantOfScope` dice a quale tenant quando i tuoi sono
  diversi. Uno scope sconosciuto è `Notifications.NotFound` nelle letture.
- Il router conosce il database del contesto degli account e di ogni contesto di
  tenant che ha aperto. Lo scrittore rifiuta con `Notifications.WrongStore`,
  prima di aggiungere qualsiasi cosa, un contesto di tenant che hai costruito tu,
  un contesto su un database diverso da quello dello scope e una pubblicazione
  `tasselli:account` su un database diverso da quello degli account.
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
(vedi [Consegna](/tasselli-dotnet/0.41.0/en/notifications#dispatch)).
I contesti di tenant che il catalogo apre applicano ogni
`ConfigureDbContext<TenantDb>`, quindi chiama
`AddTasselliNotificationWorkHint<TenantDb>()` quando il dispatcher è stato
registrato per un altro tipo, altrimenti le pubblicazioni in un tenant attendono
il polling successivo del database (fino a 30 secondi).

Un database il cui passaggio fallisce viene saltato per 30 secondi, un ritardo
fisso e non un'opzione; un segnale di lavoro non lo accorcia, e gli altri
database mantengono intanto il proprio ritmo.

## Cancellazione

`AddTasselliNotificationErasure()` aggiunge la fase delle notifiche alla
cancellazione del soggetto (vedi
[Cancellare un interessato](/tasselli-dotnet/0.41.0/en/subject-erasure)).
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
| Notifiche scritte dal soggetto (`Actor`, o un valore di `ActorKeys`) o che lo menzionano | Conservate: autore rimosso, ogni valore di `MailAddresses` sostituito con `erased@erased.invalid` e ogni valore di `PreviewTexts` con `[redacted]` in titoli e testi (tagliati a 160 e 1000 caratteri), parametri impostati a `{}`, il [trace id](/tasselli-dotnet/0.41.0/en/notifications#find-the-notifications-of-a-request) azzerato, la riga di menzione del soggetto eliminata; il link e l'hash della [chiave di ritiro](/tasselli-dotnet/0.41.0/en/notifications#withdraw-notifications) restano, perché li controlla il tuo prodotto |
| Notifiche `tasselli:account` la cui chiave sorgente nomina il soggetto come membro dello staff di un'impersonificazione (la sua chiave dell'account, o lo SHA-256 di uno degli `ActorKeys`) | Conservate e oscurate come sopra; quella chiave nella chiave sorgente sostituita con un token casuale `erased-` |
| Snapshot dell'indirizzo delle consegne uguali a uno dei `MailAddresses` | Rimossi |
| Letture, rimozioni, watermark di lettura, preferenze, impostazioni del digest, digest, righe dei destinatari, push e target di disiscrizione del soggetto | Eliminati |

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

Dopo un ripristino del database, il
[recupero](/tasselli-dotnet/0.41.0/en/recovery-after-restore#what-happens-to-your-data) termina la posta di
notifica che forse è già stata inviata, e ogni push ancora in attesa, con le rimozioni in
attesa. Una copia non toglie più nulla da un telefono. Ciò che è stato ritirato o rimosso
dopo il backup ritorna: ritira di nuovo ciò che ancora non è vero.

## Prima di andare in produzione

Controlla ogni punto prima che la prima notifica raggiunga una persona.

**Store e consegna**

- Le undici tabelle sono mappate in ogni database che contiene notifiche,
  database dell'account compreso, e la tua migrazione è stata eseguita prima che
  qualsiasi nodo pubblichi.
- Il dispatcher gira su ogni nodo che deve consegnare. Un contesto di un altro
  tipo ha il segnale di lavoro
  ([Database per tenant](/tasselli-dotnet/0.41.0/en/notifications#per-tenant-databases)).
- Quando un tipo abilita la push, `notification_pushes` è mappata negli stessi
  database, e hai scelto cosa può mostrare un dispositivo bloccato
  ([Push](/tasselli-dotnet/0.41.0/en/notifications#push)).
- Con più nodi, l'hub ha il backplane SignalR del prodotto ed è registrato un
  `ISessionEndChannel` distribuito
  ([Chiusura immediata alla revoca](/tasselli-dotnet/0.41.0/en/strong-authentication#immediate-close-on-revocation)).
- La tabella `mail_outbox_markers` è mappata nel contesto dell'outbox, e
  `MailOutboxOptions.MarkerRetention` copre la durata delle notifiche più la
  finestra di nuovi tentativi ([Conservazione](/tasselli-dotnet/0.41.0/en/notifications#retention)).

**Posta e disiscrizione**

- `PublicOrigin` nomina la tua origine https e i template di posta sono serviti
  in ogni locale configurato ([Template di posta](/tasselli-dotnet/0.41.0/en/notifications#mail-templates)).
- Il tuo dominio di invio supera SPF, DKIM e DMARC
  ([Posta transazionale](/tasselli-dotnet/0.41.0/en/transactional-mail)).
- Almeno una chiave di disiscrizione di 32 byte casuali è nel secret store, e
  sai come ruotarla ([Chiavi e rotazione](/tasselli-dotnet/0.41.0/en/notifications#keys-and-rotation)).
- La route è mappata con stato di rifiuto 429, un rate limit dimensionato per i
  provider di posta e `UseBffClientIp` prima di `UseRateLimiter`.
- Un forwarder o un proxy risponde al prefisso, `PreferencesUrl` è una pagina
  pubblica, e la prova in [Verificare la distribuzione](/tasselli-dotnet/0.41.0/en/notifications#check-the-deployment)
  riesce da fuori dalla tua rete.
- Una mail consegnata mostra entrambi gli header nella sua `DKIM-Signature`,
  oppure accetti che il tuo mittente (Microsoft 365, per esempio) non offra il
  clic singolo.
- Il percorso del token è oscurato in ogni log ([Log](/tasselli-dotnet/0.41.0/en/notifications#logs)).

**Testi**

- Il catalogo contiene ogni chiave dei tipi che lo usano, in ogni locale
  configurato, il controllo
  all'avvio non segnala avvisi e i traduttori conoscono la regola
  dell'apostrofo
  ([Scrivere pattern per i traduttori](/tasselli-dotnet/0.41.0/en/notifications#write-patterns-for-translators)).

**Persone e privacy**

- Lo stadio di cancellazione è registrato dopo `AddTasselliSubjectErasure`, e il
  tuo prodotto rende un soggetto sconosciuto alle porte prima di chiamare
  l'eraser ([Cancellazione](/tasselli-dotnet/0.41.0/en/notifications#erasure)).
- `DefaultLifetime` e la rimozione periodica corrispondono alla tua politica di
  conservazione.
- Quando una persona cambia email, il tuo prodotto avvisa il vecchio indirizzo
  ([Istantanea dell'indirizzo](/tasselli-dotnet/0.41.0/en/notifications#security-notifications)).

**Operatività**

- Imposti avvisi sui contatori di errore in [Metriche](/tasselli-dotnet/0.41.0/en/notifications#metrics)
  e hai dimensionato il database sul tuo volume ([Cifre di carico](/tasselli-dotnet/0.41.0/en/notifications#load-figures)).

## Riferimento

Opzioni, codici di errore, metriche e cifre di carico in un solo posto.

### Opzioni delle notifiche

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

### Opzioni del dispatcher

| Opzione | Predefinito | Intervallo |
| --- | --- | --- |
| `BatchSize` | 50 | da 1 a 500 consegne realtime per passaggio |
| `Lease` | 2 minuti | da 30 secondi a 1 ora |
| `RealtimeBacklog` | 5 minuti | da 1 secondo a 1 giorno |
| `PublishTimeout` | 2 secondi | da 100 ms a 30 secondi per invio realtime |
| `PushMaxAge` | 1 ora | da 1 minuto a 1 giorno; una push più tardi viene scartata |
| `PushTimeout` | 15 secondi | da 1 secondo a metà di `Lease`, per push e per pagina di persone |
| `PushRemovalWindow` | 7 giorni | da 1 a 30 giorni dopo l'invio di una push, o zero per [non toglierne nessuna](/tasselli-dotnet/0.41.0/en/notifications#take-a-push-off-the-devices) |
| `Parallelism` | 4 | da 1 a 256 database alla volta, contati a parte per le push |
| `PollInterval` | 1 secondo | almeno 10 ms; l'intervallo dopo lavoro o un segnale |
| `IdleInterval` | 30 secondi | da `PollInterval` a 1 giorno, il tetto del raddoppio a vuoto |
| `MaintenanceInterval` | 5 minuti | da 1 minuto a 1 giorno |
| `PurgeBatchSize` | 500 | da 1 a 10 000 |
| `PublicOrigin` | null: link relativi omessi dalla posta | un'origine `https` senza percorso né credenziali |
| `ProductName` | vuoto | al massimo 100 caratteri |
| `MandatoryTemplateKey` | null: `tasselli.notification` | una chiave di template; lo store dei template dell'host deve averla per l'app `tasselli` |
| `PublicUnsubscribeOrigin` | null: `PublicOrigin` | un'origine `https` senza percorso né credenziali; una delle due è obbligatoria quando un tipo non obbligatorio consente la posta |
| `UnsubscribePath` | `/notifications/unsubscribe/` | inizia e finisce con `/`, lettere, cifre, `-`, `.`, `_` e `~`, al massimo 128 caratteri; origine e percorso al massimo 430 caratteri |

### Codici di errore

| Codice | Significato |
| --- | --- |
| `Notifications.WrongStore` | Il contesto che pubblica non è il database a cui lo scope instrada |
| `Notifications.NotFound` | Nessun lettore, nessun database o nessuna notifica visibile |
| `Notifications.Mandatory` | Una scrittura di preferenza su un tipo obbligatorio, o la rimozione di una notifica obbligatoria non letta |
| `Notifications.InvalidSetting` | Un'impostazione che il canale non accetta, o un valore del digest fuori intervallo |
| `Notifications.Denied` | L'hub ha rifiutato lo scope; il client si ferma |
| `Notifications.Unavailable` | Una porta del prodotto ha fallito o è scaduta; il client riprova |

`NotificationException` porta uno di questi codici (o `ActionLimit.Exceeded`).
`UseTasselliExceptionHandler` risponde a `Notifications.NotFound` con 404, a
`Notifications.Mandatory` con 409, a `Notifications.InvalidSetting` con 400 e
ad `ActionLimit.Exceeded` con 429 e `Retry-After`; `Notifications.WrongStore`
è un errore di programmazione e resta un 500.

### Metriche

Ogni contatore è sul meter `Tasselli.Notifications`. I tag non portano mai un
identificativo né un valore; i log portano solo tipi di errore e codici.

| Metrica | Conta | Tag |
| --- | --- | --- |
| `tasselli.notifications.text_fallbacks` | Un testo candidato è fallito e la risoluzione è andata avanti | tipo, locale, motivo, tenant (booleano) |
| `tasselli.notifications.stale_catalogs` | Un'ultima istantanea valida del catalogo servita perché la sorgente ha fallito o è scaduta | |
| `tasselli.notifications.start_check_warnings` | Un errore del controllo all'avvio in un locale diverso da quello predefinito | |
| `tasselli.notifications.realtime.sent` | Avvisi inviati | |
| `tasselli.notifications.realtime.failed` | Invii falliti o scaduti, mai ritentati | tipo di errore |
| `tasselli.notifications.realtime.dropped` | Avvisi più vecchi di `RealtimeBacklog`, non inviati | |
| `tasselli.notifications.realtime.unsent` | Avvisi presi in carico senza un canale registrato | |
| `tasselli.notifications.mail.enqueued` | Mail accodate all'outbox | |
| `tasselli.notifications.mail.skipped` | Destinatari senza indirizzo o con uno che l'outbox rifiuta | |
| `tasselli.notifications.mail.cancelled` | Mail di notifiche ritirate riprese dall'outbox | |
| `tasselli.notifications.mail.leases_lost` | Espansioni che hanno perso il lease | |
| `tasselli.notifications.mail.errors` | Passaggi di espansione che hanno lanciato e verranno ritentati | |
| `tasselli.notifications.mail.failed` | Consegne finite in Failed | |
| `tasselli.notifications.mail.recipient_caps` | Espansioni che hanno raggiunto `MaxGroupRecipients` | |
| `tasselli.notifications.digest.sent` | Mail di digest accodate | |
| `tasselli.notifications.digest.skipped` | Digest senza più nulla da inviare, o senza indirizzo | |
| `tasselli.notifications.digest.errors` | Invii di digest che hanno lanciato e verranno ritentati | |
| `tasselli.notifications.digest.failed` | Digest finiti in Failed | |
| `tasselli.notifications.digest.roll_overs` | Agganci spostati al periodo successivo | `result=immediate` quando un elemento ha rinunciato al digest |
| `tasselli.notifications.push.sent` | Push mandate | |
| `tasselli.notifications.push.skipped` | Push che non servono più | motivo: `read` (anche rimossa), `off`, `withdrawn` (ritirata), `hidden` (non può più vederla), `device`, `type` |
| `tasselli.notifications.push.dropped` | Push arrivate troppo tardi all'invio | fase: `fan_out` (un'intera notifica), `send` (un dispositivo) |
| `tasselli.notifications.push.gone` | Dispositivi che non esistono più | |
| `tasselli.notifications.push.refused` | Push rifiutate da chi invia | |
| `tasselli.notifications.push.retried` | Invii che verranno ritentati | |
| `tasselli.notifications.push.failed` | Push ed espansioni finite in Failed | tipo di errore |
| `tasselli.notifications.push.removals` | Tentativi di togliere da un dispositivo una push mandata | esito: `sent`, `skipped` (non è più un dispositivo della persona), `dropped` (più vecchia di un giorno), `gone`, `refused` (anche i browser), `retried`, `failed` |
| `tasselli.notifications.push.errors` | Eccezioni e timeout: un passaggio, un singolo invio, una rimozione o un `ForgetAsync` | tipo di errore |
| `tasselli.notifications.push.leases_lost` | Espansioni, invii e rimozioni che hanno perso il lease | |
| `tasselli.notifications.push.recipient_caps` | Espansioni che hanno raggiunto `MaxGroupRecipients` | |
| `tasselli.notifications.withdrawn` | Notifiche ritirate, contate quando il ritiro è confermato; una che due chiamate ritirano nello stesso momento può contare due volte | |
| `tasselli.notifications.purged` | Notifiche scadute eliminate dalla rimozione periodica (tag `table=notifications`) | |
| `tasselli.notifications.security.failed` | Avvisi di sicurezza falliti o che hanno esaurito il loro budget | tipo, tipo di errore |
| `tasselli.notifications.unsubscribes` | Richieste con un clic | esito: `Applied`, `Unchanged`, `Superseded`, `Refused` |
| `tasselli.notifications.unsubscribe.refused_bodies` | POST rifiutate prima che il token venisse letto | |

Imposta un avviso su ogni aumento di `mail.failed`, `digest.failed`,
`mail.errors`, `digest.errors`, `push.failed`, `push.errors` e `security.failed`, e
su `mail.leases_lost` se continua a salire. Poche disiscrizioni `Refused` sono normali, perché gli
scanner inviano richieste all'URL; un salto dopo una rotazione delle chiavi
significa che una chiave tolta firma ancora la posta nell'inbox.

### Cifre di carico

Le stime vengono dal progetto; le cifre misurate vengono da tre prove su
PostgreSQL 16.16 su una macchina da 10 core con 24 GB, con le prove di carico
opzionali (`TASSELLI_TEST_LOAD=1`). Un passaggio esegue tre query di
presa in carico (realtime, posta e, quando un tipo non obbligatorio consente la
posta, digest), quindi 1 000 database inattivi con un intervallo di 30 secondi
sono circa 100 piccole query indicizzate al secondo per nodo. Ogni avviso
costa una risoluzione del lettore e una query di conteggio per osservatore; il
Kit attende da 0 a `spreadMs` (2 secondi per impostazione predefinita),
raggruppa le letture e legge solo il conteggio a meno che la campanella sia
aperta.

| Misura | Stima | Soglia di accettazione | Misurato |
| --- | --- | --- | --- |
| Conteggio dei non letti per un lettore tra 10 000 lettori | nessuna | p95 al massimo 50 ms | p95 di 0,60 ms in ogni prova (262 100 righe) |
| 1 000 database inattivi con `IdleInterval` di 30 secondi | circa 100 query al secondo per nodo (INFERRED) | al massimo 200 query al secondo per nodo | 150 istruzioni al secondo per nodo: 100 per le query di presa in carico, 50 per la pulizia di retention (15 istruzioni per database ogni 5 minuti) |
| Un avviso a 10 000 osservatori | circa 5 000 letture al secondo (INFERRED) | le letture raggruppate del conteggio finiscono entro `spreadMs` più 3 secondi | da 2,3 a 3,8 s, nel processo, 40 connessioni nel pool |

La prova a riposo precede due risparmi della pulizia: senza nulla da eliminare
ora esegue 8 istruzioni per database, circa 27 al secondo per nodo con 1 000
database (INFERRED), più altre 2 una volta al giorno per database per le righe di
lettura.

La prova a riposo ha usato 1 000 indici del router su un solo database fisico,
quindi il costo di un pool di connessioni per database non è misurato; la prova
dell'hub non aveva il passaggio dal BFF e aveva un solo nodo. Una cifra misurata
sopra la sua soglia non è di per sé un difetto. Dimensiona il
tuo database sul tuo volume: `Parallelism`, `IdleInterval` e `BatchSize` del
dispatcher sono le leve, e il prodotto può mettere in cache brevemente la
risposta del suo lettore.
