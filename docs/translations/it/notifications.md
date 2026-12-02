# Contratti delle notifiche

Prevista per la **0.32.0**. Questa pagina elenca i contratti di
`Tasselli.Application.Notifications`: le porte che il prodotto implementa, il
registro dei tipi, la grammatica delle chiavi, le opzioni e i codici di errore.
Lo store, il dispatcher, l'hub e le route HTTP che li usano non sono ancora in
questa build; la pagina diventa la guida completa quando arrivano.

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
| Chiavi di origine e di gruppo | Da 1 a 200 caratteri, non vuote, senza caratteri di controllo o di formato |
| Parametri | Un oggetto di al massimo 20 valori stringa o interi sicuri in 2048 byte UTF-8; i nomi seguono `[A-Za-z_][A-Za-z0-9_]{0,63}` |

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

## Codici di errore

| Codice | Significato |
| --- | --- |
| `Notifications.WrongStore` | Il contesto che pubblica non è il database a cui lo scope instrada |
| `Notifications.NotFound` | Nessun lettore, nessun database o nessuna notifica visibile |
| `Notifications.Mandatory` | Una scrittura di preferenza su un tipo obbligatorio |
| `Notifications.InvalidSetting` | Un'impostazione che il canale non accetta, o un valore del digest fuori intervallo |
| `Notifications.Denied` | L'hub ha rifiutato lo scope; il client si ferma |
| `Notifications.Unavailable` | Una porta del prodotto ha fallito o è scaduta; il client riprova |
