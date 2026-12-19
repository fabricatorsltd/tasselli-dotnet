# Inviare webhook ai tuoi tenant

Un'applicazione costruita su Tasselli può inviare webhook ai suoi tenant.
L'applicazione dichiara i tipi di evento e pubblica gli eventi dentro la
propria transazione di database. Tasselli distribuisce ogni evento alle
sottoscrizioni del tenant e lo consegna tramite un outbox: firmato nel layout
[Standard Webhooks](https://www.standardwebhooks.com), ritentato con backoff
esponenziale e jitter fino a un'età massima, messo in pausa per endpoint,
registrato per tentativo, riconsegnabile, recuperabile da una data e
disabilitato automaticamente quando un endpoint continua a fallire.

Lo contengono tre pacchetti: `Tasselli.Webhooks` (tipi, opzioni, contratti e
mittente delle consegne), `Tasselli.Webhooks.EntityFrameworkCore` (tabelle,
writer, dispatcher e gestione) e `Tasselli.Webhooks.AspNetCore` (le route per i
tenant). Dipende dal [firmatario](webhook-signing.md) e dal [client
protetto](guarded-http.md). Un host che non lo registra non vede nessun
cambiamento: nessun servizio, nessun servizio ospitato, nessuna tabella e
nessuna route.

## Termini

- **Tipo di evento:** una chiave come `invoice.paid`, dichiarata all'avvio con
  una descrizione. Le chiavi sotto `tasselli.` appartengono a Tasselli.
- **Evento:** un'occorrenza di un tipo in uno scope, con un oggetto JSON `data`
  e una chiave di origine che rende idempotente la pubblicazione.
- **Scope:** il tenant. La stessa stringa che usano le notifiche; gli scope
  sotto `tasselli:` sono rifiutati. Il router dei database dei tenant indica il
  database che contiene le righe dello scope.
- **Sottoscrizione:** l'URL di un endpoint di uno scope, i tipi di evento che
  seleziona, da uno a tre segreti di firma e uno stato.
- **Messaggio:** ciò che Tasselli conserva per un evento pubblicato. Il suo id
  è il `webhook-id` che vede il ricevente.
- **Consegna:** un messaggio per una sottoscrizione, con i suoi tentativi.

## Dichiarare i tipi

```csharp
builder.Services.AddTasselliWebhooks(webhooks =>
{
    webhooks.Type("invoice.paid", type => type.Describe("An invoice was paid in full."));
    webhooks.Type("invoice.voided", type => type.Describe("An invoice was voided."));
});
```

Una descrizione ha da 1 a 500 caratteri. `Example` mostra nel catalogo un
oggetto `data` di esempio (al massimo 4 KiB) e `Deprecated("invoice.paid.v2")`
indica il tipo che sostituisce questo. Il `data` di un tipo può solo ottenere
nuovi membri: una modifica incompatibile riceve una nuova chiave e
l'applicazione pubblica entrambe finché la vecchia è deprecata.

Un `IWebhookTypeAccess` facoltativo nasconde tipi a uno scope, per un piano
senza la funzione: sottoscrivere un tipo nascosto risponde
`Webhooks.UnknownType` e la distribuzione lo salta.

## Il payload

Tasselli scrive il payload e lo firma con i segreti della sottoscrizione:

```json
{"type":"invoice.paid","timestamp":"2026-12-18T10:00:00.000Z","data":{ }}
```

`timestamp` è l'`OccurredAt` dell'evento (di default l'istante di
pubblicazione), in UTC con precisione al millisecondo. `data` è un oggetto JSON
di al massimo `MaximumDataBytes` (64 KiB di default, fino a 1 MiB). Il payload
non contiene scope, id della sottoscrizione né versione di Tasselli.

## Cosa riceve il ricevente

```http
POST /hooks/billing HTTP/1.1
Content-Type: application/json
webhook-id: msg_2c8a0d8f6e0b4a77b3b1f0c5a9e4d210
webhook-timestamp: 1797588000
webhook-signature: v1,<base64 of the HMAC-SHA256>
```

## Aggiungere lo store e pubblicare

```csharp
builder.Services.AddTasselliSingleTenantDatabase<AppDbContext>();
builder.Services.AddTasselliWebhookStore<AppDbContext>();

// in OnModelCreating, in ogni database che contiene i webhook di uno scope
modelBuilder.ApplyTasselliWebhooks();
```

`AddTasselliWebhookStore` registra il writer, il publisher, il dispatcher
ospitato, il suggerimento di lavoro e la cancellazione del soggetto. Richiede un
`ITenantDatabaseRouter` (un host con un solo database registra
`AddTasselliSingleTenantDatabase`), un `ISecretProtector` e un
`IBinarySecretProtector`; l'avvio fallisce senza. Le migrazioni le generi tu:
Tasselli mappa sei tabelle (`webhook_subscriptions`, `webhook_secrets`,
`webhook_messages`, `webhook_message_subjects`, `webhook_deliveries` e
`webhook_attempts`) e non ne distribuisce nessuna.

Pubblica dentro la transazione che modifica il record, come per una
notifica:

```csharp
WebhookEvent paid = new(
    Scope: tenant.Scope,
    Type: "invoice.paid",
    Data: JsonSerializer.SerializeToElement(new { invoiceId = invoice.Id, amount = invoice.Total }),
    SourceKey: $"invoice:{invoice.Id}:paid")
{
    SubjectKeys = [account.Key],
};

PreparedWebhookEvent prepared = await webhookWriter.PrepareAsync(paid, ct);
await using var tx = await db.Database.BeginTransactionAsync(ct);
invoice.MarkPaid();
await webhookWriter.PublishAsync(prepared, db, ct);
await db.SaveChangesAsync(ct);
await tx.CommitAsync(ct);
```

Un rollback non invia nulla. La stessa chiave di origine pubblicata di nuovo
nello stesso scope restituisce `Duplicate` con l'id salvato. `PrepareAsync`
controlla la forma e non legge nulla dal database; un errore di forma lancia
`ArgumentException`, e un contesto che non è il database dello scope lancia una
`WebhookException` con `Webhooks.WrongStore`. Le chiavi di origine sotto
`tasselli:` appartengono a Tasselli. `IWebhookPublisher.PublishAndSaveAsync`
salva in un contesto proprio, per chi non ha una transazione di business.

Il payload è sigillato nel database sotto lo scope, il database e l'id del
messaggio, quindi un payload copiato in un'altra riga non si apre. Imposta
`SubjectKeys` (chiavi account, al massimo 8) ogni volta che `data` nomina una
persona: la cancellazione del soggetto trova i messaggi da esse.

## Consegna

Un dispatcher per host passa ogni database del router. Un passaggio distribuisce
i nuovi messaggi, invia le consegne in scadenza e, ogni cinque minuti, esegue la
manutenzione.

- **Distribuzione.** Pubblicare scrive una riga di messaggio e non legge nessuna
  sottoscrizione. Il dispatcher prende il messaggio con un lease, inserisce una
  consegna per ogni sottoscrizione abilitata dello scope creata prima del
  messaggio che ne seleziona il tipo, e lo segna distribuito nella stessa
  transazione. Un messaggio senza corrispondenze resta fino alla retention, così
  il recupero può raggiungerlo.
- **Invio.** Ogni consegna passa dal [client protetto](guarded-http.md) costruito
  dalle tue opzioni: nessun proxy, nessun redirect, ogni connessione
  controllata. La richiesta porta `webhook-id`, `webhook-timestamp`,
  `webhook-signature` (una firma per ogni segreto attivo) e `user-agent:
  Tasselli-Webhooks`. Un lease dura `Timeout` più 30 secondi ed è rinnovato
  subito prima del POST.
- **Equità.** Un lotto per database a ogni passaggio, al massimo
  `PerScopeInFlight` (4) consegne di uno scope e `PerSubscriptionInFlight` (2) di
  una sottoscrizione in corso, e le righe sono prese a rotazione tra gli scope,
  quindi un tenant con mille righe in scadenza non occupa mai tutti gli slot di
  invio.

### Nuovi tentativi

| Classe | Esito | Poi |
| --- | --- | --- |
| `Delivered` | 2xx | Finita |
| `Gone` | 410 | Ritentata; tre di fila nell'arco di almeno un'ora disabilitano la sottoscrizione |
| `Status` | Qualsiasi altro stato, redirect inclusi | Ritentata |
| `Timeout` | Nessuna risposta entro `Timeout` | Ritentata |
| `Unreachable` | Un indirizzo rifiutato, un errore DNS, di connessione o TLS | Ritentata |

Ogni risposta non 2xx è ritentata finché la consegna ha più di `MaximumAge` (72
ore di default), poi finisce `Failed` con `Expired`. Il ritardo dopo il tentativo
`n` è `uniform(ceiling / 2, ceiling)` con `ceiling = min(MaximumBackoff,
FirstBackoff * 2^(n-1))`; una risposta `Retry-After` lo sostituisce, tra
`FirstBackoff` e un'ora. Un tentativo fallito mette in pausa la sottoscrizione
fino al prossimo tentativo, nel database, quindi un endpoint morto con mille
messaggi in coda costa pochi tentativi per finestra di pausa e ogni nodo la
rispetta. Un tentativo `Unreachable` non salva nessuna durata, e nessun corpo
di risposta è salvato a meno che `StoreResponseExcerpt` sia attivo (256 byte,
sigillati).

A differenza del sink del rilevamento, anche un 4xx è ritentato: l'endpoint di
un tenant risponde 401 mentre ruota il segreto e 404 durante un deploy, e
fallire subito queste risposte perde eventi che il tenant non può riavere.

### Manutenzione e retention

Ogni `MaintenanceInterval` per database: una sottoscrizione che fallisce da
`DisableAfter` con almeno dieci tentativi falliti è disabilitata con `Failing`, e
una con una serie completa di 410 con `Gone`; le consegne in attesa di una
sottoscrizione disabilitata finiscono `Disabled`; le consegne oltre la loro età
finiscono `Expired` anche se la sottoscrizione è in pausa; i segreti scaduti
sono eliminati; e i messaggi più vecchi di `Retention` (14 giorni) sono
eliminati con soggetti, consegne e tentativi, a meno che il messaggio non sia
ancora distribuito o una consegna sia ancora in attesa.
`IWebhookSubscriptionObserver` è avvisato una volta quando una sottoscrizione
fallisce da `WarnAfter` e una volta quando è disabilitata; l'observer gira dopo
il commit, con un budget di 10 secondi, e un errore è registrato, non ritentato.

## Tenancy e cancellazione

Tutte le righe di uno scope stanno nel database che il router indica per esso, e
il dispatcher apre i contesti solo tramite `router.OpenAsync`. La distribuzione
legge le sottoscrizioni dello scope del messaggio, quindi un evento di un tenant
non raggiunge mai l'endpoint di un altro tenant.

La cancellazione del soggetto ha un partecipante chiamato `tasselli.webhooks`
nella fase delle notifiche. In ogni database del router elimina i messaggi le
cui righe soggetto nominano la chiave account, con le loro consegne e i loro
tentativi, consegnati o no, e sostituisce i campi autore delle sottoscrizioni
che nominano il soggetto. Un messaggio pubblicato senza `SubjectKeys` non può
essere trovato per soggetto; il suo limite è `Retention`.

## Gestire le sottoscrizioni

`IWebhookSubscriptions` contiene le operazioni di cui un tenant ha bisogno. Ogni
membro prende lo scope e legge e scrive solo righe di quello scope, quindi un id
di un altro scope risponde `Webhooks.NotFound`. Il servizio non autorizza: le
route (o il tuo codice) chiedono prima a `IWebhookAccess`.

```csharp
(WebhookSubscription subscription, WebhookSecretIssued secret) = await subscriptions.CreateAsync(
    tenant.Scope,
    new WebhookSubscriptionRequest(new Uri("https://hooks.example.com/billing"), ["invoice.paid"]),
    ct);
// secret.Secret is shown once; it is stored sealed and never returned again.
```

- **Controllo dell'URL.** La creazione e i cambi di URL applicano le regole
  pre-rete del client protetto con le tue opzioni (schema, porta, lunghezza,
  niente user info né frammento, niente host a etichetta singola, niente
  `.localhost`, `.local`, `.internal` o `.home.arpa`, indirizzi letterali
  tramite la regola degli indirizzi), poi una risoluzione i cui indirizzi devono
  passare tutti la regola, e la tua callback `AllowedDestinations`. Ogni
  errore, DNS incluso, è lo stesso `Webhooks.InvalidUrl` senza dettagli. Il
  controllo è una cortesia: quello vincolante gira a ogni connessione.
- **Limiti.** 20 sottoscrizioni per scope (`MaximumSubscriptionsPerScope`, fino
  a 100), 100 tipi per sottoscrizione e 3 segreti attivi: `Webhooks.LimitReached`.
- **Concorrenza.** `UpdateAsync` e `SetEnabledAsync` prendono la `Version` letta
  dal chiamante; una versione vecchia risponde `Webhooks.Conflict`.
- **Segreti.** Tasselli li genera con il firmatario, li conserva sigillati per
  database, sottoscrizione e segreto, e mostra ciascuno una sola volta.
  `RotateSecretAsync` aggiunge un segreto e dà a ogni segreto più vecchio una
  scadenza di `overlap` (24 ore di default, da zero a 7 giorni), e fino ad
  allora ogni consegna porta una firma per ogni segreto attivo.
  `ExpireSecretAsync` ne termina uno subito, per un segreto trapelato, e
  rifiuta l'ultimo attivo con `Webhooks.LastSecret`. Un host può portare un
  segreto da un altro sistema con `ImportSecretAsync`; l'importazione non è una
  route.
- **Abilitare e disabilitare.** Una persona disabilita (`Person`); la
  manutenzione disabilita (`Failing`, `Gone`). Abilitare azzera lo stato di
  fallimento e la pausa.
- **Cambio di URL.** In una transazione cambiano l'URL, `UrlChangedAt` e la
  versione, e le consegne in attesa e in lease della sottoscrizione finiscono
  `Failed` con `UrlChanged`. Una consegna presa prima del cambio e rinnovata
  dopo finisce allo stesso modo senza POST, e un POST già in volo raggiunge il
  vecchio URL, quello a cui era indirizzato. Cambiare solo i tipi o la
  descrizione lascia `UrlChangedAt` com'è.
- **Eliminare** rimuove la sottoscrizione con i suoi segreti, le consegne e i
  tentativi. `PurgeScopeAsync(scope)` elimina ogni riga di uno scope: chiamala
  dalla procedura di rimozione dei tenant del tuo host.

### Test, log, riconsegna e recupero

`SendTestAsync` mette in coda un messaggio del tipo riservato
`tasselli.webhook.ping` e restituisce l'id della consegna; funziona su una
sottoscrizione disabilitata, è tentato una volta qualunque sia la pausa, non
tocca mai lo stato di fallimento ed è rifiutato con `Webhooks.TestPending`
finché un altro è in attesa. Nulla aspetta l'endpoint del tenant: leggi il
risultato dal log.

`ListDeliveriesAsync` pagina il log dal più recente (stato, motivo di fine,
tipo, id del messaggio, tentativi, prossima scadenza, ultima classe e codice di
stato) e `GetDeliveryAsync` aggiunge i tentativi: numero, ora, classe, stato e
durata.

`RedeliverAsync` invia di nuovo una consegna `Delivered` o `Failed` con lo
stesso `webhook-id`, in scadenza adesso, con una nuova età. È rifiutata con
`Webhooks.NotRedeliverable` per una consegna in attesa o in lease, un messaggio
di test, un messaggio oltre la retention, una sottoscrizione disabilitata o un
messaggio creato prima dell'ultimo cambio di URL della sottoscrizione.

`RecoverAsync(subscriptionId, since)` prende i messaggi dello scope creati a
partire da `since`, dalla creazione della sottoscrizione e dal suo ultimo cambio
di URL, entro la retention, che la sottoscrizione seleziona. Crea la consegna
che un messaggio non ha mai avuto, invia di nuovo una consegna `Failed`, per
qualsiasi motivo, e lascia stare quelle `Delivered`, `Pending` e `Leased`.
Gestisce al massimo 10.000 messaggi a chiamata e dice se ne restano: chiamala di
nuovo. Funziona solo su una sottoscrizione abilitata.

Un tenant che ha risolto un endpoint rotto passando a un nuovo URL ha bisogno del
lavoro fallito sul vecchio: `RecoverAsync(..., acrossUrlChange: true)` toglie il
limite dell'ultimo cambio di URL e invia di nuovo anche le consegne finite
`UrlChanged`. La riconsegna semplice e il recupero semplice non raggiungono mai
un messaggio più vecchio dell'ultimo cambio di URL, quindi una sessione rubata
che cambia l'URL non può portare lo storico a un nuovo endpoint senza passare
da ciò che metti nel gruppo `Changes` delle route (vedi [le
route](#route)).

## Consigli per i consumatori

Tasselli non garantisce né l'ordine né la consegna singola: le consegne girano
in parallelo su più nodi, il nuovo tentativo di un messaggio più vecchio può
arrivare dopo uno più recente, e un lease scaduto, una riconsegna o un recupero
inviano di nuovo lo stesso `webhook-id`. Di' ai tuoi consumatori di:

1. verificare la firma e la tolleranza del timestamp;
2. registrare `webhook-id` nella stessa transazione della loro elaborazione, e
   solo dopo di essa;
3. non fare mai affidamento sull'ordine di arrivo: confrontare il `timestamp`
   del payload con l'ultimo applicato allo stesso oggetto, oppure leggere lo
   stato corrente dell'oggetto e trattare l'evento come un suggerimento;
4. rispondere 2xx in fretta ed elaborare in modo asincrono quando
   l'elaborazione è lenta.
