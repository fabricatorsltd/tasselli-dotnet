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
tenant). Dipende dal [firmatario](/tasselli-dotnet/0.41.0/en/webhook-signing) e dal [client
protetto](/tasselli-dotnet/0.41.0/en/guarded-http). Un host che non lo registra non vede nessun
cambiamento: nessun servizio, nessun servizio ospitato, nessuna tabella e
nessuna route. Per ricevere webhook, vedi [Ricevere webhook](/tasselli-dotnet/0.41.0/en/inbound-webhooks).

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

// in OnModelCreating, in every database that holds a scope's webhooks
modelBuilder.ApplyTasselliWebhooks();
```

`AddTasselliWebhookStore` registra il writer, il publisher, il dispatcher
ospitato, il suggerimento di lavoro e la cancellazione del soggetto. Richiede un
`ITenantDatabaseRouter` (un host con un solo database registra
`AddTasselliSingleTenantDatabase`, uno con un database per tenant
[`AddTasselliTenantDatabases`](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant) o
[`AddTasselliTenantDatabaseSource`](/tasselli-dotnet/0.41.0/en/tenant-databases#your-own-list-of-tenants)), un `ISecretProtector` e un
`IBinarySecretProtector`; l'avvio fallisce senza. Le migrazioni le generi tu:
Tasselli mappa sei tabelle (`webhook_subscriptions`, `webhook_secrets`,
`webhook_messages`, `webhook_message_subjects`, `webhook_deliveries` e
`webhook_attempts`) e non ne distribuisce nessuna. Un database creato prima che
esistesse `VerifyEndpoints` ha bisogno di una colonna nullable in più,
`webhook_subscriptions.VerifiedUtcTicks`, anche se l'opzione resta spenta.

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
nello stesso scope restituisce `Duplicate` con l'id salvato; le chiavi sono
confrontate in modo esatto, quindi `invoice:abc` e `invoice:ABC` sono due
messaggi su ogni database. `PrepareAsync`
controlla la forma e non legge nulla dal database; un errore di forma lancia
`ArgumentException`, e un contesto che non è il database dello scope lancia una
`WebhookException` con `Webhooks.WrongStore`. Le chiavi di origine sotto
`tasselli:` appartengono a Tasselli. `IWebhookPublisher.PublishAndSaveAsync`
salva in un contesto proprio, per chi non ha una transazione di business.

Il payload è sigillato nel database sotto lo scope, il database e l'id del
messaggio, quindi un payload copiato in un'altra riga non si apre, e nemmeno uno
la cui riga indica un altro scope: non viene consegnato. Un
messaggio salvato dalla 0.39 o da una versione precedente ha la forma precedente
del sigillo e si apre ancora, finché non viene eliminato alla fine di
`Retention`. Imposta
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
  transazione. Una passata legge una sola volta le sottoscrizioni abilitate
  degli scope dei suoi messaggi, dopo aver letto i messaggi. Un messaggio senza
  corrispondenze è segnato distribuito da una sola istruzione e resta fino alla
  retention, così il recupero può raggiungerlo.
- **Invio.** Ogni consegna passa dal [client protetto](/tasselli-dotnet/0.41.0/en/guarded-http) costruito
  dalle tue opzioni: nessun proxy, nessun redirect, ogni connessione
  controllata. La richiesta porta `webhook-id`, `webhook-timestamp`,
  `webhook-signature` (una firma per ogni segreto attivo) e `user-agent:
  Tasselli-Webhooks`, e nessun header di contesto di trace o di baggage. Un
  segreto che non si apre è saltato; una consegna senza nessun segreto che si
  apra finisce `Unreadable`. Un lease dura `Timeout` più 30 secondi ed è rinnovato
  subito prima del POST.
- **Equità.** Un passaggio prende solo quanto consentono gli slot di invio
  liberi del suo database (`Parallelism`, 8) e non aspetta gli invii che avvia,
  quindi un endpoint lento occupa i propri slot e mai la presa successiva. Un
  nodo invia al massimo `DatabaseParallelism` per `Parallelism` (32) consegne
  alla volta su tutti i suoi database, il limite che aveva quando ogni
  passaggio aspettava i propri invii, e un database rifiutato per quel limite
  viene risvegliato quando si libera uno slot. Un invio che termina fa ripassare
  il suo database quando è libera almeno metà di `Parallelism`, quindi gli slot
  liberati sono presi insieme. Sono in corso al massimo `PerScopeInFlight` (4)
  consegne di uno scope e `PerSubscriptionInFlight` (2) di una sottoscrizione,
  e le righe sono prese a rotazione tra gli scope, prima quelli con meno
  consegne in corso, quindi un tenant con mille righe in scadenza o un endpoint
  lento non occupa mai tutti gli slot di invio. `BatchSize` (50) limita gli
  scope che una presa legge e le righe che prende; gli slot liberi, al massimo
  `Parallelism`, di solito ne prendono meno, e la presa smette di leggere scope
  quando altrettanti hanno righe. Ogni presa prosegue per nome di scope
  dall'ultimo letto dalla precedente, e dopo l'ultimo nome ricomincia. Uno scope o
  una sottoscrizione al proprio limite non occupa nessun posto, e l'età delle
  righe non conta. Quindi uno scope con consegne in scadenza e nessuna in corso
  aspetta al massimo un giro: 25 prese con 200 scope così e 8 slot liberi. Il
  mittente tiene fino a 256
  connessioni per host, quindi i tenant i cui endpoint condividono un host non
  si mettono in coda dietro le richieste lente degli altri. I limiti sono letti
  dal database prima di ogni presa, quindi nodi che passano lo stesso database
  nello stesso momento possono riempirli ciascuno: con più nodi dispatcher, per
  poco tempo possono essere in corso fino a tante volte i limiti quanti sono i
  nodi.

### Limitare un gruppo di scope

`PerScopeInFlight` limita uno scope. Quando un cliente ha molti scope, per esempio uno
per ogni sua applicazione, quattro lenti possono occupare tutti gli 8 posti di un nodo.
Metti gli scope di un cliente in un gruppo e limita il gruppo:

```csharp
// in OnModelCreating, next to ApplyTasselliWebhooks: one more table
modelBuilder.ApplyTasselliWebhookGroups();

// in the process that dispatches
options.PerGroupInFlight = 5;

// when you create a client, before anyone adds a subscription to its scope
await groups.SetAsync(client.Scope, client.AccountId, ct); // IWebhookScopeGroups
```

- **Il limite** è almeno `PerScopeInFlight` e al massimo `Parallelism` - 1, quindi da
  4 a 7 con i valori predefiniti, ed è spento per impostazione predefinita. Conta ogni
  consegna in corso degli scope del gruppo su tutti i nodi, messaggi di prova e
  challenge compresi. Un nodo non prende mai più del limite, ma nodi che prendono
  nello stesso momento possono superarlo per poco tempo, come i limiti di uno scope e
  di una sottoscrizione; la presa successiva conta ciò che hanno preso. I posti di un
  nodo morto tornano liberi alla fine dei suoi lease. Un gruppo con scope in più
  database ha il limite in ciascuno.
- **Turni.** Un gruppo ha un turno tra gli altri, come uno scope senza gruppo, e i suoi
  scope fanno a turno al suo interno. Un gruppo con trenta scope in attesa e posto per
  una sola consegna li serve tutti, uno alla volta.
- **Il gruppo** è un testo opaco da 1 a 200 caratteri, come l'id di un account. Usane
  uno che non nomini una persona: la cancellazione del soggetto non legge questa
  tabella. Lo confronta il database, quindi con una collation che ignora le maiuscole,
  quella predefinita di SQL Server, `ACME` e `acme` sono un solo gruppo.
- **Cambi.** Un'altra chiamata a `SetAsync` sposta lo scope, e `null` lo toglie: ciò che
  è in corso conta per il nuovo gruppo dalla presa successiva, e una presa in corso
  durante lo spostamento può contarlo per l'uno o per l'altro. Uno scope senza gruppo
  mantiene gli altri limiti. Nessuna route e nessun campo di una richiesta imposta il
  gruppo, quindi un tenant non può uscire dal proprio, e nessun membro lo rilegge.
- **Dimensionalo per i gruppi lenti.** Due gruppi lenti con un limite di 4 riempiono
  comunque 8 posti: tieni `Parallelism` sopra il limite moltiplicato per i gruppi lenti
  da reggere. Una consegna il cui
  [controllo è fallito](/tasselli-dotnet/0.41.0/en/outbound-webhooks#ask-the-host-before-every-attempt)
  mantiene il suo posto, ora per tutto il gruppo, quindi metti il limite sopra
  `PerScopeInFlight`.

Per aggiungerlo a un host in esercizio: aggiungi la chiamata nel modello e la sua
migrazione, rilascia, chiama `SetAsync` una volta per ogni scope da raggruppare e
imposta l'opzione per ultima. Il limite vale quando ce l'ha ogni nodo che consegna. Con
l'opzione impostata e la tabella non mappata, il passaggio di quel database fallisce e
un errore nel log nomina la chiamata mancante: lì nulla viene inviato, disabilitato o
eliminato finché non la aggiungi.

### Chiedere all'host prima di ogni tentativo

La distribuzione decide chi riceve un messaggio, e un tentativo può partire fino
a `MaximumAge` dopo, quando il tenant è stato sospeso o l'integrazione revocata.
Registra un `IWebhookDeliveryGate`, un singleton, per decidere di nuovo subito
prima di ogni tentativo. È facoltativo: senza, non viene chiesto nulla.

```csharp
builder.Services.AddSingleton<IWebhookDeliveryGate, TenantWebhookGate>();

internal sealed class TenantWebhookGate(ITenantDirectory tenants) : IWebhookDeliveryGate
{
    public async ValueTask<WebhookGateDecision> CheckAsync(
        WebhookDeliveryCheck check, CancellationToken cancellationToken)
    {
        TenantStatus status = await tenants.GetAsync(check.Scope, cancellationToken);
        return status switch
        {
            TenantStatus.Active => WebhookGateDecision.Send,
            TenantStatus.Suspended => WebhookGateDecision.Skip,
            _ => WebhookGateDecision.Disable,
        };
    }
}
```

| Risposta | Consegna | Sottoscrizione |
| --- | --- | --- |
| `Send` | Prosegue | Invariata |
| `Skip` | Finisce `Failed` con `Refused`, nessun tentativo contato | Invariata: nessuna pausa, nessun fallimento |
| `Disable` | Finisce `Failed` con `Refused`, nessun tentativo contato | Disabilitata con il motivo `Host` |
| Un'eccezione, nessuna risposta in 5 secondi o un valore non definito | Non parte nulla; si chiede di nuovo dopo un'attesa che cresce fino a 10 minuti, fino a `MaximumAge` | Invariata |

- **Rispondi `Skip` per ciò che non si risolverà e lancia un'eccezione solo per
  un errore passeggero.** Una consegna il cui controllo fallisce tiene il suo
  lease e intanto conta nei limiti delle consegne in corso, poi va dietro alle
  altre della sua sottoscrizione e del suo scope. Un gate che continua a fallire
  per un tipo di evento rallenta il resto di quel tenant, anche di ore dietro un
  lungo arretrato di quel tipo.
- **L'attesa dopo un controllo fallito è dello scope.** All'inizio è `Timeout` più
  30 secondi e raddoppia ogni volta che, dopo l'attesa, un controllo di quello
  scope fallisce di nuovo, fino a 10 minuti. Una risposta qualsiasi per lo scope
  ferma la crescita, e gli altri scope non aspettano. Dopo un'interruzione di ciò
  che il gate interroga, le consegne di un tenant possono quindi impiegare fino a
  10 minuti a riprendere. Un riavvio fa ripartire la crescita ma non accorcia
  un'attesa già iniziata.
- **Rispondi in fretta.** Il gate gira per ogni tentativo, compresi nuovi
  tentativi, riconsegne, messaggi di prova e challenge, e occupa uno slot di
  invio. Rispondi dalla memoria o con una sola lettura indicizzata, e usa una
  factory di contesti se legge un database.
- Un messaggio di prova o una [challenge](/tasselli-dotnet/0.41.0/en/outbound-webhooks#verify-endpoints)
  il cui controllo fallisce finisce subito con `Attempted`, così quello
  successivo aspetta solo il solito minuto. `Disable` per uno dei due, quando la
  sottoscrizione non è abilitata, rifiuta solo quell'invio.
- `Disable` vale solo per la sottoscrizione come l'ha letta il dispatcher. Se
  intanto una persona l'ha modificata, non cambia nulla e il gate è interpellato
  di nuovo dopo il lease. Un tenant può riabilitare la sottoscrizione; il gate è
  interpellato alla consegna successiva.
- Le consegne `Refused` si possono riconsegnare e recuperare come ogni consegna
  `Failed`, e il gate è interpellato di nuovo prima che partano.
- Una richiesta partita prima di una revoca non viene fermata: il gate è
  interpellato subito prima del POST, non durante.

### Raggruppare i segnali

Un tipo come `feed.changed` dice al ricevente soltanto di leggere un feed. Dopo
una notte di inattività gli serve un solo messaggio così, non mille. Marca il
tipo con `CollapsePending()`:

```csharp
webhooks.Type("feed.changed", type => type
    .Describe("New entries are in the feed.")
    .CollapsePending());
```

Quando il ricevente risponde 2xx al primo tentativo di una consegna, finiscono
anche le altre consegne di quel tipo che erano già in attesa per la stessa
sottoscrizione, senza una richiesta: il ricevente è stato avvisato dopo che
tutte erano avvenute.

**Due requisiti.** Un tipo che non li soddisfa entrambi non deve usare il flag:

- **Al ricevente serve sapere che qualcosa è successo, non che cosa.** I payload
  delle consegne raggruppate non partono mai. Un tipo di cui il ricevente
  elabora `data`, come `invoice.paid`, con il flag perde eventi.
- **Ogni consumatore ha una sola sottoscrizione per il tipo, o deduplica per
  sottoscrizione.** Tutte le sottoscrizioni di uno scope inviano un messaggio
  con lo stesso `webhook-id`. Un consumatore che riceve il tipo da due
  sottoscrizioni e deduplica fra loro risponde 200 a un id che conosce senza
  rileggere il feed, e quel 2xx fa finire consegne di cui non è mai stato
  avvisato: un segnale va perso. Dai a quel consumatore una sola sottoscrizione
  per il tipo, o fai deduplicare il suo ricevente per sottoscrizione; con il
  [ricevente di Tasselli](/tasselli-dotnet/0.41.0/en/inbound-webhooks), dai a ogni sottoscrizione una
  partizione sua.

Che cosa aspettarsi:

- **Limita le richieste, non le righe.** Ogni messaggio scrive ancora una
  consegna per ogni sottoscrizione, tenuta fino a `Retention`. Un 2xx fa finire
  al massimo 1.000 consegne in attesa, a partire da quelle con la scadenza più
  vicina; il successivo primo tentativo che riceve un 2xx ne fa finire altre.
- **Raggruppa solo un primo tentativo.** Un ricevente risponde 2xx a un
  `webhook-id` ripetuto senza agire, quindi un nuovo tentativo, un lease scaduto
  e la riconsegna o il recupero di una consegna già tentata non fanno finire
  nulla. Nemmeno una risposta diversa da 2xx fa finire nulla.
- Una consegna raggruppata è `Delivered` con il motivo di fine `Collapsed` e non
  riceve tentativi; una che era già fallita conserva i suoi tentativi e il suo
  ultimo stato. Il recupero la salta. Inviata di nuovo a mano, una mai tentata
  vale come primo tentativo e raggruppa ciò che è in attesa in quel momento.
- Un errore del database costa una richiesta in più, mai un segnale: quando le
  consegne in attesa non si possono leggere entro 2 secondi, o non si possono
  chiudere dopo il 2xx, restano e vengono inviate.

### Verificare gli endpoint

Un tenant può scrivere qualsiasi URL che passi il controllo, suo o no. Attiva
`VerifyEndpoints` per inviare eventi solo a un endpoint che ha risposto di
proposito a una challenge. È spento per impostazione predefinita.

```csharp
options.VerifyEndpoints = true;
```

Una nuova sottoscrizione è allora `Unverified`: non riceve eventi né messaggi di
prova. La creazione non invia nulla, perché il ricevente non ha ancora il
segreto. Quando il tenant lo ha installato,
`IWebhookVerification.SendChallengeAsync` o la route `verify` invia un messaggio
firmato del tipo riservato `tasselli.webhook.challenge`:

```json
{"type":"tasselli.webhook.challenge","timestamp":"2026-12-21T09:30:00.000Z","data":{"challenge":"mXq0..."}}
```

Il ricevente verifica la firma come per ogni messaggio e risponde **200** con lo
stesso valore in un membro `challenge` di primo livello:

```csharp
// after the signature check; body is the verified request body
using JsonDocument message = JsonDocument.Parse(body);
if (message.RootElement.GetProperty("type").GetString() == "tasselli.webhook.challenge")
{
    string? challenge = message.RootElement.GetProperty("data").GetProperty("challenge").GetString();
    return Results.Json(new { challenge });
}
```

La risposta deve essere un oggetto JSON non compresso di al massimo 1 KiB, senza
nomi di membri ripetuti. Il content type non è controllato. Un altro stato 2xx,
come 204, e un 200 senza il valore esatto fanno finire la challenge `Failed` con
`Unconfirmed`; qualsiasi altra risposta, redirect inclusi, la fa finire con
`Attempted`. La sottoscrizione resta com'era, e il tenant può inviare un'altra
challenge.

Che cosa fa ogni modifica mentre l'opzione è attiva:

| Modifica | Stato prima | Stato dopo | `VerifiedAt` dopo |
| --- | --- | --- | --- |
| Creazione | | `Unverified` | null |
| Nuovo URL | `Enabled`, `Unverified` | `Unverified` | null |
| Nuovo URL | `Disabled` | `Disabled` | null |
| Abilitare | `Enabled` | `Enabled` | Invariato |
| Abilitare, URL verificato | `Disabled`, `Unverified` | `Enabled` | Invariato |
| Abilitare, URL non verificato | `Disabled`, `Unverified` | `Unverified` | null |
| Disabilitare | Qualsiasi | `Disabled` | Invariato |
| Challenge confermata | `Unverified` | `Enabled` | Adesso |
| Challenge confermata | `Enabled`, `Disabled` | Invariato | Adesso |

- **Una risposta vale solo per l'URL da cui arriva.** Se l'URL cambia mentre una
  challenge è in volo, la sua risposta non verifica nulla. Una conferma non
  abilita mai una sottoscrizione che intanto una persona ha disabilitato, ma la
  sua prova è conservata: per abilitarla non serve un'altra challenge.
- **Gli eventi pubblicati prima della verifica** non aggiungono consegne. Dopo,
  `RecoverAsync` invia quelli creati a partire dalla creazione della
  sottoscrizione e dal suo ultimo cambio di URL.
- **Una alla volta.** Una challenge condivide il limite di un messaggio di
  prova: `Webhooks.TestPending` finché uno dei due è in attesa, o meno di un
  minuto dopo l'ultimo. Risponde `Webhooks.Conflict` quando l'URL è già
  verificato. Aspetta la fine di una pausa, è tentata una volta, non è mai
  riconsegnata né recuperata e non tocca mai lo stato di fallimento;
  `DisableOnStatus` non è interpellato.
- **Il valore resta fuori dai tuoi dati.** Sta solo nel payload sigillato, mai in
  un log, in una voce di audit o in una risposta delle route, e la risposta a una
  challenge non è mai salvata, nemmeno con `StoreResponseExcerpt` attivo.
- **Una sottoscrizione `Unverified` non riceve dati degli eventi.** Un messaggio
  di prova messo in coda prima che diventasse `Unverified` può ancora arrivare;
  porta solo l'id della sottoscrizione.
- **Nessuna conferma senza la sua voce di audit.** Se la voce non si può
  scrivere, la challenge finisce `Attempted` e la sottoscrizione resta com'era:
  inviane un'altra.
- Dimostra che chi controlla l'URL ha risposto di proposito, non che il
  ricevente controlla le firme.

**Con sottoscrizioni esistenti.** Quelle abilitate restano abilitate e
continuano a ricevere quando attivi l'opzione. Ognuna ha bisogno di una
challenge al prossimo cambio di URL, o quando è riabilitata dopo essere stata
disabilitata. Per chiedere una prova a tutte, disabilitale prima: ognuna si può
verificare mentre è disabilitata, e poi abilitare. Aggiorna una pagina che
mostra le sottoscrizioni, o il codice che ne legge lo stato, prima di attivare
l'opzione, così che conosca `unverified`.

**Spenta di nuovo.** Una sottoscrizione rimasta `Unverified` continua a non
ricevere eventi: la abilita una persona, e allora non serve una prova. Un cambio
di URL azzera `VerifiedAt` anche con l'opzione spenta, quindi una vecchia prova
non vale mai per un nuovo URL.

### Nuovi tentativi

| Classe | Esito | Poi |
| --- | --- | --- |
| `Delivered` | 2xx | Finita |
| `Gone` | 410 | Ritentata; tre di fila nell'arco di almeno un'ora disabilitano la sottoscrizione, o la prima quando [`DisableOnStatus`](/tasselli-dotnet/0.41.0/en/outbound-webhooks#stop-on-final-answers) la riconosce |
| `Status` | Qualsiasi altro stato, redirect inclusi | Ritentata, a meno che `DisableOnStatus` la riconosca |
| `Timeout` | Nessuna risposta entro `Timeout` | Ritentata |
| `Unreachable` | Un indirizzo rifiutato, un errore DNS, di connessione o TLS | Ritentata |

Ogni risposta non 2xx è ritentata finché la consegna ha più di `MaximumAge` (72
ore di default), poi finisce `Failed` con `Expired`. Il ritardo dopo il tentativo
`n` è `uniform(ceiling / 2, ceiling)` con `ceiling = min(MaximumBackoff,
FirstBackoff * 2^(n-1))`. Una risposta `Retry-After` che chiede di più lo
allunga, fino a un'ora; una che chiede di meno non cambia nulla.

Un tentativo fallito mette anche in pausa la sottoscrizione, nel database,
quindi un endpoint morto con mille messaggi in coda costa pochi tentativi per
finestra di pausa e ogni nodo la rispetta. La pausa dura quanto quel ritardo,
`Retry-After` compreso, ma `n` conta i fallimenti di fila della sottoscrizione e
non i tentativi della consegna. I tentativi in corso insieme sono un solo
fallimento, e una risposta 2xx qualsiasi chiude la pausa e azzera il conteggio.
La pausa è salvata solo sulla sottoscrizione: un fallimento scrive le stesse
poche righe, qualunque sia il numero di consegne in attesa, e il log delle
consegne riporta la fine della pausa come loro prossima scadenza.

Quando una pausa finisce, un messaggio di prova passa per primo, poi le consegne
con meno tentativi. Un endpoint che rifiuta alcuni eventi e accetta gli altri
riceve quindi gli altri: uno rifiutato passa dietro a quelli non ancora tentati.
Una lunga serie di eventi rifiutati ritarda comunque quelli che la seguono,
perché ogni pausa lascia partire solo `PerSubscriptionInFlight` consegne.

Un tentativo `Unreachable` non salva nessuna durata, e nessun corpo
di risposta è salvato a meno che `StoreResponseExcerpt` sia attivo: allora
sono conservati i primi 256 byte del corpo grezzo, decodificati come UTF-8 con
i caratteri di controllo sostituiti, e sigillati.

L'estratto è un canale di lettura verso la destinazione. Un tenant che gestisce
una sottoscrizione può puntarla verso qualunque endpoint POST raggiunto dal tuo
indirizzo di uscita, incluso un servizio terzo che ammette quell'indirizzo, e
leggere l'inizio della risposta, accanto al codice di stato che il log mostra
sempre, nel log delle consegne che vede ogni persona a cui `IWebhookAccess`
permette di gestire lo scope. Attivalo solo quando i tenant ne hanno bisogno, e
metti in `DeniedNetworks` i servizi che si fidano del tuo indirizzo di uscita.

A differenza del sink del rilevamento, anche un 4xx è ritentato: l'endpoint di
un tenant risponde 401 mentre ruota il segreto e 404 durante un deploy, e
fallire subito queste risposte perde eventi che il tenant non può riavere.

### Fermarsi alle risposte definitive

Quando il tuo contratto con i riceventi dice che alcuni stati significano
"basta", indicali con `WebhookOptions.DisableOnStatus`. È null per impostazione
predefinita, e allora valgono i nuovi tentativi descritti sopra.

```csharp
options.DisableOnStatus = status =>
    status is >= 300 and < 400
    || status is >= 400 and < 500 and not (408 or 410 or 425 or 429);
```

La prima risposta che riconosce disabilita la sottoscrizione con il motivo
`Rejected`, o `Gone` per un 410: la consegna finisce `Failed` con `Disabled`, il
suo tentativo è registrato e `IWebhookSubscriptionObserver` è avvisato. Le altre
consegne della sottoscrizione finiscono alla manutenzione successiva. La
funzione è interpellata per ogni stato diverso da 2xx, mai per un messaggio di
prova, una challenge, un timeout o un endpoint irraggiungibile. Un'eccezione
vale false. Se una persona ha modificato la sottoscrizione mentre la richiesta
era in corso, o se la voce di audit della disabilitazione non si può scrivere,
la risposta è un fallimento ordinario ed è ritentata.

**Basta un 404 isolato.** Se la funzione riconosce il 404, uno solo, come una
risposta durante un deploy o da un proxy mal configurato, disabilita la
sottoscrizione, e nulla la raggiunge finché una persona non la riabilita.
Riconosci solo gli stati che i tuoi riceventi inviano di proposito, e avvisa il
tenant dall'observer.

Sistemato l'endpoint, il tenant riabilita la sottoscrizione e recupera ciò che
ha perso. Il recupero sceglie in base alla creazione del messaggio, che viene
prima del fallimento, quindi fallo partire da `FailingSince - MaximumAge`. Leggi
`FailingSince` prima di riabilitare, che lo azzera, o prendilo dall'avviso
dell'observer. Partire troppo presto non fa danni: i messaggi già consegnati
sono saltati.

### Manutenzione e retention

Ogni `MaintenanceInterval` per database: una sottoscrizione che fallisce da
`DisableAfter` con almeno dieci fallimenti di fila, contati come per la pausa, è
disabilitata con `Failing`, e una con una serie completa di 410 con `Gone`; le
consegne in attesa di una sottoscrizione disabilitata o non verificata finiscono
`Disabled`, e così una consegna la cui sottoscrizione è stata eliminata mentre
veniva scritta; le consegne oltre la loro età finiscono `Expired` anche se la
sottoscrizione è in pausa; i segreti scaduti sono eliminati; e i messaggi più
vecchi di `Retention` (14 giorni) sono eliminati con soggetti, consegne e
tentativi, a meno che il messaggio non sia ancora distribuito o una consegna sia
ancora in attesa.
`IWebhookSubscriptionObserver` è avvisato una volta quando una sottoscrizione
fallisce da `WarnAfter` e una volta quando è disabilitata, anche dal gate o da
una risposta definitiva. L'observer gira dopo il commit, con un budget di 10
secondi, e un errore è registrato, non ritentato. Una disabilitazione è
comunicata al massimo una volta: un arresto improvviso, o un commit la cui
risposta va persa, fa perdere l'avviso, quindi fa fede la voce di audit
`webhooks.subscription-auto-disabled`.

### Gestire in un processo, consegnare in un altro

Quando più processi di un'applicazione usano i webhook e uno solo può
raggiungere gli endpoint dei tenant, come un worker su una rete isolata, spegni
il dispatcher negli altri:

```csharp
builder.Services.AddTasselliWebhookStore<AppDbContext>(options => options.Dispatch = false);
```

Quel processo non prende in carico, non invia e non mantiene nulla, non esegue
query di polling (a meno che registri i
[gauge della coda](/tasselli-dotnet/0.41.0/en/outbound-webhooks#watch-the-queue)) e non crea alcun client
HTTP. La pubblicazione,
`IWebhookSubscriptions` e la cancellazione del soggetto funzionano come prima, e
le loro righe aspettano un processo che consegna.

- **Tieni un processo che consegna** per ogni database. Senza, nulla viene
  consegnato, fatto scadere, disabilitato o eliminato alla fine di `Retention`, e
  i messaggi si accumulano. Un processo con `Dispatch` spento lo scrive nel log
  all'avvio.
- **Ritardo.** Il suggerimento di lavoro raggiunge solo il processo che ha
  salvato, quindi il processo che consegna trova le righe al polling successivo:
  fino al suo `IdleInterval`, 30 secondi per impostazione predefinita. Abbassalo
  lì se è troppo.
- **Stessa configurazione.** Dai a ogni processo gli stessi tipi e le stesse
  opzioni di `AddTasselliWebhooks` e le stesse chiavi di protezione: un segreto
  sigillato con chiavi che il processo che consegna non ha fa finire le sue
  consegne `Unreadable`.
- **Controllo dell'URL.** Avviene nel processo che serve la creazione o il
  cambio, che quindi ha bisogno della tua callback `AllowedDestinations` e, se non
  [spegni la risoluzione dei nomi](/tasselli-dotnet/0.41.0/en/outbound-webhooks#check-urls-without-dns),
  del DNS. Il controllo vincolante resta a ogni connessione del processo che
  consegna.
- **L'avvio** fallisce ancora senza il router, senza i protettori o con opzioni
  non valide. `Dispatch` è letto una volta sola, quando i servizi dei webhook
  sono risolti per la prima volta, di norma all'avvio: una configurazione
  ricaricata non cambia nulla finché il processo non riparte.

Il gate delle consegne, `DisableOnStatus` e `CollapsePending()` agiscono solo
nel processo che consegna. `VerifyEndpoints` è letto dal processo che serve le
chiamate di gestione e le route; il processo che consegna conferma una challenge
qualunque sia la propria impostazione. Ogni processo che gestisce le
sottoscrizioni deve usare lo stesso valore: un'abilitazione o un cambio di URL
tramite uno con l'opzione spenta non richiede una prova. I contatori dei
tentativi e dei completamenti, `tasselli.webhook.address-refused` e le chiamate
a `IWebhookSubscriptionObserver` arrivano dal processo che consegna, e
`HostOptions.ShutdownTimeout` conta solo lì.

### Controllare gli URL senza DNS

Il controllo dell'URL risolve il nome dell'host, quindi il processo che crea le
sottoscrizioni ha bisogno del DNS. Un nome senza risposta dopo 5 secondi viene
rifiutato. Quando quel processo ne è privo di proposito, lascia il nome al
processo che consegna:

```csharp
options.ResolveNamesAtUrlCheck = false;
```

Viene saltata solo la risoluzione. Lo schema, la porta, i nomi rifiutati come
`.internal` e `AllowedDestinations` sono controllati come prima, e un indirizzo IP
nell'URL deve ancora passare la regola degli indirizzi, `DeniedNetworks` e
`DenyAddress`. Per un nome, questi valgono a ogni connessione del processo che
consegna, che li controlla qualunque sia l'opzione: un nome con un indirizzo privato
è accettato alla creazione e mai raggiunto.

- **Anche un nome sbagliato è accettato.** Il tenant lo vede dopo: ogni tentativo nel
  log delle consegne è `Unreachable`, come per un server spento, e dopo
  `DisableAfter` la sottoscrizione viene disabilitata.
- **Accendi insieme [`VerifyEndpoints`](/tasselli-dotnet/0.41.0/en/outbound-webhooks#verify-endpoints).** La
  sottoscrizione resta allora `Unverified`, la sua challenge finisce `Attempted` e un
  nome sbagliato non riceve mai un evento.
- **`tasselli.webhook.address-refused`** arriva allora anche per un nome che ha sempre
  avuto un indirizzo privato, e non solo per uno cambiato dopo il controllo.

## Tenancy e cancellazione

Tutte le righe di uno scope stanno nel database che il router indica per esso, e
il dispatcher apre i contesti solo tramite `router.OpenAsync`. La distribuzione
legge le sottoscrizioni dello scope del messaggio, quindi un evento di un tenant
non raggiunge mai l'endpoint di un altro tenant. Prende fino a 200 messaggi alla
volta; quando ne aspettano di più, gli scope si dividono quei posti, così un picco
di uno non trattiene gli altri.

La cancellazione del soggetto ha un partecipante chiamato `tasselli.webhooks`
nella fase delle notifiche. In ogni database del router elimina i messaggi le
cui righe soggetto nominano la chiave account, con le loro consegne e i loro
tentativi, consegnati o no, e sostituisce i campi autore delle sottoscrizioni
che nominano il soggetto. Un messaggio pubblicato senza `SubjectKeys` non può
essere trovato per soggetto; il suo limite è `Retention`.

### Row-level security su PostgreSQL

`IWebhookSubscriptions` limita già ogni istruzione a uno scope. Quando gli scope
condividono un database, la row-level security aggiunge un secondo controllo
dentro PostgreSQL: una tua query che dimentica lo scope raggiunge comunque un
solo scope. È facoltativa e Tasselli non distribuisce SQL: gli script qui sotto
sono esempi da adattare. I test PostgreSQL di Tasselli li eseguono così come
sono.

Servono due ruoli del database, perché il dispatcher lavora su tutti gli scope:

| Ruolo | Chi lo usa per connettersi | Con la row-level security |
| --- | --- | --- |
| `webhook_app` | L'applicazione: pubblicazione, `IWebhookSubscriptions`, `IWebhookVerification` e `IWebhookSecretResealer` | Le righe dello scope corrente |
| `webhook_dispatcher` | Il processo che consegna: distribuzione, invio, manutenzione e conservazione; anche la cancellazione del soggetto e i [gauge della coda](/tasselli-dotnet/0.41.0/en/outbound-webhooks#watch-the-queue) | Tutti gli scope |
| Il proprietario delle tabelle | Solo le tue migrazioni, mai un processo in esecuzione | `FORCE` sottopone anche lui alle policy |

I servizi di gestione, il dispatcher e la cancellazione aprono tutti i loro
contesti come `TenantDatabaseAccess.Application`, quindi **un solo processo non
può usare entrambi i ruoli**. Usane due, come in "Gestire in un processo,
consegnare in un altro": l'applicazione con `Dispatch` spento, e un processo di
consegna la cui stringa di connessione indica l'altro ruolo.

```csharp
// The application process, connected as webhook_app.
builder.Services.AddDbContextFactory<AppDbContext>(options =>
    options.UseNpgsql(appConnectionString).AddInterceptors(new WebhookScopeInterceptor()));
builder.Services.AddTasselliSingleTenantDatabase<AppDbContext>();
builder.Services.AddTasselliWebhookStore<AppDbContext>(options => options.Dispatch = false);

// after UseAuthentication: the scope your own tenant check answers, never one
// read from the route or the body
app.Use(async (http, next) =>
{
    WebhookScopeInterceptor.Scope = tenants.ScopeOf(http.User);
    await next(http);
});
```

```csharp
// The delivery process, connected as webhook_dispatcher, without the interceptor.
builder.Services.AddDbContextFactory<AppDbContext>(options => options.UseNpgsql(dispatcherConnectionString));
builder.Services.AddTasselliSingleTenantDatabase<AppDbContext>();
builder.Services.AddTasselliWebhookStore<AppDbContext>();
```

`AddTasselliWebhookStore` con `Dispatch` acceso e il ruolo `webhook_app` non
trova righe, non consegna nulla e non registra errori. Con `webhook_app`,
`AddTasselliWebhookQueueMetrics` riporta una coda vuota, anche qui senza errori,
quindi i suoi allarmi non scattano mai. Registra i gauge nel processo di consegna.
Per accorgerti che quel processo non c'è più, usa un allarme sui dati mancanti, o
un altro processo il cui login ha il ruolo `webhook_dispatcher`.

**Un login, un ruolo.** PostgreSQL somma le policy di tutti i ruoli di cui un
login è membro. Un login con entrambi i ruoli vede tutti gli scope, senza errori,
e una query che dimentica lo scope raggiunge ogni tenant. Quindi:

- L'applicazione e il processo di consegna si connettono con login diversi, e ogni
  login ha esattamente uno dei due ruoli.
- Nessuno dei due login possiede le tabelle, è superuser o ha `BYPASSRLS`.
- Revoca i diritti che un login esistente aveva già su queste tabelle, diretti o
  tramite un altro ruolo. Lo script non li toglie, e `TRUNCATE` non è soggetto alle
  policy.

**Imposta lo scope.** Le policy leggono l'impostazione `app.webhook_scope`.
Tasselli legge fuori da una transazione in molti punti: gli elenchi, il controllo
prima di ogni modifica, il registro delle consegne e il controllo dei duplicati
di una pubblicazione. Un'impostazione locale a una transazione sparisce prima di
quelle query. Impostala quindi a ogni apertura di una connessione, con un
interceptor sul contesto dell'applicazione:

```csharp
public sealed class WebhookScopeInterceptor : DbConnectionInterceptor
{
    private static readonly AsyncLocal<string?> Ambient = new();

    // The webhook scope of the current flow; null when it has none.
    public static string? Scope
    {
        get => Ambient.Value;
        set => Ambient.Value = value;
    }

    public override void ConnectionOpened(DbConnection connection, ConnectionEndEventData eventData)
    {
        using DbCommand command = SetScope(connection);
        command.ExecuteNonQuery();
    }

    public override async Task ConnectionOpenedAsync(
        DbConnection connection, ConnectionEndEventData eventData, CancellationToken cancellationToken = default)
    {
        await using DbCommand command = SetScope(connection);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    // Runs at every open, also without a scope: the empty value replaces
    // whatever an earlier use of the pooled connection left.
    private static DbCommand SetScope(DbConnection connection)
    {
        DbCommand command = connection.CreateCommand();
        command.CommandText = "SELECT set_config('app.webhook_scope', @scope, false)";
        DbParameter scope = command.CreateParameter();
        scope.ParameterName = "scope";
        scope.Value = Scope ?? "";
        command.Parameters.Add(scope);
        return command;
    }
}
```

- Le connessioni sono in un pool. L'interceptor scrive l'impostazione a ogni
  apertura, anche con un valore vuoto, quindi una richiesta non lavora mai con lo
  scope della precedente. Tieni attivo anche il ripristino delle connessioni
  restituite di Npgsql: non impostare `No Reset On Close`.
- EF Core apre la connessione per ogni operazione, quindi il costo è un breve
  giro di rete per operazione, o uno per transazione.
- Non usarlo dietro un pooler in modalità transazione, come PgBouncer con
  `pool_mode = transaction`: un'impostazione di sessione resterebbe su una
  connessione al server condivisa con altri client. Connettiti direttamente o in
  modalità sessione. Per lo stesso motivo non impostare `Multiplexing=true` nella
  stringa di connessione di Npgsql.
- Senza scope non si vede nulla: un elenco è vuoto, una modifica risponde
  `Webhooks.NotFound` e un inserimento è rifiutato dalla policy. `CreateAsync`
  scambia quel rifiuto per una corsa persa e risponde `Webhooks.Conflict`: se
  succede a ogni creazione, controlla prima lo scope. `PurgeScopeAsync` e
  `ResealAsync` non cambiano nulla e non segnalano errori. Lo stesso accade
  quando lo scope impostato è diverso da quello passato al servizio.

In una transazione tua, come un lavoro in background che pubblica per un tenant,
imposta lo scope solo per quella transazione. Il valore finisce con essa, e fino
ad allora prevale su quello dell'interceptor. Impostalo prima di `PublishAsync`,
che legge, e pubblica per un solo scope per transazione: con `SubjectKeys`, il
commit controlla le righe dei soggetti con l'ultimo scope impostato e rifiuta
quelle di un altro:

```csharp
await using var tx = await db.Database.BeginTransactionAsync(ct);
await db.Database.ExecuteSqlAsync(
    $"SELECT set_config('app.webhook_scope', {tenant.Scope}, true)", ct);
invoice.MarkPaid();
await webhookWriter.PublishAsync(prepared, db, ct);
await db.SaveChangesAsync(ct);
await tx.CommitAsync(ct);
```

Con una strategia di esecuzione che ritenta, esegui questo blocco dentro
`CreateExecutionStrategy().ExecuteAsync`, come ogni transazione che apri.

**Applica lo script** come proprietario delle tabelle, con i processi fermi. Da
quando va in commit, un processo che si connette ancora con il vecchio login,
proprietario compreso, non trova righe: il dispatcher non consegna nulla e non
registra errori, una cancellazione riporta `Done` con zero righe, e ogni
pubblicazione è rifiutata e annulla con sé la tua transazione. Nell'ordine:

1. Prepara i due login, con i diritti che servono a ogni processo sulle altre tue
   tabelle, e le due stringhe di connessione.
2. Ferma tutti i processi che usano le tabelle dei webhook.
3. Esegui lo script in una sola transazione, per esempio con
   `psql --single-transaction --set ON_ERROR_STOP=1`, così un errore non lascia
   nulla a metà.
4. Avvia il processo di consegna e l'applicazione con i nuovi login.
5. Pubblica un evento e controlla che arrivi, e che un elenco senza scope sia
   vuoto.

Per tornare indietro, esegui `DISABLE ROW LEVEL SECURITY` su queste tabelle come
loro proprietario, e ridai al vecchio login i diritti che hai revocato.

Lo script presuppone lo schema di `ApplyTasselliWebhooks("webhooks")` e i nomi
delle proprietà come nomi di colonna; adattali se i tuoi sono diversi.

Se generi script come questo dalle annotazioni del tuo modello, trova le tabelle
dallo schema o da `GetTableName()`, come `webhook_subscriptions`. I tipi delle
entità di Tasselli sono interni e i loro nomi possono cambiare; il contratto sono
i nomi delle tabelle:

```csharp
modelBuilder.ApplyTasselliWebhooks("webhooks");
foreach (IMutableEntityType entity in modelBuilder.Model.GetEntityTypes()
    .Where(entity => entity.GetSchema() == "webhooks").ToArray())
{
    modelBuilder.Entity(entity.ClrType).HasAnnotation("App:Reader", "webhook_app");
}
```

Row-level security di PostgreSQL per le tabelle dei webhook:

```sql
-- Give the LOGIN roles a password, or grant each role to a login of its own
-- instead. No login gets both roles: it would see every scope. Neither the
-- roles nor those logins own a table, are superusers or have BYPASSRLS.
CREATE ROLE webhook_app LOGIN;
CREATE ROLE webhook_dispatcher LOGIN;

GRANT USAGE ON SCHEMA webhooks TO webhook_app, webhook_dispatcher;

GRANT SELECT, INSERT, UPDATE, DELETE ON webhooks.webhook_subscriptions,
    webhooks.webhook_secrets, webhooks.webhook_deliveries TO webhook_app;
GRANT SELECT, INSERT, DELETE ON webhooks.webhook_messages,
    webhooks.webhook_message_subjects TO webhook_app;
GRANT SELECT, DELETE ON webhooks.webhook_attempts TO webhook_app;

GRANT SELECT, UPDATE ON webhooks.webhook_subscriptions TO webhook_dispatcher;
GRANT SELECT, DELETE ON webhooks.webhook_secrets,
    webhooks.webhook_message_subjects TO webhook_dispatcher;
GRANT SELECT, UPDATE, DELETE ON webhooks.webhook_messages TO webhook_dispatcher;
GRANT SELECT, INSERT, UPDATE, DELETE ON webhooks.webhook_deliveries TO webhook_dispatcher;
GRANT SELECT, INSERT, DELETE ON webhooks.webhook_attempts TO webhook_dispatcher;

-- The scope of the connection or transaction; null, which matches no row,
-- while none is set.
CREATE FUNCTION webhooks.current_scope() RETURNS text
    LANGUAGE sql STABLE
    AS $$ SELECT NULLIF(current_setting('app.webhook_scope', true), '') $$;
REVOKE ALL ON FUNCTION webhooks.current_scope() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION webhooks.current_scope() TO webhook_app;

ALTER TABLE webhooks.webhook_subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_subscriptions FORCE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_secrets FORCE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_messages FORCE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_message_subjects ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_message_subjects FORCE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_deliveries FORCE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_attempts FORCE ROW LEVEL SECURITY;

-- The application: the rows of the current scope only. WITH CHECK also stops
-- an update that would move a row to another scope.
CREATE POLICY scope_rows ON webhooks.webhook_subscriptions TO webhook_app
    USING ("Scope" = webhooks.current_scope())
    WITH CHECK ("Scope" = webhooks.current_scope());
CREATE POLICY scope_rows ON webhooks.webhook_secrets TO webhook_app
    USING ("Scope" = webhooks.current_scope())
    WITH CHECK ("Scope" = webhooks.current_scope());
CREATE POLICY scope_rows ON webhooks.webhook_messages TO webhook_app
    USING ("Scope" = webhooks.current_scope())
    WITH CHECK ("Scope" = webhooks.current_scope());
CREATE POLICY scope_rows ON webhooks.webhook_deliveries TO webhook_app
    USING ("Scope" = webhooks.current_scope())
    WITH CHECK ("Scope" = webhooks.current_scope());
CREATE POLICY scope_rows ON webhooks.webhook_attempts TO webhook_app
    USING ("Scope" = webhooks.current_scope())
    WITH CHECK ("Scope" = webhooks.current_scope());

-- Subject rows have no scope: the application reaches the ones whose message
-- it can see.
CREATE POLICY scope_rows ON webhooks.webhook_message_subjects
    FOR SELECT TO webhook_app
    USING (EXISTS (SELECT 1 FROM webhooks.webhook_messages AS message
        WHERE message."Id" = "MessageId"
            AND message."Scope" = webhooks.current_scope()));
CREATE POLICY scope_deletes ON webhooks.webhook_message_subjects
    FOR DELETE TO webhook_app
    USING (EXISTS (SELECT 1 FROM webhooks.webhook_messages AS message
        WHERE message."Id" = "MessageId"
            AND message."Scope" = webhooks.current_scope()));

-- EF Core inserts the subject rows before their message, so the insert policy
-- asks only for a scope and the trigger looks for the message at the commit,
-- under the policies of the application's role.
CREATE POLICY scope_inserts ON webhooks.webhook_message_subjects
    FOR INSERT TO webhook_app
    WITH CHECK (webhooks.current_scope() IS NOT NULL);
CREATE FUNCTION webhooks.require_visible_message() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM webhooks.webhook_messages AS message
        WHERE message."Id" = NEW."MessageId") THEN
        RAISE EXCEPTION 'a webhook subject row names no message of the current scope'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION webhooks.require_visible_message() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER require_visible_message
    AFTER INSERT ON webhooks.webhook_message_subjects
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION webhooks.require_visible_message();

-- Every scope for the dispatcher; its grants still limit what it may do.
CREATE POLICY every_scope ON webhooks.webhook_subscriptions
    TO webhook_dispatcher USING (true) WITH CHECK (true);
CREATE POLICY every_scope ON webhooks.webhook_secrets
    TO webhook_dispatcher USING (true) WITH CHECK (true);
CREATE POLICY every_scope ON webhooks.webhook_messages
    TO webhook_dispatcher USING (true) WITH CHECK (true);
CREATE POLICY every_scope ON webhooks.webhook_message_subjects
    TO webhook_dispatcher USING (true) WITH CHECK (true);
CREATE POLICY every_scope ON webhooks.webhook_deliveries
    TO webhook_dispatcher USING (true) WITH CHECK (true);
CREATE POLICY every_scope ON webhooks.webhook_attempts
    TO webhook_dispatcher USING (true) WITH CHECK (true);
```

Con [`ApplyTasselliWebhookGroups`](/tasselli-dotnet/0.41.0/en/outbound-webhooks#cap-a-group-of-scopes) c'è una
tabella in più, che il dispatcher legge soltanto. Quando una policy nasconde le sue righe
al dispatcher, ogni scope conta come uno senza gruppo: il limite è spento e nessun errore
lo dice. Senza il diritto di leggere la tabella ogni presa del database fallisce, quindi
lì nulla viene inviato, e il log ha il tipo dell'errore. Row-level security di PostgreSQL per i gruppi di
scope dei webhook:

```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON webhooks.webhook_scope_groups TO webhook_app;
GRANT SELECT ON webhooks.webhook_scope_groups TO webhook_dispatcher;

ALTER TABLE webhooks.webhook_scope_groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_scope_groups FORCE ROW LEVEL SECURITY;
CREATE POLICY scope_rows ON webhooks.webhook_scope_groups TO webhook_app
    USING ("Scope" = webhooks.current_scope())
    WITH CHECK ("Scope" = webhooks.current_scope());
CREATE POLICY every_scope ON webhooks.webhook_scope_groups
    FOR SELECT TO webhook_dispatcher USING (true);
```

Su cosa si basa ogni tabella:

- Sottoscrizioni, segreti, messaggi, consegne, tentativi e gruppi hanno `Scope`, e la
  policy lo confronta. L'applicazione non modifica mai un messaggio e non scrive
  mai un tentativo, quindi non ne ha il diritto.
- `webhook_message_subjects` non ha uno scope. Le sue righe sono visibili tramite
  il loro messaggio, e un commit fallisce quando una riga nuova indica un
  messaggio che il ruolo non può vedere. Senza quel controllo uno scope potrebbe
  associare un soggetto al messaggio di un altro e farlo eliminare da una
  cancellazione. Non sostituire il trigger con un controllo nella policy di
  inserimento: il messaggio non esiste ancora quando arrivano le righe dei suoi
  soggetti, e ogni pubblicazione con `SubjectKeys` fallirebbe.

Le policy decidono quali righe raggiunge un ruolo, non se lo scope è quello
giusto: un processo che può eseguire SQL qualsiasi può anche impostare
`app.webhook_scope`. Prendi il valore dal tuo controllo del tenant.

**Cancellazione del soggetto.** Cerca una chiave account in tutti gli scope,
quindi ha bisogno del ruolo `webhook_dispatcher`. Con `webhook_app` vede uno
scope o nessuno, e riporta comunque `Done` con troppe poche righe, o zero. Esegui
le cancellazioni nel processo di consegna, o in un processo dedicato il cui login
ha il ruolo `webhook_dispatcher`. Una cancellazione esegue solo i partecipanti
registrati nel suo processo, quindi quel processo deve registrarli tutti, e il suo
login ha bisogno dei diritti che ciascuno usa.

**Audit trail.** Con `IAuditTrail` registrato, entrambi i ruoli aggiungono voci
di audit: l'applicazione per ogni modifica, il dispatcher per una
disabilitazione automatica e per una challenge confermata. Dai a entrambi i
diritti dell'applicazione sulle tabelle di audit. Quando anche quelle tabelle
hanno delle policy (vedi
[row-level security dell'audit trail](/tasselli-dotnet/0.41.0/en/audit-trail#row-level-security)),
imposta `app.tenant` nello stesso interceptor, e dai al dispatcher una policy che
gli permetta di scrivere le voci di ogni tenant. Le callback del processo di
consegna, come `IWebhookDeliveryGate` e `IWebhookSubscriptionObserver`, hanno
bisogno dei diritti sulle tabelle che leggono.

**Migrazioni e backup.** Le policy non toccano il DDL. Una migrazione che sposta
righe dei webhook, e `pg_dump`, hanno bisogno di un ruolo con `BYPASSRLS`. Quando
un aggiornamento aggiunge una tabella dei webhook, aggiungi i suoi diritti e le
sue policy nello stesso passo.

**Receipt.** Nemmeno `webhook_receipts`, dei
[receiver in ingresso](/tasselli-dotnet/0.41.0/en/inbound-webhooks#receipt-store), ha uno scope. Ha
una partizione, e la pulizia oraria elimina in tutte, quindi una policy per
tenant fermerebbe la pulizia senza un errore. Dai allo store un tipo di contesto
e un ruolo suoi, e al ruolo dell'applicazione nessun diritto:

```csharp
builder.Services.AddDbContextFactory<ReceiptsDbContext>(options => options.UseNpgsql(receiverConnectionString));
builder.Services.AddTasselliWebhookReceipts<ReceiptsDbContext>();
```

Mappa la tabella con `ApplyTasselliWebhookReceipts("webhooks")` in
`ReceiptsDbContext`, e anche nel contesto che possiede le tue migrazioni.
Row-level security di PostgreSQL per le receipt dei webhook:

```sql
CREATE ROLE webhook_receiver LOGIN;
GRANT USAGE ON SCHEMA webhooks TO webhook_receiver;
GRANT SELECT, INSERT, UPDATE, DELETE ON webhooks.webhook_receipts TO webhook_receiver;

ALTER TABLE webhooks.webhook_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhooks.webhook_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY every_receipt ON webhooks.webhook_receipts
    TO webhook_receiver USING (true) WITH CHECK (true);
```

SQL Server: non coperto; non ci sono né uno script né un test.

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
  passare tutti la regola, `DeniedNetworks` e `DenyAddress`, e la tua callback
  `AllowedDestinations`. Un processo senza DNS può
  [omettere la risoluzione](/tasselli-dotnet/0.41.0/en/outbound-webhooks#check-urls-without-dns). Ogni
  errore, DNS incluso, è lo stesso
  `Webhooks.InvalidUrl` senza dettagli. Il controllo è una cortesia: quello
  vincolante gira a ogni connessione.
- **Limiti.** 20 sottoscrizioni per scope (`MaximumSubscriptionsPerScope`, fino
  a 100), 100 tipi per sottoscrizione e 3 segreti attivi: `Webhooks.LimitReached`.
  Una creazione conta e inserisce in un'unica transazione serializable, quindi
  creazioni concorrenti non superano mai il limite; una che continua a perdere
  contro le altre risponde `Webhooks.Conflict`. Una descrizione ha al massimo
  200 caratteri, senza caratteri di controllo o di formato (come un override
  bidirezionale).
- **Creare una volta sola.** `CreateAsync(scope, request, requestKey, ct)` serve a
  chi può chiedere due volte, come un job che non ha avuto risposta. La chiave è
  un tuo testo con la grammatica di una chiave di origine, uguale a ogni
  tentativo, e non nomina persone né segreti. Finché la sottoscrizione esiste, la
  stessa chiave con lo stesso contenuto la restituisce com'è ora, con `Secret`
  null: se la prima risposta è andata persa, è perso anche il suo segreto, e
  `RotateSecretAsync` ne dà uno nuovo. Un contenuto diverso è rifiutato con
  `Webhooks.Conflict`, e così il primo contenuto dopo una modifica della
  sottoscrizione. Dopo un'eliminazione la chiave crea di nuovo, con lo stesso id.
  L'id della sottoscrizione deriva dallo scope e dalla chiave, quindi non serve
  una migrazione.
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
  manutenzione disabilita (`Failing`, `Gone`), e così il gate delle consegne
  (`Host`) e una risposta definitiva (`Rejected`, `Gone`). Abilitare azzera lo
  stato di fallimento e la pausa. Con `VerifyEndpoints` attivo, per abilitare
  serve un [URL verificato](/tasselli-dotnet/0.41.0/en/outbound-webhooks#verify-endpoints).
- **Cambio di URL.** In una transazione cambiano l'URL, `UrlChangedAt` e la
  versione, e le consegne in attesa e in lease della sottoscrizione finiscono
  `Failed` con `UrlChanged`. Una consegna presa prima del cambio e rinnovata
  dopo finisce allo stesso modo senza POST, e un POST già in volo raggiunge il
  vecchio URL, quello a cui era indirizzato. Il nuovo URL riparte da capo: la
  pausa, lo stato di fallimento, la serie di 410 e `VerifiedAt` sono azzerati.
  Cambiare solo i tipi o la descrizione lascia com'erano `UrlChangedAt`, la
  pausa e lo stato di fallimento. Un messaggio è confrontato con il cambio
  tramite la sua ora di creazione, scritta dal nodo che lo ha pubblicato, e
  l'ora del cambio, scritta dal nodo che lo ha servito: tieni sincronizzati gli
  orologi dei nodi con NTP, perché un messaggio pubblicato entro lo scarto dal
  cambio può cadere da entrambe le parti.
- **Eliminare** rimuove la sottoscrizione con i suoi segreti, le consegne e i
  tentativi. `PurgeScopeAsync(scope)` elimina ogni riga di uno scope, compreso il suo
  gruppo: chiamala dalla procedura di rimozione dei tenant del tuo host.

### Test, log, riconsegna e recupero

`SendTestAsync` mette in coda un messaggio del tipo riservato
`tasselli.webhook.ping` e restituisce l'id della consegna; funziona su una
sottoscrizione disabilitata, aspetta la fine della pausa della sottoscrizione
come ogni consegna, è tentato una volta, non tocca mai lo stato di fallimento ed
è rifiutato con `Webhooks.TestPending` finché un altro è in attesa o meno di un
minuto dopo l'ultimo, così un tenant non può tenere occupato un endpoint lento
con i test. Con `VerifyEndpoints` attivo, una sottoscrizione né verificata né
abilitata risponde `Webhooks.NotVerified`: inviale una challenge. Nulla aspetta
l'endpoint del tenant: leggi il risultato dal log.

`ListDeliveriesAsync` pagina il log dal più recente (stato, motivo di fine,
tipo, id del messaggio, tentativi, prossima scadenza, ultima classe e codice di
stato) e `GetDeliveryAsync` aggiunge i tentativi: numero, ora, classe, stato e
durata.

`RedeliverAsync` invia di nuovo una consegna `Delivered` o `Failed` con lo
stesso `webhook-id`, in scadenza adesso, con una nuova età. È rifiutata con
`Webhooks.NotRedeliverable` per una consegna in attesa o in lease, un messaggio
di test, una challenge, un messaggio oltre la retention, una sottoscrizione non
abilitata, un messaggio creato prima dell'ultimo cambio di URL della
sottoscrizione, o un messaggio di un tipo che la sottoscrizione non seleziona
più o che lo scope non può più vedere.

`RecoverAsync(subscriptionId, since)` prende i messaggi dello scope creati a
partire da `since`, dalla creazione della sottoscrizione e dal suo ultimo cambio
di URL, entro la retention, che la sottoscrizione seleziona. Crea la consegna
che un messaggio non ha mai avuto, invia di nuovo una consegna `Failed`, per
qualsiasi motivo, e lascia stare quelle `Delivered`, `Pending` e `Leased`.
Gestisce al massimo 10.000 messaggi a chiamata e dice se ne restano: chiamala di
nuovo. Conferma ogni 500 messaggi con la propria voce di audit, quindi una
chiamata che fallisce a metà tiene quello che ha fatto e la chiamata dopo
riparte da lì. Funziona solo su una sottoscrizione abilitata.

Un tenant che ha risolto un endpoint rotto passando a un nuovo URL ha bisogno del
lavoro fallito sul vecchio: `RecoverAsync(..., acrossUrlChange: true)` toglie il
limite dell'ultimo cambio di URL e invia di nuovo anche le consegne finite
`UrlChanged`. La riconsegna semplice e il recupero semplice non raggiungono mai
un messaggio più vecchio dell'ultimo cambio di URL, quindi una sessione rubata
che cambia l'URL non può portare lo storico a un nuovo endpoint senza passare
da ciò che metti sulle route del gruppo `Changes` (vedi [le
route](/tasselli-dotnet/0.41.0/en/outbound-webhooks#routes)).

### Trovare i webhook di una richiesta

Una consegna avviene più tardi, fuori dalla traccia della richiesta che ha pubblicato
l'evento. Un'altra chiamata sul modello conserva su ogni messaggio il trace id della
richiesta:

```csharp
modelBuilder.ApplyTasselliWebhooks("webhooks");
modelBuilder.ApplyTasselliWebhookTraceId();
```

Genera la migrazione: aggiunge a `webhook_messages` la colonna nullable `TraceId` (32
caratteri) e il suo indice, e non richiede altri grant. Applicala prima di distribuire il
codice con la chiamata, in ogni database che contiene webhook, e su una tabella grande
costruisci l'indice online. L'`X-Tasselli-TraceId` citato da un utente porta allora alle
consegne:

```csharp
IReadOnlyList<WebhookTraceMatch> found =
    await traces.FindAsync(scope, traceId, ct); // IWebhookTraceReader
```

- **La risposta** ha un elemento per ogni consegna, dal messaggio più recente, al massimo
  100. Passa il suo `DeliveryId` a `GetDeliveryAsync`. Un messaggio senza consegne dà un
  elemento con gli id null: non è ancora stato distribuito, oppure nessuna sottoscrizione
  lo vuole.
- **Un solo scope.** La ricerca resta dentro lo scope che indichi, come tutta la gestione,
  quindi devi conoscere il tenant. È per il tuo codice, per esempio una pagina di
  assistenza: non autorizza e non ha nessuna route.
- **Ciò che viene salvato** è il trace id W3C dell'activity corrente quando pubblichi,
  invii un messaggio di prova o invii una challenge, come per la
  [posta in coda](/tasselli-dotnet/0.41.0/en/background-work#find-the-mail-of-a-request). È una chiave di
  ricerca, mai un permesso: un chiamante può riuscire a sceglierlo. I nuovi tentativi, le
  riconsegne e una chiave sorgente ripetuta conservano l'id della prima pubblicazione.
- **Il ricevente non lo vede mai.** Nessuna intestazione e nessun payload lo contiene.
  Sparisce con il messaggio, alla fine di `Retention` o quando la cancellazione
  dell'interessato elimina il messaggio. Un messaggio che non nomina la persona lo
  conserva fino alla fine di `Retention`.

Senza la chiamata non viene salvato nulla, e `FindAsync` genera una
`InvalidOperationException` che la nomina. I messaggi precedenti alla chiamata non hanno
un id, e nulla viene riempito dopo. La chiamata genera un errore quando esiste già una
colonna `TraceId`.

### Ritirare una chiave del protettore

I segreti di firma sono sigillati dall'`ISecretProtector` dell'host. Per non
avere più bisogno di una vecchia chiave senza ruotare i segreti che i tuoi
riceventi conservano, sigillali di nuovo con `IWebhookSecretResealer`, che
`AddTasselliWebhookStore` registra:

```csharp
WebhookSecretReseal done = await resealer.ResealAsync(tenant.Scope, ct);
// done.Resealed secrets no longer need the old key; done.Unreadable did not open.
```

1. Fai in modo che ogni nodo sigilli con la nuova chiave e mantieni leggibile la
   vecchia. Un nodo che sigilla ancora con la vecchia chiave può scrivere un
   segreto con essa dopo la nuova sigillatura.
2. Chiama `ResealAsync` per ogni scope di tenant. Non ha una route e non
   autorizza: eseguila da un tuo job o comando operativo. Con un audit trail, un
   job senza attore di richiesta la esegue dentro `IAuditScope.RunAs`.
3. Esamina ogni segreto `Unreadable`. Resta com'era, e un log di errore riporta
   gli id del segreto e della sottoscrizione. Ripristina la chiave che gli serve
   e chiama di nuovo, oppure ruotalo insieme al ricevente.
4. Conserva la vecchia chiave finché i payload che ha sigillato non sono spariti,
   come descritto sotto.

Questi passi riguardano solo i dati dei webhook. Gli stessi protettori sigillano
anche i valori di audit protetti, le autorizzazioni dei provider, le email in
coda e ciò che l'host sigilla da sé. Conserva la vecchia chiave finché serve a
uno di questi: eliminarla li rende illeggibili per sempre, e i valori di audit
non si possono sigillare di nuovo perché la loro forma sigillata fa parte della
catena di hash.

I valori non cambiano, quindi i riceventi vedono le stesse firme. Ogni
sottoscrizione ha il proprio commit, con una voce di audit
`webhooks.secrets-resealed` che contiene i due conteggi; una in cui nulla è stato
sigillato di nuovo non registra nulla. Una rotazione, una scadenza,
un'eliminazione o un'altra nuova sigillatura che gira nel frattempo prevale su
quella riga. Un errore che non dice nulla su un segreto, come un archivio delle
chiavi che non risponde, fa fallire la chiamata: le sottoscrizioni già fatte
restano sigillate con la nuova chiave, e una seconda chiamata sigilla di nuovo
ogni segreto. I segreti scaduti sono saltati e non contati, perché non firmano
più e la manutenzione li elimina.

Anche i payload dei messaggi e gli estratti delle risposte sono sigillati,
dall'`IBinarySecretProtector`, e non vengono sigillati di nuovo. Mantieni
leggibile la vecchia chiave per `WebhookOptions.Retention` (14 giorni di default)
più `WebhookOptions.MaximumAge` (72 ore) dopo che l'ultimo nodo ha smesso di
sigillare con essa: un messaggio è eliminato quando è più vecchio di `Retention`,
e uno inviato di nuovo poco prima può attendere ancora per `MaximumAge`.
L'eliminazione gira nella manutenzione, ogni
`WebhookStoreOptions.MaintenanceInterval`, quindi tieni conto di un dispatcher
fermo o in ritardo. Senza la chiave, una consegna ancora da inviare finisce
`Failed` con `Unreadable`, e il log non mostra l'estratto.

## Route

`Tasselli.Webhooks.AspNetCore` mappa le route di cui ha bisogno la pagina di un
amministratore del tenant. L'autorizzazione resta all'host: Tasselli non decide
mai chi può gestire i webhook di uno scope.

```csharp
builder.Services.AddScoped<IWebhookAccess, TenantAdminWebhookAccess>();

app.UseRateLimiter(); // after UseRouting, or the policy does not apply
WebhookRoutes routes = app.MapTasselliWebhooks("/webhooks", "tenant-admin", "webhooks");
```

Ogni route prende `?scope=`, richiede le policy di autorizzazione e di rate
limiting indicate, e poi chiede a `IWebhookAccess.CanManageAsync`. Una risposta
falsa, uno scope mancante o ripetuto, un id sconosciuto, un id di un altro scope
e un id malformato sono lo stesso `404 Webhooks.NotFound` con lo stesso corpo.
Ogni risposta porta `Cache-Control: no-store`; le risposte che contengono un
segreto (creazione e rotazione) lo mostrano una sola volta. I corpi sono oggetti
JSON di al massimo 8 KiB nella busta dei risultati di Tasselli, e il gestore di
sessione controlla l'header CSRF sulle scritture da browser prima di ogni
route.

| Metodo e percorso | Gruppo | Risposta |
| --- | --- | --- |
| `GET {prefix}/types` | Group | Tipi visibili con descrizione, esempio, deprecazione |
| `GET {prefix}/subscriptions` | Group | Sottoscrizioni, senza segreto |
| `POST {prefix}/subscriptions` | Changes | 201, la sottoscrizione e il suo segreto, una volta |
| `GET {prefix}/subscriptions/{id}` | Group | La sottoscrizione |
| `PATCH {prefix}/subscriptions/{id}` | Changes | URL, tipi, descrizione; `version` nel corpo |
| `POST {prefix}/subscriptions/{id}/enable` | Group | La sottoscrizione; `version` nel corpo |
| `POST {prefix}/subscriptions/{id}/disable` | Group | La sottoscrizione; `version` nel corpo |
| `DELETE {prefix}/subscriptions/{id}` | Group | 204 |
| `POST {prefix}/subscriptions/{id}/secrets` | Changes | 201, un nuovo segreto, una volta |
| `DELETE {prefix}/subscriptions/{id}/secrets/{secretId}` | Group | 204 |
| `POST {prefix}/subscriptions/{id}/test` | Group | 202, l'id della consegna |
| `POST {prefix}/subscriptions/{id}/verify` | Group | 202, l'id della consegna di una challenge; mappata solo con `VerifyEndpoints` attivo |
| `POST {prefix}/subscriptions/{id}/recover` | Group | Conteggi e se ne restano; `since` nel corpo |
| `POST {prefix}/subscriptions/{id}/recover-across-url-change` | Changes | Lo stesso, oltre l'ultimo cambio di URL |
| `GET {prefix}/subscriptions/{id}/deliveries?state=&type=&after=&limit=` | Group | Una pagina di consegne |
| `GET {prefix}/deliveries/{id}` | Group | La consegna e i suoi tentativi |
| `POST {prefix}/deliveries/{id}/redeliver` | Group | 202 |

Ogni route prende anche `scope` nella query string; la tabella lo omette.
Con `VerifyEndpoints` attivo, una sottoscrizione porta anche `verifiedAt`, null
finché il suo URL non è verificato, e il suo `state` può essere `unverified`.

`routes.Changes` contiene le route che possono mandare dati in un posto nuovo:
creazione, aggiornamento, rotazione del segreto e recupero oltre un cambio di
URL. Ci sono tutte le `PATCH`, anche quella che cambia solo i tipi o la
descrizione. Metti su queste route il tuo step-up o la tua conferma: una
sessione rubata che cambia l'URL può altrimenti puntare una sottoscrizione
altrove. Le funzioni di Tasselli sono opt-in, quindi non ne aggiunge nessuna da
sé. Hai due scelte:

- **Step-up sul gruppo.** `RequireTasselliAssurance` è una convenzione di
  gruppo, quindi `routes.Changes.RequireTasselliAssurance(AuthenticationAssurance.MultiFactor,
  TimeSpan.FromMinutes(5))` chiede a ogni modifica un secondo fattore recente.
- **[Conferma delle azioni](/tasselli-dotnet/0.41.0/en/action-confirmation) per route.** Prende un nome
  di azione per endpoint e rifiuta un nome usato due volte, quindi non
  dichiararla mai su `routes.Changes`: metterebbe un nome su quattro endpoint e
  ogni richiesta fallirebbe all'avvio dell'host. Dichiarala su `routes.Create`,
  `routes.Update`, `routes.RotateSecret` e `routes.RecoverAcrossUrlChange`,
  ognuna con il suo nome.

```csharp
routes.Create.RequireTasselliActionConfirmation("webhooks.create", ConfirmWebhookChange);
routes.Update.RequireTasselliActionConfirmation("webhooks.update", ConfirmWebhookChange);
routes.RotateSecret.RequireTasselliActionConfirmation("webhooks.rotate-secret", ConfirmWebhookChange);
routes.RecoverAcrossUrlChange.RequireTasselliActionConfirmation(
    "webhooks.recover-across-url-change", ConfirmWebhookChange);

static void ConfirmWebhookChange(ActionConfirmationPolicy action)
{
    action.Assurance = new AssuranceRequirement(
        AuthenticationAssurance.MultiFactor, TimeSpan.FromMinutes(5));
    // The scope and the body as sent are bound to the ticket.
    action.Describe = context =>
    {
        WebhookWriteInput input = context.Argument<WebhookWriteInput>(0);
        return new ActionRequest(
            [new("webhook", input.SubscriptionId?.ToString() ?? "new")],
            ActionPayload.Create().Add("scope", input.Scope).Add("body", input.Body));
    };
    // Null when the caller may not manage the scope or the id is unknown.
    action.Resolve = async (context, request, cancellationToken) =>
        await context.Argument<WebhookWriteInput>(0)
                .ResolveAsync(context.User, cancellationToken) is { } target
            ? new ActionState([new(target.Version, target.DisplayName)])
            : null;
}
```

Ogni route di `Changes` prende `WebhookWriteInput` come primo parametro. È letto
prima dei filtri dell'endpoint, quindi `Describe` vede lo `scope` singolo e
valido, l'id della sottoscrizione e l'oggetto JSON così come è stato inviato
(`Body`, null quando non è un oggetto JSON di al massimo 8 KiB).
`ResolveAsync` controlla ciò che controllano le route: lo scope,
`IWebhookAccess.CanManageAsync` con il principal della sessione, e che la
sottoscrizione appartenga allo scope. Restituisce la versione della
sottoscrizione e l'host del suo URL, oppure lo scope con versione `0` sulla
creazione. Un `Resolve` che saltasse questi controlli farebbe nominare a una
challenge una sottoscrizione che il chiamante non può gestire.

Con questo `Describe`, il client ripete la richiesta confermata con la stessa
query e lo stesso corpo, byte per byte, e il ticket in
`X-Tasselli-Action-Ticket`; un altro corpo riceve una nuova challenge. Il corpo
viene legato come testo, quindi l'escaping JSON può rendere il payload canonico
più grande degli 8 KiB che la route accetta: oltre `MaximumPayloadBytes` di
`TasselliActionConfirmationOptions`, 16 KiB di default, il filtro risponde 400
`Authentication.InvalidInput` per un corpo che la route da sola accetterebbe. Se
ti aspetti corpi vicini a 8 KiB, alza `MaximumPayloadBytes`, per esempio a 24 KiB.

Le route spendono il ticket da sole, dopo i propri controlli (scope, accesso,
corpo, id, `version`, `since`) e subito prima della chiamata al servizio, e solo
quando l'endpoint dichiara un'azione. La challenge arriva prima di quei
controlli; una richiesta che rifiutano dopo la conferma risponde come prima e
non spende nulla. La route non apre una transazione attorno al consumo, quindi
il ticket si spende in una transazione a parte prima che giri il servizio: un
rifiuto del servizio dopo, come `Webhooks.InvalidUrl` o `Webhooks.Conflict`,
spende comunque il ticket. Il client allora avvia una nuova conferma e non
invia mai più quel ticket: lo stesso corpo con quel ticket risponde
`409 Authentication.ActionAlreadyCompleted`, che qui non significa che la
modifica sia avvenuta, e un altro corpo con quel ticket genera un segnale
`tasselli.action.ticket.replay` di gravità High. Con la conferma attiva, uno scope che il chiamante
non può gestire o un id sconosciuto rispondono con il `404` vuoto del filtro di
conferma, non con `Webhooks.NotFound`. Entrambe le scelte richiedono una
sessione Tasselli: chi chiama con una API key viene rifiutato su queste route.

| Codice | Stato | Quando |
| --- | --- | --- |
| `Webhooks.NotFound` | 404 | Sconosciuto, altro scope, o accesso rifiutato |
| `Webhooks.InvalidUrl` | 400 | Qualsiasi rifiuto dell'URL, senza dettagli |
| `Webhooks.UnknownType` | 400 | Un tipo non registrato o non visibile |
| `Webhooks.Invalid` | 400 | Un corpo, un cursore o un filtro malformato |
| `Webhooks.LimitReached` | 409 | Sottoscrizioni, tipi o segreti |
| `Webhooks.Conflict` | 409 | Una `version` vecchia, un recupero su una sottoscrizione non abilitata, una creazione che ha perso contro altre concorrenti, una chiave di richiesta usata con un altro contenuto, o una challenge per un URL verificato |
| `Webhooks.TestPending` | 409 | Un messaggio di test o una challenge della sottoscrizione è in attesa o è stato inviato meno di un minuto fa |
| `Webhooks.NotVerified` | 409 | Un messaggio di test per un URL non verificato, con `VerifyEndpoints` attivo |
| `Webhooks.NotRedeliverable` | 409 | Vedi la riconsegna sopra |
| `Webhooks.LastSecret` | 409 | Terminare l'unico segreto attivo |

`Webhooks.WrongStore` è un'eccezione, un errore di programmazione: il writer ha
ricevuto un contesto di un altro database.

## Audit, segnali e metriche

**Audit.** Con `IAuditTrail` registrato, ogni modifica di gestione aggiunge una
voce nella stessa transazione, con tipo di entità `tasselli.webhook-subscription`,
chiave l'id della sottoscrizione (lo scope per un'eliminazione dello scope e per un
cambio del suo gruppo) e un codice motivo:
`webhooks.subscription-created`, `-updated`, `webhooks.url-changed`,
`webhooks.subscription-enabled`, `-disabled`, `-deleted`,
`webhooks.secret-rotated`, `-imported`, `-expired`,
`webhooks.secrets-resealed`, `webhooks.test-sent`, `webhooks.challenge-sent`,
`webhooks.redelivered`, `webhooks.recovered`,
`webhooks.recovered-across-url-change`, `webhooks.scope-purged`,
`webhooks.scope-group-changed` e, con un attore di sistema,
`webhooks.subscription-verified` e
`webhooks.subscription-auto-disabled` con il motivo
(`failing`, `gone`, `host` o `rejected`). Le modifiche ai
campi registrano l'origine dell'URL (schema, host, porta), mai il percorso né la
query, che possono contenere un token, e mai un segreto. La chiave dell'autore in
`created_by` e `updated_by` viene dall'`IAuditActorSource` dell'host quando ne è
registrato uno; è la chiave account che la cancellazione del soggetto cerca.
Senza l'audit trail nulla è registrato; è consigliato.

**Segnali,** tramite `ISecuritySignalWriter` quando ne è registrato uno:

| Regola | Gravità | Quando |
| --- | --- | --- |
| `tasselli.webhook.address-refused` | Medium | La risoluzione di una consegna ha restituito un indirizzo non pubblico o vietato per un URL che aveva passato il controllo alla creazione o al cambio: DNS rebinding, una sonda o, con `ResolveNamesAtUrlCheck` spento, un nome che non ha mai avuto un indirizzo pubblico. Il dettaglio riporta l'id della sottoscrizione. Una volta per sottoscrizione e ora |
| `tasselli.webhook.url-refused` | Low | Una creazione o un cambio rifiutati per l'URL; il dettaglio riporta l'id della sottoscrizione di un cambio. Una volta per scope e ora |

**Contatori** su un meter `Tasselli.Webhooks`:

- `tasselli.webhooks.published{outcome}`: `stored`, `duplicate`;
- `tasselli.webhooks.attempts{class}`: `delivered`, `gone`, `status`, `timeout`,
  `unreachable`;
- `tasselli.webhooks.deliveries.completed{reason}`: `delivered`, `expired`,
  `disabled`, `url-changed`, `attempted`, `unreadable`, `refused`,
  `unconfirmed`, `collapsed`;
- `tasselli.webhooks.subscriptions.disabled{reason}`: `person`, `failing`,
  `gone`, `host`, `rejected`;
- `tasselli.webhooks.gate{decision}`: `send`, `skip`, `disable`, `failed`; metti
  un allarme su `failed`, perché un gate guasto trattiene le consegne;
- `tasselli.webhooks.attempt.duration`, un istogramma in secondi, per ogni classe
  tranne `unreachable`.

I contatori dicono che cosa è successo, non che cosa è in attesa. Per questo
aggiungi i [gauge della coda](/tasselli-dotnet/0.41.0/en/outbound-webhooks#watch-the-queue).

I tag non portano mai uno scope, un URL, un host, un id di sottoscrizione o di
messaggio. I log portano l'id della consegna, l'id della sottoscrizione,
l'indice del database, il numero del tentativo e la classe, mai un percorso o
una query dell'URL, un segreto o un corpo di risposta.

### Osservare la coda

`AddTasselliWebhookQueueMetrics` aggiunge dei gauge che mostrano una coda che
cresce. È opt-in, non richiede tabelle o indici e non cambia nulla nel dispatcher:

```csharp
builder.Services.AddTasselliWebhookQueueMetrics(options =>
{
    options.Interval = TimeSpan.FromMinutes(1);
    options.CountLimit = 10_000;
});
```

| Strumento su `Tasselli.Webhooks` | Significato |
| --- | --- |
| `tasselli.webhooks.queue.deliveries{state}` | Consegne non concluse. `due`: un dispatcher può prenderla ora, anche dopo che un altro è morto mentre la teneva. `later`: aspetta un nuovo tentativo o una sottoscrizione in pausa, oppure la sua sottoscrizione non è abilitata e la manutenzione la chiuderà. `leased`: la tiene un dispatcher |
| `tasselli.webhooks.queue.deliveries.oldest_age` (`s`) | Da quanto tempo è scaduta la più vecchia consegna `due`, contando dalla fine della pausa della sua sottoscrizione se è venuta dopo; 0 se non ce ne sono |
| `tasselli.webhooks.queue.messages` | Messaggi non ancora distribuiti alle sottoscrizioni. Non hanno consegne, quindi i primi due gauge non li mostrano |
| `tasselli.webhooks.queue.messages.oldest_age` (`s`) | Età del più vecchio di questi messaggi; 0 se non ce ne sono |
| `tasselli.webhooks.subscriptions{state,reason}` | Sottoscrizioni per stato: `enabled`, `unverified`, `disabled`. Una disabilitata ha anche il motivo: `person`, `failing`, `gone`, `host`, `rejected` |
| `tasselli.webhooks.queue.samples{outcome}` | Un contatore, uno per database e campione: `complete`, `limited`, `failed` |

- **Campionamento.** Un servizio ospitato legge ogni database a ogni `Interval` (da
  10 secondi a 1 ora, predefinito 1 minuto) e i gauge riportano l'ultimo campione.
  La lettura di un gauge non interroga mai un database. Un campione che dura più di
  un terzo dell'intervallo fallisce.
- **Errori.** Un campione fallito viene contato e scritto nel log con il solo tipo di
  errore. Non ferma né l'host né il dispatcher. Un campione più vecchio di tre
  intervalli non viene più riportato: con un solo database i gauge tacciono, invece
  di mostrare un valore vecchio che sembra sano. Prometheus e il collector possono
  mostrare l'ultimo valore per altri cinque minuti circa.
- **Costo.** Ogni conteggio segue l'indice su stato e scadenza, o su stato e
  creazione, e si ferma a `CountLimit` righe (da 100 a 1.000.000, predefinito 10.000)
  per database e stato. Non legge mai ciò che è concluso. Per trovare le consegne
  `due` passa anche su quelle trattenute da una sottoscrizione in pausa, come fa il
  dispatcher. Le sottoscrizioni non hanno un indice sullo stato, quindi un campione
  ne legge fino a `CountLimit`, in ordine di id.
- **Limite.** Quando un conteggio si ferma a `CountLimit`, l'esito del campione è
  `limited` e i suoi conteggi significano "almeno". Con più sottoscrizioni del limite
  in un database, ogni numero del gauge delle sottoscrizioni può essere troppo basso.
  Alza il limite se ti servono i numeri esatti. Il limite non cambia le età, ma delle
  consegne trattenute da una pausa ne guarda al massimo `CountLimit`.
- **Più database.** I conteggi sono sommati e le età sono le più alte. Nessun tag
  nomina il database, perché può identificare un tenant. Quando un database
  fallisce, gli altri sono ancora riportati e le somme non lo comprendono: metti un
  allarme anche su `failed`.
- **Più nodi.** La coda è nel database, quindi ogni nodo che registra i gauge riporta
  la stessa coda. Aggrega con `max`, mai con `sum`. Basta un processo: gli servono
  `ITenantDatabaseRouter` e le tabelle mappate, ma né il dispatcher né
  `AddTasselliWebhookStore`. Un processo che non consegna può anche accorgersi che
  quello che consegna non c'è più. Con la
  [row-level security](/tasselli-dotnet/0.41.0/en/outbound-webhooks#row-level-security-on-postgresql) il
  suo login ha bisogno del ruolo `webhook_dispatcher`; con il ruolo
  dell'applicazione i gauge leggono zero.

Esempi di allarmi, con i nomi di
[Prometheus](/tasselli-dotnet/0.41.0/en/observability#prometheus-names). Le soglie sono punti di
partenza:

```yaml
groups:
  - name: tasselli-webhooks
    rules:
      # Nobody fans out: no dispatcher runs, or it cannot keep up.
      - alert: TasselliWebhookFanOutStuck
        expr: max by (service_name) (tasselli_webhooks_queue_messages_oldest_age_seconds) > 300
        for: 5m
      # Deliveries are ready and nobody sends them.
      - alert: TasselliWebhookDeliveriesLate
        expr: max by (service_name) (tasselli_webhooks_queue_deliveries_oldest_age_seconds) > 900
        for: 10m
      # The endpoints of tenants keep failing.
      - alert: TasselliWebhookSubscriptionsFailing
        expr: max by (service_name) (tasselli_webhooks_subscriptions{state="disabled",reason="failing"}) > 10
        for: 15m
      # The gauges leave out at least one database. For an interval of 1 minute:
      # with a longer one, widen the window so that it holds more than 3 samples.
      - alert: TasselliWebhookQueueNotSampled
        expr: sum by (service_name) (increase(tasselli_webhooks_queue_samples_total{outcome="failed"}[15m])) > 3
      # No gauge at all: the sampler does not run.
      - alert: TasselliWebhookQueueUnknown
        expr: absent(tasselli_webhooks_queue_messages)
        for: 10m
```

`due` conta anche le consegne che aspettano un posto libero sotto `PerScopeInFlight` e
`PerSubscriptionInFlight`, o sotto `PerGroupInFlight` quando è impostato. Un tenant
con molti eventi e un endpoint lento può quindi alzare l'età mentre gli altri sono
serviti: guarda il log delle consegne prima di aggiungere nodi. Lo stesso fa un
endpoint che risponde di nuovo dopo un lungo guasto: la sua pausa è azzerata, e ogni
consegna del suo arretrato conta dalla propria scadenza finché non è inviata. Un
`later` alto da solo significa che gli endpoint falliscono, non che il dispatcher è
lento.

## Operazioni e sicurezza

- Invia i webhook da un indirizzo IP di uscita dedicato, senza accesso alle reti
  interne e che i tenant possano mettere in allow list.
- Quando un servizio si fida di uno dei tuoi indirizzi pubblici, come
  quell'indirizzo di uscita, mettilo in `DeniedNetworks` (CIDR, le reti IPv4 in
  forma IPv4) o rispondi `true` per lui in `DenyAddress`. Il controllo
  dell'URL alla creazione e al cambio e ogni consegna lo rifiutano allora come
  un indirizzo privato: lo stesso `Webhooks.InvalidUrl` e, alla consegna, lo
  stesso tentativo `Unreachable` e lo stesso segnale
  `tasselli.webhook.address-refused`. I divieti non aprono mai un indirizzo che
  la regola rifiuta. Le consegne copiano entrambe le opzioni quando il sender
  viene creato, mentre il controllo dell'URL le legge a ogni chiamata: un
  elenco che `DenyAddress` legge e che cambia dietro di lei vale per entrambi,
  ma sostituire `DenyAddress` o `DeniedNetworks` sull'oggetto delle opzioni
  cambia solo il controllo dell'URL.
- Una consegna non invia header di trace, quindi .NET non registra per lei
  [nessuno span client](/tasselli-dotnet/0.41.0/en/guarded-http#send-no-trace-headers). Le metriche
  nominano comunque l'host del tenant: quelle di `System.Net.Http` etichettano
  `server.address` e `server.port`, e `System.Net.NameResolution` etichetta il
  nome che ha risolto. Imposta
  `ObservabilityOptions.RedactOutboundHttpDestinations` per toglierli (vedi
  [destinazioni in uscita](/tasselli-dotnet/0.41.0/en/observability#keep-outbound-destinations-out-of-telemetry)).
- Imposta `HostOptions.ShutdownTimeout` ad almeno `WebhookOptions.Timeout` più 30
  secondi, così una consegna già partita può finire e segnarsi.
- `AllowPrivateNetwork` rende raggiungibili 10.0.0.0/8, 100.64.0.0/10,
  172.16.0.0/12, 192.168.0.0/16 e fc00::/7 e continua a rifiutare loopback,
  link-local e gli altri blocchi a uso speciale. Fuori da Development l'avvio
  fallisce se non c'è anche `AllowedDestinations`: un host su una rete isolata
  raggiunge allora gli endpoint privati solo tramite la propria lista, mai un
  indirizzo privato qualsiasi digitato da un tenant. Quelle reti possono
  contenere un servizio del cloud che il client non
  [rifiuta da solo](/tasselli-dotnet/0.41.0/en/guarded-http#private-networks), come `100.100.100.200`:
  aggiungi `100.100.100.200/32` a `DeniedNetworks`.
- Il client protetto non segue mai un redirect e non usa mai un proxy: un host
  dietro un proxy di uscita obbligatorio, o che raggiunge IPv4 solo tramite
  NAT64, non può consegnare.
- Tratta il log delle consegne come dato visibile al tenant: un tentativo
  `Unreachable` non mostra né motivo di rifiuto né durata, quindi il log non è
  una mappa della tua rete.
- Chiama `PurgeScopeAsync` quando rimuovi un tenant, e imposta `SubjectKeys` su
  ogni evento il cui `data` nomina una persona.

Dopo un ripristino del database, leggi [cosa fa il recupero con i
webhook](/tasselli-dotnet/0.41.0/en/recovery-after-restore#disabled-webhooks) prima di abilitare una sottoscrizione.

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
