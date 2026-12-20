# Ricevere webhook

Un receiver controlla i webhook che il tuo prodotto riceve da provider di
pagamento, servizi di firma e altre applicazioni. Verifica una firma Standard
Webhooks o il formato HMAC di un provider sui byte esatti del body, prima che il
body venga letto dal model binding, e applica una tolleranza sul timestamp.
`WebhookReceiverOptions` si trova in `Tasselli.Webhooks.AspNetCore`, gli schemi
e `WebhookReceiverKeys` in `Tasselli.Webhooks`. Non viene registrato nulla
finché l'host non aggiunge un receiver; un host che non lo fa non vede nessun
cambiamento.

Termini: un **receiver** è una configurazione con nome; una **receipt** è il
record che un id di messaggio di un receiver e di una partizione è stato
elaborato.

## Registrare un receiver

```csharp
builder.Services.AddTasselliWebhookReceiver("billing", receiver =>
{
    receiver.Scheme = WebhookScheme.Standard;
    receiver.Secrets = [builder.Configuration["Billing:WebhookSecret"]!];
});
builder.Services.AddTasselliWebhookReceipts<AppDbContext>();

app.MapPost("/hooks/billing", HandleBilling).RequireWebhookSignature("billing");
```

`AddTasselliWebhookReceiver(name, configure)` dichiara un receiver; il nome ha
da 1 a 64 caratteri tra `a-z`, `0-9`, `.`, `_` e `-`, e un nome dichiarato due
volte lancia un'eccezione. `RequireWebhookSignature(name)` protegge un endpoint
o un gruppo. Un receiver non dichiarato, o uno store delle receipt mancante,
fallisce quando gli endpoint vengono costruiti la prima volta, di solito alla
prima richiesta, non all'avvio dell'host. L'handler viene
eseguito solo per un messaggio valido, recente e visto per la prima volta,
legge i byte verificati e trova il messaggio in `IWebhookReceiptFeature`
(receiver, partizione, id e timestamp firmato):

```csharp
static async Task<IResult> HandleBilling(HttpContext http, BillingEvent body)
{
    IWebhookReceiptFeature receipt = http.Features.Get<IWebhookReceiptFeature>()!;
    await billing.ApplyAsync(receipt.Id, body, http.RequestAborted);
    return Results.Ok();
}
```

La ricezione non dipende dai webhook in uscita: `AddTasselliWebhooks` non
registra nessun servizio di ricezione, e `AddTasselliWebhookReceiver` non
richiede nessun tipo di evento.

## Opzioni

| Opzione | Default | Intervallo |
| --- | --- | --- |
| `Scheme` | `WebhookScheme.Standard` | `Standard` o `WebhookScheme.Hmac(...)` |
| `Secrets` | vuoto | Da 1 a 3 segreti, comuni a ogni richiesta, nella partizione vuota |
| `SecretsAsync` | null | Trova le chiavi e la partizione di una richiesta; null risponde 401 |
| `Tolerance` | 5 minuti | Da 1 secondo a 1 ora, in entrambe le direzioni |
| `ReplayWindow` | 24 ore | Almeno il doppio di `Tolerance`, al massimo 30 giorni |
| `ProcessingLease` | 5 minuti | Da 30 secondi a 1 ora |
| `MaximumBodyBytes` | 256 KiB | Da 1 KiB a 4 MiB |

Imposta `Secrets` oppure `SecretsAsync`, non entrambi. L'avvio fallisce con
un'opzione fuori intervallo, con un segreto che non si legge e con un formato
HMAC che si contraddice.

Per `Standard` un segreto è un segreto `whsec_` di 24-64 byte, come in
[Firmare e verificare Standard Webhooks](doc:webhook-signing). Per uno schema
HMAC un segreto si usa come i suoi byte UTF-8, nel modo in cui i provider con un
formato proprio lo consegnano. `SecretsAsync` restituisce direttamente i byte
delle chiavi, in un `WebhookReceiverKeys` con la partizione in cui si tengono le
receipt della richiesta, come il tenant a cui appartengono i segreti:

```csharp
receiver.SecretsAsync = async (http, ct) =>
{
    string tenant = (string)http.Request.RouteValues["tenant"]!;
    return await secrets.ForTenantAsync(tenant, ct) is { } keys
        ? new WebhookReceiverKeys(Partition: tenant, keys)
        : null;                                // unknown tenant: 401
};
```

Una partizione contiene da 0 a 200 lettere ASCII, cifre, `.`, `_`, `:`, `/` o
`-`; le chiavi sono da 1 a 3 array di byte non vuoti. Una partizione fuori
dalla sua grammatica risponde 500 senza eseguire l'handler.
`WebhookReceiverKeys.ToString()` non scrive nessuna chiave.

- `SecretsAsync` viene eseguito prima che il body venga letto. Prendi la
  partizione dalla route, dall'host o da un header, mai dal body.
- Delle chiavi si controlla solo che non siano vuote: Tasselli non distingue
  una chiave debole da una forte. Usa chiavi di almeno 24 byte, il minimo di
  Standard Webhooks.

## Schemi

`WebhookScheme.Standard` legge `webhook-id`, `webhook-timestamp` e
`webhook-signature` e li verifica con `StandardWebhookSigner.Verify`. L'id del
messaggio deve avere da 1 a 256 caratteri ASCII stampabili.

`WebhookScheme.Hmac` descrive il formato proprio di un provider. Le
impostazioni vengono copiate quando lo schema viene costruito.

```csharp
receiver.Scheme = WebhookScheme.Hmac(hmac =>
{
    hmac.Layout = HmacLayout.Combined;        // "t=1797588000,v1=5257a8..."
    hmac.SignatureHeader = "Provider-Signature";
    hmac.Encoding = HmacEncoding.Hex;
    hmac.SignedContent = HmacSignedContent.TimestampDotBody;
});
```

| Impostazione | Valori | Note |
| --- | --- | --- |
| `Layout` | `Separate` (default), `Combined` | `Separate`: una firma in `SignatureHeader`; `Combined`: un header di coppie `key=value` |
| `SignatureHeader` | Un nome di header | Obbligatorio |
| `SignaturePrefix` | Testo o null | Solo `Separate`, come `sha256=`; una firma senza il prefisso è malformata |
| `TimestampKey` | `t` | Solo `Combined` |
| `SignatureKey` | `v1` | Solo `Combined`; può ripetersi, e ne basta una che corrisponda |
| `TimestampHeader` | Un nome di header o null | Solo `Separate`; obbligatorio quando il timestamp è firmato, rifiutato altrimenti |
| `IdHeader` | Un nome di header o null | Obbligatorio con `IdDotTimestampDotBody`, rifiutato altrimenti |
| `Encoding` | `Hex` (default), `Base64` | L'esadecimale si legge in maiuscolo e in minuscolo |
| `Algorithm` | `Sha256` (default), `Sha512` | SHA-1 non è offerto |
| `SignedContent` | `Body` (default), `TimestampDotBody`, `IdDotTimestampDotBody` | Il timestamp viene firmato così come è ricevuto |

I due formati più comuni dei provider si configurano così:

| Formato del provider | Impostazioni |
| --- | --- |
| Un HMAC-SHA256 esadecimale del body dopo `sha256=` in un header | `Separate`, `SignaturePrefix = "sha256="`, `Hex`, `Body` |
| Un header `t=...,v1=...` che firma il timestamp e il body | `Combined`, `Hex`, `TimestampDotBody` |
| Un header di id, uno di timestamp e uno di firma, tutti firmati | `Separate`, `TimestampHeader`, `IdHeader`, `IdDotTimestampDotBody` |

- `Combined` legge al massimo 16 coppie; le chiavi sconosciute si ignorano,
  una coppia senza `=` o un timestamp ripetuto è malformato.
- Un timestamp è fatto solo di cifre, secondi unix: `+1`, `1e3` o un valore
  vuoto vengono rifiutati.
- L'header della firma è al massimo 8 KiB, e un id di messaggio ha da 1 a 256
  caratteri ASCII stampabili.
- Un timestamp o un id che il formato non firma viene rifiutato all'avvio: un
  timestamp non firmato non prova nulla, e un id non firmato permetterebbe a
  una richiesta catturata di essere eseguita di nuovo con un nuovo id. Un
  formato `Combined` che firma solo il body non legge il suo timestamp.

Il MAC viene calcolato una volta per chiave e ogni firma candidata viene
confrontata in tempo costante prima di giudicare il timestamp, come in
`StandardWebhookSigner`: una firma sbagliata è un tentativo di falsificazione
che può venire da chiunque, una firma valida fuori tolleranza è un replay
autenticato.

## Cosa attraversa una richiesta

`RequireWebhookSignature` viene eseguito prima che l'endpoint legga i suoi
parametri, in quest'ordine:

1. **Dimensione.** Un `Content-Length` dichiarato oltre `MaximumBodyBytes`
   risponde 413 prima di leggere qualsiasi cosa.
2. **Chiavi.** `Secrets`, o `SecretsAsync`; null risponde 401.
3. **Body.** Il body viene letto in memoria, fermandosi al limite più un byte
   (413), e rimesso al suo posto, quindi il model binding e l'handler leggono
   gli stessi byte.
4. **Firma.** Qualsiasi errore risponde 401 `Webhooks.InvalidSignature` senza
   dettagli: header mancanti o ripetuti, un timestamp malformato, una firma
   sbagliata, una chiave sbagliata, un timestamp vecchio e chiavi sconosciute
   ricevono tutti lo stesso status e lo stesso body.
5. **Chiave della receipt.** Il nome del receiver, la partizione e l'id del
   messaggio. Uno schema senza id usa lo SHA-256 esadecimale minuscolo del
   body.
6. **Receipt.** Nessuna receipt esegue l'handler con un nuovo lease; una
   receipt il cui lease o la cui finestra di replay è finita viene ripresa ed
   esegue l'handler; un lease attivo risponde 409 `Webhooks.InProgress` con
   `Retry-After: 5`; un messaggio elaborato risponde 200 senza l'handler,
   perché un 4xx farebbe ritentare il mittente fino alla sua età massima.
7. **Dopo l'handler.** Un 2xx segna la receipt come elaborata fino a
   `ReplayWindow`; un'eccezione o un altro status la elimina, così il nuovo
   tentativo del mittente viene eseguito di nuovo. Entrambe le operazioni sono
   condizionate dal token del lease, quindi una richiesta il cui lease è finito
   ed è stato ripreso da un nuovo tentativo non cambia nulla.

Se lo store lancia un'eccezione, la richiesta risponde 503 e l'handler non
viene eseguito: un messaggio non viene mai eseguito senza essere registrato. Se
lo store non riesce a completare o rilasciare la receipt dopo l'handler, la
risposta dell'handler resta, l'errore viene registrato nei log e contato
`store-failed`, e la receipt resta in elaborazione finché il suo lease non
finisce.

Cosa può sapere un chiamante non autenticato: se una route di ricezione esiste
(401 o 413 contro 404), nulla su segreti, partizioni o id.

## Replay e deduplicazione

- Con un timestamp firmato, `Tolerance` limita un replay nel tempo e la
  receipt lo limita a una sola esecuzione dentro `ReplayWindow`, che è almeno
  il doppio della tolleranza.
- Uno schema che non firma un timestamp (`SignedContent = Body`) è protetto
  solo dentro `ReplayWindow`: una richiesta catturata e inviata di nuovo dopo
  la finestra viene eseguita di nuovo. Chiedi al provider l'età massima dei
  suoi tentativi e imposta `ReplayWindow` a quel valore più un margine, e
  scrivi handler che controllano lo stato dell'oggetto invece di fidarsi
  dell'evento.
- Uno schema senza id deduplica sullo SHA-256 del body. Un nuovo tentativo
  porta lo stesso body, quindi riceve la risposta di un duplicato; due eventi
  distinti con body identici dentro la finestra vengono eseguiti una volta.
- Le partizioni tengono separati i tenant: lo stesso id in due partizioni
  viene eseguito due volte, quindi un tenant non può sopprimere il messaggio di
  un altro. I `Secrets` statici usano la partizione vuota.

## Lease di elaborazione

`ProcessingLease` deve essere almeno pari al timeout della richiesta
dell'endpoint (quello del server o di un reverse proxy, il più lungo dei due).
Un lease che finisce mentre l'handler è ancora in esecuzione permette a un
nuovo tentativo di riprendere la receipt ed eseguire l'handler una seconda
volta; la risposta tardiva della prima richiesta allora non cambia nulla. Un
mittente che riceve 409 ritenta più tardi, come fanno i mittenti Standard
Webhooks.

## Store delle receipt

`AddTasselliWebhookReceipts<TContext>()` registra lo store EF sulla
`IDbContextFactory<TContext>` dell'host e una pulizia ospitata. Non usa il
router dei tenant: le receipt appartengono al receiver, e un host che riceve
non deve registrarne uno. Mappa la tabella in quel contesto e genera la
migrazione; Tasselli non ne fornisce nessuna:

```csharp
protected override void OnModelCreating(ModelBuilder modelBuilder) =>
    modelBuilder.ApplyTasselliWebhookReceipts();
```

- `webhook_receipts` contiene l'hash della chiave (lo SHA-256 esadecimale
  minuscolo di receiver, partizione e id, la chiave primaria), il receiver, la
  partizione, l'id, lo stato, il token del lease, la fine del lease, l'ora di
  creazione e la scadenza, con un indice sulla scadenza. L'hash della chiave
  tiene separati id e partizioni che differiscono solo per maiuscole e
  minuscole con qualsiasi collation. `ApplyTasselliWebhooks` non la mappa,
  quindi un host che usa solo i webhook in uscita non ha nessuna tabella delle
  receipt.
- La corsa sugli inserimenti viene decisa dalla chiave primaria; ripresa,
  completamento e rilascio sono istruzioni condizionali per hash della chiave e
  token del lease.
- La pulizia gira ogni ora ed elimina, in pagine da 1.000, le receipt elaborate
  oltre la loro finestra e quelle in elaborazione il cui lease è finito da più
  di un giorno.
- `AddTasselliWebhookMemoryReceipts()` tiene le receipt in memoria su una sola
  istanza, per test e sviluppo; l'avvio fallisce fuori dall'ambiente
  Development.
- Qualsiasi altro store implementa `IWebhookReceiptStore`; registralo prima di
  questi o al loro posto.

## Segnali, metriche e log

**Segnali,** tramite `ISecuritySignalWriter` quando ne è registrato uno:

| Regola | Gravità | Quando |
| --- | --- | --- |
| `tasselli.webhook.receiver.signature-invalid` | Low | Una firma mancante, malformata o sbagliata. Una volta per receiver e partizione di rete del client ogni ora |
| `tasselli.webhook.receiver.stale` | Low | Una firma valida con un timestamp fuori tolleranza: un replay autenticato. Una volta per receiver ogni ora |

Le chiavi sconosciute di `SecretsAsync` non generano segnali.

**Contatore** sul meter `Tasselli.Webhooks`:
`tasselli.webhooks.receiver.requests{outcome}` con `processed`, `duplicate`,
`in-progress`, `invalid`, `stale`, `too-large`, `unknown-keys` e
`store-failed`. Un handler che fallisce non viene contato. I tag non portano
receiver, partizione, id o indirizzo. I log portano il nome del receiver e
l'esito, mai una partizione, un id, una chiave o un body.
