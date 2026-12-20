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
`-`; le chiavi sono da 1 a 3 array di byte non vuoti.
`WebhookReceiverKeys.ToString()` non scrive nessuna chiave.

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
