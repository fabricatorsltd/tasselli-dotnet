# Firmare e verificare Standard Webhooks

`StandardWebhookSigner` in `Tasselli.Kernel` (namespace
`Tasselli.Kernel.Webhooks`) firma e verifica i messaggi nel layout
[Standard Webhooks](https://www.standardwebhooks.com), versione `v1`
(HMAC-SHA256). Il sink webhook del rilevamento firma con esso. Usalo quando il
tuo prodotto invia webhook propri, o riceve webhook da un mittente che segue la
specifica. Non ha endpoint, opzioni né registrazione; un host che non lo chiama
non vede nessun cambiamento.

## Segreti

Un segreto è `whsec_` e il base64 della chiave. `GenerateSecret()` restituisce
un nuovo segreto di 32 byte casuali; mostralo al ricevente una sola volta e
conservalo nel tuo archivio dei segreti. `TryParseSecret` legge la chiave di un
segreto e rifiuta tutto ciò che non è `whsec_` e il base64 di 24-64 byte,
l'intervallo indicato dalla specifica, quindi legge il segreto di qualsiasi
mittente conforme.

```csharp
string secret = StandardWebhookSigner.GenerateSecret();
if (!StandardWebhookSigner.TryParseSecret(secret, out byte[] key))
{
    throw new InvalidOperationException("Invalid webhook secret.");
}
```

## Firmare un messaggio

La firma copre l'id del messaggio, il timestamp in secondi unix e i byte del
corpo: `v1,` e l'HMAC-SHA256 in base64 di `id.timestamp.body`. Invia i tre
header Standard Webhooks con esattamente i byte che hai firmato.

```csharp
long timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
string header = StandardWebhookSigner.SignatureHeader([key], messageId, timestamp, body);

request.Headers.TryAddWithoutValidation("webhook-id", messageId);
request.Headers.TryAddWithoutValidation(
    "webhook-timestamp", timestamp.ToString(CultureInfo.InvariantCulture));
request.Headers.TryAddWithoutValidation("webhook-signature", header);
```

`SignatureHeader` accetta da 1 a 3 chiavi e scrive una firma per chiave,
separate da spazi. Per ruotare un segreto, firma con la chiave vecchia e quella
nuova, aggiorna il ricevente, poi togli la chiave vecchia. Un nuovo tentativo
dello stesso messaggio mantiene l'id e prende un nuovo timestamp e una nuova
firma.

Un id può contenere punti, ma nessuna parte dopo un punto può leggersi come un
tempo unix, un numero da 1000000000 a 9999999999: `order.42` va bene,
`order.1799999990` no. `SignatureHeader` lancia `ArgumentException` per un id
così, e `Verify` risponde `Malformed`.

## Verificare un messaggio

```csharp
WebhookVerification result = StandardWebhookSigner.Verify(
    keys, request.Headers["webhook-id"], request.Headers["webhook-timestamp"],
    body, request.Headers["webhook-signature"], DateTimeOffset.UtcNow,
    StandardWebhookSigner.DefaultTolerance);
if (result != WebhookVerification.Valid) return Results.Unauthorized();
```

| Risultato | Significato |
| --- | --- |
| `Valid` | Una firma `v1` corrisponde a una delle chiavi e il timestamp è entro la tolleranza |
| `MissingHeader` | L'id, il timestamp o la firma manca o è vuoto |
| `Malformed` | L'id supera i 256 caratteri o ha una parte dopo un punto che si legge come un tempo unix, il timestamp non è fatto di sole cifre, o l'header della firma supera 8 KiB o ha più di 16 voci |
| `NoMatch` | Nessuna firma `v1` corrisponde a una chiave |
| `OutsideTolerance` | Una firma corrisponde, ma il timestamp dista da adesso più della tolleranza |

- `Verify` calcola il MAC e lo confronta in tempo costante prima di giudicare il
  timestamp, quindi `OutsideTolerance` indica un messaggio autenticato arrivato
  troppo tardi o troppo presto, come una ripetizione. Ogni altro rifiuto può
  venire da chiunque.
- Le voci di un'altra versione, come `v1a`, vengono saltate; un header senza una
  firma `v1` che corrisponde è `NoMatch`.
- La tolleranza va da 1 secondo a 1 ora, contata in secondi interi;
  `DefaultTolerance` è di 5 minuti, come raccomanda la specifica. Vale in
  entrambe le direzioni.
- Ogni chiave deve contenere almeno un byte; una chiave vuota lancia
  `ArgumentException`. Controlla la risposta di `TryParseSecret`, che dà una
  chiave vuota quando rifiuta un segreto.
- `Verify` calcola l'hash di tutto il corpo che riceve. Limita la dimensione del
  corpo della richiesta prima di leggerlo in memoria.
- La tolleranza non ferma una ripetizione dentro la finestra. Ricorda gli id
  accettati per il doppio della tolleranza e rifiuta un id ripetuto. Su un
  endpoint ASP.NET Core, un [receiver](/tasselli-dotnet/0.40.0/en/inbound-webhooks) fa entrambe le cose.
- Nulla qui scrive log, e nessun tipo conserva una chiave.

Rispondi a ogni rifiuto con lo stesso stato e lo stesso corpo, così un mittente
non può distinguere una chiave sbagliata da un header malformato.
