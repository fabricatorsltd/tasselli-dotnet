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
