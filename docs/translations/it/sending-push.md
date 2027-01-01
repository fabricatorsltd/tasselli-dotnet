# Mandare una push a un telefono

`Tasselli.Push` manda una push a un telefono, tramite Apple Push Notification service
(APNs) o Firebase Cloud Messaging (FCM, HTTP v1). Usi le tue chiavi.

Non salva nulla e non aggiunge rotte. La tua applicazione conserva i destinatari, decide
cosa mandare e agisce in base all'esito.

Non è [`AddTasselliApprovalPush`](doc:strong-authentication#wake-the-app-for-an-approval).
Quello sveglia l'app che approva un accesso, tramite un tuo waker o un relay.

## Registrare le app

Un'app ha una parte Apple, una parte Google o entrambe. I nomi li scegli tu.

```csharp
builder.Services.AddTasselliPush(options =>
{
    options.Apps["shop"] = new()
    {
        Apple = new()
        {
            TeamId = "ABCDE12345",
            BundleId = "com.example.shop",
            Production = new()
            {
                KeyId = "KEY1234567",
                PrivateKeyPem = configuration["Push:AppleKey"]!,
            },
        },
        Google = new()
        {
            ServiceAccountJson = configuration["Push:GoogleKey"]!,
        },
    };
});
```

- `PrivateKeyPem` è il testo del file `.p8`. `ServiceAccountJson` è il testo della chiave
  JSON di un service account che può mandare messaggi FCM. Leggili entrambi dal tuo
  archivio dei segreti.
- `Production` serve le app da App Store e TestFlight, `Development` quelle installate da
  Xcode. La stessa chiave può servire per entrambe.
- `Address` sostituisce l'indirizzo del provider, per i test. Deve essere https.
- Il `token_uri` del service account non viene letto: l'access token si chiede sempre a
  Google, o ad `Address`.

L'host controlla tutto all'avvio. Nessun messaggio di errore riporta una chiave.

## Mandare

```csharp
PushResult result = await sender.SendAsync(
    new PushRequest
    {
        App = "shop",
        Platform = PushPlatform.Apple,
        Payload = """{"aps":{"alert":{"title":"Order shipped"}}}""",
        ExpiresAt = clock.GetUtcNow().AddMinutes(10),
        CollapseId = "order-42",
        Target = async token =>
            await phones.FindAsync(phoneId, token) is { } phone
                ? PushTarget.ForApple(phone.DeviceToken, ApplePushEnvironment.Production)
                : null,
    },
    cancellationToken
);
```

`Payload` è un oggetto JSON. Apple lo riceve così com'è. Google lo riceve come `data` del
messaggio, quindi ogni valore è una stringa. I messaggi a Google sono solo dati, con
priorità `HIGH`: è l'app a decidere cosa mostrare.

`Target` viene chiamato prima di ogni tentativo: restituisci il destinatario attuale, o
`null` per fermarti quando il motivo della push è finito. Un'eccezione del tuo callback
arriva al chiamante. Un destinatario è uno di questi:

| Metodo | Per |
| --- | --- |
| `PushTarget.ForApple` | Un device token di APNs, con il suo ambiente |
| `PushTarget.ForFirebaseToken` | Un registration token di Firebase, mandato come `token` |
| `PushTarget.ForFirebaseInstallation` | Un installation id di Firebase, mandato come `fid` |

## Agire in base all'esito

| Esito | Cosa è successo | Cosa fare |
| --- | --- | --- |
| `Sent` | Apple o Google l'hanno presa. Può ancora non arrivare. | Niente. |
| `Gone` | L'app non c'è più. | Rimuovi il destinatario, se è ancora l'ultimo restituito dal callback. |
| `Rejected` | Il destinatario è dichiarato non valido. Un ambiente sbagliato dà lo stesso esito. | Controlla l'ambiente prima di rimuoverlo. |
| `Limited` | Troppe richieste. | Aspetta `RetryAfter`, quando c'è. |
| `Expired` | `ExpiresAt` è passato prima che un tentativo potesse partire. | Niente. |
| `Stopped` | Il callback ha restituito `null`. | Niente. |
| `Failed` | Rete, errore del server, configurazione rifiutata, o app o ambiente non configurati. | Leggi `Reason`. |

`Reason` è una parola breve, che puoi mettere nei log: quella del provider, come `BadTopic`
o `SENDER_ID_MISMATCH`, oppure una del pacchetto, come `network`, `timeout` o
`app_not_configured`.

`SendAsync` non lancia eccezioni per ciò che fanno Apple, Google o la rete. Le lancia per
una richiesta che non può essere corretta, per esempio un payload che non è un oggetto
JSON, e quando la annulli.

## Tempi e nuovi tentativi

- `ExpiresAt` è un istante assoluto. Nessun tentativo parte da quel momento in poi, e al
  provider si chiede di scartare la push allora. Per Google è il tempo rimasto, in secondi
  interi, fino a 28 giorni.
- `Budget` limita l'intero invio, access token e nuovi tentativi compresi. Il valore
  predefinito è 10 secondi. Un tentativo dura al massimo 4 secondi, o metà del budget se è
  meno.
- Un errore di rete, un tentativo troppo lungo o un `5xx` si riprovano una volta.
- Un tuo token rifiutato viene rinnovato e riprovato una volta, se se ne può ottenere uno
  nuovo. Apple accetta un nuovo provider token solo ogni 20 minuti.
- Un `429` non si riprova.

Un nuovo tentativo può consegnare la push due volte, se il primo è arrivato ma la sua
risposta no. Usa `CollapseId`, oppure fai ignorare all'app ciò che ha già visto.

## Push di chiamata

`Kind = PushKind.Call` manda su Apple una push di chiamata, al topic `<bundle id>.voip`. L'app deve
segnalare ogni push di questo tipo come una chiamata, altrimenti iOS smette di
consegnarle. Consentilo a un'app con `AllowCallPush`; senza, l'invio lancia un'eccezione.
Su Google il tipo non cambia nulla.

## Cosa resta fuori dai log

Destinatari, chiavi, access token e indirizzi che contengono un destinatario non compaiono
in log, eccezioni, activity o `ToString()`. Il pacchetto non usa `IHttpClientFactory`, i
cui log riportano l'indirizzo di ogni richiesta, non segue redirect e non manda header di
traccia. La sorgente di eventi .NET `System.Net.Http` invece riporta i percorsi delle
richieste, quindi non raccoglierla dove i device token non vanno registrati.

## Operatività

Il meter `Tasselli.Push` ha il contatore `tasselli.push.sends`, con i tag `platform`
(`apple` o `google`) e `outcome`. `AddTasselliObservability` lo sottoscrive.

`Failed`, `Limited` e `Rejected` finiscono nei log con il nome dell'app, come errori quando
la configurazione è rifiutata e come warning negli altri casi.

## Cosa non è stato provato

I test usano server propri sulla macchina locale. Il pacchetto non ha mandato push tramite i
veri servizi di Apple o Google. Provalo con le tue chiavi e un telefono prima di prometterlo
a qualcuno.
