# Mandare una push a un telefono

`Tasselli.Push` manda una push a un telefono, tramite Apple Push Notification service
(APNs) o Firebase Cloud Messaging (FCM, HTTP v1). Usi le tue chiavi.

Non salva nulla e non aggiunge rotte. La tua applicazione conserva i destinatari, decide
cosa mandare e agisce in base all'esito. Per farti conservare i destinatari, e per permettere a
un'altra parte del sistema di mandare push a un telefono senza vedere dove si trova, aggiungi
[`Tasselli.Push.EntityFrameworkCore`](doc:sending-push#keep-phones-behind-handles).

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

## Tenere i telefoni dietro un handle

`Tasselli.Push.EntityFrameworkCore` salva i telefoni nel tuo database e distribuisce handle.
Chi ha un handle può mandare push a un telefono e non ne sa nulla.

```csharp
builder.Services.AddDbContext<ShopContext>(options => options.UseNpgsql(connection));
builder.Services.AddTasselliPush(ConfigurePush);
builder.Services.AddTasselliPushPhones<ShopContext>();

// In ShopContext.OnModelCreating
modelBuilder.ApplyTasselliPushPhones();
```

Serve un `IBinarySecretProtector`, come quello di `AddTasselliDataProtection` o uno tuo. Genera
la migrazione per le tabelle `push_phones` e `push_handles`. Il pacchetto funziona su
PostgreSQL, SQL Server e SQLite.

### Dire chi è un telefono

Il pacchetto non sa chi è un telefono né come lo dimostra. Tienilo in una tua tabella con lo
stesso id, con una chiave esterna a cascata, così un telefono rimosso non lascia righe tue.

```csharp
modelBuilder.Entity<Device>()
    .HasOne<PushPhoneRecord>()
    .WithOne()
    .HasForeignKey<Device>(device => device.Id)
    .OnDelete(DeleteBehavior.Cascade);
```

```csharp
string id = phones.Add(context, "shop", PushTarget.ForFirebaseInstallation(installationId));
context.Add(new Device { Id = id, UserId = userId });
await context.SaveChangesAsync(cancellationToken);
```

Ogni operazione di `IPushPhones` usa il context che passi e partecipa alla sua transazione in
corso. Controlla prima che il chiamante possa agire su quel telefono: un id non è un permesso.

| Metodo | Cosa fa |
| --- | --- |
| `Add` | Aggiunge un telefono al context, senza salvare. |
| `ReplaceTargetAsync` | Salva il nuovo destinatario e toglie il segno di telefono morto. Il giorno di ultimo uso resta. |
| `MarkUsedAsync` | Registra oggi come giorno di ultimo uso. Chiamalo quando l'app si fa viva. |
| `RemoveAsync` | Rimuove il telefono, i suoi handle e le tue righe a cascata. |
| `CreateHandleAsync` | Crea un handle e lo salva. Il context non deve avere modifiche non salvate. |
| `RevokeHandleAsync` | Revoca l'handle con quel tag. |
| `ForgetAsync` | Rimuove i telefoni silenziosi o morti da troppo tempo. |

Un telefono ha al massimo `HandlesPerPhone` handle, 50 se non dici altro, anche quando le
chiamate arrivano insieme. Un handle viene restituito una volta sola, con un tag. Conserva il
tag per revocarlo e dallo all'app se deve distinguere i propri handle.

### Mandare una push a un handle

```csharp
PushHandleResult result = await handles.SendAsync(
    new PushHandleRequest
    {
        Handle = handle,
        ExpiresAt = clock.GetUtcNow().AddMinutes(2),
        Content = phone => new PushContent
        {
            Payload = phone.Platform == PushPlatform.Apple
                ? $$$"""{"aps":{"alert":"Open the app"},"t":"{{{phone.Tag}}}"}"""
                : $$"""{"t":"{{phone.Tag}}"}""",
            CollapseId = phone.Tag,
        },
    },
    cancellationToken
);
```

`IPushHandleSender` rilegge il telefono prima di ogni tentativo, in uno scope e un context
propri, quindi un telefono rimosso, un handle revocato o un nuovo destinatario contano subito.
Mentre parla con Apple o Google non tiene aperta nessuna sua transazione. Un context che prende
il database dalla richiesta corrente, come in un host con un database per tenant, deve trovarlo
anche in un nuovo scope. Fai commit delle tue modifiche a un telefono prima di mandargli una
push: il segno di telefono morto viene scritto da un altro context e aspetterebbe la tua
transazione.

Qui `Budget` copre tutto, comprese le letture e il limitatore.

Gli esiti sono quelli di [`IPushSender`](doc:sending-push#act-on-the-outcome), con due in più:

| Esito | Cosa è successo |
| --- | --- |
| `UnknownHandle` | Mai creato, revocato, o il telefono è stato rimosso. |
| `Asleep` | Il telefono è segnato come morto. Torna quando il destinatario viene sostituito. |
| `Gone` | Il pacchetto ha segnato il telefono come morto, se il destinatario è ancora quello provato. |
| `Rejected` | Non viene segnato nulla. Controlla l'ambiente. |
| `Stopped` | Il telefono è passato a un'altra piattaforma durante l'invio: `platform_changed`. |
| `Failed` | Come sopra, oppure `target_unreadable`, quando il destinatario salvato non si apre, o `key_unavailable`, quando le chiavi non si leggono. |

Chiunque può provare handle su una tua rotta. Limita lì quello che un chiamante può provare.

### Limiti

Ogni push conta su tutti i limiti, oppure su nessuno se uno è raggiunto. `RetryAfter` dice
allora quanto aspettare e `Reason` vale `limit`.

| Opzione | Predefinito | Contato per |
| --- | --- | --- |
| `HandleLimits` | 10 in un'ora, 40 in un giorno | Un handle. |
| `PhoneLimits` | 60 in un giorno | Un telefono, separatamente per ogni `Group` della richiesta. |
| `GroupLimits` | nessuno | Un gruppo, su tutti i telefoni. |

Indica un `Group`, per esempio un prodotto, così le push di uno non consumano quello che un
altro può mandare allo stesso telefono. Senza gruppo il telefono ha un solo conteggio. Ricava
il gruppo da chi il chiamante ha dimostrato di essere, mai dalla richiesta: chi può sceglierlo
ottiene ogni volta un conteggio nuovo.

Le finestre sono fisse e stanno in memoria: con più istanze ognuna conta per sé, e un riavvio
riparte da capo. È voluto. Un conteggio nel database sarebbe uno storico di quando ogni
telefono è stato svegliato. Il limitatore incluso tiene al massimo `LimiterWindows` finestre,
100000 se non dici altro. Oltre, scrive un avviso nel log e dimentica quelle che finiscono
prima, quindi i limiti di un'ora smettono di valere prima di quelli di un giorno. Con i limiti
predefiniti una push apre fino a 3 finestre: calcolane 3 per ogni handle usato in un giorno. Per
contare in un posto solo, registra il tuo `IPushLimiter` prima di
`AddTasselliPushPhones`.

### Rimuovere i telefoni vecchi

`ForgetAsync(context, silentFor, deadFor)` rimuove, a blocchi, i telefoni senza un uso da più
di `silentFor` e quelli morti da `deadFor`. Chiamalo da un tuo job, oppure registra quello del
pacchetto:

```csharp
builder.Services.AddTasselliPushPhoneSweep<ShopContext>();
```

Parte all'avvio e poi ogni ora, con 90 giorni di silenzio e 30 giorni di morte se non dici
altro. Un telefono risulta silenzioso se non chiami mai `MarkUsedAsync` per lui.

### Cosa c'è nel database

Per un telefono: un id casuale, l'app, la piattaforma, il tipo di destinatario, l'ambiente
Apple, il destinatario sigillato sull'id, il giorno di ultimo uso e quando è risultato morto.
Per un handle: il suo SHA-256, il telefono e il tag. Per una push mandata non viene scritto
nulla, quindi il database non dice quando né quante volte un telefono è stato svegliato.

Il destinatario è sigillato con `IBinarySecretProtector` sotto `ProtectionAuthority`. Un valore
copiato in un'altra riga non si apre. Tieni le chiavi fuori da questo database.

Un database ripristinato riporta i telefoni e gli handle rimossi o revocati dopo il backup, e i
vecchi destinatari. Revocali di nuovo e fai rimandare il destinatario alle app.

## Cosa resta fuori dai log

Handle, tag, destinatari, chiavi, access token e indirizzi che contengono un destinatario non compaiono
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
