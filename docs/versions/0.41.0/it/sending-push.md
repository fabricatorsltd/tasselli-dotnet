# Mandare una push a un telefono

`Tasselli.Push` manda una push a un telefono, tramite Apple Push Notification service
(APNs) o Firebase Cloud Messaging (FCM, HTTP v1), o a un
[browser](/tasselli-dotnet/0.41.0/en/sending-push#push-to-a-browser), tramite Web Push. Usi le tue chiavi.

Non salva nulla e non aggiunge rotte. La tua applicazione conserva i destinatari, decide
cosa mandare e agisce in base all'esito. Per farti conservare i destinatari, e per permettere a
un'altra parte del sistema di mandare push a un telefono senza vedere dove si trova, aggiungi
[`Tasselli.Push.EntityFrameworkCore`](/tasselli-dotnet/0.41.0/en/sending-push#keep-phones-behind-handles).

Non è [`AddTasselliApprovalPush`](/tasselli-dotnet/0.41.0/en/strong-authentication#wake-the-app-for-an-approval).
Quello sveglia l'app che approva un accesso, tramite un tuo waker o un relay.

## Registrare le app

Un'app ha una parte Apple, una parte Google, una
[parte web](/tasselli-dotnet/0.41.0/en/sending-push#push-to-a-browser) o più di una. I nomi li scegli tu.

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
priorità `HIGH`, o `NORMAL` per una [push in background](/tasselli-dotnet/0.41.0/en/sending-push#background-pushes):
è l'app a decidere cosa mostrare.

`Target` viene chiamato prima di ogni tentativo: restituisci il destinatario attuale, o
`null` per fermarti quando il motivo della push è finito. Un'eccezione del tuo callback
arriva al chiamante. Un destinatario è uno di questi:

| Metodo | Per |
| --- | --- |
| `PushTarget.ForApple` | Un device token di APNs, con il suo ambiente |
| `PushTarget.ForFirebaseToken` | Un registration token di Firebase, mandato come `token` |
| `PushTarget.ForFirebaseInstallation` | Un installation id di Firebase, mandato come `fid` |
| `PushTarget.ForWeb` | L'iscrizione alle push di un browser |

## Agire in base all'esito

| Esito | Cosa è successo | Cosa fare |
| --- | --- | --- |
| `Sent` | Il servizio push l'ha presa. Può ancora non arrivare. | Niente. |
| `Gone` | L'app non c'è più, o il browser non è più iscritto. | Rimuovi il destinatario, se è ancora l'ultimo restituito dal callback. |
| `Rejected` | Il destinatario è dichiarato non valido. Un ambiente sbagliato dà lo stesso esito. Per un browser, il suo indirizzo non si può chiamare. | Controlla l'ambiente, o `AllowedHosts`, prima di rimuoverlo. |
| `Limited` | Troppe richieste. | Aspetta `RetryAfter`, quando c'è. |
| `Expired` | `ExpiresAt` è passato prima che un tentativo potesse partire. | Niente. |
| `Stopped` | Il callback ha restituito `null`. | Niente. |
| `Failed` | Rete, errore del server, configurazione rifiutata, o app o ambiente non configurati. | Leggi `Reason`. |

`Reason` è una parola breve, che puoi mettere nei log: quella del provider, come `BadTopic`
o `SENDER_ID_MISMATCH`, oppure una del pacchetto, come `network`, `timeout` o
`app_not_configured`. Per un browser ogni motivo è del pacchetto: `vapid_refused` vuol dire che
si è iscritto con un'altra chiave, e di ciò che scrive il servizio non si conserva nulla.

`SendAsync` non lancia eccezioni per ciò che fanno il servizio push o la rete. Le lancia per
una richiesta che non può essere corretta, per esempio un payload che non è un oggetto
JSON, e quando la annulli.

## Tempi e nuovi tentativi

- `ExpiresAt` è un istante assoluto. Nessun tentativo parte da quel momento in poi, e al
  provider si chiede di scartare la push allora. Per Google e per un browser è il tempo
  rimasto, in secondi interi, fino a 28 giorni.
- `Budget` limita l'intero invio, access token e nuovi tentativi compresi. Il valore
  predefinito è 10 secondi. Un tentativo dura al massimo 4 secondi, o metà del budget se è
  meno.
- Un errore di rete, un tentativo troppo lungo o un `5xx` si riprovano una volta.
- Un tuo token rifiutato viene rinnovato e riprovato una volta, se se ne può ottenere uno
  nuovo. Apple accetta un nuovo provider token solo ogni 20 minuti.
- Un `429` non si riprova.

Un nuovo tentativo può consegnare la push due volte, se il primo è arrivato ma la sua
risposta no. Usa `CollapseId`, oppure fai ignorare all'app ciò che ha già visto.

## Provare una push

`Tasselli.Push.AspNetCore` ha una pagina che manda una push a mano e mostra la risposta del
servizio push con il suo significato più comune:

```csharp
app.MapTasselliPushTestPage(); // http://localhost:<port>/push-test
```

Indica un handle dei [tuoi telefoni](/tasselli-dotnet/0.41.0/en/sending-push#keep-phones-behind-handles), un
device token di Apple, un token o un installation id di Firebase, oppure l'iscrizione di
un browser in JSON, poi un titolo, un testo e, se vuoi, dei dati. Usa le chiavi e i limiti dell'host.

- **Apple** mostra da sé il titolo e il testo.
- **Google e il web** ricevono `title` e `body` come dati, e li mostra la tua app o il tuo
  service worker.

Fuori dall'ambiente `Development` la chiamata non aggiunge nulla. In sviluppo la pagina
risponde solo a un browser sullo stesso computer, con un nome locale, e rifiuta ciò che un
proxy o un tunnel HTTP segna come inoltrato. Non chiede di accedere, e un semplice tunnel
TCP come `ssh -R`, o un proxy che non aggiunge header, non si distingue dal tuo browser: non
aprire ad altri la porta di sviluppo finché la pagina è attiva.

## Push di chiamata

`Kind = PushKind.Call` manda su Apple una push di chiamata, al topic `<bundle id>.voip`. L'app deve
segnalare ogni push di questo tipo come una chiamata, altrimenti iOS smette di
consegnarle. Consentilo a un'app con `AllowCallPush`; senza, l'invio lancia un'eccezione.
Su Google questo tipo non cambia nulla. Un browser non ha push di chiamata, e l'invio lancia
un'eccezione.

## Push in background

`Kind = PushKind.Background` sveglia l'app e non mostra nulla. Apple riceve il tipo di push
`background` con priorità 5, Google un messaggio con priorità `NORMAL`. Un browser non ne ha, e
l'invio lancia un'eccezione. Per Apple metti in `aps` solo `content-available`, con le tue chiavi
accanto:

```json
{ "aps": { "content-available": 1 }, "refresh": "orders" }
```

Può arrivare tardi o mai. Apple chiede di mandarne al massimo due o tre all'ora, tiene solo la
più recente tra quelle in attesa e non sveglia un'app chiusa a forza. Google la trattiene mentre il
telefono dorme. Ad Apple viene mandata con scadenza 0, quindi un telefono spento non la riceve
mai: altrimenti potrebbe prendere il posto di un avviso che aspetta quel telefono.

## Mandare una push a un browser

I browser ricevono le push con Web Push. Ogni browser indica il proprio servizio push, quindi
non c'è un account da aprire: ti identifichi con una coppia di chiavi, chiamata VAPID. Creane
una per ogni app, una volta sola, e tienila nel tuo archivio dei segreti.

```csharp
VapidKeyPair keys = VapidKeys.Generate();
```

```csharp
options.Apps["shop"].Web = new()
{
    PrivateKey = configuration["Push:WebKey"]!,
    Subject = "mailto:push@example.com",
};
```

- `Subject` è dove un servizio push può contattarti: un indirizzo `mailto:` o `https:`. Lo
  vede ogni servizio.
- Al browser serve la chiave pubblica per iscriversi: `VapidKeys.PublicKeyOf(privateKey)`.
  Con una nuova coppia di chiavi ogni browser deve iscriversi di nuovo.

```js
// In the page, after a click. /push.js is the service worker.
await navigator.serviceWorker.register("/push.js");
const worker = await navigator.serviceWorker.ready;
const subscription = await worker.pushManager.subscribe({
  userVisibleOnly: true,
  applicationServerKey: publicKey,
});
await fetch("/push-subscription", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify(subscription),
});
```

Il corpo contiene `endpoint`, `keys.p256dh` e `keys.auth`. Salvali come destinatario della
persona che ha fatto l'accesso, e come segreti: chi li ha può mandare push a quel browser.

```csharp
PushTarget target = PushTarget.ForWeb(
    subscription.Endpoint,
    subscription.Keys.P256dh,
    subscription.Keys.Auth
);
```

`ForWeb` lancia una `ArgumentException` per un'iscrizione che non può essere corretta: in quel
caso rispondi 400. Manda con `Platform = PushPlatform.Web`. Il payload è un qualsiasi oggetto
JSON, fino a 3993 byte, e il tuo service worker decide cosa mostrare:

```js
// push.js
self.addEventListener("push", (event) => {
  const { title, body, id, link } = event.data.json();
  event.waitUntil(
    self.registration.showNotification(title, { body, tag: id, data: link ?? "/" }),
  );
});
self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  event.waitUntil(clients.openWindow(event.notification.data));
});
```

Ogni push deve mostrare una notifica, altrimenti il browser può chiudere l'iscrizione. Su
iPhone può iscriversi solo una web app aggiunta alla schermata Home.

Il payload è cifrato per il browser, con una chiave nuova a ogni tentativo. Il servizio push
vede chi sei, quando mandi, la dimensione a passi di 256 byte e il `Topic`, cioè il
`CollapseId`, o un suo hash quando supera i 32 caratteri o ne ha altri oltre a lettere, cifre,
`-` e `_`.

### Scegliere quali servizi push chiamare

L'endpoint arriva da un browser, quindi un chiamante può mandarti qualsiasi indirizzo. Il
pacchetto chiama solo https, sulle porte 443 e 8443, su indirizzi pubblici. Controlla
l'indirizzo a cui si collega, non segue redirect e non usa il proxy di sistema. Ciò che non
chiama finisce in `Rejected` con `endpoint_refused`.

Un chiamante può comunque far chiamare al tuo server qualsiasi host pubblico. Imposta la lista
dei servizi che ti aspetti, e non può più farlo:

```csharp
options.Apps["shop"].Web!.AllowedHosts.Add("fcm.googleapis.com");
options.Apps["shop"].Web!.AllowedHosts.Add("*.push.services.mozilla.com");
options.Apps["shop"].Web!.AllowedHosts.Add("*.push.apple.com");
options.Apps["shop"].Web!.AllowedHosts.Add("*.notify.windows.com");
```

Sono i servizi di Chrome, Firefox, Safari ed Edge al momento in cui scriviamo. La lista è
vuota se non la imposti, perché un browser può usarne un altro: dopo averla impostata cerca
`endpoint_refused` nei log. `*.example.com` ammette ciò che sta sotto `example.com`, non
`example.com`.

## Tenere i telefoni dietro un handle

`Tasselli.Push.EntityFrameworkCore` salva i telefoni nel tuo database e distribuisce handle.
Chi ha un handle può mandare push a un telefono e non ne sa nulla.
Anche un browser con la sua iscrizione qui è un telefono.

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
Mentre parla con il servizio push non tiene aperta nessuna sua transazione. Un context che prende
il database dalla richiesta corrente, come in un host con un database per tenant, deve trovarlo
anche in un nuovo scope. Fai commit delle tue modifiche a un telefono prima di mandargli una
push: il segno di telefono morto viene scritto da un altro context e aspetterebbe la tua
transazione.

Qui `Budget` copre tutto, comprese le letture e il limitatore.

Gli esiti sono quelli di [`IPushSender`](/tasselli-dotnet/0.41.0/en/sending-push#act-on-the-outcome), con due in più:

| Esito | Cosa è successo |
| --- | --- |
| `UnknownHandle` | Mai creato, revocato, o il telefono è stato rimosso. |
| `Asleep` | Il telefono è segnato come morto. Torna quando il destinatario viene sostituito. |
| `Gone` | Il pacchetto ha segnato il telefono come morto, se il destinatario è ancora quello provato. |
| `Rejected` | Non viene segnato nulla. Controlla l'ambiente, o `AllowedHosts` per un browser. |
| `Stopped` | `Content` ha restituito `null`: `no_content`. Oppure il telefono è passato a un'altra piattaforma durante l'invio: `platform_changed`. |
| `Failed` | Come sopra, oppure `target_unreadable`, quando il destinatario salvato non si apre, o `key_unavailable`, quando le chiavi non si leggono. |

Chiunque può provare handle su una tua rotta. Limita lì quello che un chiamante può provare.

### Mandare le notifiche ai telefoni

Le [notifiche](/tasselli-dotnet/0.41.0/en/notifications#push) di Tasselli possono arrivare a questi telefoni e
browser. Abilita la push su un tipo, mappa la sua tabella come dice quella guida e collega i due:

```csharp
builder.Services.AddTasselliPushPhones<ShopContext>();
builder.Services.AddTasselliPushNotifications();
builder.Services.AddScoped<IInboxPushDevices, ShopPushDevices>();
```

`ShopContext` deve arrivare ai telefoni senza una richiesta e senza un tenant, perché il
dispatcher manda in background. Se ogni tenant ha il suo database, tieni i telefoni in uno
comune a tutti: un handle cercato nel database sbagliato risulta sconosciuto, e `ForgetAsync`
viene chiamato per un telefono che funziona ancora. Oppure scrivi un tuo `IInboxPushSender`,
che trova il tenant in `InboxPush.Scope`.

Il tuo `IInboxPushDevices` tiene gli handle di ogni persona: `FindAsync` li restituisce e
`ForgetAsync` ne elimina uno. Un handle è un segreto come una password, quindi salvalo
cifrato o dove solo questo codice lo legge. Il dispatcher salva solo il suo SHA-256.

Apple riceve un avviso con titolo, testo e suono predefinito, e accanto ad `aps` le chiavi
`id`, `type` e `link`. Google riceve un messaggio di dati con le stringhe `title`, `body`,
`id`, `type` e `link`, che la tua app mostra da sé. Un browser riceve le stesse
cinque come JSON, per il [service worker](/tasselli-dotnet/0.41.0/en/sending-push#push-to-a-browser) qui sopra.
`body` e `link` possono mancare. Un payload tiene al massimo 4096 byte, o 3993 per un
browser: il testo viene tagliato tra due lettere e finisce con `...`, e un link che non ci sta resta
fuori. L'id c'è sempre, così l'app può leggere la notifica dall'inbox.

Un telefono Apple sostituisce una push ripetuta grazie al suo `CollapseId`. Per un
browser è il `Topic`, che sostituisce una push ancora in attesa al servizio push, mentre `tag`
nel service worker sostituisce quella già mostrata. A Google non si
manda una chiave di raggruppamento, perché ne tiene solo quattro per un telefono spento e
perderebbe le altre: la tua app usi `id` come tag di ciò che mostra.

| Esito dell'handle | La notifica |
| --- | --- |
| `Sent` | Mandata. |
| `UnknownHandle` | Viene chiamato `ForgetAsync`: questo handle non funzionerà mai più. |
| `Gone`, `Asleep`, `Rejected` | Questa push finisce. L'handle resta, perché torna a funzionare quando il telefono ha un nuovo destinatario. |
| `Limited`, `Failed`, `Stopped`, `Expired` | Si ritenta, entro i tentativi e l'età indicati nella guida alle [notifiche](/tasselli-dotnet/0.41.0/en/notifications#push). |

I limiti qui sotto valgono anche per le notifiche. Se non dici altro un handle accetta 10
push in un'ora e 40 in un giorno: alza `HandleLimits` se le persone ne ricevono di più,
altrimenti le altre aspettano e vengono scartate dopo `PushMaxAge`.

### Mostrare una push urgente

Un tipo [urgente](/tasselli-dotnet/0.41.0/en/notifications#urgent-pushes) cambia il payload. Apple riceve
`"interruption-level": "time-sensitive"` in `aps`. Google e un browser ricevono la stringa
`"urgent": "true"` accanto agli altri dati. La priorità resta alta, come per ogni push che mostra
qualcosa. Senza l'opzione il payload è quello di prima.

- **iPhone.** Aggiungi all'app in Xcode la capability Time Sensitive Notifications. Non è quella
  degli avvisi critici, che Apple deve approvare. Apple non dice cosa fa una push senza la
  capability, quindi non aspettarti che superi una full immersion. Decide anche la persona: ogni
  full immersion lascia passare le notifiche urgenti solo se la sua impostazione lo permette, in
  Impostazioni, Full immersion, App. Altrimenti la push va nel centro notifiche senza accendere lo
  schermo.
- **Android.** Crea un canale di notifica per quelle urgenti, con importanza alta, e sceglilo in
  base alla chiave. L'importanza è fissata quando l'app crea il canale; dopo la cambia solo la
  persona.

```kotlin
val channel = if (message.data["urgent"] == "true") "urgent" else "news"
```

Mostra ogni push che ricevi con priorità alta. Se molte non mostrano nulla, Google abbassa la
priorità delle successive per quel telefono, e allora arrivano tardi anche quelle urgenti.

### Togliere una notifica dal telefono

Quando una notifica viene ritirata, o la persona la rimuove, il telefono riceve una seconda push
che non mostra nulla. La guida alle [notifiche](/tasselli-dotnet/0.41.0/en/notifications#take-a-push-off-the-devices)
dice quando, e cosa può impedirlo. È una [push in background](/tasselli-dotnet/0.41.0/en/sending-push#background-pushes)
con queste chiavi, e mai `title` o `body`:

```json
{ "aps": { "content-available": 1 }, "remove": "<id>", "type": "shop.order.ready" }
```

Google riceve `remove` e `type` come dati. `remove` è l'`id` della push da togliere. Le
rimozioni non contano nei limiti qui sotto: ce n'è una per ogni push mandata. Un nuovo
tentativo può ripeterla, quindi togliere una notifica che non c'è più non deve dare
problemi.

Su un iPhone all'app serve la modalità in background per le notifiche remote:

```swift
// Signing & Capabilities: Background Modes, Remote notifications.
func application(
    _ application: UIApplication,
    didReceiveRemoteNotification userInfo: [AnyHashable: Any]
) async -> UIBackgroundFetchResult {
    guard let id = userInfo["remove"] as? String else { return .noData }
    let center = UNUserNotificationCenter.current()
    let shown = await center.deliveredNotifications()
        .filter { $0.request.content.userInfo["id"] as? String == id }
    center.removeDeliveredNotifications(withIdentifiers: shown.map(\.request.identifier))
    return .newData
}
```

L'identificativo di una push è il suo `apns-collapse-id`, cioè l'id senza trattini. Il codice
cerca l'`id` nel payload, quindi trova anche una notifica aggiunta dall'app stessa.

Su Android mostra ogni push con il suo id come tag, e cancellala con lo stesso tag:

```kotlin
override fun onMessageReceived(message: RemoteMessage) {
    val shown = NotificationManagerCompat.from(this)
    message.data["remove"]?.let { shown.cancel(it, 0); return }
    val id = message.data["id"] ?: return
    shown.notify(id, 0, build(message.data))
}
```

Un'app senza la riga con `remove` mostrerebbe una notifica senza testo. Aggiorna prima l'app,
oppure spegni la rimozione con `PushRemovalWindow`.

Un browser non riceve questa push. Il service worker qui sopra usa l'id come `tag`, quindi una
pagina aperta può chiudere ciò che non è più nell'inbox:

```js
// After each read of the inbox: gone has the ids that are no longer in it.
const worker = await navigator.serviceWorker.ready;
for (const id of gone) {
  for (const shown of await worker.getNotifications({ tag: id })) shown.close();
}
```

Fai lo stesso anche nell'app, ogni volta che si apre. È questo che toglie una notifica la cui
rimozione non è mai arrivata.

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

Anche l'endpoint di un browser è un segreto, e il pacchetto non ne scrive nei log nemmeno
l'host. Le metriche di .NET invece nominano gli host che chiama e risolve, in
`System.Net.Http` e `System.Net.NameResolution`. Toglili con
[`RedactOutboundHttpDestinations`](/tasselli-dotnet/0.41.0/en/observability#keep-outbound-destinations-out-of-telemetry).
L'opzione non copre le sorgenti di tracce `Experimental.System.Net`, che li nominano anche
loro: non raccoglierle.

## Operatività

Il meter `Tasselli.Push` ha il contatore `tasselli.push.sends`, con i tag `platform`
(`apple`, `google` o `web`) e `outcome`. `AddTasselliObservability` lo sottoscrive.

`Failed`, `Limited` e `Rejected` finiscono nei log con il nome dell'app, come errori quando
la configurazione è rifiutata e come warning negli altri casi.

## Cosa non è stato provato

I test usano server propri sulla macchina locale. A mano, le push normali e urgenti sono arrivate
su un iPhone con il servizio di sviluppo di Apple, su un telefono Android con un installation id
di Firebase e in Chrome. Su entrambi i telefoni una rimozione ha tolto la notifica.

Non provati: il servizio di produzione di Apple, le push di chiamata, un token di registrazione di
Firebase e i browser diversi da Chrome. Prova ciò che usi con le tue chiavi prima di prometterlo a
qualcuno.
