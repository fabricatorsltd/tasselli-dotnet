# Firmare le chiamate tra i tuoi servizi

Un prodotto diviso in più servizi firma le chiamate HTTP tra di loro. Il servizio
usato dalla persona, il **chiamante**, chiama un servizio interno, il
**ricevente**, per conto di quella persona. Il ricevente controlla la firma prima
del routing e dà ai suoi endpoint una chiamata verificata e tipizzata: chi ha
chiamato, per quale persona e per quale account.

Ogni chiamante ha una sola chiave privata. Il ricevente ha la metà pubblica in un
file, quindi non custodisce segreti e non ha bisogno di una connessione di ritorno
verso il chiamante. Il progetto è nella RFC 0025. Un host che non registra nulla
non vede cambiamenti.

## Che cosa copre e che cosa non copre

- La firma copre il metodo, il percorso, la query, il body, il nome del ricevente, la
  persona, l'account e il contesto. Di nessun altro header ci si può fidare,
  quindi né di `Host` né di `traceparent`.
- Sono accettati solo GET e HEAD, senza body, finché il ricevente non [apre i
  comandi](/tasselli-dotnet/0.41.0/en/signed-calls#take-commands): POST, PUT, PATCH e DELETE.
- Una richiesta copiata funziona di nuovo finché non è troppo vecchia, 60 secondi
  come valore predefinito. Per una lettura è accettabile. Per un comando,
  l'endpoint può rifiutare la copia.
- Il ricevente sa che il chiamante ha indicato questa persona e questo account. Non
  sa se la persona appartiene all'account: controlla appartenenza, ruolo e stato
  dell'account nel tuo database, a ogni chiamata.
- Un ricevente è un host intero. Non può servire anche i browser, quindi non ha
  sessioni, WebSocket, gRPC o caricamenti.

## Creare una coppia di chiavi

```sh
(umask 077; openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
  -pkeyopt ec_param_enc:named_curve > edge.pem)
(umask 022; openssl pkey -in edge.pem -pubout > edge.pub.pem)
```

`edge.pem` resta al chiamante. Ogni ricevente riceve una copia di `edge.pub.pem`,
che non è un segreto: con quel file un servizio può controllare una chiamata e non
può crearne una. Chi può scrivere quel file può firmare per qualsiasi persona,
quindi montalo in sola lettura. Un file che il suo gruppo o altri possono scrivere è
rifiutato. Una coppia serve per tutte le chiamate di un chiamante. Non usarla per
altro.

## Chiamare un altro servizio

I tipi sono in `Tasselli.Authentication.AspNetCore`, e `SignedCallPerson` in
`Tasselli.Application`.

### Registrare chi firma e i suoi client

```csharp
builder.Services.AddTasselliSignedCallSigner(options =>
{
    options.Name = "edge";
    options.KeyFile = "/run/secrets/edge.pem";
    options.Authority = "example";
});
builder.Services.AddTasselliSignedCallClient("orders-eu", options =>
{
    options.Receiver = "orders-eu";
    options.BaseAddress = new Uri("https://orders-eu.example.internal");
    options.TrustedRootsFile = "/run/config/internal-ca.pem";
});
```

| Opzione | Valore |
| --- | --- |
| `Name`, `Receiver` | Da 1 a 64 caratteri tra `A-Z a-z 0-9 . _ -`. Entrambi sono firmati, quindi scegli nomi che restano, e un nome di ricevente diverso per ogni ambiente |
| `KeyFile` | Il percorso della chiave privata, un file PEM di 4 KiB al massimo |
| `Authority` | L'autorità delle tue persone, come in `AuthenticationSubject`. Non viene inviata: scrivi la stessa nel ricevente |
| `BaseAddress` | Un indirizzo `https` assoluto |
| `TrustedRootsFile` | Un file PEM con i tuoi certificati radice interni, che per questo client sostituiscono quelli di sistema. `null`, il valore predefinito, si fida delle radici di sistema |

Un'opzione o un file con un difetto ferma l'avvio, e così un client senza chi firma.
Anche un `TrustedRootsFile` vuoto è un difetto, quindi un'impostazione mancante non
significa mai le radici di sistema. Due client con lo stesso `Receiver` e indirizzi
diversi scrivono un avviso nel log: ognuno dei due riceventi accetta le chiamate
per l'altro.

### Fare una chiamata

```csharp
app.MapGet("/my-orders", async (
    HttpContext http, IHttpClientFactory clients, CancellationToken ct) =>
{
    using var request = new HttpRequestMessage(HttpMethod.Get, "/orders?state=open");
    request.SignFor(http.GetSignedCallPerson("acct-1042"),
        new CallContext { Channel = "web" }, CallJson.Default.CallContext);
    using HttpResponseMessage response =
        await clients.CreateClient("orders-eu").SendAsync(request, ct);
    response.EnsureSuccessStatusCode();
    return Results.Text(await response.Content.ReadAsStringAsync(ct), "application/json");
}).RequireAuthorization();
```

Controlla l'account e il livello di garanzia nel tuo endpoint prima della chiamata.
Un id di account ha da 1 a 128 caratteri tra `A-Z a-z 0-9 . _ : -`, quindi non può
essere un indirizzo email. Applica l'escape a un testo di una persona che entra nel
percorso o nella query: viene firmato come lo hai scritto.

`GetSignedCallPerson` prende la persona dalla sessione Tasselli e lancia una
`StrongAuthenticationException` quando non c'è nessuno per cui firmare:

| Situazione | Codice | Risposta con `UseTasselliExceptionHandler` |
| --- | --- | --- |
| Nessuna sessione | `Authentication.InvalidSession` | 500: richiedi una sessione sull'endpoint |
| Una [sessione con restrizioni](/tasselli-dotnet/0.41.0/en/strong-authentication) | `Authentication.SessionRestricted` | 403 |
| Un'impersonificazione | `Impersonation.ActorRefused`, azione `tasselli.signed-call` | 409 |

Una chiamata firmata non ha posto per il membro dello staff di
un'impersonificazione. Non costruire a mano una `SignedCallPerson` per aggirare
questo limite: lo fa solo un test.

Il contesto è facoltativo. È un record piccolo e piatto di 4.096 byte al massimo come
JSON, scritto come [lo legge il ricevente](/tasselli-dotnet/0.41.0/en/signed-calls#read-the-context), e `SignFor` lo scrive
subito.
Ogni membro è `required` o nullable, ed è una stringa, un booleano, un intero, un
`Guid` o un `DateTimeOffset`. Il client non lo controlla: un ricevente che legge il
contesto rifiuta tutto il resto. Ignora un membro che non conosce, quindi puoi
inviarne uno nuovo in qualsiasi momento. Prima di affidarti a un membro che limita
ciò che una chiamata può fare, tutti i riceventi devono leggerlo.

### Inviare un comando

Imposta il metodo e un contenuto JSON sulla richiesta. Sono firmati entrambi:

```csharp
using var request = new HttpRequestMessage(HttpMethod.Post, "/orders/1042/cancel")
{
    Content = JsonContent.Create(new CancelOrder(commandId, "late")),
};
request.SignFor(http.GetSignedCallPerson("acct-1042"));
```

Il body ha al massimo 65.536 byte ed è `application/json` in UTF-8. Il client lo
tiene in memoria, quindi un handler che ripete invia di nuovo gli stessi byte. Un
comando può anche non avere un body.

Aggiorna il ricevente e imposta il suo `MaximumCommandBytes` prima che un chiamante
invii il primo comando. Fino ad allora il ricevente risponde con il 401.

### Cosa rifiuta il client

Il client non invia nulla e lancia `InvalidOperationException` quando

- la richiesta non ha una persona, o ne ha una di un'altra autorità;
- lo schema, l'host o la porta non sono quelli di `BaseAddress`;
- il metodo non è `GET`, `HEAD`, `POST`, `PUT`, `PATCH` o `DELETE`, in maiuscolo;
- un GET o HEAD ha un body, oppure il body di un comando è troppo grande, non è
  `application/json` in UTF-8 o ha un `Content-Encoding`;
- un comando ha `Expect: 100-continue`, con cui .NET potrebbe inviarlo due volte;
- la richiesta, o `DefaultRequestHeaders`, ha un header `Host`, `Authorization` o
  `Cookie`;
- il target ha più di 4.096 caratteri, o finisce con un `?` che non inizia nessuna
  query;
- l'id dell'account o il contesto supera il suo limite.

Invia con i metodi asincroni: un `Send` sincrono lancia `NotSupportedException`.

Il client non usa proxy, non conserva cookie e non invia header di trace come
`traceparent` o `baggage`. .NET crea lo span del client nello stesso passo di questi
header, quindi non c'è nemmeno lo span del client; avvia un'activity attorno alla
chiamata quando ne vuoi uno. Un header che il tuo codice imposta su una richiesta
viene inviato comunque, ma un ricevente può fidarsi solo di ciò che è firmato.

### Gestire la risposta

Un 401 o un redirect lancia una `SignedCallException` con lo `StatusCode`. Un 401
significa che il ricevente non ha accettato questo servizio, per esempio per una
chiave o un orologio. Non passarlo mai come tuo 401: un browser lo legge come la
fine della sua sessione. Il motivo è nel log del ricevente. Ogni altro stato,
compreso un 403, torna come una risposta normale.

La firma viene fatta dopo tutti gli handler che aggiungi al client. Quindi un
handler che ripete ha un nuovo orario e un nuovo id di richiesta per ogni tentativo,
e se un handler cambia il percorso viene firmato quello nuovo. Un handler primario
che imposti tu non viene usato. C'è un'eccezione: quando una connessione conservata
risulta chiusa, .NET può inviare di nuovo da solo lo stesso GET o HEAD, con lo stesso
id di richiesta. Per un comando il client lo impedisce.

Un comando che finisce senza una risposta, per esempio con una `HttpRequestException` o
un timeout, può essere stato eseguito. Una ripetizione è una chiamata nuova e [lo esegue
di nuovo](/tasselli-dotnet/0.41.0/en/signed-calls#run-a-command-once).

Una `SignedCallException` non è una `HttpRequestException`, quindi gli handler che
ripetono di solito non la ripetono.

## Ricevere chiamate firmate

### Registrare il ricevente

```csharp
builder.Services.AddTasselliSignedCallReceiver(options =>
{
    options.Name = "orders-eu";
    options.Callers["edge"] = new()
    {
        PublicKeysFile = "/run/config/edge.pub.pem",
        Authority = "example",
    };
    options.OpenPaths.Add("/health/live");
}, CallJson.Default.CallContext);
```

Non c'è una chiamata `Use...` da posizionare: il controllo viene eseguito prima di
tutto ciò che sta in `Program.cs`. Da questo momento l'host dà lo stesso 401 a ogni
richiesta senza una firma valida, che il percorso esista o no.

Chiamalo dopo `AddTasselliRequestCorrelation` o `AddTasselliHttpDiagnostics`,
altrimenti l'avvio si ferma. Un tuo startup filter che aggiunge il routing o
l'autenticazione va dopo. Quando l'autenticazione è già stata eseguita, o il routing ha
già scelto un endpoint, la richiesta riceve un 503, e un'eccezione in Development.

| Opzione | Default | Intervallo |
| --- | --- | --- |
| `Name` | nessuno | Il nome di questo servizio, da 1 a 64 caratteri tra `A-Z a-z 0-9 . _ -`. Usane uno diverso in ogni ambiente, altrimenti una chiamata per uno vale anche nell'altro |
| `Callers` | vuoto | Al massimo 16, per nome |
| `Callers[...].PublicKeysFile` | nessuno | Un file PEM con una, due o tre chiavi pubbliche, al massimo 4 KiB, oppure la parola `none` |
| `Callers[...].Authority` | nessuno | L'autorità di identità delle persone, al massimo 128 caratteri. Non viene inviata: scrivi il valore che ha il chiamante |
| `OpenPaths` | vuoto | Al massimo 8 |
| `MaximumCommandBytes` | 0 | Da 0 a 65.536, il body più grande di un [comando](/tasselli-dotnet/0.41.0/en/signed-calls#take-commands). Con 0 sono accettati solo GET e HEAD |
| `MaximumAge` | 60 secondi | Da 10 secondi a 5 minuti |
| `ClockLead` | 10 secondi | Da 0 a 60 secondi, quanto può essere avanti l'orologio di un chiamante |

Un valore fuori dal suo intervallo ferma l'avvio. Lo ferma anche
`ASPNETCORE_FORWARDEDHEADERS_ENABLED`, perché allora qualsiasi peer potrebbe
dichiarare che la sua richiesta HTTP in chiaro è arrivata su HTTPS.

### Indicare i chiamanti di ogni endpoint

```csharp
app.MapGet("/orders", async (HttpContext http, OrderAccess access, CancellationToken ct) =>
{
    SignedCall call = http.GetSignedCall();
    // Membership, role and account state come from this service's database.
    OrderReader? orders = await access.FindAsync(call.Subject, call.AccountId, ct);
    return orders is null ? Results.NotFound() : Results.Ok(await orders.ListAsync(ct));
}).RequireSignedCall("edge");
```

`RequireSignedCall` indica i chiamanti che un endpoint o un gruppo ammette, come li
scrive `Callers`. Un chiamante verificato che non è indicato riceve un 403. Prendi
l'account da `call.AccountId`: anche un id di account nel percorso è firmato, ma
nessuno ha confrontato i due.

L'avvio si ferma per un endpoint

- senza `RequireSignedCall`, a meno che sia un percorso aperto;
- con `RequireSignedCall` due volte, per esempio su di esso e sul suo gruppo, o con
  un chiamante che `Callers` non ha;
- con `RequireHost`, perché `Host` non è firmato, a meno che sia un percorso aperto;
- con `AllowAnonymous`, che spegnerebbe l'elenco;
- con una policy che nomina un altro schema di autenticazione, anche quando è la
  policy predefinita dell'host;
- quando la policy predefinita dell'host chiede più di un chiamante autenticato.
  ASP.NET Core la tralascia accanto a `RequireSignedCall`, quindi dai un nome a quella
  policy e usala sull'endpoint.

Una policy con un nome e senza schema è controllata sulla chiamata. Il suo principal
ha i claim di `SignedCallDefaults` e nessun ruolo, nessun claim di sessione e nessun
name identifier. `RequireTasselliTenant` legge la sessione, quindi rifiuta una
chiamata firmata: apri il tenant con `RunAsync` dopo il tuo controllo.

Un middleware che risponde senza un endpoint, come i file statici, sta dietro la
firma ma non ha un elenco di chiamanti: lo raggiunge ogni chiamante configurato. Lo
stesso vale per un endpoint aggiunto dopo l'avvio, per esempio da un reverse proxy
che rilegge le sue route: gli endpoint si leggono una volta sola. Un host che chiama
`UseRouting` da sé chiama anche `UseAuthorization` dopo.

Un rate limiter può dividere per `GetSignedCall().Caller` o per persona: la chiamata
c'è già prima di ogni middleware di `Program.cs`. Su un percorso aperto non c'è, e
`GetSignedCall` lancia un'eccezione.

### Ricevere comandi

`MaximumCommandBytes` apre POST, PUT, PATCH e DELETE per tutto l'host. Guarda i tuoi
endpoint prima di impostarlo: uno che mappa un metodo di questi e ha
`RequireSignedCall` si può chiamare da quel momento.

```csharp
options.MaximumCommandBytes = 16 * 1024;
```

```csharp
app.MapPost("/orders/{id}/cancel", async (
    string id, CancelOrder command, HttpContext http, OrderAccess access, CancellationToken ct) =>
{
    SignedCall call = http.GetSignedCall();
    OrderWriter? orders = await access.FindWriterAsync(call.Subject, call.AccountId, ct);
    return orders is null ? Results.NotFound() : await orders.CancelAsync(id, command, ct);
}).RequireSignedCall("edge").RefuseRepeatedSignedCall();
```

Il body viene letto solo dopo che la firma, il nome del ricevente e l'età sono
giusti. Viene confrontato con il digest firmato prima del routing, e l'endpoint lo
legge poi dalla memoria. Un body deve essere `application/json`, senza charset o con
`utf-8`, e senza `Content-Encoding`: questi header non sono firmati, quindi nessun
altro valore è accettato. A un comando senza body non ne serve nessuno.

#### Rifiutare una copia

`RefuseRepeatedSignedCall()` fa passare ogni richiesta firmata una volta sola. Annota
il chiamante e l'id di richiesta dopo l'autorizzazione e prima che l'endpoint venga
eseguito.

| Risposta | Che cosa significa |
| --- | --- |
| 409 `SignedCalls.Repeated` | Una copia di questa richiesta è già arrivata, su questo nodo o su un altro. Che cosa ha fatto qui non si sa: può essere fallita |
| 503 `SignedCalls.Unavailable` | Non è stato possibile annotare la richiesta, e l'endpoint non è stato eseguito |

Come valore predefinito l'annotazione va nella tabella di
[`AddTasselliIdempotencyStore`](/tasselli-dotnet/0.41.0/en/idempotency-key), nel database degli account, e la
sua pulizia la cancella dopo un giorno. Per questo non serve nessuna Idempotency-Key.
Per tenere le annotazioni altrove, registra un tuo `ISignedCallRecorder` come
singleton. Tutti i nodi di un ricevente devono condividere quello che scrive, e di due
copie nello stesso momento una sola riceve `true`.

L'avvio si ferma per un endpoint che lo ha senza `RequireSignedCall`, due volte o
senza uno store.

#### Eseguire un comando una volta sola

Una ripetizione non è una copia: ha un nuovo id di richiesta, e l'endpoint viene
eseguito di nuovo. Quando un comando deve essere eseguito una volta sola, metti un id
dell'operazione nel suo body, che è firmato, e salvalo nella stessa transazione della
modifica, in una colonna con un indice univoco. Un header come `Idempotency-Key` non
è firmato, quindi chi copia una richiesta può cambiarlo.

### Leggere il contesto

Il contesto è un record piccolo e piatto che il tuo prodotto aggiunge a ogni
chiamata.

```csharp
public sealed record CallContext
{
    public required string Channel { get; init; }
    public string? Locale { get; init; }
}

[JsonSourceGenerationOptions(JsonSerializerDefaults.Strict,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Skip)]
[JsonSerializable(typeof(CallContext))]
internal sealed partial class CallJson : JsonSerializerContext;
```

`http.GetSignedCallContext<CallContext>()` lo restituisce. Un membro che il tipo non
ha viene ignorato, quindi un chiamante può inviarne uno nuovo in qualsiasi momento.
Una chiamata con un membro ripetuto, un tipo sbagliato o senza un membro `required`
riceve il 401, e così un valore per cui il tipo lancia un'eccezione. Senza un tipo
di contesto il ricevente non legge il contesto.

`AddTasselliSignedCallReceiver` lancia un'eccezione se le opzioni non sono quelle qui
sopra (la naming policy la scegli tu), se un membro non è `required` o nullable, o se
non è una stringa, un booleano, un intero, un `Guid` o un `DateTimeOffset`. Un
parametro nullable di un record posizionale ha bisogno anche del valore predefinito
`null`.

Un ricevente può richiedere un membro solo dopo che ogni chiamante lo invia. Un
membro che limita ciò che una chiamata può fare va nel verso opposto: ogni ricevente
deve leggerlo prima che un chiamante ci faccia affidamento, perché uno più vecchio lo
ignora.

### Aprire un percorso per una sonda di salute

Un GET o HEAD il cui target è esattamente una voce di `OpenPaths` passa senza una
chiamata, anche su HTTP in chiaro. `/health/live/`, `/health/live?x=1` e
`/Health/live` sono altri target e ricevono il 401. Una voce non ha codifica
percentuale e non ha segmenti vuoti o di punti.

Un endpoint è un percorso aperto quando il suo intero pattern è una voce.
`/health/{kind}` non lo è, perché ha anche altri target. Con `UsePathBase` il target
ha la base e il pattern no, quindi aggiungi entrambi.

### Che cosa viene rifiutato

| Richiesta | Risposta |
| --- | --- |
| Nessuna firma, una sbagliata, una chiave sconosciuta o rimossa, un altro ricevente, troppo vecchia o troppo avanti | 401 |
| Uno dei sette header mancante, doppio o in un'altra forma | 401 |
| POST, PUT, PATCH o DELETE mentre `MaximumCommandBytes` è 0 | 401, anche con una firma |
| Qualsiasi altro metodo tranne GET e HEAD, `X-HTTP-Method-Override`, preflight CORS | 401, anche con una firma |
| Un GET o HEAD con un body, anche uno chunked vuoto | 401 |
| Un comando il cui body non è quello firmato, è troppo grande, non è JSON in UTF-8 o è codificato | 401 |
| Una seconda copia, su un endpoint con `RefuseRepeatedSignedCall` | 409 `SignedCalls.Repeated` |
| CONNECT, `Connection: Upgrade` | 401, anche su un percorso aperto |
| HTTP in chiaro | 401, tranne che su un percorso aperto |

Ogni 401 è lo stesso `ResultEnvelope` con il codice `SignedCalls.Unauthorized`,
`Cache-Control: no-store` e `WWW-Authenticate: TasselliSignedCall`. Solo il log dice
il perché. Un cookie o un header `Authorization` accanto a una firma non cambia
nulla: la persona è quella della firma.

Il controllo non legge database o file, e legge un body solo dopo una firma giusta.
Kestrel non ha un limite predefinito di connessioni, quindi imposta `MaxConcurrentConnections`.

### Indicare l'attore nel registro di audit

`AddTasselliAuditSignedCallActor()` rende la persona della chiamata l'[attore di
audit](/tasselli-dotnet/0.41.0/en/audit-trail#name-the-actor), con la stessa chiave del soggetto che ha
presso il chiamante. L'id dell'account diventa `ContextKey`, che il controllo della
partizione confronta. È quello che ha indicato il chiamante, prima del tuo controllo
dell'appartenenza, quindi non scegliere una partizione solo da lì. Un id di account
può avere maiuscole e `:`, che il nome di una partizione non può avere: convertilo
nel tuo resolver delle partizioni. Le voci di una chiamata hanno il suo id di
richiesta come id di correlazione, al posto del trace id, e con quello il log dice
quale servizio ha chiamato. Chiamalo dopo la registrazione di un altro
`IAuditActorSource`, che risponde ancora fuori da una chiamata.

### Leggere il log, le metriche e i segnali

Nessuno di loro contiene la persona, l'account, il contesto, il percorso, la query, il
body o una firma. I log delle richieste di ASP.NET Core sono separati e contengono il
percorso.

**Log.** Una voce per ogni chiamata: `Information` con l'id di richiesta per una
verificata, `Warning` con il motivo per una rifiutata. Entrambe hanno il chiamante,
l'id della chiave e l'indirizzo del mittente. Il motivo è `unsigned`, `malformed`,
`https`, `method`, `body`, `unknown-key`, `signature`, `receiver`, `age` o `context`.
Una richiesta su un percorso aperto non ha voci. Una copia rifiutata da
`RefuseRepeatedSignedCall` ha una seconda voce, un `Warning`, e una chiamata che non ha
potuto annotare un `Error`.

**Metriche.** Sul meter `Tasselli.Authentication`, in
[osservabilità](/tasselli-dotnet/0.41.0/en/observability#signed-call-metrics).

**Segnali,** tramite `ISecuritySignalWriter` quando ne è registrato uno:

| Regola | Gravità | Quando |
| --- | --- | --- |
| `tasselli.signed-call.invalid` | Medium | Una firma sbagliata o un id di chiave sconosciuto. Una volta all'ora per ogni chiamante e rete di mittente |
| `tasselli.signed-call.stale` | Low | Una firma giusta fuori dalla finestra: una richiesta copiata o un orologio sbagliato. Una volta all'ora per ogni chiamante e rete di mittente |
| `tasselli.signed-call.keys` | Medium | Un file di chiavi ha un difetto da un'ora: finché non torna buono, lì non si può ritirare nessuna chiave |

Una rete è un indirizzo IPv4 o un /64 IPv6. Ogni nodo ne segue 4.096 all'ora. Oltre
questo numero i nuovi mittenti condividono un segnale all'ora per ogni regola e
chiamante. Un chiamante che non è in `Callers` conta come `unknown`.

## Cambiare una chiave

Nulla si riavvia e nessuna chiamata va persa:

1. Crea una nuova coppia e aggiungi la sua chiave pubblica al file di ogni ricevente.
   Ora il file le ha entrambe.
2. Metti la nuova chiave privata nel file di ogni istanza del chiamante.
3. Togli la vecchia chiave pubblica da ogni ricevente.

Dopo ogni passo cerca nel log la voce `Signed calls use these keys`. Ogni servizio
la scrive con gli id delle sue chiavi all'avvio, quando cambiano e una volta al
giorno. Vai avanti solo quando la voce più recente di ogni istanza mostra gli id che
ti aspetti. Guardale anche dopo un rollback, che può riportare un file vecchio.

Quando la chiave privata è stata rubata, non aspettare tra un passo e l'altro: metti
solo la nuova chiave pubblica in ogni ricevente e la nuova chiave privata nel
chiamante. Le chiamate sono rifiutate finché entrambi non hanno letto i loro file,
circa un minuto. Per chiudere fuori un chiamante, scrivi la parola `none` nel suo
file presso ogni ricevente.

Un servizio legge i suoi file ogni minuto, e ne prende uno cambiato solo quando due
letture a cinque secondi l'una dall'altra coincidono. Un file con un difetto non
cambia nulla mentre il servizio è in esecuzione: va avanti con le chiavi che ha e
scrive un errore ogni ora. All'avvio lo stesso difetto ferma il servizio, quindi
riparalo prima del prossimo riavvio.

Quando due chiamanti devono scambiarsi le chiavi, scrivi prima `none` in uno dei due
file: una chiave che un altro chiamante ha ancora è un difetto. Una chiave privata
che altri possono leggere scrive solo un avviso nel log.

In un container monta la cartella e sostituisci il file con una rinomina, oppure
monta il singolo file e scrivilo sul posto. Un `subPath` di Kubernetes non riceve
aggiornamenti.

### Cambiare i certificati radice di un client

`TrustedRootsFile` si legge come un file di chiavi. Ha 256 KiB al massimo, e un
certificato che non è una radice è un difetto. Per passare a una nuova autorità di
certificazione, aggiungi il suo certificato radice al file prima che cambi il primo
certificato di un server, e togli il vecchio alla fine. Le nuove radici valgono
dalla richiesta successiva, su una connessione nuova. La voce del log qui sopra ha
anche le loro impronte.

## Provare un ricevente

Eseguilo su Kestrel con HTTPS. Il `TestServer` in memoria lascia vuoto il target
grezzo di una richiesta, quindi un ricevente risponde a ogni chiamata che passa di lì
con il 401.

`SignedCallTestClient` firma come il client qui sopra, su un handler dato dal tuo
test, quindi il test di un ricevente non ha bisogno di un secondo servizio:

```csharp
var signer = new SignedCallSignerOptions
{
    Name = "edge", KeyFile = testKeyPath, Authority = "example",
};
await File.WriteAllTextAsync(publicKeysPath, SignedCallTestClient.PublicKey(signer));

// Start the receiver on Kestrel with TLS, then:
using HttpClient client = SignedCallTestClient.Create(
    signer,
    new() { Receiver = "orders-eu", BaseAddress = receiverAddress },
    new SocketsHttpHandler { AllowAutoRedirect = false },
    TimeProvider.System);
```

Dai all'handler il certificato radice del tuo test, perché qui `TrustedRootsFile`
non viene letto. Disattiva i redirect, come sopra: un handler che li segue
invierebbe altrove gli header firmati. Con un orologio tuo puoi provare una chiamata
troppo vecchia.
