# Eseguire una richiesta una volta sola con Idempotency-Key

Un client che perde la risposta a una `POST` non sa se l'ordine è stato creato.
Con l'header `Idempotency-Key` invia di nuovo la stessa richiesta e riceve la
prima risposta, invece di un secondo ordine.

`AcceptTasselliIdempotencyKey` aggiunge questo a un endpoint di scrittura. Si
attiva endpoint per endpoint, e una richiesta senza l'header funziona come prima.

| Ti serve | Da |
| --- | --- |
| Il filtro dell'endpoint | `Tasselli.Authentication.AspNetCore` |
| Lo store, una tabella con una pulizia ogni ora | `Tasselli.Infrastructure` |
| La protezione delle risposte salvate | `Tasselli.Security.DataProtection`, o un tuo `IBinarySecretProtector` |

## Registrarlo

```csharp
builder.Services.AddTasselliDataProtection();
builder.Services.AddTasselliIdempotency();
builder.Services.AddTasselliIdempotencyStore<AppDbContext>();
```

`AddTasselliIdempotencyStore` crea i suoi contesti con
`IDbContextFactory<AppDbContext>`. Mappa la tabella nel contesto e genera la
migrazione con EF Core:

```csharp
protected override void OnModelCreating(ModelBuilder modelBuilder)
{
    base.OnModelCreating(modelBuilder);
    modelBuilder.ApplyTasselliIdempotency();
}
```

Il portachiavi deve essere condiviso dai nodi e sopravvivere a un riavvio, come
dice [Portachiavi e segreti di runtime](/tasselli-dotnet/0.41.0/en/secret-protection). Senza le vecchie
chiavi una ripetizione risponde 409 `Idempotency.ResponseNotRecorded`.

## Marcare un endpoint

```csharp
app.MapPost("/orders", async (
        OrderInput input,
        OrderService orders,
        CancellationToken cancellationToken) =>
    {
        Order order = await orders.CreateAsync(input, cancellationToken);
        return Results.Created($"/orders/{order.Id}", order);
    })
    .RequireAuthorization()
    .AcceptTasselliIdempotencyKey("orders.create", policy => policy.Required = true);
```

Il nome dell'operazione è di 1-64 caratteri di `[a-z0-9.-]`. Dai a ogni endpoint
il suo nome e mantienilo: dopo un cambio di nome Tasselli non trova più le
richieste registrate con quello vecchio.

| Policy | Predefinito | Significato |
| --- | --- | --- |
| `Required` | false | Una richiesta senza l'header risponde 400 |
| `RecordResponse` | true | False quando la risposta porta un segreto; vedi [Che cosa viene registrato](/tasselli-dotnet/0.41.0/en/idempotency-key#what-is-recorded) |

L'endpoint deve essere una minimal API che mappa solo `POST`, `PUT`, `PATCH` o
`DELETE`. Ogni altro endpoint ferma l'applicazione quando i suoi endpoint vengono
costruiti. Lo fa anche un handler che prende solo l'`HttpContext` e non
restituisce un valore, perché ASP.NET Core non gli dà filtri: fagli restituire un
`IResult`.

È un filtro dell'endpoint. L'autorizzazione dell'endpoint e i filtri aggiunti
prima vengono eseguiti a ogni ripetizione, anche quelli dei suoi gruppi di route.
Un filtro aggiunto dopo non viene eseguito in una ripetizione, quindi chiama
`AcceptTasselliIdempotencyKey` dopo i filtri che autorizzano.

> [!WARNING]
> Ciò che l'handler controlla da solo non viene controllato in una ripetizione, e
> nemmeno un tenant in cui entra con `RunInTasselliTenantAsync`. Una persona che
> ha perso il diritto sui dati dopo la prima richiesta riceve ancora la risposta
> registrata fino alla fine di `Window`. Fai il controllo sull'endpoint, con
> `RequireTasselliTenant` o un filtro aggiunto prima della chiave, oppure imposta
> `RecordResponse = false`.

Un middleware che legge il corpo prima dell'endpoint chiama prima
`EnableBuffering`; altrimenti una richiesta con una chiave lancia un'eccezione,
perché Tasselli non può più confrontare il suo corpo. Un modulo già letto, per
esempio per controllare un token antiforgery al suo interno, viene confrontato
per campi e file.

## Che cosa invia il client

Il client crea una chiave casuale per ogni operazione, per esempio un UUID, e la
invia di nuovo solo con la stessa richiesta. Una chiave è di 16-128 caratteri di
`[A-Za-z0-9_-]`.

La stessa richiesta vuol dire stesso metodo, percorso, query, `Content-Type`,
`If-Match` e corpo, byte per byte. Conserva il corpo serializzato per la
ripetizione invece di costruirlo di nuovo. Un corpo multipart richiede lo stesso
boundary. Un token antiforgery in un modulo fa parte del corpo: invialo nel suo
header, così un nuovo token non crea un'altra richiesta.

| Risposta | Che cosa può concludere il client | Che cosa fare |
| --- | --- | --- |
| La risposta con `Idempotency-Replayed: true` | La prima richiesta è riuscita e questa è la sua risposta; non è stata eseguita di nuovo | Proseguire |
| 400 `Idempotency.KeyRequired`, `Idempotency.InvalidKey` | Non è stata eseguita | Correggere l'header |
| 401 | Questa richiesta non è stata eseguita: il chiamante non è noto. Se è una ripetizione, la prima può esserlo stata | Accedere, ripetere con la stessa chiave |
| 409 `Idempotency.InProgress` con `Retry-After` | Ancora niente: la prima richiesta è in corso, o il suo processo è morto | Attendere, ripetere con la stessa chiave |
| 409 `Idempotency.ResponseNotRecorded` | La richiesta con questa chiave è riuscita, e la sua risposta non si può mostrare | Leggere la risorsa; non inviarla con una nuova chiave |
| 413 `Idempotency.BodyTooLarge` | Non è stata eseguita | Inviare un corpo più piccolo |
| 422 `Idempotency.KeyReused` | Questa richiesta non è stata eseguita; la chiave è di un'altra richiesta | Inviarla con una nuova chiave |
| 503 `Idempotency.Unavailable` con `Retry-After` | Questa richiesta non è stata eseguita. Se è una ripetizione, la prima può esserlo stata | Ripetere con la stessa chiave |
| Ogni altro stato senza `Idempotency-Replayed` | È la risposta a questa richiesta. Se è una ripetizione, la prima può essere stata eseguita, per esempio quando nel frattempo il chiamante ha perso il suo diritto | Come senza chiave; la stessa chiave può eseguirla di nuovo |
| Nessuna risposta | Niente | Ripetere con la stessa chiave |

Ogni rifiuto del controllo della chiave scrive una riga Information della categoria
`Tasselli.Idempotency` con l'operazione e il codice.

Un client browser può chiederlo prima di contare sulle chiavi: lo
[stato di autenticazione](/tasselli-dotnet/0.41.0/en/identity-http#read-the-authentication-state) ha
`features.idempotencyKey: true` su un host con le opzioni e uno store. Riguarda
l'host: un endpoint senza `AcceptTasselliIdempotencyKey` ignora comunque l'header.

Un client che mostra un modulo conserva la chiave finché non conosce l'esito, e
ne crea una nuova quando la persona cambia i dati.

Un client nel browser che chiama l'API da un'altra origine ha bisogno degli header
nella policy CORS:

```csharp
policy
    .WithHeaders("Content-Type", "Idempotency-Key")
    .WithExposedHeaders("Idempotency-Replayed", "Retry-After");
```

## Chi riceve una risposta registrata

Solo il chiamante che ha inviato la prima richiesta, per la stessa operazione e
nello stesso tenant. La chiave da sola non apre niente: Tasselli salva un hash
del tenant, del chiamante, dell'operazione e della chiave insieme. Due chiamanti
che scelgono la stessa chiave hanno due richieste.

| Richiesta | Chiamante |
| --- | --- |
| Sessione Tasselli | La persona, in qualunque sua sessione |
| Impersonificazione | La persona insieme al membro dello staff; nessuno dei due riceve ciò che ha fatto l'altro |
| API key | Il suo `ConsumerId`, quindi una chiave ruotata dello stesso consumer trova le sue richieste |
| Ogni altra identità | Ciò che restituisce `TasselliIdempotencyOptions.Caller` |
| Anonima | Nessuno: 401 |

Il tenant è quello dello scope in cui gira l'endpoint, e quello selezionato nella
sessione. Un host che prende il tenant da un header o dal nome host, e non esegue
l'endpoint in un tenant di Tasselli, lo restituisce da `Partition`:

```csharp
builder.Services.AddTasselliIdempotency(options =>
{
    options.Caller = http =>
        http.User.FindFirst("client_id")?.Value is { } client
            ? "partner|" + client
            : null;
    options.Partition = http => http.Request.Host.Host;
});
```

> [!WARNING]
> `Caller` deve restituire un nome diverso per ogni chiamante. I chiamanti con lo
> stesso nome ricevono le risposte l'uno dell'altro. Restituisci null quando non
> li puoi distinguere: la richiesta viene allora rifiutata con un'eccezione che
> nomina l'opzione.

Una API key senza `ConsumerId` è uno di questi casi: Tasselli non indovina, e la
richiesta fallisce finché `Caller` non la nomina.

## Che cosa viene registrato

Un 2xx, e un 3xx, perché un redirect segue spesso una scrittura. Dopo ogni altro
stato o un'eccezione Tasselli dimentica la chiave, e una ripetizione esegue di
nuovo l'operazione. Un handler che risponde con un errore non deve quindi lasciare
nessuna modifica, e uno che non ha fatto niente risponde con un errore, non con un
redirect a una pagina di accesso.

Una ripetizione riceve lo stato, il corpo e questi header: `Content-Type`,
`Content-Encoding`, `Content-Language`, `Content-Disposition`, `ETag`,
`Last-Modified`, `Link` e `Location`. Aggiungi i tuoi con `ResponseHeaders`.

Anche un successo che non è la risposta definitiva, come un 202 per un lavoro che
aspetta altro, può liberare la sua chiave. L'handler chiama `Forget`, e una ripetizione
lo esegue di nuovo invece di ricevere il 202 per il resto di `Window`:

```csharp
http.Features.Get<IIdempotencyFeature>()?.Forget();
return Results.Accepted();
```

L'handler deve allora trovare da solo che cosa ha fatto la prima richiesta, per
esempio con [l'id della richiesta con chiave](/tasselli-dotnet/0.41.0/en/idempotency-key#what-is-guaranteed).
Su un endpoint con una conferma dell'azione una ripetizione ha bisogno di un nuovo
ticket. Quando `Lease` o il timeout della richiesta finisce prima che la risposta sia
scritta, il client riceve 409 `Idempotency.InProgress` e invia di nuovo la richiesta.

Alcune risposte riuscite non vengono salvate. Tasselli registra solo che la
richiesta è riuscita, e una ripetizione risponde 409
`Idempotency.ResponseNotRecorded`:

- una risposta a cui l'endpoint aggiunge un cookie;
- una risposta il cui endpoint imposta `Cache-Control: no-store`;
- una risposta ancora in scrittura alla fine di `Lease` o del timeout delle
  richieste; anche la prima richiesta riceve il 409, o una connessione interrotta
  quando una parte della risposta era già partita;
- un corpo più grande di `MaximumResponseBytes`, o header registrati oltre 16 KiB;
- ogni risposta di un endpoint con `RecordResponse = false`.

> [!IMPORTANT]
> Usa `RecordResponse = false` su un endpoint che restituisce un segreto, come
> una nuova API key. Lì non contare su `no-store`: quando un tuo middleware lo
> imposta su tutte le risposte prima che l'endpoint venga eseguito, Tasselli non
> può vedere che questa è diversa. Il `no-store` che una sessione Tasselli mette
> sulle sue risposte viene distinto da quello dell'endpoint.

La risposta salvata è cifrata, e si apre solo nella sua riga. La tabella non
contiene la chiave, il corpo della richiesta né indirizzi: contiene hash, il nome
dell'operazione, l'id del tenant e la chiave del soggetto della persona.

## Che cosa è garantito

Finché lo store funziona e il processo vive, una richiesta con una chiave ha il
suo effetto una volta sola entro `Window`: le ripetizioni contemporanee ricevono
un conflitto, quelle successive la risposta registrata.

La registrazione e la tua modifica sono due scritture. Quando il processo muore
tra le due, o lo store fallisce dopo la tua modifica, Tasselli non sa che la
modifica è stata fatta. Una ripetizione risponde allora `Idempotency.InProgress`
finché `Lease` non è finito, e dopo **esegue di nuovo l'operazione**.

Lo stesso vale quando l'handler salva la sua modifica e poi lancia un'eccezione, o
risponde con un errore perché la risposta del database si è persa: la modifica
c'è, e una ripetizione esegue di nuovo, subito o dopo `Lease`.

La modifica deve essere confermata prima che l'endpoint ritorni. Una unità di
lavoro che un middleware conferma dopo l'endpoint arriva dopo la registrazione:
quando quella conferma fallisce, una ripetizione riceve un successo mai avvenuto.
Conferma nell'handler o in un filtro dell'endpoint.

I nodi confrontano la fine di `Lease` con il proprio orologio: tienili
sincronizzati. Un orologio avanti prende in carico troppo presto una richiesta in
corso.

Per escludere una seconda esecuzione, salva l'id della richiesta con la tua modifica, sotto
un indice univoco. La seconda esecuzione trova allora la riga della prima, o non
riesce a inserirla. L'id non copre il corpo, quindi confronta ciò che conta:

```csharp
app.MapPost("/payments", async (
        PaymentInput input,
        HttpContext http,
        AppDbContext db,
        CancellationToken cancellationToken) =>
    {
        // 64 characters; null when the request has no key.
        string? id = http.Features.Get<IIdempotencyFeature>()?.Id;
        Payment? made = id is null
            ? null
            : await db.Payments.SingleOrDefaultAsync(
                payment => payment.RequestId == id,
                cancellationToken);
        if (made is null)
        {
            made = new Payment { RequestId = id, Amount = input.Amount };
            db.Payments.Add(made);
            await db.SaveChangesAsync(cancellationToken);
        }
        else if (made.Amount != input.Amount)
        {
            // The key of an older request, after its record expired.
            return Results.UnprocessableEntity();
        }
        return Results.Ok(made);
    })
    .RequireAuthorization()
    .AcceptTasselliIdempotencyKey("payments.create");
```

Quando l'operazione chiama un altro servizio, passagli `Id` come chiave di
idempotenza.

Un client che se ne va non ferma una richiesta con una chiave: l'handler
prosegue, così la ripetizione trova la risposta. `HttpContext.RequestAborted` e il
`CancellationToken` dell'handler finiscono con `Lease`, e con il timeout delle
richieste dell'endpoint. Passa il token a ciò che chiami, e imposta `Lease` sopra
la durata massima dell'operazione. Un handler che ignora il token e dura più di
`Lease` può girare insieme alla sua ripetizione.

## Con una conferma dell'azione

Un endpoint può avere entrambe, in qualunque ordine, e un solo header serve a
tutte e due. La [conferma](/tasselli-dotnet/0.41.0/en/action-confirmation) viene sempre prima, anche
nelle ripetizioni:

- una richiesta che riceve una challenge non viene registrata;
- una ripetizione con un ticket già speso risponde 409
  `Authentication.ActionAlreadyCompleted`, che dice che l'operazione è fatta;
- una ripetizione confermata di nuovo spende il suo nuovo ticket e riceve la
  risposta registrata, e l'operazione non viene eseguita di nuovo.

## Opzioni

| Opzione | Predefinito | Intervallo | Significato |
| --- | --- | --- | --- |
| `Window` | 24 ore | Da 1 minuto a 30 giorni | Per quanto tempo una ripetizione riceve la risposta registrata |
| `Lease` | 5 minuti | Da 30 secondi a 1 ora | Per quanto tempo una richiesta in corso tiene la sua chiave |
| `MaximumBodyBytes` | 1 MiB | Da 1 KiB a 16 MiB | Corpo massimo di una richiesta con una chiave; resta in memoria |
| `MaximumResponseBytes` | 64 KiB | Da 0 a 1 MiB | Corpo massimo registrato |
| `ResponseHeaders` | Nessuno | Al massimo 16 | Altri header per la ripetizione; `Set-Cookie` è rifiutato |
| `Caller` | Nessuno | | Nomina un chiamante che Tasselli non conosce |
| `Partition` | Nessuno | | Separa le richieste di uno stesso chiamante |

La risposta di un endpoint con una chiave resta in memoria finché non viene
registrata, fino a `MaximumResponseBytes`; una più grande viene poi trasmessa man
mano. Non marcare un endpoint che trasmette eventi.

Dopo `Window` la stessa chiave esegue di nuovo l'operazione. Impostalo più lungo
del tempo in cui i tuoi client riprovano.

## Tenant, pulizia e cancellazione

Con un [database per ogni tenant](/tasselli-dotnet/0.41.0/en/tenant-databases) una registrazione sta nel
database del tenant in cui gira l'endpoint, e nel database degli account quando
non ce n'è uno. Mappa la tabella in entrambi i contesti. Un handler che entra da
solo in un tenant ha la sua registrazione nel database degli account.

Una pulizia ogni ora elimina le registrazioni oltre `Window` in ogni database, fino
a 100.000 per volta in ciascuno, e prosegue subito finché ne restano. Ogni nuova
chiave aggiunge una registrazione che resta per `Window`, quindi dai a un endpoint
marcato un limite di richieste per ogni chiamante con `RequireRateLimiting`.

La [cancellazione del soggetto](/tasselli-dotnet/0.41.0/en/subject-erasure) elimina le registrazioni
della persona, anche quelle fatte mentre qualcuno la impersonava. Le
registrazioni delle API key e dei chiamanti nominati da `Caller` non hanno un
soggetto: restano fino alla fine di `Window`.

Dopo un [ripristino](/tasselli-dotnet/0.41.0/en/recovery-after-restore) le registrazioni sono vecchie
quanto i dati che hanno accanto, quindi una ripetizione viene eseguita di nuovo
proprio dove la sua modifica non c'è più. Questo non vale per una modifica in un
altro database o servizio.
