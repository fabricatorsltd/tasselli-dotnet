# Verifica e salva le password

Tasselli può salvare un hash della password per
account, verificare un login senza rivelare a un chiamante anonimo se il login
esiste, riautenticare con una password un utente che ha già effettuato
l'accesso, importare hash da una tabella utenti esistente e inviare link di
reset tramite un mailer del prodotto. Ogni parte è facoltativa: un host che non
ne registra nessuna mantiene invariato il proprio codice per le password.

L'host può mappare il login con password, il
secondo fattore, il cambio password e il reset con `MapTasselliLogin` e
`MapTasselliPasswordRoutes` (consulta le [route di identità](/tasselli-dotnet/0.40.0/en/identity-http)),
oppure mantenere i propri endpoint: chiama i servizi e passa la prova
al login di sessione esistente.

Ciascuna è facoltativa: una policy per password e MFA
che un provider del prodotto fornisce a runtime, l'applicazione di una policy
resa più severa al login successivo, gli account noti ma bloccati e un reset
emesso dallo staff e inviato per email.

## Registra i servizi per le password

Per un host intero in un solo punto, vedi
[un host completo con accesso tramite password](/tasselli-dotnet/0.40.0/en/identity-http#a-complete-host-with-password-sign-in).

Referenzia `Tasselli.Authentication`,
`Tasselli.Authentication.EntityFrameworkCore` e, per l'hasher Argon2id,
`Tasselli.Infrastructure`. Queste tabelle si aggiungono a
[quelle di autenticazione forte e delle sessioni](/tasselli-dotnet/0.40.0/en/strong-authentication#register-and-protect-the-lifecycle). Applica le configurazioni al
tuo contesto e genera la migrazione con il tuo tooling EF; Tasselli non
distribuisce migrazioni:

```csharp
modelBuilder.ApplyConfiguration(new AuthenticationPasswordConfiguration("security"));
modelBuilder.ApplyConfiguration(new ActionLimitConfiguration("security"));
// Only with password reset:
modelBuilder.ApplyConfiguration(new OneTimeIntentConfiguration("security"));
// Only with the login routes (login continuations):
modelBuilder.ApplyConfiguration(new LoginContinuationConfiguration("security"));
```

```csharp
using Tasselli.Application.Security;              // IPasswordHasher
using Tasselli.Application.Security.Passwords;    // IAuthenticationAccountResolver
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Infrastructure.Security;           // Argon2idPasswordHasher

services.AddDbContextFactory<AppDbContext>(...);
services.AddTasselliActionLimiter<AppDbContext>(options =>
    options.PartitionKey = [.. Convert.FromBase64String(limitKeyFromVault)]
);
services.AddTasselliPasswordStore<AppDbContext>();
services.AddSingleton<IPasswordHasher, Argon2idPasswordHasher>();
services.AddScoped<IAuthenticationAccountResolver, ProductAccountResolver>();
services.AddTasselliPasswords();
```

`AddTasselliIdentity` chiama `AddTasselliPasswords` al posto tuo e copia
`TasselliIdentityOptions.Password` in `PasswordCredentialOptions`; passa
`passwords: false` per escludere le password. Un'impostazione fatta in
`PasswordCredentialOptions` prima di quella chiamata andrebbe persa, quindi l'avvio
fallisce e la nomina: impostala in `TasselliIdentityOptions.Password`. Con le password, l'avvio
fallisce quando non è registrato un `IPasswordCredentialStore` o un
`IAuthenticationAttemptLimiter`. Chiamato da solo,
`AddTasselliPasswords` accetta un `Action<PasswordCredentialOptions>`
facoltativo. `AddTasselliPasswordStore` registra anche lo store delle
continuazioni di login che le route di login richiedono.

I servizi richiedono:

- `AddStrongAuthentication` con `StrongAuthenticationMethods.Primary` tra i
  metodi, perché una prova con password è un completamento Primary;
- un `IPasswordHasher` che implementi `IsSupportedHash`. All'avvio Tasselli
  calcola l'hash di un valore casuale e controlla che l'hasher accetti il
  proprio output; un hasher senza il metodo fa fallire l'avvio.
  `Argon2idPasswordHasher` lo implementa;
- `AddTasselliPasswordStore<TContext>`, che registra
  l'`IPasswordCredentialStore` sulle tabelle dell'autenticazione forte e un
  `IAuthenticationAttemptLimiter` che esegue il commit in una transazione
  propria. Richiede `IDbContextFactory<TContext>` e le opzioni di
  `AddTasselliActionLimiter`;
- per login e reset, un `IAuthenticationAccountResolver`: il prodotto associa
  un nome di login o un indirizzo email a un soggetto ammesso, oppure restituisce
  null quando è sconosciuto, disabilitato o non idoneo. Confronta i login in modo
  esatto, oppure con una sola forma canonica che calcoli e salvi; una collation
  del database che considera uguali caratteri diversi non è né l'uno né l'altra.
  Fai in modo che un mancato riscontro costi circa quanto un riscontro, per
  esempio una lettura indicizzata in entrambi i casi.

La tabella `authentication_passwords` ha una riga per account: `AccountKey`
(chiave primaria e chiave esterna con eliminazione a cascata verso
`authentication_accounts`), `Version` (token di concorrenza), `ProtectedHash`
(al massimo 2048 caratteri) e `UpdatedUtcTicks`. Il limiter usa la tabella
`action_limits` e il reset usa `one_time_intents`. Un host che ha già adottato
i limiti di azione o gli intenti monouso ha già queste tabelle.

Il modello contiene anche la colonna nullable
`authentication_accounts.PasswordChangeRequiredUtcTicks` e la tabella
`authentication_login_continuations`. Genera e applica una migrazione per esse.

## Salvataggio e hashing

Il valore salvato è la stringa PHC dell'hasher, cifrata con il protector
dell'autenticazione forte con uno scopo legato alla chiave dell'account. Una
riga copiata su un altro account non si decifra, e la lettura della sola
tabella non fornisce alcun hash da attaccare offline. Perdere il key ring fa
perdere ogni password, come già fa perdere ogni fattore.

`Argon2idPasswordHasher` calcola l'hash con Argon2id a m=19456 KiB, t=2 e p=1.
`IsSupportedHash` accetta argon2id e argon2i alla versione 19 con memoria da
4096 KiB a quattro volte il valore corrente, t e p da 1 a 4, un hash da 16 a
64 byte, un salt di almeno 8 byte e una stringa di al massimo 512 caratteri.
Rifiuta una stringa con un parametro `data=` o con caratteri non ASCII, e
`Verify` risponde `Failed` per ogni valore che rifiuta. Questi limiti
impediscono che un valore importato renda una singola verifica arbitrariamente
costosa. Un valore supportato più debole dei parametri correnti viene
verificato, e un login o una riautenticazione riusciti lo sostituiscono con un
nuovo hash tramite un compare-and-swap sulla versione della riga; una modifica
concorrente della password ha la precedenza.

Un gate a livello di processo limita i calcoli di hash concorrenti a
`MaximumConcurrentVerifications`, da 1 a 64. Il valore predefinito è il numero
di calcoli che entrano nella memoria del processo, fino al numero di processori
(consulta [memoria del container](/tasselli-dotnet/0.40.0/en/production#container-memory)). Un
chiamante attende al massimo 5 secondi; poi il login risponde `Throttled` e le
altre operazioni generano `Authentication.AttemptsExceeded` con un retry di 1
secondo.

## Esegui l'hasher sulla tua piattaforma

`Argon2idPasswordHasher` calcola Argon2 con
[libsodium](https://libsodium.org), una libreria nativa che arriva con
`Tasselli.Infrastructure`. Funziona su queste piattaforme:

| Sistema | Architetture | Richiede | Testate in CI |
| --- | --- | --- | --- |
| Linux con glibc | x64, arm64, arm | glibc 2.14 su x64, 2.17 su arm64 | x64, arm64 |
| Linux con musl, come Alpine | x64, arm64, arm | Nient'altro | x64 |
| macOS | arm64, x64 | macOS 11 | arm64 |
| Windows | x64, x86, arm64 | Microsoft Visual C++ Redistributable | x64 |

Non esiste un ripiego gestito. Su ogni altra piattaforma, o per fare a meno di
libsodium, registra il tuo hasher al posto di `Argon2idPasswordHasher`. Fallo
prima di `AddTasselliUserSessions`, che aggiunge `Argon2idPasswordHasher` quando
non trova un hasher:

```csharp
services.AddSingleton<IPasswordHasher, MyPasswordHasher>();
```

Su Windows installa il Visual C++ Redistributable, che fornisce
`VCRUNTIME140.dll`. Le macchine di sviluppo di solito lo hanno, perché
arriva con Visual Studio e con l'SDK .NET. Un server pulito o un'immagine di
container piccola potrebbero non averlo.

Il primo `Hash` o `Verify` del processo carica la libreria dalle cartelle
dell'applicazione, mai da quelle del sistema, e ne controlla la versione e le
risposte su hash noti. Con `AddTasselliPasswords` succede all'avvio, quindi una
libreria mancante, troppo vecchia o sbagliata ferma l'host con un messaggio che
dice quale di questi è il problema (consulta la
[risoluzione dei problemi](/tasselli-dotnet/0.40.0/en/troubleshooting#a-host-with-passwords-does-not-start)).
Un host che usa l'hasher senza `AddTasselliPasswords` lo scopre al primo login.
Chiamalo una volta all'avvio per scoprirlo prima:

```csharp
app.Services.GetRequiredService<IPasswordHasher>().Hash("start check");
```

Un host senza password distribuisce il file e non lo carica mai.

Un guasto della libreria non viene mai riportato come password errata. `Hash` e
`Verify` generano `OutOfMemoryException` quando libsodium non ottiene la memoria
di lavoro e `InvalidOperationException` per ogni altro guasto. La chiamata
successiva riprova, tranne dopo una libreria mancante, troppo vecchia o
sbagliata: correggi il deployment e riavvia il processo.

libsodium non blocca in RAM e non azzera la memoria di lavoro di una verifica.
Chi legge quella memoria, dallo swap, da un core dump o da un checkpoint del
container, può provare ipotesi su quella password senza pagare il costo di
memoria. Cifra o disattiva lo swap, e proteggi dump e checkpoint. La password
stessa, una `string` .NET, richiede la stessa attenzione.

I parametri e il formato degli hash sono gli stessi delle versioni precedenti di
Tasselli, che usavano una libreria gestita. Un aggiornamento non richiede
migrazioni né ricalcoli, nodi vecchi e nuovi possono girare insieme, e dopo un
rollback la versione precedente verifica ogni hash scritto da quella nuova.
Prima di aggiornare,
[controlla gli hash importati](/tasselli-dotnet/0.40.0/en/passwords#check-hashes-before-an-upgrade).

## Verifica un login

`PasswordCredentialService.VerifyLoginAsync` controlla un login e una password e
restituisce un `PasswordLoginResult`:

| Stato | Significato | Azione dell'host |
| --- | --- | --- |
| `Succeeded` | Password corretta, e la policy di login non richiede un secondo fattore | Restituisci `Proof` e `Subject.UserId` al client, che li invia a `/auth/session/{profile}/login` |
| `SecondFactorRequired` | Password corretta, e il soggetto ha un fattore | Prosegui con il tuo passaggio del secondo fattore usando `Subject`, `VerifiedAt` e `SecurityVersion`; non è stata emessa alcuna prova |
| `Blocked` | Password corretta per un account noto che non può accedere | Consulta [segnala un account bloccato](/tasselli-dotnet/0.40.0/en/passwords#report-a-blocked-account) |
| `Failed` | Login sconosciuto, nessuna password, password errata o un hash che l'hasher non supporta | Rispondi con un unico errore generico |
| `Throttled` | Un limite è pieno, oppure il gate di verifica è rimasto pieno | Rispondi 429 con `RetryAfterSeconds` |

Finché la password non è corretta, un chiamante anonimo vede solo `Failed` o
`Throttled`. Ogni tentativo ammesso esegue esattamente una verifica dell'hash,
sull'hash salvato o su un hash fittizio, esegue le stesse letture dello store e
in caso di fallimento scrive una riga di audit `Authentication.PasswordRejected`,
sia che il login esista sia che non esista. Le chiavi dei limiti non dipendono
mai dall'esistenza del login.

Le risposte sono sempre uguali; i tempi lo sono solo quando l'hash salvato ha i
parametri dell'hash fittizio, perché una verifica costa quanto i suoi parametri
di memoria, tempo e lane. Per impostazione predefinita l'hash fittizio viene
creato all'avvio con i parametri correnti dell'hasher, quindi una password
errata su un account il cui hash ha ancora altri parametri, come un hash
importato non ancora ricalcolato, richiede un tempo diverso da un login
sconosciuto. Imposta `PasswordCredentialOptions.DummyHash` (o
`TasselliIdentityOptions.Password.DummyHash`) su un hash di un valore casuale
con i parametri della maggior parte degli hash salvati:

```csharp
// A PHC string of a random value, hashed at the parameters of the imported hashes.
services.AddTasselliPasswords(options => options.DummyHash = legacyDummyHash);
```

Il valore deve superare `IsSupportedHash` dell'hasher, altrimenti l'avvio
fallisce. Deve anche costare almeno quanto gli hash salvati che sostituisce: un
hash fittizio più economico fa rispondere prima i login sconosciuti e riapre la
differenza di tempi. Gli account con altri parametri restano distinguibili dai tempi,
quindi adegua l'impostazione alla popolazione: impostala sui parametri
dell'importazione finché la maggior parte degli account ha ancora hash
importati, e rimuovila quando la maggior parte è stata ricalcolata con i
parametri correnti.

Un endpoint di login dell'host legge il client di sessione come fanno le route
di sessione, così la prova è legata al binding del client che la invierà:

```csharp
app.MapPost("/auth/password/browser", async (
    HttpContext http,
    PasswordLoginBody body,
    SessionHttpTransport transport,
    PasswordCredentialService passwords) =>
{
    SessionClient client = transport.ReadClient(http, SessionProfile.Browser);
    transport.ValidateBrowserWrite(http, client);
    PasswordLoginResult result = await passwords.VerifyLoginAsync(
        new PasswordLoginRequest(body.Login, body.Password, client)
        {
            NetworkPartition = http.GetClientIpPartition(),
        },
        http.RequestAborted);
    return result.Status switch
    {
        PasswordLoginStatus.Succeeded => Results.Ok(new
        {
            userId = result.Subject!.UserId,
            proof = result.Proof!.Token,
        }),
        PasswordLoginStatus.Throttled => Throttled(http, result.RetryAfterSeconds),
        PasswordLoginStatus.SecondFactorRequired => ContinueWithSecondFactor(result),
        _ => Results.BadRequest(),
    };
});
```

`Throttled` è l'helper dell'host che imposta `Retry-After` da
`RetryAfterSeconds` e risponde 429. Il resolver
riceve il login senza spazi iniziali e finali, con le maiuscole e minuscole
originali; Tasselli confronta i login in maiuscolo invariante per le chiavi
dei limiti. Un login vuoto, più lungo di 256 caratteri o con caratteri di
controllo segue il percorso di fallimento senza chiamare il resolver. Una
password più lunga di 1024 caratteri
(`PasswordCredentialOptions.VerifyMaximumLength`) fallisce dopo una verifica
fittizia; al login non si applica alcun filtro sui caratteri.

`Succeeded`, `SecondFactorRequired` e `Blocked` portano anche `VerifiedAt`,
`SecurityVersion` ed `Epoch`, le versioni dell'account lette prima dell'hash.

Per `SecondFactorRequired`, le route di login conservano il
risultato in una continuazione di login lato server ed eseguono da lì il secondo
fattore (consulta [le route di login](/tasselli-dotnet/0.40.0/en/identity-http#map-the-login-routes)).
Un host con route proprie può chiamare `LoginFlowService.StartAsync(result, start)`
per ottenere lo stesso comportamento. Un host che mantiene un proprio stato di
login in sospeso esegue il secondo fattore come
l'attore `(Subject, client.Binding, VerifiedAt, Primary, SecurityVersion)`
all'interno di `AuthenticationActorScope.RunAsAsync`, per esempio
`BeginVerificationAsync(method, AuthenticationPurpose.Login)` e
`CompleteVerificationAsync`; uno stato di questo tipo non può contare i
tentativi tra una sfida e l'altra, quindi consente più tentativi di codice per
password rispetto alla continuazione.

Con `AddTasselliIdentity`, `VerifyLoginAsync` genera
`Authentication.MethodUnavailable` quando `LoginMethods` non include
`Password`. Senza un `IAuthenticationAccountResolver` genera
`InvalidOperationException`.

## Segnala un account bloccato

`IAuthenticationAccountResolver.ResolveLoginAsync(login)` restituisce un
`AccountResolution`. L'implementazione predefinita chiama `FindByLoginAsync` e
riporta il soggetto come `Active`. `ResolveSubjectAsync(subject)` fa lo stesso
per un soggetto che un accesso ha appreso senza un nome di login, e la sua
implementazione predefinita risponde `Active`. Sovrascrivili entrambi per
segnalare un account noto che non può accedere:

```csharp
public async Task<AccountResolution?> ResolveLoginAsync(
    string login, CancellationToken cancellationToken) =>
    Resolve(await users.FindByLoginAsync(login, cancellationToken));

public async Task<AccountResolution?> ResolveSubjectAsync(
    AuthenticationSubject subject, CancellationToken cancellationToken) =>
    Resolve(await users.FindByIdAsync(subject.UserId, cancellationToken));

private static AccountResolution? Resolve(ProductUser? user) =>
    user is null
        ? null
        : new AccountResolution(
            new AuthenticationSubject("app", user.Id),
            user.Suspended ? AccountResolutionStatus.Blocked : AccountResolutionStatus.Active)
        {
            Reason = user.Suspended ? "suspended" : null,
            Address = user.Email,
        };
```

`Address` è facoltativo: l'indirizzo salvato che corrisponde al login, mai il
testo della richiesta. Lo usa solo un
[link di accesso](/tasselli-dotnet/0.40.0/en/identity-http#sign-in-by-email-link), come destinatario;
ogni altro accesso lo ignora. L'implementazione predefinita di
`ResolveLoginAsync` non ne dà.

Sovrascrivili entrambi o nessuno. Un resolver registrato per tipo
o per istanza che ne sovrascrive solo uno fa fallire l'avvio con una
`OptionsValidationException` (da `AddTasselliPasswords` e
`AddTasselliIdentityPolicy`): `The registered IAuthenticationAccountResolver
overrides only one of IAuthenticationAccountResolver.ResolveLoginAsync and
IAuthenticationAccountResolver.ResolveSubjectAsync. Override both, so a
blocked account is blocked for every sign-in method, or neither.` Un resolver
registrato tramite factory nasconde il suo tipo finché non viene costruito,
quindi genera ancora `InvalidOperationException` alla prima risoluzione di
Tasselli, con il nome del tipo al posto di `The registered
IAuthenticationAccountResolver`. Con una sola sovrascrittura un account
bloccato sarebbe bloccato per alcuni metodi di accesso e attivo per gli altri.

`ResolveSubjectAsync` deve rispondere per il soggetto che gli è stato chiesto.
Una risposta che nomina un altro soggetto è un errore dell'host: Tasselli
genera `InvalidOperationException` (500) e non tratta mai l'accesso come
attivo. Una risposta null lascia comunque l'accesso alla sorgente del principal
di sessione. Un link via email il cui login ora non risolve ad alcun account, o
risolve a un account diverso, risponde `Authentication.InvalidProof`: il link è
consumato e nessuna sessione parte. Un link di reset segue la stessa regola con
`FindByLoginAsync`, dopo il controllo del blocco. Quindi il resolver deve trovare il
login anche nella richiesta che usa il link: se cerca solo nel tenant della richiesta,
per esempio, quella richiesta deve indicare lo stesso tenant.

`Reason` è un codice del prodotto di 1-64 caratteri tra `A-Z a-z 0-9 . _ -`. Un
soggetto bloccato esegue le stesse letture e la stessa singola verifica
dell'hash di qualsiasi altro. Una password errata risponde `Failed` e scrive la
solita riga di rifiuto. Solo una password corretta risponde `Blocked`, con
`BlockedReason` e `HasSecondFactor`: nessuna prova, nessun ricalcolo, i
tentativi sul login e sull'account restituiti e una riga di audit
`Authentication.LoginBlocked`. Quando `HasSecondFactor` è true, non rivelare mai
il blocco finché ogni fattore non è riuscito; le route di login lo fanno.

Le route di login rispondono 403 `Authentication.AccountBlocked` con `reason`:
subito dopo la password per un soggetto senza fattore, e dopo il secondo fattore
per uno che ne ha. Il passaggio del fattore risponde esattamente come per un
soggetto attivo, anche quando la tua `IAuthenticationFactsSource` nega i soggetti bloccati.

Questo rende un account bloccato un oracolo per chiunque conosca la sua password
corretta, cioè il titolare dell'account o chi ha già la password. L'oracolo è
raggiungibile solo con la password giusta e i limiti di tentativi continuano ad
applicarsi. Una richiesta di reset della password usa `FindByLoginAsync`, quindi
un account bloccato lì viene risolto a null e la richiesta termina in silenzio. Le richieste di link
via email, gli accessi con passkey e il riscatto dei link usano
`ResolveLoginAsync` o `ResolveSubjectAsync`: un account bloccato riceve il
link come uno attivo e scopre di essere bloccato solo dopo che il link o la
passkey e l'eventuale secondo fattore sono riusciti. Quando blocchi un account,
chiama anche `OneTimeIntentService.RevokeForSubjectAsync(subject)`, così i link inviati prima del blocco non tornano a funzionare dopo uno
sblocco. Questo vale
anche per un link emesso quando l'account era attivo e riscattato dopo il
blocco: il riscatto consuma il link, quindi uno sblocco successivo non lo
riattiva.

Il completamento di un reset interroga `ResolveSubjectAsync` per
l'account del link dopo averlo consumato, quindi un link emesso prima del
blocco, dall'utente o dallo staff, non imposta più una password. Una risposta
bloccata restituisce `PasswordResetStatus.Blocked` e scrive la riga
`Authentication.LoginBlocked`; la route di reset la risponde con lo stesso 400
`Authentication.InvalidProof` di ogni altro fallimento del link, perché il link
prova la casella di posta ma nessun secondo fattore. Il link resta consumato:
dopo uno sblocco l'utente ne chiede uno nuovo.

Gli accessi con passkey e link via email e i completamenti di reset scrivono la loro riga
`Authentication.LoginBlocked` tramite `IStrongAuthenticationStore.RecordLoginBlockedAsync`.
Lo store EF la scrive su SQLite, PostgreSQL e SQL Server, e non serve alcun
`IPasswordCredentialStore`. Uno `IStrongAuthenticationStore` di terze parti non
scrive alcuna riga finché non implementa quel membro predefinito. Uno
`IPasswordCredentialStore` di terze parti scrive la riga di un login con
password solo quando implementa il proprio membro predefinito
`RecordLoginBlockedAsync`.

Vale un limite con un `IStrongAuthenticationAuthority` personalizzato la cui
policy Login differisce da quella di Tasselli: chi possiede solo il fattore
primario può distinguere un account bloccato da uno attivo prima del secondo
fattore. Con l'authority predefinita di Tasselli ricevono la stessa offerta.

## Limiti e IP del client

Ogni chiave viene acquisita tutta o nessuna, quindi i tentativi concorrenti
ammettono esattamente il limite. Le due chiavi dell'account vengono prese subito
dopo la risposta del resolver, le altre prima di qualsiasi lavoro che dipenda
dall'account. Le chiavi della coppia, della rete, della riautenticazione e del
reset contano anche i successi. Un login la cui password viene verificata
restituisce i suoi tentativi di `password.login.name` e
`password.login.account`, quindi solo le verifiche fallite consumano quei
budget; un successo non azzera nient'altro:

| Chiave | Partizione | Predefinito | Opzione |
| --- | --- | --- | --- |
| `password.login.pair` | login più rete | 10 ogni 15 minuti | `LoginPairLimit` |
| `password.login.name` | login, da qualsiasi rete | 100 all'ora e 500 al giorno | `LoginNameLimits` |
| `password.login.account` | l'account a cui risolve il login | 100 all'ora e 500 al giorno | `LoginNameLimits` |
| `password.network` | rete | 300 ogni 15 minuti | `NetworkLimit` |
| `password.reauth` | soggetto della sessione | 10 al minuto e 200 al giorno | `ReauthSubjectLimits` |
| `password.reset.pair` | login più rete | 3 all'ora | `ResetPairLimit` |
| `password.reset.login` | login, da qualsiasi rete | 10 all'ora e 30 al giorno | `ResetLoginLimits` |
| `password.reset.account` | l'account a cui risolve il login | 10 all'ora e 30 al giorno | `ResetAccountLimits` |
| `password.reset.network` | rete | 20 all'ora | `ResetNetworkLimit` |

Un login rifiutato perché ogni verifica è occupata non ha controllato alcuna
password, quindi restituisce i suoi tentativi sul nome, sulla coppia e
sull'account. Quello della rete resta consumato.

La chiave della coppia impedisce a un indirizzo di indovinare un login senza
permettere a una terza parte con un altro indirizzo di bloccare la vittima. La
chiave del nome è il tetto per i tentativi online, con un costo residuo: una
terza parte che spende 500 fallimenti su un login in un giorno, cosa che un
solo indirizzo può fare entro il limite della coppia in circa 13 ore, blocca il
login con password per quel login, password corretta compresa, fino a un
giorno. I login corretti non lo consumano mai, quindi gli accessi del
titolare non avvicinano quel giorno. Una password verificata restituisce i
tentativi sul nome e sull'account qualunque sia l'esito, `SecondFactorRequired`
compreso. La restituzione è best effort: se fallisce, i tentativi restano
contati, il login mantiene il suo esito e
`tasselli.password_login.release_failures` sul meter `Tasselli.Authentication`
lo conta. Anche la riautenticazione usa `password.network`. Le partizioni sono salvate solo all'interno del digest HMAC
del limiter; consulta [limiti di azione](/tasselli-dotnet/0.40.0/en/action-limits).

La chiave dell'account conta insieme ogni login che il resolver associa a un
account, per esempio un nome utente, un indirizzo email e ogni variante di
scrittura che accetta, con i valori di `LoginNameLimits`. Quando è piena, la
password viene comunque verificata ma il login risponde `Failed`, come per una
password errata, mai `Throttled`: un tempo di attesa che solo un account può dare
rivelerebbe che il login ne ha uno. Un login che non risolve ad alcun account usa
una chiave propria, così le chiamate al limiter sono le stesse. Fino alla fine
della finestra anche la password corretta del titolare riceve la risposta di una
password errata, e un reset della password non svuota la chiave; gli altri metodi
di accesso continuano a funzionare.
`tasselli.password_login.account_limited` conta questi login.

Passa la rete del client come `NetworkPartition`, di solito
`HttpContext.GetClientIpPartition()`. Un valore null o `"anonymous"`, che
`GetClientIpPartition` restituisce in assenza di un indirizzo remoto, salta le
chiavi legate alla rete invece di condividere un unico bucket globale. Dietro
un proxy o un BFF, esegui prima `UseBffClientIp` o il middleware degli
header inoltrati, così le chiavi di rete si applicano; consulta
[protezione delle richieste](/tasselli-dotnet/0.40.0/en/request-security).

## Riautentica con una password

`ReauthenticateAsync(password, networkPartition)` controlla la password del
soggetto della sessione corrente e restituisce una prova `StepUp` Primary, che
il client invia con una richiesta sensibile o a `/elevate`. `POST
/auth/identity/reauthentication/password` la incapsula; consulta
[le route di identità](/tasselli-dotnet/0.40.0/en/identity-http).

| Codice | Stato della route | Quando |
| --- | --- | --- |
| `Authentication.InvalidInput` | 400 | Password vuota o più lunga di 1024 caratteri |
| `Authentication.MethodUnavailable` | 403 | Una sessione di recupero, la riautenticazione con password disabilitata, oppure una policy di verifica rafforzata che richiede più di Primary |
| `Authentication.PrimaryRequired` | 401 | La sessione è sotto Primary |
| `Authentication.AttemptsExceeded` | 429 | Un limite è pieno, con `RetryAfterSeconds` |
| `Authentication.InvalidCredentials` | 400 | Nessuna password, password errata o hash non supportato, tutti allo stesso modo |
| `Authentication.StepUpRequired` | 401 | La versione delle credenziali o della sessione è cambiata durante la richiesta |

Chiamato al di fuori delle route di identità, il servizio genera
`StrongAuthenticationException`. Dietro `UseTasselliExceptionHandler` solo
`InvalidCredentials`, `AttemptsExceeded` (con `Retry-After`) e
`StepUpRequired` corrispondono al proprio stato; gli altri codici rispondono
500 a meno che l'host non li mappi.

La riautenticazione con password porta una sessione solo a Primary, quindi
viene offerta solo finché la policy di verifica rafforzata non richiede di più:
quando un soggetto ha TOTP o una passkey, esegui la verifica rafforzata con quel
fattore. Senza `AddTasselliIdentity`, il controllo è la policy `StepUp`
dell'authority dell'host: deve richiedere Primary ed elencare `Primary` tra i
propri metodi.

## Imposta la policy delle password

Ogni decisione sulle password (impostazione,
cambio, completamento del reset, nuovo controllo al login, route della policy e
`/state`) chiede a un solo provider, `IIdentityPolicyProvider`, la policy del
soggetto coinvolto, una volta per soggetto e per scope di richiesta. Il provider
predefinito, `OptionsIdentityPolicyProvider`, legge `IOptionsMonitor`, quindi le
opzioni associate alla configurazione si applicano dopo un ricaricamento senza
riavvio; le opzioni impostate nel codice con `Configure` restano fisse. Un
provider registrato prima di `AddTasselliPasswords` o di
`AddTasselliIdentityPolicy` sostituisce interamente le opzioni: le opzioni
`Mfa` e quelle sulla lunghezza delle password sono lette solo dal provider
predefinito e non viene eseguita alcuna fusione.

| Membro della policy | Opzione predefinita | Intervallo |
| --- | --- | --- |
| `MinimumLength` | `MinimumLength` 12, oppure `MinimumLengthWithSecondFactor` 8 per un soggetto con un secondo fattore consentito | da 8 a 64 |
| `MaximumLength` | `MaximumLength` 128 | da `MinimumLength` a 256 |
| `MinimumCharacterClasses` | 0 | da 0 a 4 |
| `Enforcement` | `OnChange` | `OnChange`, `RequireChangeAtLogin` |
| `ChangeSessionLifetime` | 1 ora | da 1 minuto a 1 giorno |

Un soggetto con un TOTP o una passkey consentita può usare 8 caratteri; tutti gli
altri ne richiedono 12, quindi gli account con sola password non vedono alcun
cambiamento. Un soggetto per cui l'MFA è obbligatoria ma che non ha ancora un
fattore accede con la sola password, quindi per lui vale 12.
`MinimumLengthWithSecondFactor` è verificata solo rispetto all'intervallo da 8 a
64 e il valore effettivo è al massimo `MinimumLength`. Impostala a
`MinimumLength` per applicare un solo minimo a ogni account. La lunghezza conta i
valori scalari Unicode, non le unità UTF-16, e non viene applicata alcuna
normalizzazione: gli hash esistenti sono stati creati dall'input così come
digitato e normalizzare ora ne farebbe fallire alcuni. Un host che vuole la
normalizzazione NFC la esegue nel proprio livello dei moduli; è una deviazione
nota da un SHOULD del NIST.

Il provider risponde per soggetto tramite `IdentityPolicyContext`: l'id
dell'applicazione, il soggetto (null per la route anonima della policy e per il
modulo di reset), i ruoli del prodotto, i secondi fattori registrati, l'attore
dello staff all'interno di una sessione di impersonificazione e l'id del tenant
per i controlli sul tenant. Questo esempio è la regola NIST SP 800-63B-4, 15
caratteri senza un secondo fattore e 8 con uno:

```csharp
public sealed class NistIdentityPolicy : IIdentityPolicyProvider
{
    public ValueTask<PasswordPolicy> GetPasswordPolicyAsync(
        IdentityPolicyContext context, CancellationToken cancellationToken)
    {
        bool hasFactor = context.EnrolledFactors != StrongAuthenticationMethods.None;
        return ValueTask.FromResult(new PasswordPolicy(hasFactor ? 8 : 15, 128));
    }

    public ValueTask<MfaPolicy> GetMfaPolicyAsync(
        IdentityPolicyContext context, CancellationToken cancellationToken) =>
        ValueTask.FromResult(new MfaPolicy
        {
            Required = context.Roles.Contains("administrator"),
        });
}

services.AddScoped<IIdentityPolicyProvider, NistIdentityPolicy>();
services.AddTasselliPasswords();
```

Mantieni il provider leggero: viene eseguito a ogni controllo e nulla viene
messo in cache tra una richiesta e l'altra, quindi usa una cache al suo interno.
`/state` chiama `GetMfaPolicyAsync` una volta per ogni tenant, fino a 100, oltre
che per il soggetto; la cache per scope la riduce a una chiamata per tenant,
quindi un provider che legge uno store a ogni chiamata paga fino a 101 letture
per `/state`. Un risultato non valido genera `InvalidOperationException` e ogni
route risponde 500: è un bug dell'host e non si ricade mai sulle opzioni. Una
scrittura fallisce in modo chiuso quando il provider o un controllo del
candidato genera un'eccezione. Il nuovo controllo al login fallisce in modo
aperto (vedi sotto). La valutazione della policy MFA nel percorso di sessione
fallisce in modo chiuso, quindi un provider che può fallire
dovrebbe restituire l'ultimo valore valido in cache.

Dopo i controlli dichiarativi, ogni `IPasswordCandidateCheck` registrato viene
eseguito nell'ordine di registrazione e il primo `false` rifiuta la password:

```csharp
public sealed class ProductPasswordCheck(CommonPasswords common) : IPasswordCandidateCheck
{
    public ValueTask<bool> IsAcceptableAsync(
        string candidate, IdentityPolicyContext context, CancellationToken cancellationToken) =>
        ValueTask.FromResult(
            !common.Contains(candidate)
            && !candidate.Contains("app", StringComparison.OrdinalIgnoreCase));
}

services.AddScoped<IPasswordCandidateCheck, ProductPasswordCheck>();
```

L'ordine è: conteggio, `TooShort`, `TooLong`, `TooFewCharacterClasses`, poi i
controlli (`Rejected`). Un controllo non deve registrare né salvare il
candidato. Tasselli non include alcuna blocklist, perché un corpus
richiederebbe una dipendenza o un file di dati da mantenere aggiornato. Il NIST
chiede ai verificatori di confrontare una nuova password con valori comuni,
prevedibili e compromessi, inclusi il nome del servizio e il login, quindi
registra un controllo che rifiuti almeno quelli e un elenco di password comuni.
Il NIST dice anche che i verificatori non devono imporre regole di
composizione. `MinimumCharacterClasses` esiste perché i prodotti la richiedono;
alzarla oltre il valore predefinito 0 contraddice quell'indicazione.

`GET /auth/identity/password-policy` (anonima, da `MapTasselliPasswordRoutes`)
restituisce `minimumLength`, `maximumLength` e `minimumCharacterClasses` per
nessun soggetto, quindi con i valori predefiniti riporta 12.
Restituisce anche `minimumLengthWithSecondFactor`: il minimo che la policy dà a
un soggetto con ogni secondo fattore registrato, cioè
`MinimumLengthWithSecondFactor` limitato a `MinimumLength` con le opzioni (8 per
impostazione predefinita), oppure la risposta del tuo `IIdentityPolicyProvider`
per un contesto anonimo con `EnrolledFactors` impostato a TOTP e passkey. Un
modulo di registrazione mostra `minimumLength`; un modulo che sa che l'utente ha
un fattore può mostrare quello più basso. Un modulo con
accesso effettuato legge la policy del soggetto da `/state`
(`password.policy`). Una password rifiutata risponde 422
`Authentication.PasswordPolicy` come `FieldValidationError` sulle route di
Tasselli: `field` è `newPassword`, `description` indica il motivo (troppo
corta, troppo lunga, troppe poche classi di caratteri, oppure "not allowed" per
il rifiuto di un controllo del candidato, senza dire quale elenco ha
corrisposto) e `max` è impostato per troppo lunga.
`StrongAuthenticationException.ClientError` e `UseTasselliExceptionHandler`
mantengono il corpo `Error.Validation`.

## Rendi più severa la policy senza escludere nessuno

Con `Enforcement = OnChange`, il valore
predefinito, la policy si applica solo alle nuove password.
Con `PasswordPolicyEnforcement.RequireChangeAtLogin`, ogni login con password
corretta ricontrolla la password rispetto alla policy del soggetto, l'unico
momento in cui il testo in chiaro di una credenziale esistente è disponibile, e
registra il risultato sull'account:

- Il marcatore viene scritto dopo che la password è stata verificata e il
  ricalcolo è stato eseguito, con un aggiornamento condizionato alla versione
  delle credenziali dell'account letta prima dell'hash. Un'impostazione, un
  reset o un'importazione che modifica l'hash in concorrenza incrementa quella
  versione, vince e cancella il marcatore nella propria transazione. Una password
  errata non lo tocca mai.
- Finché il marcatore è impostato e la policy dice ancora `RequireChangeAtLogin`,
  le sessioni del soggetto sono limitate con `PasswordChangeRequired` per al
  massimo `ChangeSessionLifetime`. Le nuove sessioni salvano la restrizione e le
  sessioni esistenti la ricevono alla richiesta successiva, quindi una password
  debole trovata sul dispositivo B limita anche il dispositivo A. Precedenza:
  restrizione del prodotto, `SetupRequired`, poi `PasswordChangeRequired`.
- L'MFA viene eseguita prima che la sessione esista, quindi la sessione con
  restrizioni porta il livello di garanzia pieno. Una sessione con restrizioni
  raggiunge solo le route di riparazione delle credenziali: `/state`,
  `/password`, `/reauthentication/password`, le route di elenco e registrazione
  dei fattori e i codici di recupero, oltre a logout e `/auth/session/me`. Un
  endpoint del prodotto risponde 403 `Authentication.SessionRestricted`; il
  client mostra il modulo di cambio password quando `session.restriction.kind` è
  `passwordChangeRequired`.
- Il nuovo controllo fallisce in modo aperto: un'eccezione del provider o di un
  controllo del candidato lascia il marcatore com'era e il login si completa,
  contata su `tasselli.password_login.recheck_failures`. Uno store senza
  `MarkComplianceAsync` viene contato su
  `tasselli.password_login.compliance_unsupported` e accede senza
  restrizioni.
- Non viene salvata alcuna impronta della policy. Un marcatore scritto con una
  policy più severa resta finché il login successivo non lo ricalcola o una
  scrittura della password non lo cancella. Tornando a `OnChange`, la
  restrizione dinamica cessa alla richiesta successiva, ma una sessione creata
  con restrizioni mantiene la restrizione salvata finché `/password` non la
  rimuove o `ChangeSessionLifetime` non la termina.
- Nel percorso di sessione la policy delle password viene risolta solo per un
  soggetto marcato, quindi un soggetto conforme non costa nulla in più, e un
  provider che genera un'eccezione lì fallisce in modo chiuso: le richieste di
  quel soggetto rispondono 500. Mantieni in cache l'ultimo valore valido.
- Un host con un proprio `ISessionPrincipalSource` ottiene la restrizione solo
  delegando a `TasselliSessionPrincipalSource` o leggendo da sé
  `AuthenticationFactorSummary.PasswordChangeRequired`.

`POST /auth/identity/password` (mappata da `MapTasselliPasswordRoutes`)
cambia la password del soggetto della sessione. Ammette le sessioni
`SetupRequired`, `EnrollmentOnly` e `PasswordChangeRequired` e accetta
`{ "currentPassword": "...", "newPassword": "..." }`. La password corrente è
richiesta anche in una sessione con restrizioni appena creata, così una sessione
con restrizioni rubata non può sostituire la password. Usa i limiti della
riautenticazione (`password.reauth` e `password.network`) con una sola verifica
dell'hash, su un hash fittizio quando il soggetto non ha una password:

| Esito | Stato | Corpo |
| --- | --- | --- |
| Cambiata | 200 | `{ "restrictionLifted": true, "otherSessionsRevoked": true }` |
| Password corrente errata o assente | 400 | `Authentication.InvalidCredentials` |
| Nuova password rifiutata | 422 | `Authentication.PasswordPolicy` (`FieldValidationError`, `field` `newPassword`) |
| Limite pieno | 429 con `Retry-After` | `Authentication.AttemptsExceeded` |
| Password cambiata nel frattempo | 409 | `Authentication.Conflict` |
| Sessione di impersonificazione | 409 | `Impersonation.ActorRefused` |

`PasswordCredentialService.ChangePasswordAsync(currentPassword, newPassword,
networkPartition, currentSessionId, revokeOtherSessions = true)` è il servizio
che sta dietro la route e restituisce se altre sessioni sono state revocate. In
una sola transazione scrive la password, incrementa le versioni dell'account,
cancella il marcatore, revoca ogni altra sessione del soggetto tranne
`currentSessionId` e scrive `Authentication.PasswordChanged`. Poi rimuove la
restrizione `SetupRequired` o `PasswordChangeRequired` salvata sulla sessione
corrente quando la sorgente dei principal ora non ne restituisce nessuna. Uno
store che non dichiara `SupportsRevokeOthers` scrive con `Preserve` e la route
risponde `otherSessionsRevoked: false`; lo store EF lo dichiara. Il servizio non
usa `RevokeOtherSessionsAsync`, che richiede una sessione senza restrizioni.

Attivare `RequireChangeAtLogin` limita ogni utente la cui password non
supera la policy al login successivo, hash importati inclusi, quindi annunciala
prima.

## Imposta una password

`SetPasswordAsync(subject, newPassword, actorKey, sessionEffect)` è una
scrittura attendibile lato server per il flusso di cambio password o di
amministrazione dell'host. La password deve rispettare la
[policy delle password](/tasselli-dotnet/0.40.0/en/passwords#set-the-password-policy) del soggetto,
altrimenti genera `Authentication.PasswordPolicy` (422), e l'eccezione è una
`PasswordPolicyException` che porta il motivo. Incrementa la versione
delle credenziali, elimina le prove in sospeso e, con
`FactorChangeSessionEffect.RevokeAll` (il valore predefinito), termina ogni
sessione del soggetto. `actorKey` è una chiave opaca dell'operatore o del
servizio, mai un indirizzo email o un nome. La policy si applica
all'impostazione, al cambio e al reset e, con `RequireChangeAtLogin`, come nuovo
controllo al login con password (consulta
[rendi più severa la policy](/tasselli-dotnet/0.40.0/en/passwords#tighten-the-policy-without-locking-anyone-out));
la riautenticazione non la applica mai. `SetPasswordAsync` rifiuta
`FactorChangeSessionEffect.RevokeOthers`. `HasPasswordAsync` indica se un
soggetto ha una password salvata.

## Importa hash esistenti

`IPasswordCredentialImporter.ImportAsync(subject, storedHash, actorKey, mode)`
salva un hash esistente così com'è; il testo in chiaro non viene mai accettato.
Gli hash che l'hasher registrato accetta in `IsSupportedHash`, come le stringhe
PHC Argon2id di una precedente tabella utenti, vengono importati senza ricalcolo
e vengono ricalcolati al successivo login riuscito quando sono più deboli dei
parametri correnti.

| Modalità e stato salvato | Risultato | Versioni dell'account |
| --- | --- | --- |
| `IfAbsent`, nessuna password | `Imported` | Invariate, quindi sessioni, prove e link di reset restano validi |
| Stesso hash già salvato | `Unchanged` | Invariate |
| `IfAbsent`, un altro hash salvato | `Skipped` | Invariate |
| `Replace`, un altro hash salvato | `Imported` | Come per un'impostazione, con `replaceEffect` (`RevokeAll` per impostazione predefinita) |
| Hash che l'hasher non accetta | `UnsupportedHash` | Nessuna scrittura |

Ogni soggetto è una transazione, quindi un backfill può essere rieseguito. Un
backfill che non riporta né `Skipped` né `UnsupportedHash` ha trasferito ogni
password.

Gli hash importati mantengono i propri parametri fino al successivo login
riuscito, quindi durante la finestra di importazione imposta `DummyHash` su un
hash con i parametri importati, come descritto sopra in "Verifica un login".
Un host la cui tabella utenti contiene hash con parametri precedenti lo imposta
su un hash con quei parametri finché la maggior parte degli account non ha
effettuato di nuovo l'accesso. Il valore predefinito del
[gate di verifica](/tasselli-dotnet/0.40.0/en/production#container-memory) conta allora anche la
memoria di quell'hash.

### Controlla gli hash prima di un aggiornamento

Le versioni precedenti di Tasselli accettavano alcuni valori che ora l'hasher
rifiuta:

- `IsSupportedHash` accettava una stringa con un parametro `data=`, o con alcuni
  caratteri non ASCII.
- `Verify`, quando il tuo codice lo chiamava direttamente, calcolava anche hash
  fuori dai limiti, come m=1024, m=80000 o t=5.

Un account con un hash di questo tipo non può più accedere con la password, e la
risposta sembra quella di una password errata. Se conservi gli hash in una tua
tabella, esegui su di essi `IsSupportedHash` della nuova versione prima di
aggiornare, per esempio in un piccolo programma console: non carica libsodium.
Reimposta le password che rifiuta, o verificale con altro codice.

Le righe salvate da Tasselli sono cifrate, quindi non puoi cercarle. Le riguarda
solo il primo cambiamento, perché i servizi di Tasselli interrogano sempre
`IsSupportedHash` prima di `Verify`. Dopo l'aggiornamento osserva il contatore
descritto in
[audit e telemetria](/tasselli-dotnet/0.40.0/en/passwords#audit-and-telemetry).

## Reimposta una password

`PasswordResetService` emette e riscatta link di reset tramite i
[link monouso per email](/tasselli-dotnet/0.40.0/en/one-time-intents) con lo scopo
`foundation.password-reset`. `MapTasselliPasswordRoutes` mappa `POST
/auth/identity/password-reset/{browser|native}/request` e `/complete` quando il
reset è abilitato (consulta [le route di identità](/tasselli-dotnet/0.40.0/en/identity-http#map-the-password-routes)),
e un host può comunque mappare le proprie. Abilitalo con
`PasswordCredentialOptions.ResetEnabled` (o `TasselliIdentityOptions.Password.ResetEnabled`)
e registra `AddTasselliOneTimeIntents`, `AddTasselliOneTimeIntentStore<TContext>`,
`AddInteractiveSessions` e un `IPasswordResetMailer`. L'avvio fallisce quando ne
manca uno; risolvere il servizio mentre il reset è disabilitato genera
un'eccezione.

`RequestAsync(login, networkPartition)` risponde allo stesso modo, e impiega
almeno `ResetMinimumDuration` (400 ms per impostazione predefinita, fino a
2 secondi), sia che il login esista sia che non esista. Termina a quel minimo
e non su un tick di timer, a meno che il lavoro della richiesta duri di più.
Viene segnalato solo il
limite di rete, come `Authentication.AttemptsExceeded` con `RetryAfterSeconds`;
un limite della coppia o del login pieno, un login sconosciuto e un errore di
recapito terminano in silenzio. Poiché `password.reset.login` conta da qualsiasi
rete, una terza parte che invia 30 richieste per un login in un giorno lo
riempie e sopprime le email di reset di quell'account fino a un giorno, in
silenzio per entrambi.

Per impostazione predefinita un reset dà una password anche a un account che non
ne ha, per esempio uno che accede solo tramite il provider di un'azienda. Imposta
`PasswordCredentialOptions.ResetRequiresPassword` (o
`TasselliIdentityOptions.Password.ResetRequiresPassword`) per non inviare alcun link a
questi account: la richiesta termina in silenzio, e i link emessi dallo staff
funzionano ancora. Lasciala spenta se i nuovi utenti impostano la prima password
con un reset. Consulta
[i link di reset della password](/tasselli-dotnet/0.40.0/en/one-time-intents#password-reset-links).

`ResetAccountLimits` (e `TasselliEmailLinkOptions.AccountLimits`
per i link di login via email) limita anche le email per l'account a cui
risolve un login, quindi un nome utente, un indirizzo email e ogni variante di
login che il tuo resolver accetta condividono un solo budget. È attivo per
impostazione predefinita a 10 all'ora e 30 al giorno, i valori dei limiti per
login, quindi un account con un solo login non vede cambiamenti, e un account
con più login riceve al massimo quella quantità di email in tutto. Si applica
in aggiunta ai limiti per login, dopo che il resolver ha trovato l'account, e
una chiave piena termina la richiesta in silenzio come un login sconosciuto:
nessun link e nessuna email, e `tasselli.password_reset.account_limited` (o
`tasselli.email_link.account_limited`) la conta. Un account decoy consuma la
chiave come uno reale. La chiave costa una scrittura in più del limitatore sul
percorso del login noto, dentro il riempimento di `ResetMinimumDuration`; con
il riempimento a zero la scrittura in più si vede nei tempi, come già l'intento
e l'email. Una [cancellazione dell'interessato](/tasselli-dotnet/0.40.0/en/subject-erasure)
elimina le righe della chiave dell'account per le finestre configurate in quel
momento.

Cambialo con altri valori, o disattivalo con un array vuoto:

```csharp
options.ResetAccountLimits =
    [new(TimeSpan.FromHours(1), 10), new(TimeSpan.FromDays(1), 30)];
options.ResetAccountLimits = []; // no account limit
```

Evita un budget orario piccolo come 3: il limite della coppia ammette 3
richieste all'ora da una rete, quindi una sola rete che conosce un login
terrebbe piena una chiave dell'account da 3 all'ora.

Il limite ha un compromesso sul recupero. Un attacco mirato e prolungato che
tiene piena la chiave dell'account rallenta anche il vero titolare fino alla
fine della finestra: la sua richiesta risponde come tutte le altre e non invia
nulla. Per il reset, le email che l'attacco provoca sono link funzionanti nella
casella del titolare, perché un link di reset non è legato a chi lo richiede,
quindi il titolare resta bloccato solo negli intervalli tra un link e l'altro;
con la chiave giornaliera piena quell'intervallo può durare quasi un giorno. I
link di login via email sono legati al client che li richiede, quindi le email
provocate da un attaccante non servono al titolare, che accede in un altro modo
per la durata della finestra. Un reset emesso dallo staff (`IssueForSubjectAsync`)
non ha limiti e resta la via d'uscita. Lo stesso vale per il limite
per login di un account con un solo login.

Per un login noto emette un link che dura
`ResetLifetime` (30 minuti per impostazione predefinita, da 5 minuti a 24 ore)
e chiama il mailer.

```csharp
public sealed class ResetMailer(IMailOutbox outbox, ProductUsers users)
    : IPasswordResetMailer
{
    public async Task SendAsync(PasswordResetLink link, CancellationToken cancellationToken)
    {
        // Look up the address stored for link.Subject and build the URL; enqueue only, never send inline.
    }
}
```

Il mailer viene eseguito all'interno della finestra di durata minima, quindi
deve solo accodare, per esempio con la
[outbox della posta](/tasselli-dotnet/0.40.0/en/background-work#persist-before-delivery). Il prodotto
invia all'indirizzo che conserva per `link.Subject` e costruisce l'URL del link.
Non registrare mai il token nei log.

### Indica alla mail chi l'ha chiesta e passa dati di prodotto

`PasswordResetLink.Issuer` indica chi ha chiesto
il link: `PasswordResetIssuer.SelfService` per `RequestAsync`, oppure un
emittente di tipo `PasswordResetIssuerKind.Staff` il cui `ActorKey` è la chiave
dell'attore passata a `IssueForSubjectAsync`, così un unico mailer può scrivere
le due email in modo diverso. `PasswordResetLink.Context` porta dati di
prodotto per la mail, come un brand o una lingua, quando il chiamante li passa
agli overload `RequestAsync(login, networkPartition, context)` e
`IssueForSubjectAsync(subject, actorKey, revokeSessions, context)`; altrimenti
è null.

```csharp
await resets.RequestAsync(
    login,
    networkPartition,
    new Dictionary<string, string> { ["brand"] = "acme", ["locale"] = "it-IT" },
    cancellationToken);
```

Il contesto arriva al mailer e da nessun'altra parte: non viene mai salvato,
mai inserito nel link o nel token, mai scritto in una riga di audit o in un
evento di sicurezza, e mai registrato nei log. Il mailer riceve una copia in
sola lettura, quindi le modifiche successive al dizionario del chiamante non lo
raggiungono. Contiene al massimo 16 voci
(`PasswordResetLink.MaximumContextEntries`), ogni chiave da 1 a 64 caratteri
(`MaximumContextKeyLength`) e ogni valore da 0 a 256 caratteri, mai null
(`MaximumContextValueLength`). Un contesto oltre questi limiti genera
`ArgumentException` prima di ogni altra operazione: in una richiesta prima che
il login venga cercato, che esista o no, e in un reset dallo staff prima che
termini qualsiasi sessione. La route di richiesta del reset non passa alcun
contesto.

`CompleteAsync(token, newPassword)` restituisce un `PasswordResetStatus`:
`PolicyRejected` prima che il link venga consumato quando la policy delle
password del soggetto fallisce, `Invalid`, `Expired` o `AlreadyUsed` per il
link, `CredentialChanged` quando la password o un fattore sono cambiati dopo
l'emissione del link, `Blocked` quando il resolver segnala
l'account come bloccato (vedi
[segnala un account bloccato](/tasselli-dotnet/0.40.0/en/passwords#report-a-blocked-account)), e
`Completed`. La policy viene risolta solo dopo che il
token ha corrisposto, per il soggetto a cui appartiene il link, quindi un link
che non corrisponde risponde `Invalid`
anche con una password corta; questo impedisce di
sondare la policy con token inventati. Un fallimento della policy lascia il link
utilizzabile. Per un link richiesto dalla persona, `FindByLoginAsync` deve ancora
risolvere allo stesso soggetto il login digitato allora, e il soggetto deve ancora
essere risolto tramite `ISessionPrincipalSource`; altrimenti il risultato è `Invalid`
e il link è consumato. Un link emesso dallo staff non ha un login da controllare. La nuova
password viene scritta come un Reset legato alla versione delle credenziali del
link, con `ResetSessionEffect` (`RevokeAll` per impostazione predefinita), e
cancella il marcatore di `RequireChangeAtLogin`. Le route di reset non fanno
accedere l'utente e rispondono 400 `Authentication.InvalidProof` per ogni
fallimento del link, quindi la logica del client è "richiedi un nuovo link".
Esiste un'altra risposta: un
[partecipante alla scrittura della password](/tasselli-dotnet/0.40.0/en/passwords#write-product-rows-with-the-password)
che rifiuta la scrittura dà 409 `Authentication.PasswordWriteRefused`. A quel
punto il link è già consumato, quindi anche qui il client chiede un nuovo link,
non un nuovo tentativo con lo stesso.

Un'eccezione dopo che il link è stato consumato, da `ResolveSubjectAsync`,
`FindByLoginAsync`,
`ISessionPrincipalSource`, dall'hasher o dallo store delle password, arriva al
chiamante e lascia il link consumato e la password invariata; l'utente richiede
un nuovo link. Tasselli non restituisce il link, quindi un link non viene mai
riscattato due volte.

## Emetti un reset dallo staff

`PasswordResetService.IssueForSubjectAsync(subject,
actorKey, revokeSessions = true)` è una chiamata attendibile lato server per uno
strumento di assistenza. Non esiste una route: Tasselli non verifica nulla
sull'attore. Il tuo prodotto decide chi può reimpostare chi, incluso un membro
dello staff che sta impersonificando, un destinatario che è staff o un
destinatario con più privilegi dell'attore, e applica un limite di frequenza al
proprio strumento, perché non si applica alcun limite di richiesta. Richiede
`ResetEnabled`, le dipendenze di `PasswordResetService` e un
`IPasswordResetMailer`.

```csharp
await resets.IssueForSubjectAsync(
    new AuthenticationSubject("app", userId),
    "staff:" + staffId,
    revokeSessions: true,
    cancellationToken);
```

La chiamata valida `actorKey` come chiave opaca, mai un indirizzo email o un
nome, e rifiuta le chiavi riservate `foundation.password-reset` e
`foundation.password-reset.staff` con `Authentication.InvalidInput`; un soggetto
di un'altra authority genera `ArgumentException`. Poi, in quest'ordine:

1. termina ogni sessione del soggetto tramite `InvalidateSubjectAsync` con chiave
   dell'attore quando `revokeSessions` è true (il valore predefinito), comprese
   le impersonificazioni del soggetto e quelle avviate dal soggetto come staff.
   Genera `InvalidOperationException` quando non è registrato alcun
   `IInteractiveSessionStore`, e uno store non EF deve implementare quel
   metodo;
2. emette un link legato alla versione corrente delle credenziali, con lo scopo
   `foundation.password-reset.staff.` più 32 caratteri esadecimali del digest di
   `actorKey`;
3. scrive la riga di audit `Authentication.PasswordResetIssued` con la chiave
   dell'attore, prima che il token lasci il servizio;
4. consegna il link all'`IPasswordResetMailer`, con un `Issuer` di tipo `Staff`
   e la chiave dell'attore, più il contesto facoltativo.

Il token non torna mai al chiamante, quindi un reset dello staff non può
diventare un accesso dello staff come utente. Un'eccezione del mailer invece si
propaga, con il link inutilizzabile per chiunque non abbia l'email.
`CompleteAsync` accetta questi link e scrive `Authentication.PasswordReset` con
la chiave dell'attore che li ha emessi, trovata tramite le righe
`PasswordResetIssued` del soggetto; due membri dello staff che emettono link per
lo stesso soggetto vengono attribuiti correttamente. Un link la cui riga di
emissione non esiste più si completa con la chiave dell'attore
`foundation.password-reset.staff`, e così uno su uno store privo di
`FindResetIssuerAsync`, invece di bloccare un'email valida.
`IPasswordCredentialStore` acquisisce `RecordEventAsync` e
`FindResetIssuerAsync`, membri predefiniti che generano `NotSupportedException`;
lo store EF li implementa entrambi.

La password corrente continua a consentire l'accesso finché il reset non si
completa, e i link emessi in precedenza restano validi finché una scrittura
della password non li invalida. Per chiuderli prima, chiama
`OneTimeIntentService.RevokeForSubjectAsync(subject, PasswordResetService.Purpose)`
(vedi [revocare i link aperti](/tasselli-dotnet/0.40.0/en/one-time-intents#revoke-outstanding-links)).
Per un blocco immediato combina la chiamata con `RequireChangeAtLogin` o revoca
la credenziale nel tuo host.

## Scrivi righe del prodotto con la password

`ISecurityEventObserver` viene eseguito dopo il commit della scrittura e un
observer che fallisce viene ignorato, quindi non può rendere atomico con la
password un effetto del prodotto, come un'epoca delle credenziali che chiude i
token API personali. Un `IPasswordWriteParticipant<TContext>` può farlo, solo
con lo store EF: viene eseguito dentro la
transazione dello store, con il lock dell'account, sul contesto che contiene la
nuova riga della password, dopo che le righe dell'account e dell'audit sono
cambiate e prima di `SaveChanges`.

```csharp
public sealed class TokenEpoch : IPasswordWriteParticipant<AppDbContext>
{
    public async Task OnWritingAsync(
        AppDbContext context,
        PasswordWriteNotice write,
        CancellationToken cancellationToken
    )
    {
        // Product entity mapped in AppDbContext; saved with the password.
        // An upsert: the first password of a new user has no row yet.
        ApiTokenEpoch? epoch = await context.TokenEpochs.SingleOrDefaultAsync(
            row => row.UserId == write.Subject.UserId,
            cancellationToken
        );
        if (epoch is null)
        {
            epoch = new() { UserId = write.Subject.UserId };
            context.TokenEpochs.Add(epoch);
        }
        epoch.CredentialVersion = write.CredentialVersion;
    }
}

services.AddTasselliPasswordWriteParticipant<AppDbContext, TokenEpoch>();
```

- Viene eseguito per ogni scrittura che salva un hash: `Set` (impostazione da
  parte dello staff e cambio self-service), `Reset` (link self-service ed
  emessi dallo staff) e `Import`, compreso un import `OnlyIfAbsent` che riempie
  uno slot vuoto, dove `PasswordWriteNotice.ChangesCredential` è false e
  `CredentialVersion` non è cambiata. Non viene mai eseguito per `Rehash` né per
  una scrittura che termina `Unchanged`, `Present` o `Conflict`.
- `PasswordWriteNotice` porta il soggetto, il tipo, la chiave attore, l'ora, la
  versione delle credenziali dopo la scrittura e `ChangesCredential`; mai
  l'hash.
- Usa solo il contesto che riceve, e la connessione e la transazione sotto di
  esso, per le righe di questa scrittura. Un secondo contesto o una seconda
  connessione non hanno atomicità, e una scrittura tramite essi attende i lock
  che questa transazione tiene: il lock di scrittura del database SQLite fino
  al busy timeout, o le righe bloccate dell'account e della password su
  PostgreSQL fino al timeout del comando, quindi la scrittura della password
  fallisce. Non modificare le entità di Tasselli tracciate dal contesto, e non
  fare commit, rollback o sostituzione della sua transazione.
- Un partecipante che lancia un'eccezione annulla la password, le modifiche
  all'account, la riga di audit e ogni modifica del prodotto su quel contesto.
  Una riga aggiunta o modificata dal partecipante che fallisce al `SaveChanges`
  dello store (una violazione di unicità o di chiave esterna del prodotto, una
  `DbUpdateException` che nomina quella riga) conta come lo stesso rifiuto. Il
  chiamante riceve una `StrongAuthenticationException` con
  `Authentication.PasswordWriteRefused` (409 tramite `ClientError` e le route di
  identità) e l'eccezione del partecipante come `InnerException`; Tasselli non
  scrive log, quindi registra nel partecipante. A quel punto un link di reset è
  consumato: l'utente ne richiede uno nuovo. Una `OperationCanceledException`
  del partecipante non viene incapsulata.
- La riga dell'account di una prima password, e la sua riga di audit
  `Authentication.SubjectInitialized`, vanno in commit prima della transazione,
  quindi restano entrambe dopo un rifiuto; l'account non contiene credenziali e
  non viene scritto alcun evento della password.
- Una strategia di esecuzione del provider (per esempio `EnableRetryOnFailure`)
  ripete l'intera scrittura su un nuovo contesto dopo un errore transitorio,
  compresa un'eccezione transitoria lanciata dal partecipante, quindi il
  partecipante viene eseguito di nuovo e deve dare lo stesso risultato quando
  viene ripetuto.
- L'atomicità copre solo le entità mappate nello stesso `TContext`, o un
  contesto che il prodotto arruola in quella transazione sulla stessa
  connessione. Una chiamata a un altro servizio o database non viene annullata.
- Il partecipante tiene il lock dell'account e la transazione aperta: limitalo
  a poche istruzioni brevi (un budget di decine di millisecondi), senza
  chiamate di rete.
- Registrare due volte lo stesso tipo lo aggiunge una sola volta. Lo store
  riceve i partecipanti tramite il parametro facoltativo del costruttore
  `passwordWriteParticipants`, che la dependency injection valorizza; uno store
  costruito a mano senza di esso non ne esegue nessuno.
- Una [cancellazione dell'interessato](/tasselli-dotnet/0.40.0/en/subject-erasure) non lo chiama:
  eliminare la password non è una scrittura della password. Un prodotto che
  qui chiude i token API personali li chiude anche nel suo partecipante alla
  cancellazione.

## Audit e telemetria

Ogni scrittura aggiunge una riga di audit nella stessa transazione:
`Authentication.PasswordSet`, `Authentication.PasswordReset`,
`Authentication.PasswordChanged` (il cambio self-service),
`Authentication.PasswordImported` o `Authentication.PasswordRehashed`. Un'emissione
dello staff scrive `Authentication.PasswordResetIssued`. Un login o una
riautenticazione rifiutati scrivono `Authentication.PasswordRejected`, senza
chiave dell'account per un login sconosciuto, e una password corretta su un
account bloccato scrive `Authentication.LoginBlocked`. La prima password di un
soggetto senza un account di autenticazione forte scrive anche
`Authentication.SubjectInitialized`. Il `ToString()` di ogni tipo legato alle
password è oscurato, e nessun hash o token finisce in un log, in una riga di
audit o in un'eccezione.

Il servizio di reset non scrive log. Riporta tramite il meter
`Tasselli.Authentication`, a cui ora `AddTasselliObservability` si
sottoscrive: `tasselli.password_reset.delivery_failures` conta le richieste
il cui link non è stato emesso o consegnato al mailer, e
`tasselli.password_reset.overruns` registra, in millisecondi, le richieste
che hanno superato `ResetMinimumDuration`. Un numero crescente di superamenti
significa che la durata minima non nasconde più il percorso del login noto;
sposta lavoro fuori dal mailer.

`tasselli.password_login.unsupported_hashes`, sullo stesso meter, conta le
verifiche della password, al login, alla riautenticazione o al cambio password,
di un account il cui hash salvato viene rifiutato dall'hasher. A ognuna è stato
risposto come a una password errata, qualunque cosa abbia scritto l'utente.
Quando cresce, alcuni account hanno bisogno di un
[reset della password](/tasselli-dotnet/0.40.0/en/passwords#reset-a-password), che salva un nuovo hash.
Non ha tag e non scrive righe di log, quindi non dice quali account.

Lo stesso meter contiene anche
`tasselli.password_login.account_limited` (consulta
[i limiti e l'IP del client](/tasselli-dotnet/0.40.0/en/passwords#limits-and-the-client-ip)),
`tasselli.password_login.recheck_failures` e
`tasselli.password_login.compliance_unsupported` (consulta
[rendi più severa la policy](/tasselli-dotnet/0.40.0/en/passwords#tighten-the-policy-without-locking-anyone-out));
`tasselli.login_flow.release_failures`, `tasselli.step_up.release_failures`,
`tasselli.post_login.failures` e
`tasselli.security_events.failures` (consulta
[autenticazione forte](/tasselli-dotnet/0.40.0/en/strong-authentication#react-to-logins-and-security-events));
e `tasselli.email_link.delivery_failures`,
`tasselli.email_link.overruns`,
`tasselli.password_reset.account_limited` e
`tasselli.email_link.account_limited`.

Un prodotto che vuole notificare gli utenti osserva queste scritture tramite
`ISecurityEventObserver`, che riporta `PasswordSet`, `PasswordReset`,
`PasswordChanged`, `PasswordImportedReplace` e `PasswordResetIssued` dopo il
commit della scrittura.

Avanti: [mappa le route di identità](/tasselli-dotnet/0.40.0/en/identity-http) e
[integra l'autenticazione forte](/tasselli-dotnet/0.40.0/en/strong-authentication).
