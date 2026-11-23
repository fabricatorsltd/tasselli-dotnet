# Verifica e salva le password

Disponibile dalla **0.25.0**. Foundation può salvare un hash della password per
account, verificare un login senza rivelare a un chiamante anonimo se il login
esiste, riautenticare con una password un utente che ha già effettuato
l'accesso, importare hash da una tabella utenti esistente e inviare link di
reset tramite un mailer del prodotto. Ogni parte è facoltativa: un host che non
ne registra nessuna mantiene invariato il proprio codice per le password.

Foundation 0.25.0 fornisce servizi, non una route di login o di reset. L'host
mantiene il proprio endpoint di login, chiama il servizio e passa la prova
ottenuta al login di sessione esistente. La riautenticazione con password è
l'unica route per le password ed è mappata dalle
[route di identità](/dotnet-foundation/0.25.0/en/identity-http).

## Registra i servizi per le password

Referenzia `Fabricators.Authentication` e
`Fabricators.Authentication.EntityFrameworkCore`. Applica le configurazioni al
tuo contesto e genera la migrazione con il tuo tooling EF; Foundation non
distribuisce migrazioni:

```csharp
modelBuilder.ApplyConfiguration(new AuthenticationPasswordConfiguration("security"));
modelBuilder.ApplyConfiguration(new ActionLimitConfiguration("security"));
// Only with password reset:
modelBuilder.ApplyConfiguration(new OneTimeIntentConfiguration("security"));
```

```csharp
services.AddDbContextFactory<AppDbContext>(...);
services.AddFoundationActionLimiter<AppDbContext>(options =>
    options.PartitionKey = [.. Convert.FromBase64String(limitKeyFromVault)]
);
services.AddFoundationPasswordStore<AppDbContext>();
services.AddSingleton<IPasswordHasher, Argon2idPasswordHasher>();
services.AddScoped<IAuthenticationAccountResolver, ProductAccountResolver>();
services.AddFoundationPasswords();
```

`AddFoundationIdentity` chiama `AddFoundationPasswords` al posto tuo e copia
`FoundationIdentityOptions.Password` in `PasswordCredentialOptions`; passa
`passwords: false` per escludere le password. Con le password, l'avvio
fallisce quando non è registrato un `IPasswordCredentialStore` o un
`IAuthenticationAttemptLimiter`. Chiamato da solo,
`AddFoundationPasswords` accetta un `Action<PasswordCredentialOptions>`
facoltativo.

I servizi richiedono:

- `AddStrongAuthentication` con `StrongAuthenticationMethods.Primary` tra i
  metodi, perché una prova con password è un completamento Primary;
- un `IPasswordHasher` che implementi `IsSupportedHash`. All'avvio Foundation
  calcola l'hash di un valore casuale e controlla che l'hasher accetti il
  proprio output; un hasher senza il metodo fa fallire l'avvio.
  `Argon2idPasswordHasher` lo implementa;
- `AddFoundationPasswordStore<TContext>`, che registra
  l'`IPasswordCredentialStore` sulle tabelle dell'autenticazione forte e un
  `IAuthenticationAttemptLimiter` che esegue il commit in una transazione
  propria. Richiede `IDbContextFactory<TContext>` e le opzioni di
  `AddFoundationActionLimiter`;
- per login e reset, un `IAuthenticationAccountResolver`: il prodotto associa
  un nome di login o un indirizzo email a un soggetto ammesso, oppure restituisce
  null quando è sconosciuto, disabilitato o non idoneo. Fai in modo che un
  mancato riscontro costi circa quanto un riscontro, per esempio una lettura
  indicizzata in entrambi i casi.

La tabella `authentication_passwords` ha una riga per account: `AccountKey`
(chiave primaria e chiave esterna con eliminazione a cascata verso
`authentication_accounts`), `Version` (token di concorrenza), `ProtectedHash`
(al massimo 2048 caratteri) e `UpdatedUtcTicks`. Il limiter usa la tabella
`action_limits` e il reset usa `one_time_intents`. Un host che ha già adottato
i limiti di azione o gli intenti monouso ha già queste tabelle.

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
Questi limiti impediscono che un valore importato renda una singola verifica
arbitrariamente costosa. Un valore supportato più debole dei parametri correnti
viene verificato, e un login o una riautenticazione riusciti lo sostituiscono
con un nuovo hash tramite un compare-and-swap sulla versione della riga; una
modifica concorrente della password ha la precedenza.

Un gate a livello di processo limita i calcoli di hash concorrenti a
`MaximumConcurrentVerifications`, per impostazione predefinita il numero di
processori (da 1 a 64). Un chiamante attende al massimo 5 secondi; poi il login
risponde `Throttled` e le altre operazioni generano
`Authentication.AttemptsExceeded` con un retry di 1 secondo.

## Verifica un login

`PasswordCredentialService.VerifyLoginAsync` controlla un login e una password e
restituisce un `PasswordLoginResult`:

| Stato | Significato | Azione dell'host |
| --- | --- | --- |
| `Succeeded` | Password corretta, e la policy di login non richiede un secondo fattore | Restituisci `Proof` e `Subject.UserId` al client, che li invia a `/auth/session/{profile}/login` |
| `SecondFactorRequired` | Password corretta, e il soggetto ha un fattore | Prosegui con il tuo passaggio del secondo fattore usando `Subject`, `VerifiedAt` e `SecurityVersion`; non è stata emessa alcuna prova |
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
`FoundationIdentityOptions.Password.DummyHash`) su un hash di un valore casuale
con i parametri della maggior parte degli hash salvati:

```csharp
// A PHC string of a random value, hashed at the parameters of the imported hashes.
services.AddFoundationPasswords(options => options.DummyHash = legacyDummyHash);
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
originali; Foundation confronta i login in maiuscolo invariante per le chiavi
dei limiti. Un login vuoto, più lungo di 256 caratteri o con caratteri di
controllo segue il percorso di fallimento senza chiamare il resolver. Una
password più lunga di 1024 caratteri
(`PasswordCredentialOptions.VerifyMaximumLength`) fallisce dopo una verifica
fittizia; al login non si applica alcun filtro sui caratteri.

Per `SecondFactorRequired`, l'host conserva il risultato della password nel
proprio stato protetto di login in sospeso ed esegue il secondo fattore come
l'attore `(Subject, client.Binding, VerifiedAt, Primary, SecurityVersion)`
all'interno di `AuthenticationActorScope.RunAsAsync`, per esempio
`BeginVerificationAsync(method, AuthenticationPurpose.Login)` e
`CompleteVerificationAsync`. Foundation 0.25.0 non ha uno store di
continuazione per questo passaggio.

Con `AddFoundationIdentity`, `VerifyLoginAsync` genera
`Authentication.MethodUnavailable` quando `LoginMethods` non include
`Password`. Senza un `IAuthenticationAccountResolver` genera
`InvalidOperationException`.

## Limiti e IP del client

Ogni chiave viene acquisita tutta o nessuna, prima di qualsiasi lavoro che
dipenda dall'account, quindi i tentativi concorrenti ammettono esattamente il
limite. Le chiavi della coppia, della rete, della riautenticazione e del reset
contano anche i successi. Un login la cui password viene verificata restituisce
i suoi tentativi di `password.login.name`, quindi solo le verifiche fallite
consumano il budget del nome; un successo non azzera nient'altro:

| Chiave | Partizione | Predefinito | Opzione |
| --- | --- | --- | --- |
| `password.login.pair` | login più rete | 10 ogni 15 minuti | `LoginPairLimit` |
| `password.login.name` | login, da qualsiasi rete | 100 all'ora e 500 al giorno | `LoginNameLimits` |
| `password.network` | rete | 300 ogni 15 minuti | `NetworkLimit` |
| `password.reauth` | soggetto della sessione | 10 al minuto e 200 al giorno | `ReauthSubjectLimits` |
| `password.reset.pair` | login più rete | 3 all'ora | `ResetPairLimit` |
| `password.reset.login` | login, da qualsiasi rete | 10 all'ora e 30 al giorno | `ResetLoginLimits` |
| `password.reset.network` | rete | 20 all'ora | `ResetNetworkLimit` |

La chiave della coppia impedisce a un indirizzo di indovinare un login senza
permettere a una terza parte con un altro indirizzo di bloccare la vittima. La
chiave del nome è il tetto per i tentativi online, con un costo residuo: una
terza parte che spende 500 fallimenti su un login in un giorno, cosa che un
solo indirizzo può fare entro il limite della coppia in circa 13 ore, blocca il
login con password per quel login, password corretta compresa, fino a un
giorno. I login corretti non lo consumano mai, quindi gli accessi del
titolare non avvicinano quel giorno. Una password verificata restituisce il
tentativo sul nome qualunque sia l'esito, `SecondFactorRequired` compreso. La
restituzione è best effort: se fallisce, il tentativo resta contato, il login
mantiene il suo esito e `fabricators.password_login.release_failures` sul meter
`Fabricators.Authentication` lo conta. Anche la riautenticazione usa
`password.network`. Le partizioni sono salvate solo all'interno del digest HMAC
del limiter; consulta [limiti di azione](/dotnet-foundation/0.25.0/en/action-limits).

Passa la rete del client come `NetworkPartition`, di solito
`HttpContext.GetClientIpPartition()`. Un valore null o `"anonymous"`, che
`GetClientIpPartition` restituisce in assenza di un indirizzo remoto, salta le
chiavi legate alla rete invece di condividere un unico bucket globale. Dietro
un proxy o un BFF, esegui prima `UseBffClientIp` o il middleware degli
header inoltrati, così le chiavi di rete si applicano; consulta
[protezione delle richieste](/dotnet-foundation/0.25.0/en/request-security).

## Riautentica con una password

`ReauthenticateAsync(password, networkPartition)` controlla la password del
soggetto della sessione corrente e restituisce una prova `StepUp` Primary, che
il client invia con una richiesta sensibile o a `/elevate`. `POST
/auth/identity/reauthentication/password` la incapsula; consulta
[le route di identità](/dotnet-foundation/0.25.0/en/identity-http).

| Codice | Stato della route | Quando |
| --- | --- | --- |
| `Authentication.InvalidInput` | 400 | Password vuota o più lunga di 1024 caratteri |
| `Authentication.MethodUnavailable` | 403 | Una sessione di recupero, la riautenticazione con password disabilitata, oppure una policy di verifica rafforzata che richiede più di Primary |
| `Authentication.PrimaryRequired` | 401 | La sessione è sotto Primary |
| `Authentication.AttemptsExceeded` | 429 | Un limite è pieno, con `RetryAfterSeconds` |
| `Authentication.InvalidCredentials` | 400 | Nessuna password, password errata o hash non supportato, tutti allo stesso modo |
| `Authentication.StepUpRequired` | 401 | La versione delle credenziali o della sessione è cambiata durante la richiesta |

Chiamato al di fuori delle route di identità, il servizio genera
`StrongAuthenticationException`. Dietro `UseFoundationExceptionHandler` solo
`InvalidCredentials`, `AttemptsExceeded` (con `Retry-After`) e
`StepUpRequired` corrispondono al proprio stato; gli altri codici rispondono
500 a meno che l'host non li mappi.

La riautenticazione con password porta una sessione solo a Primary, quindi
viene offerta solo finché la policy di verifica rafforzata non richiede di più:
quando un soggetto ha TOTP o una passkey, esegui la verifica rafforzata con quel
fattore. Senza `AddFoundationIdentity`, il controllo è la policy `StepUp`
dell'authority dell'host: deve richiedere Primary ed elencare `Primary` tra i
propri metodi.

## Imposta una password

`SetPasswordAsync(subject, newPassword, actorKey, sessionEffect)` è una
scrittura attendibile lato server per il flusso di cambio password o di
amministrazione dell'host. La lunghezza deve rientrare tra `MinimumLength` e
`MaximumLength` (12 e 128 per impostazione predefinita; da 8 a 64 e fino a 256),
altrimenti genera `Authentication.PasswordPolicy` (422). Incrementa la versione
delle credenziali, elimina le prove in sospeso e, con
`FactorChangeSessionEffect.RevokeAll` (il valore predefinito), termina ogni
sessione del soggetto. `actorKey` è una chiave opaca dell'operatore o del
servizio, mai un indirizzo email o un nome. La policy sulla lunghezza si applica
solo all'impostazione e al reset, mai al login o alla riautenticazione.
`HasPasswordAsync` indica se un soggetto ha una password salvata.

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
effettuato di nuovo l'accesso.

## Reimposta una password

`PasswordResetService` emette e riscatta link di reset tramite i
[link monouso per email](/dotnet-foundation/0.25.0/en/one-time-intents) con lo scopo
`foundation.password-reset`. La versione 0.25.0 fornisce solo il servizio;
l'host mappa le proprie route di richiesta e completamento. Abilitalo con
`PasswordCredentialOptions.ResetEnabled` (o `FoundationIdentityOptions.Password.ResetEnabled`)
e registra `AddFoundationOneTimeIntents`, `AddFoundationOneTimeIntentStore<TContext>`,
`AddInteractiveSessions` e un `IPasswordResetMailer`. L'avvio fallisce quando ne
manca uno; risolvere il servizio mentre il reset è disabilitato genera
un'eccezione.

`RequestAsync(login, networkPartition)` risponde allo stesso modo, e impiega
almeno `ResetMinimumDuration` (400 ms per impostazione predefinita, fino a
2 secondi), sia che il login esista sia che non esista. Viene segnalato solo il
limite di rete, come `Authentication.AttemptsExceeded` con `RetryAfterSeconds`;
un limite della coppia o del login pieno, un login sconosciuto e un errore di
recapito terminano in silenzio. Poiché `password.reset.login` conta da qualsiasi
rete, una terza parte che invia 30 richieste per un login in un giorno lo
riempie e sopprime le email di reset di quell'account fino a un giorno, in
silenzio per entrambi. Per un login noto emette un link che dura
`ResetLifetime` (30 minuti per impostazione predefinita, da 5 minuti a 24 ore)
e chiama il mailer.

```csharp
public sealed class ResetMailer(IMailOutbox outbox, ProductUsers users)
    : IPasswordResetMailer
{
    public async Task SendAsync(PasswordResetLink link, CancellationToken cancellationToken)
    {
        // Resolve the address and build the URL; enqueue only, never send inline.
    }
}
```

Il mailer viene eseguito all'interno della finestra di durata minima, quindi
deve solo accodare, per esempio con la
[outbox della posta](/dotnet-foundation/0.25.0/en/background-work#persist-before-delivery). Il prodotto
risolve il destinatario e costruisce l'URL del link. Non registrare mai il token
nei log.

`CompleteAsync(token, newPassword)` restituisce un `PasswordResetStatus`:
`PolicyRejected` prima che il link venga consumato quando la policy sulla
lunghezza fallisce, `Invalid`, `Expired` o `AlreadyUsed` per il link,
`CredentialChanged` quando la password o un fattore sono cambiati dopo
l'emissione del link, e `Completed`. Il soggetto deve ancora essere risolto
tramite `ISessionPrincipalSource`, altrimenti il risultato è `Invalid`. La nuova
password viene scritta come un Reset legato alla versione delle credenziali del
link, con `ResetSessionEffect` (`RevokeAll` per impostazione predefinita).

## Audit e telemetria

Ogni scrittura aggiunge una riga di audit nella stessa transazione:
`Authentication.PasswordSet`, `Authentication.PasswordReset`,
`Authentication.PasswordImported` o `Authentication.PasswordRehashed`. Un login
o una riautenticazione rifiutati scrivono `Authentication.PasswordRejected`,
senza chiave dell'account per un login sconosciuto. La prima password di un
soggetto senza un account di autenticazione forte scrive anche
`Authentication.SubjectInitialized`. Il `ToString()` di ogni tipo legato alle
password è oscurato, e nessun hash o token finisce in un log, in una riga di
audit o in un'eccezione.

Il servizio di reset non scrive log. Riporta tramite il meter
`Fabricators.Authentication`, a cui ora `AddFoundationObservability` si
sottoscrive: `fabricators.password_reset.delivery_failures` conta le richieste
il cui link non è stato emesso o consegnato al mailer, e
`fabricators.password_reset.overruns` registra, in millisecondi, le richieste
che hanno superato `ResetMinimumDuration`. Un numero crescente di superamenti
significa che la durata minima non nasconde più il percorso del login noto;
sposta lavoro fuori dal mailer.

Avanti: [mappa le route di identità](/dotnet-foundation/0.25.0/en/identity-http) e
[integra l'autenticazione forte](/dotnet-foundation/0.25.0/en/strong-authentication).
