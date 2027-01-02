# Accesso esterno con ammissione gestita dal prodotto

L'adattatore è disponibile. La configurazione delle applicazioni dei
provider e delle callback reali spetta a chi integra il pacchetto.

## Responsabilità

`Tasselli.Authentication.OpenIdConnect` usa il gestore ufficiale
Microsoft.AspNetCore.Authentication.OpenIdConnect per la discovery, lo scambio
del codice e la verifica di firma, emittente, audience, durata, correlazione
e nonce. I contratti indipendenti dal provider risiedono in Application e sono
privi di dipendenze HTTP ed EF.

L'adattatore non fornisce un database utenti o un cookie di sessione
applicativo. L'identità esterna convalidata raggiunge la porta obbligatoria
di completamento del prodotto solo dopo il completamento dell'intero
protocollo e il consumo di un intento persistente associato al browser.
La porta non riceve token di accesso, token di rinnovo, profili Apple privi di
firma o livelli di garanzia derivati da amr/acr. La corrispondenza dell'email
non autorizza il collegamento di account o l'accesso a un tenant.

Il prodotto gestisce la registrazione, gli UserIds stabili, la
normalizzazione di nome utente ed email, l'unicità delle chiavi esterne,
il collegamento e lo scollegamento, l'MFA, l'ammissione dell'utente, l'audit,
il recupero e le migrazioni. Una chiave esterna include il namespace
configurato per provider e client, l'emittente convalidato e il soggetto
stabile. Mantieni il namespace stabile tra distribuzioni e modifiche agli ID
client, oppure esegui una migrazione delle identità sottoposta a verifica
esplicita.

I prodotti esistenti possono mantenere le proprie chiavi di collegamento esterno
nell'adattatore di completamento. Mappa soltanto il namespace esplicitamente
approvato di provider/client/emittente al formato di chiave già esistente; rifiuta
le mappature ambigue. Tasselli non richiede che i record di trasporto diventino
chiavi del database del prodotto né impone una migrazione dei dati.

## Registrare il bridge

Prima [crea l'applicazione presso il provider](/tasselli-dotnet/0.41.0/en/provider-applications).

```csharp
services.AddTasselliOidc(new OidcProvider(
    "google",
    OidcProviderProfile.Google,
    configuredClientId,
    new Uri("https://login.example.test")));
```

Registra implementazioni con lifetime scoped per IOidcLoginIntentStore,
IOidcLoginCompletion e IOidcClientSecretSource. In produzione non è previsto
alcun fallback permissivo o locale al processo. Configura chiavi di Data
Protection condivise e persistenti con il discriminatore applicativo corretto.
Chiama `UseAuthentication()` prima degli endpoint del prodotto. Configura il
forwarding attendibile del proxy prima dell'autenticazione. Lo schema e
l'host della callback devono coincidere esattamente con PublicOrigin. La
configurazione predefinita non prevede un percorso base. Il trasporto
BFF descritto più avanti aggiunge un prefisso pubblico esplicito.

Da una POST del prodotto protetta contro CSRF, chiama OidcLoginBridge.BeginAsync
con il provider fisso registrato e un OidcLoginContext creato dall'host
attendibile del prodotto. ContextId fa riferimento allo stato in sospeso
dell'utente o del client, gestito dal server. Evita di associarlo a un UserId
anonimo. L'avvio richiede inoltre HTTPS, un header Origin della stessa origine
e JSON. Nell'API del prodotto, mappa le eccezioni di input non valido a errori
di dimensioni limitate con no-store. L'adattatore non pubblica un endpoint
di avvio e non concede da solo l'autorità per collegare account.

Il collegamento richiede un consenso autenticato recente prima di Begin e
una nuova verifica dell'autorità corrente al completamento. Mantieni separati
gli intenti di accesso e collegamento anche se l'email coincide.
La disabilitazione e le modifiche alla policy dei metodi di autenticazione
devono poter impedire il completamento.

ReturnPath è un percorso locale con limiti di lunghezza, privo di query,
frammenti, separatori codificati e barre inverse. Conserva sul server il
contesto di ritorno. Tieni credenziali e token di passaggio nativo fuori dagli
URL. L'associazione al browser usa un cookie per intento, Secure, HttpOnly
e valido per il solo host, con SameSite=None per la POST cross-site del
modulo Apple. Il gestore ufficiale continua a gestire i cookie di
correlazione e nonce.

Il prodotto deve limitare le dimensioni di richiesta e corpo, la frequenza
delle richieste e il numero di intenti in sospeso sulle route di avvio e
callback e sul reverse proxy. Escludi il traffico delle callback da log e
tracce che includono query o corpi con credenziali e dalle risorse di pagina
di terzi. Mantieni disabilitata la registrazione di dati personali e
artefatti di sicurezza di IdentityModel. Il canale server-to-server integrato
usa HTTPS, applica limiti a risposte e timeout e non usa cookie né segue
redirect HTTP.

### Lasciare che la persona scelga l'account

Una persona che ha già effettuato l'accesso presso il provider viene spesso rimandata
subito indietro, senza alcuna pagina intermedia. Su un computer condiviso quell'account può
essere di qualcun altro. Un avvio con `OidcLoginPurpose.Link` chiede quindi a Google e
Microsoft di mostrare la scelta dell'account (`prompt=select_account`), così la persona vede
quale account collega. Un accesso non la chiede: attivala dove le persone condividono i
computer.

```csharp
await bridge.BeginAsync(http, google, context, new OidcBeginOptions { ChooseAccount = true });
```

| `ChooseAccount` | Accesso | Collegamento | Riautenticazione |
| --- | --- | --- | --- |
| null (predefinito) | Non chiesta | Chiesta, dove il provider la supporta | Non chiesta |
| true | Chiesta | Chiesta | Non chiesta |
| false | Non chiesta | Non chiesta | Non chiesta |

`OidcProvider.SupportsAccountChoice` è true per Google e Microsoft. Apple non documenta un
parametro simile: lì un collegamento non invia nulla, e `ChooseAccount = true` genera
`InvalidOperationException` prima che l'intento e il suo cookie vengano scritti. Una
riautenticazione ignora l'opzione, perché accetta solo l'account collegato. Per un provider
runtime decide la definizione: vedi
[lasciare che la persona scelga l'account](/tasselli-dotnet/0.41.0/en/runtime-external-login#let-the-person-choose-the-account).

La scelta è una richiesta al provider, non una prova: l'indirizzo passa dal browser, e
nessun provider dice nella risposta di aver mostrato la pagina. Dopo un collegamento, mostra
quale account è stato collegato, con il suo indirizzo, e un modo per annullarlo, come
[la route di scollegamento](/tasselli-dotnet/0.41.0/en/identity-http#unlink-a-login-provider).

## Consumo persistente e completamento locale

CreateAsync salva un nuovo intento con il provider, l'hash dell'associazione
al browser, il contesto attendibile del prodotto e una validità di cinque
minuti. TryConsumeAsync verifica in modo atomico, tra tutte le istanze,
questi campi, l'ora di creazione, la scadenza e lo stato di utilizzo. Una
mancata corrispondenza non deve consumare un altro intento. Elimina i dati
scaduti secondo la policy dell'host. Il bridge verifica anche in modo
indipendente l'intento restituito prima del completamento del prodotto.
`AddTasselliOidcLoginIntentStore<TContext>()` registra uno store
EF con questo contratto, e `AddTasselliOidcClientSecrets(section)` legge i
segreti dei client dalla configurazione (non per Apple, il cui segreto è un JWT
firmato); vedi
[memorizzare gli intenti](/tasselli-dotnet/0.41.0/en/runtime-external-login#store-the-intents) e
[leggere i segreti dei client](/tasselli-dotnet/0.41.0/en/runtime-external-login#read-the-client-secrets-from-configuration).

Il consumo precede gli effetti sul prodotto. CompleteAsync verifica di nuovo
l'autorità corrente del prodotto e registra collegamento o accesso, audit e il
successivo passaggio locale di consegna o MFA in una propria transazione,
idempotente per ID intento. Se il completamento fallisce, il tentativo viene
consumato. Ricomincia l'accesso con un nuovo intento. Il principal del
provider non deve essere inserito in un cookie del prodotto. L'adattatore
non installa uno schema di sessione applicativo.

VerifiedAt è l'ora della convalida locale. ProviderAuthenticatedAt è il claim
firmato auth_time, se fornito. La sua assenza non dimostra una
riautenticazione recente. Un claim amr/acr del provider non soddisfa l'MFA
locale. Quando il prodotto mappa questi valori alle prove di accesso primario
di Tasselli, deve mantenere le distinzioni e applicare la policy scelta.
L'adattatore non gestisce le transazioni di credenziali e sessioni tra
archivi distinti.

I client browser e PWA possono usare direttamente il flusso di completamento
locale. I client Capacitor devono aprire il browser di sistema e usare un
passaggio nativo monouso gestito dal prodotto, associato all'app e al client
registrati all'inizio. Mantieni i token del provider fuori dagli URL con
schema personalizzato. Una WebView incorporata non costituisce un'origine di
autenticazione attendibile. Il passaggio nativo, l'esperienza del client e
l'accettazione su dispositivi fisici rimangono a carico del prodotto.

## Accedere tramite Tasselli

Questo vale per i browser. La porta di completamento descritta
sopra resta del prodotto, e un prodotto che ha scritto il proprio
`IOidcLoginCompletion` lo mantiene: `AddTasselliIdentityOidcLogin()` registra
`TasselliOidcLoginCompletion` solo quando l'host non ne ha registrato uno, e un
completamento del prodotto chiama `TasselliOidcLogin.CompleteLoginAsync` per i
contesti Login che non gestisce da sé. I contesti Link restano
del prodotto; anche i contesti Reauthenticate, a meno che l'host non chiami
`AddTasselliIdentityOidcReauthentication` (vedi
[riautenticazione tramite provider](/tasselli-dotnet/0.41.0/en/identity-http#reauthenticate-through-an-external-provider)). I provider runtime hanno lo stesso flusso tramite
`AddTasselliIdentityExternalLogin()`: vedi
[accedere tramite Tasselli](/tasselli-dotnet/0.41.0/en/runtime-external-login#sign-in-through-tasselli). La chiamata richiede `AddTasselliIdentity`, un
`ILoginProviderLinks` dell'host e un `ILoginContinuationStore`; una porta
mancante blocca l'avvio con `OptionsValidationException`, e `MapTasselliLogin`
genera `InvalidOperationException` indicando `ILoginProviderLinks`.

```csharp
services.AddTasselliIdentityOidcLogin();
services.AddScoped<ILoginProviderLinks, ProductLoginProviderLinks>();

app.MapTasselliLogin();   // adds POST /auth/identity/login/browser/oidc/complete

// google is the OidcProvider registered with AddTasselliOidc.
app.MapPost("/auth/oidc/google/begin", async (HttpContext http, OidcLoginBridge bridge) =>
{
    await bridge.BeginAsync(http, google, TasselliOidcLogin.CreateContext(http, "/dashboard"));

    // BeginAsync answers a 302 challenge, which a cross-origin XHR or fetch
    // cannot use. Turn it into a 200 JSON body and keep the Set-Cookie headers.
    if (http.Response.StatusCode == StatusCodes.Status302Found
        && http.Response.Headers.Location.ToString() is { Length: > 0 } location)
    {
        http.Response.Headers.Remove("Location");
        http.Response.StatusCode = StatusCodes.Status200OK;
        await http.Response.WriteAsJsonAsync(new { authorizationUrl = location });
    }
});
```

Il flusso ha tre passaggi:

1. **Avvio, come XHR.** La route di avvio del prodotto passa
   `TasselliOidcLogin.CreateContext(http, returnPath)` a
   `OidcLoginBridge.BeginAsync`. `CreateContext` legge il client della sessione e
   richiede l'header `X-Session-CSRF`, quindi la chiamata di avvio è una POST JSON
   dalla SPA (`BeginAsync` richiede già HTTPS, un `Origin` della stessa origine e
   JSON). Una form POST di primo livello non può inviare l'header. L'endpoint
   dell'host trasforma la challenge 302 in un corpo JSON 200
   `{ "authorizationUrl": <Location> }` che mantiene gli header Set-Cookie, come
   nell'esempio sopra, e la SPA imposta `window.location` su quell'URL. Un BFF,
   anche un BFF su Worker, restituisce quel JSON alla SPA e mai un 302 grezzo.
   `CreateContext` controlla anche che `LoginMethods.ExternalProvider` e
   `Primary` siano abilitati e altrimenti genera
   `Authentication.MethodUnavailable`. Imposta l'ID del contesto a `tasselli:`
   seguito da un hash dell'associazione al client.
2. **Callback.** Il bridge convalida l'intero flusso come prima.
   `TasselliOidcLoginCompletion` risolve l'identità tramite
   `ILoginProviderLinks.ResolveAsync`, che mappa provider, emittente e subject a
   un soggetto e non si basa mai sull'email. Per un soggetto collegato legge le
   versioni dell'account e salva una continuazione di login; per un soggetto non
   collegato registra `notLinked` e salva l'identità convalidata
dietro un handle di registrazione (vedi sotto). Poi scrive il cookie
   `__Host-tasselli-continuation` (`HttpOnly`, `Secure`, `SameSite=Lax`, 5
   minuti) sigillato con l'hash dell'associazione, e il bridge reindirizza al
   percorso di ritorno. Sulla form POST cross-site di Apple impostare il cookie è
   consentito, mentre inviare i cookie di sessione no, quindi l'associazione
   viaggia nell'ID del contesto e nel cookie sigillato.
3. **Conclusione.** La SPA invia `{requestId, persistent?, context?, loginInformation?}` a
   `/auth/identity/login/browser/oidc/complete`. Tasselli legge e cancella il
   cookie, ne controlla l'associazione con il client corrente e prosegue: una
   risposta di accesso riuscito, oppure la richiesta del secondo fattore con il
   token di continuazione, dopo la quale il client usa le
   [route del secondo fattore](/tasselli-dotnet/0.41.0/en/identity-http#map-the-login-routes).
   Un soggetto non collegato risponde 403 `Authentication.AccountNotLinked`
   con un handle di registrazione, uno bloccato 403 `Authentication.AccountBlocked` (dopo il fattore, se il soggetto
   ne ha uno), e un cookie mancante, scaduto o estraneo 400
   `Authentication.InvalidProof`. Le versioni dell'account vengono ricontrollate
   alla conclusione, quindi una reimpostazione tra callback e conclusione termina
   il login. Ogni risposta cancella il cookie tranne 409 `Authentication.Conflict`
   (lo stesso `requestId` è ancora in corso), così il client può inviare di
   nuovo, e un nuovo tentativo dopo una risposta persa trova ancora il cookie e
   ottiene la stessa sessione.

`ILoginProviderLinks` è la porta dell'host per i provider collegati.
`ListLinkedProvidersAsync` li elenca. `ResolveAsync` restituisce un `AccountResolution` (null se non
collegato, `Blocked` con un motivo per un collegamento bloccato) e può ancora
creare l'account al primo login; il prodotto può invece registrare
l'account tramite l'handle descritto sotto. `UnlinkAsync` serve la
[route di scollegamento](/tasselli-dotnet/0.41.0/en/identity-http#unlink-a-login-provider).

### Registra un'identità non collegata

Quando `ResolveAsync` restituisce null, la callback salva lato
server l'identità convalidata (provider, emittente, subject, `email` ed
`email_verified` esattamente come li ha dichiarati il provider, i claim
facoltativi di nome e immagine, l'applicazione e l'associazione al client) e la
route di conclusione risponde:

```json
{
  "isSuccess": false,
  "error": {
    "code": "Authentication.AccountNotLinked",
    "description": "The external account is not linked.",
    "registration": "<handle>",
    "registrationExpiresAt": "2026-11-23T10:10:00+00:00"
  }
}
```


L'errore è un `AccountNotLinkedError`; `AddTasselliIdentity` e
`AddTasselliIdentityOidcLogin` lo registrano per la serializzazione. La SPA
propone di creare un account e invia l'handle a una route del prodotto, dallo
stesso browser:

```csharp
app.MapPost("/account/register-external", async (
    HttpContext http, RegisterExternalInput input, AccountService accounts) =>
{
    // Consumes the handle: 400 Authentication.InvalidProof when unknown,
    // spent, expired, or issued to another client context or application.
    RedeemedOidcRegistration registration =
        await TasselliOidcRegistration.RedeemAsync(http, input.Handle);
    OidcExternalIdentity identity = registration.Identity;

    // Product rules: terms, invitations, uniqueness. EmailVerified is the word of
    // the provider: enough from one you trust yourself, such as Google. For one that
    // a customer configures, confirm the address with a mail of your own. Never
    // attach the identity to an existing account because the email matches.
    AuthenticationSubject subject = await accounts.CreateAsync(identity, input);
    await accounts.LinkAsync(subject, identity); // ResolveAsync now finds it

    // Records the login for the finish route; Tasselli starts the session.
    await TasselliOidcRegistration.ContinueLoginAsync(http, registration);
    return Results.NoContent();
});
```


Entrambe le chiamate leggono il client della sessione come `CreateContext`,
quindi la route è una POST JSON con `X-Session-CSRF`. Dopo la sua risposta la SPA
invia a `/auth/identity/login/browser/oidc/complete` esattamente come dopo una
callback e ottiene la sessione, la richiesta del secondo fattore oppure
`Authentication.AccountBlocked`; il metodo di login è `ExternalProvider` e
`VerifiedAt` resta l'ora in cui è stato convalidato il login del provider.

- L'handle è monouso: `RedeemAsync` lo consuma qualunque cosa faccia poi il
  prodotto, e una registrazione fallita riparte con un nuovo login del provider.
  La registrazione riscattata vive solo in quella richiesta, quindi riscatto,
  creazione, collegamento e `ContinueLoginAsync` appartengono a un'unica route
  del prodotto; un modulo di registrazione in più passaggi raccoglie i campi
  prima di inviare l'handle, e può prima
  [controllare l'identità](/tasselli-dotnet/0.41.0/en/oidc-login#check-an-identity-before-the-sign-up).
- Entrambe le chiamate generano `StrongAuthenticationException`; le risposte 400
  e 403 descritte sopra arrivano da `UseTasselliExceptionHandler`. Senza di
  esso la route risponde 500.
  `ContinueLoginAsync` viene eseguito una volta per registrazione riscattata e
  risolve di nuovo l'identità tramite `ILoginProviderLinks`; se è ancora non
  collegata risponde 403 `Authentication.AccountNotLinked` senza un nuovo handle.
- Con una [policy di accesso](/tasselli-dotnet/0.41.0/en/conditional-access), `RedeemAsync` la interroga prima di
  consumare l'handle: quando nessuno può accedere da questo indirizzo risponde 400
  `Authentication.InvalidProof`, e nessun account viene creato. Una regola che nomina ruoli
  ha bisogno dell'account, quindi la giudica `ContinueLoginAsync`. Lì l'account esiste e
  l'accesso viene rifiutato con `Authentication.ExternalRejected`, che
  `UseTasselliExceptionHandler` non traduce: intercettalo nella tua route, e di' che
  l'account è stato creato ma non può accedere da qui.
- L'handle vive per `TasselliIdentityOptions.OidcRegistrationLifetime` (10
  minuti per impostazione predefinita, da 1 a 30 minuti) e mai oltre
  `StepUpMaximumAge` dopo il login del provider, perché la conclusione controlla
  l'età del login rispetto a quel valore: conta il tempo che l'utente passa sul
  modulo di registrazione e sul secondo fattore. È composto da 256 bit casuali e
  viene salvato solo il suo hash; un altro contesto client ottiene
  `Authentication.InvalidProof` e non lo consuma.
- Le righe stanno in `authentication_login_continuations` sotto un'unica riga di
  account segnaposto (autorità `foundation.oidc-registration`), quindi non c'è
  modifica dello schema. `AddTasselliIdentityCleanup`, o una tua chiamata a
  `ILoginContinuationStore.PurgeAsync`, rimuove quelle scadute insieme alle altre
  continuazioni.
- Tasselli non collega mai per email e non esegue alcun hook del prodotto
  durante il login.

`VerifiedAt` è l'ora della convalida di Tasselli, non l'`auth_time` del
provider, e `amr` e `acr` del provider non contano mai come MFA locale. L'avvio
di un collegamento OIDC (`OidcLoginPurpose.Link`) dentro una sessione di
impersonificazione risponde 409 `Impersonation.ActorRefused`, perché collegare
al soggetto un'identità controllata dal membro dello staff sopravvivrebbe
all'impersonificazione. Il bridge chiede all'`IStrongAuthenticationAuthority` registrata chi
sta agendo. In un host che non ne registra alcuna, o la cui autorità genera
`StrongAuthenticationException` per questa richiesta, il collegamento prosegue e la tua
regola per i collegamenti deve rifiutare da sé un membro dello staff. L'autorità di
`AddTasselliIdentity` risponde per ogni sessione.

### Controllare un'identità prima della registrazione

`RedeemAsync` consuma l'handle, quindi a un'applicazione che riscatta per controllare
l'identità non resta nulla per la conferma. `TasselliOidcRegistration.PeekAsync` restituisce
ciò che il provider ha detto della persona e lascia l'handle com'è: la pagina può rifiutare
una registrazione prima che la persona compili il modulo. La pagina invia l'handle a un
controllo, e più tardi alla conferma:

```csharp
app.MapPost("/account/register-external/check", async (
    HttpContext http, RegisterExternalInput input, SignUpRules rules, CancellationToken ct) =>
{
    OidcRegistrationPreview seen =
        await TasselliOidcRegistration.PeekAsync(http, input.Handle, ct);
    string? refusal = await rules.RefuseAsync(Applicant.Of(seen), ct);
    return Results.Ok(new { refusal }); // the decision, not the identity
}).RequireRateLimiting("sign-up");

app.MapPost("/account/register-external", async (
    HttpContext http, RegisterExternalInput input, SignUpRules rules,
    AccountService accounts, CancellationToken ct) =>
{
    RedeemedOidcRegistration registration =
        await TasselliOidcRegistration.RedeemAsync(http, input.Handle, ct);
    // The same rules again: the answer of the check may be out of date.
    if (await rules.RefuseAsync(Applicant.Of(registration.Identity), ct) is { } refusal)
    {
        return Results.Conflict(new { refusal });
    }
    await accounts.CreateAndLinkAsync(registration.Identity, input, ct);
    await TasselliOidcRegistration.ContinueLoginAsync(http, registration, ct);
    return Results.NoContent();
}).RequireRateLimiting("sign-up");

// The values the rules need, the same for the look and for the redeem.
public sealed record Applicant(
    string ProviderId, string Issuer, string Subject, string? VerifiedEmail)
{
    public static Applicant Of(OidcRegistrationPreview seen) =>
        new(seen.ProviderId, seen.Issuer, seen.Subject,
            seen.EmailVerified ? seen.Email : null);

    public static Applicant Of(OidcExternalIdentity identity) =>
        new(identity.ProviderId, identity.Issuer, identity.Subject,
            identity.EmailVerified ? identity.Email : null);
}
```

Il controllo è una `POST` JSON con `X-Session-CSRF` dallo stesso browser, come la conferma.
Lo sguardo rifiuta ciò che rifiuta il riscatto, con gli stessi codici:
`Authentication.InvalidProof` (400) per un handle sconosciuto, consumato, scaduto o di un
altro client o di un'altra applicazione, e `Authentication.MethodUnavailable` (403) quando
l'accesso esterno è disattivato o un provider runtime non è più attivo. Una richiesta senza
il client della sessione o il suo token CSRF riceve 403 `Authentication.ClientRejected` o
`Authentication.CsrfRejected`. Una policy di accesso che non lascia accedere nessuno da
questo indirizzo risponde 400 `Authentication.InvalidProof`, e una che non si può leggere 503
`Authentication.AccessPolicyUnavailable`. Nemmeno uno sguardo rifiutato consuma l'handle.

- **Uno sguardo è un consiglio, e la conferma decide.** Esegui di nuovo ogni regola dopo il
  riscatto, e mantieni una chiave unica sul collegamento (provider, emittente e soggetto) e
  sull'indirizzo. Una registrazione rifiutata dalla conferma ha consumato il suo handle, e
  ricomincia dal provider.
- **Non cercare un indirizzo non verificato.** Presso alcuni provider una persona può
  inserire qualsiasi indirizzo, quindi "questo indirizzo ha un account" direbbe a estranei
  chi sono i tuoi utenti. Un indirizzo verificato vale quanto il suo provider: per uno
  configurato da un tuo cliente, non rivelare account esterni a quel cliente.
- **Il tempo non si ferma.** Uno sguardo non prolunga l'handle. `ExpiresAt` è il
  `registrationExpiresAt` che la pagina ha già, quindi può dire quando la persona deve
  accedere di nuovo.
- Uno sguardo non scrive nulla e non chiama `ILoginProviderLinks`. Per sapere se nel
  frattempo l'identità è stata collegata, cerca provider, emittente e soggetto nella tua
  tabella dei collegamenti.
- `OidcRegistrationPreview` non è un `OidcExternalIdentity`, e `ContinueLoginAsync` non lo
  accetta. Crea l'account solo dalla registrazione riscattata.
- Tasselli non limita gli sguardi. Dai alla route il limite di frequenza delle altre route di
  registrazione.

## Profili dei provider

- Google usa l'autorità fissa e il flusso con codice e PKCE S256. Gli scope
  predefiniti sono openid/email/profile; sono supportati [una lista esplicita di scope e dati di profilo facoltativi](/tasselli-dotnet/0.41.0/en/oidc-scopes-profile).
- Apple usa l'autorità fissa, il flusso con codice e la callback form_post.
  Per questo profilo, PKCE è disabilitato esplicitamente. Il profilo restituisce
  solo claim di identità firmati e ignora il profilo Apple del primo accesso
  privo di firma. Un claim firmato `is_private_email` è
  esposto come [`IsPrivateEmail`](/tasselli-dotnet/0.41.0/en/oidc-scopes-profile#read-optional-email-claims).
  IOidcClientSecretSource fornisce a runtime un JWT firmato
  come segreto client. L'helper AppleClientSecret.Create firma con ES256,
  usando una chiave P-256 gestita dal server, ID espliciti per team, client e
  chiave e una validità da un minuto a un giorno. Il chiamante gestisce
  caricamento, protezione e rotazione della chiave. Lo stato di accesso
  non contiene chiavi serializzate.
- Microsoft usa per impostazione predefinita gli scope openid/email/profile,
  come Google. Accetta un GUID canonico di
  directory. Il suo
  `MicrosoftTenantId` esplicito può anche essere `common` (account organizzativi e
  personali), `organizations` (account organizzativi) o `consumers` (account
  personali). Questi profili usano i validator ufficiali Microsoft per emittente
  e chiavi di firma, richiedono che il `tid` canonico firmato corrisponda
  all'emittente esatta del tenant e mantengono la convalida di firma, audience,
  durata, nonce e correlazione. L'emittente restituita è quella effettiva del
  tenant, mai l'alias `common`. L'ammissione dell'account rimane responsabilità
  dell'adattatore di completamento. I profili con GUID esplicito esistenti e i
  rispettivi namespace restano invariati. Un claim firmato
  `xms_edov` è esposto come
  [`EmailDomainOwnerVerified`](/tasselli-dotnet/0.41.0/en/oidc-scopes-profile#read-optional-email-claims);
  Microsoft lo emette solo quando la registrazione dell'app abilita quel claim
  facoltativo.

Tutti i profili con redirect richiedono credenziali per client riservato a
runtime, una PublicOrigin HTTPS fissa e percorsi di callback derivati
`/auth/oidc/callback/{providerId}`. La convalida accetta solo token ID RS256
firmati con un payload ben formato (`exp`/`iat`/`nbf` numerici, anche
frazionari) e, con più audience, `azp` uguale al ClientId. Il segreto client
ES256 di Apple è una credenziale distinta. Configura
esplicitamente le audience dei client web e nativi. L'accesso Microsoft non
richiede autorizzazioni Graph. Il consenso OAuth per la casella di posta
rimane separato. Un corpo della callback oltre 32 KiB viene rifiutato durante la lettura, che
la richiesta ne dichiari o no la lunghezza.

Un logout avviato dal provider (front-channel o back-channel) non è supportato: la sessione
del prodotto prosegue finché termina o il tuo codice la revoca.

## Verifiche e limiti

Esiste uno scopo separato Reauthenticate. Vedi [riautenticazione dedicata](/tasselli-dotnet/0.41.0/en/action-confirmation#oidc-only-users-dedicated-reauthentication)
per l'abilitazione esplicita della funzionalità dell'emittente, l'identità
collegata attesa, la verifica corrente di sessione e operazione, il claim
firmato auth_time e l'integrazione con StepUp primario monouso. Le operazioni
ordinarie Login e Link mantengono la semantica esistente. La funzionalità
è disattivata per tutti i provider per impostazione predefinita. I test con
emittenti controllati non certificano i profili reali dei provider.
`AddTasselliOidc` registra anche un
`IReauthenticationProviderCatalog` con gli ID dei provider il cui
`SupportsReauthentication` è true. Lo legge solo lo
[stato di autenticazione](/tasselli-dotnet/0.41.0/en/identity-http#read-the-authentication-state),
insieme a `ILoginProviderLinks` del prodotto, per elencare i provider con cui un utente può
riautenticarsi.

Le fixture HTTPS con emittenti controllati esercitano la discovery e il recupero
effettivo delle JWKS, lo scambio di token firmati, PKCE, la POST del modulo
Apple, firme, emittente, audience o nonce non validi, stato, correlazione,
associazione al browser, scadenza, consumo concorrente e rifiuto da parte
del prodotto. Progetti indipendenti che usano i pacchetti compilano l'API
pubblica di registrazione. Gli archivi del prodotto richiedono verifiche
separate per unicità su PostgreSQL, rollback, ammissione corrente, consumo
atomico dell'intento e concorrenza tra credenziali e sessioni. Le fixture
non dimostrano l'interoperabilità con Google, Apple o Microsoft reali.

La verifica locale comprende 22 test OIDC e di firma Apple. L'accettazione
dell'intera famiglia ha superato 399 test con il solo SDK e 11 con PostgreSQL,
una build Release senza warning, formattazione, analizzatori a livello info,
import inutilizzati e layout, 28 archivi di pacchetti e verifiche indipendenti
di progetti che usano i pacchetti, strumenti e documentazione. La CI verifica
separatamente il sorgente e il tag pubblicati. L'adozione e l'integrazione
nel prodotto richiedono operazioni esplicite.

Consulta i riferimenti per [integrazione OIDC ufficiale](https://learn.microsoft.com/en-us/aspnet/core/security/authentication/configure-oidc-web-authentication?view=aspnetcore-10.0),
[autenticazione Apple](https://developer.apple.com/documentation/signinwithapple/authenticating-users-with-sign-in-with-apple),
e [protocollo OIDC Microsoft](https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc).

## Scambio di token nativi e BFF autenticati

Funzionalità disponibile. Queste API
non includono il frontend, la configurazione delle console dei provider o
le prove di accettazione su dispositivi fisici.

I token degli SDK nativi usano un punto d'ingresso separato. La callback
web esistente continua ad accettare solo il flusso con codice correlato e a
rifiutare token ID o di accesso in ingresso. Capacitor può anche usare un
browser di sistema, PKCE e universal link o app link verificati. Lo scambio
di token SDK è una topologia aggiuntiva. La pagina di accesso Google deve
rimanere fuori dalla WebView.

Configura audience native e parti autorizzate sui profili attendibili dei
provider.

```csharp
var apple = new OidcProvider("apple", OidcProviderProfile.Apple,
    "com.example.app.web", new Uri("https://app.example.test"))
{
    PublicPathBase = "/api",
    NativeClients =
    [
        new("ios", ["com.example.app"])
        {
            NonceMode = OidcNonceMode.Sha256Hex,
        },
    ],
};
var google = new OidcProvider("google", OidcProviderProfile.Google,
    webClientId, new Uri("https://app.example.test"))
{
    NativeClients =
    [
        new("ios", [webClientId, iosClientId])
        {
            ValidAuthorizedParties = [iosClientId, webClientId],
            NonceMode = OidcNonceMode.Raw,
        },
    ],
};
services.AddTasselliOidc(apple, google);
```

Per impostazione predefinita `NativeClients` è vuoto. La proprietà
`ValidAudiences` di ciascun profilo è una lista non vuota di valori consentiti,
con distinzione tra maiuscole e minuscole. Tutte le audience del token devono
essere approvate. Se sono più di una, è obbligatorio `azp`. Una lista
`ValidAuthorizedParties` non vuota richiede sempre `azp`, che deve comparire
nella lista. Se la lista è vuota, `azp` resta facoltativo con una sola audience
e, quando presente, deve comparire nella lista delle audience. Usa gli ID client esatti assegnati al
tuo prodotto ed escludi le audience lette dalla richiesta o da token ancora
da convalidare. L'audience del flusso web con codice rimane il `ClientId`
originale. Microsoft mantiene l'emittente della directory configurata
esplicitamente. Rifiuta tenant arbitrari ed escludi l'uguaglianza dell'email
come criterio per unire identità di provider diversi.

Procedi da una POST HTTPS con JSON gestita dal prodotto, dopo il controllo
CSRF o di ammissione del client nativo.

1. Crea un `OidcLoginContext` attendibile e recupera dallo stato persistente
   del BFF l'associazione casuale all'accesso in sospeso di quel client.
   `clientBinding` deve avere almeno 256 bit di entropia (43 caratteri
   base64url) e restare associato allo stesso accesso del browser o dell'app.
   Un UserId anonimo o un campo JSON liberamente inviato non sono validi.
2. Chiama `BeginNativeAsync(http, provider, "ios", context, clientBinding)`.
   Restituisci la `OidcNativeChallenge` risultante (ID, nonce grezzo e scadenza
   UTC) in una risposta no-store. Tasselli salva un intento di cinque minuti
   tramite `IOidcLoginIntentStore` esistente. Il flusso non fornisce un nuovo
   schema di produzione o un fallback in memoria.
3. Passa all'SDK il nonce secondo la convenzione configurata. `Raw` confronta
   il nonce direttamente. `Sha256Hex` confronta l'hash SHA-256 del nonce grezzo
   UTF-8 in esadecimale minuscolo. Alcuni SDK eseguono l'hash automaticamente.
   Configura la convenzione effettivamente firmata nel token ID ed evita di
   calcolare l'hash due volte. Il confronto non prevede fallback tra nonce
   grezzo e hash.
4. Invia `OidcNativeTokenExchange(ChallengeId, Nonce, IdToken)` con una POST
   attraverso il BFF. Recupera la stessa associazione gestita dal server,
   seleziona lo stesso profilo nativo configurato e chiama
   `CompleteNativeAsync`. Tieni token e nonce fuori da URL e log.

Il bridge convalida discovery e JWKS su HTTPS, firme RS256, emittente esatto,
client e parte autorizzata approvati, durata, claim temporali interi e nonce
prima di consumare atomicamente l'intento associato. La rotazione delle chiavi
usa la configurazione in cache e il meccanismo di aggiornamento di IdentityModel.
Un aggiornamento già in corso può richiedere un nuovo tentativo di scambio.
Un token non valido o un'associazione non corrispondente non consuma un altro
tentativo. L'associazione dell'intento incorpora profilo, policy delle
audience, convenzione del nonce, nonce e associazione al client. Se la
configurazione cambia, serve un nuovo tentativo. Tra scambi concorrenti
validi ne riesce uno solo. Un errore di completamento del prodotto consuma
il tentativo e richiede un nuovo accesso, come nella callback web. Limita le
richieste di avvio e scambio ed elimina gli intenti scaduti nell'archivio
del prodotto.

`CompleteNativeAsync` chiama la stessa `IOidcLoginCompletion` e la stessa
autorità di riautenticazione dedicata del flusso web. Non imposta cookie né
esegue redirect. Il prodotto o il BFF gestisce la sessione locale restituita
o il passaggio monouso, applicando gli stessi controlli correnti per
ammissione dell'utente, collegamento, MFA, audit e unicità dell'account.
Per la riautenticazione occorre abilitare esplicitamente la funzionalità
del provider e l'SDK deve ottenere un `auth_time` firmato e recente per la
stessa identità collegata. Un vecchio token SDK in cache o un `amr: mfa`
del provider non dimostra la riautenticazione o l'MFA locale. Il flusso
propaga l'annullamento e oscura gli altri errori di scambio, escludendo
eccezioni del provider e token. I gestori delle route del prodotto devono
continuare a mappare gli errori a risposte HTTP di dimensioni limitate e
applicare limiti a stream e corpo, anche alle richieste chunked.

### Origine API privata, cookie pubblici del BFF e callback

Sono supportate due configurazioni.

- Un reverse proxy attendibile convenzionale può usare il middleware ASP.NET
  per gli header di forwarding, con proxy o reti noti e fissi, prima
  dell'autenticazione. Il middleware ripristina l'host HTTPS pubblico e
  il percorso base. Evita di accettare globalmente header di forwarding
  arbitrari.
- Una pipeline riservata al BFF può installare `UseTasselliOidcBff` prima
  dell'autenticazione.

```csharp
app.UseTasselliOidcBff(
    new OidcBffOptions(new Uri("https://app.example.test"), "/api"),
    authenticateProxy: (http, cancellationToken) =>
        proxyCredentials.VerifyAsync(http, cancellationToken));
app.UseAuthentication();
```

Il delegate obbligatorio verifica la provenienza server-to-server, per
esempio tramite mTLS o una credenziale di servizio autenticata del BFF.
Origin/Host/X-Forwarded-* e i cookie del browser non autenticano il proxy.
Il middleware blocca ogni richiesta a valle sulla pipeline finché il
controllo non riesce, poi applica solo l'origine pubblica e il prefisso fissi
configurati. Ignora i valori forwarded-host forniti dal chiamante. Proteggi
questo trasporto con una rete privata e una connessione TLS, tenendo la
credenziale del proxy fuori dal browser. Se solo alcune route passano dal BFF,
installa il middleware sul loro ramo, includendo avvio, scambio e callback.

Il BFF rimuove `/api` prima di inoltrare la richiesta e trasmette l'header
Origin originale, la query o il corpo del modulo e i singoli header Set-Cookie.
`PublicPathBase` del provider deve corrispondere alle opzioni del BFF. La
callback pubblica diventa
`https://app.example.test/api/auth/oidc/callback/apple`.
Il gestore API continua a corrispondere a `/auth/oidc/callback/apple`.
Configura dal provider esattamente la callback pubblica. I cookie di
correlazione, nonce e intento sono Secure/HttpOnly, con percorso radice e
validi per il solo host. Con il BFF, il loro host è `app.example.test`.
Evita di seguire i redirect del provider dal server e di accorpare gli
header Set-Cookie. Conserva il comportamento SameSite della POST cross-site
del modulo Apple. Se il cookie di correlazione manca o non corrisponde,
la richiesta fallisce prima del completamento del prodotto. Per i provider fissi i
cookie di correlazione e nonce hanno i nomi di ASP.NET Core; vedi
[i cookie che un BFF inoltra](/tasselli-dotnet/0.41.0/en/bff-authentication#forward-the-tasselli-cookies-and-headers).

La porta di completamento del prodotto registra un risultato locale
associato al client. Il BFF può riscattarlo tramite il ContextId originale
in sospeso e impostare i propri cookie di sessione. Mantieni token e principal
grezzi del provider fuori dai redirect e accetta come credenziale di
completamento solo risultati associati al client. Tra le istanze API
continuano a servire chiavi Data Protection condivise e intenti persistenti
a consumo atomico.

Consulta i riferimenti di protocollo per [topologia OAuth nativa](https://www.rfc-editor.org/rfc/rfc8252),
[convalida del token ID Google nel backend](https://developers.google.com/identity/sign-in/web/backend-auth),
e [autenticazione Apple lato server](https://developer.apple.com/documentation/signinwithapple/authenticating-users-with-sign-in-with-apple).

## Conservare e revocare i token del provider

Funzionalità disponibile. Tutto qui è opt-in: un provider con il
valore predefinito `TokenRetention.None` scarta i token del provider esattamente come
prima, e un host che non registra alcun sink non vede alcun cambiamento di
comportamento, log o output sul wire.
Il progetto è la [RFC 0009](https://github.com/fabricatorsltd/tasselli-dotnet/blob/main/docs/rfcs/0009-provider-tokens.md).

Alcuni prodotti devono agire sul grant del provider dopo l'accesso: eliminare un
account Apple (l'App Store Review Guideline 5.1.1(v) richiede di revocare i token di
Sign in with Apple della persona), chiudere il grant quando una persona scollega
Google, o chiamare in seguito un'API del provider. Tasselli consegna i token di un
login o di un collegamento completato a un sink che scrivi tu, e offre una sola
chiamata, `IProviderTokenRevocation`, che revoca un token presso qualsiasi provider
con cui effettua l'accesso. Per impostazione predefinita Tasselli non conserva i
token: li tieni nel tuo store e chiami la revoca dal tuo codice di cancellazione e
di scollegamento (vedi
[la procedura di eliminazione di un account Apple](/tasselli-dotnet/0.41.0/en/mobile-authentication#delete-an-account-that-signed-in-with-apple)).
Un secondo opt-in, [lo store dei grant](/tasselli-dotnet/0.41.0/en/oidc-login#let-tasselli-keep-and-revoke-the-grants), conserva solo
il materiale di revoca, cifrato, lo associa al soggetto locale e lo revoca per te
alla cancellazione e allo scollegamento.

### Scegliere cosa conservare

`OidcProvider.TokenRetention` e `ExternalProviderDriver.TokenRetention` accettano uno
di questi valori:

| Valore | Il sink riceve |
| --- | --- |
| `None` (predefinito) | Nulla. Nessun sink viene risolto. |
| `Revocation` | Il refresh token, oppure l'access token quando il provider non ha emesso un refresh token e la risposta non aveva `expires_in`. Un access token di breve durata viene scartato, perché una volta scaduto non è materiale di revoca, e contato come `no-token`. |
| `ApiAccess` | Entrambi i token, la scadenza dell'access token e gli scope concessi (gli scope richiesti quando la risposta non ne elenca). |

```csharp
services.AddTasselliOidc(
    new OidcProvider("apple", OidcProviderProfile.Apple,
        "com.example.web", new Uri("https://app.example.test"))
    {
        TokenRetention = ProviderTokenRetention.Revocation,
    },
    new OidcProvider("google", OidcProviderProfile.Google,
        googleWebClientId, new Uri("https://app.example.test"))
    {
        TokenRetention = ProviderTokenRetention.Revocation,
    });
services.AddScoped<IProviderTokenSink, MyTokenSink>();
services.AddSingleton<IOidcClientSecretSource, AppleSecrets>();
```

Un valore fuori dai limiti (un token da 1 a 16.384 caratteri senza caratteri di
controllo, al massimo 64 scope della consueta grammatica degli scope) viene scartato da
solo e contato come `invalid`; gli altri membri vengono comunque consegnati. La
conservazione è una proprietà del provider o del driver e mai della definizione
runtime fornita dal prodotto. Un provider con conservazione diversa da `None` richiede
almeno un `IProviderTokenSink` registrato: altrimenti l'host non si avvia.

### Ricevere i token in un sink

```csharp
public interface IProviderTokenSink
{
    Task AcceptAsync(ProviderTokens tokens, CancellationToken cancellationToken);
}
```

Ogni sink registrato viene chiamato nell'ordine di registrazione, ciascuno con la
propria gestione delle eccezioni, una volta per ogni login o collegamento completato,
nella richiesta:

| Flusso | Scopo | I sink vengono eseguiti |
| --- | --- | --- |
| Redirect, provider fisso o runtime | Login, Link | Dopo che `IOidcLoginCompletion.CompleteAsync` o `IExternalLoginCompletion.CompleteAsync` è tornato, prima del redirect |
| Nativo (vedi [la guida nativa](/tasselli-dotnet/0.41.0/en/mobile-authentication#keep-provider-tokens-from-a-native-login)) | Login, Link | Dopo che il completamento è tornato e il codice, se presente, è stato riscattato |
| Qualsiasi | Reauthenticate | Mai |
| Qualsiasi | Il completamento ha lanciato un'eccezione | Mai; i token vengono scartati |

"Completato" significa che il tuo completamento ha accettato l'identità, non che esista
una sessione: con l'identità di Tasselli la sessione viene emessa più tardi dalla route
di conclusione, forse dopo un secondo fattore, e un'identità non collegata passa prima
dalla registrazione. Una risposta senza nulla da consegnare non chiama alcun sink.
Un'eccezione in un sink viene contata come `sink-failed` e non fa mai fallire il login.
Ogni sink riceve un token di cancellazione con un budget di 10 secondi proprio, non
quello della richiesta: un client che si disconnette dopo che il completamento è
tornato non interrompe la consegna. Un sink lento ritarda il redirect o la risposta
nativa, quindi scrivi e ritorna.

`ProviderTokens` ha questi membri:

| Membro | Significato |
| --- | --- |
| `Account` | `ProviderAccountKey(ProviderId, Issuer, Subject)`, la stessa tripla con cui `ILoginProviderLinks` indicizza i collegamenti. Un provider runtime porta anche `ExternalAccount`. |
| `OAuthClientId` | Il client OAuth esatto a cui i token sono stati emessi: il `ClientId` del provider per un login con redirect, il `CodeRedemptionClientId` del client nativo per un codice riscattato. Tasselli lo imposta dalla configurazione, mai da una richiesta o da un token. Conservalo invariato: la revoca è corretta solo quanto questo valore. |
| `Purpose`, `ContextId`, `Origin` | `Login` o `Link`, il tuo `OidcLoginContext.ContextId`, e `Redirect` o `NativeCode`. |
| `ReceivedAt` | Istante UTC della cattura. |
| `Subject` | L'`AuthenticationSubject` locale che il completamento ha risolto, quando lo ha indicato (sotto); altrimenti `null`. Non è una sessione aperta: il soggetto può ancora richiedere un secondo fattore, e la route di conclusione può ancora rifiutarlo, per esempio perché bloccato. |
| `RevealRefreshToken()`, `RevealAccessToken()` | I token, secondo la conservazione. Sono metodi e non proprietà, così un serializzatore o un log che destruttura l'oggetto non li legge mai. |
| `AccessTokenExpiresAt`, `Scopes` | Solo `ApiAccess`. `AccessTokenExpiresAt` è `null` quando la risposta non aveva `expires_in`, o ne aveva uno che non è un numero intero di secondi fino a dieci anni, caso che viene contato anche come `invalid`. Una scadenza `null` è sconosciuta, non "non scade". |

`ToString` è oscurato e nessuna proprietà contiene un token. Tasselli non inserisce mai
un token del provider in `AuthenticationProperties`, nel ticket, in un cookie, in una
riga di log, in un tag di activity o in una riga di audit, e nessuna route di Tasselli
ne restituisce uno. Conservali cifrati, non registrarli mai nei log e non restituirli
mai a un client.

Indica il soggetto, così il sink può sapere di chi sono i token. `ProviderTokenSubject`
è un servizio scoped, uno per richiesta. L'identità di Tasselli lo imposta sul proprio
percorso di login collegato. L'identità di Tasselli completa solo il Login, quindi un
completamento del prodotto che collega un account (`OidcLoginPurpose.Link`), e ogni
completamento nativo, che è del prodotto, devono impostarlo:

```csharp
public sealed class ProductLoginCompletion(
    ProviderTokenSubject tokenSubject /* ... your services */) : IOidcLoginCompletion
{
    public async Task CompleteAsync(
        ValidatedOidcLogin login, CancellationToken cancellationToken)
    {
        AuthenticationSubject subject = await LinkOrSignInAsync(login, cancellationToken);
        tokenSubject.Set(subject);
    }
}
```

`Set` accetta due volte lo stesso valore e lancia `InvalidOperationException` per un
valore diverso; da quel momento `ProviderTokens.Subject` è `null` per quella richiesta,
quindi nessuno dei due soggetti possiede i token. Quando l'identità di Tasselli risolve
un soggetto diverso da quello che il tuo codice ha indicato prima nella richiesta,
registra un avviso e il login prosegue senza soggetto per i token. Con lo store dei
grant e nessuna riga precedente per l'account, i token vengono allora salvati non
associati e il pruner li revoca dopo `UnboundLifetime`; per Google questo chiude l'intera
autorizzazione dell'utente per quel client. Senza una chiamata, `ProviderTokens.Subject`
è `null`: correla per `ContextId` oppure indicizza la riga con la chiave dell'account
finché la registrazione non termina.

### Mantenere un refresh token esistente

Un nuovo login per un account di cui conservi già i token non porta sempre un refresh
token. Un sink `Revocation` viene chiamato solo quando c'è qualcosa da conservare, quindi
un refresh token mancante non lo raggiunge mai. Un sink `ApiAccess` può ricevere un
access token senza refresh token: quando `RevealRefreshToken()` è `null` e ne hai già
uno per lo stesso account e `OAuthClientId`, mantienilo. Non revocare il token che un
nuovo login sostituisce: Google revoca l'intera autorizzazione di quell'utente e client
a ogni revoca, e la revoca di Apple è stata osservata chiudere più di un grant (vedi
sotto), quindi revocare il vecchio token potrebbe chiudere il nuovo.

### Accesso offline e utenti Google di ritorno

Apple restituisce un refresh token a ogni scambio del codice. Microsoft ne restituisce
uno quando gli `Scopes` del provider includono `offline_access`, ma non può essere
revocato (vedi sotto). Google restituisce un refresh token solo con
`access_type=offline`, e solo quando la persona dà il consenso. Un provider Google con
conservazione diversa da `None` aggiunge `access_type=offline` alla sua richiesta di
accesso, tranne in una richiesta di riautenticazione, che non cattura mai. Un utente
Google di ritorno che ha già dato il consenso non riceve alcun refresh token al successivo
scambio del codice, quindi attivare la conservazione su un provider Google esistente non
cattura nulla per chi ha già effettuato l'accesso. Un codice nativo di Google segue la
stessa regola; vedi
[riscattare un server auth code di Google](/tasselli-dotnet/0.41.0/en/mobile-authentication#redeem-a-google-server-auth-code).

`OidcProvider.ForceRefreshToken` (solo Google, predefinito `false`) aggiunge
`prompt=consent`, così Google mostra la schermata di consenso a ogni login ed emette di
nuovo un refresh token. È un costo visibile per ogni persona, quindi resta opt-in. Chi ha
già dato il consenso riceve altrimenti un refresh token solo quando lo dà di nuovo, per
esempio dopo aver revocato l'accesso dell'applicazione. Quando l'avvio chiede anche la
[scelta dell'account](/tasselli-dotnet/0.41.0/en/oidc-login#let-the-person-choose-the-account), come fa un
collegamento, la richiesta porta `prompt=select_account consent`.

### Revocare un token del provider

`IProviderTokenRevocation` è registrato da `AddTasselliOidc` e
`AddTasselliExternalProviders` e serve allo stesso modo provider fissi e runtime. È
scoped, quindi un servizio in background crea prima uno scope.

```csharp
ProviderTokenRevocationResult result = await revocation.RevokeAsync(
    new ProviderTokenRevocationRequest(
        account, oauthClientId, refreshToken, ProviderTokenType.RefreshToken),
    cancellationToken);
```

La chiamata non lancia mai eccezioni per una risposta del provider, un errore di rete o
un segreto mancante: ciascuno è un esito. Lancia `ArgumentException` per una richiesta
nulla o fuori dai limiti e `OperationCanceledException` per la cancellazione. La
chiamata non ritenta da sé e ha il timeout di 15 secondi del client HTTP e il limite di
1 MiB sul corpo; i nuovi tentativi spettano al chiamante.

| Esito | Significato | Cosa fare |
| --- | --- | --- |
| `Revoked` | Il provider ha accettato la richiesta (qualsiasi 2xx). | Elimina il token. |
| `AlreadyInvalid` | Il provider ha risposto 400 `invalid_token`: scaduto, revocato o sconosciuto. | Elimina il token. |
| `Unsupported` | Il provider non può revocare per progetto, oppure il client del token non può più autenticarsi: Microsoft; un client id uscito dalla configurazione di un provider fisso che autentica la revoca (né `ClientId` né un `CodeRedemptionClientId`, per Apple o per un adapter); un driver runtime senza endpoint di revoca e senza adapter; una definizione runtime il cui `ClientId` è cambiato, quando la revoca autentica il client (non per `RevocationAuthentication = None`). Google accetta il solo token, quindi qualsiasi client id revoca ancora. | Elimina il token, ma non dire alla persona che è stato revocato. |
| `Rejected` | Il provider ha rifiutato la richiesta: 400 o 401 con un altro errore OAuth (`ProviderError` contiene il codice), oppure un altro 4xx come 403 o 404 (senza codice). `invalid_grant` è `Rejected`, perché la RFC 6749 lo usa anche per un grant emesso a un altro client. | Mantieni il token e guarda `ProviderError`. |
| `Unavailable` | Un errore di rete, un timeout, 429, 503 o un altro 5xx (`RetryAfter` viene impostato da `Retry-After` su 429 e 503, al massimo un giorno), un redirect rifiutato, un segreto che non si è potuto leggere, un provider fisso che questo host non configura, una definizione o un driver runtime che non si è potuto risolvere, una chiave account il cui `ProviderId` non è il `ExternalAccount.LinkProviderId` o il cui `Issuer` non è quello della definizione (non viene inviato nulla), oppure un adapter che ha lanciato un'eccezione. | Mantieni il token e riprova più tardi. |

Un client id che esce dalla configurazione è definitivo per i suoi token: revocali prima
di rimuovere il `CodeRedemptionClientId` di un client nativo o di cambiare il `ClientId`
di una definizione runtime. Con lo store dei grant, ciascuna delle loro righe viene
eliminata come abbandonata alla revoca successiva, senza i nuovi tentativi che riceve
una risposta `Unavailable`.

`Revoked` significa che il provider ha accettato la richiesta. Per Apple questa non è la
prova che un grant sia terminato, come mostra la sezione successiva.

**Apple.** `https://appleid.apple.com/auth/revoke` è una costante fissata e accetta il
token, un `token_type_hint` e l'autenticazione del client con il client id della
richiesta e il suo segreto. Come osservato sul servizio di produzione di Apple il
2026-12-17, risponde 200 con corpo vuoto per un token sconosciuto, per un token già
revocato e per un token ancora valido inviato con un client id sbagliato che esiste
nello stesso team di sviluppo, e in quest'ultimo caso il token resta valido. Un client
id che non esiste risponde 400 `invalid_client`, che è `Rejected`. Quindi
`AlreadyInvalid` non si verifica mai per Apple, e la richiesta è corretta solo quanto il
client id che porta: invia invariato l'`OAuthClientId` che hai conservato da
`ProviderTokens`. Revocare l'access token o il refresh token di un grant chiude
entrambi. La revoca chiude l'autorizzazione di ogni client raggruppato sotto lo stesso
App ID primario, in entrambe le direzioni: revocare il grant web (services id) ha
rimosso l'applicazione dall'elenco delle app che usano Sign in with Apple della
persona, e revocare un refresh token nativo (bundle id) ha chiuso gli altri grant
nativi e il grant web della stessa persona (registrato il 2026-12-17). Revoca comunque
il token di ogni client che conservi: una seconda chiamata costa una richiesta e Apple
risponde 200 per un token già revocato.

**Google.** `https://oauth2.googleapis.com/revoke` è una costante fissata e accetta il
solo token: Tasselli non invia né un hint né l'autenticazione del client. Come osservato
il 2026-12-17 con un account Google Workspace e il client web, risponde 200 per un token
valido e 400 `invalid_token` per uno revocato o sconosciuto, che è `AlreadyInvalid`.
Revocare uno dei due token chiude l'intera autorizzazione di quell'utente per quel
client, inclusi i token degli scambi di codice precedenti, e al successivo accesso
compare di nuovo la prima schermata di consenso. Un access token scaduto non è stato
provato.

**Microsoft.** Entra ID non ha una revoca per singolo grant, quindi un provider
Microsoft fisso risponde `Unsupported`. Microsoft Graph `revokeSignInSessions`
disconnette un utente da ogni applicazione e non è ciò che fa questa chiamata. La
conservazione `Revocation` su un provider Microsoft viene rifiutata all'avvio, a meno
che non sia impostato `AllowUnrevocableRetention`, perché nulla di ciò che conserva
potrebbe essere revocato; `ApiAccess` è consentito.

### Segreti dei client per ogni client id OAuth

Il client id OAuth di un client nativo può differire da quello del client web: un
bundle id Apple rispetto a un services id Apple. `IOidcClientSecretSource` ha un secondo
membro per il bundle id:

```csharp
Task<string> GetAsync(
    string providerId, string oauthClientId, CancellationToken cancellationToken);
```

Tasselli chiama il membro esistente quando il client id coincide con il `ClientId` del
provider e il nuovo per qualsiasi altro. I codici nativi di Google vengono riscattati
con il client id web, quindi usano il membro esistente. L'implementazione predefinita
lancia `NotSupportedException`, così una sorgente non risponde mai con il segreto del
client web per un altro client; l'eccezione viene contata come `secret-unavailable` per
una cattura e risponde `Unavailable` per una revoca. Le implementazioni esistenti
compilano e si comportano come prima. `ConfigurationOidcClientSecretSource` legge il
nuovo membro da `OidcClientSecretOptions.ClientSecretsByClient`, id del provider, poi
client id, poi segreto, con le stesse regole sui segreti. I segreti di Apple sono JWT di
breve durata, quindi gli host Apple implementano la sorgente con
`AppleClientSecret.Create`, una volta per client id:

```csharp
public sealed class AppleSecrets(AppleSigningKey key, TimeProvider clock)
    : IOidcClientSecretSource
{
    public Task<string> GetAsync(string providerId, CancellationToken ct) =>
        Task.FromResult(Create("com.example.web"));

    public Task<string> GetAsync(
        string providerId, string oauthClientId, CancellationToken ct) =>
        oauthClientId == "com.example.app"
            ? Task.FromResult(Create(oauthClientId))
            : throw new InvalidOperationException("Unknown OAuth client.");

    private string Create(string clientId) =>
        AppleClientSecret.Create(
            key.TeamId, clientId, key.KeyId, key.Key,
            clock.GetUtcNow(), TimeSpan.FromMinutes(10));
}
```

### Driver runtime e adapter con chiave

Un provider runtime conserva i token quando il suo driver attendibile lo prevede. I
nuovi membri di `ExternalProviderDriver` sono:

| Membro | Predefinito | Significato |
| --- | --- | --- |
| `TokenRetention` | `None` | Come per i provider fissi. La definizione non lo imposta mai. |
| `RevocationEndpoints` | vuoto | Gli endpoint esatti che la strategia RFC 7009 integrata può chiamare; al massimo 32, ciascuno dentro una voce elencata in `RevocationOrigins`. |
| `RevocationOrigins` | vuoto | Origin HTTPS senza percorso; al massimo 32. Un driver che elenca solo origin richiede un adapter con chiave. |
| `RevocationAuthentication` | `ClientSecretPost` | `ClientSecretPost`, `ClientSecretBasic` o `None` (solo il token). `None` viene rifiutato per il `ClientAuthentication` dell'endpoint token del driver. |
| `AllowUnrevocableRetention` | `false` | Avvia un driver che conserva token e non può revocarli, con un avviso all'avvio. |

Una definizione OAuth 2 può portare `RevocationEndpoint`, che deve coincidere con una
voce del driver. Per un driver OIDC il `revocation_endpoint` scoperto viene usato solo
quando coincide con una voce di `RevocationEndpoints`; qualsiasi altro valore risponde
`Unavailable`, viene contato e registrato nel log, e non fa mai fallire un login. La
revoca risolve la definizione corrente tramite `IExternalProviderSource` e procede solo
quando il suo driver, il namespace del client e il `ClientId` corrispondono ancora
all'account e al client id della richiesta. Poi legge il segreto del binding corrente da
`IExternalProviderSecretSource`. Un segreto ruotato dello stesso client revoca ancora, e
una definizione disabilitata revoca ancora, quindi disabilitare un provider non ferma la
pulizia; una sorgente che restituisce `null` per i provider disabilitati dà quindi
`Unavailable`.

Un provider con una propria API di revoca registra un `IProviderTokenRevocationAdapter`,
con chiave l'id del provider fisso o l'id del driver runtime. Un adapter ha la
precedenza sulla strategia integrata:

```csharp
public interface IProviderTokenRevocationAdapter
{
    Task<ProviderTokenRevocationResult> RevokeAsync(
        ProviderTokenRevocationContext context, CancellationToken cancellationToken);
}
```

Il contesto porta la `Request`, la `Definition` runtime (`null` per un provider fisso),
`ClientSecretAsync` per il segreto del client della richiesta, e `Client`, un
`HttpClient` vincolato alle `RevocationOrigins` del driver e ai suoi
`RevocationEndpoints` quando ne elenca. `Client` lancia `InvalidOperationException` per
un provider fisso e per un driver senza origin di revoca: in quel caso la destinazione
spetta all'adapter. Un'eccezione di un adapter, o un esito non definito, è
`Unavailable`. Il contesto è solo lato server: non metterlo mai in JSON per il client o
nei log. Tasselli non fornisce adapter; la
[guida ai provider runtime](/tasselli-dotnet/0.41.0/en/runtime-external-login#revoke-provider-tokens-with-a-keyed-adapter)
ne mostra uno per GitHub.

### Lasciare che Tasselli conservi e revochi i grant

Lo store dei grant è il secondo opt-in della RFC 0009: invece di scrivere un sink e un
partecipante alla cancellazione, registri una sola chiamata. Conserva il materiale di
revoca di ogni account esterno, lo associa al soggetto locale, lo revoca quando il
soggetto viene cancellato o scollega il provider, e ritenta una revoca fallita. Nulla
cambia per un host che non la chiama.

```csharp
builder.Services.AddTasselliProviderGrantStore<AppDbContext>(options =>
{
    // options.UnboundLifetime = TimeSpan.FromHours(1);   // 5 minutes to 1 day
    // options.DeleteUnrevokedOnErasure = false;
    // options.MaximumUnlinkAttempts = 12;                // 1 to 100
});
```

La chiamata è generica nel contesto che contiene le tabelle di identità, come le altre
registrazioni di Entity Framework. Applica `ProviderGrantConfiguration` (uno schema
facoltativo, la tabella `provider_grants`) a quel contesto e genera la tua migrazione:
Tasselli non ne fornisce. L'avvio fallisce senza `AddTasselliIdentity` e un
`StrongAuthenticationOptions.Authority` valido, un `ISecretProtector`, un
`IAuthenticationStateProtector`, un `IProviderTokenRevocation` (registrato da
`AddTasselliOidc` e `AddTasselliExternalProviders`), un `IDbContextFactory` del
contesto, un contesto che mappa `provider_grants` e l'audit di autenticazione, o con
opzioni fuori dai limiti. Quando l'identità di Tasselli effettua l'accesso con un
provider esterno, l'avvio fallisce anche se `UnboundLifetime` non supera di almeno
cinque minuti `TasselliIdentityOptions.OidcRegistrationLifetime`, così il grant di una
persona che sta ancora registrandosi non viene revocato prima che la registrazione possa
associarlo. Lo store è esso stesso un `IProviderTokenSink`, quindi soddisfa anche il
controllo di avvio di un provider con conservazione, e si combina con un sink tuo:
vengono chiamati entrambi, nell'ordine di registrazione.

| Cosa | Come |
| --- | --- |
| Righe | Una riga per authority, account del provider e client id OAuth. Un account Apple che ha effettuato l'accesso sul web (services id) e nell'app (bundle id) ha due grant presso Apple e due righe; un login sostituisce solo la riga del proprio client. |
| Cosa viene conservato | Il refresh token, oppure un access token senza scadenza. Mai un token che scade, e mai un access token sopra un refresh token conservato: lo scambio del codice di un utente Google di ritorno non ne porta. Il token, l'emittente, il subject del provider e il namespace dell'account runtime sono protetti con `ISecretProtector` sotto lo scope dell'authority e dell'id del provider; la tabella non contiene alcun subject del provider in chiaro, né email né nome. L'account viene cercato con un HMAC-SHA256 dell'id del provider, dell'emittente e del subject sotto una chiave casuale che il primo nodo crea e conserva in una riga della stessa tabella, avvolta con `ISecretProtector`, così chi legge il database non può ricalcolarlo da un id pubblico come l'id utente di GitHub. Ogni processo avvolge di nuovo quella riga con la chiave di Data Protection corrente alla prima lettura, quindi la rotazione delle chiavi non la lascia isolata. Una chiave di Data Protection deve raggiungere ogni nodo prima di diventare attiva, come avviene con le impostazioni predefinite del key ring: una riga avvolta con una chiave che gli altri nodi non hanno ancora rende illeggibile la ricerca dell'account per tutta la flotta, non per un solo grant. Un nodo che non la legge non revoca né elimina nulla: il suo pruner aspetta e una cancellazione mantiene le righe e chiede una riesecuzione. Non eliminare mai quella riga, perché senza di essa le righe esistenti non si possono più trovare né verificare. Una riga mancante mentre restano grant conta come illeggibile: nessun nodo crea una nuova chiave, un login non conserva nulla, `BindAsync` e `ReplaceAsync` lanciano `InvalidOperationException`, e le righe aspettano che la riga venga ripristinata da un backup. |
| Sostituzione | Un nuovo login per lo stesso account e client sostituisce il materiale di quella riga. Il token sostituito non viene mai revocato, perché Google chiude l'intero grant a ogni revoca e la revoca di Apple chiude l'autorizzazione dell'utente per il client, quindi revocare il vecchio token potrebbe chiudere il nuovo grant. I driver dei provider runtime seguono la stessa regola, perché Tasselli non può sapere se un altro provider chiude un solo token o l'intero grant: un token sostituito vive finché scade presso il provider. Un login che non indica alcun soggetto mantiene un'associazione esistente, e una riga messa in coda per la revoca da uno scollegamento torna attiva. |
| Host che aggiornano i token | Chiama `IProviderGrantStore.ReplaceAsync(account, oauthClientId, token, type, ct)` dopo un refresh, altrimenti lo store può revocare un token che il provider ha già sostituito. Una riga che non esiste viene lasciata stare. Una scrittura in conflitto con un'altra scrittura sulla riga la rilegge; dopo cinque conflitti di seguito la chiamata lancia `DbUpdateConcurrencyException`, quindi riprovala. |

**Associazione.** Una riga viene associata al soggetto locale quando
`ProviderTokens.Subject` è impostato al momento della scrittura: il percorso collegato
dell'identità di Tasselli lo imposta, e un completamento del prodotto che accede o
collega chiama `ProviderTokenSubject.Set`. La registrazione che segue un login non
collegato dell'identità di Tasselli associa le righe che ha lasciato
(`ContinueLoginAsync` chiama `IProviderGrantStore.BindAsync`), e un prodotto che
conclude una registrazione fuori dall'identità di Tasselli chiama lui stesso
`BindAsync(account, subject, ct)`. Viene associata ogni riga attiva dell'account, anche
una ancora associata a un proprietario precedente: la registrazione ha reso l'account
del provider del nuovo soggetto, quindi un'associazione lasciata da una cancellazione che
non ha potuto revocare, o da un collegamento rimosso fuori dalla route di scollegamento,
passa a lui. Una riga in coda per la revoca resta in coda.

- Una riga di Login che resta non associata per `UnboundLifetime` viene revocata ed
  eliminata dal pruner: la persona non ha concluso, e un grant senza proprietario è ciò
  che lo store esiste per evitare.
- Un **Link** che non indica alcun soggetto non viene salvato: viene contato su
  `tasselli.provider_grants.unbound_link` e registrato nel log una volta per provider e
  ora. Un completamento di Link del prodotto deve chiamare `ProviderTokenSubject.Set`;
  una chiamata mancante si nota al primo collegamento nei test.

**Cancellazione.** Lo store registra un partecipante alla cancellazione del soggetto
chiamato `tasselli.provider-grants`, store `provider_grants`, alla fase Product. Revoca
ogni riga associata al soggetto, ogni client di ogni account:

| Risposta del provider | Riga | Codice di audit |
| --- | --- | --- |
| `Revoked`, `AlreadyInvalid` | Eliminata | `Authentication.ProviderGrantRevoked` |
| `Unsupported` (Microsoft, un driver senza revoca, un client rimosso dalla configurazione) | Eliminata, perché nulla è stato revocato | `Authentication.ProviderGrantAbandoned` e il segnale sotto |
| `Rejected`, `Unavailable` | Mantenuta | `Authentication.ProviderGrantRevocationFailed` |
| Una riga il cui payload non si può leggere (la chiave di Data Protection che lo proteggeva non c'è più, o la riga è stata alterata) mentre la chiave dell'hash dell'account si legge | Eliminata, perché il soggetto sta per sparire; riportata solo come `Deleted` | `Authentication.ProviderGrantAbandoned` e il segnale sotto |
| Ogni riga del soggetto, mentre la chiave dell'hash dell'account non si legge o la sua riga manca | Mantenuta, anche con `DeleteUnrevokedOnErasure`; l'esecuzione riporta `Partial` con `RerunAfter` di sei ore | Nessuno |

Un'esecuzione che ha mantenuto righe riporta `Partial` con `Pending` impostato alle
righe mantenute e `RerunAfter` impostato al `RetryAfter` più lungo inviato da un
provider, almeno cinque minuti. Il partecipante non lancia eccezioni per un errore del
provider, quindi `StopProductsAfterFailure` non trattiene i partecipanti di prodotto
successivi per un'interruzione che riguarda solo questo store. L'esecuzione è
`Incomplete`: eseguila di nuovo con lo stesso `ErasureId` dopo il ritardo. Un host che
preferisce un'esecuzione completa a un'interruzione del provider imposta
`DeleteUnrevokedOnErasure`: le righe per cui un provider ha risposto `Rejected` o
`Unavailable` vengono allora eliminate, registrate nell'audit come abbandonate,
segnalate e contate come eliminate. Non raggiunge le righe mantenute mentre la chiave
dell'hash dell'account non si legge: i loro payload potrebbero essere ancora revocabili
da un nodo che la legge, quindi aspettano la riesecuzione. Cancellare un account Apple,
come scollegare Apple su una superficie, chiude il consenso Sign in with Apple
dell'app su ogni client raggruppato sotto lo stesso App ID primario.

**Scollegamento.** Dopo il commit di `DELETE /auth/identity/login-providers/{providerId}` e
l'emissione del suo evento, la route mette in coda la revoca delle righe del
soggetto per quel provider
(`IProviderGrantStore.QueueRevocationAsync(subject, providerId, ct)`) e sveglia il
pruner. La route non effettua alcuna chiamata in uscita e la sua risposta non cambia
mai: un errore nella messa in coda viene registrato nel log. `SecurityEvent.ProviderId`
porta l'id del provider scollegato su `LoginProviderUnlinked`, così un prodotto che
conserva i propri token può revocare da un osservatore.

**Il pruner.** `AddTasselliIdentity` registra il servizio ospitato; non fa nulla finché
lo store non è registrato. Un ciclo per nodo prende fino a 100 righe scadute per
passata, ogni cinque minuti o quando è stata messa in coda una revoca, e di nuovo subito
finché una passata ne trova altre. Ogni passata crea uno scope di dependency injection,
quindi una sorgente di segreti scoped, una sorgente di provider runtime o un adapter di
revoca si risolve come in una richiesta. Un nodo si assegna una riga con un
aggiornamento condizionale della sua scadenza (un lease di 15 minuti) prima di chiamare
il provider, così due nodi non revocano una riga nella stessa passata. Un tentativo
fallito viene ritentato dopo un minuto, raddoppiando fino a sei ore, o dopo il
`RetryAfter` del provider quando è più lungo, fino a `MaximumUnlinkAttempts`; l'ultimo
fallimento elimina la riga come abbandonata. Una riga che non riesce a leggere non viene
mai eliminata: viene segnalata, mantenuta e riprovata dopo sei ore, così un nodo con un
key ring sbagliato non può distruggere ciò che un altro nodo può ancora leggere. La sua
riga di errore viene scritta una volta per provider e ora, e quella per una chiave
dell'hash dell'account che il nodo non legge una volta l'ora, così un key ring perso non
le ripete a ogni passata; il segnale viene comunque emesso per ogni riga. Un login i cui
token non si possono salvare per lo stesso motivo registra un avviso con l'id del
provider, una volta l'ora, e la cattura lo conta come `sink-failed`. Un login che
arriva mentre il pruner sta revocando la stessa riga mantiene la riga con il suo nuovo
token, ma la revoca già inviata può chiudere il grant presso il provider (Google chiude
l'intero grant), quindi il token salvato può essere già morto: la sua revoca successiva
risponde `AlreadyInvalid` ed elimina la riga.

**Audit, segnale e contatori.** Ogni scrittura ed eliminazione è una riga
`authentication_audit` con solo il codice, concatenata come le altre, con il soggetto
quando la riga è associata: `Authentication.ProviderGrantStored`,
`Authentication.ProviderGrantRevoked`, `Authentication.ProviderGrantRevocationFailed`
(ogni tentativo fallito di una revoca per cancellazione o scollegamento) e
`Authentication.ProviderGrantAbandoned`. Un'associazione che passa una riga a un
soggetto, tramite `BindAsync` o tramite un login che indica un altro soggetto, scrive
`Authentication.ProviderGrantStored` con la chiave del nuovo soggetto; quando la riga
apparteneva a un soggetto precedente, lo store registra anche nel log che è stata
spostata, con il solo id del provider. Una riga eliminata senza una revoca emette anche
[il segnale](/tasselli-dotnet/0.41.0/en/intrusion-detection#provider-token-signals)
`tasselli.provider-token.abandoned`. I contatori
`tasselli.provider_grants.pending` e `tasselli.provider_grants.unbound_link` sono nella
[guida all'osservabilità](/tasselli-dotnet/0.41.0/en/observability#provider-token-counters).

### Controlli all'avvio

La registrazione fallisce con `ArgumentException` quando:

- `ForceRefreshToken` è impostato su un provider che non è Google, o la cui
  conservazione è `None`;
- un provider Microsoft fisso ha la conservazione `Revocation` e
  `AllowUnrevocableRetention` non è impostato;
- il `CodeRedemptionClientId` di un client nativo è impostato su un provider con
  conservazione `None` o su un provider Microsoft, differisce da `ClientId` su un
  provider Google, o non è uno dei suoi `ValidAudiences`;
- un driver elenca un endpoint o un'origin di revoca non valido, o imposta `None` come
  `ClientAuthentication` del suo endpoint token.

L'host fallisce all'avvio quando un provider o un driver ha la conservazione e nessun
`IProviderTokenSink` è registrato, quando un driver elenca `RevocationOrigins` ma non
`RevocationEndpoints` e nessun adapter con chiave è registrato per esso, e quando un
driver ha la conservazione ma né `RevocationEndpoints` né un adapter con chiave e
`AllowUnrevocableRetention` non è impostato. Fallisce anche quando l'id di un provider
fisso coincide con l'id di un driver runtime e uno dei due ha la conservazione oppure è
registrato un adapter con chiave per quell'id: i due condividerebbero l'adapter, che
riceverebbe i token e il segreto client dell'altro. Questi controlli vengono aggiunti
solo quando qualche provider o driver usa la funzionalità o, per l'ultimo, quando un id
è sia fisso sia runtime.

### Segnali, contatori e log

Tre segnali e quattro contatori descrivono la funzionalità. Vedi
[segnali dei token del provider](/tasselli-dotnet/0.41.0/en/intrusion-detection#provider-token-signals) e
[contatori dei token del provider](/tasselli-dotnet/0.41.0/en/observability#provider-token-counters). I log
riportano l'id del provider e un codice di esito; non viene registrato alcun testo di
eccezione di IdentityModel o `HttpClient`, alcun token né alcuna descrizione di errore
del provider.
