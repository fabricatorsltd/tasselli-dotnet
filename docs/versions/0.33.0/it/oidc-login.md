# Accesso esterno con ammissione gestita dal prodotto

L'adattatore è disponibile da Tasselli 0.9.0. I pacchetti della versione
precedente 0.8.0 non lo includono. La configurazione delle applicazioni dei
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
configurazione predefinita pubblicata non prevede un percorso base. Il trasporto
BFF della 0.19.0 descritto più avanti aggiunge un prefisso pubblico esplicito.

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

## Consumo persistente e completamento locale

CreateAsync salva un nuovo intento con il provider, l'hash dell'associazione
al browser, il contesto attendibile del prodotto e una validità di cinque
minuti. TryConsumeAsync verifica in modo atomico, tra tutte le istanze,
questi campi, l'ora di creazione, la scadenza e lo stato di utilizzo. Una
mancata corrispondenza non deve consumare un altro intento. Elimina i dati
scaduti secondo la policy dell'host. Il bridge verifica anche in modo
indipendente l'intento restituito prima del completamento del prodotto.
Dalla 0.30.0 `AddTasselliOidcLoginIntentStore<TContext>()` registra uno store
EF con questo contratto, e `AddTasselliOidcClientSecrets(section)` legge i
segreti dei client dalla configurazione (non per Apple, il cui segreto è un JWT
firmato); vedi
[memorizzare gli intenti](/tasselli-dotnet/0.33.0/en/runtime-external-login#store-the-intents) e
[leggere i segreti dei client](/tasselli-dotnet/0.33.0/en/runtime-external-login#read-the-client-secrets-from-configuration).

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

Disponibile dalla **0.26.0**, per i browser. La porta di completamento descritta
sopra resta del prodotto, e un prodotto che ha scritto il proprio
`IOidcLoginCompletion` lo mantiene: `AddTasselliIdentityOidcLogin()` registra
`TasselliOidcLoginCompletion` solo quando l'host non ne ha registrato uno, e un
completamento del prodotto chiama `TasselliOidcLogin.CompleteLoginAsync` per i
contesti Login che non gestisce da sé. I contesti Link restano
del prodotto; anche i contesti Reauthenticate, a meno che l'host non chiami
`AddTasselliIdentityOidcReauthentication` (dalla 0.33.0, vedi
[riautenticazione tramite provider](/tasselli-dotnet/0.33.0/en/identity-http#reauthenticate-through-an-external-provider)). I provider runtime hanno lo stesso flusso tramite
`AddTasselliIdentityExternalLogin()` (dalla 0.30.0): vedi
[accedere tramite Tasselli](/tasselli-dotnet/0.33.0/en/runtime-external-login#sign-in-through-tasselli). La chiamata richiede `AddTasselliIdentity`, un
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
   collegato registra `notLinked` e, dalla **0.27.0**, salva l'identità convalidata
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
   [route del secondo fattore](/tasselli-dotnet/0.33.0/en/identity-http#map-the-login-routes).
   Un soggetto non collegato risponde 403 `Authentication.AccountNotLinked`
   con un handle di registrazione, uno bloccato 403 `Authentication.AccountBlocked` (dopo il fattore, se il soggetto
   ne ha uno), e un cookie mancante, scaduto o estraneo 400
   `Authentication.InvalidProof`. Le versioni dell'account vengono ricontrollate
   alla conclusione, quindi una reimpostazione tra callback e conclusione termina
   il login. Ogni risposta cancella il cookie tranne 409 `Authentication.Conflict`
   (lo stesso `requestId` è ancora in corso), così il client può inviare di
   nuovo, e un nuovo tentativo dopo una risposta persa trova ancora il cookie e
   ottiene la stessa sessione.

`ILoginProviderLinks` sostituisce `IExternalAccountLinks`, che è obsoleto e
viene rimosso nella 0.28. `ListLinkedProvidersAsync` mantiene il vecchio
contratto. `ResolveAsync` restituisce un `AccountResolution` (null se non
collegato, `Blocked` con un motivo per un collegamento bloccato) e può ancora
creare l'account al primo login; dalla 0.27.0 il prodotto può invece registrare
l'account tramite l'handle descritto sotto. `UnlinkAsync` serve la
[route di scollegamento](/tasselli-dotnet/0.33.0/en/identity-http#unlink-a-login-provider). I
consumatori di Tasselli risolvono prima la nuova porta e ricadono sulla vecchia
al momento della richiesta, quindi un host che registra solo
`IExternalAccountLinks` mantiene l'output di `/state` e continua ad avviarsi.

### Registra un'identità non collegata

Dalla **0.27.0**, quando `ResolveAsync` restituisce null, la callback salva lato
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

    // Product rules: terms, invitations, uniqueness. Trust the email only when
    // identity.EmailVerified is true, and never attach the identity to an
    // existing account because the email matches.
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
  prima di inviare l'handle.
- Entrambe le chiamate generano `StrongAuthenticationException`; le risposte 400
  e 403 descritte sopra arrivano da `UseTasselliExceptionHandler`. Senza di
  esso la route risponde 500.
  `ContinueLoginAsync` viene eseguito una volta per registrazione riscattata e
  risolve di nuovo l'identità tramite `ILoginProviderLinks`; se è ancora non
  collegata risponde 403 `Authentication.AccountNotLinked` senza un nuovo handle.
- L'handle vive per `TasselliIdentityOptions.OidcRegistrationLifetime` (10
  minuti per impostazione predefinita, da 1 a 30 minuti) e mai oltre
  `StepUpMaximumAge` dopo il login del provider, perché la conclusione controlla
  l'età del login rispetto a quel valore: conta il tempo che l'utente passa sul
  modulo di registrazione e sul secondo fattore. È composto da 256 bit casuali e
  viene salvato solo il suo hash; un altro contesto client ottiene
  `Authentication.InvalidProof` e non lo consuma.
- Le righe stanno in `authentication_login_continuations` sotto un'unica riga di
  account segnaposto (autorità `foundation.oidc-registration`), quindi non c'è
  modifica dello schema. `ILoginContinuationStore.PurgeAsync` rimuove quelle
  scadute insieme alle altre continuazioni.
- Tasselli non collega mai per email e non esegue alcun hook del prodotto
  durante il login.

`VerifiedAt` è l'ora della convalida di Tasselli, non l'`auth_time` del
provider, e `amr` e `acr` del provider non contano mai come MFA locale. L'avvio
di un collegamento OIDC (`OidcLoginPurpose.Link`) dentro una sessione di
impersonificazione risponde 409 `Impersonation.ActorRefused`, perché collegare
al soggetto un'identità controllata dal membro dello staff sopravvivrebbe
all'impersonificazione.

## Profili dei provider

- Google usa l'autorità fissa e il flusso con codice e PKCE S256. Gli scope
  predefiniti sono openid/email/profile dalla 0.31.0 (prima openid/email). La 0.20.0 aggiunge [una lista esplicita di scope e dati di profilo facoltativi](/tasselli-dotnet/0.33.0/en/oidc-scopes-profile).
- Apple usa l'autorità fissa, il flusso con codice e la callback form_post.
  Per questo profilo, PKCE è disabilitato esplicitamente. Il profilo restituisce
  solo claim di identità firmati e ignora il profilo Apple del primo accesso
  privo di firma. Dalla **0.21.2**, un claim firmato `is_private_email` è
  esposto come [`IsPrivateEmail`](/tasselli-dotnet/0.33.0/en/oidc-scopes-profile#read-optional-email-claims).
  IOidcClientSecretSource fornisce a runtime un JWT firmato
  come segreto client. L'helper AppleClientSecret.Create firma con ES256,
  usando una chiave P-256 gestita dal server, ID espliciti per team, client e
  chiave e una validità da un minuto a un giorno. Il chiamante gestisce
  caricamento, protezione e rotazione della chiave. Lo stato di accesso
  non contiene chiavi serializzate.
- Microsoft usa per impostazione predefinita gli scope openid/email/profile
  dalla 0.31.0 (openid/email prima), come Google. Accetta un GUID canonico di
  directory. Dalla **0.21.1**, il suo
  `MicrosoftTenantId` esplicito può anche essere `common` (account organizzativi e
  personali), `organizations` (account organizzativi) o `consumers` (account
  personali). Questi profili usano i validator ufficiali Microsoft per emittente
  e chiavi di firma, richiedono che il `tid` canonico firmato corrisponda
  all'emittente esatta del tenant e mantengono la convalida di firma, audience,
  durata, nonce e correlazione. L'emittente restituita è quella effettiva del
  tenant, mai l'alias `common`. L'ammissione dell'account rimane responsabilità
  dell'adattatore di completamento. I profili con GUID esplicito esistenti e i
  rispettivi namespace restano invariati. Dalla **0.21.2**, un claim firmato
  `xms_edov` è esposto come
  [`EmailDomainOwnerVerified`](/tasselli-dotnet/0.33.0/en/oidc-scopes-profile#read-optional-email-claims);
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
rimane separato.

## Verifiche e limiti

La versione **0.15.0** aggiunge lo scopo separato Reauthenticate, assente nella
0.14.0 pubblicata. Vedi [riautenticazione dedicata](/tasselli-dotnet/0.33.0/en/action-confirmation#oidc-only-users-dedicated-reauthentication)
per l'abilitazione esplicita della funzionalità dell'emittente, l'identità
collegata attesa, la verifica corrente di sessione e operazione, il claim
firmato auth_time e l'integrazione con StepUp primario monouso. Le operazioni
ordinarie Login e Link mantengono la semantica esistente. La funzionalità
è disattivata per tutti i provider per impostazione predefinita. I test con
emittenti controllati non certificano i profili reali dei provider.
Dalla 0.25.0 `AddTasselliOidc` registra anche un
`IReauthenticationProviderCatalog` con gli ID dei provider il cui
`SupportsReauthentication` è true. Lo legge solo lo
[stato di autenticazione](/tasselli-dotnet/0.33.0/en/identity-http#read-the-authentication-state),
insieme a `ILoginProviderLinks` del prodotto (o, prima della 0.26.0, al suo
`IExternalAccountLinks`), per elencare i provider con cui un utente può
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

## Scambio di token nativi e BFF autenticati (0.19.0)

Funzionalità **disponibile nella 0.19.0**, assente nella 0.18.0. Queste API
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
la richiesta fallisce prima del completamento del prodotto.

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
