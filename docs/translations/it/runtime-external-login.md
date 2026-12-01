# Configurare i provider di login a runtime

Disponibile dalla **0.21.0**. I pacchetti 0.20.0 non contengono queste API. L'integrazione
esistente con Google, Apple e Microsoft resta invariata.

Tasselli offre due driver aggiuntivi basati sugli handler ASP.NET Core: OIDC
valida gli ID token firmati; OAuth ricava l'identità dalle API autenticate del
provider. Entrambi consegnano il risultato al prodotto, che applica il proprio
flusso di sessione locale e MFA. Non creano automaticamente un account né una
sessione applicativa.

## Policy dell'host e configurazione dei tenant

L'host registra gli `ExternalProviderDriver` all'avvio: protocollo, scope
predefiniti, autenticazione del client tramite secret POST o Basic e origini HTTPS
approvate separatamente per autorizzazione, discovery, chiavi, token e profilo.
Un tenant può scegliere un driver registrato, ma non caricare codice o ampliare
queste autorizzazioni di rete. Per OAuth vengono approvati anche gli URL esatti
di autorizzazione, token e profilo dell'utente autenticato: `/users/altra-persona`
sullo stesso dominio non può sostituire l'endpoint del proprio profilo.

`IExternalProviderSource` risolve la configurazione corrente per
`ExternalProviderKey(TenantId, ProviderId)`. Il tenant vuoto identifica una
configurazione dell'host. `StaticExternalProviderSource` copre la configurazione
all'avvio; un'implementazione del prodotto su database permette modifiche a
runtime senza riavvio. La sorgente deve rendere visibili disabilitazioni e cambi
di revisione, senza nasconderli dietro cache obsolete.

`ExternalProviderDefinition` contiene client ID, namespace stabile dell'istanza
client, revisione, issuer, endpoint e scope, **senza segreti**.
`IExternalProviderSecretSource` risolve la credenziale per quel preciso binding e
quella revisione. Persistenza, cifratura dei segreti, autorizzazioni amministrative
e schermate restano responsabilità del consumer.

Scope non impostati usano i default del driver (`openid email` per OIDC, nessuno
scope per OAuth). Una lista esplicita li sostituisce; OIDC richiede `openid`.
PKCE è attivo per default e disabilitarlo richiede un consenso esplicito nella
policy dell'host. Anche la riautenticazione OIDC richiede un'abilitazione del
driver e della configurazione. OAuth non dimostra un'autenticazione recente.

## Adapter OAuth estendibili

Un driver GitHub registra `github.com` per autorizzazione e token e
`api.github.com` per le API del profilo. La configurazione del tenant specifica
`https://github.com/login/oauth/authorize`,
`https://github.com/login/oauth/access_token` e `https://api.github.com/user`.
Non occorre aggiornare Tasselli per aggiungere un'altra piattaforma: il
consumer registra un driver e, quando serve, un adapter tipizzato.

`JsonOAuthIdentityReader` legge ID stringa o numerici interi, nome, email e foto.
Per GitHub si può mappare `id` e `avatar_url`. La verifica email è falsa per
default: per scegliere un'email privata verificata serve un adapter che controlli
la risposta autenticata di `/user/emails`; chiedere lo scope `user:email` da solo
non dimostra che l'email del profilo sia verificata. La costruzione degli URL
avatar Discord resta analogamente nell'adapter.

Gli adapter si registrano come `IExternalOAuthIdentityReader` con chiave pari
all'ID del driver. `ExternalOAuthIdentityContext.GetAsync` consente ulteriori
letture delle API approvate con limiti di rete e risposta, senza esporre il token.
Le richieste hanno uno User-Agent Tasselli; le immagini non vengono scaricate.
Un driver OIDC generico usa invece issuer esatto, discovery e claim firmate.
Dalla **0.21.2** espone anche i claim firmati `xms_edov` e `is_private_email` in
`ExternalLoginIdentity.EmailDomainOwnerVerified` e `IsPrivateEmail`, con le
[stesse regole](doc:oidc-scopes-profile#read-optional-email-claims). Le identità
OAuth lasciano entrambi i valori a null. Un emittente configurato dal tenant può
inviare claim con gli stessi nomi, quindi controlla prima l'`Issuer`
dell'identità: `xms_edov` ha significato solo da Microsoft e `is_private_email`
solo da Apple.

## Flusso BFF e completamento

Dopo il middleware BFF con provenienza server verificata e l'autenticazione del
prodotto (`UseAuthentication`, quando configurata), installare
`UseTasselliExternalLoginCallbacks` prima di autorizzazione ed endpoint.
Questo permette di leggere la sessione corrente quando serve, mantenendo
accessibile anche la callback di login anonimo. La callback
fissa è `/auth/external/callback`, sotto l'eventuale prefisso pubblico del BFF:
con origine `https://app.example.test` e prefisso `/api` diventa
`https://app.example.test/api/auth/external/callback`.

Un POST JSON del prodotto, protetto da CSRF, risolve il tenant/provider dopo le
verifiche di ammissione e chiama `ExternalLoginBridge.BeginAsync`. Non si deve
usare direttamente un header tenant anonimo come contesto autorizzato. Il
collegamento di account richiede la riautenticazione prevista dal prodotto.

Stato protetto e intento durevole vincolano tenant, provider, namespace client,
revisione, configurazione effettiva e policy del driver. Sono necessarie sia la
correlazione del protocollo sia il cookie di binding del browser. Un provider
modificato o disabilitato durante il flusso viene rifiutato; la rotazione richiede
un nuovo tentativo, senza fallback implicito al vecchio secret.

`IExternalLoginIntentStore` deve consumare atomicamente una sola volta un intento
con binding completo, hash del browser e scadenze UTC corretti. Il prodotto deve
fornire storage condiviso durevole, pulizia delle scadenze e quote dei tentativi
pendenti. Il test PostgreSQL copre isolamento tenant/client/revisione/fingerprint
e consumo concorrente; non esiste un fallback di produzione in memoria.

`IExternalLoginCompletion.AuthorizeAsync` verifica l'ammissione prima del redirect
e del completamento. `CompleteAsync` deve ricontrollare atomicamente stato e
revisione del provider insieme alle autorizzazioni correnti e al salvataggio del
risultato/audit. Una lettura aggiuntiva da sola non elimina la gara con una
disabilitazione. Se gli archivi non condividono una transazione, il prodotto deve
applicare un protocollo di fencing equivalente. Un'email uguale non autorizza
collegamenti o membership: contano protocollo, driver fidato, scope del provider, namespace client, issuer e
identificativo stabile. Cambiare driver o autorità di identità richiede un
collegamento distinto; la sola rotazione del secret non cambia tale identità.

La riautenticazione OIDC richiede `auth_time` firmato e recente, issuer e soggetto
attesi, sessione/azione correnti e limiti di età. Il consumer verifica anche le
versioni della sessione. OAuth non può soddisfare questa richiesta: occorre un
metodo locale adeguato, ad esempio passkey o TOTP. Le claim del provider non
conferiscono MFA locale. Consensi e token per mailbox/CRM restano separati.

## Accedere tramite Tasselli

Disponibile dalla **0.30.0**. Un provider runtime può terminare nello stesso login Tasselli dei
[provider fissi](doc:oidc-login#sign-in-through-tasselli): stesso
`ILoginProviderLinks`, stessa continuazione di login, gestione dell'account
bloccato e del secondo fattore, handle di registrazione e route di finish. Vale
per ogni driver registrato, OIDC con discovery o OAuth2 semplice con endpoint
fissati.

```csharp
services.AddTasselliExternalProviders(publicOptions, drivers);
services.AddSingleton<IExternalProviderSource, ProductProviderSource>();
services.AddTasselliExternalProviderSecrets(configuration.GetSection("Tasselli:ExternalProviders"));
services.AddTasselliExternalLoginIntentStore<ProductDbContext>();
services.AddTasselliIdentityExternalLogin();
services.AddScoped<ILoginProviderLinks, ProductLoginProviderLinks>();

app.UseTasselliExternalLoginCallbacks();
app.MapTasselliLogin();   // POST /auth/identity/login/browser/oidc/complete

app.MapPost("/auth/external/{provider}/begin", async (
    HttpContext http, string provider, ExternalLoginBridge bridge) =>
{
    ExternalProviderKey key = await AdmitAsync(http, provider); // ammissione del prodotto
    await bridge.BeginAsync(http, key, TasselliOidcLogin.CreateContext(http, "/dashboard"));
    // Trasforma il 302 in { authorizationUrl } come nel percorso fisso.
});
```

`AddTasselliIdentityExternalLogin()` chiama `AddTasselliIdentityOidcLogin()` e
registra `TasselliExternalLoginCompletion` come `IExternalLoginCompletion` se
l'host non ne ha registrato uno. Gestisce i contesti Login creati da
`TasselliOidcLogin.CreateContext` e rifiuta ogni altro contesto con
`Authentication.ExternalRejected`: Link e Reauthenticate restano del prodotto,
come nel percorso fisso. Un completamento di prodotto che gestisce Link chiama
`TasselliExternalLogin.AuthorizeLogin(context)` da `AuthorizeAsync` e
`TasselliExternalLogin.CompleteLoginAsync(http, login)` da `CompleteAsync` per i
contesti Login che non gestisce da sé. Il bridge chiama `AuthorizeAsync`
all'inizio e di nuovo alla callback prima di `CompleteAsync`, quindi
`TasselliExternalLoginCompletion` rifiuta lì un contesto estraneo, senza riga di
audit. Solo un completamento di prodotto che chiama
`TasselliExternalLogin.CompleteLoginAsync` con un contesto simile ottiene la
singola riga `Authentication.ExternalLoginRejected` del percorso fisso.

I passi di inizio, callback e finish sono quelli del percorso fisso. La callback è
`/auth/external/callback`; il completamento trasforma l'identità validata in un
`OidcExternalIdentity` e chiama `ILoginProviderLinks.ResolveAsync`:

| Membro | Valore |
| --- | --- |
| `ProviderId` | `ExternalAccount.LinkProviderId`: `external.` e 43 caratteri base64url |
| `ExternalAccount` | `ExternalAccountNamespace(Protocol, DriverId, TenantId, ProviderId, ClientNamespace)` |
| `Issuer`, `Subject` | l'issuer configurato e il subject stabile del provider |
| `Email`, `EmailVerified`, `DisplayName`, `PictureUrl` | solo presentazione |
| `ProviderAuthenticatedAt` | `auth_time` firmato per OIDC; sempre null per OAuth |

Indicizza il collegamento per `ProviderId`, `Issuer` e `Subject`, mai per email.
`LinkProviderId` è uno SHA-256 di protocollo, driver, tenant, provider e
namespace del client: un prodotto che già indicizza i collegamenti fissi per id
del provider, issuer e subject separa tenant e namespace senza una nuova colonna,
e un id di provider fisso (lettere minuscole, cifre e `-`) non può mai
coincidere. Non contiene revisione né fingerprint: la rotazione della
configurazione e del segreto conserva i collegamenti, e un nuovo namespace del
client ne avvia di nuovi. `ListLinkedProvidersAsync`, `UnlinkAsync` e
`DELETE /login-providers/{providerId}` usano lo stesso `LinkProviderId`. Un
subject non collegato risponde 403 `Authentication.AccountNotLinked` con un
handle di registrazione; l'identità registrata conserva `ExternalAccount`, così
il prodotto la collega con la stessa chiave.

### Salvare gli intenti

`AddTasselliExternalLoginIntentStore<TContext>()` registra
`EfExternalLoginIntentStore` su `authentication_external_login_intents`, e
`AddTasselliOidcLoginIntentStore<TContext>()` registra `EfOidcLoginIntentStore`
su `authentication_oidc_login_intents` per i provider fissi. Applica
`ExternalLoginIntentConfiguration` e `OidcLoginIntentConfiguration` (entrambe
accettano uno schema opzionale) e genera la migrazione con gli strumenti EF, per
esempio `dotnet ef migrations add TasselliLoginIntents`; Tasselli non fornisce
migrazioni. Il consumo legge la riga per id, confronta binding del provider,
binding del browser e durata con confronti ordinali, e poi la marca come
consumata con un solo `UPDATE` condizionale: una discrepanza non consuma nulla,
una collation case-insensitive non allarga mai il confronto, e i chiamanti
concorrenti su qualsiasi istanza hanno un solo vincitore. Un intento consumato o
scaduto non torna mai. Chiama `PurgeAsync` a intervalli per eliminare le righe
scadute: Tasselli non lo pianifica, e qualsiasi client di sessione del browser
può avviare un login, quindi limita anche la route di inizio per client e rete
con l'[action limiter](doc:action-limits).
Un intento Reauthenticate registra la chiave del soggetto, e la
[cancellazione del soggetto](doc:access-context#erase-a-data-subject) elimina
quelle righe.

### Leggere i segreti del client dalla configurazione

`AddTasselliExternalProviderSecrets(section)` registra
`ConfigurationExternalProviderSecretSource`. Ogni voce indica `TenantId` (vuoto
per la configurazione dell'host), `ProviderId`, `ClientNamespace`, `Revision` e
`Secret`; la ricerca richiede esattamente una voce per la revisione esatta del
binding, senza fallback su un'altra. `AddTasselliOidcClientSecrets(section)`
registra `ConfigurationOidcClientSecretSource` con un oggetto `ClientSecrets`
indicizzato per id del provider fisso. Entrambe leggono le opzioni correnti a ogni
scambio del token, falliscono in modo chiuso quando un segreto manca, è vuoto o è
ambiguo, e non lo mettono mai in un errore, in un log o in `ToString`. Tieni i
valori in un secret store o in variabili d'ambiente. Apple richiede un JWT
firmato come segreto: per Apple implementa `IOidcClientSecretSource` con
`AppleClientSecret.Create`.

```json
{
  "Tasselli": {
    "ExternalProviders": {
      "ClientSecrets": [
        { "TenantId": "", "ProviderId": "discord", "ClientNamespace": "app-1", "Revision": "3", "Secret": "<da un secret store>" }
      ]
    }
  }
}
```

### Disattivare un provider durante un login

Il bridge ricontrolla abilitazione e revisione del provider prima di consumare
l'intento e prima del completamento. Dopo la callback il login può ancora
durare: il finish, un secondo fattore (fino a `ContinuationLifetime`) o un handle
di registrazione (fino a `OidcRegistrationLifetime`), tutti limitati da
`StepUpMaximumAge` dopo il login presso il provider. Per questo Tasselli
ricontrolla il provider con `IExternalAccountAdmission` subito prima di emettere
la sessione, anche dopo un secondo fattore, e quando un handle di registrazione
viene riscattato. `AddTasselliExternalProviders` registra l'implementazione
predefinita, che legge `IExternalProviderSource` e richiede che il provider del
namespace sia configurato, abilitato, con lo stesso driver, protocollo e
namespace del client; un host può registrarne una propria prima. Un provider
disattivato o ricreato nel frattempo risponde 403
`Authentication.MethodUnavailable` alla route di finish o del secondo fattore e
chiude la continuazione. `TasselliOidcRegistration.RedeemAsync` solleva
`StrongAuthenticationException` con lo stesso codice e non registra nulla; lo
stato lo sceglie la route del prodotto (403 consigliato). Due casi sono voluti:
- Quando il finish passa a un secondo fattore, il provider viene controllato
  solo al completamento del fattore, quindi l'utente può inserire il fattore ed
  essere rifiutato allora. Nessuna sessione viene emessa; costa solo quel passo.
- Un nuovo tentativo dopo una risposta di finish persa, entro `RetryWindow` (al
  massimo 1 minuto), restituisce la sessione già emessa senza un nuovo
  controllo. Quella sessione ha superato il controllo quando è stata emessa, e
  la ripetizione non crea nulla di nuovo.

Una sessione già emessa resta valida: revoca le sessioni dei collegamenti del
provider quando una disattivazione deve chiudere anche quelle. Un
`ILoginContinuationStore` di prodotto deve conservare per intero
`OidcExternalIdentity.ExternalAccount`, come fa lo store EF; uno store che lo
perde salta il controllo.

## Rete e limiti

HTTPS e origini approvate per ruolo sono obbligatori. Redirect e proxy automatici
sono disabilitati; l'IP risolto viene verificato e usato nella connessione reale.
Un server interno richiede `AllowPrivateNetwork` nella policy dell'host, mantenendo
la verifica del certificato. Risposte: massimo 1 MiB; richieste: 15 secondi.
La cache dei soli metadata/chiavi pubbliche ha 128 elementi, cinque minuti di
scadenza scorrevole e quindici assoluta, separati per binding. Non si accumulano
schemi globali per ogni tenant.

Sono supportati client confidenziali con `client_secret_post` e
`client_secret_basic`. Restano esclusi `private_key_jwt`, client pubblici, OAuth
1.0, device authorization e scambi arbitrari di token forniti dal client. Le API
OIDC native già esistenti mantengono le proprie regole audience/nonce. Gli errori
pubblici sono sanitizzati; i log verbosi degli handler sono disabilitati perché
possono contenere stato, cookie e risposte del provider. Il prodotto mantiene
l'audit applicativo senza serializzare record riservati o credenziali.
