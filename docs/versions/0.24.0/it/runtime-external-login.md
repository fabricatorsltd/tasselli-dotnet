# Configurare i provider di login a runtime

Disponibile dalla **0.21.0**. La versione 0.20.0 non contiene queste API.
L'integrazione esistente con [Google/Apple/Microsoft](/dotnet-foundation/0.24.0/en/oidc-login)
resta invariata.

Usa `Fabricators.Authentication.OpenIdConnect` per due driver additivi con flusso
di codice: OIDC convalida gli ID token firmati con discovery e chiavi di firma
pubbliche; OAuth ricava un'identità stabile tramite API autenticate del provider.
Entrambi usano gestori ASP.NET Core mantenuti. Nessuno firma il principal del
provider nella sessione dell'applicazione. L'adattatore di completamento crea il
passaggio esistente a [sessione locale/MFA](/dotnet-foundation/0.24.0/en/strong-authentication).

## Policy dell'host e configurazione dei tenant

L'host registra all'avvio le definizioni `ExternalProviderDriver`. Un driver
seleziona OIDC o OAuth, scope predefiniti, autenticazione client con secret POST o
Basic e origini HTTPS approvate separatamente per autorizzazione, discovery,
chiavi di firma, scambio token e UserInfo. Queste policy sono configurazione
dell'host eseguibile; i dati del tenant non possono installare driver né ampliare
l'accesso di rete. I driver OAuth approvano anche URL esatti di autorizzazione,
token e profilo dell'utente autenticato. L'approvazione della sola origine non è
sufficiente: `/users/altra-persona` su un'API attendibile non può sostituire
l'endpoint di profilo dell'utente autenticato. Le letture API aggiuntive restano
codice dell'adattatore dell'host.

`IExternalProviderSource` risolve i dati correnti di `ExternalProviderDefinition`
per una `ExternalProviderKey(TenantId, ProviderId)` già ammessa. Un ID tenant
vuoto identifica la configurazione a livello host. Usa
`StaticExternalProviderSource` per la configurazione all'avvio o implementa la
sorgente sul database per le impostazioni runtime del tenant. Entrambi i percorsi
usano lo stesso bridge, senza riavvio. La sorgente non deve nascondere dietro cache
di configurazione obsolete una disabilitazione o una modifica della revisione.

Una definizione non contiene credenziali: ID client, namespace stabile dell'istanza
client, revisione, issuer, endpoint e scope sono separati da
`IExternalProviderSecretSource`. Risolvi il segreto per il **binding e la
revisione esatti**. Usa le esistenti [funzionalità di protezione dei segreti](/dotnet-foundation/0.24.0/en/secret-protection)
per la persistenza gestita dal prodotto; non inserire segreti in definizioni,
stato o log.

Una lista di scope non impostata usa i valori predefiniti del driver (`openid email`
per OIDC, nessuno scope per OAuth). Una lista esplicita li sostituisce; OIDC richiede `openid`.
PKCE è attivo per default e disabilitarlo richiede un consenso esplicito nella
policy dell'host. Anche la riautenticazione OIDC richiede un'abilitazione del
driver e della configurazione. OAuth non dimostra un'autenticazione recente.

## Registrare un driver OAuth riusabile

Per esempio, un driver GitHub può usare il lettore JSON standard:

```csharp
services.AddFoundationExternalProviders(
    new OidcBffOptions(new Uri("https://app.example.test"), "/api"),
    new ExternalProviderDriver("github", ExternalLoginProtocol.OAuth2)
    {
        AuthorizationOrigins = [new Uri("https://github.com")],
        AuthorizationEndpoints = [new Uri("https://github.com/login/oauth/authorize")],
        TokenOrigins = [new Uri("https://github.com")],
        TokenEndpoints = [new Uri("https://github.com/login/oauth/access_token")],
        UserInfoOrigins = [new Uri("https://api.github.com")],
        UserInfoEndpoints = [new Uri("https://api.github.com/user")],
        DefaultScopes = ["read:user", "user:email"],
    });
services.AddKeyedSingleton<IExternalOAuthIdentityReader>(
    "github",
    new JsonOAuthIdentityReader(
        subjectProperty: "id",
        pictureProperty: "avatar_url"));
```

Registra le implementazioni del prodotto di `IExternalProviderSource`,
`IExternalProviderSecretSource`, `IExternalLoginIntentStore` e
`IExternalLoginCompletion`. Una definizione tenant seleziona il driver `github`
registrato e configura `https://github.com/login/oauth/authorize`,
`https://github.com/login/oauth/access_token` e `https://api.github.com/user`.
Usa un `ClientNamespace` stabile per questa applicazione provider; ricreare
un'applicazione provider non correlata non deve riutilizzare silenziosamente
vecchie chiavi di account esterni. Modificare driver/autorità dell'identità crea
ugualmente un namespace distinto di collegamento account; la rotazione del secret
non modifica quell'autorità stabile.

Il lettore accetta ID soggetto stringa o interi senza segno, mai nomi visualizzati
come identità. La verifica dell'email è falsa per impostazione predefinita. La
selezione di un'email privata GitHub richiede un adattatore consumer che controlli
la risposta autenticata `/user/emails`; richiedere solo `user:email` non dimostra
che un'email del profilo pubblico sia verificata. Anche la composizione dell'URL
avatar Discord è comportamento dell'adattatore. Un lettore con chiave
personalizzata usa `ExternalOAuthIdentityContext.GetAsync` per richieste API del
provider limitate e approvate per ruolo, senza esporre l'access token. Le richieste
API inviano uno User-Agent Foundation stabile. Le immagini restituite vengono
convalidate ma non scaricate.

Per un driver OIDC generico, configura le policy per metadata, chiavi,
autorizzazione e origine token e imposta `Issuer` e `MetadataAddress` esatti nella
definizione tenant. La discovery deve restituire quell'issuer esatto e endpoint
approvati. Una lista scope come `openid profile email` richiede dati firmati
facoltativi di nome/foto. Scope e disponibilità del profilo restano specifici del
provider. Dalla **0.21.2**, il driver espone anche i claim firmati `xms_edov` e
`is_private_email` in `ExternalLoginIdentity.EmailDomainOwnerVerified` e
`IsPrivateEmail` con le
[stesse regole](/dotnet-foundation/0.24.0/en/oidc-scopes-profile#read-optional-email-claims).
Le identità OAuth lasciano entrambi i valori a null. Un emittente configurato dal
tenant può inviare claim con gli stessi nomi, quindi controlla prima l'`Issuer`
dell'identità: `xms_edov` ha significato solo da Microsoft e `is_private_email`
solo da Apple.

## Vincolare il flusso BFF e completare localmente

Dopo il middleware BFF con provenienza server verificata e l'autenticazione del
prodotto (`UseAuthentication`, quando configurata), installare
`UseFoundationExternalLoginCallbacks` prima di autorizzazione ed endpoint.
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

## Rete e limiti

Dalla **0.21.1**, i consumer possono riusare le stesse protezioni HTTP al di
fuori del login Foundation tramite `ExternalHttpClientPolicy` pubblico e
`ExternalHttpClientFactory.Create(policy)`. Sono obbligatorie `AllowedOrigins`
HTTPS esplicite; `PinnedEndpoints` facoltativo limita ogni richiesta a URL esatti.
Il client restituito è gestito dal chiamante e conserva i controlli SSRF di
DNS/socket, restrizioni su redirect, proxy e cookie, convalida TLS e gli stessi
budget di risposta/tempo. Le policy appartengono alla configurazione dell'host
attendibile. Override dell'host/SNI, HTTP/3 e policy di upgrade del protocollo
sono rifiutati, affinché le richieste non aggirino l'origine approvata o il
controllo della connessione TCP. HTTP/1.1 e HTTP/2 restano supportati. Le
richieste OAuth runtime usano lo stesso livello HTTP. La selezione iniziale del
profilo proprio resta fissata nella definizione del provider; letture API
aggiuntive da un adattatore attendibile mantengono la propria policy di origine e
possono seguire l'ordine necessario all'adattatore. Discovery/JWKS restano
limitati da policy di origine dedicate perché i relativi URL provengono dalla
discovery. Un'origine approvata da sola non può autorizzare un percorso di profilo
pubblico arbitrario come identità iniziale di accesso.

Per più frontend pubblici, vedi [il contratto BFF per origine e cookie](/dotnet-foundation/0.24.0/en/bff-authentication#serve-several-public-frontends).
La persistenza dei collegamenti esterni esistenti resta del prodotto: un adattatore
esplicito può mantenere un formato legacy di chiavi verificato senza migrazione,
se preserva la separazione approvata provider/client/emittente e non collega mai
per la sola email.

HTTPS e origini approvate per ruolo sono obbligatori. Redirect e proxy automatici
sono disabilitati. I risultati DNS vengono controllati e l'IP selezionato è usato
per la connessione effettiva; le destinazioni private richiedono un opt-in
`AllowPrivateNetwork` dell'host attendibile, mantenendo la convalida del
certificato. Le risposte sono limitate a 1 MiB e le richieste a 15 secondi. Le
cache di soli metadata/chiavi pubbliche hanno 128 elementi, scadenza scorrevole di
cinque minuti e assoluta di quindici, e sono isolate dal binding completo della
configurazione. Le opzioni di autenticazione denominate sono locali alla richiesta
e non accumulano globalmente schemi tenant.

I client confidenziali supportano `client_secret_post` e `client_secret_basic`.
Restano fuori da questo percorso additivo `private_key_jwt`, client pubblici,
OAuth 1.0, device authorization e scambi arbitrari di access token/nativi forniti
dal client. Le API OIDC native esistenti mantengono le proprie policy esplicite
per audience/nonce. Gli errori normali espongono solo un codice sicuro. Il logging
di framework per challenge/errori token è soppresso su questi gestori locali alla
richiesta perché può contenere stato, cookie e corpi delle risposte del provider.
I prodotti dovrebbero registrare esiti di ammissione sanitizzati e il proprio
audit, senza serializzare i record solo-server o le credenziali.
