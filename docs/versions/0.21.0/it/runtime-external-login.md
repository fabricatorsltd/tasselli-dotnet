# Configurare i provider di login a runtime

Disponibile dalla **0.21.0**. La versione 0.20.0 non contiene queste API. L'integrazione
esistente con Google, Apple e Microsoft resta invariata.

Foundation offre due driver aggiuntivi basati sugli handler ASP.NET Core: OIDC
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

Una lista di scope non impostata usa i valori predefiniti del driver (`openid email`
per OIDC, nessuno scope per OAuth). Una lista esplicita li sostituisce; OIDC richiede `openid`.
PKCE è attivo per default e disabilitarlo richiede un consenso esplicito nella
policy dell'host. Anche la riautenticazione OIDC richiede un'abilitazione del
driver e della configurazione. OAuth non dimostra un'autenticazione recente.

## Adapter OAuth estendibili

Un driver GitHub registra `github.com` per autorizzazione e token e
`api.github.com` per le API del profilo. La configurazione del tenant specifica
`https://github.com/login/oauth/authorize`,
`https://github.com/login/oauth/access_token` e `https://api.github.com/user`.
Non occorre aggiornare Foundation per aggiungere un'altra piattaforma: il
consumer registra un driver e, quando serve, un adapter tipizzato.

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

`JsonOAuthIdentityReader` legge ID stringa o numerici interi, nome, email e foto.
Per GitHub si può mappare `id` e `avatar_url`. La verifica email è falsa per
default: per scegliere un'email privata verificata serve un adapter che controlli
la risposta autenticata di `/user/emails`; chiedere lo scope `user:email` da solo
non dimostra che l'email del profilo sia verificata. La costruzione degli URL
avatar Discord resta analogamente nell'adapter.

Gli adapter si registrano come `IExternalOAuthIdentityReader` con chiave pari
all'ID del driver. `ExternalOAuthIdentityContext.GetAsync` consente ulteriori
letture delle API approvate con limiti di rete e risposta, senza esporre il token.
Le richieste hanno uno User-Agent Foundation; le immagini non vengono scaricate.
Un driver OIDC generico usa invece issuer esatto, discovery e claim firmate.

## Flusso BFF e completamento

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
