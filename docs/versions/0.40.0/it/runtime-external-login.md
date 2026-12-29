# Configurare i provider di login a runtime

L'integrazione esistente con [Google/Apple/Microsoft](/tasselli-dotnet/0.40.0/en/oidc-login)
resta invariata.

Usa `Tasselli.Authentication.OpenIdConnect` per due driver additivi con flusso
di codice: OIDC convalida gli ID token firmati con discovery e chiavi di firma
pubbliche; OAuth ricava un'identità stabile tramite API autenticate del provider.
Entrambi usano gestori ASP.NET Core mantenuti. Nessuno dei due firma il principal del
provider nella sessione dell'applicazione. L'adattatore di completamento crea il
passaggio esistente a [sessione locale/MFA](/tasselli-dotnet/0.40.0/en/strong-authentication).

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
revisione esatti**. Usa le esistenti [funzionalità di protezione dei segreti](/tasselli-dotnet/0.40.0/en/secret-protection)
per la persistenza gestita dal prodotto; non inserire segreti in definizioni,
stato o log.

Una lista di scope non impostata usa i valori predefiniti del driver (`openid email`
per OIDC, nessuno scope per OAuth). Una lista esplicita li sostituisce; OIDC richiede `openid`.
PKCE è attivo per default. Per un provider OIDC che lo rifiuta, imposta
`AllowPkceDisabled` nel driver e `UsePkce = false` nella definizione: il nonce dell'ID
token lega comunque il codice al browser che lo ha chiesto. OAuth non ha un nonce, quindi
un driver OAuth con `AllowPkceDisabled` ferma l'avvio con una `ArgumentException`, e una
definizione che disattiva PKCE viene rifiutata. Un server che non conosce PKCE ignora i
parametri in più, come chiede la specifica OAuth.

Entrambe le impostazioni fanno parte del fingerprint del binding. Quando ne cambi una, un
accesso in corso ricomincia, e i collegamenti restano. Se il tuo
`IExternalProviderSecretSource` confronta il fingerprint, salva la definizione con una
nuova `Revision` e il suo secret per il nuovo binding, altrimenti gli accessi falliscono
per mancanza del secret.
Anche la riautenticazione OIDC richiede un'abilitazione del
driver e della configurazione. OAuth non dimostra un'autenticazione recente.

## Registrare un driver OAuth riusabile

Per esempio, un driver GitHub può usare il lettore JSON standard:

```csharp
services.AddTasselliExternalProviders(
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
API inviano uno User-Agent Tasselli stabile. Le immagini restituite vengono
convalidate ma non scaricate.

Per un driver OIDC generico, configura le policy per metadata, chiavi,
autorizzazione e origine token e imposta `Issuer` e `MetadataAddress` esatti nella
definizione tenant. La discovery deve restituire quell'issuer esatto e endpoint
approvati. Una lista scope come `openid profile email` richiede dati firmati
facoltativi di nome/foto. Scope e disponibilità del profilo restano specifici del
provider. Il driver espone anche i claim firmati `xms_edov` e
`is_private_email` in `ExternalLoginIdentity.EmailDomainOwnerVerified` e
`IsPrivateEmail` con le
[stesse regole](/tasselli-dotnet/0.40.0/en/oidc-scopes-profile#read-optional-email-claims).
Le identità OAuth lasciano entrambi i valori a null. Un emittente configurato dal
tenant può inviare claim con gli stessi nomi, quindi controlla prima l'`Issuer`
dell'identità: `xms_edov` ha significato solo da Microsoft e `is_private_email`
solo da Apple.

## Flusso BFF e completamento

Dopo il middleware BFF con provenienza server verificata e l'autenticazione del
prodotto (`UseAuthentication`, quando configurata), installare
`UseTasselliExternalLoginCallbacks` prima di autorizzazione ed endpoint.
Questo permette di leggere la sessione corrente quando serve, mantenendo
accessibile anche la callback di login anonimo. La callback
condivisa è `/auth/external/callback`, sotto l'eventuale prefisso pubblico del BFF:
con origine `https://app.example.test` e prefisso `/api` diventa
`https://app.example.test/api/auth/external/callback`. Un provider può anche avere
[un indirizzo di ritorno proprio](/tasselli-dotnet/0.40.0/en/runtime-external-login#give-a-provider-its-own-return-address), che
è la scelta giusta per ogni definizione nuova. Vedi il
[trasporto BFF](/tasselli-dotnet/0.40.0/en/bff-authentication): header del browser inoltrati
arbitrariamente non possono stabilire l'origine pubblica né un tenant ammesso.

Un POST JSON del prodotto, protetto da CSRF, risolve il tenant/provider dopo le
verifiche di ammissione e chiama `ExternalLoginBridge.BeginAsync`. Non si deve
usare direttamente un header tenant anonimo come contesto autorizzato. Il
collegamento di account richiede la riautenticazione prevista dal prodotto.

Stato protetto e intento durevole vincolano tenant, provider, namespace client,
revisione, configurazione effettiva e policy del driver. Sono necessarie sia la
correlazione del protocollo sia il cookie di binding del browser. Un provider
modificato o disabilitato durante il flusso viene rifiutato; la rotazione richiede
un nuovo tentativo, senza fallback implicito al vecchio secret.

Un provider risponde sull'indirizzo che la sua definizione usa, condiviso o proprio, e il
bridge rifiuta una risposta arrivata su un altro. Una risposta di
autorizzazione può anche indicare il proprio emittente nel parametro `iss`
([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)), e il bridge lo confronta con
la definizione del provider prima di usare il codice:

- Per OIDC, `iss` deve essere uguale all'`Issuer` della definizione, carattere per
  carattere. Una risposta che non lo contiene viene rifiutata quando il documento
  di discovery dichiara `authorization_response_iss_parameter_supported`,
  altrimenti prosegue.
- Per OAuth, nessun metadato dimostra l'`Issuer` della definizione. Un `iss` deve
  essere uguale a quel valore, oppure essere un indirizzo HTTPS sull'origine
  dell'`AuthorizationEndpoint` della definizione. Una risposta senza `iss`
  prosegue, perché niente dice se il provider lo invia. In una definizione nuova
  imposta `Issuer` sull'emittente pubblicato dal provider, per GitHub
  `https://github.com/login/oauth`. In una esistente mantieni il valore: i
  collegamenti degli account lo usano come chiave.

Un `iss` vuoto, ripetuto o diverso risponde `Authentication.ExternalRejected`,
come ogni altro rifiuto, senza chiamare il token endpoint.

Tra due definizioni sull'indirizzo condiviso, una risposta che prosegue senza `iss` non
viene controllata: solo un indirizzo proprio le distingue. Niente dimostra la
definizione stessa. Prima di salvare una definizione fornita da altri, accertati che
il suo `Issuer` appartenga a quel provider.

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

## Far scegliere l'account alla persona

Su un computer condiviso il provider può ricordare ancora un'altra persona. Un provider
che documenta `prompt=select_account` può mostrare prima la scelta dell'account. Indicalo
nella definizione, per OIDC e per OAuth:

```csharp
definition with { SupportsAccountChoice = true };
```

Un collegamento chiede allora la scelta dell'account. Un accesso la chiede solo quando lo
dice l'host:

```csharp
await bridge.BeginAsync(http, key, context, new OidcBeginOptions { ChooseAccount = true });
```

`ChooseAccount = false` la toglie da un collegamento. Le altre regole sono quelle dei
[provider fissi](/tasselli-dotnet/0.40.0/en/oidc-login#let-the-person-choose-the-account).

- Il valore predefinito è false, perché un provider può rispondere con un errore a un
  `prompt` che non conosce.
  [GitHub](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps),
  per esempio, documenta il valore. Senza il flag un collegamento non invia nulla, e
  `ChooseAccount = true` genera `InvalidOperationException` prima di salvare qualcosa.
- Se copi le definizioni in una tua tabella, salva anche il flag.
- Una definizione che non imposta il flag mantiene il suo fingerprint. Attivarlo o
  disattivarlo cambia il fingerprint, quindi un accesso in corso in quel momento deve
  ricominciare. Se la tua sorgente dei segreti cerca l'intero binding, salva prima il
  segreto con una nuova `Revision`, poi la definizione con quella revisione e il flag.
- La prova di connessione non chiede la scelta dell'account. Dopo aver attivato il flag,
  prova anche un collegamento.

La scelta dell'account è una richiesta, non una prova. Dopo un collegamento mostra quale
account è stato collegato, con il suo indirizzo, e un modo per annullarlo, come
[la route di scollegamento](/tasselli-dotnet/0.40.0/en/identity-http#unlink-a-login-provider).

## Dare a un provider un indirizzo di ritorno proprio

Una definizione con `UseOwnCallback` risponde su un indirizzo di ritorno (redirect URI)
proprio. Una risposta che arriva su un altro indirizzo viene rifiutata prima di usare il suo
codice, anche quando non contiene `iss`:

```csharp
new ExternalProviderDefinition(
    new("acme", "entra"), "oidc", "app-1", "4", clientId, issuer)
{
    MetadataAddress = metadata,
    UseOwnCallback = true,
};
```

Usala per ogni definizione nuova, e soprattutto per quelle fornite da altri. Un host che
riceve le definizioni dai suoi clienti imposta l'opzione da sé, per esempio nel suo
`IExternalProviderSource`, e non la offre come scelta. Vale per l'accesso, il collegamento
di un account, la riautenticazione e la prova di connessione. Una definizione che non la
imposta mantiene l'indirizzo condiviso e il suo fingerprint.

Il BFF deve inoltrare il nuovo percorso prima che tu attivi l'opzione: vedi
[inoltrare la callback del provider runtime](/tasselli-dotnet/0.40.0/en/bff-authentication#forward-the-runtime-provider-callback).
Nel Kit SvelteKit è la route di `oidcOwnCallback`.

### Mostrare l'indirizzo da registrare

L'amministratore [registra questo indirizzo presso il provider](/tasselli-dotnet/0.40.0/en/provider-applications):

```text
https://app.example.test/api/auth/external/return/2535f027bd2100c17b063c72c27286a547fcec3c81488d14f5a7358f53d0a31a
```

L'ultimo segmento è lo SHA-256 dell'id del tenant, di un byte zero e dell'id del provider.
Non dipende da altro, quindi la pagina può mostrare l'indirizzo prima che esista un client
id, e un nuovo segreto, una nuova revisione o un nuovo client lo mantengono. Mostralo
accanto al pulsante della [prova di connessione](/tasselli-dotnet/0.40.0/en/runtime-external-login#test-a-provider-before-you-enable-it):

```csharp
string path = definition.UseOwnCallback
    ? ExternalLoginBridge.CallbackPathFor(definition.Key)
    : "/auth/external/callback";
string address = new Uri(publicOrigin, publicPathBase + path).AbsoluteUri;
```

La pagina deve mostrare l'indirizzo in uso, quindi segue l'opzione; durante un passaggio li
mostra entrambi. Un'applicazione con più origini pubbliche mostra e registra un indirizzo
per ognuna. `CallbackPathFor` genera `Authentication.ExternalRejected` per una chiave che un
accesso rifiuterebbe, e per un id che non è Unicode valido.

L'indirizzo non è un segreto e non dà nessun accesso, ma compare nel browser, presso il
provider e nei log, e chi riesce a indovinare entrambi gli id può averne conferma. Usa id
casuali dove devono restare privati.

**Registra indirizzi esatti, e disattiva una wildcard esistente**, anche per una
definizione che resta sull'indirizzo condiviso. GitHub, per esempio, [mantiene attivo il
confronto con wildcard per le app più
vecchie](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps#redirect-urls)
finché qualcuno non lo disattiva. Una wildcard su un percorso superiore o sull'intero
sito comprende ogni indirizzo dell'applicazione, anche quelli propri.

### Spostare un provider in uso

1. Aggiorna il BFF e monta la sua nuova route. Poi aggiorna ogni nodo .NET.
2. Presso il provider, registra l'indirizzo proprio **accanto a** quello condiviso, e
   disattiva una wildcard se c'è.
3. Salva il segreto con una nuova `Revision`. Poi salva la definizione con quella revisione
   e `UseOwnCallback = true`. Se copi le definizioni in una tua tabella, salva anche l'opzione:
   senza, il provider resta sull'indirizzo condiviso e nessun errore lo segnala.
4. Quando ogni nodo legge la nuova definizione, esegui su di essa la prova di connessione. Se
   fallisce, disattiva l'opzione: l'indirizzo condiviso funziona ancora. Una prova che
   attraversa due nodi con copie diverse termina con `Configuration`, e una eseguita solo su
   copie vecchie prova l'indirizzo condiviso: ripetila più tardi.
5. **Rimuovi l'indirizzo condiviso** dalla registrazione presso il provider.

**Senza il passo 5 la protezione non c'è:** il provider risponderebbe ancora sull'indirizzo
condiviso, che resta aperto per le definizioni che lo usano. Tasselli non può vedere che
cosa è registrato, quindi nessuna prova trova un indirizzo dimenticato.

Con l'indirizzo proprio registrato correttamente, le persone possono accedere per tutta la
durata del passaggio. Due tipi di accesso vengono rifiutati una volta e devono ricominciare:
quelli in corso al passo 3, per al massimo cinque minuti, e quelli che attraversano due nodi
quando solo uno ha letto la modifica. Un errore
nel passo 2 blocca gli accessi di questo provider dal passo 3 finché il passo 4 non lo
trova, quindi scegli un momento tranquillo.

Prima di tornare a una versione .NET o a un BFF senza questa funzione, registra di nuovo
l'indirizzo condiviso e disattiva l'opzione.

### Cambiare l'issuer o gli id

L'indirizzo resta lo stesso quando una definizione riceve un altro issuer o un altro driver
sotto la vecchia chiave, e il vecchio provider può averlo ancora registrato. Dai al nuovo
issuer una nuova chiave, oppure prima rimuovi l'indirizzo presso il vecchio provider.

Un altro id del tenant o del provider è un altro indirizzo: registralo prima di usare la
nuova chiave. Cambiano anche i collegamenti degli account, perché contengono entrambi gli id.

## Accedere tramite Tasselli

Un provider runtime può terminare nello stesso login Tasselli dei
[provider fissi](/tasselli-dotnet/0.40.0/en/oidc-login#sign-in-through-tasselli): stesso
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
    ExternalProviderKey key = await AdmitAsync(http, provider); // product admission
    await bridge.BeginAsync(http, key, TasselliOidcLogin.CreateContext(http, "/dashboard"));
    // Turn the 302 into { authorizationUrl } as on the fixed path.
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
`/auth/external/callback`, o l'indirizzo proprio del provider; il completamento trasforma l'identità validata in un
`OidcExternalIdentity` e chiama `ILoginProviderLinks.ResolveAsync`:

| Membro | Valore |
| --- | --- |
| `ProviderId` | `ExternalAccount.LinkProviderId`: `external.` e 43 caratteri base64url |
| `ExternalAccount` | `ExternalAccountNamespace(Protocol, DriverId, TenantId, ProviderId, ClientNamespace)` |
| `Issuer`, `Subject` | l'issuer configurato e il subject stabile del provider |
| `Email`, `EmailVerified`, `DisplayName`, `PictureUrl` | ciò che dice il provider, vedi sotto |
| `ProviderAuthenticatedAt` | `auth_time` firmato per OIDC; sempre null per OAuth |

`EmailVerified` è la parola del provider, e un provider configurato da un cliente può
dirlo di qualsiasi indirizzo. Usalo per precompilare un modulo di registrazione o per
saltare la mail di conferma con un provider di cui ti fidi tu, come Google. Detto dal
provider di un cliente non prova nulla fuori da quel cliente: conferma l'indirizzo con una
mail tua prima di considerarlo verificato, e non cercare, collegare o unire mai un account
in base ad esso.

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

### Limitare ciò che il provider di un cliente può aprire

Chi gestisce il provider di un cliente decide chi accede tramite quel provider, quindi può
entrare come ogni account collegato. Nessun controllo di Tasselli può distinguerlo. Tieni
questo potere dentro il cliente:

- Fai aprire a un provider del tenant A solo sessioni per il tenant A. Leggi
  `ExternalAccount.TenantId` dell'identità in `ILoginProviderLinks.ResolveAsync`, rispondi
  null per un account che non appartiene a quel tenant, e nelle tue regole di accesso non
  ammettere altri tenant per una sessione iniziata lì.
- A una persona che appartiene a più tenant chiedi un altro accesso, o un fattore che ha
  presso di te, prima che la sessione raggiunga un secondo tenant.
- Non far accedere il tuo staff tramite il provider di un cliente.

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
scaduto non torna mai. Registra
[`AddTasselliIdentityCleanup`](/tasselli-dotnet/0.40.0/en/one-time-intents#clean-up) per eliminare le righe
scadute, oppure chiama `PurgeAsync` a intervalli tuoi: senza nessuno dei due
restano. Qualsiasi client di sessione del browser può avviare un login, quindi
limita anche la route di inizio per client e rete con
l'[action limiter](/tasselli-dotnet/0.40.0/en/action-limits).
Un intento Reauthenticate registra la chiave del soggetto, e la
[cancellazione del soggetto](/tasselli-dotnet/0.40.0/en/subject-erasure) elimina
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
        { "TenantId": "", "ProviderId": "discord", "ClientNamespace": "app-1", "Revision": "3", "Secret": "<from a secret store>" }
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
viene consultato o riscattato. `AddTasselliExternalProviders` registra l'implementazione
predefinita, che legge `IExternalProviderSource` e richiede che il provider del
namespace sia configurato, abilitato, con lo stesso driver, protocollo e
namespace del client; un host può registrarne una propria prima. Un provider
disattivato o ricreato nel frattempo risponde 403
`Authentication.MethodUnavailable` alla route di finish o del secondo fattore e
chiude la continuazione. `TasselliOidcRegistration.RedeemAsync` solleva
`StrongAuthenticationException` con lo stesso codice e non registra nulla;
`UseTasselliExceptionHandler` risponde 403, quindi la route del prodotto non ha bisogno di
un filtro. `PeekAsync` solleva la stessa eccezione e lascia intatto l'handle, che torna
utilizzabile se il provider viene riabilitato in tempo. Due casi sono voluti:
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

## Provare un provider prima di abilitarlo

Un amministratore che inserisce issuer, client id e segreto può provarli prima che
qualcuno acceda con quei dati, anche mentre la definizione è disabilitata. La prova è un
vero accesso presso il provider. Termina su una pagina della tua applicazione con il
nome, l'email e i metodi di accesso che il provider ha inviato, oppure con il passo che è
fallito. Non apre nessuna sessione, non collega nessun account e non conserva nessun
token.

```csharp
app.MapPost("/settings/sign-in/{provider}/test", async (
    HttpContext http, string provider, ExternalLoginBridge bridge) =>
{
    Admin admin = await AdmitAdminAsync(http, provider); // product admission
    ExternalLoginTestStart start = await bridge.BeginTestAsync(http, new(
        admin.ProviderKey,
        Owner: admin.SessionId,
        ReturnPath: $"/settings/sign-in/{admin.ProviderKey.ProviderId}/result"));
    return start.Failed is null
        ? Results.Ok(new { start.AuthorizationUrl })
        : Results.UnprocessableEntity(TestView.Of(start.Failed));
});

app.MapGet("/settings/sign-in/{provider}/test", async (
    HttpContext http, string provider, ExternalLoginBridge bridge) =>
{
    Admin admin = await AdmitAdminAsync(http, provider);
    ExternalLoginTest? test = bridge.ReadTest(http, admin.ProviderKey, admin.SessionId);
    return test is null ? Results.NotFound() : Results.Ok(TestView.Of(test));
});
```

La pagina invia JSON con `fetch` e apre `authorizationUrl`. Il provider rimanda il
browser allo stesso indirizzo di un accesso, condiviso o proprio, il bridge lo reindirizza a `ReturnPath` e
quella pagina legge la seconda route. `TestView` è un tipo tuo, con i tuoi testi.

- **Chi può provare** lo decidi tu. Ammetti chi può modificare il provider, e dai alle
  due route i limiti delle altre route di impostazioni: ogni prova invia qualche
  richiesta al provider.
- **`Owner`** è un valore stabile per la persona e la sua sessione, da 1 a 128 caratteri.
  Solo lo stesso owner nello stesso browser legge il risultato, per cinque minuti. Una
  nuova prova lo sostituisce.
- **`IExternalProviderSource` restituisce anche le definizioni disabilitate.** L'accesso
  continua a rifiutarle. Se la tua sorgente le nasconde, la loro prova termina con
  `Configuration`.
- **Il segreto** viene letto per la revisione esatta, come in un accesso, quindi salvalo
  anche per una definizione disabilitata.
- **`Revision`** dice che cosa è stato provato. Confrontala con quella corrente, così un
  risultato buono non compare dopo che qualcuno ha modificato la definizione.

`Failure` è null quando l'accesso è riuscito. Altrimenti indica il passo:

| `Failure` | Significato | Che cosa può dire la pagina |
| --- | --- | --- |
| `Configuration` | Nessuna definizione, una che il suo driver rifiuta, o una cambiata durante la prova | "Controlla le impostazioni, salvale e riprova." |
| `Discovery` | Il documento di discovery o le chiavi di firma non si leggono, oppure indicano un indirizzo che il driver non consente | "Non riusciamo a leggere le impostazioni del provider. Controlla l'indirizzo." |
| `Issuer` | Il provider indica un issuer diverso da quello della definizione | "Il provider indica un issuer diverso da quello inserito." |
| `Refused` | Il provider ha rimandato il browser con un errore, per esempio `access_denied` | "L'accesso è stato annullato, oppure la directory non consente questa applicazione." |
| `Credentials` | Manca il segreto per questa revisione, il tuo archivio non è riuscito a leggerlo, oppure il provider ha risposto `invalid_client` | "Il provider non accetta il client id o il segreto. Il segreto può essere sbagliato o scaduto." |
| `Exchange` | L'endpoint dei token ha dato un altro errore, o nessuna risposta utilizzabile | "Il provider non ha completato l'accesso. Guarda il suo log." |
| `IdToken` | L'ID token manca o non è valido | "La risposta del provider non è valida per questa applicazione." |
| `Profile` | I claim o il profilo non formano un'identità valida | "Il provider non ha inviato un profilo utilizzabile. Controlla che cosa può leggere l'applicazione." |
| `Other` | Qualsiasi altra cosa | "La prova non è terminata. Riprova." |

`Other` a ogni prova di una definizione con il proprio indirizzo di ritorno significa che il
BFF non inoltra la risposta sul [percorso su cui è arrivata](/tasselli-dotnet/0.40.0/en/bff-authentication).

`ProviderError` è il codice di errore inviato dal provider, come `invalid_client`, oppure
null. Il nome, l'email, i metodi e il codice sono testo che arriva da fuori: fai l'escape
sulla pagina.

**Alcuni errori non tornano mai indietro.** Quando il client id o l'indirizzo di callback
è sbagliato, il provider mostra una propria pagina di errore e non rimanda il browser.
Accanto al pulsante mostra [l'indirizzo da registrare](/tasselli-dotnet/0.40.0/en/runtime-external-login#show-the-address-to-register), e spiega che un errore
sulla pagina del provider di solito riguarda uno di questi due valori.

`Methods` è ciò che il provider ha firmato in `amr`, e un elenco vuoto è un risultato
normale. Microsoft Entra invia il claim quando l'amministratore [lo aggiunge alla
registrazione dell'app](https://learn.microsoft.com/entra/identity-platform/optional-claims-reference),
e un provider OAuth non lo invia mai. L'elenco serve solo da mostrare: Tasselli non lo
conta come secondo fattore. `DisplayName` è null quando la definizione non chiede il nome,
perché gli scope predefiniti sono `openid email`.

Per provare un nuovo segreto mentre le persone accedono con quello vecchio, restituisci la
bozza con una chiave propria, come `entra-draft`, e `Enabled` false. Dopo una prova
riuscita copia i valori nella definizione in uso e dalle una nuova `Revision`. Una prova
non collega nessun account, quindi niente resta legato alla chiave della bozza.

Una bozza con `UseOwnCallback` ha un indirizzo proprio, perché la sua chiave è un'altra.
Registra quell'indirizzo per la prova e rimuovilo dopo. La bozza dimostra il client e il
segreto, non la registrazione dell'indirizzo in uso: per quella, prova ancora una volta la
definizione in uso dopo la modifica.

Per il provider la prova è un accesso come gli altri. Compare nel suo log, un consenso dato
durante la prova resta, e i token restano validi fino alla scadenza. Un sito sul
Kit SvelteKit richiede il Kit 0.10.0 per eseguire una prova attraverso il suo BFF.

## Revocare i token del provider con un adapter con chiave

Un driver può conservare i token emessi dal suo provider e
revocarli in seguito: vedi [conservare e revocare i token del provider](/tasselli-dotnet/0.40.0/en/oidc-login#keep-and-revoke-provider-tokens)
per la conservazione, il sink e gli esiti. Un driver il cui provider pubblica un
`revocation_endpoint` RFC 7009 lo elenca in `RevocationEndpoints` e Tasselli lo chiama. Un
provider con una propria API di revoca richiede un `IProviderTokenRevocationAdapter` con
chiave, registrato con l'id del driver.

GitHub è un provider di questo tipo. I token delle sue OAuth app non scadono e non viene
emesso nessun refresh token, quindi la conservazione `Revocation` consegna l'access token.
GitHub revoca il grant con `DELETE /applications/{client_id}/grant`, autenticazione basic
con client id e secret e l'access token in un corpo JSON. Il percorso contiene il client
id, quindi il driver elenca `RevocationOrigins` e lascia vuoto `RevocationEndpoints`. Un
driver che elenca solo le origini richiede l'adapter, e l'host non si avvia senza.
`RevocationAuthentication` mantiene il valore predefinito perché l'adapter si autentica da
sé e Tasselli non lo legge.

```csharp
services.AddTasselliExternalProviders(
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
        TokenRetention = ProviderTokenRetention.Revocation,
        RevocationOrigins = [new Uri("https://api.github.com")],
    });
services.AddKeyedSingleton<IProviderTokenRevocationAdapter, GitHubRevocation>("github");
services.AddScoped<IProviderTokenSink, MyTokenSink>();
```

```csharp
public sealed class GitHubRevocation : IProviderTokenRevocationAdapter
{
    public async Task<ProviderTokenRevocationResult> RevokeAsync(
        ProviderTokenRevocationContext context,
        CancellationToken cancellationToken)
    {
        ProviderTokenRevocationRequest request = context.Request;
        string secret = await context.ClientSecretAsync(cancellationToken);
        using var message = new HttpRequestMessage(
            HttpMethod.Delete,
            new Uri("https://api.github.com/applications/"
                + Uri.EscapeDataString(request.OAuthClientId) + "/grant"))
        {
            Content = JsonContent.Create(new { access_token = request.RevealToken() }),
        };
        message.Headers.Authorization = new AuthenticationHeaderValue(
            "Basic",
            Convert.ToBase64String(Encoding.UTF8.GetBytes(
                request.OAuthClientId + ":" + secret)));
        using HttpResponseMessage response =
            await context.Client.SendAsync(message, cancellationToken);
        return (int)response.StatusCode switch
        {
            204 => new(ProviderTokenRevocationOutcome.Revoked),
            429 or >= 500 => new(ProviderTokenRevocationOutcome.Unavailable),
            // 422 is GitHub's documented validation failure.
            _ => new(ProviderTokenRevocationOutcome.Rejected),
        };
    }
}
```

`context.Client` è vincolato a `https://api.github.com`, rifiuta i redirect e gli indirizzi
privati e porta uno User-Agent Tasselli stabile. Il secret arriva dal tuo
`IExternalProviderSecretSource` per il binding corrente. GitHub documenta 204 per il
successo e 422 per un errore di validazione. Non documenta la risposta per un grant già
eliminato, quindi l'esempio la lascia `Rejected`; se la mappi su `AlreadyInvalid`, scrivi in
un commento che l'hai osservata e non letta in una specifica. Il risultato dell'adapter è
limitato come quello di un adapter integrato, e un'eccezione vale `Unavailable`.

## Rete e limiti

I consumer possono riusare le stesse protezioni HTTP al di
fuori del login Tasselli tramite `ExternalHttpClientPolicy` pubblico e
`ExternalHttpClientFactory.Create(policy)`. Sono obbligatorie `AllowedOrigins`
HTTPS esplicite; `PinnedEndpoints` facoltativo limita ogni richiesta a URL esatti.
Il client restituito è gestito dal chiamante e conserva i controlli SSRF di
DNS/socket, restrizioni su redirect, proxy e cookie, convalida TLS e gli stessi
budget di risposta/tempo. Le policy appartengono alla configurazione dell'host
attendibile. Override dell'host/SNI, HTTP/3 e policy di upgrade del protocollo
sono rifiutati, affinché le richieste non aggirino l'origine approvata o il
controllo della connessione TCP. HTTP/1.1 e HTTP/2 restano supportati.
Per URL scelti da tenant o clienti, senza un elenco fisso di origini, usa invece il
[client protetto](/tasselli-dotnet/0.40.0/en/guarded-http); entrambi condividono il nucleo di connessione e
la regola degli indirizzi. Le
richieste OAuth runtime usano lo stesso livello HTTP. La selezione iniziale del
profilo proprio resta fissata nella definizione del provider; letture API
aggiuntive da un adattatore attendibile mantengono la propria policy di origine e
possono seguire l'ordine necessario all'adattatore. Discovery/JWKS restano
limitati da policy di origine dedicate perché i relativi URL provengono dalla
discovery. Un'origine approvata da sola non può autorizzare un percorso di profilo
pubblico arbitrario come identità iniziale di accesso.

Per più frontend pubblici, vedi [il contratto BFF per origine e cookie](/tasselli-dotnet/0.40.0/en/bff-authentication#serve-several-public-frontends).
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
configurazione. Con più di 128 provider in uso insieme gli accessi restano corretti,
ma quelli che non trovano posto nella cache rileggono ogni volta il documento di
discovery e le chiavi. Le opzioni di autenticazione denominate sono locali alla richiesta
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

Una callback di accesso rifiutata lascia una riga nella categoria di log
`Tasselli.Authentication.OpenIdConnect.ExternalLoginBridge`, con l'id del provider, l'id
del tenant e un motivo fisso:

| Motivo | Significato | Livello |
| --- | --- | --- |
| `Credentials` | Il client secret manca o il provider lo ha rifiutato | Warning |
| `Exchange` | Il provider non ha scambiato il codice | Warning |
| `Issuer` | La risposta indica un altro issuer, o manca quello promesso dai metadata | Warning |
| `IdToken` | L'ID token manca o non è valido | Warning |
| `Profile` | Il provider non ha dato un'identità utilizzabile | Warning |
| `Configuration` | Nel frattempo il provider è stato disattivato, cambiato o rimosso | Warning |
| `Refused` | La persona o il provider ha rifiutato | Information |
| `Other` | Tutto il resto: una pagina aperta due volte, un cookie mancante, un completamento che ha rifiutato | Information |

Una risposta il cui stato non è stato scritto da questo host, o arrivata troppo tardi, non
nomina alcun provider e non scrive righe. Per il codice di errore esatto del provider esegui
una [prova di connessione](/tasselli-dotnet/0.40.0/en/runtime-external-login#test-a-provider-before-you-enable-it).

Un logout avviato dal provider, front-channel o back-channel di OpenID Connect, non è
supportato: Tasselli non espone un indirizzo per riceverlo, e una persona rimossa presso il
provider mantiene la sessione qui finché non termina. Tieni brevi le sessioni di questi
account, oppure revocale dal tuo codice quando il provider ti avvisa, per esempio con la sua
API di provisioning.
