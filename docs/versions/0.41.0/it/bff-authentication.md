# Integrare OIDC dietro un BFF

Collega un client browser o Capacitor tramite un BFF, mantenendo espliciti i
confini della convalida del provider, della risoluzione dell'account e della
sessione locale. Il contratto API completo è nella guida all'[accesso esterno](/tasselli-dotnet/0.41.0/en/oidc-login).

Un'asserzione di sessione firmata non autorizza mai una chiamata API. Tasselli
può dare a un BFF senza stato una dichiarazione firmata di chi
possiede la sessione, ma ogni richiesta API resta autenticata dal token di
accesso opaco e dalla riga di sessione e autorizzata dal prodotto dentro l'API;
consulta
[verificare l'asserzione di sessione nel BFF](/tasselli-dotnet/0.41.0/en/bff-authentication#verify-the-session-assertion-in-the-bff).

## Definire prima la topologia

Per esempio, il browser raggiunge `https://app.example.test` e il BFF inoltra
`/api/*` a un'API privata. Configura quell'origine pubblica e il prefisso `/api`
sia in `OidcProvider` sia in `OidcBffOptions`. Il gestore privato continua a
corrispondere a `/auth/oidc/callback/{providerId}` dopo che il BFF rimuove
`/api`.

Registra presso il provider l'URL pubblico esatto:
`https://app.example.test/api/auth/oidc/callback/google`. I profili Microsoft e
Apple usano il proprio ID provider finale. Registra deliberatamente gli ID client
Google/Apple e la modalità tenant Microsoft; Tasselli non configura le console.
Tasselli supporta i profili Microsoft espliciti `common`,
`organizations` e `consumers`, con convalida mantenuta di emittenti e chiavi
multitenant.

## Autenticare il trasporto dal BFF all'API

Installa `UseTasselliOidcBff` prima dell'autenticazione nel ramo proxy protetto.
Il suo delegate obbligatorio verifica l'effettiva provenienza server-to-server,
per esempio tramite mTLS o una credenziale di servizio verificata. Applica poi
solo l'origine pubblica e il prefisso fissi. Un cookie del browser, Origin o
X-Forwarded-Host non autentica un proxy.

Il delegate è un punto di integrazione obbligatorio dell'applicazione. Non copiare
in un host un'implementazione `return true`. Con il forwarding ASP.NET
convenzionale, configura proxy/reti attendibili esatti invece di accettare tutti i
proxy e gli host inoltrati. Vedi [sicurezza delle richieste](/tasselli-dotnet/0.41.0/en/request-security)
per gli altri controlli sul trasporto privato.

## Servire più frontend pubblici

Aggiungi le origini HTTPS esplicitamente ammesse a
`AdditionalPublicOrigins` sia su `OidcProvider` sia su `OidcBffOptions` (oppure
alle opzioni passate a `AddTasselliExternalProviders`). Condividono
`PublicPathBase`; registra nella console del provider la callback derivata esatta
per ogni origine. Mantieni stabili gli ID provider e i namespace client quando
aggiungi un frontend.

L'overload a quattro argomenti di `UseTasselliOidcBff` autentica prima il proxy,
poi chiama il resolver dell'origine del prodotto. Associa una credenziale BFF
verificata o un'identità mTLS alla sua origine pubblica configurata. L'origine
selezionata deve appartenere alla allowlist; un host inoltrato, Origin del browser
o una comune etichetta di sito non verificata non possono selezionarla. L'overload
originale continua a selezionare l'origine primaria.

Ogni flusso conserva l'origine selezionata nello stato di protocollo protetto.
Redirect e scambio del codice usano la callback di quell'origine. Una callback su
un altro frontend consentito fallisce prima dello scambio di token, anche se
qualcuno copia stato e cookie originali. Questo vale per i profili OIDC fissi e
per i bridge OIDC/OAuth runtime.

Tutte le risposte di avvio e callback devono preservare i singoli header
`Set-Cookie`: non soltanto i cookie locali di accesso/rinnovo, ma anche i cookie
Tasselli per intento, correlazione e nonce, incluse le eliminazioni. Inoltra i
loro cookie soltanto tramite il frontend pubblico corrispondente. Mantieni la
semantica Secure, HttpOnly, SameSite e host-only; non combinare mai più header
Set-Cookie in un valore separato da virgole. Un interceptor che inoltra solo
`__access` e `__refresh` non è sufficiente. Prima di attivare il traffico, prova
due cookie jar indipendenti dei frontend e la form POST cross-site di Apple;
Tasselli non può configurare le route BFF del prodotto.

## Implementare le porte del prodotto

| Porta o stato | Responsabilità |
| --- | --- |
| `IOidcLoginIntentStore` | Intento durevole, a scadenza, vincolato a provider/client e consumo atomico monouso tra repliche; `AddTasselliOidcLoginIntentStore<TContext>()` fornisce uno store EF |
| `IOidcLoginCompletion` | Ammissione corrente di utente/collegamento, chiave esterna stabile, audit e passaggio locale a MFA/sessione |
| `IOidcClientSecretSource` | Segreto runtime del client riservato; Apple usa il proprio JWT firmato come segreto client; `AddTasselliOidcClientSecrets(section)` legge gli altri dalla configurazione |
| Stato BFF in sospeso | Associazione originaria a client/sessione e contesto di ritorno sicuro, non un UserId anonimo dal JSON |
| Data Protection condivisa | Leggibilità di correlazione/stato tra istanze API |

Persisti e proteggi le chiavi prima di fare affidamento su callback tra istanze.
Segui [protezione dei segreti](/tasselli-dotnet/0.41.0/en/secret-protection) e
gestisci le migrazioni per gli archivi del prodotto. Un'identità valida del
provider non è una sessione applicativa né un grant al tenant.

## Completare l'accesso dal browser

Da una POST del prodotto protetta contro CSRF, crea l'attendibile
`OidcLoginContext` e chiama `BeginAsync`. Quando è Tasselli a
completare il login, il contesto arriva da `TasselliOidcLogin.CreateContext`,
che richiede `X-Session-CSRF`: la chiamata di avvio è una POST JSON da script,
non una form POST di primo livello, che non può inviare quell'header.
`BeginAsync` risponde con una challenge 302, che una XHR o una fetch cross-origin
non può usare: l'endpoint dell'host la trasforma in un corpo JSON 200
`{ "authorizationUrl": <Location> }` che mantiene gli header Set-Cookie, e la SPA
naviga verso quell'URL. Il BFF restituisce quel JSON alla SPA, mai un 302 grezzo.
Consulta [accedere tramite Tasselli](/tasselli-dotnet/0.41.0/en/oidc-login#sign-in-through-tasselli).
Conserva Origin e i singoli header Set-Cookie. I cookie di correlazione, nonce e intento
appartengono all'host pubblico del BFF. Mantieni il comportamento SameSite
cross-site richiesto dalla form POST Apple.

La callback convalida l'intero flusso con codice, consuma l'intento originario e
chiama la porta di completamento del prodotto. Registra un risultato locale
vincolato al client; il BFF riscatta il risultato e imposta i propri cookie di
sessione. Non inserire mai un token del provider o un ContextId non associato in
un redirect come credenziale di completamento. Non firmare direttamente il
principal upstream del provider nella sessione applicativa.

## Inoltrare la callback del provider runtime

Un provider runtime (vedi
[accedere tramite Tasselli](/tasselli-dotnet/0.41.0/en/runtime-external-login#sign-in-through-tasselli))
reindirizza il browser alla callback condivisa, una sola per ogni tenant, driver e
provider, oppure, quando la sua definizione imposta `UseOwnCallback`, a
[un indirizzo proprio](/tasselli-dotnet/0.41.0/en/runtime-external-login#give-a-provider-its-own-return-address).
Registra presso il provider `https://<public origin><PublicPathBase>` seguito da quel
percorso, per esempio `https://app.example.test/api/auth/external/callback` quando
`OidcBffOptions` è `("https://app.example.test", "/api")`. Il BFF, per esempio una route
server SvelteKit su un Worker che raggiunge l'API tramite un service binding privato,
inoltra entrambe così:

| Passo | Contratto |
| --- | --- |
| Route pubbliche | `<PublicPathBase>/auth/external/callback`, e `<PublicPathBase>/auth/external/return/` seguito da esattamente 64 caratteri esadecimali minuscoli: `GET` con la query invariata; `POST` con `application/x-www-form-urlencoded` solo per un provider configurato con `UseFormPost` |
| Route a monte | Il percorso su cui è arrivata la risposta, invariato, senza `PublicPathBase`, sul trasporto server-to-server autenticato che `UseTasselliOidcBff` ammette e associa all'origine pubblica; mai un `Host` o un `Origin` del browser inoltrato |
| Parametri | `state` ed esattamente uno tra `code` ed `error`, più tutto ciò che il provider invia (`iss`, `scope`, `error_description`); inoltrali tutti invariati. Al massimo 16 parametri a valore singolo, 16.384 caratteri ciascuno, `code` al massimo 4.096, nomi dei campi del form al massimo 64 caratteri e query o corpo al massimo 32.768. Una richiesta con `id_token` o `access_token`, un `GET` con un corpo o un `POST` con una query viene rifiutata |
| Cookie della richiesta | Ogni cookie `__Host-tasselli.external.*`: il cookie dell'intento `__Host-tasselli.external.<intent>` e i cookie `correlation.` e `nonce.` impostati dalla chiamata di avvio. Sono `SameSite=None`, quindi il browser li invia nel redirect cross-site o nel POST del form del provider |
| Successo | 302 con un `Location` locale (il `returnPath` di `CreateContext`, per esempio `/dashboard`) e `Set-Cookie` per `__Host-tasselli-continuation` (`SameSite=Lax`, 5 minuti) più le cancellazioni dei cookie del flusso. Restituisci il 302 al browser così com'è, risolto rispetto all'origine pubblica, mantenendo separato ogni header `Set-Cookie` |
| Errore | 401 JSON `{ "code": "Authentication.ExternalRejected", "traceId": ... }` con `Cache-Control: no-store`. Il BFF può mostrare una propria pagina, ma inoltra comunque gli header `Set-Cookie` |
| Proxy non ammesso | 403 JSON `{ "code": "Authentication.BffRejected", "traceId": ... }` da `UseTasselliOidcBff` quando la credenziale server-to-server manca o è errata; il bridge non viene eseguito e l'intento resta non consumato. Indica un errore di configurazione del BFF, non un errore dell'utente |

**Inoltra il percorso della richiesta**, mai uno preso dal flusso in corso o dalla
configurazione del provider. L'API rifiuta una risposta arrivata su un indirizzo diverso da
quello che il suo provider usa, e può farlo solo se il BFF dice dove è arrivata.

Le regole scritte per `/auth/external/callback`, come una route di un reverse proxy o un
limite di richieste, non coprono `/auth/external/return/`: aggiungilo. Ogni percorso di
quella forma riceve lo stesso rifiuto, che un provider lo abbia o no, quindi il limite di
richieste deve contarli insieme.

La callback viene eseguita prima dell'autorizzazione del prodotto e non richiede
un cookie di sessione: il vincolo con il client viaggia nello state protetto e
nel cookie di continuazione sigillato. Le route di finish e del secondo fattore
rispondono 403 `Authentication.MethodUnavailable` quando il provider è stato
disabilitato o ricreato dopo la callback. Dopo il redirect, la SPA invia
`{requestId}` a `<PublicPathBase>/auth/identity/login/browser/oidc/complete` con
`X-Session-CSRF`, i cookie di sessione e il cookie di continuazione, esattamente
come per un provider fisso; la risposta è la sessione, la richiesta del secondo
fattore o 403 `Authentication.AccountNotLinked` con un handle di registrazione.

## Inoltrare i cookie e gli header di Tasselli

Il BFF deve inoltrare ogni cookie e header di Tasselli in entrambe le
direzioni e conservare singolarmente ogni header `Set-Cookie`. Con il
`CookiePrefix` predefinito `__Host-tasselli-`, che i nomi con `tasselli.` e
`.AspNetCore.` non seguono:

| Cookie | Scritto da | Scopo |
| --- | --- | --- |
| `__Host-tasselli-access` | login di sessione, refresh | Token di accesso opaco |
| `__Host-tasselli-refresh` | login di sessione, refresh | Token di refresh opaco |
| `__Host-tasselli-client` | contesto di sessione, login | Associazione al client della sessione |
| `__Host-tasselli-context` | grant di sessione | Asserzione di sessione firmata; solo con `AddTasselliSessionAssertions` |
| `__Host-tasselli-continuation` | callback OIDC | Esito sigillato di un login OIDC per 5 minuti; solo con `AddTasselliIdentityOidcLogin` |
| `__Host-tasselli-reauthentication` | callback OIDC di una riautenticazione | Esito sigillato di una riautenticazione presso il provider; solo con `AddTasselliIdentityOidcReauthentication` |
| `__Host-tasselli.oidc.*` | avvio e callback di un provider fisso | Stato dell'intento, compresa la sua cancellazione |
| `.AspNetCore.Correlation.*`, `.AspNetCore.OpenIdConnect.Nonce.*` | avvio e callback di un provider fisso | Stato di correlazione e nonce di ASP.NET Core, comprese le cancellazioni. Non hanno il prefisso `__Host-`, e un accesso senza di essi viene rifiutato |
| `__Host-tasselli.external.*` | avvio e callback di un provider runtime | Stato di intento, correlazione e nonce, comprese le cancellazioni |
| `__Host-tasselli-rf` | Un login con secondo fattore che ha chiesto di ricordare il dispositivo | Il segreto del fattore ricordato; solo con `RememberedFactor` nell'[accesso condizionale](/tasselli-dotnet/0.41.0/en/conditional-access#weaker-skip-the-second-factor-on-a-remembered-device-inside-a-zone) |

Le scritture dal browser richiedono anche l'header `X-Session-CSRF`, e i client
nativi l'header `X-Session-Binding`. Il token CSRF scade dopo
`SessionHttpOptions.CsrfLifetime` (30 minuti per impostazione predefinita),
quindi una scheda che torna attiva chiama `GET /auth/session/browser/context`
prima del rinnovo, altrimenti il rinnovo risponde 403
`Authentication.CsrfRejected`.

Il cookie di contesto è `HttpOnly`, `Secure`, `SameSite=Lax` e scade con il
token di accesso; per un login transitorio (`persistent: false`) e per
un'impersonificazione è un cookie di sessione. Il cookie di continuazione è `HttpOnly`, `Secure`, `SameSite=Lax`,
path `/` e dura 5 minuti. Tasselli cancella il cookie di contesto al logout,
alla revoca di tutte le sessioni e ogni volta che scrive un grant o una
selezione di contesto senza asserzione, così il BFF non conserva mai un contesto
precedente.

Il cookie `rf` è `HttpOnly`, `Secure`, `SameSite=Strict` e legato all'host, con un
`Max-Age` pari a quanto resta del grant. Tasselli non lo cancella al logout: il
dispositivo resta ricordato finché il grant scade o viene revocato. Un BFF davanti
a un browser conserva il segreto in un proprio cookie, non lo dà mai allo script
della pagina e lo invia a Tasselli nell'header `X-Tasselli-Remembered-Factor` nelle
richieste di login primario, in `GET /state`, in `DELETE /remembered-factors` e
in `POST /revoke-others`. Senza l'header `DELETE /remembered-factors` non revoca
nulla e risponde `{revoked: 0}`, e revoke-others revoca anche la concessione del
dispositivo che lo chiede insieme alle altre. Invialo in un solo modo: un cookie
e un header diversi valgono come nessun segreto. Un cookie `SameSite=Strict` non
viaggia con una navigazione da un altro sito, quindi un login che torna da un
provider di identità o da un link via email legge il segreto nella richiesta di
completamento o di riscatto sul tuo sito.
Oscura l'header e il cookie in qualsiasi log delle richieste.

## Verificare l'asserzione di sessione nel BFF

L'asserzione non autorizza mai una chiamata API. Ogni richiesta API è
autenticata dal token di accesso opaco e dalla riga di sessione, e autorizzata
dal prodotto dentro l'API. Il BFF può usare l'asserzione solo per instradare,
visualizzare e rifiutare in anticipo, e l'API deve autorizzare da sé team,
tenant e permesso. Funziona solo quando l'host aderisce:

```csharp
services.AddTasselliSessionHttp(...);
services.AddScoped<ISessionClaimsSource, ProductSessionClaims>();
services.AddTasselliSessionAssertions(options =>
    options.Keys = [new SessionAssertionKey("2026-11", privateKeyPemFromVault)]);

app.MapTasselliSessionContext();
```

Ovunque venga scritto un grant di sessione (login e refresh della sessione, ogni
route di login di Tasselli, avvio di un'impersonificazione e selezione del
contesto), Tasselli emette un JWS ES256 compatto con l'header `typ`
`tasselli-session+jwt` e questi claim:

| Claim | Valore |
| --- | --- |
| `iss`, `aud` | `StrongAuthenticationOptions.Issuer`, `InteractiveSessionOptions.ApplicationId` |
| `sub`, `auth` | ID utente e authority |
| `sid` | ID della sessione |
| `iat`, `exp` | Ora, e la scadenza del token di accesso contenuto nel grant |
| `asr`, `aat` | Livello di garanzia della sessione come nome camelCase, e ora di autenticazione in secondi epoch |
| `rst` | Tipo di restrizione, se la sessione è limitata |
| `ctx` | ID del contesto selezionato, se ne è selezionato uno |
| `act` | `{ "sub": "<staff user id>" }` in una sessione di impersonificazione |
| `prd` | Claim del prodotto da `ISessionClaimsSource`, se ne restituisce |

I browser la ricevono nel cookie `__Host-tasselli-context`, che il Worker legge
dall'header dei cookie inoltrato; i client nativi ricevono un membro `context`
nel grant, `null` se non è stata emessa. Verifica la firma con la chiave
pubblica di `GET /auth/identity/jwks` (anonima, `Cache-Control: public,
max-age=300`, mai un membro privato; la pubblicazione è attiva a meno che
`PublishKeys` sia false). Un Worker che conserva solo chiavi pubbliche non può
emettere asserzioni, per questo si usa ES256 e non un segreto condiviso.

Limiti e aggiornamento:

- L'asserzione viene emessa al login e al refresh, non nelle richieste
  ordinarie, quindi i suoi claim sono aggiornati quanto la cadenza del refresh:
  al massimo `AccessLifetime` (5 minuti per impostazione predefinita, al massimo
  15). Un logout o una revoca raggiunge il BFF al refresh successivo, entro
  `exp`.
- Il JWS codificato è limitato a 3.800 byte, così nome e valore del cookie
  restano sotto il limite di 4.096 byte del browser; un cookie più grande viene
  scartato senza avviso. Oltre il limite, o quando `ISessionClaimsSource` genera
  un'eccezione, non viene emessa alcuna asserzione, il cookie viene cancellato,
  il login riesce e l'omissione viene contata su
  `fabricators.session_assertions.skipped`. Mantieni i claim del prodotto entro
  circa 2 KB. Il percorso dell'API non cambia.
- `prd` è leggibile da chiunque possieda il cookie. Non inserirvi mai un segreto.
- Una sorgente di claim che restituisce null omette `prd`; l'asserzione viene
  emessa comunque.
- Senza la registrazione ogni risposta di sessione mantiene il corpo e gli
  header `Set-Cookie` consueti.

`POST /auth/identity/session-context` accetta `{ "contextId": "team-7" }` (da 1
a 128 caratteri, senza caratteri di controllo, oppure `null` per azzerare) da una
sessione senza restrizioni. Decide `ISessionClaimsSource.CanSelectContextAsync`;
false, o nessuna sorgente di claim registrata, risponde 403
`Authentication.AccessDenied`. La scelta è salvata sulla sessione, sopravvive al
refresh e viene ricontrollata a ogni refresh; quando diventa false la selezione
viene azzerata e la nuova asserzione non ha `ctx`. `ContextId` è una selezione,
mai una prova di appartenenza: il codice dell'API che lo legge autorizza da sé il
team. `GET /auth/identity/session` restituisce i claim come JSON più
`expiresAt`, l'alternativa di introspezione per un BFF che preferisce una
chiamata (funziona anche senza chiavi configurate).

### Conservare le chiavi di firma

Carica ogni chiave dal tuo archivio di segreti in `SessionAssertionOptions.Keys`,
mai da una configurazione salvata nel repository. Le chiavi sono P-256 in PEM,
fino a quattro con ID distinti da 1 a 64 caratteri tra `A-Z a-z 0-9 . _ -`; la
prima firma e tutte vengono pubblicate. Un PEM non valido, una chiave che non è
P-256 o un ID errato impediscono l'avvio. Zero chiavi è un valore valido e lascia
solo la route di introspezione. Consulta
[protezione dei segreti](/tasselli-dotnet/0.41.0/en/secret-protection).

Ruota le chiavi senza una finestra in cui un'asserzione valida non supera la
verifica:

1. Aggiungi la nuova chiave come seconda e distribuisci.
2. Attendi almeno il `max-age` del JWKS (300 secondi) più l'eventuale cache delle
   chiavi nel Worker.
3. Sposta la nuova chiave al primo posto e distribuisci; le nuove asserzioni sono
   firmate con essa.
4. Attendi `AccessLifetime`, così le asserzioni firmate con la vecchia chiave
   sono scadute.
5. Rimuovi la vecchia chiave.

La rimozione di una chiave compromessa ha effetto su un verificatore solo dopo lo
stesso tempo di cache.

## Elevare la sessione tramite il proxy

`POST /auth/session/browser/elevate` si trova sotto lo stesso
prefisso `/auth/session/browser/*` di login, refresh e logout, quindi un proxy
che inoltra già quel prefisso la raggiunge senza una nuova route. Inoltra i
cookie di sessione e l'intestazione X-Session-CSRF come per le altre scritture;
una richiesta senza di essi viene rifiutata con 401 prima che la prova venga
letta, mentre una prova rifiutata risponde 400, così il client non la scambia
per una sessione scaduta. La prova proviene dal flusso di step-up dell'host,
come una riautenticazione OIDC recente completata con
CompletePrimaryStepUpAsync, e deve essere legata alla stessa sessione. Vedi
[elevazione della sessione](/tasselli-dotnet/0.41.0/en/strong-authentication#session-elevation).

## Aggiungere l'accesso tramite SDK nativo

Configura un profilo `NativeClients` con `ValidAudiences` esatte e
`ValidAuthorizedParties` approvate. Avvia una challenge emessa dal server con
`BeginNativeAsync`; conserva l'associazione originaria del client nello stato BFF
attendibile. Fornisci all'SDK il nonce grezzo o il suo SHA-256 esadecimale
minuscolo secondo la convenzione configurata e il comportamento effettivo dell'SDK.
Evita il doppio hashing.

Restituisci tramite il BFF a `CompleteNativeAsync` l'ID della challenge
originaria/il nonce grezzo e l'ID token dell'SDK. Il bridge riusa il completamento
del prodotto corrente, senza impostare un cookie dell'host API né eseguire un
redirect. La callback web esistente resta solo per il codice. Un nonce fornito dal
client senza un intento vincolato dal server non offre la stessa protezione.

## Servire gli hub in tempo reale tramite il BFF

Un hub SignalR del prodotto,
mappato con `MapTasselliRealtime<THub>(route, policy)`, raggiunge il browser
tramite un percorso same-origin del BFF, e il browser continua a usare il client
ufficiale `@microsoft/signalr`. Questa sezione descrive il punto di vista del
backend; la guida del Kit "Use a realtime hub through the BFF" copre il lato
SvelteKit (il gate, il wrapper Node, il relay Workers e l'helper del client).
Il lato SvelteKit richiede Kit 0.4.0 o successivo.

### Topologia

```text
browser --wss /realtime/<hub>--> BFF (Node or Workers) --WebSocket, sealed session cookies--> backend hub
```

- Il browser non conosce mai l'origine del backend e non possiede alcuna
  credenziale del backend: nessun token di accesso, nessun token di refresh,
  nessun cookie del backend, nessun token nella query string.
- Solo WebSocket senza negotiate (`skipNegotiation`), così una richiesta apre
  una connessione e la connessione non ha bisogno di instradamento sticky.
  Server-sent events, long polling e Azure SignalR Service non sono serviti.
  L'eccezione è l'hub delle notifiche, i cui avvisi un prodotto può leggere
  anche come server-sent events che il Kit ripubblica quando non può usare il
  relay (vedi [Hub in tempo reale](/tasselli-dotnet/0.41.0/en/notifications#realtime-hub)).
- Una richiesta di preparazione, una normale route del BFF, rinnova la sessione
  quando la sua credenziale di accesso sta per scadere. Il BFF controlla poi
  l'upgrade, apre esso stesso l'handshake dell'hub con i cookie di sessione
  sigillati, come fa per ogni altra chiamata al backend, e inoltra la
  connessione finché uno dei due lati la chiude, la sessione scade o la persona
  esce.

### Cosa riceve l'hub

Il BFF costruisce da zero l'handshake verso il backend: i cookie di sessione
per il percorso dell'hub, `Origin` impostato sull'origine pubblica,
`X-Bff-Client-IP`, `X-Bff-Secret`, un `traceparent` figlio, il segreto di trace
quando è impostato e lo `User-Agent` del browser. Non inoltra mai i cookie del
browser, `Authorization`, `Sec-WebSocket-Extensions`, gli header di inoltro o
una query string. Quindi:

- Mappa gli hub con `MapTasselliRealtime<THub>(route, policy)`, non con il
  semplice `MapHub`: la connessione si chiude alla scadenza dell'accesso.
  Registra lo stesso hub con `AddTasselliRealtime<THub>` (l'hub delle notifiche
  si registra da solo) per avere il registro di chiusura immediata
  dell'[autenticazione forte](/tasselli-dotnet/0.41.0/en/strong-authentication#immediate-close-on-revocation),
  che la chiude appena la sua sessione viene revocata e la autentica di nuovo
  ogni 60 secondi.
- Lascia disattivato `EnableDetailedErrors` e tieni i dettagli interni fuori
  dai messaggi di `HubException`: i frame dell'hub arrivano al browser senza
  modifiche.
- Con l'[accesso condizionale](/tasselli-dotnet/0.41.0/en/conditional-access#say-where-the-client-address-comes-from),
  dichiara `AddressSource = BffAuthenticated`, elenca in `BffPeers` i
  peer socket del BFF e fai rimuovere al BFF un `X-Original-For` del client; il
  gate esegue `UseBffClientIp` al posto tuo.
- Esegui `UseBffClientIp` prima dell'autenticazione, elenca l'origine pubblica
  in `SessionHttpOptions.BrowserOrigins` e servi il backend in HTTPS.
- Non aggiungere mai un lettore di token dalla query string (per esempio un
  `OnMessageReceived` di JwtBearer che legge `access_token`) a un hub servito
  tramite un BFF.
- Con più di un processo dell'hub, o con revoche in un altro processo, registra
  un `ISessionEndChannel` distribuito e aggiungi il backplane SignalR del
  prodotto per gli invii.

### Frequenza delle riconnessioni

La connessione di una sessione Tasselli si chiude alla scadenza del suo accesso
(5 minuti per impostazione predefinita, al massimo 15), quindi ogni connessione
si riconnette almeno una volta per durata dell'accesso, ogni volta con un nuovo
id di connessione. L'hub rientra nei suoi gruppi in `OnConnectedAsync` e i push
inviati durante l'interruzione vanno persi: il client rilegge il proprio stato
dopo ogni riconnessione.

L'helper del client del Kit esegue la richiesta di preparazione prima di ogni
connessione e riconnessione, una scheda alla volta, e riavvia la connessione
poco prima che la credenziale di accesso scada, con un ritardo casuale perché
le schede non si riavviino insieme. Dai a `withAutomaticReconnect` una policy
senza il primo tentativo predefinito di SignalR a 0 ms, per esempio
`[2000, 10000, 30000]`: ogni riconnessione esegue una preparazione, quindi dopo
una distribuzione ogni scheda aperta colpirebbe altrimenti il BFF e il backend
nello stesso istante.

### Conflitti di rinnovo

La preparazione è l'unico punto che rinnova: il gate che apre il socket non lo
fa mai, perché la sua risposta non può portare i cookie di un rinnovo. Contano
due risposte del backend, entrambe 409 dalla route di rinnovo:

| Codice | Significato | Cosa fa il Kit |
| --- | --- | --- |
| `Authentication.RefreshConflict` | Il token di refresh è già stato usato da un'altra richiesta nella sua finestra di nuovo tentativo | Un conflitto ripetibile: l'helper del client attende un breve tempo casuale e riprova al massimo due volte; la sessione resta |
| `Authentication.RefreshSuperseded` | Il successore del token è già stato usato, quindi esiste un rinnovo più recente | La sessione termina: la persona accede di nuovo |

Anche una risposta di rinnovo 400 o 401 termina la sessione. Una corsa di
versione tra due schede sul contesto proprio del BFF è anch'essa un 409
ripetibile e non la termina mai.

### Chiusura delle connessioni

- **Revoca.** Un'uscita altrove, una modifica di password o di fattori o
  un'azione dello staff chiude subito le connessioni dell'hub della persona, su
  ogni processo dell'hub che riceve la fine della sessione tramite il tuo
  `ISessionEndChannel`. La riautenticazione periodica limita una consegna
  mancata a un intervallo. Vedi
  [Chiusura immediata alla revoca](/tasselli-dotnet/0.41.0/en/strong-authentication#immediate-close-on-revocation).
- **Le uscite proprie del BFF.** Un'uscita, una revoca di tutte le sessioni,
  una scadenza o un reset di sicurezza completato tramite questo BFF chiude le
  connessioni di quel browser nello stesso processo o isolate, senza attendere
  il backend. Anche un accesso sullo stesso browser le chiude e l'helper si
  riconnette con la nuova sessione. Gli altri processi del BFF si affidano alla
  chiusura del backend e alla durata dell'accesso.
- **Scadenza.** L'hub chiude una connessione quando la sua autenticazione
  scade; il BFF la termina qualche secondo dopo se è ancora aperta (5 secondi
  per impostazione predefinita). La durata dell'accesso resta il limite esterno
  per tutto ciò che entrambi mancano.

Cosa legge il client per ogni chiusura è descritto in
[Chiusura immediata alla revoca](/tasselli-dotnet/0.41.0/en/strong-authentication#immediate-close-on-revocation).
La correttezza non dipende mai dal motivo della chiusura: un client che si
riconnette si autentica di nuovo, e una sessione revocata riceve 401.

## Verificare prima di attivare il traffico

Prova Origin errato, header inoltrati contraffatti, correlazione assente,
emittente/audience/nonce errati, associazione di un altro client, riscatto
concorrente, intento scaduto e modifiche all'ammissione del prodotto. Verifica a
parte l'intero percorso locale di rinnovo/revoca. Per un host pubblico di
produzione, verifica anche il comportamento reale del provider, la conservazione
dei cookie nel proxy, la condivisione delle chiavi e le associazioni dominio/app
nativa.

Prosegui con [sessioni locali](/tasselli-dotnet/0.41.0/en/mobile-authentication),
[riautenticazione OIDC recente](/tasselli-dotnet/0.41.0/en/action-confirmation#oidc-only-users-dedicated-reauthentication)
e [presentazione della richiesta](/tasselli-dotnet/0.41.0/en/presentation-localization).
