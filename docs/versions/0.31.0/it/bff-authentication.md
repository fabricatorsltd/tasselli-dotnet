# Integrare OIDC dietro un BFF

Collega un client browser o Capacitor tramite un BFF, mantenendo espliciti i
confini della convalida del provider, della risoluzione dell'account e della
sessione locale. Questa guida usa Tasselli 0.31.0; il contratto API completo è
nella guida all'[accesso esterno](/tasselli-dotnet/0.31.0/en/oidc-login).

Un'asserzione di sessione firmata non autorizza mai una chiamata API. Dalla
0.26.0 Tasselli può dare a un BFF senza stato una dichiarazione firmata di chi
possiede la sessione, ma ogni richiesta API resta autenticata dal token di
accesso opaco e dalla riga di sessione e autorizzata dal prodotto dentro l'API;
consulta
[verificare l'asserzione di sessione nel BFF](/tasselli-dotnet/0.31.0/en/bff-authentication#verify-the-session-assertion-in-the-bff).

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
La versione 0.21.1 supporta i profili Microsoft espliciti `common`,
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
proxy e gli host inoltrati. Vedi [sicurezza delle richieste](/tasselli-dotnet/0.31.0/en/request-security)
per gli altri controlli sul trasporto privato.

## Servire più frontend pubblici

Dalla **0.21.1**, aggiungi le origini HTTPS esplicitamente ammesse a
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
| `IOidcLoginIntentStore` | Intento durevole, a scadenza, vincolato a provider/client e consumo atomico monouso tra repliche; `AddTasselliOidcLoginIntentStore<TContext>()` fornisce uno store EF (dalla 0.30.0) |
| `IOidcLoginCompletion` | Ammissione corrente di utente/collegamento, chiave esterna stabile, audit e passaggio locale a MFA/sessione |
| `IOidcClientSecretSource` | Segreto runtime del client riservato; Apple usa il proprio JWT firmato come segreto client; `AddTasselliOidcClientSecrets(section)` legge gli altri dalla configurazione (dalla 0.30.0) |
| Stato BFF in sospeso | Associazione originaria a client/sessione e contesto di ritorno sicuro, non un UserId anonimo dal JSON |
| Data Protection condivisa | Leggibilità di correlazione/stato tra istanze API |

Persisti e proteggi le chiavi prima di fare affidamento su callback tra istanze.
Segui [protezione dei segreti](/tasselli-dotnet/0.31.0/en/secret-protection) e
gestisci le migrazioni per gli archivi del prodotto. Un'identità valida del
provider non è una sessione applicativa né un grant al tenant.

## Completare l'accesso dal browser

Da una POST del prodotto protetta contro CSRF, crea l'attendibile
`OidcLoginContext` e chiama `BeginAsync`. Dalla 0.26.0, quando è Tasselli a
completare il login, il contesto arriva da `TasselliOidcLogin.CreateContext`,
che richiede `X-Session-CSRF`: la chiamata di avvio è una POST JSON da script,
non una form POST di primo livello, che non può inviare quell'header.
`BeginAsync` risponde con una challenge 302, che una XHR o una fetch cross-origin
non può usare: l'endpoint dell'host la trasforma in un corpo JSON 200
`{ "authorizationUrl": <Location> }` che mantiene gli header Set-Cookie, e la SPA
naviga verso quell'URL. Il BFF restituisce quel JSON alla SPA, mai un 302 grezzo.
Consulta [accedere tramite Tasselli](/tasselli-dotnet/0.31.0/en/oidc-login#sign-in-through-tasselli).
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

Disponibile dalla **0.30.0**. Un provider runtime (vedi
[accedere tramite Tasselli](/tasselli-dotnet/0.31.0/en/runtime-external-login#sign-in-through-tasselli))
reindirizza il browser a un'unica callback fissa per ogni tenant, driver e
provider. Registra presso il provider
`https://<public origin><PublicPathBase>/auth/external/callback`, per esempio
`https://app.example.test/api/auth/external/callback` quando `OidcBffOptions` è
`("https://app.example.test", "/api")`. Il BFF, per esempio una route server
SvelteKit su un Worker che raggiunge l'API tramite un service binding privato,
la inoltra così:

| Passo | Contratto |
| --- | --- |
| Route pubblica | `GET <PublicPathBase>/auth/external/callback` con la query invariata; `POST` con `application/x-www-form-urlencoded` solo per un provider configurato con `UseFormPost` |
| Route a monte | `/auth/external/callback`, senza `PublicPathBase`, sul trasporto server-to-server autenticato che `UseTasselliOidcBff` ammette e associa all'origine pubblica; mai un `Host` o un `Origin` del browser inoltrato |
| Parametri | `state` ed esattamente uno tra `code` ed `error`, più tutto ciò che il provider invia (`iss`, `scope`, `error_description`); inoltrali tutti invariati. Al massimo 16 parametri a valore singolo, 16.384 caratteri ciascuno, `code` al massimo 4.096, nomi dei campi del form al massimo 64 caratteri e query o corpo al massimo 32.768. Una richiesta con `id_token` o `access_token`, un `GET` con un corpo o un `POST` con una query viene rifiutata |
| Cookie della richiesta | Ogni cookie `__Host-tasselli.external.*`: il cookie dell'intento `__Host-tasselli.external.<intent>` e i cookie `correlation.` e `nonce.` impostati dalla chiamata di avvio. Sono `SameSite=None`, quindi il browser li invia nel redirect cross-site o nel POST del form del provider |
| Successo | 302 con un `Location` locale (il `returnPath` di `CreateContext`, per esempio `/dashboard`) e `Set-Cookie` per `__Host-tasselli-continuation` (`SameSite=Lax`, 5 minuti) più le cancellazioni dei cookie del flusso. Restituisci il 302 al browser così com'è, risolto rispetto all'origine pubblica, mantenendo separato ogni header `Set-Cookie` |
| Errore | 401 JSON `{ "code": "Authentication.ExternalRejected", "traceId": ... }` con `Cache-Control: no-store`. Il BFF può mostrare una propria pagina, ma inoltra comunque gli header `Set-Cookie` |
| Proxy non ammesso | 403 JSON `{ "code": "Authentication.BffRejected", "traceId": ... }` da `UseTasselliOidcBff` quando la credenziale server-to-server manca o è errata; il bridge non viene eseguito e l'intento resta non consumato. Indica un errore di configurazione del BFF, non un errore dell'utente |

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
`CookiePrefix` predefinito `__Host-tasselli-`:

| Cookie | Scritto da | Scopo |
| --- | --- | --- |
| `__Host-tasselli-access` | login di sessione, refresh | Token di accesso opaco |
| `__Host-tasselli-refresh` | login di sessione, refresh | Token di refresh opaco |
| `__Host-tasselli-client` | contesto di sessione, login | Associazione al client della sessione |
| `__Host-tasselli-context` | grant di sessione, dalla 0.26.0 | Asserzione di sessione firmata; solo con `AddTasselliSessionAssertions` |
| `__Host-tasselli-continuation` | callback OIDC, dalla 0.26.0 | Esito sigillato di un login OIDC per 5 minuti; solo con `AddTasselliIdentityOidcLogin` |
| `__Host-tasselli.oidc.*`, `__Host-tasselli.external.*` | avvio e callback OIDC | Stato di intento, correlazione e nonce, comprese le cancellazioni |

Le scritture dal browser richiedono anche l'header `X-Session-CSRF`, e i client
nativi l'header `X-Session-Binding`. Il cookie di contesto è `HttpOnly`,
`Secure`, `SameSite=Lax` e scade con il token di accesso; per un login
transitorio (`persistent: false`) e per un'impersonificazione è un cookie di
sessione. Il cookie di continuazione è `HttpOnly`, `Secure`, `SameSite=Lax`,
path `/` e dura 5 minuti. Tasselli cancella il cookie di contesto al logout,
alla revoca di tutte le sessioni e ogni volta che scrive un grant o una
selezione di contesto senza asserzione, così il BFF non conserva mai un contesto
precedente.

## Verificare l'asserzione di sessione nel BFF

L'asserzione non autorizza mai una chiamata API. Ogni richiesta API è
autenticata dal token di accesso opaco e dalla riga di sessione, e autorizzata
dal prodotto dentro l'API. Il BFF può usare l'asserzione solo per instradare,
visualizzare e rifiutare in anticipo, e l'API deve autorizzare da sé team,
tenant e permesso. Disponibile dalla **0.26.0**, e solo quando l'host aderisce:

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
  header `Set-Cookie` della 0.25.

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
[protezione dei segreti](/tasselli-dotnet/0.31.0/en/secret-protection).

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

Dalla **0.24.0**, `POST /auth/session/browser/elevate` si trova sotto lo stesso
prefisso `/auth/session/browser/*` di login, refresh e logout, quindi un proxy
che inoltra già quel prefisso la raggiunge senza una nuova route. Inoltra i
cookie di sessione e l'intestazione X-Session-CSRF come per le altre scritture;
una richiesta senza di essi viene rifiutata con 401 prima che la prova venga
letta, mentre una prova rifiutata risponde 400, così il client non la scambia
per una sessione scaduta. La prova proviene dal flusso di step-up dell'host,
come una riautenticazione OIDC recente completata con
CompletePrimaryStepUpAsync, e deve essere legata alla stessa sessione. Vedi
[elevazione della sessione](/tasselli-dotnet/0.31.0/en/strong-authentication#session-elevation).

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

## Verificare prima di attivare il traffico

Prova Origin errato, header inoltrati contraffatti, correlazione assente,
emittente/audience/nonce errati, associazione di un altro client, riscatto
concorrente, intento scaduto e modifiche all'ammissione del prodotto. Verifica a
parte l'intero percorso locale di rinnovo/revoca. Per un host pubblico di
produzione, verifica anche il comportamento reale del provider, la conservazione
dei cookie nel proxy, la condivisione delle chiavi e le associazioni dominio/app
nativa.

Prosegui con [sessioni locali](/tasselli-dotnet/0.31.0/en/mobile-authentication),
[riautenticazione OIDC recente](/tasselli-dotnet/0.31.0/en/action-confirmation#oidc-only-users-dedicated-reauthentication)
e [presentazione della richiesta](/tasselli-dotnet/0.31.0/en/presentation-localization).
