# Integrare OIDC dietro un BFF

Collega un client browser o Capacitor tramite un BFF, mantenendo espliciti i
confini della convalida del provider, della risoluzione dell'account e della
sessione locale. Questa guida usa Foundation 0.24.0; il contratto API completo è
nella guida all'[accesso esterno](/dotnet-foundation/0.24.0/en/oidc-login).

## Definire prima la topologia

Per esempio, il browser raggiunge `https://app.example.test` e il BFF inoltra
`/api/*` a un'API privata. Configura quell'origine pubblica e il prefisso `/api`
sia in `OidcProvider` sia in `OidcBffOptions`. Il gestore privato continua a
corrispondere a `/auth/oidc/callback/{providerId}` dopo che il BFF rimuove
`/api`.

Registra presso il provider l'URL pubblico esatto:
`https://app.example.test/api/auth/oidc/callback/google`. I profili Microsoft e
Apple usano il proprio ID provider finale. Registra deliberatamente gli ID client
Google/Apple e la modalità tenant Microsoft; Foundation non configura le console.
La versione 0.21.1 supporta i profili Microsoft espliciti `common`,
`organizations` e `consumers`, con convalida mantenuta di emittenti e chiavi
multitenant.

## Autenticare il trasporto dal BFF all'API

Installa `UseFoundationOidcBff` prima dell'autenticazione nel ramo proxy protetto.
Il suo delegate obbligatorio verifica l'effettiva provenienza server-to-server,
per esempio tramite mTLS o una credenziale di servizio verificata. Applica poi
solo l'origine pubblica e il prefisso fissi. Un cookie del browser, Origin o
X-Forwarded-Host non autentica un proxy.

Il delegate è un punto di integrazione obbligatorio dell'applicazione. Non copiare
in un host un'implementazione `return true`. Con il forwarding ASP.NET
convenzionale, configura proxy/reti attendibili esatti invece di accettare tutti i
proxy e gli host inoltrati. Vedi [sicurezza delle richieste](/dotnet-foundation/0.24.0/en/request-security)
per gli altri controlli sul trasporto privato.

## Servire più frontend pubblici

Dalla **0.21.1**, aggiungi le origini HTTPS esplicitamente ammesse a
`AdditionalPublicOrigins` sia su `OidcProvider` sia su `OidcBffOptions` (oppure
alle opzioni passate a `AddFoundationExternalProviders`). Condividono
`PublicPathBase`; registra nella console del provider la callback derivata esatta
per ogni origine. Mantieni stabili gli ID provider e i namespace client quando
aggiungi un frontend.

L'overload a quattro argomenti di `UseFoundationOidcBff` autentica prima il proxy,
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
Foundation per intento, correlazione e nonce, incluse le eliminazioni. Inoltra i
loro cookie soltanto tramite il frontend pubblico corrispondente. Mantieni la
semantica Secure, HttpOnly, SameSite e host-only; non combinare mai più header
Set-Cookie in un valore separato da virgole. Un interceptor che inoltra solo
`__access` e `__refresh` non è sufficiente. Prima di attivare il traffico, prova
due cookie jar indipendenti dei frontend e la form POST cross-site di Apple;
Foundation non può configurare le route BFF del prodotto.

## Implementare le porte del prodotto

| Porta o stato | Responsabilità |
| --- | --- |
| `IOidcLoginIntentStore` | Intento durevole, a scadenza, vincolato a provider/client e consumo atomico monouso tra repliche |
| `IOidcLoginCompletion` | Ammissione corrente di utente/collegamento, chiave esterna stabile, audit e passaggio locale a MFA/sessione |
| `IOidcClientSecretSource` | Segreto runtime del client riservato; Apple usa il proprio JWT firmato come segreto client |
| Stato BFF in sospeso | Associazione originaria a client/sessione e contesto di ritorno sicuro, non un UserId anonimo dal JSON |
| Data Protection condivisa | Leggibilità di correlazione/stato tra istanze API |

Persisti e proteggi le chiavi prima di fare affidamento su callback tra istanze.
Segui [protezione dei segreti](/dotnet-foundation/0.24.0/en/secret-protection) e
gestisci le migrazioni per gli archivi del prodotto. Un'identità valida del
provider non è una sessione applicativa né un grant al tenant.

## Completare l'accesso dal browser

Da una POST del prodotto protetta contro CSRF, crea l'attendibile
`OidcLoginContext` e chiama `BeginAsync`. Inoltra il redirect, conserva Origin e
i singoli header Set-Cookie. I cookie di correlazione, nonce e intento
appartengono all'host pubblico del BFF. Mantieni il comportamento SameSite
cross-site richiesto dalla form POST Apple.

La callback convalida l'intero flusso con codice, consuma l'intento originario e
chiama la porta di completamento del prodotto. Registra un risultato locale
vincolato al client; il BFF riscatta il risultato e imposta i propri cookie di
sessione. Non inserire mai un token del provider o un ContextId non associato in
un redirect come credenziale di completamento. Non firmare direttamente il
principal upstream del provider nella sessione applicativa.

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
[elevazione della sessione](/dotnet-foundation/0.24.0/en/strong-authentication#session-elevation).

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

Prosegui con [sessioni locali](/dotnet-foundation/0.24.0/en/mobile-authentication),
[riautenticazione OIDC recente](/dotnet-foundation/0.24.0/en/action-confirmation#oidc-only-users-dedicated-reauthentication)
e [presentazione della richiesta](/dotnet-foundation/0.24.0/en/presentation-localization).
