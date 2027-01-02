# Autenticazione per browser e Capacitor

L'integrazione backend è disponibile, comprese la policy di sessione e le
informazioni di accesso descritte qui. Il ciclo di vita del backend è verificato via
HTTP e su database reali. La verifica dei dispositivi fisici, dei bridge Capacitor
e del frontend resta a carico del prodotto.

## Un ciclo di vita, due trasporti

Il pacchetto fornisce la riautenticazione primaria esplicita e recente
tramite OIDC e consente di abilitare il rinnovo della prova di un fattore locale
da una sessione esistente. Vedi [il contratto di riautenticazione](/tasselli-dotnet/0.41.0/en/action-confirmation).
Queste primitive mantengono la sessione browser o nativa e lasciano attive le altre
famiglie di sessioni. Il prodotto continua a verificare le condizioni di accesso
correnti e a fornire un'associazione attendibile tra client e sessione. Il
pacchetto non fornisce un nuovo frontend per OIDC o biometria.

| Profilo | Prova di autenticazione | Trasporto della sessione |
| --- | --- | --- |
| Browser/PWA | WebAuthn su un'origine HTTPS esplicita o un flusso primario/MFA verificato dall'host | Credenziali opache di accesso e rinnovo in cookie Secure/HttpOnly validi per il solo host, con prova CSRF associata |
| Capacitor iOS | Bridge per passkey di AuthenticationServices e associazione app/dominio approvata | Token di accesso bearer opaco, token di rinnovo a rotazione e associazione protetta nell'archivio sicuro nativo |
| Capacitor Android | Bridge di Credential Manager, pacchetto e certificato di firma approvati e Digital Asset Links | Stesso trasporto nativo e stesso ciclo di vita sul server |

L'adattatore non emette JWT. Ogni richiesta protetta verifica lo stato
autoritativo della sessione e della famiglia, entrambe le epoche dell'account
e i dati correnti della directory del prodotto, dei ruoli e della policy.
Non usa una cache di autorizzazione che possa conservare dati obsoleti.
Le porte storiche IUserSessionStore/IAccessTokenIssuer rimangono parte di uno
stack separato. L'adattatore non migra il relativo contatore né migra o revoca
automaticamente le relative sessioni.

Face ID, Touch ID o il PIN del dispositivo possono sbloccare una passkey. Il
backend riceve una prova crittografica verificata, senza accedere ai dati
biometrici o al metodo di sblocco scelto. Lo sblocco biometrico locale di una
credenziale di rinnovo già archiviata non costituisce una nuova prova di
autenticazione né eleva il livello di garanzia a MFA.

## Configurazione richiesta nell'host

Registra AddStrongAuthentication, `AddStrongAuthenticationStore<TContext>`,
AddInteractiveSessions e AddTasselliSessionHttp, e AddNativePasskeys solo se offri
le passkey ([un host completo](/tasselli-dotnet/0.41.0/en/identity-http#a-complete-host-with-password-sign-in)). Configura la stessa autorità e lo stesso ID
applicazione nelle opzioni delle cerimonie e delle sessioni. Indica
esplicitamente le origini HTTPS dei browser e configura i client nativi con gli
ID, le impronte di firma e le origini WebView approvati. La configurazione
predefinita non fornisce un identity provider o una directory utenti permissiva.

L'host deve implementare IStrongAuthenticationAuthority e
ISessionPrincipalSource, a meno che non li registri AddTasselliIdentity. Risolvi l'attore da un'identità verificata sul server
o da un contesto protetto di accesso in corso. Un ID utente anonimo o un flag
biometrico non sono fonti attendibili. Durante l'accesso, il rinnovo e ogni
richiesta protetta, verifica lo stato di abilitazione, i ruoli, i metodi
richiesti e il livello di garanzia correnti. Le verifiche di OIDC e magic link
spettano all'host; la verifica della password può usare i
[servizi per le password](/tasselli-dotnet/0.41.0/en/passwords) e la policy può arrivare dalle
[route di identità](/tasselli-dotnet/0.41.0/en/identity-http). CompletePrimaryLoginAsync scambia una prova
recente e verificata dell'attore nell'host con una prova di completamento
monouso. Non aggira l'MFA obbligatoria e non rende recente un'autenticazione
precedente del provider.

Applica tutte e sei le configurazioni EF, relative a AuthenticationAccount,
AuthenticationChallenge, AuthenticationCredential, AuthenticationAudit,
InteractiveSession e InteractiveSessionToken. I nomi delle configurazioni
terminano in Configuration. Il prodotto gestisce il proprio contesto, schema
e migrazioni. La mappatura dell'account aggiunge SessionVersion con valore
predefinito zero. I payload protetti degli account preesistenti lo
deserializzano come zero. Le sessioni e gli hash dei token occupano nuove
tabelle. Conserva le righe, le chiavi e i payload cifrati esistenti. La
suite di accettazione genera l'aggiornamento dello schema popolato con il
comparatore dei modelli e il generatore SQL di EF e verifica il rollback DDL
transazionale su SQLite e PostgreSQL. Tasselli non fornisce né riscrive
la cronologia delle migrazioni del prodotto.

Persisti e proteggi il key ring di Data Protection tra riavvii e repliche.
Usa uno stato autoritativo condiviso nel database e una configurazione coerente
per autorità, RP, applicazione e client. L'adattatore non prevede un fallback
in memoria per la produzione.

La pipeline HTTP deve chiamare UseRouting, UseCors, UseAuthentication e
UseAuthorization, in quest'ordine. Imposta lo schema di autenticazione
TasselliSession come predefinito per gli endpoint del prodotto o indicalo
esplicitamente nella relativa policy. Chiama MapTasselliSessions e,
facoltativamente, MapTasselliAppAssociations. [Le route di identità](/tasselli-dotnet/0.41.0/en/identity-http)
mappano le cerimonie per te. Gli endpoint tuoi per le cerimonie devono usare la stessa associazione attendibile del client
e le stesse verifiche sulle scritture dal browser degli endpoint per le sessioni.
I test HTTP esercitano questa configurazione con fixture di test. Per la
produzione serve l'autorità del prodotto.

## Flusso HTTP

Il prefisso predefinito delle route di sessione è /auth/session. Tutte le
richieste richiedono HTTPS. Le risposte riuscite e gli errori di autenticazione
usano Cache-Control: no-store.

| Route | Contratto |
| --- | --- |
| GET /browser/context | Imposta il cookie di associazione protetto e restituisce csrfToken e requestId |
| POST /native/{clientId}/context | Restituisce l'associazione protetta e requestId per un client configurato |
| POST /browser/login o /native/login | Corpo con userId, proof e requestId. Consuma la prova di completamento verificata e monouso in modo atomico con la creazione della sessione |
| POST /browser/refresh | Corpo con requestId. Usa il cookie di rinnovo |
| POST /native/refresh | Corpo con refreshToken e requestId. Usa l'associazione nativa protetta |
| POST /browser/logout o /native/logout | Revoca la famiglia associata. Il corpo del browser è `{}`, quello nativo contiene refreshToken. Funziona dopo la scadenza del token di accesso |
| POST /browser/revoke-all o /native/revoke-all | Richiede un token di accesso attivo. Revoca le famiglie del soggetto e le prove di completamento in sospeso |
| POST /browser/revoke-others o /native/revoke-others | Richiede un token di accesso attivo e una policy di gestione. Mantiene la famiglia e le credenziali del chiamante autenticato, revoca le altre famiglie della stessa autorità e dello stesso soggetto ed elimina le prove di completamento in sospeso |
| POST /browser/elevate o /native/elevate | Corpo con proof. Richiede un token di accesso attivo e rifiuta le sessioni con restrizioni. Apre una finestra di elevazione quando SessionPolicy.ElevationLifetime è impostato, altrimenti risponde 403 Authentication.ElevationUnavailable. Una prova mancante o rifiutata risponde 400 |
| POST /browser/revoke/{sessionId} o /native/revoke/{sessionId} | Richiede un token di accesso attivo. Consente di revocare solo una sessione del titolare |
| GET /browser/sessions o /native/sessions | Richiede un accesso attivo e una sessione senza restrizioni; elenca le sessioni attive del soggetto in questa applicazione (vedi sotto) |
| GET /me | Richiede lo schema TasselliSession e restituisce metadati di sessione di dimensioni limitate |

Il corpo d'errore di queste route è il piatto `{code, traceId}`. Un login rifiutato
con `Authentication.MfaSetupRequired` per un soggetto il cui unico fattore è una chiave del
dispositivo di un altro client nativo vi aggiunge `factorElsewhere: true`, scritto solo in quel caso (vedi
[la guida all'app nativa](/tasselli-dotnet/0.41.0/en/native-app#let-another-client-say-where-the-key-is)).

Le risposte destinate al browser impostano i cookie di accesso e rinnovo senza
restituire le credenziali nel JSON. Invia le credenziali con le richieste del
browser e includi X-Session-CSRF con il csrfToken restituito sulle scritture.
Dopo un accesso riuscito, l'associazione e la prova CSRF vengono ruotate. Usa
il nuovo valore. La prova CSRF è indipendente dai claim utente e resta utilizzabile
per il rinnovo dopo la scadenza del token di accesso. Il protocollo usa un
synchronizer token dedicato, distinto dal token IAntiforgery di ASP.NET e dalla
convenzione legacy X-XSRF-TOKEN. La pagina tiene il csrfToken in memoria, quindi
richiama GET /browser/context dopo una ricarica, prima della prima scrittura. Le
richieste autenticate che usano questo schema applicano automaticamente il
controllo sui metodi HTTP non sicuri: senza un token valido rispondono 401
Authentication.InvalidSession, come per una sessione scaduta. Le route di sessione
anonime (accesso, rinnovo e uscita) rispondono invece 403. In entrambi i casi
richiama GET /browser/context e ripeti la richiesta una volta.
Le route di scrittura anonime del prodotto devono applicare una propria policy
di ammissione e protezione CSRF. Mantieni attivi gli altri controlli di sicurezza
globali quando adotti l'adattatore di sessione.

Per le chiamate protette, le richieste native inviano X-Session-Binding e
Authorization: Bearer. Le risposte di accesso e rinnovo restituiscono le
credenziali e l'associazione protetta. Archiviali con un bridge
Keychain/Keystore verificato. Escludi localStorage e Capacitor Preferences.
Le richieste native rifiutano gli header Cookie. Quando presente, Origin deve
corrispondere a un'origine WebView configurata. Il bridge HTTP nativo può
ometterlo. Il server rifiuta le richieste che combinano credenziali browser e
native. CORS usa origini esplicite, consente le credenziali solo per il profilo
browser e rifiuta le origini estranee.

Genera un nuovo ID richiesta casuale di 43 caratteri per ogni operazione di
accesso o rinnovo (InteractiveSessionService.NewRequestId oppure, in un browser, base64url senza
padding di 32 byte casuali). Riusa quell'ID e
l'input originale per ritentare dopo un esito di rete incerto. Coordina i
rinnovi all'interno del client. Se un ID diverso tenta di usare in parallelo
lo stesso token di rinnovo, riceve 409 RefreshConflict. Un risultato
memorizzato e già superato da un'altra rotazione restituisce
409 RefreshSuperseded. Evita di riprovare alla cieca con un nuovo ID e un
vecchio token in entrambi i casi.

## Transazioni, riutilizzo e revoca

Il consumo della prova, la creazione della famiglia e dei token di accesso e
rinnovo e l'audit vengono confermati insieme. La rotazione consuma il vecchio
token di rinnovo e inserisce il successore e il token di accesso nella stessa
transazione. Il lock sulla riga dell'account serializza la rotazione rispetto
alle modifiche dei fattori e alle revoche. La finestra predefinita per i
tentativi è di 30 secondi. La stessa richiesta associata riceve lo stesso
esito. Una ricevuta cifrata di breve durata è l'eccezione esplicita alla
conservazione delle credenziali sotto forma di soli hash. Eliminala al termine
della finestra. Un riutilizzo dopo tale finestra revoca solo la famiglia
interessata e conferma l'audit prima di restituire un errore. Gli altri
dispositivi restano attivi.

Per impostazione predefinita, il token di accesso dura 5 minuti, quello di
rinnovo scade dopo 14 giorni di inattività e la sessione ha un limite assoluto
di 30 giorni. Il massimo è di 10 sessioni attive per utente e applicazione.
Il rinnovo conserva il metodo, il livello di garanzia, l'ora di autenticazione
originale, entrambe le epoche e il limite assoluto. Una modifica alla policy
può richiedere la riautenticazione. Il rinnovo non aggiorna la data di una
precedente prova MFA. Le normali modifiche dei fattori incrementano
CredentialVersion ed eliminano le prove di completamento in sospeso. Le
challenge associate a una revisione precedente falliscono, comprese le
challenge associate preesistenti dopo l'incremento. Le sessioni esistenti
restano valide con il livello di garanzia e l'ora originali. Le cerimonie
anonime con passkey individuabile richiedono comunque una credenziale
attualmente valida. Dopo la rimozione, un fattore non può più autenticare
l'utente. Il logout globale incrementa l'epoca di sessione separata e invalida
le prove di completamento in sospeso. Rimane disponibile l'invalidazione
per eventi di sicurezza attendibili.

## Policy esplicita di autenticazione e revoca

AuthenticationPolicy.SessionEffect ha come valore predefinito
FactorChangeSessionEffect.Preserve. Il metodo AuthorizeAsync esistente
dell'host riceve EnrollFactor, RemoveFactor o RegenerateRecovery e può
selezionare RevokeAll per quella singola operazione. RevokeAll incrementa
l'epoca di sicurezza e invalida immediatamente le credenziali di accesso e
rinnovo esistenti. La manutenzione ordinaria non richiede questa scelta.
La rigenerazione dei codici di recupero distrugge comunque il set precedente.
La rimozione di un fattore ne impedisce comunque l'uso futuro.

Per gestire i fattori, l'autorizzazione richiede ancora un attore autenticato
di recente e con il livello di garanzia richiesto, applicando
AuthenticationPolicy.MaximumAuthenticationAge e RequiredAssurance. La policy
di registrazione e di inizializzazione, l'MFA obbligatoria, la protezione
dal riutilizzo delle challenge e la consultazione della directory e della
policy correnti restano applicate.

SessionPolicy.Revocation configura separatamente SessionRevocationPolicy,
specificando il livello di garanzia, l'età massima dell'autenticazione e
AllowIndividual/AllowOthers/AllowAll. I valori predefiniti richiedono il
livello di garanzia primario e un'autenticazione avvenuta entro dieci minuti,
con tutte e tre le operazioni di gestione consentite. Gli host possono
richiedere MFA o una finestra più breve. Una prova mancante o troppo vecchia
restituisce Authentication.StepUpRequired. Le operazioni di gestione
disabilitate restituiscono Authentication.RevocationDenied. Lo stato
cambia solo dopo il superamento del controllo di accesso. È possibile
eseguire il logout della propria famiglia associata con la credenziale di
rinnovo, anche dopo la scadenza dell'accesso o della finestra di validità
dell'autenticazione.

Oltre quell'età, le tre route di revoca (revoke/{sessionId}, revoke-others,
revoke-all) accettano anche una prova di step-up recente al posto di un nuovo
accesso: il client invia una prova per ogni revoca nell'header
X-Tasselli-Step-Up (TasselliAssuranceOptions.StepUpHeader). La prova arriva
dalle route di step-up di MapTasselliIdentity (TOTP o passkey), vincolata a
questa sessione. La route la riscatta una volta con i controlli di
AcceptTasselliStepUp, senza quella convenzione sulla route: associazione e
soggetto della sessione, scopo StepUp, uso singolo, scadenza, età e livello di
garanzia della policy di step-up dell'host (AuthenticationOperation.StepUp). Il
riscatto avviene dopo il controllo CSRF.

La prova deve anche raggiungere SessionRevocationPolicy.RequiredAssurance, e
almeno il livello di garanzia della sessione stessa, entro la
MaximumAuthenticationAge di SessionRevocationPolicy. Mantieni la policy di
step-up almeno severa quanto quella di revoca: una prova che supera la prima ma
non la seconda risponde 401 Authentication.StepUpRequired. La prova viene
consumata appena riscattata, quindi è persa anche quando la revoca viene poi
rifiutata (401 Authentication.StepUpRequired, 403
Authentication.RevocationDenied o 403 Authentication.SessionRestricted); un
nuovo tentativo richiede un nuovo step-up.

Una prova rifiutata, scaduta, riutilizzata o di un'altra sessione risponde 400
Authentication.InvalidProof; più di un header, o un header vuoto, risponde 400
Authentication.InvalidInput; una prova riscattata nello stesso momento da
un'altra richiesta risponde 409 Authentication.Conflict; dentro
un'impersonificazione qualsiasi prova risponde 409 Impersonation.ActorRefused.
Una finestra di elevazione della sessione non è mai accettata per la revoca.
Senza un accesso recente o una prova valida la route risponde 401
Authentication.StepUpRequired come prima. Un account senza TOTP e senza passkey
non può ottenere una prova di step-up, quindi oltre l'età deve accedere di nuovo
per revocare. L'API non HTTP riceve la prova riscattata come argomento
VerifiedAuthentication stepUp di InteractiveSessionService.RevokeAsync e
RevokeOtherSessionsAsync.

Usa InteractiveSessionService.RevokeOtherSessionsAsync o la route HTTP
revoke-others. Il server ricava la famiglia da mantenere dal token di accesso
e dall'associazione convalidati. Il client non può scegliere un ID da
escludere, e gli ID utente nel JSON non possono selezionare un altro soggetto.
Il server revoca tutte le altre famiglie della stessa autorità e dello stesso
soggetto in tutte le applicazioni. Le altre autorità e gli altri utenti
restano attivi. La famiglia conservata, il token di rinnovo e le epoche
mantengono i valori precedenti. Il server elimina le prove di completamento
in sospeso nella stessa transazione, così un accesso concorrente non può
ripristinare una vecchia prova. Una nuova autenticazione ammessa dopo
l'operazione può aprire una nuova sessione. Il rinnovo e la revoca condividono
il lock sulla riga dell'account e vengono confermati insieme all'audit. I
provider che implementano IInteractiveSessionStore devono implementare la
nuova operazione. L'implementazione predefinita dell'interfaccia genera
un'eccezione se l'operazione manca.

## Elencare le sessioni del soggetto

GET /auth/session/browser/sessions (cookie, senza X-Session-CSRF) o
/auth/session/native/sessions (X-Session-Binding e Authorization: Bearer)
restituisce le sessioni attive del soggetto autenticato in questa applicazione,
così una pagina di sicurezza può mostrarle e revocarne una con
revoke/{sessionId}. L'API non HTTP è
InteractiveSessionService.ListSessionsAsync(accessToken, client).

Una sessione compare finché non è revocata, rientra sia nella durata di
inattività (rinnovo) sia in quella assoluta e porta le versioni di sicurezza e
di sessione correnti dell'account, la stessa regola che ammette i suoi token.
Il soggetto viene solo dal token di accesso convalidato; nessun input della
richiesta seleziona un altro soggetto, un'altra applicazione o un'altra
sessione. La sessione del chiamante viene per prima con `current: true`, poi le
altre dalla più recente, al massimo 100
(InteractiveSessionService.MaximumListedSessions). L'elenco viene troncato a
quel limite senza indicarlo: oltre il limite le sessioni più vecchie restano
fuori, e revoke-others le termina comunque. Il limite per utente
(MaximumSessions, al massimo 100) mantiene le sessioni ordinarie entro il
limite; solo le sessioni di impersonificazione, che quel limite non conta, o le
sessioni mantenute dopo che il limite è stato abbassato possono superarlo.

```json
{
  "sessions": [
    {
      "id": "6f1c0a6e-0f7b-4a53-9a43-6a2a1c3f2b10",
      "profile": "browser",
      "clientId": "browser",
      "createdAt": "2026-12-01T09:00:00+00:00",
      "lastRefreshedAt": "2026-12-01T09:40:00+00:00",
      "absoluteExpiresAt": "2026-12-31T09:00:00+00:00",
      "refreshExpiresAt": "2026-12-15T09:40:00+00:00",
      "persistent": true,
      "current": true,
      "impersonation": false,
      "loginInformation": {
        "userAgent": "Mozilla/5.0 ...",
        "deviceName": null,
        "clientVersion": null
      }
    }
  ]
}
```

| Membro | Significato |
| --- | --- |
| `id` | Id della sessione (UUID), il valore che riceve revoke/{sessionId} |
| `profile` | `browser` o `native` |
| `clientId` | `browser`, o l'id del client nativo configurato |
| `createdAt`, `lastRefreshedAt` | Istante dell'accesso, e istante in cui la sessione ha emesso credenziali l'ultima volta (la sua creazione fino al primo rinnovo) |
| `absoluteExpiresAt`, `refreshExpiresAt` | Fine assoluta, e fine per inattività che ogni rinnovo sposta |
| `persistent` | False per un accesso senza "ricordami" |
| `current` | True per la sessione che ha fatto la richiesta |
| `impersonation` | True per un'impersonificazione di questo account da parte dello staff; il membro dello staff non è indicato |
| `loginInformation` | User agent, nome del dispositivo e versione del client acquisiti, o null se non ne è stato acquisito nessuno |

`userAgent`, `deviceName` e `clientVersion` sono testo non attendibile: lo user
agent è l'header che il client ha inviato, e le etichette sono dichiarazioni del
client. Mostrali come testo semplice, mai come HTML o markup, e non basare mai
una decisione di sicurezza su di essi.

I nomi dei membri sono fissi: la route serializza con le proprie opzioni JSON,
quindi una policy di denominazione dell'host non li rinomina.

Sono elencate solo le sessioni dell'applicazione chiamante, impersonificazioni
comprese: un'impersonificazione avviata dallo staff in un'altra applicazione
dello stesso account non compare qui, mentre revoke-others e revoke-all la
terminano comunque.

L'elenco non contiene mai un indirizzo IP o una posizione riportata dal client:
restano nello snapshot del chiamante in /me e nella risposta di login.
`lastRefreshedAt` viene dalle righe dei token salvate; l'elenco non scrive
nulla, e non esiste ancora una scrittura dell'ultimo accesso per richiesta.

L'ammissione è quella delle route di revoca tranne lo step-up: la sessione deve
essere senza restrizioni (403 Authentication.SessionRestricted) e rispettare la
policy di sessione corrente, e dentro un'impersonificazione l'elenco risponde
409 Impersonation.ActorRefused (azione `tasselli.session-listing`). La lettura
non richiede un'autenticazione recente; revocare una sessione elencata applica
comunque SessionRevocationPolicy. Gli errori usano il corpo piatto
`{code, traceId}` delle altre route di sessione, e la risposta è
`Cache-Control: no-store`.

Gli store che implementano IInteractiveSessionStore devono implementare
ListSessionsAsync per servire la route; l'implementazione predefinita
dell'interfaccia genera NotSupportedException.

## Informazioni di accesso facoltative

La raccolta è interamente disabilitata per impostazione predefinita.
SessionHttpOptions abilita separatamente CaptureUserAgent, CaptureIpAddress,
CaptureDeviceInformation e CaptureClientLocation. Lo user agent proviene dalla
richiesta e può essere falsificato. L'IP predefinito è
Connection.RemoteIpAddress. Gli header di forwarding grezzi non vengono letti.
Dietro un proxy o BFF, fornisci ClientIpResolver usando il resolver configurato
nell'host per il forwarding attendibile o per il BFF autenticato. L'IP del
peer può identificare il proxy. L'IP ha valore descrittivo per la telemetria
e non può dimostrare l'identità o l'MFA.

LoginInput accetta il campo facoltativo loginInformation con DeviceName,
ClientVersion e Location. Il JSON non accetta IP o user agent. Location è
di tipo ClientReportedLocation e contiene latitudine, longitudine, accuratezza
in metri, CapturedAt e ConsentReported. I valori devono essere finiti e rispettare i limiti per intervalli delle
coordinate, accuratezza e ora di rilevamento.
ConsentReported deve essere true e la raccolta deve essere abilitata sul
server. Viene registrata la dichiarazione del client, senza convalidare la
posizione o il consenso legale. Spetta al prodotto chiedere il permesso e
spiegare la raccolta. Tasselli non raccoglie dati GPS direttamente e non
effettua geolocalizzazione IP, consultazioni esterne o fingerprinting.

L'API non HTTP LoginWithInformationAsync accetta un oggetto
SessionLoginInformation creato dall'host. Le etichette relative a dispositivo
e versione e i dati GPS sono dichiarazioni del client prive di verifica.
I campi esistenti indicano applicazione, client, profilo, creazione e scadenza
della sessione, ora di autenticazione originale, metodo e livello di garanzia.
Il flusso non introduce tracciamento continuo della posizione o scritture
dell'ultimo accesso a ogni richiesta.

Le informazioni vengono salvate solo dopo un primo accesso riuscito, nella
relativa transazione. Sono cifrate in ProtectedLoginInformation, una colonna stringa nullable
di interactive_sessions (lunghezza massima 16384), con uno scopo di protezione specifico della sessione. Se l'audit fallisce,
anche il salvataggio viene annullato. I nuovi tentativi di accesso restituiscono
l'istantanea originale già confermata. Il rinnovo mantiene sia l'istantanea
sia l'ora del rilevamento GPS. La risposta autenticata di /me e quella di
accesso espongono l'istantanea del solo chiamante. Non è disponibile una
directory pubblica di utenti o sessioni. I modelli che contengono metadati li
oscurano nell'output di ToString.

Il prodotto definisce finalità, informativa, accesso e conservazione. La
pulizia delle sessioni in lotti limitati rimuove i metadati insieme alla
famiglia scaduta. Pianificala e stabilisci durate e tempi di conservazione
adeguati prima di abilitare la raccolta. I dati sulla posizione non
dispongono di un servizio di conservazione automatico e separato.

## Invalidazione attendibile e pulizia

Per eventi di sicurezza attendibili, come il reset della password o la
disabilitazione nella directory, chiama
IInteractiveSessionStore.InvalidateSubjectAsync con un ID evento stabile.
La transazione revoca le famiglie e le prove del soggetto anche senza una
sessione utente attiva. La consegna è idempotente. Ripetere lo stesso ID
non revoca un accesso avvenuto in seguito. Conserva gli ID di audit
corrispondenti per tutta la finestra di riconsegna degli eventi. Accetta
input per questa operazione solo da fonti attendibili.

Chiama AddTasselliSessionPruning, oppure pianifica tu chiamate a
PruneSessionsAsync con lotti limitati. Eliminano le ricevute di retry, le righe
e le challenge di autenticazione forte scadute, ma conservano i token di rinnovo
consumati e non ancora scaduti come prova di un eventuale riutilizzo. Un errore di audit
annulla l'accesso, la rotazione o la revoca. I test attuali verificano il
comportamento su SQLite e PostgreSQL. Prima di usare un altro provider
relazionale in produzione, verificalo esplicitamente. Le richieste in corso,
ammesse prima della revoca, seguono le normali regole di transazione e
autorizzazione del prodotto. L'autenticazione successiva rifiuta lo stato
revocato.

## Associazione nativa e accettazione

MapTasselliAppAssociations espone /.well-known/apple-app-site-association e
/.well-known/assetlinks.json solo sull'host RP configurato. Configura i valori
Apple TEAMID.bundleid e gli ID dei pacchetti Android con le impronte SHA-256
dei certificati di firma approvati, separate da due punti. Servi questi file
sul dominio HTTPS reale dell'identità e configura in modo coerente gli
entitlement e le associazioni del sistema operativo e la rotazione dei
certificati di rilascio. Le origini Android devono coincidere esattamente
con il valore `android:apk-key-hash:<base64url SHA256 certificate hash>`
approvato per il client associato. iOS usa l'origine HTTPS verificata.
Gli schemi locali Capacitor e i sottodomini tenant non ricevono fiducia
implicita o tramite wildcard. L'associazione non esegue l'attestazione del
dispositivo e il solo ID applicazione non certifica l'identità del binario.

I test del backend coprono registrazione e asserzione WebAuthn via HTTP
con un autenticatore software, richieste protette tramite cookie e bearer,
scadenza, rinnovo, logout, rifiuto delle origini, CSRF/CORS, rotazione
concorrente o ripetuta, rollback, revoca globale e dei fattori e aggiornamento
dello schema popolato. Esegui scripts/verify.sh (Windows: scripts\\verify.cmd)
e la relativa modalità postgres. Questa modalità usa FOUNDATION_TEST_POSTGRES
se configurato, altrimenti un cluster temporaneo accessibile solo in loopback,
creato con i binari PostgreSQL installati. La CI esegue un job separato con il
servizio PostgreSQL 16. Non serve un runtime Python o Node.

Le build browser/PWA e Capacitor per iOS e Android devono superare prove reali
di passkey, archiviazione sicura, associazione app/dominio e recupero. Le
fixture software non verificano Touch ID, Face ID o una YubiKey fisica.

Consulta le guide a [passkey Apple](https://developer.apple.com/documentation/authenticationservices/supporting-passkeys/),
[origini delle passkey su Android](https://developer.android.com/identity/passkeys/create-passkeys),
e [configurazione di Capacitor](https://capacitorjs.com/docs/config).

## Conserva i token del provider da un login nativo

Stato: disponibile e opt-in. Un login nativo che
invia solo un ID token si comporta come prima. La conservazione dei token del provider, il sink e la revoca sono
descritti in [conserva e revoca i token del provider](/tasselli-dotnet/0.41.0/en/oidc-login#keep-and-revoke-provider-tokens);
questa sezione riguarda ciò che è specifico di un'app nativa.

Sign in with Apple restituisce in una sola chiamata un identity token e un codice di
autorizzazione. L'ID token dimostra chi ha effettuato l'accesso, e il codice si può
scambiare presso Apple con un refresh token, che è ciò che la cancellazione di un
account deve revocare. Lo scambio nativo accetta anche il codice, e Tasselli lo
scambia per i sink.

Sono supportati Apple e Google (vedi
[scambia un server auth code di Google](/tasselli-dotnet/0.41.0/en/mobile-authentication#redeem-a-google-server-auth-code)). L'avvio rifiuta un
`CodeRedemptionClientId` su un provider Microsoft con `ArgumentException`: il codice
di un client nativo pubblico è legato a un verifier PKCE che resta nell'app.

### Riscatta il codice di autorizzazione di Apple

Configura il provider con la conservazione e indica il client OAuth che scambia il codice,
cioè il bundle id dell'app:

```csharp
var apple = new OidcProvider("apple", OidcProviderProfile.Apple,
    "com.example.app.web", new Uri("https://app.example.test"))
{
    TokenRetention = ProviderTokenRetention.Revocation,
    NativeClients =
    [
        new("ios", ["com.example.app"])
        {
            NonceMode = OidcNonceMode.Sha256Hex,
            CodeRedemptionClientId = "com.example.app",
        },
    ],
};
services.AddTasselliOidc(apple);
services.AddScoped<IProviderTokenSink, AppleTokenSink>();
services.AddSingleton<IOidcClientSecretSource, AppleSecrets>();
```

`CodeRedemptionClientId` è configurazione attendibile, mai letta da una richiesta o da
un token. Deve essere uno dei `ValidAudiences` del client, e l'avvio fallisce quando è
impostato su un provider con conservazione `None`, su un provider Microsoft o su un
provider Google con un valore diverso dal suo `ClientId`. La route di completamento
nativo del prodotto passa il codice nel nuovo membro `AuthorizationCode`, che è una
proprietà `init`, così i chiamanti esistenti compilano senza modifiche:

```csharp
await bridge.CompleteNativeAsync(
    http, apple, "ios",
    new OidcNativeTokenExchange(body.ChallengeId, body.Nonce, body.IdentityToken)
    {
        AuthorizationCode = body.AuthorizationCode,
    },
    clientBinding);
```

Il codice è limitato a una lunghezza da 1 a 4.096 caratteri, senza caratteri di controllo. Un valore
fuori da questi limiti viene ignorato e contato `invalid`; il login prosegue, perché il codice è accessorio.
La route nativa di riautenticazione mantiene il proprio corpo: una riautenticazione non scambia mai un codice.

Il bundle id ha un proprio secret Apple. `AppleSecrets` implementa per questo il nuovo
membro `IOidcClientSecretSource.GetAsync(providerId, oauthClientId, ct)` (vedi
[secret per client id OAuth](/tasselli-dotnet/0.41.0/en/oidc-login#client-secrets-per-oauth-client-id)),
oppure imposti `OidcClientSecretOptions.ClientSecretsByClient` per un secret statico. Una
sorgente senza il membro lancia un'eccezione, e la cattura viene contata `secret-unavailable`.

Tasselli scambia il codice dopo il login, in questo ordine:

1. Valida l'ID token, consuma la challenge ed esegue il tuo completamento, esattamente
   come oggi. Qualsiasi errore qui è un login rifiutato.
2. Si ferma qui quando la conservazione è `None`, il client non ha `CodeRedemptionClientId`,
   lo scopo è Reauthenticate o non è stato inviato alcun codice. Quando le audience del token
   validato non contengono `CodeRedemptionClientId`, si ferma e conta `audience-missing`: una
   lacuna di configurazione, non un attacco.
3. Invia ad Apple `grant_type=authorization_code`, il codice, il bundle id come `client_id` e il
   suo secret, all'endpoint token di Apple, una costante fissata che non viene letta dalla
   discovery. Non ci sono `redirect_uri` né `code_verifier`. L'intero scambio ha un proprio
   budget di 10 secondi: allo scadere termina come `unavailable`. Non si ferma quando l'app
   si disconnette, perché il provider potrebbe aver già emesso il grant.
4. Valida l'ID token restituito (firma, issuer, durata, audience uguale al bundle id). Apple
   ripete il nonce della richiesta di autorizzazione, quindi il nonce è obbligatorio e deve
   essere uguale a quello atteso. L'issuer e il soggetto devono essere uguali a quelli del
   token validato.
5. Chiama i sink con `Origin = NativeCode` e `OAuthClientId` uguale al bundle id.

Ogni errore dopo il passo 1 termina la cattura, viene contato e registrato nel log per codice
con il solo id del provider, e non fa mai fallire il login: la persona non nota differenze e
il tuo sink non riceve token per quel login.

Lo scambio e ogni sink girano con un budget di 10 secondi proprio, non su
`RequestAborted`. Quando l'app si disconnette dopo che il tuo completamento è tornato,
lo scambio e i sink terminano comunque, così il grant creato dal codice arriva al tuo sink
e può essere revocato in seguito. Un sink che supera il proprio budget vede scattare il suo
token di cancellazione.

| Esito del contatore | Causa |
| --- | --- |
| `audience-missing` | Le audience del token non includono `CodeRedemptionClientId`. |
| `invalid` | Il codice era fuori limite, la risposta non era un oggetto JSON, oppure il suo ID token non ha superato la validazione (firma, issuer, durata, audience, `azp`, nonce, un `sub` mancante o ripetuto). |
| `secret-unavailable` | La sorgente dei secret non ha un secret per il client id di scambio, oppure ha lanciato un'eccezione. |
| `rejected` | Il provider ha rifiutato lo scambio con un 4xx diverso da 429, come `invalid_grant` per un codice riusato o sconosciuto. |
| `unavailable` | Un errore di rete, il budget di 10 secondi, un 429 o un 5xx. |
| `no-id-token` | La risposta non conteneva un ID token. |
| `mismatch` | L'ID token indica un altro issuer o soggetto: il codice di un altro account. Genera anche il segnale High `tasselli.provider-token.subject-mismatch`. |
| `no-token`, `sink-failed`, `delivered` | Come per il flusso con redirect. |

Stato dell'interoperabilità: lo scambio del codice e la revoca per il client **web**
(services id) sono stati registrati sul servizio di produzione di Apple il 2026-12-17: Apple
restituisce un refresh token e un ID token, ripete il nonce, mantiene lo stesso `sub` del
login nativo e risponde 400 `invalid_grant` per un codice riusato o sconosciuto. Lo scambio
nativo con il bundle id è stato registrato lo stesso giorno su un iPhone reale: 200 con un
refresh token e un ID token la cui `aud` è il bundle id, il cui `sub` è uguale a quello web
e il cui nonce è il valore inviato dall'app (quello con hash con `NonceMode = Sha256Hex`,
ed è così che Tasselli lo confronta). Un codice nativo inviato con il services id risponde
400 `invalid_grant` e non viene consumato. Apple risponde allo stesso modo con `redirect_uri`
vuoto o omesso; Tasselli lo omette. Esegui uno scambio con la tua app prima di farvi affidamento.

### Riscatta un server auth code di Google

Gli SDK nativi di Google emettono un server auth code per il client id **web**, e il codice
si scambia con quel client e il suo secret esistente, quindi `CodeRedemptionClientId` è il
`ClientId` del provider e l'avvio rifiuta qualsiasi altro valore. L'app ottiene il codice con una
seconda chiamata accanto al login:

- iOS: GoogleSignIn con `serverClientID` impostato sul client id web restituisce l'ID token
  e `serverAuthCode` da un solo login.
- Android: Credential Manager restituisce l'ID token, e una richiesta separata a
  `AuthorizationClient` con `requestOfflineAccess(webClientId)` e lo scope `openid`
  restituisce il codice. Senza `openid` lo scambio non restituisce alcun ID token e la
  cattura viene contata `no-id-token`.

L'ID token del login ha `aud` uguale al client id web e `azp` uguale al client id iOS o
Android, quindi elenca il client id web in `ValidAudiences` e i client id delle piattaforme
in `ValidAuthorizedParties`:

```csharp
var google = new OidcProvider("google", OidcProviderProfile.Google,
    webClientId, new Uri("https://app.example.test"))
{
    TokenRetention = ProviderTokenRetention.Revocation,
    NativeClients =
    [
        new("mobile", [webClientId])
        {
            ValidAuthorizedParties = [iosClientId, androidClientId],
            NonceMode = OidcNonceMode.Raw,
            CodeRedemptionClientId = webClientId,
        },
    ],
};
```

Il membro esistente `IOidcClientSecretSource.GetAsync(providerId, ct)` fornisce il
secret; non serve un secret per client. L'ordine è quello sopra, con queste
differenze:

- Tasselli invia il codice, il client id web e il suo secret a
  `https://oauth2.googleapis.com/token`, una costante fissata, senza `redirect_uri`.
- L'ID token restituito deve avere `aud` uguale al client id web e, quando presente,
  anche `azp` uguale ad esso. Google omette il nonce dall'ID token del codice nativo, quindi il
  nonce non è obbligatorio; un nonce presente deve essere uguale a quello atteso. Sono accettate
  entrambe le grafie dell'issuer di Google, e l'issuer e il soggetto devono essere uguali a quelli
  del token del login.
- I sink ricevono `Origin = NativeCode` e `OAuthClientId` uguale al client id web, lo
  stesso client di un login dal browser. Un refresh token conservato da un login nativo si revoca come
  uno web.

Google restituisce un refresh token solo quando la persona concede il consenso. Su Android
l'autorizzazione silenziosa di un utente di ritorno produce un codice senza refresh token, contato
`no-token` con conservazione `Revocation`, e nessun sink viene chiamato. Imposta
`forceCodeForRefreshToken` nella richiesta di autorizzazione per ottenerne uno di nuovo;
mostra la schermata di consenso. Su iOS un refresh token è arrivato a ogni login dell'SDK nei
test registrati, utenti di ritorno inclusi. Conserva il refresh token che hai già salvato quando un login
non ne porta uno: resta valido, e revocarlo termina l'autorizzazione dell'utente per il
client web, che copre allo stesso modo i grant di web, iOS e Android.

Un tentativo fallito con un client id sbagliato ma esistente risponde 401 `unauthorized_client`
e consuma il codice, quindi il client id deve essere giusto al primo tentativo. Google risponde a un
codice riusato o sconosciuto con 400 `invalid_grant` e a un client sconosciuto con 401
`invalid_client`; tutti e tre contano `rejected`.

Stato dell'interoperabilità: registrato sul servizio di produzione di Google il 2026-12-17 con
GoogleSignIn su iOS e `AuthorizationClient` su Android: lo scambio risponde 200 con
`redirect_uri` vuoto, omesso o impostato sulla callback web, e l'ID token scambiato ha
`aud` = `azp` = il client id web, lo stesso `sub` del login e nessun nonce. Esegui uno
scambio con la tua app prima di farvi affidamento.

### Elimina un account che ha effettuato l'accesso con Apple

La App Store Review Guideline 5.1.1(v) chiede a un'app che offre la creazione di account di
permettere di eliminare l'account, e a Sign in with Apple di revocare i token della persona
quando lo fa. Tasselli revoca per te solo quando lo chiami, perché in questa versione non
conserva token propri. La procedura li conserva nel tuo store con un sink, revoca alla
cancellazione e allo scollegamento, e gestisce entrambi i client della stessa persona: un login web
(services id) e l'app (bundle id) sono due grant presso Apple, e ciascuno richiede il proprio
token e la propria revoca.

1. **Indica il soggetto.** Il tuo completamento nativo risolve l'account e chiama
   `ProviderTokenSubject.Set(subject)`, come mostrato in
   [ricevi i token in un sink](/tasselli-dotnet/0.41.0/en/oidc-login#receive-the-tokens-in-a-sink). L'identità
   di Tasselli non completa i login nativi, quindi nient'altro lo imposta.
2. **Conserva i token in un sink.** Cifrali, e identifica una riga con la chiave dell'account e
   l'`OAuthClientId`. Un nuovo login sostituisce la riga con la stessa chiave e non revoca mai il
   token sostituito.

   ```csharp
   public sealed class AppleTokenSink(AppDbContext db, ISecretProtector protector)
       : IProviderTokenSink
   {
       public async Task AcceptAsync(
           ProviderTokens tokens, CancellationToken cancellationToken)
       {
           string? token = tokens.RevealRefreshToken() ?? tokens.RevealAccessToken();
           if (token is null || tokens.Subject is not { } subject)
           {
               return; // nothing to keep, or no account to attach it to
           }
           ProviderTokenRow row = await db.ProviderTokens.SingleOrDefaultAsync(
               candidate =>
                   candidate.ProviderId == tokens.Account.ProviderId
                   && candidate.Issuer == tokens.Account.Issuer
                   && candidate.ProviderSubject == tokens.Account.Subject
                   && candidate.OAuthClientId == tokens.OAuthClientId,
               cancellationToken)
               ?? db.ProviderTokens.Add(new ProviderTokenRow
               {
                   Id = Guid.NewGuid(),
                   ProviderId = tokens.Account.ProviderId,
                   Issuer = tokens.Account.Issuer,
                   ProviderSubject = tokens.Account.Subject,
                   OAuthClientId = tokens.OAuthClientId,
               }).Entity;
           row.UserId = subject.UserId;
           row.Type = tokens.RevealRefreshToken() is null
               ? ProviderTokenType.AccessToken
               : ProviderTokenType.RefreshToken;
           row.Protected = protector.Protect(ProviderGrants.Scope, token);
           await db.SaveChangesAsync(cancellationToken);
       }
   }
   ```

3. **Revoca da un solo punto.** `ProviderGrants` revoca le righe di un utente, per un
   provider o per tutti, ed elimina solo le righe che hanno raggiunto un esito terminale:

   ```csharp
   public sealed class ProviderGrants(
       AppDbContext db,
       ISecretProtector protector,
       IProviderTokenRevocation revocation)
   {
       internal static readonly SecretProtectionScope Scope =
           new("app", ["provider-token"]);

       public async Task<(int Deleted, int Kept, TimeSpan? RetryAfter)> RevokeAsync(
           Guid userId, string? providerId, CancellationToken cancellationToken)
       {
           int deleted = 0;
           int kept = 0;
           TimeSpan? retryAfter = null;
           List<ProviderTokenRow> rows = await db.ProviderTokens
               .AsNoTracking()
               .Where(row => row.UserId == userId
                   && (providerId == null || row.ProviderId == providerId))
               .ToListAsync(cancellationToken);
           foreach (ProviderTokenRow row in rows)
           {
               ProviderTokenRevocationResult result = await revocation.RevokeAsync(
                   new ProviderTokenRevocationRequest(
                       new ProviderAccountKey(
                           row.ProviderId, row.Issuer, row.ProviderSubject),
                       row.OAuthClientId,
                       protector.Unprotect(Scope, row.Protected),
                       row.Type),
                   cancellationToken);
               if (result.Outcome is ProviderTokenRevocationOutcome.Revoked
                   or ProviderTokenRevocationOutcome.AlreadyInvalid
                   or ProviderTokenRevocationOutcome.Unsupported)
               {
                   await db.ProviderTokens.Where(candidate => candidate.Id == row.Id)
                       .ExecuteDeleteAsync(cancellationToken);
                   deleted++;
               }
               else
               {
                   kept++;
                   TimeSpan delay = result.RetryAfter ?? TimeSpan.FromMinutes(5);
                   retryAfter = retryAfter is { } current && current > delay
                       ? current
                       : delay;
               }
           }
           return (deleted, kept, retryAfter);
       }
   }
   ```

4. **Revoca alla cancellazione.** Un partecipante alla fase Product riporta `Partial` mentre un
   provider non è disponibile, quindi l'esecuzione resta `Incomplete` e la riesegui con lo stesso
   `ErasureId` dopo `RerunAfter`, senza bloccare gli altri partecipanti (vedi
   [i tuoi partecipanti](/tasselli-dotnet/0.41.0/en/subject-erasure#your-participants) e
   [riesegui dopo RerunAfter](/tasselli-dotnet/0.41.0/en/subject-erasure#rerun-after-rerunafter)):

   ```csharp
   public sealed class ProviderTokenErasure(ProviderGrants grants)
       : ISubjectErasureParticipant
   {
       public string Name => "product.provider-tokens";
       public SubjectErasureStage Stage => SubjectErasureStage.Product;
       public ImmutableArray<string> Stores => ["provider_tokens"];

       public async Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
           SubjectErasureContext context, CancellationToken cancellationToken)
       {
           (int deleted, int kept, TimeSpan? retryAfter) = await grants.RevokeAsync(
               context.Request.Subject.UserId, null, cancellationToken);
           return
           [
               new(Name, "provider_tokens",
                   kept == 0 ? SubjectErasureOutcome.Done : SubjectErasureOutcome.Partial)
               {
                   Deleted = deleted,
                   Pending = kept,
                   RerunAfter = kept == 0 ? null : retryAfter,
               },
           ];
       }
   }
   ```

   Registralo con `AddTasselliSubjectErasureParticipant<ProviderTokenErasure>()`. Non
   eliminare le righe prima della revoca: una riga eliminata è un grant che nessuno può revocare.
5. **Revoca allo scollegamento.** La route di scollegamento di Tasselli chiama
   `ILoginProviderLinks.UnlinkAsync`, che implementi tu, e il suo evento `LoginProviderUnlinked`
   non porta alcun id del provider in questa versione, quindi revoca dallo stesso `UnlinkAsync`: dopo
   il commit della transazione che ha rimosso il collegamento, e solo quando ha restituito true, chiama
   `grants.RevokeAsync(subject.UserId, providerId, cancellationToken)`. Non chiamarlo mai dentro
   la transazione, perché fa una richiesta in uscita. Una riga che resta dopo
   `Rejected` o `Unavailable` richiede un nuovo tentativo nel tuo worker, che crea uno scope a ogni
   passata perché `IProviderTokenRevocation` ha ciclo di vita scoped.

Leggi gli esiti con attenzione. `Revoked` da Apple significa che Apple ha accettato la richiesta: risponde
200 anche per un token sconosciuto e, come osservato, per un token attivo inviato con un client
id sbagliato dello stesso team, che resta attivo. Per questo il sink conserva `OAuthClientId`
invariato e il codice lo invia così com'è. Revocare il grant di un client termina i grant di ogni
client sotto lo stesso App ID primario, web e app insieme (registrato il 2026-12-17), quindi
scollegare Apple su una superficie, o cancellare l'account, termina ovunque il consenso della persona a Sign in with Apple
per l'app. Revoca comunque il token di ogni client che conservi.
Una persona che ha effettuato l'accesso solo dal web e mai nell'app ha una sola riga, e la procedura
non richiede codice nativo.

## Guide di integrazione correlate

Per un'app iOS o Android che tiene la sessione dietro Face ID, Touch ID o il prompt biometrico di Android, segui [crea un'app nativa con sblocco biometrico](/tasselli-dotnet/0.41.0/en/native-app).

Per la topologia con origine pubblica e privata, consulta [l'integrazione BFF](/tasselli-dotnet/0.41.0/en/bff-authentication).
Per i token degli SDK nativi dei provider, consulta [lo scambio OIDC](/tasselli-dotnet/0.41.0/en/oidc-login#native-token-exchange-and-authenticated-bffs). Un'app nativa può anche [conservare i token del provider](/tasselli-dotnet/0.41.0/en/mobile-authentication#keep-provider-tokens-from-a-native-login) ed eliminare un account che ha effettuato l'accesso con Apple.

Una sessione nativa di un utente che accede solo tramite un
provider OIDC può ottenere una prova di verifica rafforzata Primary dall'SDK
nativo del provider tramite le route di identità, così la registrazione di un
fattore porta la sessione a MultiFactor e restituisce nuovi token: vedi
[riautenticazione nativa tramite provider](/tasselli-dotnet/0.41.0/en/identity-http#native-sessions).
