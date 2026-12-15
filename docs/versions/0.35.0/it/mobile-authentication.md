# Autenticazione per browser e Capacitor

L'integrazione backend è disponibile dalla versione **0.7.0**. La versione **0.7.1**
introduce le correzioni alle policy di sessione e alle informazioni di accesso
descritte qui. La 0.7.0 invalida ancora tutte le sessioni a ogni modifica di un
fattore e non espone le nuove API. Il ciclo di vita del backend è verificato via
HTTP e su database reali. La verifica dei dispositivi fisici, dei bridge Capacitor
e del frontend resta a carico del prodotto.

## Un ciclo di vita, due trasporti

La versione **0.15.0** aggiunge la riautenticazione primaria esplicita e recente
tramite OIDC e consente di abilitare il rinnovo della prova di un fattore locale
da una sessione esistente. Vedi [il contratto di riautenticazione](/tasselli-dotnet/0.35.0/en/action-confirmation).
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

Registra AddStrongAuthentication, AddNativePasskeys,
`AddStrongAuthenticationStore<TContext>`, AddInteractiveSessions e
AddTasselliSessionHttp. Configura la stessa autorità e lo stesso ID
applicazione nelle opzioni delle cerimonie e delle sessioni. Indica
esplicitamente le origini HTTPS dei browser e configura i client nativi con gli
ID, le impronte di firma e le origini WebView approvati. La configurazione
predefinita non fornisce un identity provider o una directory utenti permissiva.

L'host deve implementare IStrongAuthenticationAuthority e
ISessionPrincipalSource. Risolvi l'attore da un'identità verificata sul server
o da un contesto protetto di accesso in corso. Un ID utente anonimo o un flag
biometrico non sono fonti attendibili. Durante l'accesso, il rinnovo e ogni
richiesta protetta, verifica lo stato di abilitazione, i ruoli, i metodi
richiesti e il livello di garanzia correnti. Le verifiche di OIDC e magic link
spettano all'host; dalla 0.25.0 la verifica della password può usare i
[servizi per le password](/tasselli-dotnet/0.35.0/en/passwords) e la policy può arrivare dalle
[route di identità](/tasselli-dotnet/0.35.0/en/identity-http). CompletePrimaryLoginAsync scambia una prova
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
facoltativamente, MapTasselliAppAssociations. Gli endpoint delle cerimonie
spettano al prodotto e devono usare la stessa associazione attendibile del client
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
| POST /browser/logout o /native/logout | Revoca la famiglia associata. Il corpo nativo contiene refreshToken. Funziona dopo la scadenza del token di accesso |
| POST /browser/revoke-all o /native/revoke-all | Richiede un token di accesso attivo. Revoca le famiglie del soggetto e le prove di completamento in sospeso |
| POST /browser/revoke-others o /native/revoke-others | Richiede un token di accesso attivo e una policy di gestione. Mantiene la famiglia e le credenziali del chiamante autenticato, revoca le altre famiglie della stessa autorità e dello stesso soggetto ed elimina le prove di completamento in sospeso |
| POST /browser/elevate o /native/elevate | Corpo con proof. Richiede un token di accesso attivo e rifiuta le sessioni con restrizioni. Apre una finestra di elevazione quando SessionPolicy.ElevationLifetime è impostato, altrimenti risponde 403 Authentication.ElevationUnavailable. Una prova mancante o rifiutata risponde 400 |
| POST /browser/revoke/{sessionId} o /native/revoke/{sessionId} | Richiede un token di accesso attivo. Consente di revocare solo una sessione del titolare |
| GET /me | Richiede lo schema TasselliSession e restituisce metadati di sessione di dimensioni limitate |

Il corpo d'errore di queste route è il piatto `{code, traceId}`. Dalla 0.35.0 un login rifiutato
con `Authentication.MfaSetupRequired` per un soggetto il cui unico fattore è una chiave del
dispositivo di un altro client nativo vi aggiunge `factorElsewhere: true`, scritto solo in quel caso (vedi
[la guida all'app nativa](/tasselli-dotnet/0.35.0/en/native-app#let-another-client-say-where-the-key-is)).

Le risposte destinate al browser impostano i cookie di accesso e rinnovo senza
restituire le credenziali nel JSON. Invia le credenziali con le richieste del
browser e includi X-Session-CSRF con il csrfToken restituito sulle scritture.
Dopo un accesso riuscito, l'associazione e la prova CSRF vengono ruotate. Usa
il nuovo valore. La prova CSRF è indipendente dai claim utente e resta utilizzabile
per il rinnovo dopo la scadenza del token di accesso. Il protocollo usa un
synchronizer token dedicato, distinto dal token IAntiforgery di ASP.NET e dalla
convenzione legacy X-XSRF-TOKEN. Le richieste autenticate che usano questo
schema applicano automaticamente il controllo sui metodi HTTP non sicuri.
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
accesso o rinnovo (InteractiveSessionService.NewRequestId). Riusa quell'ID e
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
relativa transazione. Sono cifrate nel campo nullable ProtectedLoginInformation
con uno scopo di protezione specifico della sessione. Se l'audit fallisce,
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

## Aggiornamento dalla versione 0.7.0

Genera una migrazione nel contesto che usa il pacchetto dopo averne aggiornato
le configurazioni. L'unica modifica relazionale consiste nell'aggiunta della
colonna stringa nullable ProtectedLoginInformation in interactive_sessions
(lunghezza massima 16384). Non occorre riscrivere sessioni o token né eseguire
il backfill dei dati. CredentialVersion si trova nel JSON protetto dell'account
e assume il valore zero per i payload precedenti. Le firme dei costruttori e
della decostruzione esistenti restano valide. I nuovi dati facoltativi usano
proprietà init.

Applica la migrazione additiva prima di distribuire la nuova mappatura.
Su SQLite e PostgreSQL i test generano le differenze reali del modello EF e
il relativo SQL, annullano il DDL, poi lo applicano e autenticano e rinnovano
una sessione creata con il modello 0.7.0. I prodotti mantengono la propria
cronologia delle migrazioni. Tasselli fornisce le configurazioni e i
test di accettazione dell'aggiornamento.

Per eventi di sicurezza attendibili, come il reset della password o la
disabilitazione nella directory, chiama
IInteractiveSessionStore.InvalidateSubjectAsync con un ID evento stabile.
La transazione revoca le famiglie e le prove del soggetto anche senza una
sessione utente attiva. La consegna è idempotente. Ripetere lo stesso ID
non revoca un accesso avvenuto in seguito. Conserva gli ID di audit
corrispondenti per tutta la finestra di riconsegna degli eventi. Accetta
input per questa operazione solo da fonti attendibili.

Pianifica chiamate a PruneSessionsAsync con lotti limitati. Elimina ricevute
di retry e righe scadute, conservando i token di rinnovo consumati e non
ancora scaduti come prova di un eventuale riutilizzo. Un errore di audit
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

## Guide di integrazione correlate

Per un'app iOS o Android che tiene la sessione dietro Face ID, Touch ID o il prompt biometrico di Android, segui [crea un'app nativa con sblocco biometrico](/tasselli-dotnet/0.35.0/en/native-app).

Per la topologia con origine pubblica e privata, consulta [l'integrazione BFF](/tasselli-dotnet/0.35.0/en/bff-authentication).
Per i token degli SDK nativi dei provider, consulta [lo scambio OIDC della versione 0.19](/tasselli-dotnet/0.35.0/en/oidc-login#native-token-exchange-and-authenticated-bffs-0190).

Dalla 0.33.0 una sessione nativa di un utente che accede solo tramite un
provider OIDC può ottenere una prova di verifica rafforzata Primary dall'SDK
nativo del provider tramite le route di identità, così la registrazione di un
fattore porta la sessione a MultiFactor e restituisce nuovi token: vedi
[riautenticazione nativa tramite provider](/tasselli-dotnet/0.35.0/en/identity-http#native-sessions).
