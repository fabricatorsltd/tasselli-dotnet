# Sviluppare un prodotto con Tasselli

Tasselli offre componenti .NET riutilizzabili per il backend dei prodotti. Scegli
le funzionalità che servono al tuo host, mantieni il controllo del dominio e del
deployment e aggiorna i pacchetti NuGet indicando la versione. La directory dei
clienti, le appartenenze ai tenant, le migrazioni del database e il frontend
restano a carico del prodotto. Tasselli non installa un'applicazione di business.

## Scegli il tuo percorso

- Prima integrazione. [Crea un'API funzionante](/tasselli-dotnet/0.35.0/en/first-api).
- Accesso ai pacchetti. [Configura NuGet ed esegui un'applicazione che usa la cache](/tasselli-dotnet/0.35.0/en/getting-started).
- Identità. [Scegli l'autenticazione per browser, app native o client macchina](/tasselli-dotnet/0.35.0/en/authentication-paths).
- Email in uscita. [Configura SMTP, Microsoft 365 o Google Workspace](/tasselli-dotnet/0.35.0/en/mail-setup).
- Revisione della sicurezza. [Registra da dove arrivano gli accessi](/tasselli-dotnet/0.35.0/en/access-context).
- Revisione della conformità. [Tieni un audit trail a prova di manomissione](/tasselli-dotnet/0.35.0/en/audit-trail).
- Operatività della sicurezza. [Rileva un'intrusione con decoy e avvisi](/tasselli-dotnet/0.35.0/en/intrusion-detection), poi [verifica gli avvisi con un'esercitazione](/tasselli-dotnet/0.35.0/en/security-drill).
- Architettura del prodotto. [Definisci le responsabilità dei pacchetti](/tasselli-dotnet/0.35.0/en/packages).
- Sviluppo API. [Proteggi le richieste dei browser e dei client macchina](/tasselli-dotnet/0.35.0/en/request-security).
- Esercizio. [Configura i log e le misurazioni delle richieste](/tasselli-dotnet/0.35.0/en/observability).
- Sviluppo di app. [Usa il contratto di sviluppo](/tasselli-dotnet/0.35.0/en/authoring).
- Frontend della documentazione. [Usa il bundle di contenuti](/tasselli-dotnet/0.35.0/en/documentation).

## Release e funzionalità

Questo bundle descrive la release **0.35.0**. La [presenza sui documenti](/tasselli-dotnet/0.35.0/en/presence)
mostra chi altro ha aperto un record, con route di beat, uscita e lettura e un
hub che invia notifiche di modifica senza contenuto; aggiunge una tabella che
l'host migra. La posta può portare [allegati](/tasselli-dotnet/0.35.0/en/connected-mail#attachments) per
valore o per riferimento, un [dispatcher per tenant](/tasselli-dotnet/0.35.0/en/background-work#dispatch-the-outbox-of-every-tenant-database)
invia la outbox di ogni database dei tenant, e Microsoft Graph può inviare la
posta grande come bozza con sessioni di upload. L'osservabilità legge le
variabili standard `OTEL_*` per [scegliere dove vanno i dati di telemetria](/tasselli-dotnet/0.35.0/en/observability#choose-where-telemetry-goes),
e `OtlpEndpoint` ora è un URI di base. Un'app nativa può
[usare una chiave del dispositivo come fattore](/tasselli-dotnet/0.35.0/en/native-app#use-a-device-key-as-a-factor)
per la verifica rafforzata, la conferma delle azioni e un secondo fattore
facoltativo al login, con una colonna nullable che l'host migra.
Nella release 0.34.0 un endpoint può
[confermare un'azione sensibile](/tasselli-dotnet/0.35.0/en/action-confirmation) con
una frase digitata, una nuova autenticazione o entrambe, e consumare un ticket
monouso nella transazione dell'handler. L'[accesso condizionale](/tasselli-dotnet/0.35.0/en/conditional-access)
assegna un nome alle zone di rete attendibili e aggiunge un secondo fattore, una
verifica rafforzata recente o un rifiuto al login, al rinnovo della sessione,
alla verifica rafforzata e all'ingresso nel tenant, con blocchi delle sorgenti e
condizioni sui paesi che possono solo negare. Rilassamenti facoltativi possono
ricordare un secondo fattore o accettare una verifica rafforzata meno recente
nelle zone elencate.
Entrambi aggiungono tabelle che l'host migra.
Nella release 0.33.3 un'app Android che mostra il sito
in una WebView può usare
[le passkey delle sue sessioni browser](/tasselli-dotnet/0.35.0/en/strong-authentication#accept-passkeys-from-an-android-apps-webview),
una volta elencata la sua chiave di firma.
Nella release 0.33.2 un provider che non può imporre
un nuovo accesso, come Google, può scegliere la
[riautenticazione da una sessione recente del provider](/tasselli-dotnet/0.35.0/en/identity-http#choose-the-freshness),
una garanzia più debole che la prova e il codice di audit dichiarano. Il
riempimento delle richieste di reset, di link per email e di conferma email
termina al suo minimo e non su un tick di timer, che conservava il tempo di
lavoro della richiesta modulo il tick.
Nella release 0.33.1 una
[riautenticazione presso il provider](/tasselli-dotnet/0.35.0/en/identity-http#reauthenticate-through-an-external-provider)
può tornare a una pagina con query e accetta l'issuer di Google senza schema,
un `auth_time` mancante viene registrato con la sua causa, e `UseBffClientIp`
registrato due volte mantiene l'indirizzo autenticato.
Con la release 0.33.0 gli utenti che accedono solo tramite provider possono
[riautenticarsi presso il loro provider OIDC](/tasselli-dotnet/0.35.0/en/identity-http#reauthenticate-through-an-external-provider)
e ottenere una prova di verifica rafforzata Primary, così la registrazione di
un TOTP o di una passkey porta la loro sessione a MultiFactor. La
[cancellazione dell'interessato](/tasselli-dotnet/0.35.0/en/subject-erasure) ha
una guida propria; trova la posta in coda con la chiave del soggetto e non
tocca la posta di un altro soggetto allo stesso indirizzo, conserva i limiti
di tentativi di un login che ora appartiene a un altro account e riporta
un'esecuzione `Incomplete` finché è dovuta una ripetizione, quando l'account è
stato ricreato o quando un partecipante omette uno store dichiarato
([leggere il report](/tasselli-dotnet/0.35.0/en/subject-erasure#read-the-report)).
Gli host generano la migrazione di `mail_outbox` per la nuova colonna
`SubjectKey` e registrano `AddTasselliSecurityAlerts` prima di
`AddTasselliDetectionErasure` (cambiamenti breaking).
La 0.32.0 aggiunge le
[notifiche](/tasselli-dotnet/0.35.0/en/notifications): uno store dell'inbox, la
consegna in tempo reale e per posta con un digest, la disiscrizione con un clic
e gli avvisi di sicurezza di Tasselli, con le route dell'inbox e un hub nel
nuovo pacchetto `Tasselli.Notifications.AspNetCore`. Il nuovo pacchetto
`Tasselli.Tenancy.EntityFrameworkCore` instrada le notifiche e l'audit trail
verso i [database dei tenant](/tasselli-dotnet/0.35.0/en/tenant-databases).
L'audit trail ottiene chiavi stabili dei campi e suggerimenti di
visualizzazione, partizioni per azienda e database,
[un'API di lettura del registro delle modifiche](/tasselli-dotnet/0.35.0/en/audit-trail#read-the-change-log)
con reveal e la [retention per checkpoint](/tasselli-dotnet/0.35.0/en/audit-trail#retire-old-entries);
gli host generano le migrazioni e applicano i nuovi grant
([aggiornamento dalla 0.31.0](/tasselli-dotnet/0.35.0/en/audit-trail#upgrade-from-0310)).
Le connessioni degli hub ora
[si chiudono alla revoca](/tasselli-dotnet/0.35.0/en/strong-authentication#immediate-close-on-revocation),
e la registrazione di un fattore con una prova primaria recente sostituisce i
token di un client nativo (un cambiamento breaking per i client nativi).
La 0.31.0 imposta per Google e Microsoft
gli [scope OIDC](/tasselli-dotnet/0.35.0/en/oidc-scopes-profile#configure-exact-scopes)
predefiniti `openid email profile`, così il loro claim firmato del nome (e
quello della foto di Google) arriva all'identità esterna; Apple mantiene `openid email`. Gli host che
vogliono la richiesta di consenso precedente impostano gli scope in modo esplicito.
La 0.30.0 aggiunge la
[conferma email](/tasselli-dotnet/0.35.0/en/identity-http#confirm-an-email-address)
tramite un link vincolato al soggetto o un codice di sei caratteri in due gruppi,
l'[elenco delle sessioni](/tasselli-dotnet/0.35.0/en/mobile-authentication#list-the-subjects-sessions)
accanto alla revoca, che accetta anche una prova di step-up, e il
[login tramite Tasselli](/tasselli-dotnet/0.35.0/en/runtime-external-login#sign-in-through-tasselli)
per i provider esterni runtime, con store EF per gli intenti di login e segreti
dei client letti dalla configurazione. La cancellazione del soggetto ora fa
fallire un'esecuzione che non raggiunge lo store degli intenti di login
registrato. Le suite di integrazione PostgreSQL girano anche su SQL Server 2022.
La 0.29.1 corregge la lettura dei token
monouso: un token non canonico degli [intenti monouso](/tasselli-dotnet/0.35.0/en/one-time-intents)
viene rifiutato invece di sollevare un'eccezione. Con la 0.29.0 e il passaggio a Tasselli
cambiano i nomi dei pacchetti, delle API, degli strumenti, del wire e della
telemetria. Le etichette dei formati già salvati mantengono gli stessi byte.
La 0.28.0 e le versioni precedenti usavano i pacchetti `Fabricators.*`.
La 0.29.0 identifica ogni utente con un [Guid immutabile](/tasselli-dotnet/0.35.0/en/strong-authentication#user-ids),
aggiunge la [cancellazione dell'interessato](/tasselli-dotnet/0.35.0/en/subject-erasure)
e i limiti di posta per account. Gli host che mappano gli [intenti monouso](/tasselli-dotnet/0.35.0/en/one-time-intents)
devono generare una migrazione per il nuovo indice per soggetto.

La versione 0.28.0 ha aggiunto, ciascuno su adesione,
il [rilevamento delle intrusioni](/tasselli-dotnet/0.35.0/en/intrusion-detection): account decoy e
credenziali API decoy, route honeypot, avvisi persistenti verso un webhook o una
casella di posta e un'[esercitazione di sicurezza](/tasselli-dotnet/0.35.0/en/security-drill) per gli
ambienti di test, in tre nuovi pacchetti. Un host che non registra nulla
mantiene schema e comportamento; serve una migrazione solo per le tabelle di
rilevamento che l'host mappa. Tasselli è ora distribuita con licenza Mozilla
Public License 2.0.
La versione 0.27.0 ha aggiunto un
[audit trail delle operazioni](/tasselli-dotnet/0.35.0/en/audit-trail) con catena di hash, checkpoint
firmati, verifica offline ed esportazione, un [access context](/tasselli-dotnet/0.35.0/en/access-context)
e una catena degli accessi per gli eventi di autenticazione e un handle di
registrazione OIDC per le identità non collegate; serve una migrazione solo per
le tabelle di audit che l'host mappa.
La versione 0.26.0 ha aggiunto una policy delle password e dell'MFA fornita a
runtime, [route di login](/tasselli-dotnet/0.35.0/en/identity-http) su una continuazione di login lato
server, cambio, reimpostazione e reimpostazione emessa dallo staff delle
[password](/tasselli-dotnet/0.35.0/en/passwords), account noti ma bloccati,
[asserzioni di sessione firmate](/tasselli-dotnet/0.35.0/en/bff-authentication) e
l'[impersonificazione da parte dello staff](/tasselli-dotnet/0.35.0/en/strong-authentication); la sua
migrazione va applicata prima di distribuire la 0.26.0, vedi
[aggiornamento dalla 0.25.0](/tasselli-dotnet/0.35.0/en/identity-http#upgrade-from-0250).
La versione 0.25.0 ha aggiunto credenziali password facoltative con salvataggio
Argon2id protetto, una policy MFA di Tasselli con route di identità per
fattori, verifica rafforzata, riautenticazione con password e login con passkey
individuabili, e
[requisiti di garanzia degli endpoint](/tasselli-dotnet/0.35.0/en/authorization#combine-permission-and-assurance)
con rifiuti `ResultEnvelope` su adesione.
La versione 0.24.0 ha aggiunto l'elevazione della sessione, una
[outbox persistente per la posta](/tasselli-dotnet/0.35.0/en/background-work#persist-before-delivery)
con un registro degli invii e anteprime oscurate, e layout per i
[template di posta](/tasselli-dotnet/0.35.0/en/mail-templates).
La versione 0.23.0 ha aggiunto le intestazioni `List-Unsubscribe` alla
[posta transazionale](/tasselli-dotnet/0.35.0/en/transactional-mail), i template distribuiti con
l'applicazione, limiti configurabili per i cataloghi di traduzione e un clock
dei giorni di calendario in un fuso ([presentazione](/tasselli-dotnet/0.35.0/en/presentation-localization)),
una verifica del key ring prima di svuotare i riepiloghi dei fattori e il
contenimento del [log delle eccezioni](/tasselli-dotnet/0.35.0/en/observability) dopo l'avvio della
risposta. La versione 0.22.0 ha aggiunto sessioni limitate, reset attendibili
dei fattori, un [router dei permessi](/tasselli-dotnet/0.35.0/en/authorization) per proprietario, la
correlazione delle richieste, mittenti di sistema solo applicazione per Graph e
Gmail, [intent monouso inviati per email](/tasselli-dotnet/0.35.0/en/one-time-intents),
[limiti alle azioni](/tasselli-dotnet/0.35.0/en/action-limits) persistenti e template di posta
localizzati nel database, e la versione 0.22.1 la policy
`TasselliExceptionLogging`. Ogni
applicazione mantiene la linea di rilascio che ha scelto. La
versione esportata deve corrispondere a quella degli assembly compilati. Indica
la versione esatta dei pacchetti da installare dal feed. Lo stato di ogni pagina
distingue le funzionalità rilasciate dalle integrazioni future.

L'autenticazione forte fornisce l'integrazione backend. Le integrazioni client e
il collaudo sui dispositivi fisici restano a carico del prodotto. [Verifica le responsabilità](/tasselli-dotnet/0.35.0/en/strong-authentication)
prima di attivare un metodo nel prodotto.

## Componenti disponibili

Kernel contiene primitive per risultati, errori e identità e non ha dipendenze.
Application definisce interfacce indipendenti dal provider. Gli adattatori
facoltativi implementano cache, diagnostica, posta, template, pianificazione,
validazione, comunicazione in tempo reale e MCP. L'host sceglie esplicitamente gli
adattatori e ne configura middleware, credenziali, persistenza, policy di accesso
e servizi remoti.

Parti da un'integrazione funzionante, poi consulta la guida concettuale e il
riferimento API corrispondenti. Le firme generate completano le guide. Il
riferimento segnala le descrizioni API mancanti.

## Segui un percorso di integrazione completo

Per un prodotto che gira nel browser, parti dalla prima API e prosegui con
[la scelta dell'autenticazione](/tasselli-dotnet/0.35.0/en/authentication-paths), [il BFF](/tasselli-dotnet/0.35.0/en/bff-authentication),
[le sessioni locali](/tasselli-dotnet/0.35.0/en/mobile-authentication) e [la presentazione](/tasselli-dotnet/0.35.0/en/presentation-localization).
Per un worker, comincia dalla [configurazione della posta](/tasselli-dotnet/0.35.0/en/mail-setup), dalla [protezione dei segreti](/tasselli-dotnet/0.35.0/en/secret-protection)
e dall'[esecuzione durevole](/tasselli-dotnet/0.35.0/en/background-work). Per applicazioni modulari, consulta la
[composizione della persistenza](/tasselli-dotnet/0.35.0/en/module-persistence) prima di aggiungere mapping condivisi.

L'[introduzione al riferimento API](/tasselli-dotnet/0.35.0/en/api-reference) collega queste attività
ai contratti esatti dei pacchetti. Consulta la [risoluzione dei problemi](/tasselli-dotnet/0.35.0/en/troubleshooting)
per il componente in cui osservi il problema.
