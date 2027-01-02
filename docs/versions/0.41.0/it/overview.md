# Sviluppare un prodotto con Tasselli

Tasselli offre componenti .NET riutilizzabili per il backend dei prodotti. Scegli
le funzionalità che servono al tuo host, mantieni il controllo del dominio e del
deployment e aggiorna i pacchetti NuGet indicando la versione. La directory dei
clienti, le appartenenze ai tenant, le migrazioni del database e il frontend
restano a carico del prodotto. Tasselli non installa un'applicazione di business.

## Scegli il tuo percorso

- Prima integrazione. [Crea un'API funzionante](/tasselli-dotnet/0.41.0/en/first-api).
- Accesso ai pacchetti. [Configura NuGet ed esegui un'applicazione che usa la cache](/tasselli-dotnet/0.41.0/en/getting-started).
- Identità. [Scegli l'autenticazione per browser, app native o client macchina](/tasselli-dotnet/0.41.0/en/authentication-paths).
- Email in uscita. [Configura SMTP, Microsoft 365 o Google Workspace](/tasselli-dotnet/0.41.0/en/mail-setup).
- Google Cloud e Microsoft Entra ID. [Crea le applicazioni](/tasselli-dotnet/0.41.0/en/provider-applications).
- Casella di una persona. [Collega Microsoft 365 o Gmail con il consenso](/tasselli-dotnet/0.41.0/en/connecting-mailboxes).
- Calendario di una persona. [Collega Google o Microsoft 365, leggi gli eventi e pubblica i tuoi](/tasselli-dotnet/0.41.0/en/connecting-calendars).
- Email in arrivo. [Leggi una casella collegata](/tasselli-dotnet/0.41.0/en/reading-mailboxes) di Microsoft 365 o tramite IMAP.
- Revisione della sicurezza. [Registra da dove arrivano gli accessi](/tasselli-dotnet/0.41.0/en/access-context).
- Revisione della conformità. [Tieni un audit trail a prova di manomissione](/tasselli-dotnet/0.41.0/en/audit-trail).
- Operatività della sicurezza. [Rileva un'intrusione con decoy e avvisi](/tasselli-dotnet/0.41.0/en/intrusion-detection), poi [verifica gli avvisi con un'esercitazione](/tasselli-dotnet/0.41.0/en/security-drill).
- Architettura del prodotto. [Definisci le responsabilità dei pacchetti](/tasselli-dotnet/0.41.0/en/packages).
- Sviluppo API. [Proteggi le richieste dei browser e dei client macchina](/tasselli-dotnet/0.41.0/en/request-security).
- Prodotto con più servizi. [Firma le chiamate tra i servizi](/tasselli-dotnet/0.41.0/en/signed-calls).
- Esercizio. [Configura i log e le misurazioni delle richieste](/tasselli-dotnet/0.41.0/en/observability).
- Esercizio. [Riparti dopo un ripristino del database](/tasselli-dotnet/0.41.0/en/recovery-after-restore), e preparati prima.
- Sviluppo di app. [Usa il contratto di sviluppo](/tasselli-dotnet/0.41.0/en/authoring).
- Frontend della documentazione. [Usa il bundle di contenuti](/tasselli-dotnet/0.41.0/en/documentation).

## Ambito

Un host attiva ciascuna funzionalità qui sotto registrandola. Un host che non
registra nulla mantiene schema e comportamento, e serve una migrazione solo per
le tabelle che l'host mappa. Una funzionalità registrata applica i propri valori
predefiniti senza altra configurazione, come gli scope OIDC predefiniti, le
variabili standard `OTEL_*` che l'osservabilità legge e i limiti per account
sulla posta di reset e di link per email.

- Autenticazione: credenziali [password](/tasselli-dotnet/0.41.0/en/passwords) facoltative con salvataggio
  Argon2id protetto, una policy delle password e dell'MFA fornita a runtime,
  [route di login](/tasselli-dotnet/0.41.0/en/identity-http) su una continuazione di login lato server,
  [asserzioni di sessione firmate](/tasselli-dotnet/0.41.0/en/bff-authentication),
  [impersonificazione da parte dello staff](/tasselli-dotnet/0.41.0/en/strong-authentication),
  [elenco delle sessioni](/tasselli-dotnet/0.41.0/en/mobile-authentication#list-the-subjects-sessions)
  e [conferma email](/tasselli-dotnet/0.41.0/en/identity-http#confirm-an-email-address) tramite un
  link vincolato al soggetto o un codice di sei caratteri in due gruppi.
- Client nativi e browser: un'app nativa può
  [usare una chiave del dispositivo come fattore](/tasselli-dotnet/0.41.0/en/native-app#use-a-device-key-as-a-factor),
  un'app Android che mostra il sito in una WebView può usare
  [le passkey delle sue sessioni browser](/tasselli-dotnet/0.41.0/en/strong-authentication#accept-passkeys-from-an-android-apps-webview),
  e le connessioni degli hub [si chiudono alla revoca](/tasselli-dotnet/0.41.0/en/strong-authentication#immediate-close-on-revocation).
- Provider: gli [scope OIDC](/tasselli-dotnet/0.41.0/en/oidc-scopes-profile#configure-exact-scopes) predefiniti
  sono `openid email profile` per Google e Microsoft, i
  [provider esterni runtime](/tasselli-dotnet/0.41.0/en/runtime-external-login#sign-in-through-tasselli)
  possono terminare in un login Tasselli, e un provider che non può imporre un nuovo
  accesso può scegliere la
  [riautenticazione da una sessione recente del provider](/tasselli-dotnet/0.41.0/en/identity-http#choose-the-freshness).
  Gli utenti che accedono solo tramite provider possono
  [riautenticarsi presso il loro provider OIDC](/tasselli-dotnet/0.41.0/en/identity-http#reauthenticate-through-an-external-provider).
- Autorizzazione: un [router dei permessi](/tasselli-dotnet/0.41.0/en/authorization) per proprietario,
  i [requisiti di garanzia degli endpoint](/tasselli-dotnet/0.41.0/en/authorization#combine-permission-and-assurance) con
  rifiuti `ResultEnvelope` su adesione, [limiti alle azioni](/tasselli-dotnet/0.41.0/en/action-limits) persistenti,
  la [conferma delle azioni](/tasselli-dotnet/0.41.0/en/action-confirmation) con una frase digitata, una nuova
  autenticazione o entrambe, e l'[accesso condizionale](/tasselli-dotnet/0.41.0/en/conditional-access) con
  zone di rete attendibili.
- Audit e rilevamento: un [audit trail delle operazioni](/tasselli-dotnet/0.41.0/en/audit-trail) con catena di
  hash, checkpoint firmati, verifica offline ed esportazione, un
  [access context](/tasselli-dotnet/0.41.0/en/access-context), il [rilevamento delle intrusioni](/tasselli-dotnet/0.41.0/en/intrusion-detection)
  con decoy e avvisi persistenti, un'[esercitazione di sicurezza](/tasselli-dotnet/0.41.0/en/security-drill) per gli
  ambienti di test e la [cancellazione dell'interessato](/tasselli-dotnet/0.41.0/en/subject-erasure).
- Posta e notifiche: una [outbox persistente per la posta](/tasselli-dotnet/0.41.0/en/background-work#persist-before-delivery)
  con un registro degli invii e anteprime oscurate, layout per i
  [template di posta](/tasselli-dotnet/0.41.0/en/mail-templates), [posta transazionale](/tasselli-dotnet/0.41.0/en/transactional-mail) con
  intestazioni `List-Unsubscribe`, [allegati](/tasselli-dotnet/0.41.0/en/connected-mail#attachments) per valore o per
  riferimento, un [dispatcher per tenant](/tasselli-dotnet/0.41.0/en/background-work#dispatch-the-outbox-of-every-tenant-database)
  e le [notifiche](/tasselli-dotnet/0.41.0/en/notifications) con un'inbox, consegna in tempo reale e per posta.
- Dati e collaborazione: [isolamento dei tenant](/tasselli-dotnet/0.41.0/en/tenant-isolation),
  [database dei tenant](/tasselli-dotnet/0.41.0/en/tenant-databases),
  [intent monouso inviati per email](/tasselli-dotnet/0.41.0/en/one-time-intents),
  [presenza sui documenti](/tasselli-dotnet/0.41.0/en/presence) e
  [workflow disegnati a runtime](/tasselli-dotnet/0.41.0/en/workflows).
- Runtime: la [presentazione](/tasselli-dotnet/0.41.0/en/presentation-localization) con un clock dei giorni di
  calendario in un fuso, e l'[osservabilità](/tasselli-dotnet/0.41.0/en/observability), che legge le
  variabili standard `OTEL_*` per
  [scegliere dove vanno i dati di telemetria](/tasselli-dotnet/0.41.0/en/observability#choose-where-telemetry-goes).

Ogni applicazione mantiene la linea di rilascio che ha scelto. La versione
esportata deve corrispondere a quella degli assembly compilati. Indica la
versione esatta dei pacchetti da installare dal feed. Lo stato di ogni pagina
distingue le funzionalità rilasciate dalle integrazioni future.

L'autenticazione forte fornisce l'integrazione backend. Le integrazioni client e
il collaudo sui dispositivi fisici restano a carico del prodotto. [Verifica le responsabilità](/tasselli-dotnet/0.41.0/en/strong-authentication)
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
[la scelta dell'autenticazione](/tasselli-dotnet/0.41.0/en/authentication-paths), [il BFF](/tasselli-dotnet/0.41.0/en/bff-authentication),
[le sessioni locali](/tasselli-dotnet/0.41.0/en/mobile-authentication) e [la presentazione](/tasselli-dotnet/0.41.0/en/presentation-localization).
Per un worker, comincia dalla [configurazione della posta](/tasselli-dotnet/0.41.0/en/mail-setup), dalla [protezione dei segreti](/tasselli-dotnet/0.41.0/en/secret-protection)
e dall'[esecuzione durevole](/tasselli-dotnet/0.41.0/en/background-work). Per applicazioni modulari, consulta la
[composizione della persistenza](/tasselli-dotnet/0.41.0/en/module-persistence) prima di aggiungere mapping condivisi.

L'[introduzione al riferimento API](/tasselli-dotnet/0.41.0/en/api-reference) collega queste attività
ai contratti esatti dei pacchetti. Consulta la [risoluzione dei problemi](/tasselli-dotnet/0.41.0/en/troubleshooting)
per il componente in cui osservi il problema.
