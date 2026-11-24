# Sviluppare un prodotto con Foundation

Foundation offre componenti .NET riutilizzabili per il backend dei prodotti. Scegli
le funzionalità che servono al tuo host, mantieni il controllo del dominio e del
deployment e aggiorna i pacchetti NuGet indicando la versione. La directory dei
clienti, le appartenenze ai tenant, le migrazioni del database e il frontend
restano a carico del prodotto. Foundation non installa un'applicazione di business.

## Scegli il tuo percorso

- Prima integrazione. [Crea un'API funzionante](/dotnet-foundation/0.28.0/en/first-api).
- Accesso ai pacchetti. [Configura NuGet ed esegui un'applicazione che usa la cache](/dotnet-foundation/0.28.0/en/getting-started).
- Identità. [Scegli l'autenticazione per browser, app native o client macchina](/dotnet-foundation/0.28.0/en/authentication-paths).
- Email in uscita. [Configura SMTP, Microsoft 365 o Google Workspace](/dotnet-foundation/0.28.0/en/mail-setup).
- Revisione della sicurezza. [Registra da dove arrivano gli accessi](/dotnet-foundation/0.28.0/en/access-context).
- Revisione della conformità. [Tieni un audit trail a prova di manomissione](/dotnet-foundation/0.28.0/en/audit-trail).
- Operatività della sicurezza. [Rileva un'intrusione con decoy e avvisi](/dotnet-foundation/0.28.0/en/intrusion-detection), poi [verifica gli avvisi con un'esercitazione](/dotnet-foundation/0.28.0/en/security-drill).
- Architettura del prodotto. [Definisci le responsabilità dei pacchetti](/dotnet-foundation/0.28.0/en/packages).
- Sviluppo API. [Proteggi le richieste dei browser e dei client macchina](/dotnet-foundation/0.28.0/en/request-security).
- Esercizio. [Configura i log e le misurazioni delle richieste](/dotnet-foundation/0.28.0/en/observability).
- Sviluppo di app. [Usa il contratto di sviluppo](/dotnet-foundation/0.28.0/en/authoring).
- Frontend della documentazione. [Usa il bundle di contenuti](/dotnet-foundation/0.28.0/en/documentation).

## Release e funzionalità

Questo bundle descrive la release **0.28.0**. Aggiunge, ciascuno su adesione,
il [rilevamento delle intrusioni](/dotnet-foundation/0.28.0/en/intrusion-detection): account decoy e
credenziali API decoy, route honeypot, avvisi persistenti verso un webhook o una
casella di posta e un'[esercitazione di sicurezza](/dotnet-foundation/0.28.0/en/security-drill) per gli
ambienti di test, in tre nuovi pacchetti. Un host che non registra nulla
mantiene schema e comportamento; serve una migrazione solo per le tabelle di
rilevamento che l'host mappa. Foundation è ora distribuita con licenza Mozilla
Public License 2.0.
La versione 0.27.0 ha aggiunto un
[audit trail delle operazioni](/dotnet-foundation/0.28.0/en/audit-trail) con catena di hash, checkpoint
firmati, verifica offline ed esportazione, un [access context](/dotnet-foundation/0.28.0/en/access-context)
e una catena degli accessi per gli eventi di autenticazione e un handle di
registrazione OIDC per le identità non collegate; serve una migrazione solo per
le tabelle di audit che l'host mappa.
La versione 0.26.0 ha aggiunto una policy delle password e dell'MFA fornita a
runtime, [route di login](/dotnet-foundation/0.28.0/en/identity-http) su una continuazione di login lato
server, cambio, reimpostazione e reimpostazione emessa dallo staff delle
[password](/dotnet-foundation/0.28.0/en/passwords), account noti ma bloccati,
[asserzioni di sessione firmate](/dotnet-foundation/0.28.0/en/bff-authentication) e
l'[impersonificazione da parte dello staff](/dotnet-foundation/0.28.0/en/strong-authentication); la sua
migrazione va applicata prima di distribuire la 0.26.0, vedi
[aggiornamento dalla 0.25.0](/dotnet-foundation/0.28.0/en/identity-http#upgrade-from-0250).
La versione 0.25.0 ha aggiunto credenziali password facoltative con salvataggio
Argon2id protetto, una policy MFA di Foundation con route di identità per
fattori, verifica rafforzata, riautenticazione con password e login con passkey
individuabili, e
[requisiti di garanzia degli endpoint](/dotnet-foundation/0.28.0/en/authorization#combine-permission-and-assurance)
con rifiuti `ResultEnvelope` su adesione.
La versione 0.24.0 ha aggiunto l'elevazione della sessione, una
[outbox persistente per la posta](/dotnet-foundation/0.28.0/en/background-work#persist-before-delivery)
con un registro degli invii e anteprime oscurate, e layout per i
[template di posta](/dotnet-foundation/0.28.0/en/mail-templates).
La versione 0.23.0 ha aggiunto le intestazioni `List-Unsubscribe` alla
[posta transazionale](/dotnet-foundation/0.28.0/en/transactional-mail), i template distribuiti con
l'applicazione, limiti configurabili per i cataloghi di traduzione e un clock
dei giorni di calendario in un fuso ([presentazione](/dotnet-foundation/0.28.0/en/presentation-localization)),
una verifica del key ring prima di svuotare i riepiloghi dei fattori e il
contenimento del [log delle eccezioni](/dotnet-foundation/0.28.0/en/observability) dopo l'avvio della
risposta. La versione 0.22.0 ha aggiunto sessioni limitate, reset attendibili
dei fattori, un [router dei permessi](/dotnet-foundation/0.28.0/en/authorization) per proprietario, la
correlazione delle richieste, mittenti di sistema solo applicazione per Graph e
Gmail, [intent monouso inviati per email](/dotnet-foundation/0.28.0/en/one-time-intents),
[limiti alle azioni](/dotnet-foundation/0.28.0/en/action-limits) persistenti e template di posta
localizzati nel database, e la versione 0.22.1 la policy
`FoundationExceptionLogging`. Ogni
applicazione mantiene la linea di rilascio che ha scelto. La
versione esportata deve corrispondere a quella degli assembly compilati. Indica
la versione esatta dei pacchetti da installare dal feed. Lo stato di ogni pagina
distingue le funzionalità rilasciate dalle integrazioni future.

L'autenticazione forte fornisce l'integrazione backend. Le integrazioni client e
il collaudo sui dispositivi fisici restano a carico del prodotto. [Verifica le responsabilità](/dotnet-foundation/0.28.0/en/strong-authentication)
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
[la scelta dell'autenticazione](/dotnet-foundation/0.28.0/en/authentication-paths), [il BFF](/dotnet-foundation/0.28.0/en/bff-authentication),
[le sessioni locali](/dotnet-foundation/0.28.0/en/mobile-authentication) e [la presentazione](/dotnet-foundation/0.28.0/en/presentation-localization).
Per un worker, comincia dalla [configurazione della posta](/dotnet-foundation/0.28.0/en/mail-setup), dalla [protezione dei segreti](/dotnet-foundation/0.28.0/en/secret-protection)
e dall'[esecuzione durevole](/dotnet-foundation/0.28.0/en/background-work). Per applicazioni modulari, consulta la
[composizione della persistenza](/dotnet-foundation/0.28.0/en/module-persistence) prima di aggiungere mapping condivisi.

L'[introduzione al riferimento API](/dotnet-foundation/0.28.0/en/api-reference) collega queste attività
ai contratti esatti dei pacchetti. Consulta la [risoluzione dei problemi](/dotnet-foundation/0.28.0/en/troubleshooting)
per il componente in cui osservi il problema.
