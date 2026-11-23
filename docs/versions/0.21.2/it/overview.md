# Sviluppare un prodotto con Foundation

Foundation offre componenti .NET riutilizzabili per il backend dei prodotti. Scegli
le funzionalità che servono al tuo host, mantieni il controllo del dominio e del
deployment e aggiorna i pacchetti NuGet indicando la versione. La directory dei
clienti, le appartenenze ai tenant, le migrazioni del database e il frontend
restano a carico del prodotto. Foundation non installa un'applicazione di business.

## Scegli il tuo percorso

- Prima integrazione. [Crea un'API funzionante](/dotnet-foundation/0.21.2/en/first-api).
- Accesso ai pacchetti. [Configura NuGet ed esegui un'applicazione che usa la cache](/dotnet-foundation/0.21.2/en/getting-started).
- Identità. [Scegli l'autenticazione per browser, app native o client macchina](/dotnet-foundation/0.21.2/en/authentication-paths).
- Email in uscita. [Configura SMTP o Graph](/dotnet-foundation/0.21.2/en/mail-setup).
- Architettura del prodotto. [Definisci le responsabilità dei pacchetti](/dotnet-foundation/0.21.2/en/packages).
- Sviluppo API. [Proteggi le richieste dei browser e dei client macchina](/dotnet-foundation/0.21.2/en/request-security).
- Esercizio. [Configura i log e le misurazioni delle richieste](/dotnet-foundation/0.21.2/en/observability).
- Sviluppo di app. [Usa il contratto di sviluppo](/dotnet-foundation/0.21.2/en/authoring).
- Frontend della documentazione. [Usa il bundle di contenuti](/dotnet-foundation/0.21.2/en/documentation).

## Release e funzionalità

Questo bundle descrive la release **0.21.2**. Aggiunge driver OIDC/OAuth generici
con configurazione dei provider a runtime per tenant e ammissione vincolata alla
revisione, estendendo l'integrazione esistente per accesso web, nativo e BFF.
Consulta i [provider esterni runtime](/dotnet-foundation/0.21.2/en/runtime-external-login).
Le funzionalità già disponibili per host, presentazione,
posta, persistenza e osservabilità mantengono i valori predefiniti. Ogni
applicazione mantiene la linea di rilascio che ha scelto. La
versione esportata deve corrispondere a quella degli assembly compilati. Indica
la versione esatta dei pacchetti da installare dal feed. Lo stato di ogni pagina
distingue le funzionalità rilasciate dalle integrazioni future.

L'autenticazione forte fornisce l'integrazione backend. Le integrazioni client e
il collaudo sui dispositivi fisici restano a carico del prodotto. [Verifica le responsabilità](/dotnet-foundation/0.21.2/en/strong-authentication)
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
[la scelta dell'autenticazione](/dotnet-foundation/0.21.2/en/authentication-paths), [il BFF](/dotnet-foundation/0.21.2/en/bff-authentication),
[le sessioni locali](/dotnet-foundation/0.21.2/en/mobile-authentication) e [la presentazione](/dotnet-foundation/0.21.2/en/presentation-localization).
Per un worker, comincia dalla [configurazione della posta](/dotnet-foundation/0.21.2/en/mail-setup), dalla [protezione dei segreti](/dotnet-foundation/0.21.2/en/secret-protection)
e dall'[esecuzione durevole](/dotnet-foundation/0.21.2/en/background-work). Per applicazioni modulari, consulta la
[composizione della persistenza](/dotnet-foundation/0.21.2/en/module-persistence) prima di aggiungere mapping condivisi.

L'[introduzione al riferimento API](/dotnet-foundation/0.21.2/en/api-reference) collega queste attività
ai contratti esatti dei pacchetti. Consulta la [risoluzione dei problemi](/dotnet-foundation/0.21.2/en/troubleshooting)
per il componente in cui osservi il problema.
