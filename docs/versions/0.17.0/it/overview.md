# Sviluppare un prodotto con Foundation

Foundation offre componenti .NET riutilizzabili per il backend dei prodotti. Scegli
le funzionalità che servono al tuo host, mantieni il controllo del dominio e del
deployment e aggiorna i pacchetti NuGet indicando la versione. La directory dei
clienti, le appartenenze ai tenant, le migrazioni del database e il frontend
restano a carico del prodotto. Foundation non installa un'applicazione di business.

## Scegli il tuo percorso

- Prima integrazione. [Installa i tuoi primi pacchetti](/dotnet-foundation/0.17.0/en/getting-started).
- Architettura del prodotto. [Definisci le responsabilità dei pacchetti](/dotnet-foundation/0.17.0/en/packages).
- Sviluppo API. [Proteggi le richieste dei browser e dei client macchina](/dotnet-foundation/0.17.0/en/request-security).
- Esercizio. [Configura i log e le misurazioni delle richieste](/dotnet-foundation/0.17.0/en/observability).
- Sviluppo di app. [Usa il contratto di sviluppo](/dotnet-foundation/0.17.0/en/authoring).
- Frontend della documentazione. [Usa il bundle di contenuti](/dotnet-foundation/0.17.0/en/documentation).

## Release e funzionalità

Questo bundle descrive la release **0.17.0**. Copre la protezione dei
segreti, la verifica SMTP, la composizione dell'host sottoposta a revisione,
le cache limitate di template e metadati, le policy sui certificati SMTP,
le credenziali API personali e i client macchina, gli elenchi di IP attendibili,
il bridge OIDC e le connessioni di posta SMTP e Graph. Ogni applicazione mantiene
la linea di rilascio che ha scelto. La versione del bundle deve corrispondere a
quella degli assembly compilati. Indica la versione esatta dei pacchetti da
installare dal feed. Lo stato di ogni pagina distingue le funzionalità rilasciate
dalle integrazioni future.

L'autenticazione forte fornisce l'integrazione backend. Le integrazioni client e
il collaudo sui dispositivi fisici restano a carico del prodotto. [Verifica le responsabilità](/dotnet-foundation/0.17.0/en/strong-authentication)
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
