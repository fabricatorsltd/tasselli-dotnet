# Scegli i pacchetti in base alle responsabilità

Limita le dipendenze di ogni livello a quelle necessarie. La famiglia corrente
è la 0.28.0. Indica esplicitamente la release e allinea le versioni dei pacchetti.
L'host resta responsabile di configurare middleware, credenziali, dati, job e
policy di accesso dopo l'installazione di ogni adattatore.

## Parti dal ruolo del codice

| Livello | Pacchetto | Responsabilità |
| --- | --- | --- |
| Dominio e valori condivisi | `Fabricators.Kernel` | Risultati, errori e primitive di identità, senza dipendenze da DI, EF o ASP.NET |
| Casi d'uso e contratti | `Fabricators.Application` | CQRS e interfacce indipendenti dal provider. L'orchestrazione resta al prodotto |
| Host HTTP | `Fabricators.Kernel.AspNetCore` | Integrazioni esplicite per la sicurezza HTTP e delle sessioni, endpoint, composizione dei moduli e presentazione |
| Integrazione relazionale | `Fabricators.Infrastructure` | Repository, contributi al modello e factory EF, oltre agli adattatori di compatibilità esistenti |

Per il primo host, segui [il tutorial dell'API](/dotnet-foundation/0.28.0/en/first-api). Per
integrare la cache in un'app console, parti [dall'applicazione indipendente](/dotnet-foundation/0.28.0/en/getting-started).
Aggiungi il provider EF solo al livello di integrazione che lo usa.

## Aggiungi una funzionalità

| Funzionalità | Pacchetti | Percorso di integrazione |
| --- | --- | --- |
| Autenticazione forte e sessioni locali | `Fabricators.Authentication`, `Fabricators.Authentication.AspNetCore`, `Fabricators.Authentication.EntityFrameworkCore` | [Scegli l'autenticazione](/dotnet-foundation/0.28.0/en/authentication-paths) |
| Accesso con Google, Apple o Microsoft | `Fabricators.Authentication.OpenIdConnect` | [BFF e OIDC](/dotnet-foundation/0.28.0/en/bff-authentication) |
| Audit trail delle operazioni (dalla 0.27.0) | `Fabricators.Auditing`, `Fabricators.Auditing.EntityFrameworkCore`, `Fabricators.Auditing.AspNetCore` | [Riferimento](/dotnet-foundation/0.28.0/en/api.fabricators.auditing) |
| Rilevamento delle intrusioni (dalla 0.28.0) | `Fabricators.Detection`, `Fabricators.Detection.EntityFrameworkCore`, `Fabricators.Detection.AspNetCore` | [Decoy e avvisi](/dotnet-foundation/0.28.0/en/intrusion-detection) |
| CLI dell'esercitazione di sicurezza (dalla 0.28.0) | `Fabricators.Detection.Drill.Tool` | [Esercitazione](/dotnet-foundation/0.28.0/en/security-drill) |
| Protezione dei segreti persistiti | `Fabricators.Security.DataProtection`, `Fabricators.Security.DataProtection.EntityFrameworkCore` | [Portachiavi e segreti di runtime](/dotnet-foundation/0.28.0/en/secret-protection) |
| Cache senza EF | `Fabricators.Caching.FusionCache` | [Ambiti e invalidazione](/dotnet-foundation/0.28.0/en/caching) |
| Log strutturati e OTLP | `Fabricators.Observability` | [Osservabilità](/dotnet-foundation/0.28.0/en/observability) |
| Misurazioni HTTP ed EF | `Fabricators.Observability.AspNetCore`, `Fabricators.Observability.EntityFrameworkCore` | [Autorizzazione a esporre la diagnostica](/dotnet-foundation/0.28.0/en/authorization) |
| OpenAPI e Scalar | `Fabricators.OpenApi` | [Prima API](/dotnet-foundation/0.28.0/en/first-api) |
| Trasporto in tempo reale | `Fabricators.Realtime.SignalR` | [Riferimento](/dotnet-foundation/0.28.0/en/api.fabricators.realtime.signalr) |
| Calcolo delle occorrenze cron | `Fabricators.Scheduling.Cronos` | [Attività in background](/dotnet-foundation/0.28.0/en/background-work) |
| Instradamento tramite connessione e invio SMTP o Graph | `Fabricators.Mailing`, `Fabricators.Mailing.MailKit`, `Fabricators.Mailing.MicrosoftGraph` | [Posta in uscita](/dotnet-foundation/0.28.0/en/mail-setup) |
| Invio di sistema tramite API Gmail (dalla 0.22.0) | `Fabricators.Mailing.Google` | [Posta transazionale](/dotnet-foundation/0.28.0/en/transactional-mail) |
| Template revisionati con dati JSON | `Fabricators.Templating.Scriban` | [Composizione delle email](/dotnet-foundation/0.28.0/en/connected-mail) |
| Validatori e decoratori per gli handler | `Fabricators.Validation` | [Sviluppo](/dotnet-foundation/0.28.0/en/authoring) |
| Integrazione MCP progressiva nell'applicazione | `Fabricators.Mcp.Contracts`, `Fabricators.Mcp`, `Fabricators.Mcp.AspNetCore` | [Responsabilità dell'integrazione MCP](/dotnet-foundation/0.28.0/en/mcp) |
| Documentazione per sviluppatori via MCP | Strumento `Fabricators.DeveloperMcp` | [Configurazione MCP](/dotnet-foundation/0.28.0/en/mcp) |
| Convenzioni dei sorgenti | `Fabricators.Authoring`, `Fabricators.Authoring.Tool` | [Controlli per chi contribuisce](/dotnet-foundation/0.28.0/en/authoring) |
| Esportazione della documentazione | `Fabricators.Documentation`, `Fabricators.Documentation.Tool` | [Contratto dei contenuti](/dotnet-foundation/0.28.0/en/documentation) |

Consulta il [riferimento generato dagli assembly compilati](/dotnet-foundation/0.28.0/en/api-reference)
per i contratti pubblici esatti.

## Responsabilità del prodotto

La directory dei clienti, il modello Company/Party, la contabilità, le licenze,
il provisioning dei tenant e le ricorrenze di business restano a carico del
prodotto. Il prodotto integra tramite interfacce esplicite la registrazione
degli utenti, il collegamento degli account, la conservazione e il rinnovo dei
token OAuth della posta, l'orchestrazione dell'outbox e i permessi effettivi dei
tenant.

I contratti di lettura della posta in arrivo via Graph o IMAP richiedono un motore
di polling o webhook separato. Il calcolo delle occorrenze cron richiede una
pianificazione durevole separata. L'applicazione deve applicare i controlli
sulle azioni distruttive anche quando usa i DTO generici di conferma. Aggiungere
un pacchetto lascia queste responsabilità all'integrazione.

## Aggiorna in modo controllato

Leggi il changelog, aggiorna le versioni centralizzate e i lockfile, poi esegui la
build dell'applicazione, i test con provider e database reali e le verifiche di
accettazione a runtime. Conserva le migrazioni applicate e verifica se cambiano i
byte dell'app o le ricevute dopo l'aggiornamento di una dipendenza. La
[risoluzione dei problemi](/dotnet-foundation/0.28.0/en/troubleshooting#upgrading-a-consumer)
descrive la sequenza di verifica. Il riferimento API e le guide fanno riferimento
alla release selezionata.
