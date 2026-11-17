# Scegli i pacchetti in base alle responsabilità

Parti dalle sole dipendenze che servono al tuo codice. Per restituire un errore
o pubblicare un evento di dominio, il codice di dominio può fare a meno di
riferimenti a un trasporto o a un provider di database.

## Livelli di base

| Pacchetto | Funzionalità | Responsabilità |
| --- | --- | --- |
| Fabricators.Kernel | Risultati, errori, value object, eventi di dominio e primitive di identità | Nessuna dipendenza da DI, EF o ASP.NET |
| Fabricators.Application | CQRS e interfacce per repository e servizi indipendenti dal provider | Contratti per l'orchestrazione del prodotto |
| Fabricators.Kernel.AspNetCore | Errori HTTP, antiforgery, IP inoltrato con autenticazione, schema e ambiti per chiavi API, endpoint da assembly approvati, moduli ordinati | Middleware e policy espliciti |
| Fabricators.Infrastructure | Repository e upsert EF, hook per il modello dei moduli, persistenza delle chiavi API e delle sessioni di refresh | Contesto e migrazioni dell'applicazione |

## Adattatori facoltativi rilasciati

La release 0.13.0 fornisce anche `Fabricators.Security.DataProtection` e
`Fabricators.Security.DataProtection.EntityFrameworkCore`. Consulta
[protezione dei segreti e SMTP a runtime](/dotnet-foundation/0.18.0/en/secret-protection).
Questi adattatori sono disponibili a partire dalla 0.13.0 e sono assenti dal
feed pubblicato della 0.12.0.

| Responsabilità | Pacchetto |
| --- | --- |
| Implementazione della cache senza EF | Fabricators.Caching.FusionCache |
| Log e telemetria dei worker | Fabricators.Observability |
| Diagnostica HTTP | Fabricators.Observability.AspNetCore |
| Durata dei comandi del database | Fabricators.Observability.EntityFrameworkCore |
| OpenAPI e Scalar | Fabricators.OpenApi |
| Trasporto delle notifiche | Fabricators.Realtime.SignalR |
| Calcolo della prossima occorrenza cron | Fabricators.Scheduling.Cronos |
| Invio tramite SMTP | Fabricators.Mailing.MailKit |
| Template revisionati con dati JSON | Fabricators.Templating.Scriban |
| Registrazione selettiva di validatori e handler | Fabricators.Validation |
| Interfacce per i contributi MCP | Fabricators.Mcp.Contracts |
| Instradamento progressivo MCP | Fabricators.Mcp |
| Streamable HTTP protetto | Fabricators.Mcp.AspNetCore |
| Server della documentazione per sviluppatori | Fabricators.DeveloperMcp |
| Profilo degli analizzatori | Fabricators.Authoring |
| Strumento di verifica della struttura dei sorgenti | Fabricators.Authoring.Tool |

## Autenticazione e documentazione nella 0.7.0

Fabricators.Authentication e i suoi adattatori ASP.NET Core ed EF implementano
l'autenticazione forte e il ciclo di vita condiviso delle sessioni.
Fabricators.Documentation e Fabricators.Documentation.Tool forniscono la pipeline
di documentazione senza interfaccia grafica. Questi pacchetti facoltativi sono
disponibili insieme dalla 0.7.0 ed erano assenti nella 0.6.0.

## Posta con connessioni nella 0.8.0

Fabricators.Mailing aggiunge l'instradamento tramite connessione e la composizione
MIME condivisa. Fabricators.Mailing.MicrosoftGraph fornisce un mittente Graph
separato. L'adattatore MailKit aggiunge l'autenticazione SMTP tramite password
o XOAUTH2 legata alla connessione e mantiene le vecchie API. Application definisce
le interfacce indipendenti dal provider per connessioni, token e lettori. Lettori
della posta in arrivo, consenso, acquisizione e conservazione OAuth e
orchestrazione dell'outbox del prodotto rimangono integrazioni distinte. Leggi il
[contratto delle connessioni e degli esiti](/dotnet-foundation/0.18.0/en/connected-mail)
prima di comporre gli adattatori.

## Responsabilità del prodotto

Mantieni Company, Party, licenze e regole contabili nel prodotto. Usa Foundation
per le integrazioni generiche con i provider e le primitive di sicurezza. Le app del
prodotto contribuiscono tramite contratti sottoposti a revisione. Mantieni sotto
il controllo dell'host la scelta degli assembly, la registrazione dei provider
globali al processo e l'autorità di identità.
Le app non eseguono scansioni arbitrarie degli assembly, non registrano provider
globali al processo e usano l'autorità di identità dell'host.

Consulta il [riferimento API generato per Kernel](/dotnet-foundation/0.18.0/en/api.fabricators.kernel),
[le API di Application](/dotnet-foundation/0.18.0/en/api.fabricators.application) e
[le API della cache](/dotnet-foundation/0.18.0/en/api.fabricators.caching.fusioncache).

## Credenziali API nella 0.10.0

Application contiene le interfacce delle credenziali, prive di dipendenze di
integrazione. Authentication fornisce i servizi per le credenziali personali e
M2M. Authentication.AspNetCore fornisce il trasporto bearer e client_credentials.
Leggi il [contratto su titolarità e indirizzi IP](/dotnet-foundation/0.18.0/en/api-credentials).
