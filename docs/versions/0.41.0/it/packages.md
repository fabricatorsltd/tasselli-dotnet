# Scegli i pacchetti in base alle responsabilità

Limita le dipendenze di ogni livello a quelle necessarie. Indica esplicitamente la release e allinea le versioni dei pacchetti.
L'host resta responsabile di configurare middleware, credenziali, dati, job e
policy di accesso dopo l'installazione di ogni adattatore.

Le release stabili sono disponibili su nuget.org. Per le prerelease usa il
feed GitHub Packages di fabricators. Vedi [le origini dei pacchetti](/tasselli-dotnet/0.41.0/en/getting-started#configure-package-sources).
I pacchetti non hanno un'attestazione di provenienza: nuget.org firma di nuovo ogni
pacchetto, quindi il digest di un'attestazione fatta prima del caricamento non
corrisponderebbe al file che scarichi.

## Parti dal ruolo del codice

| Livello | Pacchetto | Responsabilità |
| --- | --- | --- |
| Dominio e valori condivisi | `Tasselli.Kernel` | Risultati, errori e primitive di identità, senza dipendenze da DI, EF o ASP.NET |
| Casi d'uso e contratti | `Tasselli.Application` | CQRS e interfacce indipendenti dal provider. L'orchestrazione resta al prodotto |
| Host HTTP | `Tasselli.Kernel.AspNetCore` | Integrazioni esplicite per la sicurezza HTTP e delle sessioni, endpoint, composizione dei moduli e presentazione |
| Integrazione relazionale | `Tasselli.Infrastructure` | Repository, contributi al modello e factory EF, oltre agli adattatori di compatibilità esistenti |

La [mappa dei pacchetti](/tasselli-dotnet/0.41.0/en/package-map) mostra ogni pacchetto e quali altri usa.
Per il primo host, segui [il tutorial dell'API](/tasselli-dotnet/0.41.0/en/first-api). Per
integrare la cache in un'app console, parti [dall'applicazione indipendente](/tasselli-dotnet/0.41.0/en/getting-started).
Aggiungi il provider EF solo al livello di integrazione che lo usa.

## Aggiungi una funzionalità

| Funzionalità | Pacchetti | Percorso di integrazione |
| --- | --- | --- |
| Autenticazione forte e sessioni locali | `Tasselli.Authentication`, `Tasselli.Authentication.AspNetCore`, `Tasselli.Authentication.EntityFrameworkCore` | [Scegli l'autenticazione](/tasselli-dotnet/0.41.0/en/authentication-paths) |
| Accesso con Google, Apple o Microsoft | `Tasselli.Authentication.OpenIdConnect` | [BFF e OIDC](/tasselli-dotnet/0.41.0/en/bff-authentication) |
| Chiamate firmate tra i servizi di un prodotto | `Tasselli.Authentication.AspNetCore` | [Firmare le chiamate tra i tuoi servizi](/tasselli-dotnet/0.41.0/en/signed-calls) |
| Audit trail delle operazioni | `Tasselli.Auditing`, `Tasselli.Auditing.EntityFrameworkCore`, `Tasselli.Auditing.AspNetCore` | [Riferimento](/tasselli-dotnet/0.41.0/en/api.tasselli.auditing) |
| Database per tenant | `Tasselli.Tenancy.EntityFrameworkCore` | [Database dei tenant](/tasselli-dotnet/0.41.0/en/tenant-databases) |
| Catalogo dei tenant con un database ciascuno, e il router che lo usa | `Tasselli.Tenancy.Catalog.EntityFrameworkCore` | [Un database per tenant](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant) |
| Righe di molti tenant in un solo database | `Tasselli.Tenancy.Rows.EntityFrameworkCore` | [Tenere separati i dati di ogni tenant](/tasselli-dotnet/0.41.0/en/tenant-isolation) |
| Recupero dopo un ripristino, health check dei backup e controllo dei file | `Tasselli.Recovery`, `Tasselli.Recovery.EntityFrameworkCore` | [Recuperare dopo un ripristino](/tasselli-dotnet/0.41.0/en/recovery-after-restore) |
| Route dell'inbox, hub e route di disiscrizione con un clic delle notifiche | `Tasselli.Notifications.AspNetCore` | [Notifiche](/tasselli-dotnet/0.41.0/en/notifications#http-routes) |
| Route e hub della presenza sui documenti, con il servizio e gli store in `Tasselli.Infrastructure` | `Tasselli.Presence.AspNetCore` | [Presenza sui documenti](/tasselli-dotnet/0.41.0/en/presence#http-routes) |
| Route di ricerca tra i moduli e di memoria d'uso, con servizi e store in `Tasselli.Infrastructure` | `Tasselli.Search.AspNetCore` | [Ricerca e memoria d'uso](/tasselli-dotnet/0.41.0/en/search#register-search) |
| Webhook in uscita verso i tenant | `Tasselli.Webhooks`, `Tasselli.Webhooks.EntityFrameworkCore`, `Tasselli.Webhooks.AspNetCore` | [Inviare webhook ai tuoi tenant](/tasselli-dotnet/0.41.0/en/outbound-webhooks) |
| Verifica e receipt dei webhook in ingresso | `Tasselli.Webhooks`, `Tasselli.Webhooks.AspNetCore`, `Tasselli.Webhooks.EntityFrameworkCore` | [Ricevere webhook](/tasselli-dotnet/0.41.0/en/inbound-webhooks) |
| Richieste eseguite una volta sola con una `Idempotency-Key` | `Tasselli.Authentication.AspNetCore`, `Tasselli.Infrastructure` | [Eseguire una richiesta una volta sola](/tasselli-dotnet/0.41.0/en/idempotency-key) |
| Workflow disegnati a runtime: definizioni, lo store che muove le entità, e le route di un editor | `Tasselli.Workflows`, `Tasselli.Workflows.EntityFrameworkCore`, `Tasselli.Workflows.AspNetCore` | [Lasciare che gli amministratori disegnino i workflow](/tasselli-dotnet/0.41.0/en/workflows) |
| Rilevamento delle intrusioni | `Tasselli.Detection`, `Tasselli.Detection.EntityFrameworkCore`, `Tasselli.Detection.AspNetCore` | [Decoy e avvisi](/tasselli-dotnet/0.41.0/en/intrusion-detection) |
| CLI dell'esercitazione di sicurezza | `Tasselli.Detection.Drill.Tool` | [Esercitazione](/tasselli-dotnet/0.41.0/en/security-drill) |
| CLI di verifica offline degli export di audit | `Tasselli.Auditing.Tool` | [Verificare un'esportazione](/tasselli-dotnet/0.41.0/en/audit-trail#verify-an-export) |
| Protezione dei segreti persistiti | `Tasselli.Security.DataProtection`, `Tasselli.Security.DataProtection.EntityFrameworkCore` | [Portachiavi e segreti di runtime](/tasselli-dotnet/0.41.0/en/secret-protection) |
| Token opachi con scadenza e cursori protetti | `Tasselli.Security.DataProtection` | [Token opachi](/tasselli-dotnet/0.41.0/en/opaque-tokens) |
| Cache senza EF | `Tasselli.Caching.FusionCache` | [Ambiti e invalidazione](/tasselli-dotnet/0.41.0/en/caching) |
| Log strutturati e OTLP | `Tasselli.Observability` | [Osservabilità](/tasselli-dotnet/0.41.0/en/observability) |
| Misurazioni HTTP ed EF | `Tasselli.Observability.AspNetCore`, `Tasselli.Observability.EntityFrameworkCore` | [Autorizzazione a esporre la diagnostica](/tasselli-dotnet/0.41.0/en/authorization) |
| OpenAPI e Scalar | `Tasselli.OpenApi` | [Prima API](/tasselli-dotnet/0.41.0/en/first-api) |
| Trasporto in tempo reale | `Tasselli.Realtime.SignalR` | [Riferimento](/tasselli-dotnet/0.41.0/en/api.tasselli.realtime.signalr) |
| Calcolo delle occorrenze cron | `Tasselli.Scheduling.Cronos` | [Attività in background](/tasselli-dotnet/0.41.0/en/background-work) |
| Instradamento tramite connessione e invio SMTP o Graph | `Tasselli.Mailing`, `Tasselli.Mailing.MailKit`, `Tasselli.Mailing.MicrosoftGraph` | [Posta in uscita](/tasselli-dotnet/0.41.0/en/mail-setup) |
| Lettura di caselle IMAP | `Tasselli.Mailing`, `Tasselli.Mailing.MailKit` | [Leggere una casella collegata](/tasselli-dotnet/0.41.0/en/reading-mailboxes) |
| Invio tramite API Gmail, da una casella di sistema o da caselle collegate | `Tasselli.Mailing.Google` | [Posta transazionale](/tasselli-dotnet/0.41.0/en/transactional-mail), [Gmail connesso](/tasselli-dotnet/0.41.0/en/connected-mail#gmail-mailboxes) |
| Caselle collegate con il consenso | `Tasselli.Authentication.OpenIdConnect`, `Tasselli.Mailing` e `Tasselli.Infrastructure` per salvarle | [Collegare una casella con il consenso](/tasselli-dotnet/0.41.0/en/connecting-mailboxes) |
| Lettura dei calendari collegati, pubblicazione in uno dedicato | `Tasselli.Calendars`, e `Tasselli.Calendars.Google` o `Tasselli.Calendars.MicrosoftGraph`; `Tasselli.Authentication.OpenIdConnect` per collegarli, `Tasselli.Infrastructure` per salvare i consensi | [Collegare e leggere un calendario](/tasselli-dotnet/0.41.0/en/connecting-calendars), [pubblicare eventi](/tasselli-dotnet/0.41.0/en/connecting-calendars#publish-events-to-a-calendar-of-its-own) |
| Una push a un telefono tramite Apple o Google, o a un browser | `Tasselli.Push` | [Mandare una push a un telefono](/tasselli-dotnet/0.41.0/en/sending-push) |
| Una pagina per provare una push a mano, solo in sviluppo | `Tasselli.Push.AspNetCore` | [Provare una push](/tasselli-dotnet/0.41.0/en/sending-push#try-a-push) |
| Telefoni salvati nel tuo database dietro handle opachi, con limiti di invio | `Tasselli.Push.EntityFrameworkCore` | [Tenere i telefoni dietro un handle](/tasselli-dotnet/0.41.0/en/sending-push#keep-phones-behind-handles) |
| Template revisionati con dati JSON | `Tasselli.Templating.Scriban` | [Composizione delle email](/tasselli-dotnet/0.41.0/en/connected-mail) |
| Validatori e decoratori per gli handler | `Tasselli.Validation` | [Sviluppo](/tasselli-dotnet/0.41.0/en/authoring) |
| Integrazione MCP progressiva nell'applicazione | `Tasselli.Mcp.Contracts`, `Tasselli.Mcp`, `Tasselli.Mcp.AspNetCore` | [Responsabilità dell'integrazione MCP](/tasselli-dotnet/0.41.0/en/mcp) |
| Documentazione per sviluppatori via MCP | Strumento `Tasselli.DeveloperMcp` | [Configurazione MCP](/tasselli-dotnet/0.41.0/en/mcp) |
| Helper per i test, solo per i progetti di test | `Tasselli.Testing` | [Testare il prodotto](/tasselli-dotnet/0.41.0/en/testing) |
| Convenzioni dei sorgenti | `Tasselli.Authoring`, `Tasselli.Authoring.Tool` | [Controlli per chi contribuisce](/tasselli-dotnet/0.41.0/en/authoring) |
| Esportazione della documentazione | `Tasselli.Documentation`, `Tasselli.Documentation.Tool` | [Contratto dei contenuti](/tasselli-dotnet/0.41.0/en/documentation) |

Consulta il [riferimento generato dagli assembly compilati](/tasselli-dotnet/0.41.0/en/api-reference)
per i contratti pubblici esatti.

## Distribuisci la libreria nativa

`Tasselli.Infrastructure` dipende dal pacchetto `libsodium`, usato da
`Argon2idPasswordHasher`. Ogni host che lo referenzia distribuisce un file
nativo, con o senza password. Consulta le
[piattaforme supportate](/tasselli-dotnet/0.41.0/en/passwords#run-the-hasher-on-your-platform).

- **Pubblicazione.** Una pubblicazione per una sola piattaforma aggiunge un
  file: 583 KB su linux-x64, 463 KB su win-x64, 1,7 MB su macOS. Una
  pubblicazione portabile aggiunge i file di tutte le piattaforme, 17,1 MB.
- **File singolo.** La libreria resta accanto all'eseguibile. Distribuisci
  entrambi, oppure imposta `IncludeNativeLibrariesForSelfExtract`, che la mette
  dentro l'eseguibile e la estrae su disco all'avvio.
- **Trimming.** L'hasher funziona in un file singolo con trimming, provato solo
  su osx-arm64. Per il resto dell'host valgono ancora i
  [limiti del trimming](/tasselli-dotnet/0.41.0/en/production#not-supported).
- **Licenza.** libsodium ha la licenza ISC, che chiede di riportare la nota di
  copyright e di permesso in ogni copia. I pacchetti Tasselli non contengono il
  file, ma la tua applicazione sì: includi il file `LICENSE` del pacchetto
  `libsodium` nelle tue note di licenza. Visual Studio può chiederti di
  accettare la licenza.
- **Correzioni di sicurezza.** La versione che Tasselli dichiara è un minimo.
  Per avere una libsodium corretta senza aspettare una release di Tasselli,
  referenzia una versione successiva del pacchetto. L'hasher controlla la
  libreria che carica. Segui tu le release di libsodium: il 2026-12-21 il
  database OSV non aveva avvisi per questo pacchetto, anche se per la libreria
  esiste CVE-2025-69277, quindi un controllo basato su un database di questo
  tipo può non vedere una falla.
- **NSec.** L'host riceve una sola versione di libsodium. NSec 25.4 ammette solo
  1.0.20.x, quindi il restore segnala NU1608, un errore dove gli avvisi sono
  errori. Passa a NSec 26.4 o successivo.

## Responsabilità del prodotto

La directory dei clienti, il modello Company/Party, la contabilità, le licenze,
il provisioning dei tenant e le ricorrenze di business restano a carico del
prodotto. Il prodotto integra tramite interfacce esplicite la registrazione
degli utenti, il collegamento degli account, gli elenchi di caselle e calendari e chi può
usarle, l'orchestrazione dell'outbox e i permessi effettivi dei tenant.

Il reader delle caselle non comprende un job di polling, un webhook né un
archivio dei messaggi. Il calcolo delle occorrenze cron richiede una
pianificazione durevole separata. L'applicazione deve applicare i controlli
sulle azioni distruttive anche quando usa i DTO generici di conferma. Aggiungere
un pacchetto lascia queste responsabilità all'integrazione.

## Aggiorna in modo controllato

Leggi il changelog, aggiorna le versioni centralizzate e i lockfile, poi esegui la
build dell'applicazione, i test con provider e database reali e le verifiche di
accettazione a runtime. Conserva le migrazioni applicate e verifica se cambiano i
byte dell'app o le ricevute dopo l'aggiornamento di una dipendenza. La
[risoluzione dei problemi](/tasselli-dotnet/0.41.0/en/troubleshooting#upgrading-a-consumer)
descrive la sequenza di verifica. Il riferimento API e le guide fanno riferimento
alla release selezionata.
