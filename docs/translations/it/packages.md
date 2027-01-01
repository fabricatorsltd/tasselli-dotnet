# Scegli i pacchetti in base alle responsabilità

Limita le dipendenze di ogni livello a quelle necessarie. Indica esplicitamente la release e allinea le versioni dei pacchetti.
L'host resta responsabile di configurare middleware, credenziali, dati, job e
policy di accesso dopo l'installazione di ogni adattatore.

Le release stabili sono disponibili su nuget.org. Per le prerelease usa il
feed GitHub Packages di fabricators. Vedi [le origini dei pacchetti](doc:getting-started#configure-package-sources).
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

La [mappa dei pacchetti](doc:package-map) mostra ogni pacchetto e quali altri usa.
Per il primo host, segui [il tutorial dell'API](doc:first-api). Per
integrare la cache in un'app console, parti [dall'applicazione indipendente](doc:getting-started).
Aggiungi il provider EF solo al livello di integrazione che lo usa.

## Aggiungi una funzionalità

| Funzionalità | Pacchetti | Percorso di integrazione |
| --- | --- | --- |
| Autenticazione forte e sessioni locali | `Tasselli.Authentication`, `Tasselli.Authentication.AspNetCore`, `Tasselli.Authentication.EntityFrameworkCore` | [Scegli l'autenticazione](doc:authentication-paths) |
| Accesso con Google, Apple o Microsoft | `Tasselli.Authentication.OpenIdConnect` | [BFF e OIDC](doc:bff-authentication) |
| Chiamate firmate tra i servizi di un prodotto | `Tasselli.Authentication.AspNetCore` | [Firmare le chiamate tra i tuoi servizi](doc:signed-calls) |
| Audit trail delle operazioni | `Tasselli.Auditing`, `Tasselli.Auditing.EntityFrameworkCore`, `Tasselli.Auditing.AspNetCore` | [Riferimento](doc:api.tasselli.auditing) |
| Database per tenant | `Tasselli.Tenancy.EntityFrameworkCore` | [Database dei tenant](doc:tenant-databases) |
| Catalogo dei tenant con un database ciascuno, e il router che lo usa | `Tasselli.Tenancy.Catalog.EntityFrameworkCore` | [Un database per tenant](doc:tenant-databases#a-database-per-tenant) |
| Righe di molti tenant in un solo database | `Tasselli.Tenancy.Rows.EntityFrameworkCore` | [Tenere separati i dati di ogni tenant](doc:tenant-isolation) |
| Recupero dopo un ripristino, health check dei backup e controllo dei file | `Tasselli.Recovery`, `Tasselli.Recovery.EntityFrameworkCore` | [Recuperare dopo un ripristino](doc:recovery-after-restore) |
| Route dell'inbox, hub e route di disiscrizione con un clic delle notifiche | `Tasselli.Notifications.AspNetCore` | [Notifiche](doc:notifications#http-routes) |
| Route e hub della presenza sui documenti, con il servizio e gli store in `Tasselli.Infrastructure` | `Tasselli.Presence.AspNetCore` | [Presenza sui documenti](doc:presence#http-routes) |
| Route di ricerca tra i moduli e di memoria d'uso, con servizi e store in `Tasselli.Infrastructure` | `Tasselli.Search.AspNetCore` | [Ricerca e memoria d'uso](doc:search#register-search) |
| Webhook in uscita verso i tenant | `Tasselli.Webhooks`, `Tasselli.Webhooks.EntityFrameworkCore`, `Tasselli.Webhooks.AspNetCore` | [Inviare webhook ai tuoi tenant](doc:outbound-webhooks) |
| Verifica e receipt dei webhook in ingresso | `Tasselli.Webhooks`, `Tasselli.Webhooks.AspNetCore`, `Tasselli.Webhooks.EntityFrameworkCore` | [Ricevere webhook](doc:inbound-webhooks) |
| Richieste eseguite una volta sola con una `Idempotency-Key` | `Tasselli.Authentication.AspNetCore`, `Tasselli.Infrastructure` | [Eseguire una richiesta una volta sola](doc:idempotency-key) |
| Workflow disegnati a runtime: definizioni, lo store che muove le entità, e le route di un editor | `Tasselli.Workflows`, `Tasselli.Workflows.EntityFrameworkCore`, `Tasselli.Workflows.AspNetCore` | [Lasciare che gli amministratori disegnino i workflow](doc:workflows) |
| Rilevamento delle intrusioni | `Tasselli.Detection`, `Tasselli.Detection.EntityFrameworkCore`, `Tasselli.Detection.AspNetCore` | [Decoy e avvisi](doc:intrusion-detection) |
| CLI dell'esercitazione di sicurezza | `Tasselli.Detection.Drill.Tool` | [Esercitazione](doc:security-drill) |
| CLI di verifica offline degli export di audit | `Tasselli.Auditing.Tool` | [Verificare un'esportazione](doc:audit-trail#verify-an-export) |
| Protezione dei segreti persistiti | `Tasselli.Security.DataProtection`, `Tasselli.Security.DataProtection.EntityFrameworkCore` | [Portachiavi e segreti di runtime](doc:secret-protection) |
| Token opachi con scadenza e cursori protetti | `Tasselli.Security.DataProtection` | [Token opachi](doc:opaque-tokens) |
| Cache senza EF | `Tasselli.Caching.FusionCache` | [Ambiti e invalidazione](doc:caching) |
| Log strutturati e OTLP | `Tasselli.Observability` | [Osservabilità](doc:observability) |
| Misurazioni HTTP ed EF | `Tasselli.Observability.AspNetCore`, `Tasselli.Observability.EntityFrameworkCore` | [Autorizzazione a esporre la diagnostica](doc:authorization) |
| OpenAPI e Scalar | `Tasselli.OpenApi` | [Prima API](doc:first-api) |
| Trasporto in tempo reale | `Tasselli.Realtime.SignalR` | [Riferimento](doc:api.tasselli.realtime.signalr) |
| Calcolo delle occorrenze cron | `Tasselli.Scheduling.Cronos` | [Attività in background](doc:background-work) |
| Instradamento tramite connessione e invio SMTP o Graph | `Tasselli.Mailing`, `Tasselli.Mailing.MailKit`, `Tasselli.Mailing.MicrosoftGraph` | [Posta in uscita](doc:mail-setup) |
| Lettura di caselle IMAP | `Tasselli.Mailing`, `Tasselli.Mailing.MailKit` | [Leggere una casella collegata](doc:reading-mailboxes) |
| Invio tramite API Gmail, da una casella di sistema o da caselle collegate | `Tasselli.Mailing.Google` | [Posta transazionale](doc:transactional-mail), [Gmail connesso](doc:connected-mail#gmail-mailboxes) |
| Caselle collegate con il consenso | `Tasselli.Authentication.OpenIdConnect`, `Tasselli.Mailing` e `Tasselli.Infrastructure` per salvarle | [Collegare una casella con il consenso](doc:connecting-mailboxes) |
| Lettura dei calendari collegati, pubblicazione in uno dedicato | `Tasselli.Calendars`, e `Tasselli.Calendars.Google` o `Tasselli.Calendars.MicrosoftGraph`; `Tasselli.Authentication.OpenIdConnect` per collegarli, `Tasselli.Infrastructure` per salvare i consensi | [Collegare e leggere un calendario](doc:connecting-calendars), [pubblicare eventi](doc:connecting-calendars#publish-events-to-a-calendar-of-its-own) |
| Una push a un telefono tramite Apple o Google, o a un browser | `Tasselli.Push` | [Mandare una push a un telefono](doc:sending-push) |
| Una pagina per provare una push a mano, solo in sviluppo | `Tasselli.Push.AspNetCore` | [Provare una push](doc:sending-push#try-a-push) |
| Telefoni salvati nel tuo database dietro handle opachi, con limiti di invio | `Tasselli.Push.EntityFrameworkCore` | [Tenere i telefoni dietro un handle](doc:sending-push#keep-phones-behind-handles) |
| Template revisionati con dati JSON | `Tasselli.Templating.Scriban` | [Composizione delle email](doc:connected-mail) |
| Validatori e decoratori per gli handler | `Tasselli.Validation` | [Sviluppo](doc:authoring) |
| Integrazione MCP progressiva nell'applicazione | `Tasselli.Mcp.Contracts`, `Tasselli.Mcp`, `Tasselli.Mcp.AspNetCore` | [Responsabilità dell'integrazione MCP](doc:mcp) |
| Documentazione per sviluppatori via MCP | Strumento `Tasselli.DeveloperMcp` | [Configurazione MCP](doc:mcp) |
| Helper per i test, solo per i progetti di test | `Tasselli.Testing` | [Testare il prodotto](doc:testing) |
| Convenzioni dei sorgenti | `Tasselli.Authoring`, `Tasselli.Authoring.Tool` | [Controlli per chi contribuisce](doc:authoring) |
| Esportazione della documentazione | `Tasselli.Documentation`, `Tasselli.Documentation.Tool` | [Contratto dei contenuti](doc:documentation) |

Consulta il [riferimento generato dagli assembly compilati](doc:api-reference)
per i contratti pubblici esatti.

## Distribuisci la libreria nativa

`Tasselli.Infrastructure` dipende dal pacchetto `libsodium`, usato da
`Argon2idPasswordHasher`. Ogni host che lo referenzia distribuisce un file
nativo, con o senza password. Consulta le
[piattaforme supportate](doc:passwords#run-the-hasher-on-your-platform).

- **Pubblicazione.** Una pubblicazione per una sola piattaforma aggiunge un
  file: 583 KB su linux-x64, 463 KB su win-x64, 1,7 MB su macOS. Una
  pubblicazione portabile aggiunge i file di tutte le piattaforme, 17,1 MB.
- **File singolo.** La libreria resta accanto all'eseguibile. Distribuisci
  entrambi, oppure imposta `IncludeNativeLibrariesForSelfExtract`, che la mette
  dentro l'eseguibile e la estrae su disco all'avvio.
- **Trimming.** L'hasher funziona in un file singolo con trimming, provato solo
  su osx-arm64. Per il resto dell'host valgono ancora i
  [limiti del trimming](doc:production#not-supported).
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
[risoluzione dei problemi](doc:troubleshooting#upgrading-a-consumer)
descrive la sequenza di verifica. Il riferimento API e le guide fanno riferimento
alla release selezionata.
