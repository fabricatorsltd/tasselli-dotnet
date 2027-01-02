# Mappa dei pacchetti

I pacchetti .NET di Tasselli: che cosa fa ognuno, che cosa lo protegge e quali altri usa.
Per scegliere i pacchetti che ti servono, parti da
[Scegli i pacchetti in base alle responsabilità](/tasselli-dotnet/0.41.0/en/packages).

## Il percorso di una richiesta

1. **Browser.** Con le impostazioni predefinite non riceve mai i token del backend.
2. **BFF.** I [pacchetti SvelteKit](https://docs.fabricators.dev/it/tasselli-sveltekit/)
   inoltrano solo le rotte che elenchi e riscrivono le intestazioni da zero.
3. **Host .NET.** Con `UseBffClientIp` un segreto condiviso garantisce l'indirizzo del
   client che il BFF inoltra. Non chiude l'host ad altri chiamanti. I controlli generali, come
   [la protezione delle richieste](/tasselli-dotnet/0.41.0/en/request-security), li accendi tu.
4. **Pacchetti web.** Controllano sessione, permesso e tenant sulle rotte che li
   richiedono.
5. **Database e chiamate in uscita.** Con i pacchetti dei tenant i dati restano separati
   per tenant. Webhook e IMAP passano da un filtro sugli indirizzi privati. Per SMTP lo
   imposti tu.

## I pacchetti

I nomi omettono il prefisso `Tasselli.`. I pacchetti Web montano rotte, quelli di Logica
contengono regole e contratti, quelli Database conservano dati. Un limite di richieste
indicato su una rotta funziona solo con `app.UseRateLimiter()` nell'host.

:::map

### Accesso

| Pacchetto | Livello | Che cosa fa | Che cosa lo protegge | Usa |
| --- | --- | --- | --- | --- |
| `Authentication.AspNetCore` | Web | Accesso, sessioni, reset della password, chiavi API e conferma delle azioni. | Le rotte anonime di accesso controllano i dati che legano la richiesta al suo client, quella dei token le credenziali del client. I dati pubblici, come le chiavi e le regole delle password, sono aperti. L'accesso non parte senza il suo limitatore dei tentativi. | `Authentication`, `Kernel.AspNetCore` |
| `Authentication.OpenIdConnect` | Web | Ritorno dai provider di accesso, e caselle e calendari collegati con il consenso. | I provider aggiunti dai tuoi clienti passano dal filtro sugli indirizzi privati, a meno che tu non apra le reti private. Quelli che configuri tu no: li scegli tu. | `Application` |
| `Authentication` | Logica | Regole di accesso, password e secondi fattori. | Nessuna rotta propria. | `Application` |
| `Authentication.EntityFrameworkCore` | Database | Sessioni, fattori, credenziali e regole di accesso nel database. | Nessuna rotta propria. | `Auditing`, `Authentication` |

### Rilevamento

| Pacchetto | Livello | Che cosa fa | Che cosa lo protegge | Usa |
| --- | --- | --- | --- | --- |
| `Detection.AspNetCore` | Web | Rotte esca e rotta dell'esercitazione di sicurezza. | La rotta dell'esercitazione richiede un token firmato e si monta solo negli ambienti di prova: altrove l'avvio fallisce. | `Detection`, `Kernel.AspNetCore` |
| `Detection` | Logica | Segnali di attacco ed esche. | Facoltativo: senza, gli altri pacchetti funzionano e non mandano segnali. | `Application`, `Authentication` |
| `Detection.EntityFrameworkCore` | Database | Conserva i segnali e spedisce gli avvisi. | Nessuna rotta propria. | `Authentication.EntityFrameworkCore`, `Detection` |

### Audit

| Pacchetto | Livello | Che cosa fa | Che cosa lo protegge | Usa |
| --- | --- | --- | --- | --- |
| `Auditing.AspNetCore` | Web | Lettura, verifica ed esportazione del registro di audit. | Ogni rotta richiede un permesso. Esportare, avviare una verifica e mostrare i valori protetti richiedono anche la conferma dell'identità. Le rotte non si montano finché non imposti entrambi. | `Auditing`, `Kernel.AspNetCore` |
| `Auditing` | Logica | Formato e firma del registro. | I valori protetti hanno una cifratura propria. | `Application` |
| `Auditing.EntityFrameworkCore` | Database | Scrive il registro insieme ai dati. | Webhook, workflow, catalogo dei tenant e ripristino ci scrivono quando lo registri. | `Auditing`, `Tenancy.EntityFrameworkCore` |

### Tenant

| Pacchetto | Livello | Che cosa fa | Che cosa lo protegge | Usa |
| --- | --- | --- | --- | --- |
| `Tenancy.EntityFrameworkCore` | Database | Sceglie il database giusto per ogni tenant. | Ci passano i pacchetti che conservano dati per tenant. | `Application` |
| `Tenancy.Catalog.EntityFrameworkCore` | Database | Elenco dei tenant e delle loro connessioni. | Le connessioni sono cifrate, ognuna legata al proprio tenant. | `Application`, `Auditing.EntityFrameworkCore`, `Tenancy.EntityFrameworkCore` |
| `Tenancy.Rows.EntityFrameworkCore` | Database | Separa i tenant per riga in un solo database. | `SaveChanges` rifiuta una riga di un altro tenant. La guida elenca [che cosa resta aperto](/tasselli-dotnet/0.41.0/en/tenant-isolation#what-stays-open). | `Application` |

### Ripristino

| Pacchetto | Livello | Che cosa fa | Che cosa lo protegge | Usa |
| --- | --- | --- | --- | --- |
| `Recovery` | Logica | Passi dopo il ripristino di un backup. | Nessuna rotta di rete. | `Application` |
| `Recovery.EntityFrameworkCore` | Database | Esegue i passi nel database. | Nessuna rotta di rete. | `Application`, `Auditing.EntityFrameworkCore`, `Recovery`, `Tenancy.EntityFrameworkCore` |

### Notifiche, presenza, ricerca

| Pacchetto | Livello | Che cosa fa | Che cosa lo protegge | Usa |
| --- | --- | --- | --- | --- |
| `Notifications.AspNetCore` | Web | Rotte e hub delle notifiche, e link per disiscriversi. | Indichi policy e limite di richieste per le rotte, solo la policy per l'hub. Il link per disiscriversi è anonimo e firmato. | `Application`, `Kernel.AspNetCore`, `Realtime.SignalR` |
| `Presence.AspNetCore` | Web | Chi è su un documento, in tempo reale. | Indichi policy e limite di richieste per le rotte, solo la policy per l'hub. Accetta solo sessioni Tasselli. | `Application`, `Kernel.AspNetCore`, `Realtime.SignalR` |
| `Search.AspNetCore` | Web | Ricerca e memoria d'uso. | Indichi policy e limite di richieste quando monti le rotte. Accetta solo sessioni Tasselli complete. | `Application`, `Kernel.AspNetCore` |
| `Realtime.SignalR` | Web | Connessioni in tempo reale. | La policy è obbligatoria. Le connessioni di una sessione Tasselli si chiudono quando la sessione finisce. | `Application` |
| `Infrastructure` | Database | Coda della posta, notifiche, presenza, ricerca, chiavi API, richieste ripetute e consensi di caselle e calendari nel database. | Nessuna rotta propria. | `Application`, `Caching.FusionCache`, `Kernel`, `Tenancy.EntityFrameworkCore` |

### Workflow

| Pacchetto | Livello | Che cosa fa | Che cosa lo protegge | Usa |
| --- | --- | --- | --- | --- |
| `Workflows.AspNetCore` | Web | Rotte dell'editor dei workflow. | Indichi policy e limite di richieste quando monti le rotte, e il tuo codice decide chi può disegnare. | `Kernel.AspNetCore`, `Workflows` |
| `Workflows` | Logica | Definizioni, regole e condizioni. | Nessuna rotta propria. | `Application` |
| `Workflows.EntityFrameworkCore` | Database | Esegue i passaggi e i loro effetti. | Un workflow disegnato può mandare notifiche, mail e webhook solo nel proprio tenant e solo dei tipi che dichiari tu. | `Auditing.EntityFrameworkCore`, `Infrastructure`, `Tenancy.EntityFrameworkCore`, `Webhooks.EntityFrameworkCore`, `Workflows` |

### Webhook

| Pacchetto | Livello | Che cosa fa | Che cosa lo protegge | Usa |
| --- | --- | --- | --- | --- |
| `Webhooks.AspNetCore` | Web | Gestione e ricezione dei webhook. | Indichi policy e limite di richieste quando monti le rotte. In ricezione serve una firma valida. | `Kernel.AspNetCore`, `Webhooks` |
| `Webhooks` | Logica | Firma e spedizione. | Ogni spedizione passa dal filtro sugli indirizzi privati, a meno che tu non apra le reti private. | `Application` |
| `Webhooks.EntityFrameworkCore` | Database | Coda e segreti dei webhook. | Ogni segreto è cifrato e legato alla sua iscrizione. | `Auditing.EntityFrameworkCore`, `Tenancy.EntityFrameworkCore`, `Webhooks` |

### Posta

| Pacchetto | Livello | Che cosa fa | Che cosa lo protegge | Usa |
| --- | --- | --- | --- | --- |
| `Mailing` | Logica | Contratti per inviare e leggere la posta. | Nessuna rotta propria. | `Application` |
| `Mailing.MailKit` | Logica | Invia con SMTP e legge con IMAP. | IMAP raggiunge solo indirizzi pubblici, a meno che tu non cambi la regola. Per i server SMTP scelti dai tuoi clienti [la regola la imposti tu](/tasselli-dotnet/0.41.0/en/connected-mail#smtp-servers-that-customers-name). | `Application`, `Mailing` |
| `Mailing.Google` | Logica | Invia con Gmail. | Chiama solo gli indirizzi ufficiali di Google, o uno locale nei test. | `Mailing` |
| `Mailing.MicrosoftGraph` | Logica | Invia e legge con Microsoft 365. | Chiama solo gli indirizzi ufficiali di Microsoft, o uno locale nei test. | `Mailing` |

### Calendari

| Pacchetto | Livello | Che cosa fa | Che cosa lo protegge | Usa |
| --- | --- | --- | --- | --- |
| `Calendars` | Logica | Controlla chi può leggere o pubblicare, poi lo fa. | Nessuna rotta propria. Un calendario che non hai permesso non viene letto, e scrive solo nel calendario che ha creato. | `Application` |
| `Calendars.Google` | Logica | Legge Google Calendar, e scrive in un calendario dedicato. | Chiama solo l'indirizzo ufficiale di Google. | `Calendars` |
| `Calendars.MicrosoftGraph` | Logica | Legge i calendari di Microsoft 365, e scrive in uno dedicato. | Chiama solo l'indirizzo ufficiale di Microsoft. | `Calendars` |

### Push

| Pacchetto | Livello | Che cosa fa | Che cosa lo protegge | Usa |
| --- | --- | --- | --- | --- |
| `Push.AspNetCore` | Web | Una pagina per provare una push a mano. | Fuori da Development non aggiunge nulla, e risponde solo a un browser sullo stesso computer. | `Push`, `Push.EntityFrameworkCore` |
| `Push.EntityFrameworkCore` | Database | Tiene i telefoni dietro handle opachi, con limiti di invio. | I destinatari sono sigillati sul loro telefono; di un handle si salva solo l'hash. | `Application`, `Push` |
| `Push` | Logica | Manda una push a un telefono tramite Apple o Google, o a un browser. | Nessuna rotta propria. Destinatari e chiavi restano fuori da log e tracce. Per un browser chiama solo indirizzi pubblici. | `Kernel` |

### Agenti (MCP)

| Pacchetto | Livello | Che cosa fa | Che cosa lo protegge | Usa |
| --- | --- | --- | --- | --- |
| `Mcp.AspNetCore` | Web | Ingresso per gli agenti. | La policy è obbligatoria e ogni chiamata si autentica di nuovo. Il limite di richieste lo aggiungi tu, come mostra la guida. | `Mcp` |
| `Mcp` | Logica | Catalogo degli strumenti. | Nessuna rotta propria. | `Mcp.Contracts` |
| `Mcp.Contracts` | Logica | Contratti per scrivere uno strumento. | Nessuna rotta propria. | - |

### Diagnostica e documenti

| Pacchetto | Livello | Che cosa fa | Che cosa lo protegge | Usa |
| --- | --- | --- | --- | --- |
| `Observability.AspNetCore` | Web | Tracce delle richieste. | Lascia fuori indirizzi completi e parametri: i codici nei link non finiscono nelle tracce. | `Kernel.AspNetCore`, `Observability` |
| `OpenApi` | Web | Documento OpenAPI e la sua pagina. | Fuori dallo sviluppo non pubblica nulla, se non lo chiedi. | - |
| `Observability` | Logica | Log e metriche. | Lascia fuori percorso e parametri delle chiamate in uscita. `RedactOutboundHttpDestinations` nasconde anche il server. | - |
| `Documentation` | Logica | Compilatore delle guide. | Nessuna rotta propria. | - |
| `Observability.EntityFrameworkCore` | Database | Tempi del database. | Nessuna rotta propria. | `Observability` |

### Segreti

| Pacchetto | Livello | Che cosa fa | Che cosa lo protegge | Usa |
| --- | --- | --- | --- | --- |
| `Security.DataProtection` | Logica | Cifratura dei segreti. | Ogni uso ha uno scopo proprio: un segreto copiato altrove non si apre. | `Application` |
| `Security.DataProtection.EntityFrameworkCore` | Database | Conserva le chiavi. | Nessuna rotta propria. | `Security.DataProtection` |

### Fondamenta

| Pacchetto | Livello | Che cosa fa | Che cosa lo protegge | Usa |
| --- | --- | --- | --- | --- |
| `Kernel.AspNetCore` | Web | Indirizzo del client, permessi, chiavi API ed errori. | Quando nessuno decide su un permesso, la risposta è no. | `Kernel` |
| `Application` | Logica | Contratti comuni agli altri pacchetti. | Solo contratti. | `Kernel` |
| `Kernel` | Logica | Tipi di base e client HTTP protetto. | Contiene il filtro sugli indirizzi privati usato da webhook, IMAP e provider dei tuoi clienti. | - |

### Aiuti

| Pacchetto | Livello | Che cosa fa | Che cosa lo protegge | Usa |
| --- | --- | --- | --- | --- |
| `Caching.FusionCache` | Logica | Cache. | Nessuna rotta propria. | `Application` |
| `Templating.Scriban` | Logica | Modelli dei testi. | Nessuna rotta propria. | `Application` |
| `Scheduling.Cronos` | Logica | Orari cron. | Nessuna rotta propria. | `Application` |
| `Validation` | Logica | Controllo dei dati in ingresso. | Nessuna rotta propria. | `Application` |

:::

La mappa lascia fuori ciò che non finisce in un prodotto: gli strumenti a riga di comando,
`Tasselli.Testing`, `Tasselli.Authoring` e i suoi analyzer.
