# Eseguire Tasselli in produzione

Una libreria non può scegliere le impostazioni del runtime: appartengono alla
tua applicazione. Questa pagina elenca quelle che contano per un host basato su
Tasselli, che cosa non è supportato e come dimensionare il lato database.

## Impostazioni del runtime

| Impostazione | Consiglio |
| --- | --- |
| Compilazione a livelli e PGO dinamico | Lascia i valori predefiniti, cioè attivi. Con il PGO spento, i cicli che abbiamo misurato erano fino a 2,2 volte più lenti. |
| `PublishReadyToRun` | Impostalo nell'applicazione quando conta l'avvio a freddo, per esempio se le istanze scalano da zero. Compila anche gli assembly di Tasselli. Rende l'output più grande e non rende più veloce un server già caldo. |
| Server GC | I progetti web lo usano per impostazione predefinita. Il workstation GC usa meno memoria su un'istanza piccola. |
| DATAS | Attivo per impostazione predefinita con il server GC da .NET 9: l'heap cresce e si riduce con il carico. Tienilo, e spegnilo solo dopo aver misurato il tuo carico. |

Misura con i limiti di memoria e CPU del deployment reale, perché il garbage
collector si dimensiona in base a quelli.

## Memoria del container

In un container con un limite di memoria, l'heap gestito può usarne il 75% per
impostazione predefinita. Lascia il resto agli stack dei thread, alle librerie
native e a TLS.

L'hashing delle password è l'operazione di Tasselli che usa più memoria. Una
verifica Argon2id occupa 19 MiB, e un
[hash importato](/tasselli-dotnet/0.41.0/en/passwords#import-existing-hashes) può chiederne fino a
quattro volte tanto. Questa memoria è nativa: il limite dell'heap .NET non la
conta, quindi deve entrare in ciò che l'heap lascia libero.
`MaximumConcurrentVerifications` limita quante verifiche girano insieme in un
processo, quindi prevedi:

```text
MaximumConcurrentVerifications x 19 MiB        (x 4 with imported hashes)
```

Quando non imposti l'opzione, Tasselli ne ammette quante ne entrano in un ottavo
della memoria che .NET riporta, cioè il limite dell'heap, o la memoria fisica
quando non c'è un limite:

```text
slot    = 19 MiB, or the memory of DummyHash when that is larger
default = reported memory / 8 / slot, rounded down
          at least 1, at most the processor count and 64
```

Questi valori predefiniti sono calcolati, non misurati, per un container con il
limite dell'heap predefinito e abbastanza processori:

| Container | Memoria riportata | Predefinito | Memoria nativa |
| --- | --- | --- | --- |
| 256 MiB | 192 MiB | 1 | 19 MiB |
| 512 MiB | 384 MiB | 2 | 38 MiB |
| 1 GiB | 768 MiB | 5 | 95 MiB |
| 4 GiB | 3 GiB | 20 | 380 MiB |

Il valore predefinito è una stima. Imposta tu l'opzione, o dai più memoria al
container, in questi casi:

- Gli hash importati costano la propria memoria, fino a 76 MiB ciascuno. Il
  valore predefinito la conta solo quando
  [`DummyHash`](/tasselli-dotnet/0.41.0/en/passwords#verify-a-login) ha i loro parametri.
- Altri processi nel container lasciano meno spazio.
- Il tuo `IPasswordHasher` richiede più di 19 MiB.
- Il codice che chiama direttamente l'hasher non passa dal gate.
- Hai alzato il limite dell'heap. Il valore predefinito sale con esso, e oltre
  circa l'89% del container la sua quota supera ciò che resta.

Su Linux un container che supera il proprio limite di memoria di solito viene
terminato, senza un'eccezione .NET.

Un valore che imposti viene mantenuto, anche quando non entra. Con
`AddTasselliPasswords` l'host allora si avvia e registra un solo avviso nella
categoria `Tasselli.Authentication.Passwords`:

- `PasswordCredentialOptions.MaximumConcurrentVerifications is ...`: il valore è
  più alto di quello che entra. Impostalo al numero indicato nel messaggio o
  meno, o dai più memoria al container.
- `One password check takes ... MiB of native memory, which does not fit ...`:
  non entra nemmeno una verifica, cosa che può succedere anche con il valore
  predefinito. Dai più memoria al container.

Quando leggi le opzioni dalla configurazione con il binder, un valore uguale al
predefinito di quel momento vale come non impostato, e segue ancora un
`DummyHash` che imposti dopo. Per fissare il numero, assegnalo nel codice dopo
il binding.

Quando il numero è piccolo, più chiamanti aspettano al
[gate di verifica](/tasselli-dotnet/0.41.0/en/passwords#storage-and-hashing), e chi aspetta 5 secondi
riceve un 429. Anche un login sconosciuto costa una verifica completa, quindi un
gate piccolo è più facile da tenere pieno di proposito. Il limite per rete
rallenta questo abuso solo quando l'host passa la
[rete del client](/tasselli-dotnet/0.41.0/en/passwords#limits-and-the-client-ip), come fa la route di
login di Tasselli.

## Non supportato

**Globalizzazione invariante.** Non impostare `InvariantGlobalization` né
`DOTNET_SYSTEM_GLOBALIZATION_INVARIANT`. Tasselli normalizza il testo Unicode, e
senza i dati ICU il runtime può lasciare invariato il testo non ASCII senza dare
errore, come abbiamo visto su macOS. La ricerca mantiene allora gli accenti,
quindi `ete` non trova più `été`, e due grafie dello stesso carattere producono
digest diversi della frase di un'azione. Alcune immagini di container attivano
questa modalità: lo fanno le immagini .NET Alpine e chiseled. Usa un'immagine che
include ICU, come le varianti chiseled `-extra`, oppure installa ICU e imposta la
variabile a `false`.

**Native AOT e trimming.** Un host che usa EF Core o il login interattivo non è
supportato con `PublishAot` o `PublishTrimmed`. EF Core e altre dipendenze hanno
bisogno di codice che queste modalità rimuovono.

**Opzioni JSON HTTP senza un resolver dei tipi.** Non impostare
`TypeInfoResolver = null` in `ConfigureHttpJsonOptions`: l'host non si avvia.
Lascia il valore predefinito, oppure imposta un `DefaultJsonTypeInfoResolver` o
un `JsonSerializerContext` generato dai sorgenti.

## Connessioni al database

Ogni istanza ha il proprio pool di connessioni, e ogni stringa di connessione
diversa ha un pool a sé. Npgsql e SqlClient si fermano entrambi a 100 connessioni
per pool per impostazione predefinita, mentre PostgreSQL ne accetta 100 in
totale. Mantieni:

```text
instances x pools per instance x pool limit  <  server connection limit
```

- Conta le istanze in più che girano durante un aggiornamento progressivo.
- Conta un pool per ogni utente del database, come il sealer dell'audit, e uno
  per ogni [database di tenant](/tasselli-dotnet/0.41.0/en/tenant-databases).
- Lascia spazio a migrazioni, backup e amministrazione.
- Imposta il limite nella stringa di connessione: `Maximum Pool Size` su Npgsql,
  `Max Pool Size` su SqlClient. Un pool più piccolo, che fa aspettare un poco una
  richiesta, è meglio di un server che rifiuta le connessioni.

Un host può controllarlo all'avvio. Il controllo è spento finché non lo registri:

```csharp
using Tasselli.Infrastructure.Persistence;

builder.Services.AddTasselliConnectionLimitCheck<AppDbContext>(options =>
{
    options.Instances = 3;
    options.ReservedConnections = 10;
});
```

Somma i pool dei contesti registrati, li moltiplica per `Instances`, aggiunge
`ReservedConnections` e scrive un avviso nel log quando il server ne accetta di
meno. Gira in background, una volta sola se non imposti `Interval`. Un problema
del database non ferma mai l'host: il controllo scrive un altro avviso se non
riesce a leggere il limite.

- Chiamalo una volta per ogni contesto. Il contesto ha bisogno di una
  `IDbContextFactory` registrata; passa `contextFactory` per uno che si connette
  con un altro utente, come il sealer dell'audit.
- PostgreSQL fornisce il proprio limite, senza le connessioni che riserva ai
  superuser e ai ruoli privilegiati. Imposta `ServerConnectionLimit` per SQL
  Server, e per un server PostgreSQL dietro un pooler come PgBouncer. Impostalo
  anche quando il controllo scrive nel log che non riesce a leggere il limite, come
  accade con un contesto che possiede la propria connessione, o la riceve con
  `SetDbConnection`, per esempio da un proprio data source. Il valore vale allora
  per ogni server usato dall'host.
- I contesti con la stessa stringa di connessione contano come un solo pool,
  anche quando ognuno ha il proprio `NpgsqlDataSource`.
- Un server è riconosciuto dal nome e dalla porta nella stringa di connessione, e
  un elenco di host dal solo testo di `Host`, senza distinguere maiuscole e
  minuscole. Due nomi dello stesso server, o due elenchi che si sovrappongono,
  contano come server diversi, e la somma di ognuno è allora troppo bassa. Due
  elenchi che differiscono solo per `Port` contano come un server solo, e la sua
  somma è troppo alta.
- Non vede le connessioni aperte fuori dai contesti registrati o un limite
  impostato su un singolo database o ruolo. Vede i
  [database di tenant](/tasselli-dotnet/0.41.0/en/production#tenant-databases) solo quando li aggiungi.

Dai a ogni processo un ruolo del database con i soli diritti che gli servono:
[chi può scrivere nel database](/tasselli-dotnet/0.41.0/en/secret-protection#who-may-write-to-the-database)
dice perché, e quale diritto tenere separato.

### Database di tenant

Un host con [un database per tenant](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant)
aggiunge i database del suo `ITenantDatabaseRouter` allo stesso controllo, con o
senza contesti registrati:

```csharp
builder.Services.AddTasselliTenantConnectionLimitCheck(options =>
{
    options.Instances = 3;
    options.Interval = TimeSpan.FromHours(1);
});
```

Ogni database è confrontato con il limite del proprio server, insieme ai contesti
registrati su quel server. Il controllo elenca i database con `AllAsync` e apre un
contesto su ognuno con `OpenAsync`, per leggere la dimensione del pool dalla
stringa di connessione. Si connette solo per leggere il limite: una volta per ogni
server PostgreSQL, tramite al massimo altri due database quando il primo non
risponde, e mai quando `ServerConnectionLimit` è impostato.

- **Ruoli contati.** `Application` sempre. `Sealer` e `Retention` contano quando
  una funzionalità di questo host li dichiara con `RequireTenantDatabaseAccess`,
  come fanno il sealer e la retention dell'audit. Se il tuo codice apre uno di
  questi ruoli, dichiaralo con la stessa chiamata, altrimenti i suoi pool non
  vengono contati.
- **La somma è il caso peggiore,** con tutti i pool pieni. Con molti tenant e il
  valore predefinito di 100 connessioni per pool supera sempre il limite. Imposta
  un `Maximum Pool Size` piccolo nella stringa di connessione di ogni tenant. Se
  la somma non rientra ancora nel limite, metti un pooler di connessioni davanti
  al server e imposta `ServerConnectionLimit` alle connessioni client che il
  pooler accetta.
- **Nuovi tenant.** Un tenant aggiunto dopo l'avvio non viene contato fino al
  controllo successivo. Imposta `Interval`, da un minuto a un giorno, per ripetere
  il controllo. Scrive di nuovo un avviso solo quando i numeri cambiano.
- **Errori.** Un contesto che il router rifiuta, o non apre entro 5 secondi, resta
  escluso, e un solo avviso dice quanti database sono coinvolti e perché. Un
  contesto registrato ha gli stessi 5 secondi. Ciò che è ancora in corso da un
  controllo precedente, su un database, su un contesto registrato o sull'elenco dei
  database, non viene avviato di nuovo: se non finisce mai, quella parte resta
  esclusa fino al riavvio dell'host.
- **Durata.** Il controllo impiega al massimo un minuto per aprire i contesti,
  compresi quelli registrati. Poi legge i limiti di al massimo quattro server alla
  volta, con 15 secondi per ogni tentativo.
- **Log.** Le righe del controllo indicano il server, mai un tenant, un utente o
  una stringa di connessione, ed EF Core non scrive nel log la lettura del limite.
  Un `NpgsqlDataSource` con un proprio logger scrive comunque il nome del database
  al livello `Debug`.

## Contesti in pool

`AddPooledDbContextFactory` riusa le istanze di `DbContext` invece di crearne una
per ogni operazione. Mette in pool i contesti, non le connessioni, e non cambia
nessuno dei limiti qui sopra. Gli store di Tasselli chiedono un
`IDbContextFactory<TContext>`, quindi cambia solo la registrazione:

```csharp
builder.Services.AddPooledDbContextFactory<AppDbContext>(options =>
    options.UseNpgsql(connectionString));
```

Usalo solo per un contesto che non contiene tenant, utente o altro stato della
richiesta. Un'istanza in pool passa da una richiesta alla successiva, ed EF Core
azzera solo il proprio stato: un campo o una proprietà che imposti sull'istanza
resta lì e arriva alla richiesta successiva. EF Core rifiuta anche di mettere in
pool un contesto il cui costruttore riceve altro oltre alle sue opzioni.

| Contesto | In pool |
| --- | --- |
| Sessioni, password e gli altri store di autenticazione, record con [audit](/tasselli-dotnet/0.41.0/en/audit-trail), webhook, outbox della posta, notifiche, ricerca, presenza, rilevamento e tracciamento del database | Sì |
| Contesto con un campo tenant o utente, per esempio per un filtro delle query | No |
| Contesti che il router apre per [un database per tenant](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant) | Li costruisce Tasselli: non registrare tu il contesto del tenant |

## Isolamento su SQL Server

Attiva `READ_COMMITTED_SNAPSHOT` in ogni database SQL Server usato da Tasselli,
compresi quelli dei tenant. EF Core lo attiva solo in un database che crea da sé.
La prima istruzione mostra l'impostazione e la seconda la cambia. Quest'ultima
disconnette le altre sessioni, quindi eseguila in una finestra di manutenzione:

```sql
SELECT is_read_committed_snapshot_on FROM sys.databases WHERE name = DB_NAME();
ALTER DATABASE CURRENT SET READ_COMMITTED_SNAPSHOT ON WITH ROLLBACK IMMEDIATE;
```

Senza, una lettura aspetta le scritture aperte e due richieste possono bloccarsi a
vicenda. Nei nostri test su SQL Server 2022, i refresh paralleli di una stessa
sessione fallivano per un deadlock (errore 1205), e il sealer dell'audit aspettava
una transazione aperta fino allo scadere del suo comando. I
[nuovi tentativi](/tasselli-dotnet/0.41.0/en/production#command-timeouts-and-retries) ripetono una
richiesta che ha perso un deadlock, ma non mettono fine a un'attesa del genere.
PostgreSQL non richiede nessuna impostazione per questo.

## Timeout dei comandi e nuovi tentativi

Un comando scade dopo 30 secondi per impostazione predefinita, sia su Npgsql sia
su SqlClient. Imposta un limite più breve per i contesti che servono richieste,
così un database lento non trattiene tutte le connessioni, ed esegui le
migrazioni con un limite proprio più lungo:

```csharp
builder.Services.AddDbContextFactory<AppDbContext>(options =>
    options.UseNpgsql(connectionString, npgsql => npgsql
        .CommandTimeout(10)
        .EnableRetryOnFailure()));
```

`EnableRetryOnFailure` ripete un'operazione dopo un errore transitorio, come un
failover o un deadlock. Gli store di Tasselli funzionano con una strategia che
ripete. Nel tuo codice:

- apri la transazione dentro `Database.CreateExecutionStrategy().ExecuteAsync`,
  perché la strategia ne rifiuta una aperta fuori;
- aspettati che l'intero delegate venga eseguito di nuovo, quindi tieni fuori
  mail e chiamate HTTP e usa l'[outbox](/tasselli-dotnet/0.41.0/en/background-work);
- somma i tentativi al timeout: il caso peggiore di una richiesta è la somma di
  tutti i suoi tentativi e delle attese tra l'uno e l'altro.

## Header di risposta delle tue pagine

Tasselli risponde `Cache-Control: no-store` dove c'è di mezzo un segreto o una sessione.
Gli header che proteggono le tue pagine nel browser spettano a te, perché solo tu sai che
cosa carica una pagina. Prima di andare in produzione, controlla che l'indirizzo pubblico
invii:

| Header | Dove | Valore da cui partire |
| --- | --- | --- |
| `Strict-Transport-Security` | Ogni risposta HTTPS, dal server che termina TLS | `max-age=31536000`; aggiungi `includeSubDomains` solo quando ogni sottodominio ha HTTPS |
| `X-Content-Type-Options` | Ogni risposta | `nosniff` |
| `Content-Security-Policy` | Ogni pagina HTML | `default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`, poi ciò che serve alle tue pagine; niente `'unsafe-inline'` per gli script |
| `Referrer-Policy` | Ogni pagina HTML | `strict-origin-when-cross-origin`; `no-referrer` su una pagina che legge un token dal proprio indirizzo |

`frame-ancestors` dice chi può mostrare la pagina in un frame. Senza, un altro sito può
mettere il tuo accesso o il tuo pulsante di conferma sotto una pagina sua. Indica le origini
esatte quando un tuo prodotto deve incorporare la pagina. Per un'API che serve solo JSON:

```csharp
if (!app.Environment.IsDevelopment())
{
    app.UseHsts(); // 30 days by default: AddHsts sets another MaxAge
}
app.Use((http, next) =>
{
    http.Response.Headers.XContentTypeOptions = "nosniff";
    http.Response.Headers.ContentSecurityPolicy =
        "default-src 'none'; frame-ancestors 'none'";
    return next(http);
});
```

Mettilo prima degli endpoint. `UseHsts` scrive l'header solo per una richiesta che vede
come HTTPS, quindi dietro un proxy che termina TLS esegui prima il middleware degli header
inoltrati, oppure imposta l'header nel proxy. Quando le pagine le serve un BFF o un web
server, gli header vanno messi lì. Avvia una policy nuova come
`Content-Security-Policy-Report-Only` e leggi le segnalazioni prima di applicarla.

## Backup e ripristini

Tasselli non fa backup. Prima che serva, prepara il
[recupero dopo un ripristino](/tasselli-dotnet/0.41.0/en/recovery-after-restore) e aggiungi il suo health check dei backup.

## Health check

Per i database e il key ring, Tasselli ha tre controlli pronti per gli health
check di ASP.NET Core. Sono
spenti finché non li aggiungi:

```csharp
using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Tasselli.Security.DataProtection;
using Tasselli.Tenancy;

builder.Services.AddHealthChecks()
    .AddTasselliDatabases()
    .AddTasselliDbContext<BillingDbContext>()
    .AddTasselliKeyRing();

app.MapHealthChecks("/health/live", new HealthCheckOptions { Predicate = _ => false });
app.MapHealthChecks("/health/ready", new HealthCheckOptions
{
    Predicate = check => check.Tags.Contains("ready"),
});
```

| Controllo | Unhealthy | Degraded |
| --- | --- | --- |
| `AddTasselliDatabases` si connette a ogni database dell'[`ITenantDatabaseRouter`](/tasselli-dotnet/0.41.0/en/tenant-databases) registrato | Il database degli account non risponde, o il router non riesce a elencare i database; con `AddTasselliTenantDatabases`, anche un elenco del catalogo più vecchio di `MaximumStaleness` | Non rispondono solo altri database; con `AddTasselliTenantDatabases`, anche un catalogo che non si riesce a leggere finché il suo elenco è abbastanza recente |
| `AddTasselliDbContext<TContext>` si connette al database di un contesto EF registrato | Il database non risponde, o il contesto non può essere creato | Mai, se non passi `failureStatus` |
| `AddTasselliKeyRing` legge le [chiavi di Data Protection](/tasselli-dotnet/0.41.0/en/secret-protection) dal loro archivio e decifra quella corrente | L'archivio non risponde, non c'è nessuna chiave, o questa istanza non riesce a decifrare nessuna chiave valida | Nessuna chiave è valida adesso, questa istanza decifra una chiave valida più vecchia ma non quella corrente, o la chiave corrente è [archiviata in chiaro](/tasselli-dotnet/0.41.0/en/secret-protection#a-key-ring-stored-in-clear) anche se quelle nuove vengono cifrate |

- ASP.NET Core risponde 200 per Degraded, quindi il database di un solo tenant
  che non risponde non toglie dal traffico tutte le istanze. I dati della voce
  indicano gli indici, per esempio `database:3`.
- Con molti database di tenant, passa `accountOnly: true` al controllo di
  readiness: altrimenti ogni richiesta si connette a tutti, quattro alla volta.
- Ogni controllo finisce dopo 5 secondi; passa `timeout` per un altro limite. Un
  database che non ha risposto dopo quattro quinti del limite conta come fermo,
  con il motivo `timeout`. Un database non viene avviato quando resta meno di un
  quarto di quel tempo: i dati lo contano in `not-checked`, che da solo non
  porta a Degraded. L'esecuzione successiva comincia da quelli, quindi con molti
  database poche esecuzioni li raggiungono tutti.
- Con `AddTasselliTenantDatabases` una sonda prende l'elenco dei tenant letto per
  ultimo dal catalogo. Provoca una nuova lettura solo quando quell'elenco è più
  vecchio di `MaximumStaleness` o un database di tenant rifiuta la connessione,
  al massimo una al secondo. Vengono controllati anche i tenant sospesi. I dati indicano ogni indice con un motivo: `unreachable`,
  `timeout`, `identity`, `schema` o `credential`. Riportano anche lo stato del
  catalogo, pure con `accountOnly`. Chiama il controllo senza `accountOnly` più
  di rado, su un endpoint di monitoraggio: apre una connessione a ogni database
  di tenant.
- Con `AddTasselliTenantDatabaseSource` vale lo stesso per l'elenco del tuo host, e i
  motivi sono `unreachable`, `timeout` e `refused`, o `left-out` per una riga che viola
  una regola dell'elenco. Solo un elenco più vecchio di
  `MaximumStaleness` provoca una nuova lettura.
- Aggiungi `AddTasselliDbContext` per un database che il router non conosce, come
  quello di un modulo. La sua voce si chiama `tasselli-database:` seguito dal nome del
  tipo del contesto; passa `name` quando due contesti hanno lo stesso. I contesti di
  `AddTasselliTenantDatabases` hanno bisogno di `AddTasselliDatabases`: una sonda non
  ha un tenant.
- Dai alla sonda che chiama l'endpoint un timeout più lungo di quello dei
  controlli. In Kubernetes il valore predefinito è 1 secondo: così un solo
  database di tenant bloccato fa fallire la sonda di ogni istanza prima che
  arrivi il 200.
- Un'istanza con un certificato sbagliato può aggiungere una propria chiave
  all'avvio, e poi risulta Healthy anche se non riesce a leggere i segreti più
  vecchi. Le altre istanze risultano Degraded, perché non decifrano la chiave
  nuova: controlla i certificati di tutte.
- Tieni entrambi fuori dal controllo di liveness. Un riavvio non ripara un
  database, e interrompe le richieste che l'istanza sta servendo.
- I controlli dicono che un database accetta connessioni, non che le sue
  migrazioni siano state eseguite. Non riportano mai i messaggi delle
  eccezioni.
- Un host senza router ne aggiunge uno con `AddTasselliSingleTenantDatabase`.
