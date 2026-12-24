# Instradare il lavoro verso i database dei tenant

`ITenantDatabaseRouter` (pacchetto `Tasselli.Tenancy.EntityFrameworkCore`,
namespace `Tasselli.Tenancy`) è il modo in cui notifiche, audit trail, webhook e
outbox della posta trovano il database di uno scope, di un indice o di un
contesto. Tasselli lo implementa due volte: per un solo database, e per un
database per tenant sopra un catalogo. Un host registra una delle due. Non può
implementare l'interfaccia, nemmeno nei suoi test: lì registra un solo database
su un database di prova.

Per scegliere tra le disposizioni, parti da
[Tenere separati i dati di ogni tenant](doc:tenant-isolation).

## Un solo database

```csharp
services.AddDbContextFactory<AppDbContext>(options => options.UseNpgsql(app));
services.AddTasselliSingleTenantDatabase<AppDbContext>(
    sealerContextFactory: provider => provider.GetRequiredService<SealerContextFactory>(),
    retentionContextFactory: provider => provider.GetRequiredService<RetentionContextFactory>()
);
```

Il router ha un solo database, l'indice 0, che è anche il database degli
account. `IndexOfAsync` risponde 0 per qualsiasi contesto. `OpenAsync` apre ogni
ruolo di accesso con la propria factory:

| Accesso | Factory | Senza una factory propria |
| --- | --- | --- |
| `Application` | l'`IDbContextFactory<TContext>` registrata | obbligatoria |
| `Sealer` | `sealerContextFactory` | usa la factory dell'applicazione e registra un avviso una volta |
| `Retention` | `retentionContextFactory` | lancia un'eccezione; la conservazione non si connette mai come l'applicazione |

Le funzionalità registrano da sole questo router quando non ne è registrato
nessuno, quindi un host che passa le factory dei principal chiama
`AddTasselliSingleTenantDatabase` prima delle funzionalità. Una chiamata con le
factory dei principal dopo che un router è già registrato lancia
`InvalidOperationException`.

## Un database per tenant

Il database degli account contiene ciò che tutti i tenant condividono: account,
sessioni e il catalogo dei tenant. Ogni database di tenant contiene i dati di un
solo tenant. Questo esempio va da un database degli account vuoto a un tenant che
risponde.

Prerequisiti:

- I pacchetti `Tasselli.Tenancy.Catalog.EntityFrameworkCore`,
  `Tasselli.Authentication.AspNetCore`,
  `Tasselli.Security.DataProtection.EntityFrameworkCore` e il tuo provider EF
  Core.
- Due tipi di contesto, nessuno derivato dall'altro, ciascuno con migrazioni di
  cui sei proprietario.
- Un [`ISecretProtector`](doc:secret-protection) con key ring e nome di
  applicazione uguali in ogni processo: il processo di provisioning sigilla le
  connessioni e gli altri le aprono.
- Un processo separato per il provisioning, con un proprio login di database.

### 1. Due contesti

```csharp
using Microsoft.AspNetCore.DataProtection.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Tasselli.Tenancy;
using Tasselli.Tenancy.Catalog;

public sealed class AccountDb(DbContextOptions<AccountDb> options)
    : DbContext(options), IDataProtectionKeyContext
{
    public DbSet<DataProtectionKey> DataProtectionKeys => Set<DataProtectionKey>();

    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.ApplyTasselliTenantCatalog();
}

public sealed class Invoice
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Number { get; set; } = "";
}

public sealed class TenantDb(DbContextOptions<TenantDb> options) : DbContext(options)
{
    public DbSet<Invoice> Invoices => Set<Invoice>();

    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.ApplyTasselliTenantIdentity();
}
```

`ApplyTasselliTenantCatalog` mappa quattro tabelle nel database degli account.
`ApplyTasselliTenantIdentity` mappa `tenancy_identity`, una riga che dice a quale
tenant appartiene un database. Mettila nella prima migrazione del contesto del
tenant. Fuori da un tenant la factory dei contesti non ha un database, quindi dai
a `dotnet ef` una factory propria:

```csharp
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

public sealed class TenantDbDesign : IDesignTimeDbContextFactory<TenantDb>
{
    public TenantDb CreateDbContext(string[] args) =>
        new(new DbContextOptionsBuilder<TenantDb>().UseNpgsql("Host=localhost;Database=design").Options);
}
```

Applica le migrazioni del database degli account prima di avviare qualsiasi
processo: gli host leggono il catalogo all'avvio.

### 2. Registrare il catalogo

Ogni processo chiama lo stesso metodo:

```csharp
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Tasselli.Security.DataProtection.EntityFrameworkCore;
using Tasselli.Tenancy.Catalog;

public static class TenantSetup
{
    // Every process that opens or writes the catalog calls this.
    public static void AddTenants(this IHostApplicationBuilder builder)
    {
        builder.Services.AddTasselliDataProtectionEf<AccountDb>(builder.Environment, options =>
        {
            options.ApplicationName = "example";
            options.KeyEncryptionCertificate = X509CertificateLoader.LoadPkcs12FromFile(
                builder.Configuration["KeyRing:Certificate"]!, builder.Configuration["KeyRing:Password"]);
        });
        builder.Services.AddDbContextFactory<AccountDb>(options =>
            options.UseNpgsql(builder.Configuration.GetConnectionString("Account")));
        builder.Services.AddTasselliTenantDatabases<AccountDb, TenantDb>(
            (options, connectionString) => options.UseNpgsql(connectionString),
            catalog => catalog.RequiredSchemaVersion = 1);
    }
}
```

`AddTasselliTenantDatabases` registra il router, lo scope del tenant e una
`IDbContextFactory<TenantDb>` che apre il database del tenant in esecuzione.
Fuori da un tenant lancia `TenantRequiredException`. Chiamala prima delle
funzionalità che usano il router, come le notifiche: queste registrano il router
per un solo database quando non ne trovano uno, e allora la chiamata lancia
un'eccezione. Non registrare `TenantDb` con `AddDbContext`. Ciò che vale per
tutti i tenant va in `ConfigureDbContext<TenantDb>`; il delegato non cambia altro
che la stringa di connessione.

### 3. L'applicazione

```csharp
var builder = WebApplication.CreateBuilder(args);
builder.AddTenants();
// AddTasselliIdentity, your ISessionClaimsSource and the features follow.

var app = builder.Build();
app.UseTasselliExceptionHandler();
app.UseAuthentication();
app.UseAuthorization();
app.UseTasselliTenant();

app.MapGroup("/invoices")
    .RequireAuthorization()
    .RequireTasselliTenant()
    .MapGet("/", async (IDbContextFactory<TenantDb> databases, CancellationToken cancellationToken) =>
    {
        await using TenantDb database = await databases.CreateDbContextAsync(cancellationToken);
        return await database.Invoices.ToListAsync(cancellationToken);
    });
app.Run();
```

Richieste, job e messaggi sono quelli dello
[scope del tenant](doc:tenant-isolation#the-tenant-scope). Prima che il lavoro di
un tenant inizi, il router legge la sua riga di identità e la confronta con il
catalogo. Una riga sbagliata o mancante, o una versione dello schema inferiore a
`RequiredSchemaVersion`, rende il tenant non disponibile; gli altri continuano a
funzionare.

Un `TenantDb` che inietti appartiene al tenant in cui è stato risolto la prima
volta: una richiesta che entra in più tenant crea un contesto dentro ciascuno,
dalla factory. Un contesto già aperto conserva il suo database dopo la fine del
tenant; usato dentro un altro tenant, il suo comando successivo lancia
`InvalidOperationException`. I log di EF Core possono nominare il server e il
database di un tenant.

### 4. Il tuo codice per il server

Tasselli non esegue DDL e non memorizza mai la credenziale di amministratore.
Scrivi tu il codice che crea, migra e apre il database di un tenant. Tieni le
chiamate al server dietro una tua interfaccia:

```csharp
// Your code for the server you run: it holds the administrator credential.
public interface ITenantServer
{
    Task EnsureDatabaseAsync(string database, CancellationToken cancellationToken);
    // Creates the login, or sets the new password on the one that is there.
    Task SetLoginAsync(string login, string password, CancellationToken cancellationToken);
    // The rights of the login on the tables, safe to run again.
    Task GrantAsync(string database, string login, CancellationToken cancellationToken);
    string ConnectionString(string database, string login, string password);
    TenantDb OpenAsOwner(string database);
}
```

```csharp
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Tasselli.Tenancy.Catalog;

public sealed class TenantDatabaseHost(ITenantServer server) : ITenantDatabaseHost<TenantDb>
{
    public async Task<TenantConnections> CreateAsync(TenantTarget target, CancellationToken cancellationToken)
    {
        // Names come from the index: a tenant id can hold almost any character.
        string database = $"tenant_{target.Index}";
        string login = $"tenant_{target.Index}_app";
        string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        await server.EnsureDatabaseAsync(database, cancellationToken);
        await server.SetLoginAsync(login, password, cancellationToken);
        return new TenantConnections(server.ConnectionString(database, login, password), null, null);
    }

    public async Task<int> MigrateAsync(TenantTarget target, CancellationToken cancellationToken)
    {
        string database = $"tenant_{target.Index}";
        await using TenantDb tenant = server.OpenAsOwner(database);
        await tenant.Database.MigrateAsync(cancellationToken);
        // The tables exist only now.
        await server.GrantAsync(database, $"tenant_{target.Index}_app", cancellationToken);
        // The version this database reached, not the one the code asks for.
        return (await tenant.Database.GetAppliedMigrationsAsync(cancellationToken)).Count();
    }

    public Task<TenantDb> OpenAsOwnerAsync(TenantTarget target, CancellationToken cancellationToken) =>
        Task.FromResult(server.OpenAsOwner($"tenant_{target.Index}"));
}
```

Regole per i tre metodi:

- Ognuno può essere rieseguito per lo stesso tenant, perché un processo può
  fermarsi tra il tuo codice e il passo che lo registra. `CreateAsync` allora
  imposta nuove password e restituisce quelle.
- Ognuno termina quando il suo token è annullato. Un metodo che continua tiene il
  tenant fino alla fine del lease, e può poi sovrascrivere ciò che ha fatto
  l'esecuzione successiva.
- `CreateAsync` crea un database vuoto, i login e i loro permessi. Non crea
  tabelle.
- `MigrateAsync` restituisce la versione che il database ha raggiunto.
- `OpenAsOwnerAsync` apre lo stesso database di `MigrateAsync`, come suo
  proprietario: il ruolo che possiede le tabelle su PostgreSQL, `dbo` o un membro
  di `db_owner` su SQL Server. SQL Server nasconde una tabella a un login che non
  ha alcun diritto su di essa, quindi a un login più debole il database di un
  altro tenant sembra vuoto e viene migrato.
- Un'eccezione ferma il tenant. Se ne riporta solo il tipo.

`CreateAsync` richiede ciò che sul tuo server crea un database e un login, per
esempio `CREATEDB` e `CREATEROLE` su PostgreSQL.

Ogni login usato dall'applicazione, dal sigillatore o dalla conservazione ha
bisogno di `SELECT` e nient'altro su `tenancy_identity`, più i diritti che il suo
lavoro richiede sulle altre tabelle. Su PostgreSQL, per l'applicazione, dopo le
migrazioni e come proprietario:

```sql
GRANT CONNECT ON DATABASE tenant_1 TO tenant_1_app;
GRANT USAGE ON SCHEMA public TO tenant_1_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO tenant_1_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO tenant_1_app;
REVOKE INSERT, UPDATE, DELETE ON tenancy_identity FROM tenant_1_app;
```

Revoca `CONNECT` a `PUBLIC` su ogni database di tenant, così il login di un
tenant non può aprirne un altro. Con l'audit trail, per le sue tabelle usa i
permessi della [guida dell'audit](doc:audit-trail).

### 5. Il processo di provisioning

Eseguilo dove nessuna richiesta lo raggiunge. La sua connessione agli account usa
un login proprio, che scrive le quattro tabelle del catalogo e legge e aggiunge
al key ring. Con l'audit trail registrato, ogni modifica di un tenant aggiunge
anche una voce nella stessa transazione: `AccountDb` mappa allora le tabelle
dell'audit, e il tuo partition resolver accetta il tipo di entità
`tasselli.tenant-database` con una partizione del database 0.

```csharp
HostApplicationBuilder builder = Host.CreateApplicationBuilder(args);
builder.AddTenants();
builder.Services.AddSingleton<ITenantServer, PostgresServer>();
builder.Services.AddTasselliTenantProvisioning<AccountDb, TenantDb, TenantDatabaseHost>();
using IHost host = builder.Build();

var provisioning = host.Services.GetRequiredService<ITenantProvisioning>();
TenantProvisioningResult created =
    await provisioning.CreateAsync("team-7", TenantStart.Active, CancellationToken.None);
if (created.ErrorType is not null)
{
    throw new InvalidOperationException($"step {created.LastStep}: {created.ErrorType}");
}
```

`PostgresServer` è la tua implementazione di `ITenantServer`. `CreateAsync`
riserva un indice, memorizza le connessioni sigillate, esamina il database, lo
migra, scrive la riga di identità, lo apre con ogni ruolo e attiva il tenant. A
quel punto l'applicazione trova il nuovo tenant.

Un processo che si ferma a metà lascia un tenant che nulla raggiunge. Chiama di
nuovo `CreateAsync`: prosegue, e ripete i passi dal 3 in poi, quindi vale un host
corretto. Dopo un processo morto, una chiamata risponde `Busy` per un massimo di
circa due minuti, finché il suo lease non termina. I processi che fanno
provisioning hanno bisogno di orologi concordi entro pochi secondi. Un tenant
pronto resta com'è.

Il login dell'applicazione è obbligatorio. Quando altri processi sigillano
l'audit trail o ne eseguono la conservazione, restituisci quelle connessioni da
`CreateAsync` e richiedile:

```csharp
builder.Services.AddTasselliTenantProvisioning<AccountDb, TenantDb, TenantDatabaseHost>(options =>
{
    options.RequiredAccess.Add(TenantDatabaseAccess.Sealer);
    options.RequiredAccess.Add(TenantDatabaseAccess.Retention);
});
```

`CreateAsync`, `AdoptAsync` e `MigrateAllAsync` rispondono con un
`TenantProvisioningResult`. `LastStep` è l'ultimo passo che questa esecuzione ha
completato, quindi quello fallito è il successivo: 1 indice riservato, 2
connessioni memorizzate, 3 database esaminato, 4 migrato, 5 riga di identità, 6
aperto con ogni ruolo, 7 pronto. Una creazione o un'adozione rifiutata riporta
l'ultimo passo registrato. `ErrorType` è null, il tipo di un'eccezione, il codice
di un errore dell'audit, oppure uno di questi motivi:

| Motivo | Significato |
| --- | --- |
| `Busy`, `LeaseLost` | Un'altra esecuzione tiene il tenant, o questa lo ha perso |
| `Retired` | L'id appartiene a un tenant ritirato |
| `OtherOrigin` | Una creazione non può proseguire con un'adozione, né il contrario |
| `IndexInUse`, `NoIndexLeft` | L'indice è occupato; tutti i 32.767 sono usati |
| `OtherConnections` | Il tenant è già adottato, con altre connessioni |
| `ConnectionMissing` | Un ruolo di `RequiredAccess` non ha una connessione |
| `NotEmpty` | Il nuovo database ha tabelle e nessuna riga di identità |
| `IdentityMissing`, `Identity` | Manca la riga di identità dove dovrebbe esserci; il database è di un altro tenant |
| `Schema`, `Unreachable`, `Timeout`, `Credential` | Una connessione memorizzata apre un database indietro di schema, o non si apre |

Le altre operazioni lanciano `TenantProvisioningException`, il cui `Reason`
contiene le stesse parole e altre tre: `NotReady` (la creazione non è terminata),
`NotSuspended` e `ResealIncomplete`. Lanciano `TenantUnknownException` per un
tenant che non esiste o è stato ritirato.

Una creazione che prosegue dopo il passo 3 accetta un database con tabelle e
senza riga di identità, perché una migrazione può fermarsi a metà. Non si accorge
se il tuo host apre allora un database di un altro tenant in quello stato.

### 6. Gestire i tenant

```csharp
using Tasselli.Tenancy;
using Tasselli.Tenancy.Catalog;

public static class Operations
{
    public static async Task AdoptAsync(
        ITenantProvisioning provisioning, string applicationConnection, CancellationToken cancellationToken)
    {
        // Before the call, read from this database a value only this tenant has.
        TenantProvisioningResult adopted = await provisioning.AdoptAsync(
            "team-3", 3, new TenantConnections(applicationConnection, null, null),
            TenantStart.Active, cancellationToken);
        if (adopted.ErrorType is not null)
        {
            throw new InvalidOperationException($"step {adopted.LastStep}: {adopted.ErrorType}");
        }
    }

    public static async Task MigrateAsync(ITenantProvisioning provisioning, CancellationToken cancellationToken)
    {
        IReadOnlyList<TenantProvisioningResult> results =
            await provisioning.MigrateAllAsync(4, cancellationToken);
        TenantProvisioningResult[] failed = [.. results.Where(result => result.ErrorType is not null)];
        if (failed.Length > 0)
        {
            throw new InvalidOperationException($"{failed.Length} tenant databases were not migrated.");
        }
    }

    public static async Task MaintainAsync(
        ITenantProvisioning provisioning, string newConnection, CancellationToken cancellationToken)
    {
        await provisioning.SuspendAsync("team-7", cancellationToken);
        await provisioning.ResumeAsync("team-7", cancellationToken);

        // The old credential stays valid meanwhile.
        await provisioning.ReplaceConnectionAsync(
            "team-7", TenantDatabaseAccess.Application, newConnection, cancellationToken);

        // After a Data Protection key rotation.
        await provisioning.ResealAsync(cancellationToken);
    }

    // Only after the tenant was suspended, the wait, the export and the drop
    // of its database: the stored connections are deleted for good.
    public static Task RetireAsync(ITenantProvisioning provisioning, CancellationToken cancellationToken) =>
        provisioning.RetireAsync("team-7", cancellationToken);
}
```

**Adottare un database esistente.** Nulla in un database senza riga di identità
prova di chi sia, quindi controlla la connessione prima della chiamata. L'indice è
quello che i dati del database nominano, se ce n'è uno, come le partizioni
dell'audit. Un indice o un id sbagliato è consumato: ritira quel tenant, e nessuno
dei due verrà dato di nuovo. Un indice alto ne lascia meno per le creazioni
successive, che proseguono dopo di esso. Il database riceve la tabella di identità
dal tuo `MigrateAsync`. Per importare dati in un nuovo tenant, crealo con
`TenantStart.Suspended`, scrivi dentro `RunMaintenanceAsync` e poi chiama
`ResumeAsync`.

`AdoptAsync` chiama anche il tuo `MigrateAsync` e il tuo `OpenAsOwnerAsync` con
quell'indice, quindi entrambi devono raggiungere il database adottato. L'host qui
sopra lo chiama `tenant_3` e concede i diritti a `tenant_3_app`: rinomina il
database e crea quel login prima della chiamata, e passa la sua connessione,
oppure tieni nel tuo host una mappa dall'indice ai nomi. Un'adozione del database
sbagliato che ha superato il passo 5 vi ha lasciato una riga di identità:
elimina quella riga come proprietario prima che il database possa essere adottato
di nuovo.

**Migrare tutti.** Un rilascio che richiede uno schema nuovo va in quest'ordine:

1. Distribuisci il processo di provisioning con le nuove migrazioni ed esegui
   `MigrateAllAsync`. Le migrazioni devono funzionare con il codice ancora in
   esecuzione.
2. Leggi i risultati. Un database che fallisce non ferma gli altri, un database
   senza riga di identità non viene migrato e una chiamata annullata non dà
   risultati. Un database che si blocca occupa un posto di `parallelism`.
3. Solo allora distribuisci l'applicazione con il `RequiredSchemaVersion` più
   alto.

**Sospendere e riprendere.** Ogni nodo lo sa entro `RefreshInterval`, oppure
entro `MaximumStaleness` mentre il catalogo non si può leggere. Vedi
[cosa ferma una sospensione](doc:tenant-databases#background-work-and-suspension).

**Ruotare una credenziale.** Crea la nuova e tieni valida la vecchia, chiama
`ReplaceConnectionAsync`, attendi più di `MaximumStaleness` più la tua unità di
lavoro più lunga, poi disattiva la vecchia. La chiamata controlla che la nuova
connessione raggiunga il database del tenant prima di memorizzarla. Per una
credenziale trapelata, disattivala prima e accetta gli errori finché i nodi non
leggono la nuova.

**Risigillare.** Prima di rimuovere una vecchia chiave o un vecchio certificato di
Data Protection, esegui `ResealAsync`. Continua dopo un tenant che fallisce e
lancia alla fine. Conserva la vecchia chiave finché una chiamata non termina senza
eccezioni.

**Ritirare.** Sospendi, attendi più di `MaximumStaleness` più l'unità di lavoro
più lunga, sigilla ed esporta l'audit trail, elimina il database, poi chiama
`RetireAsync`. Cancella per sempre le connessioni memorizzate e conserva la riga:
l'id e l'indice non vengono mai più usati.

### Ripristinare un backup

Un database ripristinato porta la stessa riga di identità, quindi nulla distingue
due copie. Non eseguirle mai entrambe sotto un solo catalogo.

**Il database di un tenant.** Sospendi il tenant, attendi come per un ritiro,
ripristina sull'originale, poi esegui `MigrateAllAsync` e `ResumeAsync`. Un
ripristino più vecchio di `RequiredSchemaVersion` è rifiutato finché non viene
migrato. Riesegui le cancellazioni avvenute dopo il backup.

**Il database degli account.** Il catalogo torna indietro con lui, quindi fai
questo prima di creare qualsiasi nuovo tenant:

- Un tenant creato dopo il backup manca, e una nuova creazione prenderebbe il suo
  indice. Elimina la riga di `tenancy_identity` nel suo database, come
  proprietario, e adottalo con il vecchio indice.
- Una sospensione o un ritiro successivi al backup sono annullati. Applicali di
  nuovo.
- Una credenziale ruotata dopo il backup è di nuovo quella vecchia. Sostituiscila.

## Lavoro in background e sospensione

| Lavoro | Tenant sospeso |
| --- | --- |
| Richieste e `ITenantScope.RunAsync` | Rifiutati |
| Invio di posta, notifiche e webhook, e la manutenzione dentro quelle passate | Attende, con i propri limiti di età |
| Cancellazione di un interessato, sigillatura e conservazione dell'audit | Eseguiti |
| `MigrateAllAsync`, `RunMaintenanceAsync`, health check | Eseguiti |

Un tenant la cui creazione non è terminata, e uno ritirato, non sono elencati:
nessuna richiesta e nessun lavoro in background li raggiunge. Una passata o una
cancellazione sul database di un tenant gira dentro quel tenant, quindi il tuo
codice chiamato da lì può usare `IDbContextFactory<TenantDb>`.

## Cosa sta dove

| Database degli account | Database del tenant |
| --- | --- |
| Dati che tutti i tenant condividono | Dati del tenant |
| Account, sessioni, policy di accesso, concessioni dei provider | |
| API key, detection, presence, ricevute dei webhook, template di posta | Outbox della posta, tramite il dispatcher per tenant |
| Notifiche e audit a livello di account | Notifiche, audit e webhook di uno scope di tenant |
| Il catalogo e il key ring | La riga di identità |

Nessuna chiave esterna e nessuna transazione attraversa due database. Il lavoro
che deve seguire un commit in un altro passa dalla
[outbox](doc:background-work).

Uno scope del prodotto appartiene al tenant con lo stesso id. Imposta
`TenantCatalogOptions.TenantOfScope` quando i tuoi sono diversi; rispondi null per
uno scope di nessun tenant.

## Login e connessioni

| Processo | Legge nel catalogo | Vi scrive | Nel database di un tenant |
| --- | --- | --- | --- |
| Applicazione e dispatcher | `tenancy_databases`, `tenancy_connections` | Nulla | Login dell'applicazione |
| Sigillatore dell'audit | Le stesse, e `tenancy_sealer_connections` | Nulla | Login dell'applicazione e del sigillatore |
| Conservazione dell'audit | Le stesse dell'applicazione, e `tenancy_retention_connections` | Nulla | Login dell'applicazione e della conservazione |
| Provisioning | Tutte e quattro | Tutte e quattro | Proprietario |

`CatalogContextFactory` legge il catalogo con un login diverso da quello del
contesto degli account. Un processo che sigilla ha bisogno di
`AccountSealerContextFactory`, e uno che esegue la conservazione di
`AccountRetentionContextFactory`: senza non si avvia, e nessuno dei due ruoli
ripiega sull'applicazione.

Ogni database di tenant ha un proprio pool per ogni ruolo su ogni istanza:

```text
connections on one server = tenants x roles x pool limit x instances
```

Con 300 tenant, un ruolo, un limite di 5 e 3 istanze sono 4.500. Imposta un limite
di pool piccolo, come `Maximum Pool Size`, nelle stringhe di connessione che
`CreateAsync` restituisce, e metti un connection pooler davanti al server o
distribuisci i tenant su più server. Il
[controllo del limite di connessioni](doc:production) confronta la somma con ogni
server.

## Interruzioni del catalogo

Ogni processo tiene un elenco dei tenant, senza le loro connessioni in chiaro, e
lo rilegge ogni `RefreshInterval`.

| Opzione | Predefinito | Intervallo | Significato |
| --- | --- | --- | --- |
| `RefreshInterval` | 30 s | da 1 s a 5 min | Ogni quanto si legge il catalogo |
| `MaximumStaleness` | 5 min | dal doppio di `RefreshInterval` a 1 h | Per quanto i tenant noti continuano a funzionare mentre non si può leggere |
| `IdentityInterval` | 5 min | da 10 s a 1 h | Per quanto vale il controllo di un database di tenant |

Mentre il catalogo non si può leggere, i tenant noti funzionano fino a
`MaximumStaleness`, e un tenant che non è nell'elenco non è disponibile. Dopo,
non lo è nessun tenant. Le passate in background conservano l'ultimo elenco; una
cancellazione fallisce e va rieseguita. Un host non si avvia finché il catalogo
non si può leggere. Di solito le sessioni stanno nello stesso database, quindi le
richieste autenticate si fermano prima.

`CreateDbContextAsync` rinnova un controllo più vecchio di metà di
`IdentityInterval`. `CreateDbContext` non può leggere il database: accetta un
controllo fino all'intero intervallo e poi lancia `TenantUnavailableException`,
quindi i job lunghi usano la chiamata asincrona.

## Health check

`AddTasselliDatabases` prende l'elenco dei tenant dall'ultima lettura del
catalogo. Un database di tenant che non risponde rende il risultato Degraded, e i
dati ne nominano l'indice con `unreachable`, `timeout`, `identity`, `schema` o
`credential`. Vedi [gli health check](doc:production#health-checks) per le
regole, e usa `accountOnly: true` per un controllo di readiness con molti tenant.

## Controlli all'avvio

`AddTasselliSingleTenantDatabase`, `AddTasselliTenantDatabases` e
`RequireTenantDatabaseAccess(access)` (che le funzionalità chiamano per i ruoli
che usano) registrano un controllo che viene eseguito prima dell'avvio di
qualsiasi servizio ospitato. L'host rifiuta di avviarsi quando:

- non è registrato alcun router;
- il catalogo non si può leggere;
- `Retention` è richiesto e non c'è una factory di conservazione;
- `Sealer` è richiesto con un database per tenant e non c'è
  `AccountSealerContextFactory`.

Il controllo non apre alcun database di tenant.

## Passate su tutti i database

`TenantDatabasePasses` esegue un delegato per database per il lavoro in
background, come un dispatcher. Ogni proprietario crea la propria istanza e chiama
`RunAsync` dal proprio servizio ospitato:

```csharp
var passes = new TenantDatabasePasses(
    router,
    new TenantDatabasePassesOptions { Parallelism = 4, IdleInterval = TimeSpan.FromSeconds(30) },
    async (database, cancellationToken) =>
    {
        await using DbContext context = await router.OpenAsync(
            database, TenantDatabaseAccess.Application, cancellationToken);
        return await DispatchAsync(context, cancellationToken) > 0;
    },
    logger
);
await passes.RunAsync(stoppingToken);
```

Il delegato risponde se ha trovato lavoro:

| Opzione | Predefinito | Effetto |
| --- | --- | --- |
| `Parallelism` | 4 | database elaborati contemporaneamente (da 1 a 256) |
| `MinimumInterval` | 1 s | base del raddoppio quando non c'è lavoro (la prima attesa è il doppio), e intervallo minimo tra le letture del router che i suggerimenti per indici sconosciuti possono causare |
| `IdleInterval` | 30 s | tetto dell'intervallo, che raddoppia finché un database non trova lavoro; al massimo un giorno |
| `FailureDelay` | 30 s | un database la cui passata lancia un'eccezione viene saltato per questo tempo, suggerimenti compresi; al massimo un giorno |
| `RefreshInterval` | 1 min | ogni quanto `AllAsync` viene riletto; al massimo un giorno |

Un database la cui passata ha trovato lavoro viene rielaborato subito, senza
attesa: una passata che segnala sempre lavoro gira senza pause, quindi segnala
lavoro solo quando la passata ne ha svolto. Un database non esegue mai due
passate contemporaneamente, nemmeno quando il router smette di elencarlo e lo
elenca di nuovo mentre la sua passata è in corso. Una passata fallita viene
registrata solo con il tipo di errore, perché i messaggi delle eccezioni possono
contenere dettagli della connessione. Quando una rilettura elenca un indice null,
negativo o duplicato, oppure `AllAsync` lancia un'eccezione, l'elenco precedente
viene mantenuto e l'errore registrato. Il costo del polling cresce con il numero
di database: con 1 000 database inattivi e un tetto di 30 secondi un nodo esegue
circa 33 passate al secondo, ognuna con le query del proprio proprietario.

## Posta

Con un database per tenant, registra:

```csharp
builder.Services.AddTasselliTenantMailOutboxDispatcher<TenantDb>();
builder.Services.AddTasselliTenantMailErasure();
```

`AddTasselliTenantMailOutboxDispatcher<TContext>` esegue una passata su ogni
database con `TenantDatabasePasses`, un batch limitato per passata, e collega il
suggerimento di lavoro a `TContext`; `ITenantMailOutbox.For(database)` accoda su un
solo database da fuori di una richiesta di tenant. `AddTasselliTenantMailErasure()`
esegue la cancellazione della posta su ogni database e riporta una voce per indice,
come `mail:3`. Entrambe richiedono il ruolo di accesso `Application` e sostituiscono
`AddTasselliMailOutboxDispatcher` e `AddTasselliMailErasure`, che l'avvio rifiuta
accanto a loro, perché il router elenca anche il database degli account. Vedi [il
dispatcher per tenant](doc:background-work#dispatch-the-outbox-of-every-tenant-database).

- Un ID di connessione è unico solo nel suo database. Tasselli passa l'indice di
  ogni elemento alla tua `IMailConnectionAuthority`, alla tua fonte dei token e al
  tuo `IMailAttachmentSource`, e nessuno di loro può cercare in un altro database.
  Vedi [indice del database](doc:connected-mail#database-index).
- Con un database per tenant, il writer rifiuta un elemento, con
  `InvalidOperationException`, su un contesto di tenant che il router non ha
  aperto, perché l'elemento registra il database in cui è stato scritto.

## Suggerimenti di lavoro

`TenantDatabaseWorkHintInterceptor<TRow>` accorcia l'attesa sul nodo che scrive:
quando un salvataggio che ha aggiunto o modificato righe `TRow` viene confermato,
chiede al router l'indice del contesto e chiama `Hint(index)` sulle passate, che
elaborano subito quel database (o quando finisce il salto dopo un errore). Senza
una transazione esplicita il suggerimento arriva dopo `SaveChanges`; dentro una
transazione, dopo il commit e mai dopo un rollback.

```csharp
options.AddInterceptors(new TenantDatabaseWorkHintInterceptor<OutboxRow>(router, passes));
```

Con un database per tenant, i contesti che il router apre applicano ogni
`ConfigureDbContext<TenantDb>`, quindi i suggerimenti che una funzionalità
registra per `TenantDb` sono già presenti.

Un suggerimento non fa mai fallire il salvataggio: quando il router non riesce a
rispondere, o risponde null, non si invia alcun suggerimento. Una transazione
confermata fuori da EF Core non invia suggerimenti. Gli altri nodi si affidano al
polling, quindi lì una scrittura attende fino a `IdleInterval`. Un suggerimento
per un indice che le passate non conoscono ancora fa rileggere `AllAsync` al giro
successivo, al massimo una volta per `MinimumInterval`.
