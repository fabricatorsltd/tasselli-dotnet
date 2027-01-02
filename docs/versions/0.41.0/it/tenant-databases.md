# Instradare il lavoro verso i database dei tenant

`ITenantDatabaseRouter` (pacchetto `Tasselli.Tenancy.EntityFrameworkCore`,
namespace `Tasselli.Tenancy`) è il modo in cui notifiche, audit trail, webhook e
outbox della posta trovano il database di uno scope, di un indice o di un
contesto. Lo implementa Tasselli, e un host fa una di tre chiamate:

| Il tuo host | Chiamata |
| --- | --- |
| Ha un solo database | [`AddTasselliSingleTenantDatabase`](/tasselli-dotnet/0.41.0/en/tenant-databases#one-database) |
| Ha un database per tenant e non ha ancora un elenco dei tenant | [`AddTasselliTenantDatabases`](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant): Tasselli tiene il catalogo e le connessioni, controlla ogni database e ne crea di nuovi con il tuo codice |
| Ha un database per tenant, un proprio elenco dei tenant e un proprio modo di aprire i loro database | [`AddTasselliTenantDatabaseSource`](/tasselli-dotnet/0.41.0/en/tenant-databases#your-own-list-of-tenants): tu elenchi e apri, Tasselli mantiene le regole |

Un host non può implementare l'interfaccia, nemmeno nei suoi test: lì registra un
solo database su un database di prova.

Per scegliere tra le disposizioni, parti da
[Tenere separati i dati di ogni tenant](/tasselli-dotnet/0.41.0/en/tenant-isolation).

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
factory dei principal o con un indice dopo che un router è già registrato lancia
`InvalidOperationException`.

### Un database tra diversi

Un processo che apre uno solo di più database gli dà l'indice che ha negli altri:

```csharp
services.AddTasselliSingleTenantDatabase<AppDbContext>(1);
```

Le factory seguono l'indice come prima. L'unico database è l'indice 1 ed è il
database degli account di questo processo, `IndexOfAsync` risponde 1, e l'audit trail
accetta le partizioni di azienda di quell'indice (`s1.c-acme`) e rifiuta quelle di
ogni altro. Le partizioni senza prefisso continuano come con l'indice 0, a meno che
sia impostato `AuditPartitionOptions.PrefixedPartitionsOnly`. Chiamalo prima delle
funzionalità, che altrimenti registrano da sole l'indice 0.

**Scegli l'indice prima che il database contenga dati.** Ogni processo che lo apre usa
lo stesso indice, che in seguito non cambia. Un database che lavora già con l'indice 0
resta a 0: anche passare a 1 è un cambio. I dati salvati portano l'indice, e dopo un
cambio:

- la posta in coda e le consegne dei webhook in attesa falliscono, perché il loro
  contenuto non si può leggere;
- i segreti salvati delle sottoscrizioni webhook non si possono leggere;
- i link di disiscrizione già inviati vengono rifiutati;
- i consensi delle caselle e dei calendari collegati non si possono leggere;
- l'audit trail rifiuta le partizioni del vecchio indice.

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
- Un [`ISecretProtector`](/tasselli-dotnet/0.41.0/en/secret-protection) con key ring e nome di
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

    // A schema of its own: a right on your other tables then never covers the catalog.
    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.ApplyTasselliTenantCatalog("tenancy");
}

public sealed class Invoice
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Number { get; set; } = "";
}

public sealed class TenantDb(DbContextOptions<TenantDb> options) : DbContext(options)
{
    public DbSet<Invoice> Invoices => Set<Invoice>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        // Your tables in one schema, the identity table outside it.
        modelBuilder.HasDefaultSchema("app");
        modelBuilder.ApplyTasselliTenantIdentity("tenancy");
    }
}
```

`ApplyTasselliTenantCatalog` mappa quattro tabelle nel database degli account.
`ApplyTasselliTenantIdentity` mappa `tenancy_identity`, una riga che dice a quale
tenant appartiene un database. Mettila nella prima migrazione del contesto del
tenant. Le tabelle di Tasselli stanno nello schema `tenancy` e le tue in un altro,
così [i diritti di un login](/tasselli-dotnet/0.41.0/en/tenant-databases#logins-and-connections) possono
nominare uno schema. Quando un database di tenant ha già le sue tabelle in `public`
o `dbo`, togli `HasDefaultSchema` e l'argomento nel suo contesto, e usa le
istruzioni per quel caso.

Fuori da un tenant la factory dei contesti non ha un database, quindi dai a
`dotnet ef` una factory propria:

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
[scope del tenant](/tasselli-dotnet/0.41.0/en/tenant-isolation#the-tenant-scope). Prima che il lavoro di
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
    // Creates the database and its roles where they are missing, and closes it to the logins of other tenants.
    Task EnsureDatabaseAsync(string database, CancellationToken cancellationToken);
    // Creates the login in that role, or sets the new password on the one that is there.
    Task SetLoginAsync(string database, string role, string login, string password, CancellationToken cancellationToken);
    // The rights of the roles on the tables, safe to run again.
    Task GrantAsync(string database, CancellationToken cancellationToken);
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
        string login = $"{database}_app_a";
        string password = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        await server.EnsureDatabaseAsync(database, cancellationToken);
        await server.SetLoginAsync(database, "app", login, password, cancellationToken);
        return new TenantConnections(server.ConnectionString(database, login, password), null, null);
    }

    public async Task<int> MigrateAsync(TenantTarget target, CancellationToken cancellationToken)
    {
        string database = $"tenant_{target.Index}";
        await using TenantDb tenant = server.OpenAsOwner(database);
        await tenant.Database.MigrateAsync(cancellationToken);
        // After every migration: the new tables have no rights yet.
        await server.GrantAsync(database, cancellationToken);
        // The version this database reached, not the one the code asks for.
        return (await tenant.Database.GetAppliedMigrationsAsync(cancellationToken)).Count();
    }

    public Task<TenantDb> OpenAsOwnerAsync(TenantTarget target, CancellationToken cancellationToken) =>
        Task.FromResult(server.OpenAsOwner($"tenant_{target.Index}"));
}
```

Le istruzioni che `EnsureDatabaseAsync`, `SetLoginAsync` e `GrantAsync` eseguono
sono in [Login e connessioni](/tasselli-dotnet/0.41.0/en/tenant-databases#logins-and-connections).

Regole per i tre metodi:

- Ognuno può essere rieseguito per lo stesso tenant, perché un processo può
  fermarsi tra il tuo codice e il passo che lo registra. `CreateAsync` allora
  imposta nuove password e restituisce quelle.
- Ognuno termina quando il suo token è annullato. Un metodo che continua tiene il
  tenant fino alla fine del lease, e può poi sovrascrivere ciò che ha fatto
  l'esecuzione successiva.
- `CreateAsync` crea un database vuoto, i suoi ruoli e i login. Non crea tabelle.
- `MigrateAsync` concede di nuovo i diritti dopo ogni migrazione, anche quando non
  c'era nulla da migrare, e restituisce la versione che il database ha raggiunto.
  Senza quel passo, su PostgreSQL una tabella nuova è chiusa all'applicazione, e
  `MigrateAllAsync` non segnala errori: non apre il database con i login
  dell'applicazione.
- `OpenAsOwnerAsync` apre lo stesso database di `MigrateAsync`, come suo
  proprietario: il ruolo che possiede le tabelle su PostgreSQL, `dbo` o un membro
  di `db_owner` su SQL Server. SQL Server nasconde una tabella a un login che non
  ha alcun diritto su di essa, quindi a un login più debole il database di un
  altro tenant sembra vuoto e viene migrato.
- I criteri per le password di SQL Server rifiutano una password di sole cifre
  esadecimali, quindi l'esempio usa Base64.

### 5. Il processo di provisioning

Eseguilo dove nessuna richiesta lo raggiunge. La sua connessione agli account usa
un login del ruolo `account_provisioning`, e il suo `ITenantServer` detiene la
credenziale di `tenancy_admin`: nessun altro processo ha l'una o l'altra. Con
l'audit trail registrato, ogni modifica di un tenant aggiunge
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
nuovo `CreateAsync`: prosegue, e ripete i passi dal 3 in poi, quindi valgono un
`MigrateAsync` o un `OpenAsOwnerAsync` corretti. Dopo un processo morto, una
chiamata risponde `Busy` per un massimo di circa due minuti, finché il suo lease
non termina. I processi che fanno provisioning hanno bisogno di orologi concordi
entro pochi secondi. Un tenant pronto resta com'è.

Il tuo `CreateAsync` non viene più chiamato una volta registrato il passo 2. Quando
una connessione che ha restituito è sbagliata, o un ruolo che ora richiedi non ne
ha, ogni chiamata successiva si ferma dopo il passo 5 con `Unreachable` o
`ConnectionMissing`. Correggi il login, memorizza la connessione giusta con
`ReplaceConnectionAsync`, poi chiama di nuovo `CreateAsync`.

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

I tenant che esistono già non ricevono da questo un nuovo login. Per ciascuno crea
il login del sigillatore o della conservazione e memorizza la sua connessione con
`ReplaceConnectionAsync`, prima di avviare il processo che la usa.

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
| `IdInUse` | Un tenant, attivo o ritirato, ha un id diverso solo per le maiuscole o per gli spazi finali |
| `IndexInUse`, `NoIndexLeft` | L'indice è occupato; tutti i 32.767 sono usati |
| `OtherConnections` | Il tenant è già adottato, con altre connessioni |
| `ConnectionMissing` | Un ruolo di `RequiredAccess` non ha una connessione |
| `NotEmpty` | Il nuovo database ha tabelle e nessuna riga di identità |
| `IdentityMissing`, `Identity` | Manca la riga di identità dove dovrebbe esserci; il database è di un altro tenant |
| `Schema`, `Unreachable`, `Timeout`, `Credential` | Una connessione memorizzata apre un database indietro di schema, o non si apre |

Due adozioni eseguite nello stesso momento, con due indici scelti, non vedono l'id
l'una dell'altra: eseguile una dopo l'altra quando gli id sono simili.

Le altre operazioni lanciano `TenantProvisioningException`, il cui `Reason`
contiene le stesse parole e altre tre: `NotReady` (la creazione non è terminata),
`NotSuspended` e `ResealIncomplete`. Lanciano `TenantUnknownException` per un
tenant che non esiste o è stato ritirato.

Una creazione che prosegue dopo il passo 3 accetta un database con tabelle e
senza riga di identità, perché una migrazione può fermarsi a metà. Non si accorge
se il tuo host apre allora un database di un altro tenant in quello stato.

### 6. Gestire i tenant

```csharp
using Microsoft.AspNetCore.DataProtection.KeyManagement;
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

    // The new login exists, and the old one stays valid meanwhile.
    public static Task RotateAsync(
        ITenantProvisioning provisioning, string newConnection, CancellationToken cancellationToken) =>
        provisioning.ReplaceConnectionAsync(
            "team-7", TenantDatabaseAccess.Application, newConnection, cancellationToken);

    // A key under the certificate this process encrypts with, current from that time on.
    public static void AddKey(IServiceProvider services, DateTimeOffset active) =>
        services.GetRequiredService<IKeyManager>().CreateNewKey(active, active.AddDays(90));

    // Only after the tenant was suspended, the wait, the export and the drop
    // of its database: the stored connections are deleted for good.
    public static Task RetireAsync(ITenantProvisioning provisioning, CancellationToken cancellationToken) =>
        provisioning.RetireAsync("team-7", cancellationToken);
}
```

L'ordine dei passi qui sotto conta. Prova ogni procedura su una copia prima di
averne bisogno.

**Adottare un database esistente.** Nulla in un database senza riga di identità
prova di chi sia, e `AdoptAsync` accetta anche quello sbagliato.

1. Fai un backup del database.
2. Fanne quello che il tuo host apre per l'indice. L'host qui sopra apre `tenant_3`
   per l'indice 3: rinomina il database, dopo averlo
   [chiuso](/tasselli-dotnet/0.41.0/en/tenant-databases#close-a-database), oppure tieni nel tuo host una
   mappa dall'indice ai nomi. L'indice è quello che i dati nominano, se ce n'è uno,
   come le partizioni dell'audit. Il database e le sue tabelle devono appartenere al
   login che `OpenAsOwner` usa: nessun altro login può chiuderlo ai login degli
   altri tenant.
3. Con `OpenAsOwner`, leggi un valore che solo questo tenant ha. Fallo prima del
   passo successivo, che lascia entrare nel database il login di questo tenant.
4. Crea i suoi ruoli e un login con `EnsureDatabaseAsync` e `SetLoginAsync`. La
   connessione che passi nomina questo database e questo login.
5. Chiama `AdoptAsync`. Il database riceve la tabella di identità dal tuo
   `MigrateAsync`.
6. Fai un nuovo backup del database. Un backup precedente all'adozione non ha la
   riga di identità, e il suo ripristino richiede una riparazione a mano.

Un indice o un id sbagliato è consumato: ritira quel tenant, e nessuno dei due
verrà dato di nuovo. Un indice alto ne lascia meno per le creazioni successive, che
proseguono dopo di esso. Per importare invece dati in un nuovo tenant, crealo con
`TenantStart.Suspended`, scrivi dentro `RunMaintenanceAsync` e poi chiama
`ResumeAsync`.

**Correggere un'adozione del database sbagliato.** Quando il risultato indica il
passo 4 o uno precedente e `tenancy_identity` in quel database manca o non ha righe,
togli i diritti come nel passo 3 qui sotto, poi adotta il database giusto dal passo
1 dell'adozione in avanti. Dopo il passo 5 `AdoptAsync` non può correggerla:
risponde `IdentityMissing`, oppure `OtherConnections` quando il tenant è pronto.
Nemmeno `RetireAsync` è una via d'uscita, perché consuma l'id. Sposta invece la riga
di identità:

1. Chiama `SuspendAsync`, attendi più di `MaximumStaleness` più la tua unità di
   lavoro più lunga, sigilla ed esporta le chain di audit di questo tenant, le cui
   partizioni iniziano con `s3.`, e ferma il sigillatore, la conservazione e le
   cancellazioni. Quando l'adozione non era terminata, `SuspendAsync` risponde
   `NotReady`: nulla raggiunge ancora quel tenant, quindi prosegui.
2. Nel database sbagliato,
   [togli la riga di identità](/tasselli-dotnet/0.41.0/en/tenant-databases#repair-an-identity-row). Da qui
   in poi ogni processo lo rifiuta al suo prossimo controllo.
3. Nello stesso database, togli i diritti di questo tenant. Su PostgreSQL esegui
   `REVOKE ALL ON DATABASE <name> FROM tenant_3_app, tenant_3_sealer,
   tenant_3_retention;`, su SQL Server esegui `DROP USER` per ogni login del
   tenant. Senza questo passo quel login apre ancora il database dell'altro
   tenant, anche dopo che è stato rinominato, e riceve ogni diritto quando quel
   tenant lo adotta.
4. Fai un backup del database giusto, fanne quello che il tuo host apre per l'indice,
   controlla un valore che solo questo tenant ha, crea i suoi ruoli e il suo login, e
   [scrivi la riga di identità](/tasselli-dotnet/0.41.0/en/tenant-databases#repair-an-identity-row) al suo
   interno.
5. Chiama `MigrateAllAsync`, che concede anche i diritti, poi
   `ReplaceConnectionAsync` per ogni ruolo. Quando l'adozione non era terminata,
   chiama soltanto `AdoptAsync` con le connessioni giuste e termina con il passo 7:
   questo tenant non ha ancora scritto nulla.
6. Il database sbagliato mescola ora le righe di due tenant: tienilo fino al passo 8.
   Fanne un backup e confrontalo con il backup precedente all'adozione. Una riga
   presente in entrambi appartiene all'altro tenant, anche quando i suoi valori sono
   diversi: non copiarla mai. Copia nel database giusto le righe nuove di questo tenant,
   ma nessuna che riguardi una riga dell'altro, come una riga del log di consegna della
   posta. Le chain di audit non si possono unire a un'altra chain: lasciale fuori, e
   conserva l'esportazione del passo 1 quanto l'audit trail, separata dalle esportazioni
   successive, le cui chain possono avere gli stessi nomi.
7. Avvia i processi fermati, chiama `ResumeAsync` e riesegui le cancellazioni avvenute
   dopo l'adozione: hanno agito sul database sbagliato.
8. Restituisci all'altro tenant i suoi dati. Quando, dopo il backup precedente
   all'adozione, solo questo tenant ha scritto nel database sbagliato, ripristina quel
   backup con i passi 3, 4 e 8 del
   [ripristino](/tasselli-dotnet/0.41.0/en/tenant-databases#restore-a-tenant-database). Altrimenti elimina le
   righe che hai copiato e le chain le cui partizioni iniziano con `s3.`, e rimetti a
   posto ogni riga che questo tenant ha modificato o eliminato, tranne posta, notifiche
   e webhook. Quando l'altro tenant ha adottato il suo database, esegui lì le stesse
   cancellazioni. Un backup del database misto contiene i dati di due tenant: tienilo
   solo finché non hai controllato il risultato.

**Migrare tutti.** Un rilascio che richiede uno schema nuovo va in quest'ordine:

1. Distribuisci il processo di provisioning con le nuove migrazioni ed esegui
   `MigrateAllAsync`. Le migrazioni devono funzionare con il codice ancora in
   esecuzione.
2. Leggi i risultati. Un database che fallisce non ferma gli altri, un database
   senza riga di identità non viene migrato e una chiamata annullata non dà
   risultati.
3. Solo allora distribuisci l'applicazione con il `RequiredSchemaVersion` più
   alto.

**Sospendere e riprendere.** Ogni nodo lo sa entro `RefreshInterval`, oppure
entro `MaximumStaleness` mentre il catalogo non si può leggere. Vedi
[cosa ferma una sospensione](/tasselli-dotnet/0.41.0/en/tenant-databases#background-work-and-suspension).

**Ruotare una credenziale.** Usa un secondo login: una nuova password sul login in
uso taglia fuori ogni nodo che ha ancora la vecchia connessione.

1. Crea il login `tenant_7_app_b` nel ruolo di `tenant_7_app_a`. Se esiste già,
   una rotazione precedente non è terminata: usa un terzo nome, ed elimina
   entrambi i login più vecchi nel passo 4.
2. Chiama `ReplaceConnectionAsync`. Controlla che la nuova connessione raggiunga il
   database del tenant prima di memorizzarla.
3. Attendi più di `MaximumStaleness` più la tua unità di lavoro più lunga.
4. Elimina il vecchio login: `DROP ROLE tenant_7_app_a;` su PostgreSQL,
   `DROP USER tenant_7_app_a; DROP LOGIN tenant_7_app_a;` su SQL Server, che rifiuta
   la seconda istruzione finché il login ha una sessione.

**Una credenziale trapelata.** L'ordine conta: un login che vieti conserva le
sessioni che ha aperte, e uno di cui chiudi prima le sessioni si connette di nuovo.

1. Vieta il login: `ALTER ROLE tenant_7_app_a NOLOGIN;` su PostgreSQL,
   `ALTER LOGIN tenant_7_app_a DISABLE;` su SQL Server. Da qui in poi non ottiene
   nuove sessioni, e il tenant diventa non disponibile.
2. Chiudi le sue sessioni, come amministratore del server. Su PostgreSQL esegui
   `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename =
   'tenant_7_app_a';`. Su SQL Server leggi `session_id` da `sys.dm_exec_sessions`
   dove `login_name` è il login, ed esegui `KILL` per ciascuna. Rileggi finché non
   ne resta nessuna.
3. Crea il secondo login e chiama `ReplaceConnectionAsync`. Il tenant risponde di
   nuovo quando i nodi lo hanno letto, entro `RefreshInterval`.
4. Elimina il vecchio login.

**Un key ring trapelato.** Chi ha il database degli account e il certificato
conosce ogni connessione memorizzata, e anche ogni nuova finché la chiave e i
login degli account restano gli stessi. Per questo i tenant vengono per ultimi:

1. Ferma ogni processo. Vieta ogni login del database degli account e ogni login
   di ogni tenant, compresi quelli del sigillatore e della conservazione, e chiudi
   le loro sessioni, con i passi 1 e 2 qui sopra.
2. Crea nuovi login nei ruoli del database degli account, e imposta una nuova password
   su `tenancy_admin` e chiudi le sue sessioni se l'intruso ha raggiunto il processo
   di provisioning. Dai a ogni processo il suo nuovo login, un nuovo certificato in
   `KeyEncryptionCertificate` e il vecchio in `DecryptionCertificates`.
3. Avvia il solo processo di provisioning e chiama `Operations.AddKey` con
   `DateTimeOffset.UtcNow`: nessun altro processo è in esecuzione, quindi a nessuno
   può mancare la chiave. Se `GetAllKeys` di `IKeyManager` ha una chiave che diventa
   attiva più tardi, chiamalo di nuovo con un momento appena successivo a quella:
   l'intruso ha quella chiave, e prenderebbe il posto della tua. Poi riavvia il
   processo, perché può usare ancora la vecchia chiave.
4. Per ogni tenant crea un nuovo login per ogni ruolo che ha una connessione,
   chiama `ReplaceConnectionAsync`, ed elimina il vecchio login.
5. Esegui il passo 4 della procedura successiva. Quando risponde `ResealIncomplete`,
   esegui il passo 4 qui sopra per ogni indice nel log, poi ripeti questo passo. Non
   sigillare di nuovo mentre il vecchio certificato è ancora presente: terrebbe un login
   che l'intruso conosce.
6. Le vecchie chiavi aprono anche tutto il resto che hanno sigillato, compresi i
   segreti delle app di autenticazione e gli hash delle password di ogni persona. Dal
   programma descritto al passo 8 del
   [ripristino del database degli account](/tasselli-dotnet/0.41.0/en/tenant-databases#restore-the-account-database),
   chiama `SetPasswordAsync` con una password casuale dove `HasPasswordAsync` è true, e
   `ResetFactorsAsync` con `FactorResetScope.Totp` per tutti, perché sigilla di nuovo
   anche l'account. Con `AddTasselliProviderGrantStore`, chiama
   `QueueRevocationAsync` di `IProviderGrantStore` per tutti: una concessione soltanto
   sostituita resta valida presso il provider. Sostituisci i segreti dei webhook e
   quelli che protegge il tuo codice.
7. Con `AddTasselliProviderGrantStore`, avvia prima l'applicazione dove non le arriva
   nessuna richiesta, e attendi che nessuna riga di `provider_grants` abbia `State` 1,
   tranne quelle che il log segnala come illeggibili. Le revoche hanno bisogno delle
   vecchie chiavi, e una persona che accede prima riprende la riga, così la vecchia
   concessione non viene mai revocata. Poi avvia ogni processo.
8. L'applicazione accetta ancora un token che l'intruso crea con una vecchia chiave,
   come un [token opaco](/tasselli-dotnet/0.41.0/en/opaque-tokens). Per mettere fine a questo, chiama
   `RevokeAllKeys` di `IKeyManager` con la `CreationDate` della prima chiave che hai
   creato nel passo 3. Controlla con `GetAllKeys` che solo le chiavi del passo 3 non
   siano revocate, chiama `RevokeKey` per ogni altra, e riavvia ogni processo, perché
   uno già in esecuzione può usare le vecchie chiavi ancora per un giorno. Dopo, nulla
   di ciò che è ancora sigillato con quelle si può leggere, come la posta in coda e i
   valori di audit protetti, e Tasselli non ha un'operazione che sigilli tutto di nuovo:
   controlla prima che cosa ti serve ancora.

**Cambiare il certificato di Data Protection.** `ResealAsync` protegge le
connessioni memorizzate con la chiave corrente, e quella chiave può essere ancora
sotto il vecchio certificato: allora la chiamata termina senza eccezioni e non
cambia nulla. Se poi rimuovi il vecchio certificato, nessun processo può più
aprire un tenant, e le password non sono memorizzate altrove.

1. Distribuisci ogni processo, anche quelli che sigillano e conservano, con il nuovo
   certificato in `KeyEncryptionCertificate` e il vecchio in
   `DecryptionCertificates`.
2. Quando nessuno gira più con le vecchie impostazioni, chiama `Operations.AddKey`
   nel processo di provisioning con `DateTimeOffset.UtcNow.AddDays(2)`. Data
   Protection rilegge il key ring almeno una volta al giorno, quindi ogni processo
   conosce la chiave quando diventa corrente. Non renderla corrente subito: un
   processo in esecuzione non la conosce, e dopo la chiamata a `ResealAsync` perde
   ogni tenant finché non viene riavviato.
3. Passati i due giorni riavvia il processo di provisioning e chiama `ResealAsync`.
   Continua dopo un tenant che fallisce e lancia alla fine: ripetilo finché non
   termina senza eccezioni.
4. Verificalo. Avvia il processo di provisioning con il solo nuovo certificato, e con
   `builder.Services.AddDataProtection().DisableAutomaticKeyGeneration()`, e chiama
   ancora una volta `ResealAsync`. Deve aprire ogni connessione memorizzata, quindi
   `ResealIncomplete` significa che una ha ancora bisogno del vecchio certificato:
   torna al passo 3. Senza quell'impostazione, un processo che non può aprire alcuna
   chiave ne aggiunge una propria, che gli altri non conoscono.
5. Solo allora il catalogo può fare a meno del vecchio certificato. Tutto il resto
   che è stato sigillato con una chiave più vecchia non può, come la posta in coda,
   i segreti dei webhook, le concessioni dei provider e i valori protetti
   dell'audit: tieni il vecchio certificato in `DecryptionCertificates` finché
   conservi quei dati, e nel tuo vault finché conservi un backup. Non eliminare mai
   una riga del key ring.

**Ritirare.** Sospendi, attendi più di `MaximumStaleness` più l'unità di lavoro
più lunga, sigilla ed esporta l'audit trail,
[chiudi il database](/tasselli-dotnet/0.41.0/en/tenant-databases#close-a-database), eliminalo con i suoi
login e i suoi ruoli, poi chiama `RetireAsync`. Cancella per sempre le connessioni
memorizzate e conserva la riga: l'id e l'indice non vengono mai più usati.

### Ripristinare il database di un tenant

Un database ripristinato porta la stessa riga di identità, quindi nulla distingue
due copie. Non eseguirle mai entrambe sotto un solo catalogo.

Il [recupero dopo un ripristino](/tasselli-dotnet/0.41.0/en/recovery-after-restore) lavora su un solo database e rifiuta un
host con i database dei tenant, quindi segui i passi qui.

1. Chiama `SuspendAsync` e attendi più di `MaximumStaleness` più l'unità di lavoro
   più lunga.
2. Ferma il sigillatore e la conservazione, e non avviare cancellazioni né
   provisioning: una sospensione non li ferma.
3. Fai un backup del database, se si può ancora leggere. Poi
   [chiudilo](/tasselli-dotnet/0.41.0/en/tenant-databases#close-a-database) e ripristina con lo stesso nome.
   Su PostgreSQL elimina l'originale e ripristina in un database nuovo: un ripristino in
   quello vecchio mantiene ogni tabella che il backup non ha.
4. Restituisci il database a `tenancy_admin`, perché un ripristino può lasciarlo
   all'amministratore che lo ha eseguito: `ALTER DATABASE tenant_7 OWNER TO
   tenancy_admin;` su PostgreSQL, `ALTER AUTHORIZATION ON DATABASE::tenant_7 TO
   tenancy_admin;` su SQL Server. Poi esegui `EnsureDatabaseAsync`, che lo chiude
   ai login degli altri tenant e crea i ruoli che il backup non ha.
5. Su SQL Server, esegui le istruzioni di `SetLoginAsync` per l'utente e per il ruolo,
   per ogni login del tenant, ciascuno con il proprio ruolo: al backup può mancare
   l'utente di un login più recente. `SELECT name FROM sys.server_principals WHERE
   name LIKE 'tenant[_]7[_]%';` li elenca.
6. Chiama `MigrateAllAsync` e leggi i risultati. Controlla la riga di identità, migra
   e concede di nuovo i diritti. `IdentityMissing` o `Identity` significa che il
   backup è più vecchio dell'ultima adozione:
   [ripara la riga](/tasselli-dotnet/0.41.0/en/tenant-databases#repair-an-identity-row) e chiamalo di nuovo.
7. Dentro `RunMaintenanceAsync`, leggi un valore che solo questo tenant ha. Se viene
   rifiutato, riprova dopo cinque secondi: un nodo ricorda per quel tempo un controllo
   fallito. Poi controlla, come amministratore, che nessun altro tenant possa aprire il
   database. Su PostgreSQL `SELECT rolname FROM pg_roles WHERE rolcanlogin AND
   has_database_privilege(rolname, 'tenant_7', 'CONNECT');` elenca solo i login di
   questo tenant, `tenancy_admin` e i superuser. Su SQL Server `EXECUTE AS LOGIN =
   'tenant_8_app_a'; SELECT HAS_DBACCESS('tenant_7'); REVERT;` risponde 0.
8. Togli ciò che non deve partire due volte: posta, notifiche e webhook in attesa al
   momento del backup sono di nuovo in attesa, anche se nel frattempo erano partiti.
9. Riesegui le cancellazioni avvenute dopo il backup, avvia i processi fermati e
   chiama `ResumeAsync`.

### Ripristinare il database degli account

Il catalogo e il key ring tornano indietro con lui, i database dei tenant no. Fino
all'ultimo passo nessun tenant va creato: una creazione prende l'indice di un tenant
che manca, e quel tenant non potrà più riaverlo.

1. Ferma ogni processo, anche l'applicazione.
2. Quando il database danneggiato si può ancora leggere, salva le righe di
   `authentication_audit`, che dicono cosa è cambiato dopo il backup, e quelle di
   `DataProtectionKeys`. Ciò che è stato sigillato con una chiave successiva al
   backup, come la posta in coda in un database di tenant, è perso con quella
   chiave. Data Protection aggiunge una chiave ogni 90 giorni circa: fai ogni volta
   un backup della tabella.
3. Ripristina. Prima che parta qualsiasi processo, inserisci `FriendlyName` e `Xml`
   delle chiavi salvate il cui `FriendlyName` manca, e lascia che sia il server a
   dare l'`Id`: uno salvato può essere già preso. Se il certificato è cambiato dopo
   il backup, rimetti quello vecchio in `DecryptionCertificates` di ogni processo.
4. Su PostgreSQL, esegui di nuovo le istruzioni per il database degli account, come
   suo proprietario o come superuser: un database creato da capo lascia connettere
   ogni login del server, e da qualsiasi altro login danno solo un avviso. Su SQL
   Server, esegui `CREATE USER` e `ALTER ROLE` per ogni login del database degli
   account che lì non ha un utente, e `ALTER USER <name> WITH LOGIN = <name>;` per
   gli altri.
5. Avvia il solo processo di provisioning. Confronta `tenancy_databases` con i
   database sul server, e riporta ogni tenant creato o adottato dopo il backup:
   1. Il suo database dice ancora di chi è, con un hash dell'id e con l'indice.
      Prendi l'id dai tuoi registri e
      [togli la riga di identità](/tasselli-dotnet/0.41.0/en/tenant-databases#repair-an-identity-row) con
      quell'id e quell'indice. Quando nessuna riga viene tolta, il database è di
      un altro tenant: fermati.
   2. Le sue password esistevano solo nella riga di catalogo perduta: impostane una
      nuova per ogni login con `SetLoginAsync`.
   3. Chiama `AdoptAsync` con lo stesso id, lo stesso indice e le nuove connessioni,
      di ogni ruolo che richiedi.
6. Applica di nuovo ciò che è successo ai tenant dopo il backup. Uno sospeso è
   attivo, e uno ritirato è tornato. Una credenziale ruotata è di nuovo quella
   vecchia: imposta una nuova password e chiama `ReplaceConnectionAsync`.
7. Chiama `MigrateAllAsync` e leggi i risultati. `Identity` su un database con hash e
   indice giusti significa che il tenant è stato adottato di nuovo dopo questo
   backup: ripara la sua riga.
8. Gli account sono quelli del backup: una sessione che era stata chiusa è di nuovo
   valida, e una password rubata e poi cambiata funziona di nuovo. Correggili da un
   programma che ha le registrazioni dell'applicazione, costruisce il suo host e non
   lo avvia mai, così non risponde a richieste e non invia nulla:
   1. Chiama `InvalidateSubjectAsync` di `InteractiveSessionService` per ogni soggetto.
   2. Per ogni persona che nel frattempo ha cambiato la password, chiama
      `SetPasswordAsync` di `PasswordCredentialService` con una password casuale: un
      link di reimpostazione da solo lascia valida quella vecchia. Per ognuna che ha
      cambiato un fattore o i codici di recupero, chiama `ResetFactorsAsync` di
      `StrongAuthenticationService` con `FactorResetScope.All`. Quando non puoi sapere
      chi sono, fai entrambe le cose per tutti, la password solo dove
      `HasPasswordAsync` è true. Proseguono con la reimpostazione della password:
      controlla prima il loro indirizzo, che è tornato indietro anch'esso.
   3. Disabilita di nuovo gli account che erano stati disabilitati, revoca di nuovo le
      API key e le concessioni dei provider, applica di nuovo le modifiche alle
      appartenenze e alle policy di accesso, e riesegui le cancellazioni avvenute dopo
      il backup.
   4. Togli la posta e le notifiche che erano in attesa al momento del backup:
      partirebbero di nuovo.
9. Avvia l'applicazione e gli altri processi, e fai un nuovo backup.

### Chiudere un database

Un server rifiuta di rinominare, eliminare o sostituire un database che ha una
sessione, e i pool e l'health check ne tengono aperta qualcuna. Come
amministratore del server, connesso a un altro database, non lasciarne entrare di
nuove e chiudi le altre:

```sql
-- PostgreSQL. After a rename: ALTER DATABASE <name> ALLOW_CONNECTIONS true;
ALTER DATABASE tenant_7 ALLOW_CONNECTIONS false;
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'tenant_7';
```

```sql
-- SQL Server. After a rename: ALTER DATABASE <name> SET MULTI_USER;
ALTER DATABASE tenant_7 SET RESTRICTED_USER WITH ROLLBACK IMMEDIATE;
```

### Riparare una riga di identità

La riga è ciò che impedisce ai dati di un tenant di raggiungerne un altro. Solo le
procedure qui sopra che nominano questa sezione hanno bisogno di cambiarla. Quando
ogni tabella è in un solo schema, scrivi `public` o `dbo` al posto di `tenancy`.

Togli una riga con l'id e l'indice del tenant che dovrebbe nominare:

```sql
-- PostgreSQL, take the identity row away, in the tenant database, as tenancy_admin.
DELETE FROM tenancy.tenancy_identity
WHERE "TenantIdHash" = encode(sha256(convert_to('team-12', 'UTF8')), 'hex')
    AND "Index" = 12;
```

```sql
-- SQL Server 2019 or later, take the identity row away, in the tenant database, as tenancy_admin.
DELETE FROM tenancy.tenancy_identity
WHERE TenantIdHash = LOWER(CONVERT(varchar(64), HASHBYTES('SHA2_256',
        CAST(N'team-12' COLLATE Latin1_General_100_BIN2_UTF8 AS varchar(512))), 2))
    AND [Index] = 12;
```

Una riga significa che il database è quello giusto. Nessuna riga significa che è il
database di un altro tenant, o che uno dei due valori è sbagliato: non cambiare nulla
e scopri quale dei due casi è. Non eliminare mai la riga senza questa condizione.

Per scrivere una riga, leggi prima nel database un valore che solo questo tenant ha:
nient'altro prova ormai di chi sia. Quando il database non ha la tabella
`tenancy_identity`, applica le tue migrazioni come suo proprietario. Poi leggi
`TenantId`, `TenantIdHash` e `InstanceId` dell'indice da `tenancy_databases` nel
database degli account, confronta l'id, e scrivili:

```sql
-- PostgreSQL, write the identity row, in the tenant database, as tenancy_admin.
INSERT INTO tenancy.tenancy_identity
    ("Id", "TenantIdHash", "Index", "InstanceId", "SchemaVersion")
VALUES (1, '<TenantIdHash>', 12, '<InstanceId>', 0);
```

```sql
-- SQL Server, write the identity row, in the tenant database, as tenancy_admin.
INSERT INTO tenancy.tenancy_identity
    (Id, TenantIdHash, [Index], InstanceId, SchemaVersion)
VALUES (1, '<TenantIdHash>', 12, '<InstanceId>', 0);
```

La versione 0 tiene il database fuori uso finché `RequiredSchemaVersion` è più alto,
e fino a quando `MigrateAllAsync` non scrive la versione che ha raggiunto. Un
database che ha una riga con un altro `InstanceId` ha bisogno di entrambe le
istruzioni, in quest'ordine.

## Un tuo elenco dei tenant

Un host che ha già una tabella dei tenant, un pool di connessioni per ognuno e
contesti propri li tiene. Non registra alcun catalogo, e non gli serve altro
pacchetto oltre a `Tasselli.Tenancy.EntityFrameworkCore`. Preferisci il catalogo se
parti da zero: fa di più al posto tuo, come dice la fine di questa sezione.

Scrivi un `ITenantDatabaseSource` e registralo prima delle funzionalità che usano il
router:

```csharp
public sealed class TenantSource(
    IDbContextFactory<AccountDb> accounts, TenantPools pools) : ITenantDatabaseSource
{
    public async ValueTask<IReadOnlyList<TenantDatabaseEntry>> ListAsync(
        CancellationToken cancellationToken)
    {
        await using AccountDb db = await accounts.CreateDbContextAsync(cancellationToken);
        return await db.Tenants
            .Where(tenant => tenant.DatabaseReady)
            .Select(tenant => new TenantDatabaseEntry(tenant.Id, tenant.DatabaseIndex)
            {
                Suspended = !tenant.Enabled,
            })
            .ToListAsync(cancellationToken);
    }

    public async ValueTask<DbContext> OpenAsync(
        TenantDatabaseEntry tenant,
        TenantDatabaseAccess access,
        CancellationToken cancellationToken) =>
        await pools.OpenAsync(tenant.TenantId, access, cancellationToken);

    public string? TenantOf(DbContext context) => (context as RequestDb)?.TenantId;
}

builder.Services.AddTasselliTenantDatabaseSource<AccountDb, TenantSource>();
```

`AccountDb` è il contesto del database degli account, indice 0, preso dalla sua
`IDbContextFactory` registrata. `TenantPools` sta per il codice che hai già. La fonte
è un singleton; registrala tu prima quando le serve una factory propria.

### Che cosa rispondi

- `ListAsync` elenca ogni tenant il cui database è pronto. **Tieni nell'elenco un
  tenant sospeso** e imposta `Suspended`. Una cancellazione, il sealer e la
  conservazione saltano un tenant che manca, e nessun errore te lo dice. Lancia
  un'eccezione quando l'elenco non si può leggere, e non rispondere mai con una parte.
- `OpenAsync` crea un contesto nuovo, con il principal del ruolo di accesso. Può tenere
  ciò che ti serve, come un blocco o una connessione del tuo pool: Tasselli rilascia
  il contesto, e il suo `DisposeAsync` li restituisce. Lancia un'eccezione per
  rifiutare, per esempio mentre cambi le tabelle: si ferma solo quel database, per
  `FailureDelay`, e la passata successiva chiede di nuovo. Rilascia ciò che hai preso
  prima di lanciarla.

  Si apre anche un tenant sospeso, per una cancellazione, il sealer e la conservazione.
  Il tuo codice che contava su un database mancante per escludere un tenant disattivato
  fa il controllo da sé. Una sospensione ferma gli invii quando l'elenco viene riletto,
  al più tardi dopo `RefreshInterval` finché l'elenco si può leggere. Per fermarli
  subito, rileggi la riga in `OpenAsync` e lancia un'eccezione quando è sospesa e
  `tenant.Suspended` è false. Con `tenant.Suspended` true aprilo, o nessuna
  cancellazione lo raggiunge.
- `TenantOf` dice il tenant di un contesto che hai aperto tu, come quello di una
  richiesta, così una notifica, una mail o una voce di audit entra nella sua
  transazione. Leggilo dal contesto, senza una query. Il contesto può avere un tipo
  diverso da quello di `OpenAsync`, e mappa le stesse tabelle di Tasselli.
- `TenantOfScope` porta da uno scope del prodotto a un tenant, di norma quello con lo
  stesso id. Rispondi null se il tuo host non usa gli scope.

### Che cosa controlla Tasselli

Ogni lettura dell'elenco è controllata, e una voce che viola una regola resta esclusa:

- un indice è 1 o più, perché 0 è il database degli account;
- nessun indice e nessun id di tenant compare due volte, nemmeno id che differiscono
  solo per maiuscole o per spazi alla fine;
- un id ha da 1 a 128 caratteri, non è vuoto e non ha caratteri di controllo;
- un indice non passa mai a un secondo tenant, nemmeno quando il primo non c'è più.
  Tasselli lo ricorda fino alla fine del processo; la tua tabella deve ricordarlo per
  sempre, perché i token di disiscrizione e le partizioni dell'audit nominano l'indice;
- un tenant non riceve mai un altro indice, nemmeno quando torna dopo essere sparito.

Gli altri tenant continuano a funzionare, e l'host si avvia. Un tenant che questo
processo conosceva già tiene il suo indice. Di voci nuove che hanno lo stesso indice o
lo stesso id non ne viene presa nessuna, quindi dopo un riavvio possono restare escluse
entrambe. Finché l'elenco non è corretto:

- il tenant di una voce esclusa riceve `TenantUnavailableException`;
- il lavoro su tutti i database non è completo. `AllAsync` elenca l'indice della voce
  dopo gli altri, e aprirlo lancia `TenantUnavailableException`. L'indice -1 sta per le
  voci che non nominano un database proprio, per esempio perché un altro tenant tiene
  quell'indice. Una cancellazione riporta come `Failed` uno store come `mail:4` o
  `mail:-1`: correggi l'elenco e ripetila. Le passate del sigillatore, della
  conservazione e dei dispatcher falliscono solo per quell'indice;
- l'elenco scrive nel log un errore con la regola e l'indice, mai il tenant, e
  [l'health check](/tasselli-dotnet/0.41.0/en/tenant-databases#health-check) è Degraded. Anche ogni passata di
  quell'indice scrive il proprio errore, circa ogni 30 secondi, finché l'elenco non è
  corretto.

Fai rifiutare queste voci al tuo database, con due vincoli di unicità nella tua
tabella: uno sull'indice e uno sull'id del tenant in minuscolo, senza spazi alla fine.
Con Entity Framework Core il secondo sta su una colonna calcolata e salvata:

```csharp
modelBuilder.Entity<Tenant>(tenant =>
{
    tenant.HasIndex(row => row.DatabaseIndex).IsUnique();
    tenant.Property<string>("LowerId")
        .HasMaxLength(128)
        .HasComputedColumnSql("lower(rtrim(\"Id\"))", stored: true);
    tenant.HasIndex("LowerId").IsUnique();
});
```

Un elenco null, o un'eccezione, è un elenco che non si può leggere: l'host non si
avvia, e uno già avviato tiene l'ultimo elenco, come nelle
[interruzioni del catalogo](/tasselli-dotnet/0.41.0/en/tenant-databases#catalog-outages). `RefreshInterval` e
`MaximumStaleness` hanno i valori predefiniti e gli intervalli del catalogo.

L'elenco si legge prima dell'avvio dell'host, quindi in quel momento il database degli
account deve rispondere, anche in un processo a cui prima non serviva. Un tenant che
manca dall'elenco provoca una nuova lettura, al massimo una al secondo in un processo.
Un altro tenant mancante, anche uno appena aggiunto, aspetta la lettura successiva,
quindi la sua prima chiamata può durare un secondo in più. Dopo una lettura fallita
riceve subito `TenantUnavailableException`: riprova.

`AllAsync` restituisce anche i tenant sospesi, e `TenantDatabase` non dice quali lo
sono. Un tuo ciclo che deve escluderli lo chiede alla tua tabella.

Un contesto restituito da `OpenAsync` è rifiutato quando è null, ha il tipo del
contesto degli account, era già stato dato, o secondo `TenantOf` è di un altro tenant.

`ITenantScope.RunAsync` rifiuta un tenant che non è nell'elenco, con
`TenantUnknownException`, e uno sospeso, con `TenantSuspendedException`. Non apre
alcun database.

### Ruoli

L'host parte con il solo ruolo dell'applicazione. Un processo che sigilla l'audit trail
o ne esegue la conservazione dichiara il ruolo e dà la factory del database degli
account; uno senza l'altra ferma l'avvio:

```csharp
builder.Services.AddTasselliTenantDatabaseSource<AccountDb, TenantSource>(options =>
{
    options.Roles.Add(TenantDatabaseAccess.Sealer);
    options.AccountSealerContextFactory = provider =>
        provider.GetRequiredService<AccountSealerContextFactory>();
});
```

`OpenAsync` riceve allora quel ruolo per ogni tenant. Connettiti con il principal del
ruolo: Tasselli non può vedere quale login hai usato, e nulla ripiega su quello
dell'applicazione.

### Che cosa resta a te

- **Interceptor.** Tasselli non aggiunge nulla alle opzioni dei tuoi contesti. Aggiungi
  l'interceptor dell'audit e i suggerimenti di lavoro a entrambi i tipi di contesto, per
  la posta:

  ```csharp
  options.AddInterceptors(provider.GetRequiredService<MailOutboxWorkHintForwarder>());
  ```

  Senza il suggerimento una mail attende la passata successiva, fino a `IdleInterval`.
- **L'identità di un database.** Tasselli non controlla che una connessione raggiunga il
  database del suo tenant. Controllalo in `OpenAsync`, per esempio con una riga che
  nomina il tenant.
- **Richieste.** Nessuna `IDbContextFactory` segue il tenant in corso, e un contesto di
  un tenant usato dentro un altro non è fermato.
- **Provisioning, migrazioni e rotazione** dei database dei tenant.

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
codice chiamato da lì può usare `IDbContextFactory<TenantDb>`. Con un tuo elenco dei
tenant questa factory, `MigrateAllAsync` e `RunMaintenanceAsync` non ci sono; il resto
è uguale.

## Cosa sta dove

| Database degli account | Database del tenant |
| --- | --- |
| Dati che tutti i tenant condividono | Dati del tenant |
| Account, sessioni, policy di accesso, concessioni dei provider | |
| API key, detection, presence, ricevute dei webhook, template di posta | Outbox della posta, tramite il dispatcher per tenant |
| Richieste con una `Idempotency-Key` fuori da un tenant | Richieste con una `Idempotency-Key` in un tenant |
| Notifiche e audit a livello di account | Notifiche, audit e webhook di uno scope di tenant |
| Il catalogo e il key ring | La riga di identità |

Nessuna chiave esterna e nessuna transazione attraversa due database. Il lavoro
che deve seguire un commit in un altro passa dalla
[outbox](/tasselli-dotnet/0.41.0/en/background-work).

Uno scope del prodotto appartiene al tenant con lo stesso id. Imposta
`TenantCatalogOptions.TenantOfScope` quando i tuoi sono diversi; rispondi null per
uno scope di nessun tenant.

## Login e connessioni

I diritti appartengono ai ruoli, e ogni login è membro di uno. Durante una rotazione
un secondo login non ha allora bisogno di permessi propri, e l'eliminazione di un
login non lascia nulla dietro di sé.

Nel database degli account:

| Ruolo | Usato da | Catalogo | Key ring |
| --- | --- | --- | --- |
| `account_app` | Il contesto degli account di ogni processo tranne il provisioning | Legge `tenancy_databases` e `tenancy_connections` | Legge e aggiunge |
| `account_sealer` | L'host sigillatore, per il catalogo e la chain di accesso | Le stesse, e legge `tenancy_sealer_connections` | Nulla |
| `account_retention` | L'host di conservazione, per il catalogo e le sue tabelle dell'audit | Le stesse dell'applicazione, e legge `tenancy_retention_connections` | Nulla |
| `account_provisioning` | Il processo di provisioning | Legge, aggiunge e modifica tutte e quattro, elimina dalle tre tabelle delle connessioni | Legge e aggiunge |

Con l'audit trail registrato, `account_provisioning` vi legge e aggiunge anche voci
dell'audit.

Un processo che non crea mai una chiave, perché chiama
[`DisableAutomaticKeyGeneration()`](/tasselli-dotnet/0.41.0/en/secret-protection#who-may-write-to-the-database),
ha solo bisogno di leggere il key ring: dagli un ruolo suo, senza quell'`INSERT`.

In ogni database di tenant:

| Ruolo | `tenancy_identity` | Le tue tabelle | Tabelle dell'audit | `__EFMigrationsHistory` |
| --- | --- | --- | --- | --- |
| Applicazione | Legge | Legge, aggiunge, modifica, elimina | Legge tutto, aggiunge voci e voci in attesa | Nulla |
| Sigillatore | Legge | Nulla | Legge tutto, elimina le voci in attesa, aggiunge sigilli e checkpoint, aggiunge e modifica le teste delle chain, modifica la ricevuta di un checkpoint | Nulla |
| Conservazione | Legge | Nulla | Legge tutto, elimina voci, voci in attesa, sigilli e checkpoint, aggiunge ritiri, modifica la ricevuta di un ritiro | Nulla |
| Proprietario, `tenancy_admin` | Scrive | Crea e migra | Crea e migra | Scrive |

Che cosa cederebbe un diritto più ampio:

- `tenancy_sealer_connections` e `tenancy_retention_connections` all'applicazione:
  condivide il key ring, quindi potrebbe decifrare quei login, scrivere sigilli ed
  eliminare voci dell'audit. L'host sigillatore e quello di conservazione leggono
  perciò il catalogo con un login proprio, in `CatalogContextFactory`. Senza, non si
  avviano.
- `tenancy_identity` a un qualsiasi login di esecuzione: un'applicazione compromessa
  potrebbe far sembrare giusto il database di un altro tenant.
- `CONNECT` a `PUBLIC` su PostgreSQL, che ogni nuovo database ha: il login di un
  tenant apre il database di un altro.
- Un diritto su tutte le tabelle di uno schema che contiene anche quelle di Tasselli
  e di EF Core: copre la tabella di identità, quelle dell'audit e la cronologia delle
  migrazioni.

L'applicazione ha bisogno anche dei tuoi soliti diritti sulle tue tabelle nel
database degli account, e di quelli della
[guida dell'audit](/tasselli-dotnet/0.41.0/en/audit-trail#grant-database-permissions) per la chain di
accesso. Ogni login può elencare i nomi dei database del suo server, su entrambi i
prodotti: non metterci nomi di clienti.

### Istruzioni per PostgreSQL

Richiedono PostgreSQL 15 o successivo. Su un server più vecchio esegui anche
`REVOKE CREATE ON SCHEMA public FROM PUBLIC` in ogni database. I nomi `accounts` e
`tenant_1` stanno per i tuoi. Il server può scrivere una password nel suo log con
`log_statement` impostato a `ddl` o `all`.

```sql
-- PostgreSQL, on the server, once, as its administrator.
CREATE ROLE tenancy_admin LOGIN CREATEDB CREATEROLE PASSWORD '<password>';
CREATE ROLE account_app NOLOGIN;
CREATE ROLE account_provisioning NOLOGIN;
CREATE ROLE account_sealer NOLOGIN;
CREATE ROLE account_retention NOLOGIN;
-- One login for each process, for example:
CREATE ROLE account_app_a LOGIN PASSWORD '<password>' IN ROLE account_app;
```

```sql
-- PostgreSQL, in the account database, after its migrations, as its owner.
BEGIN;
REVOKE ALL ON DATABASE accounts FROM PUBLIC;
GRANT CONNECT ON DATABASE accounts
    TO account_app, account_provisioning, account_sealer, account_retention;
GRANT USAGE ON SCHEMA tenancy
    TO account_app, account_provisioning, account_sealer, account_retention;
GRANT SELECT ON tenancy.tenancy_databases, tenancy.tenancy_connections
    TO account_app, account_sealer, account_retention;
GRANT SELECT ON tenancy.tenancy_sealer_connections TO account_sealer;
GRANT SELECT ON tenancy.tenancy_retention_connections TO account_retention;
GRANT SELECT, INSERT, UPDATE ON tenancy.tenancy_databases TO account_provisioning;
GRANT SELECT, INSERT, UPDATE, DELETE ON tenancy.tenancy_connections,
    tenancy.tenancy_sealer_connections, tenancy.tenancy_retention_connections
    TO account_provisioning;
GRANT SELECT, INSERT ON "DataProtectionKeys" TO account_app, account_provisioning;
COMMIT;
```

```sql
-- PostgreSQL, with the audit trail in the account database, after the block above.
BEGIN;
GRANT USAGE ON SCHEMA audit TO account_provisioning;
GRANT SELECT, INSERT ON audit.audit_entries, audit.audit_pending TO account_provisioning;
COMMIT;
```

```sql
-- PostgreSQL, EnsureDatabaseAsync, as tenancy_admin, one command each: what is missing, and the REVOKE always.
CREATE DATABASE tenant_1;
REVOKE ALL ON DATABASE tenant_1 FROM PUBLIC;
CREATE ROLE tenant_1_app NOLOGIN;
CREATE ROLE tenant_1_sealer NOLOGIN;
CREATE ROLE tenant_1_retention NOLOGIN;
```

```sql
-- PostgreSQL, SetLoginAsync, on the server, as tenancy_admin.
CREATE ROLE tenant_1_app_a LOGIN PASSWORD '<password>' IN ROLE tenant_1_app;
-- Or, when the login is there already:
ALTER ROLE tenant_1_app_a PASSWORD '<password>';
```

```sql
-- PostgreSQL, GrantAsync, in the tenant database, as tenancy_admin.
BEGIN;
REVOKE ALL ON DATABASE tenant_1 FROM PUBLIC;
GRANT CONNECT ON DATABASE tenant_1 TO tenant_1_app, tenant_1_sealer, tenant_1_retention;
GRANT USAGE ON SCHEMA tenancy TO tenant_1_app, tenant_1_sealer, tenant_1_retention;
GRANT SELECT ON tenancy.tenancy_identity
    TO tenant_1_app, tenant_1_sealer, tenant_1_retention;
GRANT USAGE ON SCHEMA app TO tenant_1_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA app TO tenant_1_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA app TO tenant_1_app;
-- PostgreSQL answers a REVOKE of another login than the owner with a warning only.
DO $$ BEGIN
    IF has_database_privilege('public', current_database(), 'CONNECT') THEN
        RAISE EXCEPTION 'Every login can open this database. Does it belong to tenancy_admin?';
    END IF;
END $$;
COMMIT;
```

```sql
-- PostgreSQL, GrantAsync with the audit trail, after the block above.
BEGIN;
GRANT USAGE ON SCHEMA audit TO tenant_1_app, tenant_1_sealer, tenant_1_retention;
GRANT SELECT, INSERT ON audit.audit_entries, audit.audit_pending TO tenant_1_app;
GRANT SELECT ON audit.audit_seals, audit.audit_chain_heads, audit.audit_checkpoints,
    audit.audit_retirements TO tenant_1_app;
GRANT SELECT ON audit.audit_entries, audit.audit_retirements TO tenant_1_sealer;
GRANT SELECT, DELETE ON audit.audit_pending TO tenant_1_sealer;
GRANT SELECT, INSERT ON audit.audit_seals, audit.audit_checkpoints TO tenant_1_sealer;
GRANT SELECT, INSERT, UPDATE ON audit.audit_chain_heads TO tenant_1_sealer;
GRANT UPDATE ("ExternalReceipt") ON audit.audit_checkpoints TO tenant_1_sealer;
GRANT SELECT, DELETE ON audit.audit_entries, audit.audit_pending, audit.audit_seals,
    audit.audit_checkpoints TO tenant_1_retention;
GRANT SELECT ON audit.audit_chain_heads TO tenant_1_retention;
GRANT SELECT, INSERT ON audit.audit_retirements TO tenant_1_retention;
GRANT UPDATE ("ExternalReceipt") ON audit.audit_retirements TO tenant_1_retention;
COMMIT;
```

Tieni ogni blocco di `GrantAsync` in una sola transazione: così nessuna sessione
vede una tabella con metà dei suoi diritti.

Custodisci `tenancy_admin` come un amministratore del server. Prima di PostgreSQL 16
`CREATEROLE` può impostare la password di ogni login che non è superuser, ed entrare
nei ruoli del database degli account. Dalla 16 in poi raggiunge solo i ruoli che ha
creato.

### Istruzioni per SQL Server

Un diritto su uno schema copre le tabelle che una migrazione successiva aggiunge. Un
login senza un utente in un database non può aprirlo, quindi non c'è nulla da
revocare a `public`.

Custodisci `tenancy_admin` come un amministratore del server anche qui:
`ALTER ANY LOGIN` può impostare la password dei login degli account.

```sql
-- SQL Server, on the server, once, as its administrator.
CREATE LOGIN tenancy_admin WITH PASSWORD = '<password>';
GRANT CREATE ANY DATABASE TO tenancy_admin;
GRANT ALTER ANY LOGIN TO tenancy_admin;
```

```sql
-- SQL Server, in the account database, once, after its first migration, as its owner.
CREATE ROLE account_app;
CREATE ROLE account_provisioning;
CREATE ROLE account_sealer;
CREATE ROLE account_retention;
GRANT SELECT ON OBJECT::tenancy.tenancy_databases
    TO account_app, account_sealer, account_retention;
GRANT SELECT ON OBJECT::tenancy.tenancy_connections
    TO account_app, account_sealer, account_retention;
GRANT SELECT ON OBJECT::tenancy.tenancy_sealer_connections TO account_sealer;
GRANT SELECT ON OBJECT::tenancy.tenancy_retention_connections TO account_retention;
GRANT SELECT, INSERT, UPDATE ON OBJECT::tenancy.tenancy_databases TO account_provisioning;
GRANT SELECT, INSERT, UPDATE, DELETE ON OBJECT::tenancy.tenancy_connections
    TO account_provisioning;
GRANT SELECT, INSERT, UPDATE, DELETE ON OBJECT::tenancy.tenancy_sealer_connections
    TO account_provisioning;
GRANT SELECT, INSERT, UPDATE, DELETE ON OBJECT::tenancy.tenancy_retention_connections
    TO account_provisioning;
GRANT SELECT, INSERT ON OBJECT::dbo.DataProtectionKeys
    TO account_app, account_provisioning;
-- One login for each process, for example:
CREATE LOGIN account_app_a WITH PASSWORD = '<password>';
CREATE USER account_app_a FOR LOGIN account_app_a;
ALTER ROLE account_app ADD MEMBER account_app_a;
```

```sql
-- SQL Server, with the audit trail in the account database, after the block above.
GRANT SELECT, INSERT ON OBJECT::audit.audit_entries TO account_provisioning;
GRANT SELECT, INSERT ON OBJECT::audit.audit_pending TO account_provisioning;
```

```sql
-- SQL Server, EnsureDatabaseAsync, as tenancy_admin, one command each: only what is missing.
CREATE DATABASE tenant_1;
USE tenant_1;
CREATE ROLE tenant_app;
CREATE ROLE tenant_sealer;
CREATE ROLE tenant_retention;
```

```sql
-- SQL Server, SetLoginAsync, in the tenant database, as tenancy_admin.
IF SUSER_ID('tenant_1_app_a') IS NULL
    CREATE LOGIN tenant_1_app_a WITH PASSWORD = '<password>';
ELSE
    ALTER LOGIN tenant_1_app_a WITH PASSWORD = '<password>';
IF DATABASE_PRINCIPAL_ID('tenant_1_app_a') IS NULL
    CREATE USER tenant_1_app_a FOR LOGIN tenant_1_app_a;
ELSE
    ALTER USER tenant_1_app_a WITH LOGIN = tenant_1_app_a;
ALTER ROLE tenant_app ADD MEMBER tenant_1_app_a;
```

```sql
-- SQL Server, GrantAsync, in the tenant database, as tenancy_admin.
SET XACT_ABORT ON;
BEGIN TRANSACTION;
GRANT SELECT ON OBJECT::tenancy.tenancy_identity
    TO tenant_app, tenant_sealer, tenant_retention;
GRANT SELECT, INSERT, UPDATE, DELETE ON SCHEMA::app TO tenant_app;
COMMIT;
```

```sql
-- SQL Server, GrantAsync with the audit trail, after the block above.
SET XACT_ABORT ON;
BEGIN TRANSACTION;
GRANT SELECT, INSERT ON OBJECT::audit.audit_entries TO tenant_app;
GRANT SELECT, INSERT ON OBJECT::audit.audit_pending TO tenant_app;
GRANT SELECT ON OBJECT::audit.audit_seals TO tenant_app;
GRANT SELECT ON OBJECT::audit.audit_chain_heads TO tenant_app;
GRANT SELECT ON OBJECT::audit.audit_checkpoints TO tenant_app;
GRANT SELECT ON OBJECT::audit.audit_retirements TO tenant_app;
GRANT SELECT ON OBJECT::audit.audit_entries TO tenant_sealer;
GRANT SELECT ON OBJECT::audit.audit_retirements TO tenant_sealer;
GRANT SELECT, DELETE ON OBJECT::audit.audit_pending TO tenant_sealer;
GRANT SELECT, INSERT ON OBJECT::audit.audit_seals TO tenant_sealer;
GRANT SELECT, INSERT ON OBJECT::audit.audit_checkpoints TO tenant_sealer;
GRANT SELECT, INSERT, UPDATE ON OBJECT::audit.audit_chain_heads TO tenant_sealer;
GRANT UPDATE (ExternalReceipt) ON OBJECT::audit.audit_checkpoints TO tenant_sealer;
GRANT SELECT, DELETE ON OBJECT::audit.audit_entries TO tenant_retention;
GRANT SELECT, DELETE ON OBJECT::audit.audit_pending TO tenant_retention;
GRANT SELECT, DELETE ON OBJECT::audit.audit_seals TO tenant_retention;
GRANT SELECT, DELETE ON OBJECT::audit.audit_checkpoints TO tenant_retention;
GRANT SELECT ON OBJECT::audit.audit_chain_heads TO tenant_retention;
GRANT SELECT, INSERT ON OBJECT::audit.audit_retirements TO tenant_retention;
GRANT UPDATE (ExternalReceipt) ON OBJECT::audit.audit_retirements TO tenant_retention;
COMMIT;
```

### Tutte le tabelle in uno schema

Un database precedente al catalogo ha spesso tutte le sue tabelle in `public` o
`dbo`. Queste istruzioni prendono il posto del primo blocco di `GrantAsync`, e
nominano ciò che il diritto sull'intero schema non deve coprire. Aggiungi ogni altra
tabella che l'applicazione legge soltanto. Togli le istruzioni dell'audit quando il
database non ne ha le tabelle, e dai al sigillatore e alla conservazione i loro
diritti su di esse come sopra, con questo schema.

```sql
-- PostgreSQL, GrantAsync when every table is in the schema public.
BEGIN;
REVOKE ALL ON DATABASE tenant_1 FROM PUBLIC;
GRANT CONNECT ON DATABASE tenant_1 TO tenant_1_app, tenant_1_sealer, tenant_1_retention;
GRANT USAGE ON SCHEMA public TO tenant_1_app, tenant_1_sealer, tenant_1_retention;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO tenant_1_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO tenant_1_app;
REVOKE ALL ON "__EFMigrationsHistory", tenancy_identity FROM tenant_1_app;
GRANT SELECT ON tenancy_identity TO tenant_1_app, tenant_1_sealer, tenant_1_retention;
-- With the audit trail also these, and the rights of the other two roles as above.
REVOKE ALL ON audit_entries, audit_pending, audit_seals, audit_chain_heads,
    audit_checkpoints, audit_retirements FROM tenant_1_app;
GRANT SELECT, INSERT ON audit_entries, audit_pending TO tenant_1_app;
GRANT SELECT ON audit_seals, audit_chain_heads, audit_checkpoints, audit_retirements
    TO tenant_1_app;
-- PostgreSQL answers a REVOKE of another login than the owner with a warning only.
DO $$ BEGIN
    IF has_database_privilege('public', current_database(), 'CONNECT') THEN
        RAISE EXCEPTION 'Every login can open this database. Does it belong to tenancy_admin?';
    END IF;
END $$;
COMMIT;
```

```sql
-- SQL Server, GrantAsync when every table is in the schema dbo.
SET XACT_ABORT ON;
BEGIN TRANSACTION;
GRANT SELECT ON OBJECT::dbo.tenancy_identity TO tenant_sealer, tenant_retention;
GRANT SELECT, INSERT, UPDATE, DELETE ON SCHEMA::dbo TO tenant_app;
DENY INSERT, UPDATE, DELETE ON OBJECT::dbo.tenancy_identity TO tenant_app;
DENY SELECT, INSERT, UPDATE, DELETE ON OBJECT::dbo.__EFMigrationsHistory TO tenant_app;
-- With the audit trail also these, and the rights of the other two roles as above.
DENY UPDATE, DELETE ON OBJECT::dbo.audit_entries TO tenant_app;
DENY UPDATE, DELETE ON OBJECT::dbo.audit_pending TO tenant_app;
DENY INSERT, UPDATE, DELETE ON OBJECT::dbo.audit_seals TO tenant_app;
DENY INSERT, UPDATE, DELETE ON OBJECT::dbo.audit_chain_heads TO tenant_app;
DENY INSERT, UPDATE, DELETE ON OBJECT::dbo.audit_checkpoints TO tenant_app;
DENY INSERT, UPDATE, DELETE ON OBJECT::dbo.audit_retirements TO tenant_app;
COMMIT;
```

### Pool di connessioni

Ogni database di tenant ha un proprio pool per ogni ruolo su ogni istanza:

```text
connections on one server = tenants x roles x pool limit x instances
```

Con 300 tenant, un ruolo, un limite di 5 e 3 istanze sono 4.500. Imposta un limite
di pool piccolo, come `Maximum Pool Size`, nelle stringhe di connessione che
`CreateAsync` restituisce, e metti un connection pooler davanti al server o
distribuisci i tenant su più server. Il
[controllo del limite di connessioni](/tasselli-dotnet/0.41.0/en/production) confronta la somma con ogni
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
non lo è nessun tenant. Le passate in background conservano l'ultimo elenco. La
conservazione dell'audit legge il catalogo a ogni passata: fallisce l'intera passata,
e la successiva arriva dopo `PassInterval`. Fallisce anche una cancellazione:
rieseguila. Un host non si avvia finché il catalogo non si può leggere. Di solito le
sessioni stanno nello stesso database, quindi le richieste autenticate si fermano
prima.

`CreateDbContextAsync` rinnova un controllo più vecchio di metà di
`IdentityInterval`. `CreateDbContext` non può leggere il database: accetta un
controllo fino all'intero intervallo e poi lancia `TenantUnavailableException`,
quindi i job lunghi usano la chiamata asincrona.

## Health check

`AddTasselliDatabases` prende l'elenco dei tenant dall'ultima lettura del
catalogo. Un database di tenant che non risponde rende il risultato Degraded, e i
dati ne nominano l'indice con `unreachable`, `timeout`, `identity`, `schema` o
`credential`. Con un tuo elenco dei tenant le parole sono `unreachable`, `timeout` e
`refused`, per un'eccezione tua, e `catalog` sta per il tuo elenco. Finché una sua voce
è esclusa, `catalog` è `incomplete`, il suo indice è `left-out` e il risultato è
Degraded, anche con `accountOnly`. Vedi
[gli health check](/tasselli-dotnet/0.41.0/en/production#health-checks) per le
regole, e usa `accountOnly: true` per un controllo di readiness con molti tenant.

## Controlli all'avvio

`AddTasselliSingleTenantDatabase`, `AddTasselliTenantDatabases`,
`AddTasselliTenantDatabaseSource` e `RequireTenantDatabaseAccess(access)` (che le funzionalità chiamano per i ruoli
che usano) registrano un controllo che viene eseguito prima dell'avvio di
qualsiasi servizio ospitato. L'host rifiuta di avviarsi quando:

- non è registrato alcun router;
- il catalogo o il tuo elenco dei tenant non si può leggere;
- `Retention` è richiesto e non c'è una factory di conservazione;
- `Sealer` è richiesto con un database per tenant e non c'è
  `AccountSealerContextFactory`.

Il controllo non apre alcun database di tenant.

## Passate su tutti i database

`TenantDatabasePasses` esegue un delegato per database per il lavoro in
background, come un dispatcher o il sigillatore dell'audit. Ogni proprietario crea la propria istanza e chiama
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
contenere dettagli della connessione. Un database escluso dal
[tuo elenco](/tasselli-dotnet/0.41.0/en/tenant-databases#what-tasselli-checks) fallisce a ogni passata, e gli
altri vengono elaborati. Quando una rilettura elenca un indice null,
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
dispatcher per tenant](/tasselli-dotnet/0.41.0/en/background-work#dispatch-the-outbox-of-every-tenant-database).

- Un ID di connessione è unico solo nel suo database. Tasselli passa l'indice di
  ogni elemento alla tua `IMailConnectionAuthority`, alla tua fonte dei token e al
  tuo `IMailAttachmentSource`, e nessuno di loro può cercare in un altro database.
  Vedi [indice del database](/tasselli-dotnet/0.41.0/en/connected-mail#database-index).
- Con un database per tenant, il writer rifiuta un elemento, con
  `InvalidOperationException`, su un contesto di tenant che il router non ha
  aperto, perché l'elemento registra il database in cui è stato scritto. Con un tuo
  elenco dei tenant accetta anche un contesto di cui `TenantOf` dice il tenant.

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
registra per `TenantDb` sono già presenti. I contesti che apri tu, come con
[un tuo elenco dei tenant](/tasselli-dotnet/0.41.0/en/tenant-databases#your-own-list-of-tenants), hanno
bisogno dell'interceptor nelle loro opzioni.

Un suggerimento non fa mai fallire il salvataggio: quando il router non riesce a
rispondere, o risponde null, non si invia alcun suggerimento. Una transazione
confermata fuori da EF Core non invia suggerimenti. Gli altri nodi si affidano al
polling, quindi lì una scrittura attende fino a `IdleInterval`. Un suggerimento
per un indice che le passate non conoscono ancora fa rileggere `AllAsync` al giro
successivo, al massimo una volta per `MinimumInterval`.
