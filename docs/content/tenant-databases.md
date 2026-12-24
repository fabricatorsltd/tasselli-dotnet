# Route work to tenant databases

`ITenantDatabaseRouter` (package `Tasselli.Tenancy.EntityFrameworkCore`,
namespace `Tasselli.Tenancy`) is how notifications, the audit trail, webhooks
and the mail outbox find the database of a scope, an index or a context. Tasselli
implements it twice: for one database, and for a database per tenant over a
catalog. A host registers one of the two. It cannot implement the interface,
also not in its tests: there, register one database over a test database.

To choose between the layouts, start at
[Keep each tenant's data apart](doc:tenant-isolation).

## One database

```csharp
services.AddDbContextFactory<AppDbContext>(options => options.UseNpgsql(app));
services.AddTasselliSingleTenantDatabase<AppDbContext>(
    sealerContextFactory: provider => provider.GetRequiredService<SealerContextFactory>(),
    retentionContextFactory: provider => provider.GetRequiredService<RetentionContextFactory>()
);
```

The router has one database, index 0, which is also the account database.
`IndexOfAsync` answers 0 for any context. `OpenAsync` opens each access role with
its own factory:

| Access | Factory | Without its own factory |
| --- | --- | --- |
| `Application` | the registered `IDbContextFactory<TContext>` | required |
| `Sealer` | `sealerContextFactory` | uses the application factory and logs a warning once |
| `Retention` | `retentionContextFactory` | throws; retention never connects as the application |

Features register this router themselves when none is registered, so a host that
passes principal factories calls `AddTasselliSingleTenantDatabase` before the
features. A call with principal factories after a router is already registered
throws `InvalidOperationException`.

## A database per tenant

The account database holds what all tenants share: accounts, sessions and the
catalog of tenants. Each tenant database holds the data of one tenant. This
example goes from an empty account database to a tenant that answers.

Prerequisites:

- The packages `Tasselli.Tenancy.Catalog.EntityFrameworkCore`,
  `Tasselli.Authentication.AspNetCore`,
  `Tasselli.Security.DataProtection.EntityFrameworkCore` and your EF Core
  provider.
- Two context types, neither derived from the other, each with migrations that
  you own.
- An [`ISecretProtector`](doc:secret-protection) whose key ring and application
  name are the same in every process: the provisioning process seals the
  connections and the others open them.
- A separate process for provisioning, with its own database login.

### 1. Two contexts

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

`ApplyTasselliTenantCatalog` maps four tables in the account database.
`ApplyTasselliTenantIdentity` maps `tenancy_identity`, one row that says which
tenant a database belongs to. Put it in the first migration of the tenant
context. Outside a tenant the context factory has no database, so give
`dotnet ef` a factory of its own:

```csharp
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

public sealed class TenantDbDesign : IDesignTimeDbContextFactory<TenantDb>
{
    public TenantDb CreateDbContext(string[] args) =>
        new(new DbContextOptionsBuilder<TenantDb>().UseNpgsql("Host=localhost;Database=design").Options);
}
```

Apply the migrations of the account database before you start any process: the
hosts read the catalog at start.

### 2. Register the catalog

Every process calls the same method:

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

`AddTasselliTenantDatabases` registers the router, the tenant scope and an
`IDbContextFactory<TenantDb>` that opens the database of the running tenant.
Outside a tenant it throws `TenantRequiredException`. Call it before the features
that use the router, such as notifications: they register the router for one
database when they find none, and the call then throws. Do not register
`TenantDb` with `AddDbContext`. What all tenants share goes in
`ConfigureDbContext<TenantDb>`; the delegate varies nothing but the connection
string.

### 3. The application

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

The requests, jobs and messages are the ones of
[the tenant scope](doc:tenant-isolation#the-tenant-scope). Before a tenant's work
starts, the router reads its identity row and compares it with the catalog. A
wrong or missing row, or a schema version below `RequiredSchemaVersion`, makes
the tenant unavailable; the others keep working.

A `TenantDb` that you inject belongs to the tenant in which it was first
resolved: a request that enters several tenants creates a context inside each
one, from the factory. A context that is already open keeps its database after
its tenant ended; used inside another tenant, its next command throws
`InvalidOperationException`. EF Core's own logs can name the server and the
database of a tenant.

### 4. Your code for the server

Tasselli runs no DDL and never stores the administrator credential. You write the
code that creates, migrates and opens a tenant database. Keep the server calls
behind an interface of your own:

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

Rules for the three methods:

- Each can run again for the same tenant, because a process can stop between your
  code and the step that records it. `CreateAsync` then sets new passwords and
  returns those.
- Each ends when its token is cancelled. A method that goes on keeps the tenant
  until its lease ends, and can then overwrite what the next run did.
- `CreateAsync` makes an empty database, the logins and their rights. It creates
  no table.
- `MigrateAsync` returns the version the database reached.
- `OpenAsOwnerAsync` opens the same database as `MigrateAsync`, as its owner: the
  role that owns the tables on PostgreSQL, `dbo` or a member of `db_owner` on SQL
  Server. SQL Server hides a table from a login without a right on it, so to a
  weaker login the database of another tenant looks empty and gets migrated.
- An exception stops the tenant. Only its type is reported.

`CreateAsync` needs whatever creates a database and a login on your server, for
example `CREATEDB` and `CREATEROLE` on PostgreSQL.

Every login that the application, the sealer or the retention use needs `SELECT`
and nothing else on `tenancy_identity`, plus the rights their work needs on the
other tables. On PostgreSQL, for the application, after the migrations and as
the owner:

```sql
GRANT CONNECT ON DATABASE tenant_1 TO tenant_1_app;
GRANT USAGE ON SCHEMA public TO tenant_1_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO tenant_1_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO tenant_1_app;
REVOKE INSERT, UPDATE, DELETE ON tenancy_identity FROM tenant_1_app;
```

Revoke `CONNECT` from `PUBLIC` on each tenant database, so that the login of one
tenant cannot open another. With the audit trail, use the grants of
[the audit guide](doc:audit-trail) for its tables instead.

### 5. The provisioning process

Run it where no request reaches it. Its account connection uses a login of its
own, which writes the four catalog tables and reads and adds to the key ring.
With the audit trail registered, every change of a tenant also adds an entry in
the same transaction: `AccountDb` then maps the audit tables, and your partition
resolver accepts the entity type `tasselli.tenant-database` with a partition of
database 0.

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

`PostgresServer` is your implementation of `ITenantServer`. `CreateAsync`
reserves an index, stores the sealed connections, examines the database,
migrates it, writes the identity row, opens it with every role and activates the
tenant. The application then finds the new tenant.

A process that stops half way leaves a tenant that nothing reaches. Call
`CreateAsync` again: it goes on, and repeats the steps from 3 on, so a corrected
host counts. After a process that died, a call answers `Busy` for up to about two
minutes, until its lease ends. The processes that provision need clocks that
agree within seconds. A tenant that is ready is left as it is.

The application login is required. When other processes seal the audit trail or
run its retention, return those connections from `CreateAsync` and require them:

```csharp
builder.Services.AddTasselliTenantProvisioning<AccountDb, TenantDb, TenantDatabaseHost>(options =>
{
    options.RequiredAccess.Add(TenantDatabaseAccess.Sealer);
    options.RequiredAccess.Add(TenantDatabaseAccess.Retention);
});
```

`CreateAsync`, `AdoptAsync` and `MigrateAllAsync` answer a
`TenantProvisioningResult`. `LastStep` is the last step this run completed, so
the one that failed is the next: 1 index reserved, 2 connections stored, 3
database examined, 4 migrated, 5 identity row, 6 opened with every role, 7
ready. A refused creation or adoption reports the last recorded step.
`ErrorType` is null, the type of an exception, the code of an audit error, or one
of these reasons:

| Reason | Meaning |
| --- | --- |
| `Busy`, `LeaseLost` | Another run holds the tenant, or this one lost it |
| `Retired` | The id belongs to a retired tenant |
| `OtherOrigin` | A creation cannot go on with an adoption, nor the reverse |
| `IndexInUse`, `NoIndexLeft` | The index is taken; all 32,767 are used |
| `OtherConnections` | The tenant is adopted already, with other connections |
| `ConnectionMissing` | A role of `RequiredAccess` has no connection |
| `NotEmpty` | The new database has tables and no identity row |
| `IdentityMissing`, `Identity` | No identity row where one is due; the database of another tenant |
| `Schema`, `Unreachable`, `Timeout`, `Credential` | A stored connection opens a database that is behind, or does not open |

The other operations throw `TenantProvisioningException`, whose `Reason` holds
the same words and three more: `NotReady` (the creation has not ended),
`NotSuspended` and `ResealIncomplete`. They throw `TenantUnknownException` for a
tenant that does not exist or was retired.

A creation that goes on after step 3 accepts a database with tables and no
identity row, because a migration can stop half way. It does not notice when your
host then opens such a database of another tenant.

### 6. Operate the tenants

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

**Adopt an existing database.** Nothing in a database without an identity row
proves whose it is, so check the connection before the call. The index is the one
that the data of the database names, if any, such as audit partitions. A wrong
index or id is used up: retire that tenant, and neither is given again. A high
index leaves fewer for later creations, which continue after it. The database
gets the identity table from your `MigrateAsync`. To import data into a new
tenant, create it with `TenantStart.Suspended`, write inside
`RunMaintenanceAsync` and then call `ResumeAsync`.

`AdoptAsync` also calls your `MigrateAsync` and `OpenAsOwnerAsync` with that
index, so both must reach the adopted database. The host above names it
`tenant_3` and grants to `tenant_3_app`: rename the database and create that
login before the call, and pass its connection, or keep in your host a map from
index to names. An adoption of the wrong database that got past step 5 left an
identity row there: delete that row as the owner before the database can be
adopted again.

**Migrate all.** A release that needs a new schema goes in this order:

1. Deploy the provisioning process with the new migrations and run
   `MigrateAllAsync`. The migrations must work with the code still running.
2. Read the results. One database that fails does not stop the others, a
   database without its identity row is not migrated, and a cancelled call gives
   no results. A database that hangs holds one place of `parallelism`.
3. Only then deploy the application with the higher `RequiredSchemaVersion`.

**Suspend and resume.** Every node knows it within `RefreshInterval`, or
`MaximumStaleness` while the catalog cannot be read. See
[what a suspension stops](doc:tenant-databases#background-work-and-suspension).

**Rotate a credential.** Create the new one and keep the old one valid, call
`ReplaceConnectionAsync`, wait longer than `MaximumStaleness` plus your longest
unit of work, then disable the old one. The call checks that the new connection
reaches the database of the tenant before it stores it. For a leaked credential,
disable it first and accept errors until the nodes read the new one.

**Reseal.** Before you remove an old Data Protection key or certificate, run
`ResealAsync`. It goes on after a tenant that fails and throws at the end. Keep
the old key until a call ends without an exception.

**Retire.** Suspend, wait longer than `MaximumStaleness` plus the longest unit of
work, seal and export the audit trail, drop the database, then call
`RetireAsync`. It deletes the stored connections for good and keeps the row: the
id and the index are never used again.

### Restore a backup

A restored database carries the same identity row, so nothing tells two copies
apart. Never run both under one catalog.

**A tenant database.** Suspend the tenant, wait as for a retirement, restore
over the original, then run `MigrateAllAsync` and `ResumeAsync`. A restore older
than `RequiredSchemaVersion` is refused until it is migrated. Run again the
erasures that happened after the backup.

**The account database.** The catalog goes back with it, so do this before you
create any new tenant:

- A tenant created after the backup is missing, and a new creation would take its
  index. Delete the row of `tenancy_identity` in its database, as the owner, and
  adopt it with its old index.
- A suspension or a retirement after the backup is undone. Apply it again.
- A credential rotated after the backup is the old one again. Replace it.

## Background work and suspension

| Work | Suspended tenant |
| --- | --- |
| Requests and `ITenantScope.RunAsync` | Refused |
| Mail, notification and webhook dispatch, and the maintenance inside those passes | Waits, under its own age limits |
| Subject erasure, audit sealing, audit retention | Runs |
| `MigrateAllAsync`, `RunMaintenanceAsync`, health checks | Run |

A tenant whose creation has not ended, and a retired one, are not listed: no
request and no background work reaches them. A pass or an erasure over a tenant
database runs inside that tenant, so your code called from it can use
`IDbContextFactory<TenantDb>`.

## What is where

| Account database | Tenant database |
| --- | --- |
| Data that all tenants share | Data of the tenant |
| Accounts, sessions, access policies, provider grants | |
| API keys, detection, presence, webhook receipts, mail templates | Mail outbox, through the tenant dispatcher |
| Account notifications and audit | Notifications, audit and webhooks of a tenant scope |
| The catalog and the key ring | The identity row |

No foreign key and no transaction spans two databases. Work that must follow a
commit in another one goes through the [outbox](doc:background-work).

A product scope belongs to the tenant with the same id. Set
`TenantCatalogOptions.TenantOfScope` when yours differ; answer null for a scope
of no tenant.

## Logins and connections

| Process | Reads in the catalog | Writes there | In a tenant database |
| --- | --- | --- | --- |
| Application and dispatchers | `tenancy_databases`, `tenancy_connections` | Nothing | Application login |
| Audit sealer | The same, and `tenancy_sealer_connections` | Nothing | Application and sealer logins |
| Audit retention | The same as the application, and `tenancy_retention_connections` | Nothing | Application and retention logins |
| Provisioning | All four | All four | Owner |

`CatalogContextFactory` reads the catalog with a login other than the one of the
account context. A process that seals needs `AccountSealerContextFactory`, and one
that runs retention needs `AccountRetentionContextFactory`: it does not start
without them, and neither role falls back to the application.

Each tenant database has its own pool for each role on each instance:

```text
connections on one server = tenants x roles x pool limit x instances
```

With 300 tenants, one role, a limit of 5 and 3 instances that is 4,500. Set a
small pool limit, such as `Maximum Pool Size`, in the connection strings that
`CreateAsync` returns, and put a connection pooler in front of the server or
spread the tenants over servers. The
[connection limit check](doc:production) compares the sum with each server.

## Catalog outages

Each process keeps a list of the tenants, without their connections in clear, and
reads it again every `RefreshInterval`.

| Option | Default | Range | Meaning |
| --- | --- | --- | --- |
| `RefreshInterval` | 30 s | 1 s to 5 min | How often the catalog is read |
| `MaximumStaleness` | 5 min | twice `RefreshInterval` to 1 h | How long known tenants keep working while it cannot be read |
| `IdentityInterval` | 5 min | 10 s to 1 h | How long the check of a tenant database is valid |

While the catalog cannot be read, known tenants work up to `MaximumStaleness`,
and a tenant that is not in the list is unavailable. After that every tenant is.
Background passes keep their last list; an erasure fails and is run again. A host
does not start while the catalog cannot be read. Sessions are usually in the same
database, so signed-in requests stop earlier.

`CreateDbContextAsync` renews a check older than half of `IdentityInterval`.
`CreateDbContext` cannot read the database: it accepts a check up to the whole
interval and then throws `TenantUnavailableException`, so long jobs use the
asynchronous call.

## Health check

`AddTasselliDatabases` takes the list of tenants from the last read of the
catalog. A tenant database that does not answer makes the result Degraded, and the
data names its index with `unreachable`, `timeout`, `identity`, `schema` or
`credential`. See [the health checks](doc:production#health-checks) for the
rules, and use `accountOnly: true` for a readiness probe with many tenants.

## Start-time checks

`AddTasselliSingleTenantDatabase`, `AddTasselliTenantDatabases` and
`RequireTenantDatabaseAccess(access)` (which features call for the roles they
use) register a check that runs before any hosted service starts. The host
refuses to start when:

- no router is registered;
- the catalog cannot be read;
- `Retention` is required and there is no retention factory;
- `Sealer` is required with a database per tenant and there is no
  `AccountSealerContextFactory`.

The check opens no tenant database.

## Passes over every database

`TenantDatabasePasses` runs one delegate per database for background work such
as a dispatcher or the audit sealer. Each owner creates its own instance and
calls `RunAsync` from its hosted service:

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

The delegate answers whether it found work:

| Option | Default | Effect |
| --- | --- | --- |
| `Parallelism` | 4 | databases passed at the same time (1 to 256) |
| `MinimumInterval` | 1 s | base of the idle doubling (the first idle wait is twice this), and the shortest gap between router reads that hints for unknown indexes can cause |
| `IdleInterval` | 30 s | ceiling of the interval, which doubles while a database finds no work; at most one day |
| `FailureDelay` | 30 s | a database whose pass throws is skipped this long, hints included; at most one day |
| `RefreshInterval` | 1 min | how often `AllAsync` is read again; at most one day |

A database whose pass found work is passed again at once, with no wait: a
pass that always reports work runs without pause, so report work only when a
pass did some. A database never runs two passes at once, even when the router
stops listing it and lists it again while its pass runs. A failing pass is
logged with its error type only, since exception messages can carry
connection details. When a refresh lists a null, negative or duplicate index,
or `AllAsync` throws, the previous list is kept and the error is logged.
Polling cost grows with the number of databases: with 1 000 idle databases and
a 30-second ceiling a node runs about 33 passes per second, each with the
queries of its owner.

## Mail

With a database per tenant, register:

```csharp
builder.Services.AddTasselliTenantMailOutboxDispatcher<TenantDb>();
builder.Services.AddTasselliTenantMailErasure();
```

`AddTasselliTenantMailOutboxDispatcher<TContext>` passes every database with
`TenantDatabasePasses`, one bounded batch per pass, and attaches the work hint to
`TContext`; `ITenantMailOutbox.For(database)` enqueues into one database from
outside a tenant request. `AddTasselliTenantMailErasure()` runs the mail erasure
on every database and reports one entry per index, such as `mail:3`. Both require
the `Application` access role and replace `AddTasselliMailOutboxDispatcher` and
`AddTasselliMailErasure`, which the start refuses next to them, because the
router lists the account database too. See
[the tenant dispatcher](doc:background-work#dispatch-the-outbox-of-every-tenant-database).

- A connection id is unique only within its database. Tasselli passes the index
  of each item to your `IMailConnectionAuthority`, your token source and your
  `IMailAttachmentSource`, and none of them may look in another database. See
  [database index](doc:connected-mail#database-index).
- With a database per tenant, the writer refuses an item, with
  `InvalidOperationException`, on a tenant context that the router did not open,
  since the item records the database it was written to.

## Work hints

`TenantDatabaseWorkHintInterceptor<TRow>` shortens the wait on the node that
writes: when a save that added or changed `TRow` rows commits, it asks the
router for the context's index and calls `Hint(index)` on the passes, which run
that database at once (or when its failure skip ends). Without an explicit
transaction it hints after `SaveChanges`; inside one, after the commit and
never after a rollback.

```csharp
options.AddInterceptors(new TenantDatabaseWorkHintInterceptor<OutboxRow>(router, passes));
```

With a database per tenant, the contexts that the router opens apply every
`ConfigureDbContext<TenantDb>`, so the hints that a feature registers for
`TenantDb` are already on them.

A hint never fails the save: when the router cannot answer, or answers null, no
hint is sent. A transaction committed outside EF Core sends no hint. Other nodes
rely on polling, so a write waits up to `IdleInterval` there. A hint for an index
the passes do not know yet makes the next round read `AllAsync` again, at most
once per `MinimumInterval`.
