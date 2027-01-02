# Route work to tenant databases

`ITenantDatabaseRouter` (package `Tasselli.Tenancy.EntityFrameworkCore`,
namespace `Tasselli.Tenancy`) is how notifications, the audit trail, webhooks
and the mail outbox find the database of a scope, an index or a context. Tasselli
implements it, and a host makes one of three calls:

| Your host | Call |
| --- | --- |
| Has one database | [`AddTasselliSingleTenantDatabase`](/tasselli-dotnet/0.41.0/en/tenant-databases#one-database) |
| Has a database per tenant and no list of tenants yet | [`AddTasselliTenantDatabases`](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant): Tasselli keeps the catalog and the connections, checks each database and creates new ones with your code |
| Has a database per tenant, its own list of tenants and its own way to open their databases | [`AddTasselliTenantDatabaseSource`](/tasselli-dotnet/0.41.0/en/tenant-databases#your-own-list-of-tenants): you list and open, Tasselli keeps the rules |

A host cannot implement the interface, also not in its tests: there, register one
database over a test database.

To choose between the layouts, start at
[Keep each tenant's data apart](/tasselli-dotnet/0.41.0/en/tenant-isolation).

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
features. A call with principal factories or an index after a router is already
registered throws `InvalidOperationException`.

### One database out of several

A process that opens only one of several databases gives it the index it has in
the others:

```csharp
services.AddTasselliSingleTenantDatabase<AppDbContext>(1);
```

The factories follow the index as before. The one database is index 1 and the
account database of this process, `IndexOfAsync` answers 1, and the audit trail
accepts the company partitions of that index (`s1.c-acme`) and refuses the ones of
any other. Unprefixed partitions go on as with index 0, unless
`AuditPartitionOptions.PrefixedPartitionsOnly` is set. Call it before the
features, which otherwise register index 0 themselves.

**Choose the index before the database holds data.** Every process that opens it
uses the same index, and it does not change later. A database that already works
with index 0 stays at 0: a move to 1 is such a change. Stored data carries the
index, and after a change:

- queued mail and pending webhook deliveries fail, because their payload cannot be
  read;
- the stored secrets of webhook subscriptions cannot be read;
- the unsubscribe links already sent are refused;
- the consents of connected mailboxes and calendars cannot be read;
- the audit trail refuses the partitions of the old index.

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
- An [`ISecretProtector`](/tasselli-dotnet/0.41.0/en/secret-protection) whose key ring and application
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

`ApplyTasselliTenantCatalog` maps four tables in the account database.
`ApplyTasselliTenantIdentity` maps `tenancy_identity`, one row that says which
tenant a database belongs to. Put it in the first migration of the tenant
context. Tasselli's tables are in the schema `tenancy` and yours in another one,
so that [the rights of a login](/tasselli-dotnet/0.41.0/en/tenant-databases#logins-and-connections) can
name a schema. When a tenant database already has its tables in `public` or `dbo`,
leave `HasDefaultSchema` and the argument out in its context, and use the
statements for that case.

Outside a tenant the context factory has no database, so give `dotnet ef` a
factory of its own:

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
[the tenant scope](/tasselli-dotnet/0.41.0/en/tenant-isolation#the-tenant-scope). Before a tenant's work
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

The statements that `EnsureDatabaseAsync`, `SetLoginAsync` and `GrantAsync` run
are in [Logins and connections](/tasselli-dotnet/0.41.0/en/tenant-databases#logins-and-connections).

Rules for the three methods:

- Each can run again for the same tenant, because a process can stop between your
  code and the step that records it. `CreateAsync` then sets new passwords and
  returns those.
- Each ends when its token is cancelled. A method that goes on keeps the tenant
  until its lease ends, and can then overwrite what the next run did.
- `CreateAsync` makes an empty database, its roles and the logins. It creates no
  table.
- `MigrateAsync` gives the rights again after every migration, also when there was
  nothing to migrate, and returns the version the database reached. Without that
  step a new table is closed to the application on PostgreSQL, and
  `MigrateAllAsync` reports no error: it does not open the database with the
  logins of the application.
- `OpenAsOwnerAsync` opens the same database as `MigrateAsync`, as its owner: the
  role that owns the tables on PostgreSQL, `dbo` or a member of `db_owner` on SQL
  Server. SQL Server hides a table from a login without a right on it, so to a
  weaker login the database of another tenant looks empty and gets migrated.
- The password policy of SQL Server refuses a password of hex digits only, so the
  sample uses Base64.

### 5. The provisioning process

Run it where no request reaches it. Its account connection uses a login of the
role `account_provisioning`, and its `ITenantServer` holds the credential of
`tenancy_admin`: no other process has either.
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
`MigrateAsync` or `OpenAsOwnerAsync` counts. After a process that died, a call
answers `Busy` for up to about two minutes, until its lease ends. The processes
that provision need clocks that agree within seconds. A tenant that is ready is
left as it is.

Your `CreateAsync` is not called again once step 2 is recorded. When a connection
that it returned is wrong, or a role that you require now has none, every later
call stops after step 5 with `Unreachable` or `ConnectionMissing`. Correct the
login, store the right connection with `ReplaceConnectionAsync`, then call
`CreateAsync` again.

The application login is required. When other processes seal the audit trail or
run its retention, return those connections from `CreateAsync` and require them:

```csharp
builder.Services.AddTasselliTenantProvisioning<AccountDb, TenantDb, TenantDatabaseHost>(options =>
{
    options.RequiredAccess.Add(TenantDatabaseAccess.Sealer);
    options.RequiredAccess.Add(TenantDatabaseAccess.Retention);
});
```

The tenants that exist already get no new login from this. For each of them create
the login of the sealer or of the retention and store its connection with
`ReplaceConnectionAsync`, before you start the process that uses it.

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
| `IdInUse` | A tenant, active or retired, has an id that differs only in letter case or in spaces at the end |
| `IndexInUse`, `NoIndexLeft` | The index is taken; all 32,767 are used |
| `OtherConnections` | The tenant is adopted already, with other connections |
| `ConnectionMissing` | A role of `RequiredAccess` has no connection |
| `NotEmpty` | The new database has tables and no identity row |
| `IdentityMissing`, `Identity` | No identity row where one is due; the database of another tenant |
| `Schema`, `Unreachable`, `Timeout`, `Credential` | A stored connection opens a database that is behind, or does not open |

Two adoptions that run at the same moment, with two chosen indexes, do not see each
other's id: run them one after the other when their ids are similar.

The other operations throw `TenantProvisioningException`, whose `Reason` holds
the same words and three more: `NotReady` (the creation has not ended),
`NotSuspended` and `ResealIncomplete`. They throw `TenantUnknownException` for a
tenant that does not exist or was retired.

A creation that goes on after step 3 accepts a database with tables and no
identity row, because a migration can stop half way. It does not notice when your
host then opens such a database of another tenant.

### 6. Operate the tenants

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

The order of the steps below matters. Try each procedure on a copy before you
need it.

**Adopt an existing database.** Nothing in a database without an identity row
proves whose it is, and `AdoptAsync` accepts the wrong one.

1. Back up the database.
2. Make it the one that your host opens for the index. The host above opens
   `tenant_3` for index 3: rename the database, after you
   [closed it](/tasselli-dotnet/0.41.0/en/tenant-databases#close-a-database), or keep in your host a map
   from index to names. The index is the one that the data names, if any, such as
   audit partitions. The database and its tables must belong to the login that
   `OpenAsOwner` uses: no other login can close it to the logins of other tenants.
3. Through `OpenAsOwner`, read a value that only this tenant has. Do it before the
   next step, which lets the login of this tenant into the database.
4. Create its roles and a login with `EnsureDatabaseAsync` and `SetLoginAsync`.
   The connection that you pass names this database and this login.
5. Call `AdoptAsync`. It gets the identity table from your `MigrateAsync`.
6. Back up the database again. A backup from before the adoption has no identity
   row, and a restore of it needs a repair by hand.

A wrong index or id is used up: retire that tenant, and neither is given again. A
high index leaves fewer for later creations, which continue after it. To import
data into a new tenant instead, create it with `TenantStart.Suspended`, write
inside `RunMaintenanceAsync` and then call `ResumeAsync`.

**Correct an adoption of the wrong database.** When the result says step 4 or less
and `tenancy_identity` in that database is missing or has no row, take the rights
away as in step 3 below, then adopt the right database from step 1 of the adoption
on. After step 5 `AdoptAsync` cannot correct it: it answers `IdentityMissing`, or
`OtherConnections` once the tenant is ready. `RetireAsync` is no way out either,
because it uses up the id. Move the identity row instead:

1. Call `SuspendAsync`, wait longer than `MaximumStaleness` plus your longest unit
   of work, seal and export the audit chains of this tenant, whose partitions begin
   with `s3.`, and stop the sealer, the retention and the erasures. When the adoption
   had not ended, `SuspendAsync` answers `NotReady`: nothing reaches that tenant
   yet, so go on.
2. In the wrong database, [take the identity row away](/tasselli-dotnet/0.41.0/en/tenant-databases#repair-an-identity-row).
   From here on every process refuses it at its next check.
3. In the same database, take the rights of this tenant away. On PostgreSQL run
   `REVOKE ALL ON DATABASE <name> FROM tenant_3_app, tenant_3_sealer,
   tenant_3_retention;`, on SQL Server run `DROP USER` for each login of the
   tenant. Without this step that login still opens the database of the other
   tenant, also after a rename, and gets every right when that tenant adopts it.
4. Back up the right database, make it the one your host opens for the index, check a
   value that only this tenant has, create its roles and login, and
   [write the identity row](/tasselli-dotnet/0.41.0/en/tenant-databases#repair-an-identity-row) in it.
5. Call `MigrateAllAsync`, which also gives the rights, then
   `ReplaceConnectionAsync` for each role. When the adoption had not ended, call only
   `AdoptAsync` with the right connections and end with step 7: this tenant wrote
   nothing yet.
6. The wrong database now mixes the rows of two tenants: keep it until step 8. Back it
   up and compare it with the backup from before the adoption. A row that is in both
   belongs to the other tenant, also when its values differ: never copy it. Copy the
   new rows of this tenant to the right database, but none about a row of the other
   one, such as a line of the mail delivery log. Audit chains cannot be joined to
   another chain: leave them out, and keep the export of step 1 as long as the trail,
   apart from later exports, whose chains can have the same names.
7. Start the stopped processes, call `ResumeAsync`, and run again the erasures since
   the adoption: they ran on the wrong database.
8. Give the other tenant its data back. When only this tenant wrote to the wrong
   database since the backup from before the adoption, restore that backup with steps
   3, 4 and 8 of [the restore](/tasselli-dotnet/0.41.0/en/tenant-databases#restore-a-tenant-database).
   Otherwise delete the rows that you copied and the chains whose partitions begin with
   `s3.`, and put back each row that this tenant changed or deleted, except mail,
   notifications and webhooks. Once the other tenant has adopted its database, run the
   same erasures there. A backup of the mixed database holds the data of two tenants:
   keep it only until you have checked the result.

**Migrate all.** A release that needs a new schema goes in this order:

1. Deploy the provisioning process with the new migrations and run
   `MigrateAllAsync`. The migrations must work with the code still running.
2. Read the results. One database that fails does not stop the others, a database
   without its identity row is not migrated, and a cancelled call gives no results.
3. Only then deploy the application with the higher `RequiredSchemaVersion`.

**Suspend and resume.** Every node knows it within `RefreshInterval`, or
`MaximumStaleness` while the catalog cannot be read. See
[what a suspension stops](/tasselli-dotnet/0.41.0/en/tenant-databases#background-work-and-suspension).

**Rotate a credential.** Use a second login: a new password on the login in use
cuts off every node that still has the old connection.

1. Create the login `tenant_7_app_b` in the role of `tenant_7_app_a`. If it exists
   already, an earlier rotation did not end: use a third name, and drop both older
   logins in step 4.
2. Call `ReplaceConnectionAsync`. It checks that the new connection reaches the
   database of the tenant before it stores it.
3. Wait longer than `MaximumStaleness` plus your longest unit of work.
4. Drop the old login: `DROP ROLE tenant_7_app_a;` on PostgreSQL,
   `DROP USER tenant_7_app_a; DROP LOGIN tenant_7_app_a;` on SQL Server, which
   refuses the second one while the login has a session.

**A leaked credential.** The order matters: a login that you forbid keeps the
sessions it has open, and one whose sessions you end first connects again.

1. Forbid the login: `ALTER ROLE tenant_7_app_a NOLOGIN;` on PostgreSQL,
   `ALTER LOGIN tenant_7_app_a DISABLE;` on SQL Server. It gets no new session from
   here on, and the tenant becomes unavailable.
2. End its sessions, as an administrator of the server. On PostgreSQL run `SELECT
   pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'tenant_7_app_a';`.
   On SQL Server read `session_id` from `sys.dm_exec_sessions` where `login_name` is
   the login, and run `KILL` for each. Read again until none is left.
3. Create the second login and call `ReplaceConnectionAsync`. The tenant answers
   again when the nodes have read it, within `RefreshInterval`.
4. Drop the old login.

**A leaked key ring.** A person who has the account database and the certificate
knows every stored connection, and each new one while the key and the account
logins stay the same. So the tenants come last:

1. Stop every process. Forbid each login of the account database and each login of
   every tenant, sealer and retention included, and end their sessions, with steps 1
   and 2 above.
2. Create new logins in the roles of the account database, and set a new password on
   `tenancy_admin` and end its sessions if the intruder reached the provisioning
   process. Give each process its new login, a new certificate in
   `KeyEncryptionCertificate` and the old one in `DecryptionCertificates`.
3. Start the provisioning process alone and call `Operations.AddKey` with
   `DateTimeOffset.UtcNow`: no other process runs, so none can miss the key. If
   `GetAllKeys` of `IKeyManager` has a key that becomes active later, call it again
   with a time just after that one: the intruder has that key, and it would take the
   place of yours. Then start the process again, because it can still use the old one.
4. For each tenant create a new login for each role that has a connection, call
   `ReplaceConnectionAsync`, and drop the old login.
5. Do step 4 of the next procedure. When it answers `ResealIncomplete`, do step 4
   above for each index in the log, then repeat this step. Do not reseal with the old
   certificate in place: that would keep a login that the intruder knows.
6. The old keys open everything else that they sealed, the authenticator secrets and
   the password hashes of every person too. From the program that step 8 of
   [the account restore](/tasselli-dotnet/0.41.0/en/tenant-databases#restore-the-account-database)
   describes, call `SetPasswordAsync` with a random password where `HasPasswordAsync`
   is true, and `ResetFactorsAsync` with `FactorResetScope.Totp` for everyone, because
   it also seals the account again. With `AddTasselliProviderGrantStore`, call
   `QueueRevocationAsync` of `IProviderGrantStore` for everyone: a grant that is only
   replaced stays valid at the provider. Replace the webhook secrets and the secrets
   that your own code protects.
7. With `AddTasselliProviderGrantStore`, first start the application where no request
   reaches it, and wait until no row of `provider_grants` has `State` 1, except one that
   the log reports as unreadable. The revocations need the old keys, and a person who
   signs in earlier takes the row back, so that the old grant is never revoked. Then
   start every process.
8. The application still accepts a token that the intruder makes with an old key, such
   as an [opaque token](/tasselli-dotnet/0.41.0/en/opaque-tokens). To end that, call `RevokeAllKeys` of
   `IKeyManager` with the `CreationDate` of the first key that you made in step 3.
   Check with `GetAllKeys` that only the keys of step 3 are not revoked, call
   `RevokeKey` for any other, and start every process again, because a running one can
   use the old keys for another day. Nothing that is still sealed with them can be read
   after that, such as queued mail and protected audit values, and Tasselli has no
   operation that seals it all again: look first at what you still need.

**Change the Data Protection certificate.** `ResealAsync` protects the stored
connections with the current key, and that key can still be under the old
certificate: then a reseal ends without an exception and changes nothing. If you
then remove the old certificate, no process can open a tenant any more, and the
passwords are stored nowhere else.

1. Deploy every process, also the ones that seal and retain, with the new
   certificate in `KeyEncryptionCertificate` and the old one in
   `DecryptionCertificates`.
2. When none runs with the old settings any more, call `Operations.AddKey` in the
   provisioning process with `DateTimeOffset.UtcNow.AddDays(2)`. Data Protection
   reads the key ring again at least once a day, so every process knows the key when
   it becomes current. Do not make it current at once: a running process does not
   know it, and after the reseal it loses every tenant until it is started again.
3. After the two days start the provisioning process again and call `ResealAsync`.
   It goes on after a tenant that fails and throws at the end: repeat it until it
   ends without an exception.
4. Prove it. Start the provisioning process with the new certificate only, and with
   `builder.Services.AddDataProtection().DisableAutomaticKeyGeneration()`, and call
   `ResealAsync` once more. It has to open every stored connection, so
   `ResealIncomplete` means that one still needs the old certificate: go back to
   step 3. Without that setting, a process that can open no key adds one of its
   own, which the others do not know.
5. Only then can the catalog do without the old certificate. Everything else that
   was sealed with an older key cannot, such as queued mail, webhook secrets,
   provider grants and protected audit values: keep the old certificate in
   `DecryptionCertificates` as long as you keep such data, and in your vault as
   long as you keep a backup. Never delete a row of the key ring.

**Retire.** Suspend, wait longer than `MaximumStaleness` plus the longest unit of
work, seal and export the audit trail,
[close the database](/tasselli-dotnet/0.41.0/en/tenant-databases#close-a-database), drop it, its logins
and its roles, then call `RetireAsync`. It deletes the stored connections for good
and keeps the row: the id and the index are never used again.

### Restore a tenant database

A restored database carries the same identity row, so nothing tells two copies
apart. Never run both under one catalog.

The [recovery after a restore](/tasselli-dotnet/0.41.0/en/recovery-after-restore) works on one database and refuses a host
with tenant databases, so follow the steps here.

1. Call `SuspendAsync` and wait longer than `MaximumStaleness` plus the longest
   unit of work.
2. Stop the sealer and the retention, and start no erasure and no provisioning: a
   suspension does not stop them.
3. Back up the database if it can still be read. Then
   [close it](/tasselli-dotnet/0.41.0/en/tenant-databases#close-a-database) and restore under the same name.
   On PostgreSQL drop the original and restore into a new database: a restore into the
   old one keeps every table that the backup does not have.
4. Give the database back to `tenancy_admin`, because a restore can leave it with
   the administrator who ran it: `ALTER DATABASE tenant_7 OWNER TO tenancy_admin;`
   on PostgreSQL, `ALTER AUTHORIZATION ON DATABASE::tenant_7 TO tenancy_admin;` on
   SQL Server. Then run `EnsureDatabaseAsync`, which closes it to the logins of
   other tenants and creates the roles that the backup does not have.
5. On SQL Server, run the user and role statements of `SetLoginAsync` for each login of
   the tenant, with its own role: the backup can have no user for a newer one. `SELECT
   name FROM sys.server_principals WHERE name LIKE 'tenant[_]7[_]%';` lists them.
6. Call `MigrateAllAsync` and read the results. It checks the identity row, migrates,
   and gives the rights again. `IdentityMissing` or `Identity` means that the backup
   is older than the last adoption:
   [repair the row](/tasselli-dotnet/0.41.0/en/tenant-databases#repair-an-identity-row) and call it again.
7. Inside `RunMaintenanceAsync`, read a value that only this tenant has. If it is
   refused, try again after five seconds: a node remembers a failed check that long.
   Then check, as an administrator, that no other tenant can open the database. On
   PostgreSQL `SELECT rolname FROM pg_roles WHERE rolcanlogin AND
   has_database_privilege(rolname, 'tenant_7', 'CONNECT');` lists only the logins of
   this tenant, `tenancy_admin` and the superusers. On SQL Server `EXECUTE AS LOGIN =
   'tenant_8_app_a'; SELECT HAS_DBACCESS('tenant_7'); REVERT;` answers 0.
8. Remove what must not go out twice: mail, notifications and webhooks that were
   waiting when the backup was made wait again, also when they were sent since.
9. Run again the erasures that happened after the backup, start the stopped
   processes and call `ResumeAsync`.

### Restore the account database

The catalog and the key ring go back with it, and the tenant databases do not.
Until the last step no tenant may be created: a creation takes the index of a
tenant that is missing, and that tenant can never have it back.

1. Stop every process, the application too.
2. When the damaged database can still be read, save the rows of
   `authentication_audit`, which tell what changed since the backup, and of
   `DataProtectionKeys`. What was sealed with a key from after the backup, such as
   mail queued in a tenant database, is lost with that key. Data Protection adds a
   key about every 90 days: back up the table each time.
3. Restore. Before any process starts, insert `FriendlyName` and `Xml` of the
   saved keys whose `FriendlyName` is missing, and let the server give the `Id`: a
   saved one can be taken. If the certificate changed after the backup, put the
   old one back in `DecryptionCertificates` of every process.
4. On PostgreSQL, run the statements for the account database again, as its owner or
   a superuser: a database that was created anew lets every login of the server
   connect, and from any other login they only give a warning. On SQL Server, run
   `CREATE USER` and `ALTER ROLE` for each login of the account database that has no
   user there, and `ALTER USER <name> WITH LOGIN = <name>;` for the others.
5. Start the provisioning process alone. Compare `tenancy_databases` with the
   databases on the server, and bring back each tenant that was created or adopted
   after the backup:
   1. Its database still says whose it is, as a hash of the id and the index. Take
      the id from your own records and
      [take the identity row away](/tasselli-dotnet/0.41.0/en/tenant-databases#repair-an-identity-row)
      with that id and that index. When no row is taken, the database belongs to
      another tenant: stop.
   2. Its passwords existed only in the lost catalog row: set a new one for each
      login with `SetLoginAsync`.
   3. Call `AdoptAsync` with the same id, the same index and the new connections,
      of every role that you require.
6. Apply again what happened to the tenants after the backup. A suspended one is
   active, and a retired one is back. A credential that was rotated is the old one
   again: set a new password and call `ReplaceConnectionAsync`.
7. Call `MigrateAllAsync` and read the results. `Identity` on a database whose hash
   and index are right means that the tenant was adopted again after this backup:
   repair its row.
8. The accounts are the ones of the backup: a session that was ended is live again,
   and a stolen password that was changed since works again. Correct them from a
   program that has the registrations of the application, builds its host and never
   runs it, so that it answers no request and sends nothing:
   1. Call `InvalidateSubjectAsync` of `InteractiveSessionService` for every subject.
   2. For each person who changed the password since, call `SetPasswordAsync` of
      `PasswordCredentialService` with a random one: a reset link alone leaves the old
      one valid. For each who changed a factor or the recovery codes, call
      `ResetFactorsAsync` of `StrongAuthenticationService` with `FactorResetScope.All`.
      When you cannot tell who they are, do both for everyone, the password only where
      `HasPasswordAsync` is true. They go on with a password reset: check their address
      first, which went back too.
   3. Disable again the accounts that were disabled, revoke again the API keys and the
      provider grants, apply again the changes of memberships and access policies, and
      run again the erasures that happened after the backup.
   4. Remove the mail and the notifications that were waiting when the backup was
      made: they would go out again.
9. Start the application and the other processes, and make a new backup.

### Close a database

A server refuses to rename, drop or replace a database that has a session, and the
pools and the health check keep some open. As an administrator of the server,
connected to another database, let no new one in and end the others:

```sql
-- PostgreSQL. After a rename: ALTER DATABASE <name> ALLOW_CONNECTIONS true;
ALTER DATABASE tenant_7 ALLOW_CONNECTIONS false;
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'tenant_7';
```

```sql
-- SQL Server. After a rename: ALTER DATABASE <name> SET MULTI_USER;
ALTER DATABASE tenant_7 SET RESTRICTED_USER WITH ROLLBACK IMMEDIATE;
```

### Repair an identity row

The row is what stops the data of one tenant from reaching another. Only the
procedures above that name this section need to change it. When every table is in
one schema, write `public` or `dbo` in place of `tenancy`.

Take a row away with the id and the index of the tenant that it should name:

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

One row is the right database. No row means that it is the database of another
tenant, or that one of the two values is wrong: change nothing and find out which.
Never delete the row without this condition.

To write a row, first read a value in the database that only this tenant has:
nothing else proves whose it is now. When the database has no table
`tenancy_identity`, apply your migrations as its owner. Then read `TenantId`,
`TenantIdHash` and `InstanceId` of the index from `tenancy_databases` in the
account database, compare the id, and write them:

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

The version 0 keeps the database out of use while `RequiredSchemaVersion` is
higher, until `MigrateAllAsync` writes the version it reached. A database that has
a row with another `InstanceId` needs both statements, in this order.

## Your own list of tenants

A host that already has a table of tenants, a connection pool for each and
contexts of its own keeps them. It registers no catalog, and needs no package
other than `Tasselli.Tenancy.EntityFrameworkCore`. Prefer the catalog when you
start from nothing: it does more for you, as the end of this section says.

Write an `ITenantDatabaseSource` and register it before the features that use the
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

`AccountDb` is the context of the account database, index 0, from its registered
`IDbContextFactory`. `TenantPools` stands for the code you have. The source is a
singleton; register it yourself first when it needs a factory of its own.

### What you answer

- `ListAsync` lists every tenant whose database is ready. **Keep a suspended tenant
  in the list** and set `Suspended`. An erasure, the sealer and the retention pass
  over a tenant that is missing, and no error tells you. Throw when the list cannot
  be read, and never answer with a part of it.
- `OpenAsync` creates a new context, as the principal of the access role. It can hold
  what you need, such as a lock or a connection of your pool: Tasselli disposes the
  context, and its `DisposeAsync` gives them back. Throw to refuse, for example while
  you change the tables: that database alone stops, for `FailureDelay`, and the next
  pass asks again. Release what you took before you throw.

  A suspended tenant is opened too, for an erasure, the sealer and the retention. Code
  of yours that relied on a missing database to leave out a disabled tenant checks for
  itself. A suspension stops dispatch when the list is read again, after
  `RefreshInterval` at the latest while the list can be read. To stop it at once, read
  the row again in `OpenAsync` and throw when it is suspended and `tenant.Suspended` is
  false. With `tenant.Suspended` true open it, or no erasure reaches it.
- `TenantOf` names the tenant of a context that you opened yourself, such as the one
  of a request, so that a notification, a mail or an audit entry goes in its
  transaction. Read it from the context, without a query. The context may have
  another type than the one of `OpenAsync`, and maps the same Tasselli tables.
- `TenantOfScope` maps a product scope to a tenant, by default the one with the same
  id. Answer null when your host uses no scopes.

### What Tasselli checks

Every read of the list is checked, and an entry that breaks a rule is left out:

- an index is 1 or more, because 0 is the account database;
- no index and no tenant id is listed twice, also not ids that differ only in case or
  in spaces at the end;
- an id has 1 to 128 characters, is not blank and has no control characters;
- an index never goes to a second tenant, also after the first one is gone. Tasselli
  remembers this until the process ends; your table must remember it for ever, because
  unsubscribe tokens and audit partitions name the index;
- a tenant never gets another index, also when it comes back after it was gone.

The other tenants keep working, and the host starts. A tenant that this process already
knew keeps its index. Of new entries that share an index or an id none is taken, so
after a restart both can be left out. Until the list is right:

- the tenant of an entry left out gets `TenantUnavailableException`;
- work over every database is not complete. `AllAsync` lists the index of the entry
  after the others, and opening it throws `TenantUnavailableException`. Index -1 stands
  for entries that name no database of their own, for example because another tenant
  keeps the index. An erasure reports a store such as `mail:4` or `mail:-1` as `Failed`:
  correct the list and run it again. The passes of the sealer, the retention and the
  dispatchers fail for that index alone;
- the list logs one error with the rule and the index, never the tenant, and
  [the health check](/tasselli-dotnet/0.41.0/en/tenant-databases#health-check) is Degraded. Each pass of that
  index also logs its own error, about every 30 seconds, until the list is right.

Let your database refuse such entries, with two unique constraints in your own table:
one on the index and one on the tenant id in lower case, without spaces at the end. With
Entity Framework Core a stored computed column carries the second one:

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

A null list, or an exception, is a list that cannot be read: the host does not start,
and a running one keeps the last list, as in
[catalog outages](/tasselli-dotnet/0.41.0/en/tenant-databases#catalog-outages). `RefreshInterval` and
`MaximumStaleness` have the defaults and the ranges of the catalog.

The list is read before the host starts, so the account database must answer then, also
in a process that did not need it before. A tenant that is missing from the list causes
one new read, at most one each second in a process. Another missing tenant, also one
you just added, waits for the next read, so its first call can take a second longer.
After a read that failed it gets `TenantUnavailableException` at once: try again.

`AllAsync` also answers suspended tenants, and `TenantDatabase` does not say which ones
are. Your own loop over it asks your table when it must leave them out.

A context that `OpenAsync` answers is refused when it is null, has the type of the
account context, was given before, or belongs to another tenant according to
`TenantOf`.

`ITenantScope.RunAsync` refuses a tenant that is not in the list, with
`TenantUnknownException`, and a suspended one, with `TenantSuspendedException`. It
opens no database.

### Roles

The host starts with the application role only. A process that seals the audit trail
or runs its retention declares the role and gives the factory of the account
database; one without the other stops the start:

```csharp
builder.Services.AddTasselliTenantDatabaseSource<AccountDb, TenantSource>(options =>
{
    options.Roles.Add(TenantDatabaseAccess.Sealer);
    options.AccountSealerContextFactory = provider =>
        provider.GetRequiredService<AccountSealerContextFactory>();
});
```

`OpenAsync` then gets that role for each tenant. Connect as the principal of the role:
Tasselli cannot see which login you used, and nothing falls back to the application.

### What stays with you

- **Interceptors.** Tasselli adds nothing to the options of your contexts. Add the
  audit interceptor and the work hints to both context types, for mail:

  ```csharp
  options.AddInterceptors(provider.GetRequiredService<MailOutboxWorkHintForwarder>());
  ```

  Without the hint a mail waits for the next pass, up to `IdleInterval`.
- **The identity of a database.** Tasselli does not check that a connection reaches the
  database of its tenant. Check it in `OpenAsync`, for example against a row that names
  the tenant.
- **Requests.** No `IDbContextFactory` follows the running tenant, and a context of one
  tenant used inside another is not stopped.
- **Provisioning, migrations and rotation** of the tenant databases.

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
`IDbContextFactory<TenantDb>`. With your own list of tenants there is no such
factory, `MigrateAllAsync` or `RunMaintenanceAsync`; the rest is the same.

## What is where

| Account database | Tenant database |
| --- | --- |
| Data that all tenants share | Data of the tenant |
| Accounts, sessions, access policies, provider grants | |
| API keys, detection, presence, webhook receipts, mail templates | Mail outbox, through the tenant dispatcher |
| Requests with an `Idempotency-Key` outside a tenant | Requests with an `Idempotency-Key` in a tenant |
| Account notifications and audit | Notifications, audit and webhooks of a tenant scope |
| The catalog and the key ring | The identity row |

No foreign key and no transaction spans two databases. Work that must follow a
commit in another one goes through the [outbox](/tasselli-dotnet/0.41.0/en/background-work).

A product scope belongs to the tenant with the same id. Set
`TenantCatalogOptions.TenantOfScope` when yours differ; answer null for a scope
of no tenant.

## Logins and connections

The rights belong to roles, and each login is a member of one. A second login
during a rotation then needs no grant of its own, and dropping a login leaves
nothing behind.

In the account database:

| Role | Used by | Catalog | Key ring |
| --- | --- | --- | --- |
| `account_app` | The account context of every process except provisioning | Reads `tenancy_databases` and `tenancy_connections` | Reads and adds |
| `account_sealer` | The sealer host, for the catalog and the access chain | The same, and reads `tenancy_sealer_connections` | Nothing |
| `account_retention` | The retention host, for the catalog and its audit tables | The same as the application, and reads `tenancy_retention_connections` | Nothing |
| `account_provisioning` | The provisioning process | Reads, adds and changes all four, deletes from the three tables of connections | Reads and adds |

With the audit trail registered, `account_provisioning` also reads and adds audit
entries there.

A process that never creates a key, because it calls
[`DisableAutomaticKeyGeneration()`](/tasselli-dotnet/0.41.0/en/secret-protection#who-may-write-to-the-database),
needs only to read the key ring: give it a role of its own without that `INSERT`.

In each tenant database:

| Role | `tenancy_identity` | Your tables | Audit tables | `__EFMigrationsHistory` |
| --- | --- | --- | --- | --- |
| Application | Reads | Reads, adds, changes, deletes | Reads all, adds entries and pending entries | Nothing |
| Sealer | Reads | Nothing | Reads all, deletes pending entries, adds seals and checkpoints, adds and changes chain heads, changes the receipt of a checkpoint | Nothing |
| Retention | Reads | Nothing | Reads all, deletes entries, pending entries, seals and checkpoints, adds retirements, changes the receipt of a retirement | Nothing |
| Owner, `tenancy_admin` | Writes | Creates and migrates | Creates and migrates | Writes |

What a wider right would give away:

- `tenancy_sealer_connections` and `tenancy_retention_connections` to the
  application: it shares the key ring, so it could decrypt those logins, write
  seals and delete audit entries. The sealer and the retention host therefore read
  the catalog with a login of their own, in `CatalogContextFactory`. Without it they
  do not start.
- `tenancy_identity` to any runtime login: a compromised application could make the
  database of another tenant look right.
- `CONNECT` to `PUBLIC` on PostgreSQL, which every new database has: the login of
  one tenant opens the database of another.
- A right on all tables of a schema that also holds the tables of Tasselli and EF
  Core: it covers the identity table, the audit tables and the migration history.

The application also needs your usual rights on your own tables in the account
database, and the ones of
[the audit guide](/tasselli-dotnet/0.41.0/en/audit-trail#grant-database-permissions) for the access chain.
Any login can list the names of the databases on its server, on both products: keep
the names of customers out of them.

### Statements for PostgreSQL

These need PostgreSQL 15 or later. On an older server also run `REVOKE CREATE ON
SCHEMA public FROM PUBLIC` in every database. The names `accounts` and `tenant_1`
stand for yours. The server can write a password to its log with `log_statement`
set to `ddl` or `all`.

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

Keep each block of `GrantAsync` in one transaction: no session then sees a table
with half of its rights.

Guard `tenancy_admin` like an administrator of the server. Before PostgreSQL 16
`CREATEROLE` can set the password of every login that is not a superuser, and join
the roles of the account database. From 16 on it reaches only the roles that it
made.

### Statements for SQL Server

A right on a schema covers the tables that a later migration adds. A login without
a user in a database cannot open it, so there is nothing to revoke from `public`.

Guard `tenancy_admin` like an administrator of the server here too: `ALTER ANY
LOGIN` can set the password of the account logins.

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

### Every table in one schema

A database from before the catalog often has all its tables in `public` or `dbo`.
These statements take the place of the first block of `GrantAsync`, and name what
the right on the whole schema must not cover. Add every other table that the
application only reads. Leave the audit statements out when the database has no
audit tables, and give the sealer and the retention their rights on them as above,
with this schema.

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

### Connection pools

Each tenant database has its own pool for each role on each instance:

```text
connections on one server = tenants x roles x pool limit x instances
```

With 300 tenants, one role, a limit of 5 and 3 instances that is 4,500. Set a
small pool limit, such as `Maximum Pool Size`, in the connection strings that
`CreateAsync` returns, and put a connection pooler in front of the server or
spread the tenants over servers. The
[connection limit check](/tasselli-dotnet/0.41.0/en/production) compares the sum with each server.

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
Background passes keep their last list. The audit retention reads the catalog at
each pass: the whole pass fails, and the next one comes after `PassInterval`. An
erasure fails too: run it again. A host does not start while the catalog cannot be
read. Sessions are usually in the same database, so signed-in requests stop
earlier.

`CreateDbContextAsync` renews a check older than half of `IdentityInterval`.
`CreateDbContext` cannot read the database: it accepts a check up to the whole
interval and then throws `TenantUnavailableException`, so long jobs use the
asynchronous call.

## Health check

`AddTasselliDatabases` takes the list of tenants from the last read of the
catalog. A tenant database that does not answer makes the result Degraded, and the
data names its index with `unreachable`, `timeout`, `identity`, `schema` or
`credential`. With your own list of tenants the words are `unreachable`, `timeout` and
`refused`, for an exception of your own, and `catalog` stands for your list. While an
entry of it is left out, `catalog` is `incomplete`, its index is `left-out` and the
result is Degraded, with `accountOnly` too. See
[the health checks](/tasselli-dotnet/0.41.0/en/production#health-checks) for the
rules, and use `accountOnly: true` for a readiness probe with many tenants.

## Start-time checks

`AddTasselliSingleTenantDatabase`, `AddTasselliTenantDatabases`,
`AddTasselliTenantDatabaseSource` and `RequireTenantDatabaseAccess(access)` (which
features call for the roles they use) register a check that runs before any hosted
service starts. The host refuses to start when:

- no router is registered;
- the catalog or your list of tenants cannot be read;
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
connection details. A database left out of
[your own list](/tasselli-dotnet/0.41.0/en/tenant-databases#what-tasselli-checks) fails at every pass, and the
others run. When a refresh lists a null, negative or duplicate index,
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
[the tenant dispatcher](/tasselli-dotnet/0.41.0/en/background-work#dispatch-the-outbox-of-every-tenant-database).

- A connection id is unique only within its database. Tasselli passes the index
  of each item to your `IMailConnectionAuthority`, your token source and your
  `IMailAttachmentSource`, and none of them may look in another database. See
  [database index](/tasselli-dotnet/0.41.0/en/connected-mail#database-index).
- With a database per tenant, the writer refuses an item, with
  `InvalidOperationException`, on a tenant context that the router did not open,
  since the item records the database it was written to. With your own list of
  tenants it also takes a context whose tenant `TenantOf` names.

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
`TenantDb` are already on them. Contexts that you open yourself, as with
[your own list of tenants](/tasselli-dotnet/0.41.0/en/tenant-databases#your-own-list-of-tenants), need the
interceptor in their options.

A hint never fails the save: when the router cannot answer, or answers null, no
hint is sent. A transaction committed outside EF Core sends no hint. Other nodes
rely on polling, so a write waits up to `IdleInterval` there. A hint for an index
the passes do not know yet makes the next round read `AllAsync` again, at most
once per `MinimumInterval`.
