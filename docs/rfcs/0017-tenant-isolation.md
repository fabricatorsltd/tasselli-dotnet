# RFC 0017: Tenant isolation

- Status: Accepted
- Target version: Not scheduled
- Created: 2026-12-22
- Discussion: [#46](https://github.com/fabricatorsltd/tasselli-dotnet/discussions/46)
- Tracking issue: [#47](https://github.com/fabricatorsltd/tasselli-dotnet/issues/47)
- Supersedes: None
- Superseded by: None

## Summary

This RFC gives a host ready-made ways to keep each operation inside its tenant.
An explicit tenant scope serves two layouts:

- **A database for each tenant.** A router backed by a catalog in the account
  database, and a check that a connection reaches the database it was meant for.
  It also covers how tenant databases are created, migrated, suspended and
  retired, how their credentials rotate, and what happens when the catalog
  cannot be read. A host that already keeps its own list of tenants gives that
  list and its contexts to the same router instead, without the catalog.
- **One database for all tenants.** A filter on the rows of each query and a
  check of each save.

It is a breaking change of `ITenantDatabaseRouter`: Tasselli implements the
router, and a host no longer can. A host with one database changes nothing until
it registers the tenant scope or the row filter.

## Motivation

`ITenantDatabaseRouter` routes Tasselli's own tables: notifications, the mail
outbox, the audit trail and webhooks. It ships with one implementation, for one
database (`SingleTenantDatabaseRouter.cs`). A host with a database per tenant
writes the rest by hand, and that part decides whether tenants are isolated:

- **Product data has no protection.** The router covers Tasselli's stores. How
  a request handler finds the database of its tenant is left to the host, and
  a missing tenant can end in a default connection.
- **The rules are prose.** The guide asks a router never to reuse an index, to
  open the sealer and retention roles as their own principals and to answer
  `IndexOfAsync` from its own tag. Tasselli cannot check most of this.
- **A wrong connection string is silent.** Nothing notices that the row of
  tenant A points at the database of tenant B. Both have the same tables.
- **The life of a tenant is not described.** Each host invents how to create a
  database, resume a failed creation, migrate hundreds of them, suspend one
  and rotate a password without downtime.

A host that keeps all tenants in one database has the first problem in another
form: one query that forgets the tenant reads the rows of all of them.

## Guide-level explanation

### Register the catalog

The account database holds accounts, sessions and the catalog. Each tenant
database holds the data of one tenant. They use two context types:

```csharp
builder.Services.AddDbContextFactory<AccountDb>(options => options.UseNpgsql(accountConnection));

builder.Services.AddTasselliTenantDatabases<AccountDb, TenantDb>(
    (options, connectionString) => options.UseNpgsql(connectionString),
    catalog => catalog.RequiredSchemaVersion = 12);

app.UseAuthentication();
app.UseAuthorization();
app.UseTasselliTenant();
```

The delegate selects the EF Core provider. Tasselli calls it with the
connection string of the tenant and the role it opens.

### Handle a request of a tenant

```csharp
app.MapGroup("/invoices")
    .RequireAuthorization()
    .RequireTasselliTenant()
    .MapGet("/", async (IDbContextFactory<TenantDb> databases, CancellationToken cancellationToken) =>
    {
        await using TenantDb database = await databases.CreateDbContextAsync(cancellationToken);
        return await database.Invoices.ToListAsync(cancellationToken);
    });
```

The tenant is the context selected on the session. Before the handler runs,
Tasselli asks the host again whether the person may use that tenant, finds its
database and checks that the database is the right one. Inside the handler
`IDbContextFactory<TenantDb>` opens that database and no other.

Outside a tenant the same factory throws `TenantRequiredException`. There is no
default tenant to fall back to.

### Choose the tenant during a request

Some requests start from data that all tenants share, and only that data says
which tenant is meant. The endpoint has no `RequireTasselliTenant`. The handler
reads the shared data first and enters the tenant when it knows it:

```csharp
app.MapPost("/shared-orders/{id}/accept", async (
    Guid id, HttpContext http, IDbContextFactory<AccountDb> shared,
    IDbContextFactory<TenantDb> databases, CancellationToken cancellationToken) =>
{
    await using AccountDb common = await shared.CreateDbContextAsync(cancellationToken);
    SharedOrder order = await common.SharedOrders.SingleAsync(item => item.Id == id, cancellationToken);

    await http.RunInTasselliTenantAsync(order.TenantId, async token =>
    {
        await using TenantDb database = await databases.CreateDbContextAsync(token);
        await AcceptAsync(database, order, token);
    });
    return Results.NoContent();
}).RequireAuthorization();
```

`RunInTasselliTenantAsync` asks whether the signed-in person may use that
tenant before it enters. One request can enter several tenants, one after the
other.

### One database for all tenants

The scope does not depend on where the data lives. A host with one database
declares which rows belong to a tenant and registers the filter:

```csharp
protected override void OnModelCreating(ModelBuilder modelBuilder)
{
    modelBuilder.Entity<Invoice>().IsTenantOwned(this, invoice => invoice.TenantId);
    modelBuilder.Entity<Country>().IsSharedByTenants();
}

builder.Services.AddTasselliTenantScope();
builder.Services.AddTasselliTenantRows<AppDb>();
```

`RequireTasselliTenant`, `RunInTasselliTenantAsync` and `RunAsync` work in the
same way. Inside a tenant, queries return its invoices only, a new invoice gets
its id, and a save that touches the invoice of another tenant throws. Outside a
tenant, a query on invoices throws; countries stay readable. An entity that is
neither owned nor shared stops the start, so a new table is not forgotten.

This protects against mistakes in queries. The rows are in one database, and the
application login can read them all: a database for each tenant remains the
stronger choice.

### Run background work

```csharp
await tenants.RunAsync("team-7", async cancellationToken =>
{
    await using TenantDb database = await databases.CreateDbContextAsync(cancellationToken);
    await RecalculateAsync(database, cancellationToken);
}, cancellationToken);
```

A job names its tenant. The tenant ends with the delegate: work started inside
it and still running afterwards gets `TenantRequiredException`, not the last
tenant. A job over many tenants calls `RunAsync` once for each.

### Create a tenant

A separate process, with its own database login, creates and migrates tenant
databases:

```csharp
builder.Services.AddTasselliTenantProvisioning<AccountDb, TenantDb, PostgresTenantDatabases>();

TenantProvisioningResult created = await provisioning.CreateAsync("team-7", TenantStart.Active, cancellationToken);
```

`PostgresTenantDatabases` is the host's code. It creates the database and its
logins, returns the connection strings, applies the migrations and opens the
database as its owner. Tasselli decides the order, records each step and
activates the tenant when every check passes. If the process stops halfway,
calling `CreateAsync` again continues.

## Reference-level explanation

File references are to `main` at `e50e9daa`. Fleets that run two versions of
Tasselli are out of scope.

### Decisions

1. **Refuse, never guess.** A missing tenant, an unknown one, a database that
   does not identify itself and a catalog that is too old all stop the
   operation.
2. **Tasselli owns the router.** The host supplies the provider, the
   membership rule and the provisioning code. One with its own list of tenants
   supplies facts, the list and the contexts, and Tasselli keeps the rules.
3. **Entering a tenant does the asynchronous work.** Catalog, credentials and
   identity are settled there, so creating a context stays synchronous and
   ordinary EF Core code works unchanged.
4. **Two context types with a database for each tenant.** Account data and
   tenant data never share one, so code cannot open the wrong kind by accident.
   With one database there is one type, and the row filter does this work.
5. **The API process only reads the catalog.** It never holds a credential
   that can create a database, change the catalog or write an identity row.
6. **The scope does not depend on the layout.** The same calls choose a tenant
   with one database for all and with one database for each. The first filters
   rows, the second selects and checks a database.
7. **No SQL text and no provider package** in `src/`
   ([persistence rules](../engineering/persistence-rules.md)).

### Packages

| Part | Package |
| --- | --- |
| `ITenantScope`, the exceptions | `Tasselli.Application`, namespace `Tasselli.Application.Scoping`, next to `WorkScope` |
| `ITenantDatabaseRouter`, the single-database router, the identity mapping | `Tasselli.Tenancy.EntityFrameworkCore` |
| `ITenantDatabaseSource`, the router over it | `Tasselli.Tenancy.EntityFrameworkCore`, so that the host takes no catalog. It references `Tasselli.Application`, where the frame of the running tenant lives: a frame of its own would not be the one that the other packages see |
| Catalog, router, provisioning | New: `Tasselli.Tenancy.Catalog.EntityFrameworkCore`. References the package above, `Tasselli.Application` for `ISecretProtector` and `Tasselli.Auditing.EntityFrameworkCore` |
| Row filter and save check | New: `Tasselli.Tenancy.Rows.EntityFrameworkCore`. References `Tasselli.Application` only |
| `AddTasselliTenantScope`, `UseTasselliTenant`, `RequireTasselliTenant`, `RunInTasselliTenantAsync` | `Tasselli.Authentication.AspNetCore`, which already has the session and depends on no database package. `AddTasselliTenantRows` and `AddTasselliTenantDatabases` register the scope too, so a worker does not need this package |

### Public surface

```csharp
// Tasselli.Application.Scoping
public interface ITenantScope
{
    /// <summary>The tenant of the running operation; null outside one.</summary>
    string? Current { get; }

    /// <summary>Runs work inside a tenant. Trusted: the caller has authorized it.</summary>
    Task RunAsync(string tenantId, Func<CancellationToken, Task> work, CancellationToken cancellationToken);
}

// Tasselli.Authentication.AspNetCore, an extension of HttpContext
public static Task RunInTasselliTenantAsync(
    this HttpContext http, string tenantId, Func<CancellationToken, Task> work);

// Tasselli.Application.Scoping
public abstract class TenantAccessException : Exception;
public sealed class TenantRequiredException : TenantAccessException;     // no tenant in scope
public sealed class TenantUnknownException : TenantAccessException;      // not in the catalog, or retired
public sealed class TenantSuspendedException : TenantAccessException;
public sealed class TenantUnavailableException : TenantAccessException;  // see "Failures"

// Tasselli.Tenancy.Rows
public static class TenantRows
{
    public const string FilterName = "tasselli.tenant";

    public static EntityTypeBuilder<T> IsTenantOwned<T>(
        this EntityTypeBuilder<T> entity, DbContext context, Expression<Func<T, string>> tenant) where T : class;
    public static EntityTypeBuilder<T> IsTenantOwned<T>(
        this EntityTypeBuilder<T> entity, DbContext context, Expression<Func<T, Guid>> tenant) where T : class;
    public static EntityTypeBuilder<T> IsSharedByTenants<T>(this EntityTypeBuilder<T> entity) where T : class;
}

public interface ITenantRows
{
    /// <summary>Lets work save rows of several tenants. Trusted: the caller has authorized it.</summary>
    Task RunAcrossTenantsAsync(Func<CancellationToken, Task> work, CancellationToken cancellationToken);
}

public sealed class TenantRowException : InvalidOperationException;      // a row or context of another tenant

// Tasselli.Tenancy, for a host with its own list of tenants
public sealed record TenantDatabaseEntry(string TenantId, short Index)
{
    public bool Suspended { get; init; }
}

public interface ITenantDatabaseSource                                   // implemented by the host
{
    /// <summary>Every tenant whose database is ready, a suspended one too.</summary>
    ValueTask<IReadOnlyList<TenantDatabaseEntry>> ListAsync(CancellationToken cancellationToken);

    /// <summary>A new context as the principal of the role; throws to refuse.</summary>
    ValueTask<DbContext> OpenAsync(TenantDatabaseEntry tenant, TenantDatabaseAccess access, CancellationToken cancellationToken);

    /// <summary>The tenant of a context that the host opened itself.</summary>
    string? TenantOf(DbContext context) => null;
    string? TenantOfScope(string scope) => scope;
}

public sealed class TenantDatabaseSourceOptions<TAccount> where TAccount : DbContext
{
    public ISet<TenantDatabaseAccess> Roles { get; }                     // Application
    public TimeSpan RefreshInterval { get; set; }                        // as for the catalog
    public TimeSpan MaximumStaleness { get; set; }                       // as for the catalog
    public Func<IServiceProvider, IDbContextFactory<TAccount>>? AccountSealerContextFactory { get; set; }
    public Func<IServiceProvider, IDbContextFactory<TAccount>>? AccountRetentionContextFactory { get; set; }
}

// services.AddTasselliTenantDatabaseSource<TAccount, TSource>(options => ...)

// Tasselli.Tenancy.Catalog
public sealed class TenantCatalogOptions<TAccount> where TAccount : DbContext
{
    public int RequiredSchemaVersion { get; set; }                       // 0
    public TimeSpan RefreshInterval { get; set; }                        // 30 seconds, 1 second to 5 minutes
    public TimeSpan MaximumStaleness { get; set; }                       // 5 minutes, twice RefreshInterval to 1 hour
    public TimeSpan IdentityInterval { get; set; }                       // 5 minutes, 10 seconds to 1 hour
    public Func<string, string?> TenantOfScope { get; set; }             // the scope is the tenant id
    public Func<IServiceProvider, IDbContextFactory<TAccount>>? CatalogContextFactory { get; set; }   // the account context
    public Func<IServiceProvider, IDbContextFactory<TAccount>>? AccountSealerContextFactory { get; set; }
    public Func<IServiceProvider, IDbContextFactory<TAccount>>? AccountRetentionContextFactory { get; set; }
}

public interface ITenantDatabaseHost<TTenant>                            // implemented by the host
{
    Task<TenantConnections> CreateAsync(TenantTarget target, CancellationToken cancellationToken);
    Task<int> MigrateAsync(TenantTarget target, CancellationToken cancellationToken);
    Task<TTenant> OpenAsOwnerAsync(TenantTarget target, CancellationToken cancellationToken);
}

public sealed record TenantTarget(string TenantId, short Index);
public sealed record TenantConnections(string Application, string? Sealer, string? Retention);
public enum TenantStart { Active = 0, Suspended = 1 }

public sealed class TenantProvisioningOptions
{
    public ISet<TenantDatabaseAccess> RequiredAccess { get; }            // Application
}

public interface ITenantProvisioning                                     // provisioning process only
{
    Task<TenantProvisioningResult> CreateAsync(string tenantId, TenantStart start, CancellationToken cancellationToken);

    /// <summary>Registers a tenant database that exists already, under the index its data names.</summary>
    Task<TenantProvisioningResult> AdoptAsync(string tenantId, short index, TenantConnections connections, TenantStart start, CancellationToken cancellationToken);

    Task<IReadOnlyList<TenantProvisioningResult>> MigrateAllAsync(int parallelism, CancellationToken cancellationToken);
    Task SuspendAsync(string tenantId, CancellationToken cancellationToken);
    Task ResumeAsync(string tenantId, CancellationToken cancellationToken);
    Task RetireAsync(string tenantId, CancellationToken cancellationToken);
    Task ReplaceConnectionAsync(string tenantId, TenantDatabaseAccess access, string connection, CancellationToken cancellationToken);
    Task ResealAsync(CancellationToken cancellationToken);

    /// <summary>Runs work in an active or suspended tenant, for example an import.</summary>
    Task RunMaintenanceAsync(string tenantId, Func<CancellationToken, Task> work, CancellationToken cancellationToken);
}

public sealed class TenantProvisioningException : InvalidOperationException  // an operation without a result
{
    public string Reason { get; }
}
```

`TenantConnections.ToString()` prints no value, as `SecretProtectionScope` does.
`TenantProvisioningResult` names the tenant, the last completed step and the
type of the error, never its message. Suspend, resume, retire, replace and
reseal have no result: when they are refused or stop they throw
`TenantProvisioningException`, whose `Reason` holds the same words. Its message
names the reason and no tenant or connection.

A tenant id has 1 to 128 characters, is not blank and has no control
characters: the limit of a session context id. Comparison is exact. The
catalog compares a hash of the id, so a database collation that ignores case
does not merge two tenants.

### The tenant scope

- The scope is an `AsyncLocal` frame, the pattern of `AuditScope`. It reaches
  singleton services and child service scopes, such as the one each search
  provider runs in (`SearchService.cs`). A service with a scoped lifetime would
  not.
- An `AsyncLocal` value also flows into work that outlives the request. The
  frame is therefore closed when the delegate or the request ends, and a closed
  frame counts as no tenant.
- Only `RunAsync`, `RunMaintenanceAsync`, `RunInTasselliTenantAsync`, the
  middleware and Tasselli's own passes open a frame. `RunAcrossTenantsAsync`
  opens one that names no tenant; `Tasselli.Application` holds both kinds, so
  neither can be entered from inside the other. There is no `Begin` that a
  caller could forget to end.
- A pass or an erasure over a tenant database opens the frame of that tenant
  around its work. Host code called from there, such as a mail connection
  authority, can use `IDbContextFactory<TenantDb>`. Index 0 opens no frame.
  With one database for all tenants every pass works on index 0, so host code
  called from it has no tenant and calls `RunAsync` itself.
- Entering the same tenant again is allowed. Entering another tenant from
  inside one throws `InvalidOperationException`.
- A context that is already open keeps its database. Closing the frame stops
  new contexts, not the use of one that leaked. The guide says so.

### Requests

`UseTasselliTenant` runs after authorization and acts on endpoints marked with
`RequireTasselliTenant`. It is a middleware and not an endpoint filter, because
minimal APIs resolve handler parameters before filters run. Startup fails when
an endpoint has the mark and the middleware is missing.

1. Read `ContextId` from the authenticated session. A header, route value or
   body never selects the tenant.
2. Admit the person to that tenant, as described below.
3. Enter the tenant.

**Admission.** The middleware and `RunInTasselliTenantAsync` run the same code,
in this order:

1. Ask `ISessionClaimsSource.CanSelectContextAsync`, the port that decided the
   selection, for the subject of the session, the tenant and the impersonating
   actor when there is one. `ContextId` is a selection and not proof of
   membership. Today it is asked again at a refresh and, with tenant zones, at
   access checks, but not on every request. No second membership port is added.
2. Run `RequireTasselliTenantMfaAsync` for the tenant: the product's tenant rule
   and its MFA rule and, with conditional access, the `TenantEntry` and `StepUp`
   rules. Selecting a context evaluates only the entry rules, so without this
   step a session without MFA could use a tenant that asks for it.

On a marked endpoint that redeems the step-up header itself
(`RequireTasselliAssurance`, `AcceptTasselliStepUp`, an action confirmation),
the middleware does not redeem it. It runs membership, the tenant's MFA rule
and the `TenantEntry` rules. The endpoint's own check then evaluates the
`StepUp` rules for the marked tenant, and redeems the proof once against the
stricter of the two requirements, before the handler runs.

A verified ticket of an action confirmation does not skip a `Deny` of the
tenant: its rules are evaluated again before the handler runs. A rule that asks
for a factor counts as met by the verification of the ticket, which is at most
10 minutes old. An action whose resource belongs to another tenant answers 404.

Both steps need a claims source and `AddTasselliIdentity`. Startup fails when an
endpoint has the mark and one of them is missing. `RunInTasselliTenantAsync` is
not visible at startup, so there the call throws and the work does not run.

| Case | Answer |
| --- | --- |
| No session | 401 `Authentication.Unauthorized` |
| No context selected, on a marked endpoint | 409 `Tenancy.TenantRequired` |
| Not a member, unknown or retired tenant, or denied by a rule | 403 `Authentication.AccessDenied`, the same body for all |
| MFA required and no factor registered | 403 `Authentication.MfaSetupRequired` |
| MFA required and the login had one factor | 401 `Authentication.MfaLoginRequired` |
| A `StepUp` rule is not met | 401 `Authentication.StepUpRequired` |
| Invalid step-up proof | 400 `Authentication.InvalidProof` |
| Access policy cannot be read | 503 `Authentication.AccessPolicyUnavailable` |
| Suspended, after admission | 403 `Tenancy.Suspended` |
| `TenantUnavailableException`, or the claims source or the facts source throws or takes more than 5 seconds | 503 `Tenancy.Unavailable` with `Retry-After` |

The `Authentication` answers are the `StrongAuthenticationException` that the
check throws today, also for a person who is not a member. The middleware
writes the answers of a marked endpoint. Elsewhere
`UseTasselliExceptionHandler` writes them: the `TenantAccessException` types
implement `IClientErrorException` and `IRetryAfterException`, which it already
maps. `TenantRequiredException` carries no client error. One that escapes a
handler is a mistake in the code and answers 500.

**A tenant chosen during the request.** `RunInTasselliTenantAsync` takes the id
from the handler, which may have read it from shared data or from the request.
It trusts neither, and runs the work only after the admission.

- It does not change the context selected on the session.
- Inside an endpoint marked with `RequireTasselliTenant` it throws for any other
  tenant, because one tenant is never entered from inside another.
- A request enters its tenants in turn. A call that starts beside a running one
  throws `InvalidOperationException`: the access evaluator and the step-up proof
  belong to the request and are not safe for concurrent use. A nested call for
  the same tenant is allowed.
- A request redeems its step-up proof once. An endpoint that redeems it before
  the tenant is known, or for a first tenant, can still be refused by the rules
  of the next one, after the first tenant's work was saved. A handler for
  several tenants therefore makes its work safe to repeat, or uses one request
  for each tenant.
- The work of two tenants, or of a tenant and the shared data, is not one
  transaction when they are in different databases. The guide points to the
  [outbox](../content/background-work.md) for work that must follow a commit.
- `ITenantScope.RunAsync` stays available in a handler and checks no membership.
  Its documentation points to `RunInTasselliTenantAsync` for requests.

Without the catalog, entering a tenant opens and checks no database. An unknown
or suspended tenant is then whatever the claims source refuses. `RunAsync` has
no claims source to ask, so a job with a mistyped id reads nothing and can still
insert rows. A foreign key to the host's table of tenants stops that.

Requests with an API key have no session context. A host authorizes the key and
calls `RunAsync`. The same holds for hub methods and for each message of a long
stream: a connection can outlive the membership it started with, so the mark is
refused on a hub at startup.

Routes that take a product scope from the request, such as the webhook
management routes with `?scope=`, stay under their own access port
(`IWebhookAccess`). With a database for each tenant, `RequireTasselliTenant`
adds a second control: while a frame is open the router opens the database of
that tenant and the account database, and throws for any other. With one
database the mark does not check `scope`, and `IWebhookAccess` is the only
control.

### Which data lives where, with a database for each tenant

| Registered on the account context | Registered on the tenant context |
| --- | --- |
| Product data that all tenants share | Product data of the tenant |
| Accounts, credentials, sessions, login intents, access policies, provider grants | |
| API keys, detection, presence, usage memory, webhook receipts, mail templates | Mail outbox through the tenant dispatcher |
| Account-level notifications and audit | Notifications, audit and webhooks of a tenant scope, through the router |
| The catalog | The identity row |

`AddTasselliTenantDatabases` throws when both type arguments are the same type,
and when a router is already registered. Features register the single-database
router when they find none, so this call comes before them; the error says so.

The stores of the first column take `IDbContextFactory<TContext>` and run
sweeps with no tenant. Registered on the tenant context by mistake, their
background work gets `TenantRequiredException`. It fails visibly and touches no
other database.

### Rows, with one database for all tenants

`AddTasselliTenantRows<TContext>` adds the save check and the start check to a
context through `ConfigureDbContext`. `IsTenantOwned` and `IsSharedByTenants`
mark the model.

**Reading.** `IsTenantOwned` adds a named query filter that compares the tenant
column with the current tenant. EF Core applies it to queries, `Include`, a
`Find` that reaches the database, compiled queries, LINQ over `FromSql`,
`ExecuteUpdate` and `ExecuteDelete`.

- The filter gets the tenant through the context instance, so EF Core sends it
  as a parameter and never keeps the value of one tenant in a cached query.
- Without a tenant, a query on owned rows throws `TenantRequiredException`.
- EF Core does not mix named and unnamed filters on one entity. A host that has
  its own unnamed filter gives it a name.

**One context, one tenant.** A context remembers the tenant of its first
filtered query or its first save of owned rows. The next filtered query or save
for another tenant throws `TenantRowException`. The memory follows EF Core's
`ContextId`, so a pooled context starts again with each lease.

The check runs only when EF Core evaluates the filter or saves. `Find`, `Local`
and loaded navigations return rows the context already tracks, with no check.
Handlers therefore create a new context inside each tenant, from
`IDbContextFactory`, and never use an injected context for two tenants or after
a query that ignored the filter.

**Saving.** A query filter does not protect a save. An interceptor looks at
every added, changed or deleted row of a tenant. When only a part mapped as an
EF Core owned type changed, it checks the entity that owns it, even if that one
is unchanged:

| Row | Result |
| --- | --- |
| Added without a tenant | Gets the current one |
| Added, changed or deleted with the current tenant, before and after | Saved |
| Any other tenant, before or after | `TenantRowException`, nothing is saved |
| No current tenant | `TenantRequiredException`, nothing is saved |

The tenant column is also a concurrency token, and no save changes it after the
insert. A row that claims the current tenant while the stored one belongs to
another therefore matches nothing, and EF Core reports a concurrency failure.
This works only when the changed table has the tenant column, so the start
check refuses other mappings of a tenant's entity: an owned type in its own
table, table-per-type inheritance, a split entity. A host maps such a part
as an entity with its own tenant column.

Two interceptors do this work. The first sets the tenant of new rows and must
run before the audit trail, which reads the values of the row. The second checks
and must run last, because another interceptor can still change rows. EF Core
runs interceptors in the order they were registered, so the start check refuses
a context where the first is not before the audit interceptor or the second is
not the last save interceptor. `AddTasselliTenantRows` puts the first before the
registrations already made and the second after them, so a host calls it after
every other registration that adds a save interceptor.

**Start check.** Every root entity of the context must be owned or shared, and
every one of a tenant must have its filter in the final model and the tenant
column in each of its tables. EF Core owned types follow their owner. Tables
mapped by Tasselli are left out: their stores name the scope in each call, and
their background work runs with no tenant. A join entity is declared like any
other.

**Tenant ids.** The database compares the column by its own rules, and some
collations treat `Team-7` and `team-7`, or a trailing space, as equal. For a
text column the scope therefore accepts only ids of 1 to 128 lowercase ASCII
letters, digits, `-`, `_` and `.`; any other id throws before a query is sent. A
`Guid` column takes ids in the lowercase 36-character form.

**Work across tenants.** Some work is meant for all tenants: an administration
report, a retention job, a product's erasure participant. It takes two visible
steps. Each query names what it ignores,
`IgnoreQueryFilters([TenantRows.FilterName])`, and saves run inside
`RunAcrossTenantsAsync`, where each row keeps its tenant and a new one must name
it. A query that forgets the first step throws. It cannot start inside a tenant,
and no tenant can be entered from inside it. The permission ends with the
delegate, like a tenant does.

**What stays open.** The guide lists these:

- `IgnoreQueryFilters` without names removes the filter too. SQL that does not
  go through an entity query has no filter.
- `ExecuteUpdate` can only reach rows of the tenant, but can give them away by
  setting the tenant column.
- `Reload` and `GetDatabaseValues` read a tracked row by key without the filter.
- A foreign key can point at a row of another tenant. The guide asks for keys
  and unique indexes that start with the tenant column.
- A shared entity with a required navigation to an owned one loses rows when the
  navigation is included. The owned side should hold the reference.
- Rows a context already tracks are returned without a check, as described
  above.
- Tasselli's own tables have no filter. A host that queries their record types
  directly names the scope.
- A context with rows of a tenant cannot use a compiled model or precompiled
  queries: EF Core refuses to compile a model with a query filter, and the code
  it writes for such a query does not build.
- A context built from options made by hand, or a model with the marks and no
  `AddTasselliTenantRows`, has the filter and neither the save check nor the
  start check. The first query of an owned row on it throws, unless the options say
  that the context only reads.

### The router

`ITenantDatabaseRouter` keeps its members, so the stores that call it do not
change. It gains internal members: one runs work in the frame of a database, one
says whether a database accepts dispatch, and one gives the health check the
list and the age of the snapshot. Internal members also stop other assemblies from implementing the interface. This is the
breaking part. In exchange Tasselli can enforce the rules the guide now asks
for, and can extend the interface later without breaking a host. A host's own
tests can no longer fake the router; they use `AddTasselliSingleTenantDatabase`
over a test database.

| Member | Catalog router |
| --- | --- |
| `AccountDatabase` | Index 0 |
| `ForScopeAsync` | `TenantOfScope`, then the catalog; null when unknown |
| `ForIndexAsync` | The catalog; null when unknown or retired |
| `AllAsync` | Index 0, then every active and suspended tenant, from a new read of the catalog. Throws when it cannot be read |
| `IndexOfAsync` | 0 for any `TAccount` context, the tag for a tenant context, null otherwise; always synchronous |
| `OpenAsync` | A context of the role after the checks below. Index 0 uses the account factory of the role |

- **Tag.** The router remembers the index of every tenant context it creates in
  a `ConditionalWeakTable`. The ambient factory creates its contexts through
  the router, so they carry the tag too. A tenant context the host builds by
  itself has no tag, and writers refuse it as they do now. The answer must be
  synchronous because `TenantDatabaseWorkHintInterceptor` drops an answer that
  is still pending on a synchronous save.
- **Options.** The router builds the options of a database once per role and
  credential version, and drops those of older versions. It applies every
  `ConfigureDbContext<TenantDb>`, then the host's delegate. The audit
  interceptor, the work hints and tracing are registered that way, so a host no
  longer adds them by hand. The delegate may vary only the connection string
  between tenants. A data source or logger factory per tenant makes EF Core
  build an internal service provider for each, which it reports as an error
  after a while.
- **Roles.** A role without a stored connection throws. Unlike the
  single-database router, the sealer never falls back to the application role.
  Index 0 follows the same rule: a process that calls
  `RequireTenantDatabaseAccess` for the sealer or retention does not start
  without the account factory of that role. Without it retention would stop at
  index 0 and never reach a tenant.
- **An outage is not an unknown tenant.** Null keeps its meaning. A catalog that
  cannot answer throws `TenantUnavailableException`, so a writer does not report
  `WrongStore` during an outage.

A host that keeps its own list of tenants and opens its own contexts calls
`AddTasselliTenantDatabaseSource`. Its router differs from the one of the catalog in
these points:

| Point | Router over the host's list |
| --- | --- |
| `IndexOfAsync` | The tag of a context that the router opened, 0 for `TAccount`, then `TenantOf` translated with the list. Synchronous while the list knows the tenant. A tenant that is not in the list causes one new read |
| Tag and `TenantOf` that disagree | Null, so writers refuse. A pooled context loses its tag with its lease |
| `RunAsync` | Opens the frame and no context: an opening can hold a lock of the host |
| `OpenAsync` | The host's context, refused when it has the account type, was given before or belongs to another tenant. An exception of the host goes on as it is and stops that database only |
| Roles | Declared by the host, so that a missing one is known without opening. Sealer and retention also need the account factory, and nothing falls back |
| List | The reads of the catalog: `AllAsync` always reads, unknown is answered only by a new read, one that fails throws |
| Tenant scope | Refuses an unknown and a suspended tenant, and opens no database |

Every read checks the list: no index 0 or below, no index or id twice, no ids that
differ only in case or trailing spaces, no index that belonged to another tenant
earlier in the process and no tenant that had another index. A row that breaks a rule
is left out and the others stay, so one row does not stop every tenant:

- The tenant that this process already knew keeps its place. Of rows that are all
  new and share an index or an id none is taken, or their order would choose.
- Its tenant and its index answer `TenantUnavailableException`, not unknown. So does
  the index that the tenant had before.
- `AllAsync` lists the index after the others, and opening it fails. A row that names
  no index of its own, such as one with the index of a tenant that keeps it, is
  listed as index -1. An erasure, the sealer, the retention pass and the dispatchers
  see a database that failed, never one that is absent.
- The log names the rule and the index once, never the id, and the health check is
  Degraded.
- The start needs a list that could be read, whatever its rows. A null list is a
  failed read.

A suspended tenant stays in the list, or an erasure would pass over it. Tasselli does not check the identity of these databases,
does not add interceptors to these contexts and cannot see which login the host used.

### Catalog

Four tables in the account context, applied with `ApplyTasselliTenantCatalog()`:

| Table | Content |
| --- | --- |
| `tenancy_databases` | `Index` (primary key), tenant id, its hash (unique), state, last completed step, whether it was adopted, instance id, lease owner and expiry, `Version` for concurrency, timestamps |
| `tenancy_connections` | Index (primary key), credential version, sealed connection of the application role |
| `tenancy_sealer_connections` | The same for the sealer |
| `tenancy_retention_connections` | The same for retention |

Each role has a table because database grants work per table, and each kind of
process reads the catalog with a login of its own:

| Process | Reads | Writes |
| --- | --- | --- |
| API and dispatchers | `tenancy_databases`, `tenancy_connections` | Nothing |
| Audit sealer | The same, plus `tenancy_sealer_connections` | Nothing |
| Audit retention | The same, plus `tenancy_retention_connections` | Nothing |
| Provisioning | All four | All four |

`CatalogContextFactory` gives the catalog a login other than the one of the
account context. The audit guide allows the sealer on an application node; that
process can then read the sealer connections, and the guide will say that this
gives up the separation.

**Index.** Creation takes the highest index plus one, retries when the primary
key is taken, and starts at 1. Rows are never deleted, so an index is never
reused: audit partitions, unsubscribe tokens and outbox payloads name it. The
type is `short`, which allows 32,767 tenants over the life of a deployment;
creation then fails with a clear error. A retired tenant id cannot be used
again either.

**States.**

| State | Requests and `RunAsync` | Mail, notification and webhook dispatch | Erasure, audit sealing, retention |
| --- | --- | --- | --- |
| `Provisioning` | Unknown tenant | Not listed | Not listed |
| `Active` | Allowed | Run | Run |
| `Suspended` | Refused | Wait | Run |
| `Retired` | Unknown tenant | Not listed | Not listed |

- Queued mail, notifications and webhooks wait while a tenant is suspended and
  follow their own age limits. Leaving a suspended tenant out of `AllAsync`
  would make a subject erasure skip it without a word, so it stays listed.
- The erasures of the table are Tasselli's own. A product's
  `ISubjectErasureParticipant` runs once per erasure, not once per database. It
  loops over `ITenantDatabaseRouter.AllAsync`, leaves out index 0, which is the
  account database, and opens each tenant with `OpenAsync` and the application
  role, which includes suspended tenants. `RunAsync` would refuse those and
  leave personal data behind. With one database for all tenants it uses the
  work across tenants described above.
- Maintenance inside a dispatch pass, such as the retention of the mail outbox,
  waits with it, so those rows stay longer while a tenant is suspended.
- An erasure does not reach a database in `Provisioning`. A host that imports
  data creates the tenant with `TenantStart.Suspended`, imports inside
  `RunMaintenanceAsync` and calls `ResumeAsync`.
- `RetireAsync` is the host's statement that the database no longer exists. It
  deletes the stored connections and keeps the row. The order is: suspend, wait
  longer than `MaximumStaleness` plus the longest unit of work, seal and export
  the audit trail, drop the database, retire. An erasure that runs between the
  drop and the retirement reports the database as failed, so personal data is
  never assumed gone.
- A tenant in `Provisioning` can be retired too, for example after a mistyped
  id.

**Reading it.** Each process keeps a snapshot of the rows, without decrypted
connections, and reads it again every `RefreshInterval`. A tenant or index
missing from the snapshot, and a failed connection to a tenant database (seen
by a connection interceptor of the router), trigger one extra read, at most one
per second for the whole process. `AllAsync` does not use the snapshot: a
database activated on another node must not be missed by an erasure. It also
renews the snapshot. A question that comes less than a second after the last
extra read waits for the next one, which all waiting questions share. When that
last read failed, the answer is `TenantUnavailableException` at once, and not
"unknown". A
suspension or a new credential reaches every node within `RefreshInterval`.

### Database identity

Each tenant database holds one row in `tenancy_identity`: the hash of the
tenant id, the index, a random instance id and the schema version.
`ApplyTasselliTenantIdentity()` maps it in the tenant context.

- The router reads the row through EF Core and compares the first three values
  with the catalog. A check belongs to one database, role, instance id and
  credential version.
- Entering a tenant, `OpenAsync` and `CreateDbContextAsync` renew a check older
  than half of `IdentityInterval`. The synchronous `CreateDbContext` cannot
  read, so it accepts a check up to the whole interval and then throws. A long
  job uses the asynchronous call.
- A scope does not pin its credential. When a new version arrives, the
  asynchronous calls check and use it, and the synchronous one stays on the last
  version that was checked.
- One check runs at a time for each database and role; the others wait for it.
  A failure is remembered for 5 seconds, so a dead database does not hold every
  request for a full connection timeout.
- A missing row or a different value throws `TenantUnavailableException`, writes
  a critical log entry with the index only, and counts
  `tasselli.tenancy.identity_mismatch`.
- Only provisioning writes the row, as the owner of the database. Every runtime
  login gets `SELECT` and nothing else on the table, so a compromised API cannot
  make a wrong database look right.

Two limits:

- **It cannot see a new physical connection.** EF Core reports when it opens a
  connection, not when the pool creates one. If a host name starts to point at
  another server, the change is noticed at the next check.
- **A copy looks like the original.** A restored backup has the same row, and
  nothing tells two running copies apart. The guide says never to run both under
  one catalog.

### Create and migrate

Every operation of `ITenantProvisioning` that changes a tenant takes a lease on
its row and renews it while it runs. A second operation on the same tenant gets
a result or an error that says so. Each write to the catalog requires the lease
owner and the `Version` that was read, so a run that lost its lease changes
nothing more.

`CreateAsync` runs these steps and records each one:

1. Reserve the index and the instance id, in state `Provisioning`.
2. Call the host's `CreateAsync` (database, logins and grants), seal the
   connections and store them. This is one step: the connections exist only in
   memory until they are stored.
3. Open the database as its owner, before anything is migrated. An identity row
   that is already there must match. A database with applied migrations and no
   row is refused, unless step 4 has already started for this tenant and step 5
   has not ended. This stops a wrong connection from migrating the database of
   another tenant.
4. Call the host's `MigrateAsync`, which returns the schema version it reached.
5. As the owner, insert the identity row, or update its schema version when it
   exists.
6. Open the database with every stored role, and check that each role in
   `RequiredAccess` has a connection. The provisioning process does not run the
   features, so it cannot learn the roles from them.
7. Set the state to `Active` or `Suspended`.

A failure leaves the tenant in `Provisioning` and out of reach. The next call
goes on once the lease has ended. It does not repeat steps 1 and 2 when they are
recorded, and always repeats steps 3 to 6: the host's code or
`RequiredSchemaVersion` can have changed since, and a tenant below the required
version must not become active. The recorded step never goes down; the result
tells the last step that this call completed.

A process can stop after the host's code finished and before the step was
recorded, so both host methods must be safe to run twice; `CreateAsync` then
sets new passwords and returns those. The identity table belongs in the host's
first migration.

`AdoptAsync` registers a tenant database that the host already has. The caller
gives its index, because audit partitions, unsubscribe tokens and outbox
payloads may name it, and its connections. The steps are the same, with these differences:

- Step 1 reserves that index. Index 0, an index in use and the index of a retired
  tenant are refused. Later creations continue after the highest index.
- Step 2 does not call the host's `CreateAsync`: it seals the given connections
  and stores them. A call that goes on repeats it with its own connections.
- Step 3 accepts applied migrations without an identity row until step 5 is
  recorded, which is the normal case here. A row of another tenant, index or
  instance is still refused. Nothing in a database without a row can prove whose
  it is, so the caller answers for the connection: check a value that only this
  tenant has before the call.

A second adoption of the same database is refused by the row that the first one
wrote. A creation never goes on with an adoption that stopped, and an adoption
never with a creation.

Tasselli ships no migration and never runs DDL ([persistence
rules](../engineering/persistence-rules.md#mappings-and-migrations)). The
administrator credential stays in the host's code: the catalog never stores it.

**Schema version.** `RequiredSchemaVersion` is a number the host raises with a
migration its code needs. It is compared with the version in the identity row,
so a database restored from an older backup is noticed. A database below it is
refused with `TenantUnavailableException`; the others keep working. A database
above it is accepted, because a rolling deployment migrates first. Migrations
must therefore work with the code still running, as they must with one
database.

`MigrateAllAsync` runs steps 3 to 5 for every active and suspended database,
`parallelism` at a time. Here a missing identity row stops that tenant before
its migration, and step 5 only updates the version: a row is inserted in
`Provisioning` and never later. One failure does not stop the others, and the
result lists each one. Deploy in this order: migrate all, read the result, then
roll out the code that raises `RequiredSchemaVersion`.

### Credentials

Connections are protected with `ISecretProtector`. The purpose contains the
tenant id, the index and the role, so a sealed value copied to another row does
not open.

`ReplaceConnectionAsync` rotates one credential without downtime:

1. The host creates the new credential and leaves the old one valid.
2. Tasselli opens the database with it, checks the identity row, and replaces
   the stored connection with the next version. Each role has its own version.
3. Every node uses it within `RefreshInterval`, or `MaximumStaleness` while the
   catalog cannot be read.
4. The host waits longer than `MaximumStaleness` plus its longest unit of work,
   then disables the old credential.

The new connection string opens a new pool. The old pool empties through the
provider's own idle rules; clearing it needs a provider call, which `src/`
cannot make.

For a leaked credential the host disables the old one first, ends the database
sessions that still use it, and accepts errors until the nodes have read the new
one. New connections fail and trigger the extra catalog read, so nodes normally
recover before the next `RefreshInterval`.

`ResealAsync` protects every connection again with the current Data Protection
key. Before an old certificate is removed, make a key under the new one current,
then run it. Old keys stay: other values can need them.

### Failures

| Failure | Effect |
| --- | --- |
| Catalog unreachable, snapshot younger than `MaximumStaleness` | Known tenants keep working. A tenant missing from the snapshot gets `TenantUnavailableException` |
| Catalog unreachable for longer | Every tenant gets `TenantUnavailableException` |
| Catalog unreachable during a pass or an erasure | Passes keep their last list. The erasure fails and is run again |
| Catalog unreachable at start | The host does not start, as with a router that cannot list its databases today |
| A connection cannot be decrypted | That tenant is unavailable; the others work |
| One tenant database is down | That tenant is unavailable. Passes skip it for `FailureDelay`; an erasure reports it as failed |
| Identity mismatch or old schema | That tenant is unavailable, for requests and background work |

Sessions live in the same database as the catalog, so an outage usually stops
signed-in requests earlier. The snapshot helps background work and workers.

### Connections

Every tenant, role and instance has its own pool:

```text
connections on one server = active tenants x roles x pool limit x instances
```

With 300 tenants, one role, a limit of 5 and 3 instances the ceiling is 4,500,
well over what a server usually accepts. Not every pool is full at the same
time, but nothing in this design prevents it.

- The guide gives the formula and asks for a small pool limit in each tenant's
  connection string. Tasselli cannot check it: the setting and its default
  belong to the provider.
- Background work is bounded by `TenantDatabasePassesOptions.Parallelism`, 4
  databases at a time for each feature. Idle passes still visit each database
  about every 30 seconds, which can keep one connection per tenant open on each
  node that dispatches.
- Many tenants on one server need an external pooler, or tenants spread over
  servers. The catalog allows both, since each row has its own connection.

### Health checks

`AddTasselliDatabases` connects to every database the router lists. With the
catalog it follows these rules:

| State | Result |
| --- | --- |
| The account database does not answer | Unhealthy, as today |
| The catalog cannot be read, snapshot younger than `MaximumStaleness` | Degraded: known tenants still work |
| The catalog cannot be read for longer | Unhealthy: no tenant can be entered |
| Any number of tenant databases is unavailable | Degraded, so the instance stays in rotation |
| The host's own list has rows that are left out | Degraded, with `accountOnly` too: the other tenants work |

- The check takes the list from the snapshot, so a probe does not read the
  catalog each time. Through `AllAsync` a short outage of the catalog would take
  every instance out of rotation while its tenants still work.
- `accountOnly` also reports the state of the catalog, without a connection to a
  tenant database. It is the choice for a readiness probe with many tenants.
- The full check belongs on an endpoint for monitoring, called less often. Each
  run opens a connection to every tenant database and can keep its pool from
  emptying. Databases the run had no time to reach are counted as not checked,
  not as unreachable, and the next run begins with them.
- The data names the index and one reason: unreachable, timeout, identity,
  schema or credential. It never holds a tenant id or a connection.
- Suspended tenants are checked, because erasure and sealing need them. Tenants
  in `Provisioning` and `Retired` are not listed.

With one database for all tenants the check does not change.

### Existing code this touches

| Code | Change |
| --- | --- |
| `ITenantDatabaseRouter`, `TenantDatabaseStartCheck` | Internal members; the check of the sealer and retention roles also covers the catalog router |
| `TenantDatabasePasses` and the dispatchers | Open the frame of the database; dispatchers leave out a suspended one |
| Notifications, mail, audit and webhook stores | None in their calls. Tests cover `TenantUnavailableException` in each |
| Test routers in the test projects | A shared fake, visible through `InternalsVisibleTo`, replaces the ones each project has |
| `NotificationErasure`, `MailErasure`, `WebhookErasure` | Open the frame of each database. Tests that a suspended tenant is erased and an unreachable one is reported |
| `InternalsVisibleTo` of `Tasselli.Tenancy.EntityFrameworkCore` | Adds `Tasselli.Infrastructure`, `Tasselli.Webhooks.EntityFrameworkCore`, the catalog package and `Tasselli.Webhooks.Tests` |
| `AddTasselliDatabases` | Reads the list and the age of the snapshot through an internal member of the router; reports a reason for each index |
| Mapping methods of the features | None. The start check of the rows knows the packages whose tables it leaves out, and a test fails when one is missing |
| [Subject erasure](../content/subject-erasure.md) | How a participant reaches every tenant database, or the rows of every tenant |
| [Tenant databases](../content/tenant-databases.md), [audit trail](../content/audit-trail.md) | The router a host writes is replaced by one of the two registrations |

### Test plan

- Scope: no tenant, nested, parallel tenants, child service scope, `Task.Run`
  that outlives the frame, a scoped context resolved as a handler parameter.
- Account side: an account mail, an account notification and an audited save on
  the account context, with the catalog router registered.
- Suspension: dispatch waits and resumes, erasure and sealing run, an import in
  maintenance.
- More than 20 tenants in one process, to catch an internal service provider per
  tenant.
- A tenant chosen during the request: not a member, a tenant that asks for MFA,
  two tenants in turn, a second call while one is running, another tenant
  inside a marked endpoint, an impersonated session, a proof already redeemed,
  a missing claims source; each with one database for all tenants and with one
  for each.
- Rows, on SQLite, PostgreSQL and SQL Server: each way to read and to save, for
  the current tenant, another one and none; a row that lies about its tenant; a
  derived type; a host filter next to Tasselli's; a pooled context across two
  tenants; one context used for two tenants, with `Find` on a tracked row; an
  owned type changed alone; each mapping the start check refuses; an undeclared
  entity; ids that
  differ only in case or a trailing space; work across tenants.
- A marked endpoint that also asks for a step-up, with a tenant rule that asks
  for one: a valid proof, one that is too old for the stricter rule, none.
- An audited insert without a tenant, and each wrong order of the interceptors.
- Requests: every row of the answer table; a tenant id in a header, route and
  body is ignored; membership revoked between two requests.
- Catalog on SQLite, PostgreSQL and SQL Server: two creations of one id at once,
  two ids at once, ids that differ only in case, the last index.
- Provisioning stopped after each step and resumed; two runs at once; a host
  that returns the connection of another tenant, which must not be migrated; an
  active tenant without an identity row; a run that lost its lease.
- Adoption with an index in use, a retired one and 0; of a database that has
  data and no identity row; of one that another tenant adopted before.
- A product erasure participant with rows in a suspended tenant.
- Identity: two swapped connections, a missing row, each role, a long job with
  each way to create a context, a runtime login that cannot write the row.
- Rotation with requests running, on PostgreSQL and SQL Server.
- Catalog outage before and after `MaximumStaleness`, for requests and for the
  health check, with and without `accountOnly`.
- Health check: every tenant database down, more databases than one run can
  reach, a wrong identity, an old schema.
- The existing suites of the four features, run over the catalog router.
- The host's own list, on SQLite and both servers: two context types on one
  database, mail in the transaction of a host context and its rollback, a refused
  opening, a suspended tenant. On SQLite: a tenant added after the read, a list that
  cannot be read, each rule of the list, a missing role, index 0 inside a tenant, and
  an erasure, the sealer, the retention and a dispatcher while a row is left out.

### Delivery plan

1. Tenant scope, middleware and the closed router.
2. Catalog, identity check and the ambient factory.
3. Provisioning, adoption of existing databases, migration and credential
   rotation.
4. Row filter and save check. It needs only the first part.
5. Guides in English and Italian, with a worked example of each layout.

Parts 1 to 3 ship in one release: the first alone would leave a host with a
database per tenant without a router.

## Security considerations

| Threat | Scenario | Control |
| --- | --- | --- |
| Reaching another tenant by changing the request | A person sends another tenant's id | The tenant comes from the session, and membership is asked on every request |
| Tenant id taken from data | A shared row or a request names a tenant the person may not use | `RunInTasselliTenantAsync` asks membership and the tenant's entry rules |
| Rows of another tenant in one database | A query forgets the tenant | The row filter, or an error without a tenant. Undeclared entities stop the start |
| Saving a row of another tenant in one database | A request sends the id of a foreign row, and the handler attaches it | The save check, and the tenant column as a concurrency token |
| Compromised application with one database | An attacker runs their own SQL | Not addressed: the login can read every row. A database for each tenant, or row-level security set up by the host |
| Membership revoked during a session | A person is removed and keeps the session | Checked per request, not only at a refresh |
| Session without MFA in a tenant that asks for it | The context was selected with a password login | The tenant's MFA rule runs on every request of the tenant |
| Missing tenant | A handler or job forgets to set it | The factory throws, or the query with one database; no default exists |
| Tenant carried into later work | A task outlives its request | The frame is closed at the end. A context that was left open stays usable |
| Wrong connection in the catalog | Two rows are swapped by mistake | Identity row; the sealed value is bound to tenant, index and role |
| Writable catalog | An attacker in the API changes a row | The API login has `SELECT` only. Changes come from the provisioning login |
| Theft of all credentials | An attacker controls the API process | Partly addressed: it can decrypt the application connection of every tenant. One login per tenant limits what a single leaked credential opens, not what a compromised API opens |
| Changing audit records | An attacker in the API connects as the sealer or retention | The API login has no grant on their tables, unless the host runs the sealer in the API process |
| Hiding a wrong database | An attacker in the API rewrites the identity row | Runtime logins only have `SELECT` on it |
| Compromised provisioning process | It holds the administrator credential and every connection | Not addressed by Tasselli. Keep it off the network and run it only when needed |
| Tenant enumeration | A caller tries ids | Unknown, retired and foreign tenants answer the same 403. `Tenancy.Suspended` is shown only to members |
| Exhausting the catalog with unknown ids | A caller sends many | Membership is asked first; one extra read per second for each process |
| One tenant using up the connections or threads | Its database hangs, or it sends many requests | The pool limit the host sets; one identity check at a time with failures remembered |
| Leaks in logs | Provider errors contain connection details | Error types and indexes only, as `TenantDatabasePasses` does |

- **Failure mode.** Everything fails closed. The one tolerance is
  `MaximumStaleness`: during a catalog outage a suspension can take that long to
  reach a node.
- **Audit.** Create, activate, suspend, resume, retire, replace and reseal
  each add an audit entry in the same transaction as the catalog change,
  when the audit trail is registered. Entries name the tenant, index and role,
  never a connection.
- **Unauthenticated callers** reach nothing new.
- **What it does not protect.** Code inside a tenant can still open its own
  connection with a credential from elsewhere, and a person with access to the
  catalog and the Data Protection keys can open every tenant database.

## Drawbacks

- A new package, four tables in the account database and one in each tenant
  database.
- The account database becomes a dependency of every tenant operation and a
  more valuable target.
- Each request to a tenant endpoint asks the host for membership. A slow
  `CanSelectContextAsync` is felt on every request. The tenant's MFA rule is
  read each time as well.
- A host with another source of truth for its tenants copies them into the
  catalog, or keeps its list and does without the identity check, the ambient
  factory and provisioning.
- Four kinds of process, each with its own database login, is more to set up
  than one connection string.
- With a database per tenant, an application with one context type for accounts
  and tenants must split it.
- With one database, every entity needs a declaration, and shared and owned rows
  cannot be read for two tenants through one context.

## Rationale and alternatives

- **Keep the router open and add a reference implementation.** Hosts could still
  write one that breaks the rules, and every new member would be a breaking
  change. Closing it is cheap now and expensive later. An earlier text of this
  RFC said that no known host has its own router. That was wrong: a host with
  its own list of tenants and its own way to open their databases can have one,
  and the catalog would make it keep two lists.
  `AddTasselliTenantDatabaseSource` gives such a host the router without
  opening the interface.
- **A scoped service for the tenant.** Safer by nature, but singleton factories
  cannot see it and child service scopes lose it. Closing the frame removes the
  main risk of `AsyncLocal`.
- **Pass the tenant to every call.** The most explicit choice. It would change
  the signature of every store and repository, and `IDbContextFactory` has no
  place for it. The router stays available to code that wants to name a
  database.
- **An `Account` state next to "no tenant".** Two context types, or the
  declaration of each entity, already separate the two, so the state would only
  add a case to handle.
- **Tenant from the host name or a route value.** Common, and convenient for
  links. It is still a request value and needs the same membership check. A
  host can use it to select the session context.
- **Check identity in a connection interceptor.** It would run a second query
  inside the opening of a connection, and still not see physical connections.
- **Row-level security in one database.** Stronger than a query filter, because
  the database enforces it. It needs SQL text, which `src/` does not contain,
  and works differently on each provider. A host can add it below the row
  filter.
- **Only the filter, without a save check.** A prototype on EF Core 10 inserted
  and changed rows of another tenant with the filter in place.
- **A second RFC for the rows.** The scope would ship with a layout in which it
  protects nothing, and its rules would be fixed before that layout tested them.

If nothing changes, each host with a database per tenant keeps writing the most
sensitive part alone.

## Prior art

- Finbuckle.MultiTenant resolves a tenant by strategy and store and supports a
  database per tenant: <https://github.com/Finbuckle/Finbuckle.MultiTenant>. It leaves the
  verification of the database, provisioning and rotation to the application.
- EF Core documents multi-tenancy with a context factory and a connection
  string per tenant:
  <https://learn.microsoft.com/ef/core/miscellaneous/multitenancy>.
- Azure SQL's elastic database tools keep a shard map and validate a connection
  against it:
  <https://learn.microsoft.com/azure/azure-sql/database/elastic-scale-shard-map-management>.
  The identity row follows the same idea without a server-side procedure.

## Unresolved questions

Answered on 2026-12-24 with the recommendation of each question below, which the
text above follows.

1. **Default of `MaximumStaleness`.** Recommended: 5 minutes. A lower value
   makes a suspension certain sooner; a higher one survives a longer outage.
2. **Import of existing tenants.** A host that already has tenant databases
   needs to register one with a chosen index. Recommended: an `AdoptAsync` in
   the third part, with the same checks as creation.

## Future possibilities

- A test kit that calls each endpoint as one tenant with the ids of another and
  expects a refusal.
- Moving a tenant between servers with a short read-only window.
- A new instance id for a database after a restore, so that the other copy is
  refused. It changes two databases without a shared transaction and needs a
  design of its own.
