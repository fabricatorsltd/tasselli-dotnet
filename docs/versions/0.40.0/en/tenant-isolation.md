# Keep each tenant's data apart

Pick a layout, then make every request, job and message run inside one tenant.
Tasselli refuses work that has no tenant: there is no default one to fall back
to.

## Pick a layout

| | One database with a tenant column | A database per tenant |
| --- | --- | --- |
| Package | `Tasselli.Tenancy.Rows.EntityFrameworkCore` | `Tasselli.Tenancy.Catalog.EntityFrameworkCore` |
| What keeps tenants apart | A query filter and a check of each save, inside your application | A database and a login for each tenant, checked against an identity row |
| Contexts | One | One for the account database, one for the tenant databases |
| What it costs | A declaration for each entity | A provisioning process, a catalog and a connection pool for each tenant |
| Guide | [Worked example 1](/tasselli-dotnet/0.40.0/en/tenant-isolation#worked-example-one-database) | [Worked example 2](/tasselli-dotnet/0.40.0/en/tenant-databases#a-database-per-tenant) |

Both use the same tenant scope, so requests and jobs are written the same way.

What one database does not protect against:

- The login of the application can read every row. The filter and the save check
  stop mistakes of your code; they do not stop an application that is
  compromised, or SQL that somebody else runs with that login.
- SQL that does not go through an entity query has no filter. See
  [what stays open](/tasselli-dotnet/0.40.0/en/tenant-isolation#what-stays-open).

What a database per tenant does not protect against:

- The application process can decrypt the connection of every tenant. One login
  per tenant limits what a single leaked credential opens, not what a
  compromised process opens.
- A person with the catalog and the Data Protection keys can open every tenant
  database, and code that holds a credential from elsewhere can use it.
- A restored copy of a database looks like the original. Never run two copies
  under one identity.

## The tenant scope

`ITenantScope.Current` is the tenant of the running operation, or null. It
follows the async flow into singleton services and child service scopes, and it
ends with the work it was opened for: a task that is still running afterwards
has no tenant, and gets `TenantRequiredException`.

`AddTasselliTenantScope()` registers it. `AddTasselliTenantRows` and
`AddTasselliTenantDatabases` register it too, and so does
`AddTasselliTenantDatabaseSource`, so a worker needs no other call.

A tenant id has 1 to 128 characters, is not blank, has no control characters and
is compared exactly. Entering the same tenant again is allowed. Entering another
one from inside a tenant throws `InvalidOperationException`: end the first one
before you enter the next.

Give no tenant an id that differs from another one only in letter case or in
spaces at the end, because some databases compare the two as equal. The
[tenant catalog](/tasselli-dotnet/0.40.0/en/tenant-databases) refuses the second one. Tasselli's stores
compare the id again after a read: a row of the other tenant is not found, and a
write that meets one fails. So does a read of access rules or of the settings of a
person, instead of an answer without them.

### A request

Call `UseTasselliTenant` after `UseAuthentication` and `UseAuthorization`, and
mark the endpoints with `RequireTasselliTenant`, as the worked example does. It
needs [`AddTasselliIdentity`](/tasselli-dotnet/0.40.0/en/identity-http) and your
`ISessionClaimsSource`, which says who may use a tenant. The start fails without
them, when an endpoint is marked and `UseTasselliTenant` is never called, when a
SignalR hub is marked, and when a marked endpoint names a tenant of its own in
`RequireTasselliAssurance`.

The tenant is the context selected on the session, with `POST /session-context`.
A header, a route value or the body never selects it. On every request Tasselli
asks `CanSelectContextAsync` again and applies the tenant's MFA and access
rules.

| Case | Answer |
| --- | --- |
| No session | 401 `Authentication.Unauthorized` |
| No context selected | 409 `Tenancy.TenantRequired` |
| Not a member, unknown or retired tenant, or denied by a rule | 403 `Authentication.AccessDenied`, the same for all |
| MFA required | 403 `Authentication.MfaSetupRequired` or 401 `Authentication.MfaLoginRequired` |
| A step-up rule is not met | 401 `Authentication.StepUpRequired` |
| Invalid step-up proof | 400 `Authentication.InvalidProof` |
| The access policy cannot be read | 503 `Authentication.AccessPolicyUnavailable` |
| Suspended tenant, for a member | 403 `Tenancy.Suspended` |
| The tenant cannot be used now, or a source of yours fails or takes more than 5 seconds | 503 `Tenancy.Unavailable` with `Retry-After` |

On a marked endpoint that also confirms an action, a `Deny` of the tenant
refuses a verified action ticket too, and a rule that asks for a factor counts
as met by the verification of the ticket, which is at most 10 minutes old. An
action whose resource belongs to another tenant answers 404.

Some requests learn their tenant from data that all tenants share. Leave the
mark off and enter the tenant in the handler:

```csharp
await http.RunInTasselliTenantAsync(order.TenantId, async token =>
{
    await using AppDb database = await databases.CreateDbContextAsync(token);
    await AcceptAsync(database, order, token);
});
```

`RunInTasselliTenantAsync` admits the signed-in person to that tenant before the
work runs; the id is not trusted. It does not change the selected context. One
request enters several tenants one after the other, never at the same time. A
step-up proof is redeemed once in a request, so the rules of a second tenant can
refuse after the work of the first was saved: make that work safe to repeat. An
endpoint marked with `RequireTasselliTenant` cannot run inside it.

Requests with an API key have no session: authorize the key, then call
`ITenantScope.RunAsync`. The same holds for hub methods and for each message of a
long stream.

### A job

```csharp
await tenants.RunAsync("team-7", async cancellationToken =>
{
    await using AppDb database = await databases.CreateDbContextAsync(cancellationToken);
    await RecalculateAsync(database, cancellationToken);
}, stoppingToken);
```

`RunAsync` trusts its caller: it asks nobody whether the tenant may be used. A
job over many tenants calls it once for each. Create the context inside the
delegate.

With one database, `RunAsync` also opens and checks nothing, so a mistyped id
reads no row and can still insert some. A foreign key to your table of tenants
stops that. With a database per tenant it throws `TenantUnknownException`,
`TenantSuspendedException` or `TenantUnavailableException`.

### A message

A message handler is a job that reads the tenant from the message:

```csharp
await tenants.RunAsync(message.TenantId, async token =>
{
    await using AppDb database = await databases.CreateDbContextAsync(token);
    await HandleAsync(database, message, token);
}, cancellationToken);
```

Take the id only from a message that your own code wrote: the call does not
check it.

The dispatchers, sealers and erasures of Tasselli open the tenant of the
database they work on, when each tenant has one, so your code called from them
can use the context factory. With one database they work on the whole database,
with no tenant: your code called from there calls `RunAsync` itself.

## Worked example: one database

Prerequisites: a host with [`AddTasselliIdentity`](/tasselli-dotnet/0.40.0/en/identity-http), its
routes and your `ISessionClaimsSource`, and an EF Core context whose migrations
you own.

Declare every entity as owned by a tenant or shared by all, and put the tenant in
the key of each owned one:

```csharp
using Microsoft.EntityFrameworkCore;
using Tasselli.Tenancy.Rows;

public sealed class Invoice
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string TenantId { get; set; } = "";
    public string Number { get; set; } = "";
}

public sealed class Country
{
    public string Code { get; set; } = "";
    public string Name { get; set; } = "";
}

public sealed class AppDb(DbContextOptions<AppDb> options) : DbContext(options)
{
    public DbSet<Invoice> Invoices => Set<Invoice>();
    public DbSet<Country> Countries => Set<Country>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<Invoice>(invoice =>
        {
            invoice.IsTenantOwned(this, row => row.TenantId);
            invoice.HasKey(row => new { row.TenantId, row.Id });
        });
        modelBuilder.Entity<Country>(country =>
        {
            country.IsSharedByTenants();
            country.HasKey(row => row.Code);
        });
    }
}
```

When an owned row refers to another one, put the tenant in the foreign key too:

```csharp
public sealed class InvoiceLine
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string TenantId { get; set; } = "";
    public Guid InvoiceId { get; set; }
    public Invoice? Invoice { get; set; }
}

modelBuilder.Entity<InvoiceLine>(line =>
{
    line.IsTenantOwned(this, row => row.TenantId);
    line.HasKey(row => new { row.TenantId, row.Id });
    line.HasOne(row => row.Invoice)
        .WithMany()
        .HasForeignKey(row => new { row.TenantId, row.InvoiceId });
});
```

The database then refuses a line of one tenant on the invoice of another. Do not
leave out `HasForeignKey`: EF Core then adds a column `InvoiceTenantId` of its own
for the navigation, and a line of `team-7` can be saved on an invoice of
`team-8`. The key alone does not stop that, and neither does the check of the
save, which looks at the tenant of the line only.

Register the context, the scope and the rows:

```csharp
builder.Services.AddDbContextFactory<AppDb>(options => options.UseNpgsql(connectionString));
builder.Services.AddTasselliTenantScope();
builder.Services.AddTasselliTenantRows<AppDb>();

var app = builder.Build();
app.UseTasselliExceptionHandler();
app.UseAuthentication();
app.UseAuthorization();
app.UseTasselliTenant();
app.MapInvoices();
```

Call `AddTasselliTenantRows` after every registration that adds a save
interceptor to the context, such as `AddTasselliAuditTrail`.

Map the endpoints. None of them names a tenant:

```csharp
using Microsoft.EntityFrameworkCore;
using Tasselli.Authentication.AspNetCore;

public static class InvoiceEndpoints
{
    public static void MapInvoices(this IEndpointRouteBuilder app)
    {
        RouteGroupBuilder invoices = app.MapGroup("/invoices")
            .RequireAuthorization()
            .RequireTasselliTenant();

        invoices.MapGet("/", async (IDbContextFactory<AppDb> databases, CancellationToken cancellationToken) =>
        {
            await using AppDb database = await databases.CreateDbContextAsync(cancellationToken);
            return await database.Invoices.ToListAsync(cancellationToken);
        });

        invoices.MapGet("/{id:guid}", async (
            Guid id, IDbContextFactory<AppDb> databases, CancellationToken cancellationToken) =>
        {
            await using AppDb database = await databases.CreateDbContextAsync(cancellationToken);
            Invoice? invoice = await database.Invoices.SingleOrDefaultAsync(row => row.Id == id, cancellationToken);
            return invoice is null ? Results.NotFound() : Results.Ok(invoice);
        });

        invoices.MapPost("/", async (
            NewInvoice request, IDbContextFactory<AppDb> databases, CancellationToken cancellationToken) =>
        {
            await using AppDb database = await databases.CreateDbContextAsync(cancellationToken);
            var invoice = new Invoice { Number = request.Number };
            database.Add(invoice);
            await database.SaveChangesAsync(cancellationToken);
            return Results.Ok(invoice);
        });
    }
}

public sealed record NewInvoice(string Number);
```

With `team-7` selected on the session, the new invoice gets `team-7`, the list
holds the invoices of `team-7`, and the id of an invoice of `team-8` answers 404.

### What the rows enforce

Queries on an owned entity carry a filter named `TenantRows.FilterName`. A query
without a tenant throws `TenantRequiredException`; shared entities stay
readable. A context serves one tenant, or the work across tenants, never both:
a second one throws `TenantRowException`.

| A save finds | Result |
| --- | --- |
| A new row without a tenant | It gets the current one |
| A row of the current tenant | Saved |
| A row of another tenant, or one moved to another | `TenantRowException`, nothing is saved |
| No current tenant | `TenantRequiredException`, nothing is saved |

The tenant column is a concurrency token that no save changes. A row that claims
the current tenant while the stored one belongs to another matches nothing, and
the save throws `DbUpdateConcurrencyException`: a 500 unless your host maps it.
Do not answer that conflict with `Reload` or `GetDatabaseValues`, which read the
row of the other tenant.

A text column accepts ids of 1 to 128 lowercase ASCII letters, digits, `-`, `_`
and `.`, because some databases compare text without regard to case or trailing
spaces. A `Guid` column accepts ids in the lowercase 36-character form. With
another id a query or a save throws `InvalidOperationException`.

The host does not start when an entity is neither owned nor shared, when a table
with rows of a tenant has no tenant column (an owned type in its own table,
table-per-type inheritance, a split entity), when a stored procedure saves them,
or when the save interceptors are in another order. Declare the root of a
hierarchy; derived and owned types follow it. A query filter of your own on an
owned entity needs a name. The tables that Tasselli maps need no declaration; a
[key ring](/tasselli-dotnet/0.40.0/en/secret-protection) in the same context does:
`modelBuilder.Entity<DataProtectionKey>().IsSharedByTenants()`.

A table that already has its tenant column needs no migration.

### Work across tenants

A report or a retention job reaches all tenants in two visible steps: it runs
inside `ITenantRows.RunAcrossTenantsAsync`, and each query names the filter it
ignores.

```csharp
await rows.RunAcrossTenantsAsync(async cancellationToken =>
{
    await using AppDb database = await databases.CreateDbContextAsync(cancellationToken);
    int count = await database.Invoices
        .IgnoreQueryFilters([TenantRows.FilterName])
        .CountAsync(cancellationToken);
}, stoppingToken);
```

A query that does not name the filter throws. A saved row keeps its tenant and a
new one names it. It cannot start inside a tenant, and no tenant can be entered
from inside it. `Find` and `LoadAsync` on owned entities throw there when they
reach the database.

### Import rows of several tenants

`IBatchUpserter` pairs each incoming row with the stored row that has the same key. When
rows belong to tenants, put the tenant in the key and set `Owner`:

```csharp
builder.Services.AddSingleton<IEfUpsertMap<OrdersDb, Order, OrderKey>>(
    new EfUpsertMap<OrdersDb, Order, OrderKey>(
        db => db.Orders,
        row => new OrderKey(row.TenantId, row.Number))
    {
        Owner = row => row.TenantId,
    });
builder.Services.AddEfBatchUpserter<OrdersDb, Order, OrderKey>();
```

- The key decides which stored row a batch updates. With `row.Number` alone, the order 1
  of one tenant updates the order 1 of another one.
- `Owner` checks the pair. A batch whose key also matches a row of another owner is
  refused with `InvalidOperationException`, and nothing is written.
- The `scope` of `UpsertBatchAsync` does not narrow the rows. It only states what the
  caller means to change.

When the entity has a `TenantId`, the key does not name it and `Owner` is missing, the
first batch writes a warning, once in a process for each entity and key type, and goes
on. An entity marked with `IsTenantOwned` needs no `Owner`: its filter finds the rows of
the current tenant only, and an import across tenants is refused. With a database for
each tenant, or a key that is unique across tenants, the warning is a false alarm:
setting `Owner` silences it.

### What stays open

- `IgnoreQueryFilters()` without names removes the tenant filter too, also from
  a subquery's outer query. Always name the filters.
- With the filter ignored, `ExecuteUpdate` and `ExecuteDelete` reach the rows of
  every tenant, with or without `RunAcrossTenantsAsync`.
- With the filter, `ExecuteUpdate` reaches only the current tenant, but it can
  set the tenant column and give rows away.
- `Reload` and `GetDatabaseValues` read the row of a tracked key without the
  filter.
- `Find` and `Local` return rows the context already tracks and send no command,
  so nothing is checked.
- A compiled query keeps the tenant of the moment it is called, also when its
  rows are read later.
- A foreign key can point at a row of another tenant, and a cascade follows it,
  unless its tenant column is the one of the row itself. Name that column in
  `HasForeignKey`, and check the foreign keys in your migration.
- With an optional foreign key that holds the tenant, set the id property, not
  the navigation.
- A shared entity with a required navigation to an owned one loses rows when the
  navigation is included. Let the owned side hold the reference.
- SQL that does not go through an entity query has no filter, and Tasselli's own
  tables have none: a query on their record types names the scope.
- A context with owned rows cannot use a compiled model or precompiled queries.
- A context without `AddTasselliTenantRows`, such as one built from options made
  by hand, has the filter and no start check. Its first query of the rows of a
  tenant throws `InvalidOperationException`. A context that only adds rows, or
  ignores the filter in every query, does not reach that check and saves
  unchecked. For a context that only reads, call `UseTasselliReadOnlyTenantRows()`
  on its options: queries work, and every `SaveChanges` throws
  `TenantRowException`.
