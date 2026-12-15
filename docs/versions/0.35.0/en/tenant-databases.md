# Route work to tenant databases

`Tasselli.Tenancy.EntityFrameworkCore` (namespace `Tasselli.Tenancy`) is the
contract notifications and the audit trail share to find the database of a
scope, an index or a context. A host with one database registers the built-in
router; a host with a database per tenant implements `ITenantDatabaseRouter`
once for every feature that uses it: notifications, the audit trail and, since
0.35.0, the mail outbox. Available since **0.32.0**.

The package references EF Core and the DI, logging and hosting abstractions,
and no other Tasselli package.

## One database

```csharp
services.AddDbContextFactory<AppDbContext>(options => options.UseNpgsql(app));
services.AddTasselliSingleTenantDatabase<AppDbContext>(
    sealerContextFactory: provider => provider.GetRequiredService<SealerContextFactory>(),
    retentionContextFactory: provider => provider.GetRequiredService<RetentionContextFactory>()
);
```

The built-in router has one database, index 0, which is also the account
database. `IndexOfAsync` answers 0 for any context, whatever its type.
`OpenAsync` opens each access role with its own factory:

| Access | Factory | Without its own factory |
| --- | --- | --- |
| `Application` | the registered `IDbContextFactory<TContext>` | required |
| `Sealer` | `sealerContextFactory` | uses the application factory and logs a warning once |
| `Retention` | `retentionContextFactory` | throws; retention never connects as the application |

Features register the built-in router themselves when no router is
registered, so a host that passes principal factories calls
`AddTasselliSingleTenantDatabase` before the features. A call with principal
factories after a router is already registered throws
`InvalidOperationException` instead of silently keeping the first one.

## A database per tenant

Implement `ITenantDatabaseRouter` and register it as a singleton before the
features:

| Member | Answers |
| --- | --- |
| `ForScopeAsync` | the database that owns a product scope; null when unknown |
| `ForIndexAsync` | the database with that index; null when unknown |
| `AccountDatabase` | the account-level database |
| `AllAsync` | every database, the account database included |
| `IndexOfAsync` | the database a context is connected to; null when unknown |
| `OpenAsync` | a new context on a database, connected as the access role's principal |

Rules the router must keep:

- `TenantDatabase.Index` is required, unique, non-negative and stable across
  restarts and deployments. Unsubscribe tokens and audit partitions (`s{Index}.`)
  name it, so an index is never reused for another tenant.
- Scope strings are unique across tenants: a scope maps to exactly one
  database.
- `IndexOfAsync` answers from the host's own tenant resolution, for example a
  tag the host sets on every context it opens. Tasselli cannot see which
  tenant a connection belongs to, and writers refuse a context whose index is
  null or differs from the target.
- `OpenAsync` connects `Sealer` and `Retention` as their own database
  principals and throws for `Retention` when none is configured. Tasselli
  cannot see which principal a returned context uses, so this is the router's
  responsibility.

## Start-time checks

`AddTasselliSingleTenantDatabase` and `RequireTenantDatabaseAccess(access)`
(which features call for the roles they use) register a check that runs before
any hosted service starts. The host refuses to start when:

- no `ITenantDatabaseRouter` is registered;
- `AllAsync` lists a null database, a negative index or an index twice;
- `ForIndexAsync` does not answer a listed index with that index;
- `AccountDatabase` is not one of the listed databases;
- `Retention` is required and the built-in router has no retention factory.

The check calls `AllAsync` once and `ForIndexAsync` once per database. It
opens no connection.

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

Since 0.35.0 the mail outbox is the third feature on the router. A host with a
database per tenant registers:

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
[the tenant dispatcher](/tasselli-dotnet/0.35.0/en/background-work#dispatch-the-outbox-of-every-tenant-database).

The router answers more for mail than for the other features:

- A connection id is unique only within its database. Tasselli passes the index
  of each item to your `IMailConnectionAuthority`, your token source and your
  `IMailAttachmentSource`, and none of them may look in another database. See
  [database index](/tasselli-dotnet/0.35.0/en/connected-mail#database-index).
- `IndexOfAsync` must answer for the context a writer holds: the mail outbox
  writer refuses any item, with `InvalidOperationException`, when it answers null,
  since the item records the database it was written to.
- The index recorded in an outbox payload must equal the database the
  dispatcher reads the row in, so an index is never reused for another tenant.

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

A hint never fails the save: a router that throws sends no hint and logs a
warning; one that answers null sends no hint. On a synchronous `SaveChanges`
the hint is sent only when `IndexOfAsync` completes synchronously, so the save
never blocks on the router; answer from data already on the context, such as a
tag. A transaction committed outside EF Core sends no hint.
Other nodes rely on polling, so a write waits up to `IdleInterval` there. A hint
for an index the passes do not know yet makes the next round read `AllAsync`
again, at most once per `MinimumInterval`.
