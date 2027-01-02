# Run Tasselli in production

A library cannot choose runtime settings: they belong to your application. This
page lists the ones that matter for a host built on Tasselli, what is not
supported, and how to size the database side.

## Runtime settings

| Setting | Advice |
| --- | --- |
| Tiered compilation and dynamic PGO | Leave the defaults, which are on. With PGO off, the loops we measured ran up to 2.2 times slower. |
| `PublishReadyToRun` | Set it in the application when cold start matters, for example when instances scale from zero. It also compiles the Tasselli assemblies. It makes the output larger and does not make a warm server faster. |
| Server GC | Web projects use it by default. Workstation GC uses less memory on a small instance. |
| DATAS | On by default with server GC since .NET 9: the heap grows and shrinks with the load. Keep it, and turn it off only after you measured your own load. |

Measure with the memory and CPU limits of the real deployment, because the
garbage collector sizes itself from them.

## Container memory

In a container with a memory limit, the managed heap can use 75% of it by
default. Leave the rest for thread stacks, native libraries and TLS.

Password hashing is the largest single user of memory in Tasselli. One Argon2id
verification takes 19 MiB, and an [imported hash](/tasselli-dotnet/0.41.0/en/passwords#import-existing-hashes)
may ask for up to four times that. This memory is native: the .NET heap limit
does not count it, so it has to fit in what the heap leaves free.
`MaximumConcurrentVerifications` caps how many run at once in a process, so plan
for:

```text
MaximumConcurrentVerifications x 19 MiB        (x 4 with imported hashes)
```

When you do not set the option, Tasselli allows as many as fit in an eighth of
the memory .NET reports, which is the heap limit, or the physical memory when
there is no limit:

```text
slot    = 19 MiB, or the memory of DummyHash when that is larger
default = reported memory / 8 / slot, rounded down
          at least 1, at most the processor count and 64
```

These defaults are computed, not measured, for a container with the default heap
limit and enough processors:

| Container | Reported memory | Default | Native memory |
| --- | --- | --- | --- |
| 256 MiB | 192 MiB | 1 | 19 MiB |
| 512 MiB | 384 MiB | 2 | 38 MiB |
| 1 GiB | 768 MiB | 5 | 95 MiB |
| 4 GiB | 3 GiB | 20 | 380 MiB |

The default is an estimate. Set the option yourself, or give the container more
memory, in these cases:

- Imported hashes cost their own memory, up to 76 MiB each. The default counts
  it only when [`DummyHash`](/tasselli-dotnet/0.41.0/en/passwords#verify-a-login) has their parameters.
- Other processes in the container leave less room.
- Your own `IPasswordHasher` needs more than 19 MiB.
- Code that calls the hasher directly does not pass through the gate.
- You raised the heap limit. The default rises with it, and above about 89% of
  the container its share is more than what is left.

On Linux, a container that passes its memory limit is usually killed, without a
.NET exception.

A value you set is kept, also when it does not fit. With `AddTasselliPasswords`
the host then starts and logs one warning in the category
`Tasselli.Authentication.Passwords`:

- `PasswordCredentialOptions.MaximumConcurrentVerifications is ...`: the value
  is higher than what fits. Set it to the number in the message or less, or give
  the container more memory.
- `One password check takes ... MiB of native memory, which does not fit ...`:
  not even one check fits, which can also happen with the default. Give the
  container more memory.

When you bind the options from configuration, a value equal to the default of
that moment counts as not set, and still follows a `DummyHash` you set later. To
fix the number, assign it in code after the binding.

More callers wait at the [verification gate](/tasselli-dotnet/0.41.0/en/passwords#storage-and-hashing)
when the number is small, and a caller that waits 5 seconds gets a 429. An
unknown login costs a full verification too, so a small gate is easier to keep
full on purpose. The limit per network slows this down only when the host passes
the [client network](/tasselli-dotnet/0.41.0/en/passwords#limits-and-the-client-ip), as the Tasselli
login route does.

## Not supported

**Invariant globalization.** Do not set `InvariantGlobalization` or
`DOTNET_SYSTEM_GLOBALIZATION_INVARIANT`. Tasselli normalizes Unicode text, and
without the ICU data the runtime can leave text that is not ASCII unchanged
without an error, as we saw on macOS. Search then keeps the accents, so `ete` no
longer finds `été`, and two spellings of the same character give different
action phrase digests. Some container images turn the mode on: Alpine and
chiseled .NET images do. Use an image that includes ICU, such as the chiseled
`-extra` variants, or install ICU and set the variable to `false`.

**Native AOT and trimming.** A host that uses EF Core or the interactive login
is not supported with `PublishAot` or `PublishTrimmed`. EF Core and other
dependencies need code that these modes remove.

**HTTP JSON options without a type resolver.** Do not set
`TypeInfoResolver = null` in `ConfigureHttpJsonOptions`: the host does not
start. Leave the default, or set a `DefaultJsonTypeInfoResolver` or a
source-generated `JsonSerializerContext`.

## Database connections

Every instance has its own connection pool, and every distinct connection
string has a pool of its own. Npgsql and SqlClient both stop at 100 connections
per pool by default, while PostgreSQL accepts 100 in total by default. Keep:

```text
instances x pools per instance x pool limit  <  server connection limit
```

- Count the extra instances that run during a rolling deployment.
- Count one pool for each database principal, such as the audit sealer, and one
  for each [tenant database](/tasselli-dotnet/0.41.0/en/tenant-databases).
- Leave room for migrations, backups and administration.
- Set the limit in the connection string: `Maximum Pool Size` on Npgsql,
  `Max Pool Size` on SqlClient. A smaller pool that makes a request wait briefly
  is better than a server that refuses connections.

A host can check this at start. The check is off unless you register it:

```csharp
using Tasselli.Infrastructure.Persistence;

builder.Services.AddTasselliConnectionLimitCheck<AppDbContext>(options =>
{
    options.Instances = 3;
    options.ReservedConnections = 10;
});
```

It adds up the pools of the registered contexts, multiplies them by `Instances`,
adds `ReservedConnections` and logs a warning when the server accepts fewer. It
runs in the background, once unless you set `Interval`. A database problem never
stops the host: the check logs another warning if it cannot read the limit.

- Call it once for each context. The context needs a registered
  `IDbContextFactory`; pass `contextFactory` for one that connects as another
  principal, such as the audit sealer.
- PostgreSQL gives its own limit, without the connections it reserves for
  superusers and privileged roles. Set `ServerConnectionLimit` for SQL Server,
  and for a PostgreSQL server behind a pooler such as PgBouncer. Set it also when
  the check logs that it cannot read the limit, which happens with a context that
  owns its connection, or gets one with `SetDbConnection`, for example from its own
  data source. The value then applies to every server the host uses.
- Contexts with the same connection string count as one pool, also when each has
  its own `NpgsqlDataSource`.
- A server is known by its name and port in the connection string, and a list of
  hosts by the text of `Host` alone, in any letter case. Two names of the same
  server, or two lists that overlap, count as different servers, and the sum of
  each is then too low. Two lists that differ only by `Port` count as one server,
  and its sum is too high.
- It does not see connections opened outside the registered contexts, or a limit
  set on one database or role. It sees
  [tenant databases](/tasselli-dotnet/0.41.0/en/production#tenant-databases) only when you add them.

Give each process a database role with only the rights it needs:
[who may write to the database](/tasselli-dotnet/0.41.0/en/secret-protection#who-may-write-to-the-database)
says why, and which right to keep apart.

### Tenant databases

A host with [a database per tenant](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant)
adds the databases of its `ITenantDatabaseRouter` to the same check, with or
without registered contexts:

```csharp
builder.Services.AddTasselliTenantConnectionLimitCheck(options =>
{
    options.Instances = 3;
    options.Interval = TimeSpan.FromHours(1);
});
```

Each database is compared with the limit of its own server, together with the
registered contexts on that server. The check lists the databases with `AllAsync`
and opens a context on each with `OpenAsync` to read the pool size from its
connection string. It connects only to read the limit: once for each PostgreSQL
server, through up to two other databases when the first does not answer, and
never when `ServerConnectionLimit` is set.

- **Counted roles.** `Application` always. `Sealer` and `Retention` count when a
  feature of this host declares them with `RequireTenantDatabaseAccess`, as the
  audit sealer and the audit retention do. If your own code opens one of these
  roles, declare it with the same call, or its pools are not counted.
- **The sum is the worst case,** with every pool full. With many tenants and the
  default of 100 connections per pool it is always above the limit. Set a small
  `Maximum Pool Size` in the connection string of each tenant. If the sum still
  does not fit, put a connection pooler in front of the server and set
  `ServerConnectionLimit` to the client connections the pooler accepts.
- **New tenants.** A tenant added after the start is not counted until the next
  check. Set `Interval`, from one minute to one day, to repeat the check. It logs
  a warning again only when the numbers change.
- **Failures.** A context that the router refuses, or does not open within 5
  seconds, is left out, and one warning says how many databases that affects and
  why. A registered context has the same 5 seconds. Work that is still running
  from an earlier check, on a database, on a registered context or on the list of
  databases, is not started again: if it never ends, that part is left out until
  the host restarts.
- **Duration.** The check spends at most one minute on opening the contexts, the
  registered ones included. It then reads the limits of up to four servers at the
  same time, with 15 seconds for each attempt.
- **Logs.** The lines of the check name the server, never a tenant, a user or a
  connection string, and EF Core does not log the reading of the limit. An
  `NpgsqlDataSource` with its own logger still writes the database name at the
  `Debug` level.

## Pooled contexts

`AddPooledDbContextFactory` reuses `DbContext` instances instead of building one
for each operation. It pools contexts, not connections, and changes none of the
limits above. The Tasselli stores ask for an `IDbContextFactory<TContext>`, so
the registration is the only change:

```csharp
builder.Services.AddPooledDbContextFactory<AppDbContext>(options =>
    options.UseNpgsql(connectionString));
```

Use it only for a context that holds no tenant, user or other request state. A
pooled instance goes from one request to the next, and EF Core resets only its
own state: a field or property you set on the instance stays there and reaches
the next request. EF Core also refuses to pool a context whose constructor takes
anything besides its options.

| Context | Pooled |
| --- | --- |
| Sessions, passwords and the other authentication stores, [audited](/tasselli-dotnet/0.41.0/en/audit-trail) records, webhooks, mail outbox, notifications, search, presence, detection and database tracing | Yes |
| Context with a tenant or user field, for example for a query filter | No |
| Contexts that the router opens for [a database per tenant](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant) | Tasselli builds them: do not register the tenant context yourself |

## SQL Server isolation

Turn on `READ_COMMITTED_SNAPSHOT` for every SQL Server database that Tasselli
uses, the databases of tenants included. EF Core turns it on only in a database
that it creates itself. The first statement shows the setting and the second one
changes it. That one disconnects other sessions, so run it in a maintenance
window:

```sql
SELECT is_read_committed_snapshot_on FROM sys.databases WHERE name = DB_NAME();
ALTER DATABASE CURRENT SET READ_COMMITTED_SNAPSHOT ON WITH ROLLBACK IMMEDIATE;
```

Without it a read waits for open writes, and two requests can block each other.
In our tests on SQL Server 2022, parallel refreshes of one session then failed
with a deadlock (error 1205), and the audit sealer waited for an open transaction
until its command timed out. [Retries](/tasselli-dotnet/0.41.0/en/production#command-timeouts-and-retries)
repeat a request that lost a deadlock, but they do not end such a wait.
PostgreSQL needs no setting for this.

## Command timeouts and retries

A command times out after 30 seconds by default on Npgsql and SqlClient. Set a
shorter limit for contexts that serve requests, so a slow database does not
hold every connection, and run migrations with their own longer one:

```csharp
builder.Services.AddDbContextFactory<AppDbContext>(options =>
    options.UseNpgsql(connectionString, npgsql => npgsql
        .CommandTimeout(10)
        .EnableRetryOnFailure()));
```

`EnableRetryOnFailure` repeats an operation after a transient error, such as a
failover or a deadlock. The Tasselli stores work under a retrying strategy. In
your own code:

- open a transaction inside `Database.CreateExecutionStrategy().ExecuteAsync`,
  because the strategy refuses one opened outside it;
- expect the whole delegate to run again, so keep mail and HTTP calls out of it
  and use the [outbox](/tasselli-dotnet/0.41.0/en/background-work);
- add the retries to the timeout: the worst case of a request is the sum of all
  its attempts and the waits between them.

## Response headers of your pages

Tasselli answers `Cache-Control: no-store` where a secret or a session is involved. The
headers that protect your pages in the browser are yours, because only you know what a
page loads. Before you go live, check that the public address sends:

| Header | Where | Value to start from |
| --- | --- | --- |
| `Strict-Transport-Security` | Every HTTPS answer, from the server that ends TLS | `max-age=31536000`; add `includeSubDomains` only when every subdomain has HTTPS |
| `X-Content-Type-Options` | Every answer | `nosniff` |
| `Content-Security-Policy` | Every HTML page | `default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`, then what your pages need; no `'unsafe-inline'` for scripts |
| `Referrer-Policy` | Every HTML page | `strict-origin-when-cross-origin`; `no-referrer` on a page that reads a token from its address |

`frame-ancestors` says who may show the page in a frame. Without it another site can put
your sign-in or your confirmation button under a page of its own. Name the exact origins
when a product of yours has to embed the page. For an API that serves only JSON:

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

Put it before the endpoints. `UseHsts` writes the header only for a request it sees as
HTTPS, so behind a proxy that ends TLS run the forwarded-headers middleware first, or set
the header in the proxy. When a BFF or a web server serves the pages, the headers belong
there. Start a new policy as `Content-Security-Policy-Report-Only` and read the reports
before you enforce it.

## Backups and restores

Tasselli makes no backup. Before you need one, prepare the
[recovery after a restore](/tasselli-dotnet/0.41.0/en/recovery-after-restore) and add its health check of the backups.

## Health checks

For the databases and the key ring, Tasselli has three ready-made checks for
ASP.NET Core health checks. They are off unless you add them:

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

| Check | Unhealthy | Degraded |
| --- | --- | --- |
| `AddTasselliDatabases` connects to every database of the registered [`ITenantDatabaseRouter`](/tasselli-dotnet/0.41.0/en/tenant-databases) | The account database does not answer, or the router cannot list the databases; with `AddTasselliTenantDatabases`, also a catalog list older than `MaximumStaleness` | Only other databases do not answer; with `AddTasselliTenantDatabases`, also a catalog that cannot be read while its list is young enough |
| `AddTasselliDbContext<TContext>` connects to the database of one registered EF context | The database does not answer, or the context cannot be created | Never, unless you pass `failureStatus` |
| `AddTasselliKeyRing` reads the [Data Protection keys](/tasselli-dotnet/0.41.0/en/secret-protection) from their storage and decrypts the current one | The storage does not answer, there is no key, or this instance can decrypt no valid key | No key is valid now, this instance can decrypt an older valid key but not the current one, or the current key is [stored in clear](/tasselli-dotnet/0.41.0/en/secret-protection#a-key-ring-stored-in-clear) although new ones are encrypted |

- ASP.NET Core answers 200 for Degraded, so one tenant database that is down
  does not take every instance out of rotation. The data of the entry names the
  indexes, such as `database:3`.
- With many tenant databases, pass `accountOnly: true` to the readiness check:
  otherwise every probe connects to all of them, four at a time.
- Each check ends after 5 seconds; pass `timeout` for another limit. A database
  that has not answered after four fifths of it counts as down, with the reason
  `timeout`. A database is not started when less than a quarter of that time is
  left: the data counts those as `not-checked`, which alone does not degrade.
  The next run begins with them, so with many databases a few runs reach all.
- With `AddTasselliTenantDatabases` a probe takes the list of tenants that was
  read last from the catalog. It causes a new read only when that list is older
  than `MaximumStaleness` or a tenant database refuses the connection, at most
  one each second. Suspended tenants are checked too. The data names each index with one reason: `unreachable`,
  `timeout`, `identity`, `schema` or `credential`. It also reports the catalog,
  with `accountOnly` too. Call the check without `accountOnly` less often, on an
  endpoint for monitoring: it opens a connection to every tenant database.
- With `AddTasselliTenantDatabaseSource` the same holds for the list of your host, and
  the reasons are `unreachable`, `timeout` and `refused`, or `left-out` for a row that
  breaks a rule of the list. Only a list older than
  `MaximumStaleness` causes a new read.
- Add `AddTasselliDbContext` for a database that the router does not know, such as
  the one of a module. Its entry is named `tasselli-database:` with the type name of
  the context; pass `name` when two contexts have the same one. The contexts of
  `AddTasselliTenantDatabases` need `AddTasselliDatabases`: a probe has no tenant.
- Give the probe that calls the endpoint a longer timeout than the checks. The
  Kubernetes default is 1 second: with it, one tenant database that hangs fails
  the probe of every instance before the 200 arrives.
- An instance with a wrong certificate can add a key of its own when it starts,
  and then reports Healthy although it cannot read older secrets. The other
  instances report Degraded, because they cannot decrypt the new key: check the
  certificates of all of them.
- Keep both out of the liveness probe. A restart does not repair a database, and
  it drops the requests the instance is serving.
- The checks say that a database accepts connections, not that its migrations
  ran. They never report exception messages.
- A host without a router adds one with `AddTasselliSingleTenantDatabase`.
