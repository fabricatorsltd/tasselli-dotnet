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
verification takes 19 MiB, and an [imported hash](doc:passwords#import-existing-hashes)
may ask for up to four times that. `MaximumConcurrentVerifications` caps how
many run at once in a process and defaults to the processor count, so plan for:

```text
MaximumConcurrentVerifications x 19 MiB        (x 4 with imported hashes)
```

With 8 processors that is 152 MiB, or 608 MiB in the worst case. Lower the
option on a small instance: more callers then wait at the
[verification gate](doc:passwords#storage-and-hashing).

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

## Database connections

Every instance has its own connection pool, and every distinct connection
string has a pool of its own. Npgsql and SqlClient both stop at 100 connections
per pool by default, while PostgreSQL accepts 100 in total by default. Keep:

```text
instances x pools per instance x pool limit  <  server connection limit
```

- Count the extra instances that run during a rolling deployment.
- Count one pool for each database principal, such as the audit sealer, and one
  for each [tenant database](doc:tenant-databases).
- Leave room for migrations, backups and administration.
- Set the limit in the connection string: `Maximum Pool Size` on Npgsql,
  `Max Pool Size` on SqlClient. A smaller pool that makes a request wait briefly
  is better than a server that refuses connections.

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
| Session, password and other authentication stores | Yes, unless you register an `IAccessContextObserver` |
| [Audited](doc:audit-trail) records | Yes, unless you pass the context to `IAuditCaptureSwitch.RecordAsync` |
| Webhooks, mail outbox, notifications, search, presence, detection and database tracing | Yes |
| Context with a tenant or user field, for example for a query filter | No |
| Contexts that an `ITenantDatabaseRouter` opens for [a database per tenant](doc:tenant-databases#a-database-per-tenant) | No: the connection and the tenant tag belong to one tenant |

The two exceptions keep a note for each context instance until its save commits.
If the save fails, the note outlives the request:

- With an [access observer](doc:access-context#react-to-events), the event of the
  failed save can reach the observer later, together with an event of another
  request.
- With a capture switch, the next save on that instance can record a type whose
  capture is off.

Use `AddDbContextFactory` for those contexts.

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
  and use the [outbox](doc:background-work);
- add the retries to the timeout: the worst case of a request is the sum of all
  its attempts and the waits between them.
