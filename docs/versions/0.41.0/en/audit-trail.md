# Keep a tamper-evident audit trail

Use the audit trail to record who created, changed or deleted a designated
record, when, why, and what the values were before and after. Entries are
written in your own `SaveChanges`, so a change and its audit entry commit or
roll back together. Tasselli links the entries into a hash chain and signs
checkpoints, so an edit made later in the database is detected.

Every part is opt-in. A host that registers nothing keeps its schema. The audit trail has two streams:

- `Records`: the entries for the entities you mark, described below.
- `Access`: the existing `authentication_audit` rows (sign-in, sign-out,
  failures, step-up, impersonation), chained when you enable the access
  chain (see below). The client data of those events is a
  separate feature, the [access context](/tasselli-dotnet/0.41.0/en/access-context), which works without
  the audit trail.

## What Tasselli supplies

A library cannot make a system compliant with 21 CFR Part 11. Compliance is a
property of a validated system operated under procedures. This table states
which controls Tasselli supplies as tested mechanisms, and which stay with the
product and the operator. Electronic signatures (Part 11 subpart C) are out of
scope: Tasselli has no signature support.

| Clause | Tasselli supplies | Product | Operator |
| --- | --- | --- | --- |
| 11.10(a) Validation, detect altered records | Test evidence per release, the chain verifier | Validate the configured system, assess Tasselli as a supplier | Run the validation |
| 11.10(b) Copies for inspection | Export per chain and range as JSON Lines and CSV, with a manifest | Decide who exports, present the copy | None |
| 11.10(c) Record protection | No update or delete API on audit tables | Retention period per record type | Backups, restore tests, database permissions (see "Grant database permissions") |
| 11.10(d) Limit access | Sessions, MFA policy, attempt limits, permission router | Who is authorized | Account provisioning |
| 11.10(e) Audit trail of record changes | Capture, hash chain, signed checkpoints, export | Mark the entities, never write them around the capture path | Clock synchronization |
| 11.10(f) Sequencing of steps | None: the audit records the sequence you enforced | Workflow rules | None |
| 11.10(g) Authority checks | Permission router; an entry can carry the permission that admitted a change | Permission definitions | None |
| 11.10(h) Device checks | Session id on each entry; user agent and client version in the access context | Instrument or terminal identity where required | None |
| 11.30 Open systems | Signed checkpoints, optional external anchor, protected fields | None | TLS and network controls |
| 11.50 to 11.300 Electronic signatures | Out of scope | Implement outside Tasselli if needed | Procedures |

The remaining 11.10 clauses (training, written policies, document control) are
organizational. EU GMP Annex 11 sections 9 and 12 map onto the same mechanisms.

## Register the audit trail

Reference `Tasselli.Auditing.EntityFrameworkCore`, apply the tables to your
`DbContext` and generate the migration with your own EF tooling. Tasselli
ships no migration and no SQL:

```csharp
protected override void OnModelCreating(ModelBuilder modelBuilder)
{
    modelBuilder.ApplyTasselliAuditTables("audit");
}
```

The call maps five tables: `audit_entries`, `audit_pending`, `audit_seals`,
`audit_chain_heads` and `audit_checkpoints`. They hold no foreign key to your
tables. `audit_entries` has the indexes Tasselli's own reads use, which start with
the chain. If you query it by actor, by transaction or by entity across chains,
add your index after the call, for example
`modelBuilder.Entity<AuditEntryRecord>().HasIndex(row => row.TransactionId)`;
each one adds a write to every audited row. Then register the interceptor and tell Tasselli who acts:

```csharp
builder.Services.AddDbContextFactory<AppDbContext>(options => options.UseNpgsql(connectionString));
builder.Services.AddScoped(provider =>
    provider.GetRequiredService<IDbContextFactory<AppDbContext>>().CreateDbContext());
builder.Services.AddTasselliAuditTrail<AppDbContext>(options =>
{
    options.DisconnectedUpdates = AuditDisconnectedUpdates.Reload;
});
builder.Services.AddTasselliAuditSessionActor();
```

- `AddTasselliAuditTrail<TContext>` adds the `SaveChanges` interceptor to
  `AddDbContext`, context factories and pools, and registers `IAuditScope`,
  `IAuditTrail` and the default partition resolver. The sealer, export and
  verification read through a registered `IDbContextFactory<TContext>`, so
  register one (`AddDbContextFactory`) as above, or next to `AddDbContext` with
  a singleton options lifetime.
- Sealing is separate: see "Seal the chain and sign checkpoints" below.
- Actor sources, partition resolvers and `IAuditScope` are singletons. Read
  request data through an async-flow accessor, never from a captured scope.
- Protected fields need an `ISecretProtector` in the container.
  `AddTasselliDataProtection` registers one.

## Mark the records

Mark each entity that is an electronic record twice: the `[AuditedRecord]`
attribute and `IsAuditedRecord` in the model. The host does not start when only
one is present (see "What the host checks when it starts").

```csharp
using Tasselli.Application.Auditing;

[AuditedRecord]
public sealed class Batch
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Tenant { get; set; } = "";
    public string Name { get; set; } = "";
    public string? Secret { get; set; }
    public string? Note { get; set; }
    public Guid Version { get; set; } = Guid.NewGuid();
}

modelBuilder.Entity<Batch>(batch =>
{
    batch.Property(row => row.Version).IsConcurrencyToken();
    batch.IsAuditedRecord(options =>
        options
            .EntityType("batch")
            .ReasonRequired(AuditReasonRequirement.OnModifyAndDelete)
            .Exclude(row => row.Secret)
            .Protect(row => row.Note)
    );
});
```

| Option | Effect |
| --- | --- |
| `EntityType(name)` | The stable name stored on each entry. The default is the CLR full name: set it, because a rename otherwise splits the record's history |
| `ReasonRequired(requirement)` | `None`, `OnModifyAndDelete` or `Always`: the save fails with `Audit.ReasonRequired` without a reason |
| `Protect(property)` | The value is encrypted with `ISecretProtector`; the chain hashes the ciphertext |
| `Exclude(property)` | Only the fact that the field changed is recorded |
| `ReloadWithoutConcurrencyToken()` | Accepts the record without a concurrency token: concurrent changes are then not noticed (see "Records without a version column") |

`Protect` and `Exclude` hold for the property and for everything an entry stores
below it: the fields of an owned or complex type, in the same table, in a table
of its own or in a JSON column, and the elements of an owned collection.

- `Protect(row => row.Home)` encrypts `Home.City` and `Home.Geo.Point`. Where two
  rules cover a field, the stricter one wins, whatever their order: `Exclude`,
  then `Protect`.
- The rules of an audited base type also hold for a derived type you configure
  itself.
- They hold for an entry you write with `IAuditTrail.AppendAsync` too, when it
  names the stable type of an audited entity of that context and the field by its
  path or its key. A change named after an object (`Home`) holds the whole object,
  so the strictest rule on anything below it covers the whole change. A stricter
  capture in the draft stays.
- A rule that covers no field an entry stores is refused: a navigation, an unmapped
  property, a member of a value stored whole, such as one behind a value
  converter.
- An entry names its record by the primary key and an element of an owned
  collection by its own key (`Lines[7].Sku`), both as plain text. A rule on a
  property of the primary key, or on a collection, is therefore refused when that
  key is a value such as a text, a date or an enum, also one the database can
  generate or stores as a number. It is accepted when the key is a number or a `Guid`,
  a type of your own stored as one, or a key of the elements that no property of your
  class holds. That key stays readable in the entry's key or in the field name.

### What the host checks when it starts

A host that calls `AddTasselliAuditTrail<TContext>` checks the model of `TContext`
when it starts: both marks of each record, the `Protect` and `Exclude` rules, the
declared fields and the concurrency token that `DisconnectedUpdates.Reload` needs. When
one of these fails, the host does not start, and the message names the entity and the
property. A host that only seals or exports is checked too: give it the same
`DisconnectedUpdates` as the hosts that save.

The host logs a warning when a `Protect` rule holds for a stored field and no
`ISecretProtector` is registered: a save that writes an entry of that type then fails. A
host that only seals or exports needs none and can ignore the warning.

The check runs after your own hosted services have started. It reads the model and no
data. It tries `IDbContextFactory<TContext>`, then the
registered `TContext`, then the `ITenantDatabaseRouter`, until one of them builds the
context, for at most 10 seconds. When none does, for example because the context needs a
request or a tenant, the host starts: the model is checked on the first save, and every
save on it throws until the model is right.
`AuditModelSnapshot.Describe` checks the marks, the rules and the declared fields in a
test.

### What an entry holds

| Change | Captured |
| --- | --- |
| Created | Every mapped scalar property with its new value |
| Modified | Each property that changed, old and new; unchanged properties are not repeated |
| Deleted | Every mapped scalar property with its old value, so deleted content stays in the trail |
| Owned types and JSON columns | Folded into the owner's entry under dotted names (`Address.City`) |
| Collections of complex types | Not captured: use an owned collection (`OwnsMany`) for content the record must keep |
| Navigations | Foreign key scalars only |
| Store-generated values | Marked `storeGenerated`, value omitted |

Do not exclude a field that is part of the record you must keep; your validation
states which fields are excluded and why. Owned types cannot be audited on their
own: audit the owner. A derived type (TPH, TPT or TPC) of an audited record is
audited with the settings of its nearest audited base type, under that base's
`EntityType`, unless you configure it itself; mark only the base. Settings of its
own replace the base type's, except the `Protect` and `Exclude` rules, which add up.
`dotnet ef migrations add` writes a fixed marker for each audited type in the
model snapshot, and changing the audit settings creates no migration operation.
Do not use a compiled model (`dotnet ef dbcontext optimize`) with audited
records: it cannot hold the settings, so the host does not start, and every
`SaveChanges` on that context throws `InvalidOperationException` instead of saving
without an entry.
Entries of one `SaveChanges` share a transaction id. One
entry may hold at most 262,144 characters of serialized changes; a larger value
fails with `Audit.PayloadTooLarge`, so record large documents as a digest plus
your storage reference.

### Stable field keys and display hints

An entry names each field by its property path (`Address.City`), so renaming a
property splits the field's history. Declare a stable key with `Field`, and
optionally a hint that tells readers how to show the value:

```csharp
batch.IsAuditedRecord(options =>
    options
        .EntityType("invoice")
        .Field(row => row.Status, "status",
            AuditFieldHint.Enum<InvoiceStatus>(status => status.ToKey()))
        .Field(row => row.CustomerId, "customer",
            AuditFieldHint.Reference("sales.customer"))
        .Field(row => row.Total, "total", AuditFieldHint.Decimal)
        .Field(row => row.Number, "number")
);
```

| Hint | Meaning |
| --- | --- |
| `Text`, `Number`, `Decimal`, `Boolean`, `Date`, `DateTime` | The value is shown in that format |
| `Enum<T>(label)` | The entry also stores `oldLabel` and `newLabel`: the stable key `label` returns for each side. Use keys, never translated text |
| `Reference(entityType)` | The value is the key of a record of that stable entity type |

- A field without `Field` keeps its property path, and its entries do not
  change. A key alone (no hint) renames the field and nothing else.
- Adopting `Field` on a field that already has entries changes its name from
  the path to the key, so its history splits. Keep a label map from the old
  path to the key in your reader.
- A key uses `a-z`, `0-9`, `.`, `_` and `-`, at most 128 characters, and is
  unique within the entity type. A key must not equal the stored name of
  another field. A path must name a mapped scalar property, a property of a
  complex type or of an owned reference; the model is checked when the host
  starts, on the first save and by `AuditModelSnapshot.Describe`.
- Labels exist on Plain fields only: a label of a protected or excluded value
  could reveal it. `Field` with an enum hint on a field that a `Protect` or
  `Exclude` covers throws. A format hint without labels is allowed there.
- An enum hint must match the property type (nullable included), and its
  label function must return a distinct non-empty label of at most 128
  characters for every member. A label function that throws fails the save with
  `Audit.InvalidValue`.

An entry whose fields carry a hint is written as payload format 2: the field
objects gain `format`, `ref`, `oldLabel` and `newLabel`. Every other entry
stays payload format 1, byte for byte, and existing chains verify unchanged:
the payload version is part of the hashed content but no verifier, export or
tool branches on it. Explicit drafts can set `Format`, `OldLabel`, `NewLabel`
and `ReferenceType` on `AuditFieldChange`; a combination the writer cannot
store as given (labels without the enum format, labels on a protected field,
a reference format without a type, an over-long label) fails with
`Audit.InvalidValue`.

`AuditModelSnapshot.Describe(model)` returns the audited shape as text: entity
type keys, stored field names, captures, hints and enum label sets. Compare it
with a stored copy in a test, so a code change that alters a key or a label
fails the build:

```csharp
Assert.Equal(File.ReadAllText("audit-model.txt"), AuditModelSnapshot.Describe(db.Model));
```

To pin one record on its own, pass its entity type:
`AuditModelSnapshot.Describe(db.Model.FindEntityType(typeof(Batch))!)` returns the
block of that record alone. The whole model is still checked. A derived type without
settings of its own gives the block of its audited base type, and a type that is not
audited throws `ArgumentException`.

### Updates of detached entities

The audit trail knows the old values of an entity only when the current
context lease loaded it with a tracking query, inserted it, or saved an update
that wrote every one of its properties. Any other modified audited entity is
disconnected: one attached with `Update`, one attached with `Attach` and then
changed (a stub with only its key and token set, for example), one detached and
attached again, and one whose earlier save wrote only some of its properties,
because its other values are still the ones you attached. A pooled context
starts each lease knowing nothing. `DisconnectedUpdates` decides: `Reload` (the
default) reads the row once and takes the old values of the properties being
saved from it, complex type properties included, so the unchanged properties of a stub are not written; it needs
a concurrency token on the entity, which startup checks, unless the record
[does without](/tasselli-dotnet/0.41.0/en/audit-trail#records-without-a-version-column). The tenant column of
[`IsTenantOwned`](/tasselli-dotnet/0.41.0/en/tenant-isolation#what-the-rows-enforce) does not count,
because no save changes it. `Refuse` fails with
`Audit.DisconnectedUpdate`. Entities loaded and changed in the same context,
the normal path, cost no extra read.

A delete records every old value and resolves its partition from them, so an
audited entity removed without being loaded (a stub passed to `Remove`, or one
attached and then removed) is treated the same way: `Reload` reads its row and
`Refuse` fails. A removed stub that does not carry its owned values fails with
`Audit.DisconnectedUpdate` in both modes, because the read covers the owner's
own columns only: load the record with a tracking query before you remove it.

With `Refuse`, an entity loaded in the same context needs no read and no
concurrency token, so its old values are the ones it was loaded with. If
another writer changes the row in between, the entry records the loaded value
as old, not the one the update overwrote. Give audited entities a concurrency
token in both modes, so such a save fails instead.

`Entry(entity).Reload()` and `GetDatabaseValues()` called by your own code are
not seen: the entity stays unknown, so its next change costs one more read with
`Reload` and fails with `Refuse`. Load it again with a tracking query instead.

Inside a transaction you opened, entities a save wrote become known only when
the transaction commits. A rollback (or a rollback to a savepoint) makes the
context forget everything it knew, because its tracked values may no longer be
the database's: the next change of an audited entity is reloaded, or refused
with `Refuse`. A transaction disposed without commit or rollback leaves the
entities saved in it unknown. Under an ambient `TransactionScope` the same
rule holds: the entities a save wrote become known when the scope commits, and
a scope disposed without `Complete` makes the context forget everything.

#### Records without a version column

`Reload` refuses a record without a concurrency token. When you cannot add a version
column, accept that for the one record:

```csharp
modelBuilder.Entity<Setting>().IsAuditedRecord(options =>
    options.EntityType("setting").ReloadWithoutConcurrencyToken());
```

The old values of a detached entity are still read from the database just before the
save, but nothing shows a change by somebody else:

- The save overwrites a change made since your client read the row, without an error.
- When another writer commits between that read and the save, the entry holds the value
  that was read as the old one, not the one the save overwrote. The overwritten value
  is then in the trail only if the other writer is audited too. For an entity loaded in
  the same context, this holds from the moment it was loaded.

The other records keep the check. Do not mark the key as a concurrency token to pass
it: a key never changes, so the token never shows a change, and nothing in the model says
so. A tenant column is no version either, but it still keeps a save away from the row of
another tenant. With `Refuse` the option has no effect.

### Generated keys

Tasselli cannot know a database-generated key before the insert. For such an
entity, save inside an explicit transaction; without one the save throws
`Audit.TransactionRequired` before anything is written. Client-generated keys
(`Guid`) need no transaction and are the recommended choice. Wrap the unit of
work in `CreateExecutionStrategy().ExecuteAsync` when your provider retries.

The entry of such an entity is written when its save completes. An interceptor that
calls `SaveChanges` again in `SavedChanges` must therefore run after the audit one:
register it later. Before that, its save throws an `InvalidOperationException`. When a
save fails after the insert, or does not accept its changes, roll back the whole transaction, not to a savepoint: until
then every other save of that context in it is refused. Do not commit it.

## Give each change a reason

Open an `IAuditScope` around the use case:

```csharp
using (scope.Begin(
    new AuditReason("data-correction", "Wrong batch size entered"),
    authority: "batch.edit"))
{
    batch.Name = "B-1042";
    await context.SaveChangesAsync(cancellationToken);
}
```

`AuditReason(Code, Text)` takes a code from your own catalogue (at most 100
characters) and free text (at most 2000). `authority` records the permission
that admitted the change and `correlationId` ties entries to a request. Scopes
nest and follow the async flow, so parallel use cases keep their own.

## Name the actor

Every entry names the human who acted, as `SubjectKey`, and, in an
impersonation session, the account the session belongs to as `OnBehalfOfKey`.
For a signed-in user both keys are hashes, not user ids. To show a name, compute
`AuthenticationRules.SubjectKey(subject)` (in `Tasselli.Authentication`) for your
users, or store it beside each one, and compare.

- Requests: `AddTasselliAuditSessionActor()` (in
  `Tasselli.Authentication.AspNetCore`) reads the actor from the
  authenticated Tasselli session. In an impersonation session the staff member
  is the actor and the impersonated account is `OnBehalfOfKey`.
- Calls of another service: `AddTasselliAuditSignedCallActor()` names the person
  of a [signed call](/tasselli-dotnet/0.41.0/en/signed-calls#name-the-actor-in-the-audit-trail).
- Jobs and services: the default actor source returns no actor, and a save
  without one fails with `Audit.ActorMissing`. Run the job as a named actor:

```csharp
using (scope.RunAs(new AuditActor("job:nightly-import", AuditActorKind.Service)))
{
    await context.SaveChangesAsync(cancellationToken);
}
```

`AuditActorKind` is `User`, `Service` or `System`. `DisplayName` stores a plain
name snapshot, so it can never be erased with a key. To resolve actors in some
other way, register your own `IAuditActorSource`.

## Partitions and tenancy

A chain is identified by its stream and a partition key, for example
`Records:default`. Each partition has its own sequence, checkpoints and export.
A partition key is 1 to 128 characters from `[a-z0-9._-]`, so no database
collation changes how keys compare; anything else fails with
`Audit.InvalidPartition`.

| Product shape | What you do |
| --- | --- |
| Single tenant | Nothing: everything goes to the partition `default` |
| Shared schema with a tenant column | Register an `IAuditPartitionResolver` that returns the tenant key from the record's own values |
| Database per tenant | Each tenant database holds its own audit tables; `AddTasselliAuditTenantSealer` seals them all through the tenant catalog |
| Schema per tenant | Pass the schema to `ApplyTasselliAuditTables`; same as database per tenant |

```csharp
public sealed class TenantPartitions : IAuditPartitionResolver
{
    public ValueTask<string> ResolveAsync(AuditPartitionRequest request, CancellationToken cancellationToken) =>
        ValueTask.FromResult(request.Values?.GetValueOrDefault("Tenant") as string ?? "default");

    public ValueTask<string?> ResolveActorPartitionAsync(
        AuditActor actor, string? actorContextKey, CancellationToken cancellationToken) =>
        ValueTask.FromResult(actorContextKey);
}
```

- Derive the partition of a record from the record itself
  (`AuditPartitionRequest.Values`), never from the request. A record then always
  lands in its own tenant's chain.
- When a resolver is registered, a save also fails with `Audit.InvalidPartition`
  if the actor's selected context maps to another partition
  (`ResolveActorPartitionAsync`). An interactive user without a selected
  context is refused. Service and system actors without a context are not
  checked. Set `AuditTrailOptions.RequireContextMatch` to override.
- Staff who work across tenants open the scope with
  `Begin(..., authority: "...", crossPartition: true)`. The flag is not an
  authorization: your code must have made a permission decision first.
- A modified record whose old and new values resolve to different partitions
  fails with `Audit.PartitionChanged`. Move a record as a delete plus a create.

### Database per tenant: the database prefix

A host with a database per tenant registers
[`AddTasselliTenantDatabases`](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant), or
[`AddTasselliTenantDatabaseSource`](/tasselli-dotnet/0.41.0/en/tenant-databases#your-own-list-of-tenants)
with its own list of tenants, and every audit partition names its database:
`s{Index}.c-{companyKey}` or `s{Index}.c-{companyKey}.{retentionClass}`, built
with `AuditPartitions.Company(index, companyKey, retentionClass)`.
`companyKey` is `[a-z0-9_-]{1,64}` with no `.`, `retentionClass` is
`[a-z][a-z0-9_-]{0,15}`, the index has no sign and no leading zero, and no
other segment is allowed. `AuditPartitions.TryParse` reads one back.

Before any row is added, the writer (interceptor, `IAuditTrail` and the
capture switch) asks the router which database the context is connected to
(`IndexOfAsync`). The answer must be known and equal the partition's prefix,
and `ForIndexAsync` must know the index; otherwise the save fails with
`Audit.InvalidPartition` and nothing is added, so a context of database A can
never write into a chain of database B. There is no setting that admits an
unprefixed partition: from the first deploy of this version a write to
`default` (or any partition without the prefix) fails in such a host, and its
business change rolls back. Change the partition resolution or the
`BeginPartition` calls in the same deploy.

A host without a registered `ITenantDatabaseRouter`, or with
`AddTasselliSingleTenantDatabase`, is a single-database host: it needs no
prefix, keeps its unprefixed partitions and runs no database guard, with two
exceptions that fail with `Audit.InvalidPartition`. A partition of the company
grammar naming another index than the one of the database (0, or the index given to
`AddTasselliSingleTenantDatabase`), such as `s1.c-acme`, fails, so a host with a
database per tenant that forgot to register its catalog fails on its first
write. A partition that starts with the prefix but breaks the company grammar
(`s1.archive`, `s0.legacy`) fails too: it names a database without naming a
company, and retention cannot place it. Rename such a partition to an
unprefixed name or to `s0.c-{companyKey}`; chains already written under it stay
readable and verifiable, and retention logs a warning for them on every pass.

### Seal a database per tenant

A host with a database per tenant registers its
[catalog](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant) and the tenant sealer
instead of `AddTasselliAuditSealer`. The sealer opens each database with its
sealer login: the one of a tenant comes from the catalog, the one of the account
database from `AccountSealerContextFactory`, and neither falls back to the
application. It also needs the application login of each tenant, to check that
the database is the right one. It reads the catalog with its own account login,
because the one of the application has
[no right on the sealer connections](/tasselli-dotnet/0.41.0/en/tenant-databases#logins-and-connections).
With its own list of tenants the host
[declares the role](/tasselli-dotnet/0.41.0/en/tenant-databases#roles) and opens each database with it.

```csharp
services.AddTasselliTenantDatabases<AccountDb, TenantDbContext>(
    (options, connectionString) => options.UseNpgsql(connectionString),
    catalog =>
    {
        catalog.AccountSealerContextFactory = provider => accountSealerFactory;
        catalog.CatalogContextFactory = provider => accountSealerFactory;
    });
services.AddTasselliAuditTrail<TenantDbContext>();
services.AddTasselliAuditTenantSealer<TenantDbContext>(options =>
{
    options.PrefixedPartitionsOnly = true;
    options.Signing.Keys = [new("audit-2026", signingKeyPem)];
    options.CheckpointInterval = TimeSpan.FromHours(24);
});
```

Each partition of a tenant database carries the `s{Index}.` prefix described
above, for example `s12.c-acme` in database 12. The prefix names the database
a chain was born in; a chain never moves.

`PrefixedPartitionsOnly` is required: by setting it the host states that no
node writes unprefixed partitions any more, so the sealer treats every chain
without the prefix as a legacy chain and closes it. The host refuses to start
while it is false. Set it in the same deploy that moves every writer to
prefixed partitions, never on a host that still writes `default`.

`AuditTenantSealer` passes every database the router lists, suspended tenants
included, at most
`Parallelism` at a time, and opens each one with `OpenAsync(database,
TenantDatabaseAccess.Sealer)`. In each pass it:

1. seals the chains with pending entries, oldest backlog first;
2. leaves a chain whose prefix names another database unsealed and counts it
   on `tasselli.audit.foreign_chains`: a copy of another tenant's rows does
   not become part of this database's history;
3. every `CheckpointScanInterval`, writes the interval checkpoint of idle
   chains and closes legacy chains (below);
4. every `MaintenanceInterval`, runs the orphan check (as `Application`) and
   the pending cleanup (as `Sealer`), staggered by database index.

| Option | Default | Effect |
| --- | --- | --- |
| `Parallelism` | 4 | databases sealed at the same time (1 to 256) |
| `PollInterval` | 2 s | interval of a database after it sealed entries or after a work hint |
| `IdleInterval` | 60 s | ceiling of the interval, which doubles while a database has nothing to seal; the registered sealing targets stop at 5 s, or at this interval when it is shorter |
| `CheckpointScanInterval` | 5 min | scan for idle chains due a checkpoint and for legacy chains |
| `PrefixedPartitionsOnly` | false | required: no node writes unprefixed partitions any more |

The batch, lease, checkpoint, maintenance and signing options are those of
`AddTasselliAuditSealer`. A database whose pass seals entries is passed again
at once, after the databases already due, and so is one whose checkpoint scan
has another page; other checkpoints and skipped chains do not count as work. A
database whose model maps no audit tables is skipped with a warning.

The registration also attaches a work hint to `TContext`'s options: when
entries commit, the writing node seals that database at once instead of
waiting for `IdleInterval`. Call it after `AddTasselliAuditTrail`. Other nodes
find the entries by polling. The tenant contexts that the catalog opens have the
hint already. Contexts of other types, or built by hand, add
`TenantDatabaseWorkHintInterceptor<AuditPendingRecord>` from the service
provider themselves, at the first save rather than while their options are
built: resolving it needs the router, which may need those options.

Several nodes can run the tenant sealer: every chain is sealed under its head
lease, so two drivers never seal a chain twice. The sealer also seals the
registered sealing targets, such as the access chain of
`AddTasselliAccessChain`. The host refuses to start when
`AddTasselliAuditSealer` is also registered. One database uses
`AddTasselliAuditSealer`; with `AddTasselliTenantDatabases` it refuses to
start too and names `AddTasselliAuditTenantSealer`, which is the one to use.

To drive it from your own scheduler, resolve `AuditTenantSealer` and call
`SealDatabaseAsync(database)`, `MaintainDatabaseAsync(database)` and
`SealTargetsAsync()`; `RequeueOrphansAsync(database)` re-inserts the pending
rows of orphaned entries. Without a router, `AuditSealer.SealAsync<TContext>(factory,
chainId, ...)` still seals one Records chain through a factory.

#### Legacy chains

A chain without the prefix, such as `Records:default` written before the
upgrade, names no database and exists in several. The tenant sealer:

1. seals its remaining pending entries in each database;
2. once the chain had no new seal for `OrphanAge`, signs a final checkpoint
   at its head (or keeps the last one when it already covers the head),
   anchors it when an `IAuditCheckpointAnchor` is registered, and closes the
   chain. A failed signature or anchor leaves that chain open for the next
   scan, and the others are closed. A legacy head with no seal yet has nothing to sign and stays open.

The final checkpoint is anchored through
`IAuditCheckpointAnchor.AnchorAsync(checkpoint, databaseIndex, cancellationToken)`.
Override it to record the database index with the receipt; the default
implementation anchors the checkpoint alone, and then only the closed owner
below records the index.

A closed chain gets no further seal or checkpoint: its head lease is held for
good by the owner `tasselli:closed:s{Index}`, which records the database it
was closed in. The `tasselli:closed` owner prefix is reserved: a sealer that
passes it is refused, so no node can release or reopen a closed chain. Pending
entries that reach a closed chain stay unsealed and are counted on
`tasselli.audit.closed_chain_pending`. The chain still exports and verifies;
once such entries wait, verify it up to its final checkpoint (`ToSequence`),
because to its end it stays `Unauthenticated`. The anchored final checkpoint and
the recorded index tell copies in different databases apart. Finish moving every
writer to prefixed partitions before the upgrade, or entries written to a legacy
chain after it closed are never sealed.

### Partition from the execution scope

When the product already decided which company a use case works for (tenant
and company membership checked), it can send every entry of the flow to that
company's partition instead of deriving it from each record:

```csharp
using (auditScope.BeginPartition(AuditPartitions.Company(database.Index, companyKey), "company-member"))
using (auditScope.Begin(correlationId: operationRowId.ToString("N")))
{
    await useCase.RunAsync(context, cancellationToken);
}
```

- `BeginPartition(partition, authority)` is not an authorization: open it only
  after your own check. `authority` names that decision and becomes the entry's
  `Authority` when neither the draft nor an inner `Begin` gives one. It is a
  default interface member: a custom `IAuditScope` compiles without it but
  throws `NotSupportedException` from `BeginPartition` until it implements it.
- `Begin` and `RunAs` inside it keep the partition. A nested `BeginPartition`
  with the same partition is allowed; another partition throws
  `Audit.InvalidPartition` unless the outer scope is cross-partition.
- The resolver is still asked, with the record's values only (no
  `SubjectKey`, no `ActorContextKey`). It may answer `default` or the scope's
  partition; any other answer fails with `Audit.InvalidPartition`. A resolver
  over a company column therefore still guards the column: a modified record
  whose old and new values resolve differently fails with
  `Audit.PartitionChanged`, and with the default resolver modified records save
  normally.
- A `User` actor with a selected context must belong to the partition
  (`ResolveActorPartitionAsync` answers null or the partition), unless the scope
  is cross-partition or `RequireContextMatch` is `false`. A cross-partition
  `Begin` inside `BeginPartition` lifts that check and lets a nested
  `BeginPartition` change company: open it only for staff your code has
  authorized across companies. A `User` actor without
  a context is admitted: the scope is the authorization. Service and system
  actors are not checked.

## Switch capture per company

`IAuditCapturePolicy.IsEnabledAsync(partition, entityType)` decides whether the
interceptor and `IAuditTrail.AppendAsync` write an entry. Under a scope
partition the partition and the database guard run first, then the policy; a
disabled entry resolves no actor and writes nothing, while its business change
saves. Under a resolver partition the actor, resolver and context match run
first, then the policy. Each skipped entry increments
`tasselli.audit.capture_skipped` (no partition tag). Without a registered policy
everything is captured.

The recommended policy keeps the switch in the chain itself:

```csharp
services.AddTasselliSingleTenantDatabase<AppDbContext>(); // or AddTasselliTenantDatabases
services.AddTasselliAuditTrail<AppDbContext>();
services.AddTasselliChainCapturePolicy(options => options.CacheDuration = TimeSpan.FromSeconds(30));

// In the transaction that changes the company's setting:
await captureSwitch.RecordAsync(context, partition, "sales.", enabled: false,
    new AuditReason("company.change-log-disabled"), cancellationToken);
await context.SaveChangesAsync(cancellationToken);
```

- `IAuditCaptureSwitch.RecordAsync` appends a `tasselli.audit-capture` entry
  (key: the pattern; field `enabled` with its old and new value) to the
  company's chain in your transaction. It passes the database guard and the
  context match and is never skipped by the policy, so the chain shows when
  capture stopped and started. It needs an authority (an enclosing
  `Begin(authority: ...)` or `BeginPartition`) and throws
  `InvalidOperationException` without one. Turning capture off hides changes
  from the change log: authorize the caller (a company-admin permission, for
  example) before you call it.
- A pattern is an entity type key, a prefix ending in `.` (`sales.`) or `*`. For
  an entity type the most specific pattern with a switch entry decides: the
  exact key, then the longest prefix, then `*`. No entry means enabled.
- `ChainAuditCapturePolicy` reads the latest switch entries of the partition.
  It ignores, and counts on `tasselli.audit.capture_switches_ignored`, a row it
  cannot read, a row dated more than two minutes ahead of its clock, a row
  whose content hash does not match, and an "off" row without a pending or
  seal row: a row written straight into the table does not stop capture. An
  "off" written up to two minutes before an "on" of the same pattern loses to
  it, so a node whose clock runs ahead cannot hide later changes.
- Only "on" answers are cached, per partition for `CacheDuration` (30 seconds
  by default, at most 1 hour); before an entry is skipped the switches are
  read again. A switch that turns capture on is therefore seen at once on
  every node; one that turns it off is applied by another node after up to
  `CacheDuration`, during which that node still captures. A switch saved on
  the same node clears the cache after its commit; one saved inside an
  ambient `TransactionScope` clears it at the save only.
- The writer asks the chain policy through the saving context, on its
  connection and in its transaction, and does not cache what it reads inside a
  transaction. While a context holds an uncommitted switch for a partition,
  every entry it writes there is captured, so writes after a switch in the same
  transaction are never skipped.
- `tasselli.audit-capture` is reserved: `EntityType` and `AppendAsync` refuse
  it.
- A record whose `ReasonRequired` applies needs a reason even when capture is
  off for it.
- Explicit appends: skipping `AppendAsync` for a disabled company is also
  possible. The chain then proves that what you wrote was not changed
  afterwards, not that every change was written.
- A policy of your own instead of the chain policy must write a switch entry in
  the transaction that changes its answer; a change without one hides a period
  without entries that the chain cannot detect.

## What is not captured

Capture happens in `SaveChanges` through the EF change tracker. These changes
bypass it and are not audited:

- `ExecuteUpdate` and `ExecuteDelete` on an audited entity;
- raw SQL;
- direct edits in the database;
- rows the database itself deletes or changes, with `ON DELETE CASCADE` or
  `SET NULL`, for dependents that were not loaded: load audited dependents
  before you delete their principal, or configure `DeleteBehavior.ClientCascade`
  or `Restrict` for them;
- many-to-many changes through skip navigations: the join rows are not audited
  records and the owners are not modified. Map the join as an entity of its own
  and mark it when the association is part of the record;
- changes made by a `SaveChanges` interceptor that runs after the audit one
  (soft delete or timestamps, for example): the entry holds the values before
  that interceptor. Set such values in your code, or in an override of
  `SaveChanges` before it calls the base method.

Do not use bulk operations on audited types, or record each affected record in
the same transaction with `IAuditTrail.AppendAsync`:

```csharp
await using IDbContextTransaction transaction = await context.Database.BeginTransactionAsync(cancellationToken);
List<Batch> open = await context.Batches
    .AsNoTracking()
    .Where(b => b.Tenant == tenant && b.Status == "open")
    .ToListAsync(cancellationToken);
#pragma warning disable TAS0101 // Each changed batch is recorded with AppendAsync below.
await context.Batches
    .Where(b => b.Tenant == tenant && b.Status == "open")
    .ExecuteUpdateAsync(set => set.SetProperty(b => b.Status, "closed"), cancellationToken);
#pragma warning restore TAS0101
foreach (Batch batch in open)
{
    await trail.AppendAsync(
        context,
        new AuditEntryDraft(AuditAction.Modified, "batch", JsonSerializer.Serialize(new[] { batch.Id }))
        {
            Changes =
            [
                new(
                    "Status",
                    JsonSerializer.SerializeToElement(batch.Status),
                    JsonSerializer.SerializeToElement("closed"),
                    AuditFieldCapture.Plain
                ),
            ],
            Reason = new AuditReason("bulk-close"),
            PartitionValues = new Dictionary<string, object?> { ["Tenant"] = tenant },
        },
        cancellationToken);
}
await context.SaveChangesAsync(cancellationToken);
await transaction.CommitAsync(cancellationToken);
```

The analyzer `TAS0101`, shipped in `Tasselli.Authoring`, warns on an
`ExecuteUpdate`, `ExecuteUpdateAsync`, `ExecuteDelete` or `ExecuteDeleteAsync`
over a set of a type marked `[AuditedRecord]`, or of a type derived from one.
Raw SQL is not checked. Turn the warning into an error in a validated build in
an `.editorconfig` (in a globalconfig, put `is_global = true` first and leave
out the section line):

```text
[*.cs]
dotnet_diagnostic.TAS0101.severity = error
```

A bulk write recorded with `AppendAsync`, as in the sample above, still raises
`TAS0101`. Suppress it for that statement only, with `#pragma warning disable
TAS0101` and `#pragma warning restore TAS0101` around it, or for one method with
`[SuppressMessage("Tasselli.Auditing", "TAS0101", Justification = "...")]`
(`System.Diagnostics.CodeAnalysis`). Both work when the severity is `error`.
Do not lower the severity for the whole project to make room for one recorded
bulk write.

Read the rows before the bulk update, in the same transaction, so the entries
hold the real old values. In a concurrent system, lock the rows or filter by a
concurrency token, or a row can change between the read and the update.

`AppendAsync` adds the entry to the context; it commits with the next
`SaveChanges`. `EntityKey` is the JSON array of the primary key values, built
as the interceptor builds it (`["3f2504e0-..."]` for a `Guid`, `[42]` for an
`int`), so the history of a record stays under one key. An audit that is
missing for a change nobody recorded cannot be detected by Tasselli. If you
need to close that gap, reconcile your tables against the trail on a schedule.
`AuditAction.Annotated` with `TargetEntryId` attaches a note to an earlier entry
without changing it.

## Seal the chain and sign checkpoints

A product transaction never touches the chain: it inserts an entry and a
pending row. A sealer then assigns sequence numbers and chain hashes shortly
after, in batches. An entry is therefore protected by the chain from the moment
it is sealed, not from the moment it is committed. Keep the lag short and keep
the application database principal unable to edit entries
(see "Grant database permissions").

```csharp
builder.Services.AddTasselliAuditSealer<AppDbContext>(
    options =>
    {
        options.Signing.Keys = [new AuditSigningKey("2026-11", pemFromVault)];
        options.CheckpointEvery = 10_000;
        options.CheckpointInterval = TimeSpan.FromHours(1);
    },
    sealerContextFactory: provider => sealerFactory
);
```

- `AddTasselliAuditSealer` registers a hosted sealer. It leases one chain at a
  time (several nodes can run it), seals up to `BatchSize` (500) pending entries
  per pass every `PollInterval` (1 second), recomputes every content hash and
  writes a checkpoint every `CheckpointEvery` entries (10,000) or
  `CheckpointInterval` (1 hour).
- While no chain has pending entries, the sealer doubles its wait after each
  pass, up to `IdleInterval` (5 seconds, or `PollInterval` when that is
  longer). An entry written after a quiet period can therefore stay unsealed
  for up to 5 seconds before a pass finds it. A pass that finds entries, or
  that fails, brings `PollInterval` back. Set `IdleInterval` to `PollInterval`
  to poll at a constant pace; a shorter value fails at startup. A value equal to
  the default of that moment counts as not set and still follows a `PollInterval`
  you configure later, so set `PollInterval` first. The search for
  due checkpoints runs in these passes: once the sealer has slowed down, it runs
  at most once per `IdleInterval`, even when `CheckpointScanInterval` is
  shorter.
- If an entry's stored hash differs from the recomputed one, the sealer still
  seals it, flags it `ContentMismatch`, links the recomputed hash and increments
  `tasselli.audit.content_mismatches`. The seal status is part of the chain
  hash, so turning a `ContentMismatch` seal into `Sealed` breaks the chain, and
  the verifier compares the stored and recomputed hashes itself.
- Each pass seals the chains with the oldest pending entries first, and writes
  interval checkpoints for chains never checkpointed first, then for those
  whose last checkpoint is oldest, so busy partitions cannot starve the others.
- A chain that fails does not stop the others: the pass goes on, then fails with
  the first error. A chain that failed, or that another sealer holds, is tried
  again at every pass, after the others and without taking one of their
  `ChainsPerPass` places. A pass ends early only when the database no longer
  answers.
- The log names a chain that failed, with its tenant database under the tenant
  sealer: at the first failure, then once per `CheckpointScanInterval` until the
  chain goes on. It gives the type of the error, never its text, except for a chain
  without a head (next point), where it says what to restore.
- The sealer creates the head of a new chain. It never creates one for a chain
  that already has seals or checkpoints: sealing that chain fails until you
  restore the head row, from the backup its newest seal comes from.
- `sealerContextFactory` should connect as the sealer database principal. Without
  it the sealer uses the application factory and logs a warning at start,
  because then the application principal can also write seals. Set
  `RequireSealerContextFactory` to refuse start instead, as you should when the
  application principal cannot read every chain (see "Row-level security").
- A checkpoint is signed with ES256 (P-256, SHA-256). The default signer reads
  PEM keys from `Signing.Keys`; read them from your secret store, never from
  configuration in source control. The first key valid at the time of a
  checkpoint signs it (`ValidFrom` inclusive, `ValidUntil` exclusive), so list
  the next key with its `ValidFrom` before the current one expires. When no key
  is valid, a due checkpoint is skipped and counted on
  `tasselli.audit.checkpoints_skipped`; startup refuses a configuration with
  no key valid then. Keep a retired key in the list (or its public half in
  `RetiredKeys`) so old checkpoints still verify.
  Register your own `IAuditCheckpointSigner` for a key vault or an HSM.
- Register an `IAuditCheckpointAnchor` to store each signed checkpoint outside
  the database, such as a time-stamping authority or write-once storage. The
  receipt is saved in `ExternalReceipt`. Tasselli ships no anchor. Without one,
  removal of the newest entries and the head is not detectable beyond the last
  checkpoint someone kept elsewhere, and the hosted sealer says so in an
  information log when it starts.
- The hosted sealer also runs maintenance every `MaintenanceInterval` (1 day),
  also when a chain fails (then again after `OrphanAge`, when that is shorter): it
  reports orphaned entries
  (`tasselli.audit.orphan_entries`), looking back `OrphanWindow` (7 days), and
  removes pending rows that match no entry (`tasselli.audit.pending_rejected`),
  whatever their date. Both leave the last `OrphanAge` (1 hour) alone. An entry
  and its pending row are written by one transaction, so a transaction still open
  never looks like either. An orphan is counted at each run until it is older than
  `OrphanWindow`, then no more: raise the value once, also to years, to look at older
  entries. After a pending row was deleted by hand, call
  `AuditTrailMaintenance<TContext>.RequeueOrphansAsync` to re-insert it. The
  orphan count and the requeue run on the application factory, or on the
  `maintenanceContextFactory` passed to `AddTasselliAuditSealer`; the cleanup
  runs on the sealer factory.
- To drive sealing yourself, resolve `AuditSealer` and call `SealPendingAsync`.

What the chain detects: an edited entry, a deleted entry (a gap), an inserted
entry, and a chain recomputed after an edit (the signed checkpoint no longer
matches). What it does not: a forged entry inserted with valid hashes by someone
who holds the application's database credentials, and a wrong server clock.
Protect the credentials, and keep database and application hosts on NTP.

### Choose the checkpoint interval

`CheckpointInterval` is 1 hour and `CheckpointEvery` is 10,000 entries by
default, on both `AuditSealerOptions` and `AuditTenantSealerOptions`. A chain
is due a checkpoint when it has entries after its last one and either limit is
reached, so a chain with no new entries writes none. A chain that never had a
checkpoint is due as soon as it has an entry, and is signed in the pass that
seals it.

A chain that went quiet gets its interval checkpoint from a scan that the
hosted sealers run every `CheckpointScanInterval` (5 minutes by default, and on
`AuditSealerOptions` as well as `AuditTenantSealerOptions`; the first scan runs
at start). The checkpoint of a quiet chain can therefore arrive up to
`CheckpointInterval` plus `CheckpointScanInterval` after its last one. A scan
takes `ChainsPerPass` chains (100 by default). A chain that cannot be signed
does not stop the others and is tried after them in the next page; three failures
in a row end the page, as when the signer is down. When that page was full and at
least one of its chains was signed or refused, the next poll takes another page,
so many chains that go quiet together are signed page by page. Refused chains
are skipped and take no place in the page. The scan of a tenant database works
the same way: its next page follows at once, but after the databases already
due, so one with many quiet chains does not hold up the others.

A scan that fails runs again after `PollInterval`, and each further failure
doubles that delay up to `CheckpointScanInterval`. After a failed pass, a tenant
database also waits at least 30 seconds. `SealPendingAsync` and
`SealTargetsAsync` scan one page on every call; `SealDatabaseAsync` takes one
page per call while its scan is due.

For change-log chains, set `CheckpointInterval` to 24 hours. A host with a
database per tenant has one Records chain per company, and one more per
retention class a company uses, and a chain that writes a few entries a day
still earns a checkpoint per interval. At the 1-hour default each active chain
can write up to 24 checkpoints a day, each a row of about 350 bytes and one
ES256 signature. An estimate, not a measurement: 1,000 companies with one
chain each, active every day for 10 years, write at most 3.65 million
checkpoint rows at 24 hours, about 1.3 GB, and up to 24 times that at the
default. Each extra retention class per company multiplies the rows again. The
example under "Seal a database per tenant" sets 24 hours.

A longer interval has a price you accept knowingly:

- The entries after the last checkpoint are reported as `Unauthenticated`:
  consistent, but covered by no signature yet. With 24 hours, up to a day of
  entries can sit in that tail. A verification in the middle of an interval
  reports the tail, so export up to a checkpoint (`to`) when you hand over a
  fully signed copy. `UnsignedTail` counts entries, not time: alert when it
  exceeds the entries a chain normally writes in the interval you chose.
- An external anchor receives a checkpoint when it is written, so the newest
  anchored state is up to one interval behind the head.
- `CheckpointEvery` still forces a checkpoint after 10,000 entries on a busy
  chain.
- The interval belongs to the sealer, not to a chain. `AuditSealer` and
  `AuditTenantSealer` seal their registered targets with the same settings, so
  the interval also governs the access chain they seal. A host that needs a
  shorter signed tail for access events than for change logs cannot set them
  apart.

## Chain the access events

To chain the sign-in and security events, map the access chain tables and plug
them into the sealer:

```csharp
modelBuilder.ApplyConfiguration(new AuthenticationAuditConfiguration("security"));
modelBuilder.ApplyTasselliAccessChainTables("security");
modelBuilder.ApplyConfiguration(new AuthenticationAuditInspectionConfiguration("security"));
modelBuilder.ApplyConfiguration(new AuthenticationAuditActionConfiguration("security")); // for action confirmation
```

The identity tables and the operation tables may live in different contexts.
This example seals the records of `AuditDbContext` and the access events of
`IdentityDbContext`:

```csharp
builder.Services.AddTasselliAuditSealer<AuditDbContext>(configureSealer);
builder.Services.AddTasselliAccessChain<IdentityDbContext>(
    options => options.ChainRefreshEvents = true,
    sealerContextFactory: provider => identitySealerFactory
);
```

- Once the tables are mapped, the strong authentication store writes a chain row
  and a pending row next to every `authentication_audit` row, in the same
  transaction, with or without `AddTasselliAccessChain`. That call plugs the
  stream into the sealer and into export, and it requires
  a sealer that registers the checkpoint signer, `AddTasselliAuditSealer` or
  `AddTasselliAuditTenantSealer`. Pass `sealerContextFactory` here too: the
  access stream seals through its own factory, `AddTasselliAuditSealer`'s factory
  serves only the records stream, and without this argument the access chain
  seals through the application factory with no warning, which the grants below
  refuse.
- Access events go to the partition `default`. A registered
  `IAuditPartitionResolver` may return another one from the subject or the
  session's selected context.
- The chain covers the event row, the session id and a commitment to the client
  data, never the client data itself. Pruning or erasing the
  [access context](/tasselli-dotnet/0.41.0/en/access-context) therefore does not break verification.
- `ChainRefreshEvents` (default `true`) controls whether refresh events enter the
  chain. Replay revocations are always chained. A refresh conflict changes nothing
  and writes no event.
- Exports and verifications made through `MapTasselliAuditExport`, and
  exports made through `IAuditExporter` while an `IAuditInspectionRecorder` is
  registered, are recorded as `Audit.Exported` and `Audit.Verified` events, with
  the chain, range, format, whether protected values were included, who
  inspected (`PerformedByKey`) and, in an impersonation session, the
  impersonated account (`OnBehalfOfKey`), in `authentication_audit_inspection`
  when that table is mapped. These details are part of the event's chain hash.
  The event is recorded in the access chain of the inspected partition: an
  export of `Records:tenant-b` lands in `Access:tenant-b`, whoever exported it.
  The performer is kept as given (up to 128 characters), so it is recorded even
  when it is not a Tasselli subject key. A call to `AuditChainVerifier` from
  your own code records nothing.
- Action confirmation writes `Authentication.ActionConfirmed`,
  `Authentication.ActionTicketConsumed` and the other action events with a detail row in
  `authentication_audit_action`: the action, the resource kind and digests of the
  targets, the request and the state. The row is part of the event's chain hash only when it
  exists, so hashes and exports sealed without it do not change. Map
  `AuthenticationAuditActionConfiguration` on the identity context of the access chain too, so
  the sealer, the export and the verification recompute the same hash (see
  [confirm a sensitive action](/tasselli-dotnet/0.41.0/en/action-confirmation#map-the-tables)).
- Conditional access writes `Authentication.AccessEvaluated`,
  `Authentication.NetworkZoneChanged`, `Authentication.AccessRuleChanged` and the
  source block events with a detail row in `authentication_audit_access`: the event
  kind, the access point, outcome and reason, the rule, zone, tenant and block ids, a
  country, the hour bounds and counts of an hourly refusal row, and the canonical JSON
  of a change. The row enters the event's chain hash, after the action detail, under
  the tag byte `0x02`, and the export carries it as `"access"`, both only when it
  exists, so hashes and exports sealed without it do not change. Client data never
  enters it: the source partitions of an hourly refusal row go to
  `authentication_audit_access_sources`, outside the hash. Map
  `AuthenticationAuditAccessConfiguration` on the identity context of the access chain
  too, for the same reason as the action detail. With the `RememberedFactor` option,
  the same detail table holds the kinds `remembered-issued`, `remembered-used`,
  `remembered-rejected` and `remembered-revoked`, written under the codes
  `Authentication.RememberedFactorIssued`, `.Used`, `.Rejected` and `.Revoked`, with
  the host zone id (null for an any-network grant) and, on a rejection, the reason.
  The grants SQL below does not change: `authentication_remembered_factors` is not
  an audit table and takes the application's ordinary read and write rights (see
  [conditional access](/tasselli-dotnet/0.41.0/en/conditional-access#audit)).
- With `AddTasselliProviderGrantStore` the identity context also writes four
  code-only events, chained like the others and keyed to the subject when the grant is
  bound: `Authentication.ProviderGrantStored`, `Authentication.ProviderGrantRevoked`,
  `Authentication.ProviderGrantRevocationFailed` (each failed attempt of an erasure or
  unlink revocation) and `Authentication.ProviderGrantAbandoned` (a row deleted without a
  revocation). They have no detail table and never hold a token, provider account or
  client id (see [the grant store](/tasselli-dotnet/0.41.0/en/oidc-login#let-tasselli-keep-and-revoke-the-grants)).
- The inspection recorder also accepts `Audit.Revealed`, `Audit.Viewed` and
  `Audit.Retired` (`AuditInspection.Revealed`, `Viewed`, `Retired`) with the same
  details, for the change-log reads and retention of this release; any other
  event code is refused.
- The hosted sealer also checks the access stream like the operation one:
  chained events with neither seal nor pending row are counted on
  `tasselli.audit.orphan_entries`, and pending rows that match no chained
  event, or an already sealed one, are deleted and counted on
  `tasselli.audit.pending_rejected`. The orphan count looks back `OrphanWindow`
  (7 days), the removal has no such limit, and both ignore rows younger than
  `OrphanAge` (1 hour), as set on `AccessChainOptions`. `AccessChainMaintenance.RequeueOrphansAsync` puts
  orphans back in the queue.

### Enable it on every node, then backfill

A node without the access chain writes events with no chain row, so they are not
chained. Enable the chain on every node first, then run the backfill once,
off-peak. It reads `authentication_audit` by time without an index of its own:

```csharp
AccessChainBackfillResult result = await maintenance.BackfillAccessChainAsync(
    before: null,
    cancellationToken
);
```

Resolve `AccessChainMaintenance<IdentityDbContext>`. It chains the rows that
have no chain row and are older than `BackfillMargin` (1 hour by default, so it
never races a login in flight) and than `before` when you pass one, oldest
first, in pages of `BackfillBatchSize`, and records the run as an
`Audit.AccessChainBackfilled` event chained right after them. An inspector can
see from it that earlier rows were chained retroactively. The result gives the
count and the oldest and newest event times chained; keep it with your
operation records, because the event row has no column for them. Likewise, a node
without the interceptor writes record changes with no entry: enable the
operation audit on every node before you treat an entity as an electronic
record.

## Verify the chain

`AddTasselliAuditExport` registers `AuditChainVerifier`. Schedule a
verification and alert on `tasselli.audit.verification_failures`. A
verification you run from your own code writes no `Audit.Verified` event; only
the verify route records one:

```csharp
// sources is an injected IEnumerable<IAuditChainSource>.
IAuditChainSource source = sources.Single(item => item.Stream == AuditStream.Records);
AuditVerificationReport report = await verifier.VerifySourceAsync(
    source,
    AuditChains.ChainId(AuditStream.Records, "default"),
    keys.Keys,
    cancellationToken: cancellationToken
);
if (report.Issues.Any(issue => issue.Kind != AuditVerificationIssueKind.Unauthenticated))
{
    logger.LogError("Audit chain broken at {Sequence}.", report.FirstBreak);
}
else if (report.WaitingSince < DateTimeOffset.UtcNow - TimeSpan.FromMinutes(5))
{
    logger.LogError("Entries unsealed since {Since}.", report.WaitingSince);
}
else if (report.EntriesChecked == 0 && report.RetiredThrough is null)
{
    logger.LogError("Audit chain {ChainId} has no entries.", report.ChainId);
}
```

`source` is the `IAuditChainSource` of the stream and `keys` is the registered
`AuditVerificationKeys`. The verifier recomputes content hashes and chain
hashes, checks sequence density and every checkpoint signature, and reports
every issue rather than the first one (`tasselli.audit.verification_failures`
counts reports with an integrity issue; `Unauthenticated` alone is not one):
`SequenceGap`, `MissingEntry`,
`ContentAltered`, `ContentMismatch`, `ChainBroken`, `CheckpointSignatureInvalid`,
`CheckpointMismatch`, `Truncated`, `HeadMismatch` and `Unauthenticated`.
`UnsignedTail` is the number of entries after the last checkpoint. A key
verifies only checkpoints created inside its `ValidFrom` and `ValidUntil`.

Verifying from the database proves that the chain is consistent and that the
checkpoints it finds there are signed. It cannot prove that no checkpoint was
deleted: someone with write access to the database can edit an entry,
recompute the seals and the head after it, and delete the checkpoints from
there on. So the entries after the last verified checkpoint are reported as
`Unauthenticated`, and a chain with no verified checkpoint is never valid: a
report is valid only when a signed checkpoint covers its last sequence. Between
two checkpoints that issue is expected; alert when `UnsignedTail` grows beyond
your checkpoint interval.

`Waiting` is the number of entries of the chain that wait for their seal, and
`WaitingSince` is when the oldest of them was recorded. They have no sequence
yet, so while there are any, a verification without `ToSequence` answers
`Unauthenticated`, also right after a checkpoint. In a chain in use that
is expected: an entry waits a few seconds for the sealer, and after a quiet time
up to its `IdleInterval` (5 seconds, 60 for a tenant database). To verify such a
chain:

- Do not alert on `IsValid`. Alert on every issue but `Unauthenticated`, on
  `UnsignedTail`, and on a `WaitingSince` that is some minutes old: the sealer
  does not run, or does not keep up.
- For a verdict that does not depend on the moment, end the range at a
  checkpoint. Its sequence is `LastSequence` minus `UnsignedTail` of a first
  report, or that of `source.LastCheckpointAsync(chainId, cancellationToken)`.
  With this `ToSequence`, `Waiting` still counts the whole chain and changes
  nothing in the outcome.
- Do the same with `toSequence` when you verify the `access` stream over the
  route. The step-up of the caller is an entry of that stream, and so is the
  `Audit.Verified` event that every call records after its verification.

Both are null when the source cannot tell: an exported file, which holds sealed
entries only, or an `IAuditChainSource` of your own. Orphaned entries are not in
the count; they are on `tasselli.audit.orphan_entries`. The count reads
`audit_pending` (`access_pending` for the access chain), so the database user
that verifies needs `SELECT` on it, as in the scripts under "Grant database
permissions". Under row-level security it counts the rows that user may see.

A chain without entries answers `Unauthenticated` with `EntriesChecked` 0: a
partition name with a typo, an audited partition where nothing was recorded yet,
and a chain whose rows were all deleted, head included, look the same. Alert on
it, as the sample does, for every partition you know has entries. With `Waiting`
above 0, entries were recorded and none has its seal. Two empty ranges are valid
while no entry waits, because a signed checkpoint covers the sequence before
them: one that starts right after a checkpoint, and that of a chain retired to
its end.

Without an external anchor, deleting checkpoints cannot be detected. Keep the
checkpoints outside the database (an `IAuditCheckpointAnchor`, or the
checkpoints of earlier exports) and pass them as `TrustedCheckpoints`: a
trusted checkpoint the chain no longer matches is reported, and one beyond the
head reports `Truncated`, also when `ToSequence` ends the range before it. A
range with `ToSequence` whose entries end before the head (or before
`ToSequence`, when the head is further) reports `Truncated` too. A rewrite before the last checkpoint is reported by
the verifier as `CheckpointMismatch`; a rewrite after it, with the later
checkpoints deleted, is caught only by a trusted checkpoint.

The sealer never signs a head that does not follow from the last signed
checkpoint: the last checkpoint's signature must verify, and every seal after
it must link to it with its recomputed content hash. A refusal is counted in
`tasselli.audit.checkpoints_refused`, and that chain is not checked again
before `CheckpointInterval` has passed, so its later entries stay unsigned
until the cause is removed. A source you pass to `SealAsync` or
`CheckpointAsync` yourself is checked again on every call. The signature is
checked with the signer's public keys and the registered verification keys
(`AuditExportOptions.PublicKeys`):
keep the public key of every key that signed a checkpoint in one of them
(`RetiredKeys` for the PEM signer), or a rotation stops checkpointing.

When `checkpoints_refused` grows:

1. Verify the chain from the database and with the checkpoints you keep
   outside it as `TrustedCheckpoints`. The issues name the sequence.
2. `CheckpointSignatureInvalid` on the last checkpoint, whose `KeyId` is one
   of your signing keys, with no other issue: its public key is missing. Add
   it and restart the sealer.
3. `CheckpointSignatureInvalid` on a checkpoint row none of your keys signed:
   the sealer did not write it. Keep a copy as evidence, then delete it with
   the migration owner principal (the sealer may only insert and read
   checkpoints), as a manual step you record.
4. `ContentAltered`, `ChainBroken` or `CheckpointMismatch`: treat it as an
   incident. Restore the altered rows from a backup or an export, verify
   again, and record what happened and what was restored.

Checkpointing resumes at the next attempt after `CheckpointInterval`, or at
once after a restart of the sealer.

`VerifyBundleAsync` verifies an export file without the database. Pass the
public keys you trust: a bundle is reported valid only when a checkpoint signed
by one of them covers its last sequence. Without trusted keys (the manifest's
keys travel with the file) or with entries after the last checkpoint, it adds
an `Unauthenticated` issue: the file is consistent, but its origin is not
proven. A bundle without entries is never valid. Entries that end before the
manifest's `toSequence` report `Truncated`, and so does a trusted checkpoint of
the chain beyond the last entry, even beyond the manifest's range: the manifest
is not signed, so a shortened range proves nothing. Pass only the trusted
checkpoints up to the end of the exported range when the export covers part
of the chain. Export up to a checkpoint (`to`) to hand over a fully signed
copy.

Anything in the file that neither a hash nor a signature covers, and that the
exporter does not write, is reported as `ContentAltered`: an entry line without
its seal, a line of another type, a member nobody writes or one written twice, a
checkpoint of another chain or range. The chain does not prove four things about an
exported file:

- `revealed`, the decrypted values of an export made with
  `IncludeProtectedValues`. The chain covers their ciphertext. The verifier
  reports a revealed value that stands for no `Protect` field of its entry, but it
  has no key to compare the value itself. `RevealedValues` in the report counts
  them, the old and the new value of a field as two; they are not an issue. To
  rely on one, decrypt the ciphertext in `payload` with the system that holds
  the key, as below.
- That nobody took away a `revealed` member, or the `contentHash` inside the
  `content` of an entry: the verifier does not notice that one is missing. It does
  report a `contentHash` that was changed.
- The manifest: its range is checked against the entries, the rest of it is a label.
- `sealedUtcTicks` of a seal, `id` and `externalReceipt` of a checkpoint.

The system that holds the key compares the revealed values with the ciphertext
that the chain covers, once `VerifyBundleAsync` found the file valid. Every
entry of an export made with `IncludeProtectedValues` has the `revealed` member,
so this finds a missing one too:

```csharp
bundle.Position = 0;
IAsyncEnumerable<JsonElement> lines =
    AuditBundleFormat.ReadLinesAsync(bundle, cancellationToken);
await foreach (JsonElement line in lines)
{
    if (line.GetProperty("type").GetString() != "entry")
    {
        continue;
    }
    JsonElement content = line.GetProperty("content");
    JsonElement recorded = AuditPayload.Reveal(
        content.GetProperty("payload").GetString()!,
        protector, // The registered ISecretProtector.
        "default", // The partition of the chain.
        content.GetProperty("entityType").GetString()!
    );
    if (
        !line.TryGetProperty("revealed", out JsonElement revealed)
        || !JsonElement.DeepEquals(revealed, recorded)
    )
    {
        string? id = content.GetProperty("id").GetString();
        logger.LogError("Entry {Id} shows other values.", id);
    }
}
```

## Verify a long chain in the background

`POST /audit/{stream}/verify` reads the whole range before it answers. If your largest
chain is verified within the time limits in front of your host, keep it: a million
entries take about 20 seconds. Beyond that, start the verification with a request that
answers `202 Accepted` at once, and read the report later (RFC 0032). It is opt-in, and
a host that calls none of this has no table, route or worker.

On a host that already verifies, add three calls:

```csharp
modelBuilder.ApplyTasselliAuditVerifications("audit");   // then generate your migration
builder.Services.AddTasselliAuditVerifications<IdentityDbContext>();
app.MapTasselliAuditVerifications(options =>
{
    options.VerifyPermission = "audit.verify";
    options.RequireStepUp = routes => routes.RequireTasselliAssurance(
        AuthenticationAssurance.MultiFactor, TimeSpan.FromMinutes(5));
});
```

The context is the one that records the audit inspections, and needs an
`IDbContextFactory`. The host does not start without the mapping of the table,
`AddTasselliAuditExport` and an `IAuditInspectionRecorder`.

The page starts a verification, with the same optional body as on the synchronous
route:

```http
POST /audit/records/verifications?partition=default

HTTP/1.1 202 Accepted
Location: /audit/records/verifications/0b0e7c52-5d0c-4a55-8a35-2f6f7f0f3c1d?partition=default
Retry-After: 5

{ "id": "0b0e7c52-5d0c-4a55-8a35-2f6f7f0f3c1d", "state": "waiting", "createdAt": "2026-12-25T10:00:00+00:00" }
```

It asks that address again after `Retry-After` until `state` is `done`, and finds the
`report` there for 24 hours. `done` means that the check ended, not that the chain is
valid. Keep the id in the address of your page: there is no list, so a person who comes
back needs it to find the report. The id is in the body because a BFF can remove a
`Location` that leads to the backend.

### The routes

All take `?partition=`, need `VerifyPermission` and answer with
`Cache-Control: no-store`.

| Route | Step-up | Answer |
| --- | --- | --- |
| `POST {prefix}/{stream}/verifications` | Yes | 202 with the status |
| `GET {prefix}/{stream}/verifications/{id}` | No | 200 with the status, and the report when `done` |
| `DELETE {prefix}/{stream}/verifications/{id}` | No | 204. The row goes, finished or not |

Only the person who started a verification reads or deletes it: the person whom the
audit event names, with the same impersonated account if there is one. A start without
a known person is 403. An id that is unknown, expired, or of another person or chain is
404. The states are `waiting`, `running`, `done` and `failed`. A failed one is a 200
with an `error`, `Audit.VerificationTimedOut` or `Audit.VerificationFailed`, and says
nothing about the chain.

The start refuses what the synchronous route refuses, such as an unknown stream or more
than 256 trusted checkpoints. A body over 256 KB is 413. The `database` parameter of
legacy chains is not supported here and answers 400.

**One verification for each person at a time.** While it waits or runs, the same chain
and body give the same one back, with 202. Another one is 429 `Audit.VerificationBusy`
with `Retry-After`, and `value` has the `id`, `stream` and `partition` of the active one,
so a person who lost it can still read or delete it. There is no limit for the whole host. A start also deletes the expired
rows of the person and all but the ten newest finished ones.

### The worker

Each process runs one verification at a time. The partitions take turns, and each one
gives its oldest request, so the requests of one tenant do not hold back the others by
more than one verification for each process. A partition that another process works for
comes last.

| Option | Default | Limits |
| --- | --- | --- |
| `Execute`: this process does the work | `true` | |
| `MaximumDuration` of one attempt | 1 hour | 1 minute to 12 hours |
| `Retention`, from the start, again while an attempt runs, and from the end | 24 hours | `MaximumDuration` to 7 days |

| Case | What happens |
| --- | --- |
| Two nodes | One claim wins. The lease lasts 2 minutes and is renewed every 30 seconds |
| An attempt throws | After a minute a new attempt starts from the beginning. After 3 attempts: `failed` |
| A node dies | Once its lease ends, a new attempt starts from the beginning |
| An attempt reaches `MaximumDuration` | `failed` at once |
| A normal restart | The worker gives the row back, and the attempt does not count |
| No process has `Execute` | The row stays `waiting` until it expires. A process with `Execute` off logs that at start |
| `DELETE` while it runs | The worker finds no row at its next renewal and stops |
| A suspended tenant | Its own requests are refused. The work goes on, since it only reads |

The worker opens the chain through `IAuditChainSources`, so it reaches every database,
and needs the keys of `AddTasselliAuditExport`. It has no tenant of a request, so with
[row policies](/tasselli-dotnet/0.41.0/en/audit-trail#row-level-security) its login must see every chain: a login that sees one
tenant finds the other chains empty, and their report says `Unauthenticated`. If the web
process has no such login, set `Execute = false` there and run the worker in another
process.

With [separate database logins](/tasselli-dotnet/0.41.0/en/audit-trail#grant-database-permissions), the web process and the
process of the worker both need this grant, which the scripts there do not have. The start
of the host checks the model, not the rights:

```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON audit.audit_verifications TO audit_app;
```

### What the report means

- Without `toSequence`, entries sealed during the walk are checked too, and the newest
  can be `Unauthenticated` until the next checkpoint. For a fixed range, send the
  sequence of a checkpoint; [the list of the chains](/tasselli-dotnet/0.41.0/en/audit-trail#list-the-chains) shows the last one.
- If entries of the chain were retired during the walk, there is no report yet and the
  next attempt begins. Only a report that is kept counts in the metric of failed
  verifications.
- The stored report has the first 1,000 issues and `issueCounts`, the number of each
  kind, so none is hidden. Its keys are the names of the kinds, such as
  `{ "CheckpointSignatureInvalid": 1001 }`, while `issues[].kind` is their number unless
  your JSON options write enums as text. `AuditVerificationOptions.MaximumIssues` does the same for a
  verification from your code.

One `Audit.Verified` is written after the walk and before the report is stored, as on
the synchronous route, but without client data. If it cannot be written, the attempt
fails and there is no report. A crash between the two writes, or a lease or row lost at
that moment, can leave one event more. Start, reading and `DELETE` write nothing.

The table `audit_verifications` holds the keys of the person and of the impersonated
account, the chain id, which can name a tenant, and a report with sequences and entry
ids but no value of an entry. The trusted checkpoints are stored without their external
receipts, and the input is cleared at the end. Expired rows are not served, and the
worker deletes them. The [subject erasure](/tasselli-dotnet/0.41.0/en/subject-erasure) deletes the rows where
the subject, or one of the actor keys of the request, is the person or the impersonated
account. Whoever can write the table can change a report, so it is no proof: for a
proof, [verify an export](/tasselli-dotnet/0.41.0/en/audit-trail#verify-an-export).

## List the chains

`AddTasselliAuditChainReader<TContext>()` registers `IAuditChainReader`, which
lists the chains of a stream with their state, for a page of your operators. It
reads every chain with a head or with an entry that waits for its seal, in the
order of the chain id:

```csharp
builder.Services.AddTasselliAuditChainReader<AppDbContext>();

// chains is the injected IAuditChainReader.
var query = new AuditChainQuery(AuditStream.Records);
AuditChainPage? page = await chains.ListAsync(query, cancellationToken);
```

| Value | Meaning |
| --- | --- |
| `SealedSequence` | The last sealed sequence; 0 before the first seal, null without a head: no sealer has taken the chain yet, or its head was lost |
| `Waiting` | The entries that wait for their seal, the ones the sealer takes next |
| `CheckpointSequence`, `CheckpointAt`, `CheckpointKeyId` | The last checkpoint, when it was signed and the id of the key that signed it; null without one |
| `UncoveredSince` | When the first entry after that checkpoint was sealed; null when the checkpoint covers every seal |

When `Waiting` is 0 and `UncoveredSince` is null, nothing waits in the queue of
the chain and a checkpoint covers all that is sealed. A checkpoint comes after an
hour or 10,000 entries by default, so an `UncoveredSince` of up to about an hour
is normal. In a closed chain `Waiting` never goes down: no sealer takes it again.
The list finds a chain by its head or its queue: one that lost its head and has
nothing waiting is missing from it. The verification of that chain finds the loss.

`TotalAsync` answers the state of a whole database without its pages:

```csharp
AuditChainTotals? totals = await chains.TotalAsync(
    AuditStream.Records,
    databaseIndex: 0,
    cancellationToken
);
```

| Value | Meaning |
| --- | --- |
| `Waiting` | The entries that wait for their seal, in every chain of the list |
| `WaitingSince` | When the oldest of them was recorded; null when nothing waits |
| `UncoveredSince` | The earliest `UncoveredSince` of the chains; null when the checkpoints cover every seal |

An entry that waits in a closed chain counts for ever, also in `WaitingSince`: find
its chain in the list. The queue is read before the seals, so an entry sealed in
between can count in both, never in neither.

- **Show it to operators only.** The ids name the partitions of every tenant.
  Tasselli maps no route for the list and checks no permission, and
  `IAuditReadAccess` decides for one partition: put the page behind a permission
  of your own. The list shows no content of an entry, and reading it is not
  recorded.
- **Pages.** `Limit` is 1 to 100, 50 by default, and `Cursor` is the `NextCursor`
  of the page before. An invalid query, or a cursor of another stream or database,
  throws `Audit.InvalidValue`.
- **Streams and databases.** One call reads one stream. With a database per tenant
  `DatabaseIndex` names the database of the `Records` chains; `Access` is in the
  identity database and takes 0 only. A host that gave its one database an index
  passes that index for `Records`, here and to `TotalAsync`. The answer is null for an unknown database,
  one without audit tables, and an `Access` stream that no registered source of
  Tasselli holds.
- **Cost.** A page reads the whole queue once, with the entry and the seal of each
  row, as each pass of the sealer does. The totals read it twice, and look up the last
  checkpoint and the first seal after it for every chain. Ask once a minute, not on
  every request.
- **Row-level security.** The list is read as the application. With a policy for
  one tenant it is then short or empty, and no error says so. Pass a
  `contextFactory` that connects as the role `audit_status` of the script under
  "Row-level security". It serves the `Records` stream; the host does not start
  when you pass it with a database per tenant.

The list is no proof: it checks no hash and no signature. "Verify the chain" does.
An entry with neither a seal nor a row in the queue is not in it;
`tasselli.audit.orphan_entries` counts those.

## Export for inspection

```csharp
builder.Services.AddTasselliAuditExport();

var result = await exporter.ExportAsync(
    output,
    AuditExportRequest.For(AuditStream.Records, "default", AuditExportFormat.JsonLines),
    cancellationToken
);
```

An export streams one chain and range with constant memory. When an
`IAuditInspectionRecorder` is registered, it records `Audit.Exported` before it
streams, and a failure to record stops the export; with none registered, a
programmatic export is not recorded. Pick a
range with `FromSequence` and `ToSequence`, or with `FromUtc` (inclusive) and
`ToUtc` (exclusive).

- `JsonLines` writes each entry line followed by its seal line, then one line
  per checkpoint, then a manifest line with the chain, range, head hash, public
  keys with validity, export time, exporter and Tasselli version.
- `Csv` is the human-readable copy: server UTC in its own column and a local time
  in the presentation time zone when an `IZonedClock` is registered. A text that a
  spreadsheet could read as a formula gets an apostrophe, so the exact copy is the
  JSON Lines one. A retirement row leaves entries out only when one of your
  `AuditExportOptions.RetentionKeys` verifies it.
- `IncludeProtectedValues = true` decrypts protected fields into a separate
  member and needs an `ISecretProtector`. The access stream holds no protected
  values and refuses it.

### Map the routes

`MapTasselliAuditExport` in `Tasselli.Auditing.AspNetCore` maps
`GET /audit/{stream}/export` and `POST /audit/{stream}/verify`, where `stream`
is `records` or `access`. Nothing is mapped by default and no permission has a
default:

```csharp
builder.Services.AddTasselliAssurance();
builder.Services.AddTasselliAuditExport();
builder.Services.AddTasselliAuditInspectionRecorder<IdentityDbContext>();

app.MapTasselliAuditExport(options =>
{
    options.ExportPermission = "audit.export";
    options.VerifyPermission = "audit.verify";
    options.ProtectedValuesPermission = "audit.export-protected";
    options.ProtectedExportRateLimitPolicy = "audit-export";
    options.RequireStepUp = routes =>
        routes.RequireTasselliAssurance(
            AuthenticationAssurance.MultiFactor,
            TimeSpan.FromMinutes(5)
        );
});
```

- All three permissions are required, and so is an `IAuditInspectionRecorder`
  (`AddTasselliAuditInspectionRecorder<TContext>`, or
  `AddTasselliAccessChain`), or mapping throws at startup naming the missing
  call.
- The step-up is mandatory. `RequireStepUp` is applied to the routes, mapping
  throws without it, and every request fails unless the Tasselli assurance
  wrapper enforced a requirement on it (`IAssuranceVerifiedFeature`, set only
  after the requirement was met). A convention that adds none, or that only
  declares an `IAssuranceRequirementMetadata` of another type, cannot open the
  routes. A plain export sets no minimum level: use at least `MultiFactor`
  within 5 minutes, as above.
- `protected=true` holds an export to the reveal floor. The enforced
  requirement must be at least `MultiFactor` within 15 minutes, or the export
  answers 403 `Audit.ProtectedExportStepUpTooWeak` before anything is read or
  recorded. An impersonation session is refused with 409
  `Impersonation.ActorRefused` (action `tasselli.audit-export`), even when
  `RequireStepUp` adds `AllowImpersonation()`. A plain export keeps the
  requirement of `RequireStepUp`. One route serves both, so a host that
  exports protected values sets `RequireStepUp` to at least `MultiFactor`
  within 15 minutes for every export.
- `ProtectedExportRateLimitPolicy` turns protected exports on. Without it,
  `protected=true` answers 403 `Audit.ProtectedExportUnavailable` before
  anything is read or recorded, and plain exports run no policy. Once named,
  it runs on every export (not on verify), so a policy that limits protected
  exports only partitions on the presence of the `protected` parameter, which
  the route parses ignoring case (a `protected=false` export is limited too):

```csharp
builder.Services.AddRateLimiter(options =>
    options.AddPolicy("audit-export", http =>
        http.Request.Query.ContainsKey("protected")
            ? RateLimitPartition.GetFixedWindowLimiter(
                http.User.FindFirstValue(ClaimTypes.NameIdentifier) ?? "",
                _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = 5,
                    Window = TimeSpan.FromHours(1),
                    QueueLimit = 0,
                }
            )
            : RateLimitPartition.GetNoLimiter("plain")
    )
);

app.UseRateLimiter();
```

- The inspector recorded is the registered `IAuditActorSource` when it names a
  user. With `AddTasselliAuditSessionActor`, an export made in an impersonation
  session names the staff member present as the actor and the impersonated
  account as on behalf of. Without it, the signed-in subject is recorded.
- Export takes `partition`, `format` (`jsonl` or `csv`), `from` and `to`
  (sequences), `fromUtc` and `toUtc`, and `protected=true`. Verify takes
  `partition` in the query and an optional JSON body with `fromSequence`,
  `toSequence` and `trustedCheckpoints` (checkpoints kept outside the
  database, as an export writes them, at most 256; more fail with 400). A
  `toSequence` before `fromSequence` is 400 too. There is no "all partitions"
  route.
- The verify route answers with every issue it finds, without a limit: a chain
  damaged in many places gives a long report, held in memory until it is sent.
  [A verification in the background](/tasselli-dotnet/0.41.0/en/audit-trail#verify-a-long-chain-in-the-background)
  keeps the first 1,000 and counts them all.
- Both routes carry the partition in the query string, so your permission
  binder reads it from the `HttpContext` it receives (`Request.Query["partition"]`)
  and decides per partition before the handler runs; write that decision.

### Databases per tenant

With a database per tenant, register
[`AddTasselliTenantDatabases`](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant) and
state that every partition is prefixed:

```csharp
builder.Services.Configure<AuditPartitionOptions>(options =>
    options.PrefixedPartitionsOnly = true
);
```

`AuditTenantSealerOptions.PrefixedPartitionsOnly` sets the same opt-in on a
node that seals, so export and the tenant sealer always agree; a node that only
exports or writes sets it as above. The writer, the capture policy and export
follow one rule: partitions name databases with a database per tenant, with or
without the opt-in (its writer already refuses unprefixed partitions), and
under the built-in single database router once the opt-in is set, which makes
that host prefixed-only too. There, `AddTasselliAuditExport` finds each Records
chain through `IAuditChainSources`: the `s{Index}.` prefix of the partition
names the database, which is opened as the application principal with
`OpenAsync`, and the host refuses to start without a router. No
`IDbContextFactory<TContext>` has to be registered for export and verify; the
`IAuditChainSource` that `AddTasselliAuditTrail` registers still resolves
without one and throws only when used. Access chains stay in the identity
database and use the registered access source. With no router, or the built-in
one without the opt-in, the registered sources answer and every partition
belongs to the one database; a company partition naming another
index (`s5.c-acme`) answers null and the routes answer 404, so no chain is read
or verified from the wrong database.

Where partitions name databases, a prefixed partition that does not follow the
company grammar (for example `s1.legacy`) names a
database prefix but no company: `ForChainAsync` answers null, and the
`database` parameter refuses it because it is prefixed. Such a chain is not
reachable for export or verify; export it before moving to a database per
tenant or setting the opt-in.

A prefixed partition of a database the router does not know answers 404, while
one it knows answers normally, even when that chain is empty. Anyone with the
export or verify permission can therefore learn which database indexes exist;
the permission binder decides per partition, so refuse partitions outside the
caller's own databases there if the index list is not public.

Authorize the whole partition in the permission binder, `s{Index}.` included,
never the company key alone. Company keys may be unique only within one tenant
database, so `s1.c-acme` and `s2.c-acme` can be two different companies, and
with a database per tenant every database's chains are reachable without the
opt-in; a binder that checks only `acme` would let a caller read another
tenant's chain.

```csharp
IAuditChainSource? source = await chainSources.ForChainAsync(
    "Records:s12.c-acme",
    cancellationToken
);
```

An unprefixed partition written before the upgrade (a legacy chain such as
`default`) names no database, so `ForChainAsync` answers null and the routes
answer 404. Reach it by naming the database:

- Programmatic: `ForDatabaseAsync(chainId, database, cancellationToken)` with
  the verifier, and `exporter.ExportAsync(output, database, request,
  cancellationToken)` or `AuditExportRequest.Database`. Both refuse a prefixed
  partition and an Access chain with `Audit.InvalidPartition`.
- HTTP: `database=<index>` on export and verify, admin-only. Set
  `LegacyChainPermission`; the caller then needs it in addition to the export or
  verify permission. Without that option the parameter answers 400, as it does
  with a prefixed partition, the `access` stream or a negative index; a missing
  permission answers 403 and an unknown database 404, all before anything is
  read or recorded. The parameter is in the query, so your permission binder
  sees it too.

A legacy chain id exists in several databases, so a copy of one database's
legacy chain also verifies in another. A legacy reach records the database it
read: the `Audit.Exported` or `Audit.Verified` event carries it in its hashed
inspection details (`AuditInspection.Database`, stored as `{chainId}@{index}`
in the chain column of `authentication_audit_inspection`, no migration), and
the bundle manifest carries a `database` member. The manifest member is a label
for whoever reads the bundle, not signed; the access event is the record.
An inspection without a database has no database part in its hashed details,
its chain column or its bundle manifest. The recorder refuses a chain id that does not parse, so no new row can end in
`@<digits>` without a database; an inspection row written by hand
whose chain column ends in `@<digits>` reads as naming a database,
re-hashes differently and reports as tampered.

## Read the change log

`AddTasselliAuditEntryReader<TContext>()` registers `IAuditEntryReader`, which
pages the entries of one partition's Records chain, and
`MapTasselliAuditEntries` maps it over HTTP. `AuditPayload.Read(payload,
payloadVersion)` parses a stored payload of format 1 or 2: Protected and
Excluded fields come back with their capture and no values, store-generated
ones flagged, hints as written; anything else fails with `Audit.InvalidValue`.

```csharp
builder.Services.AddTasselliAssurance();
builder.Services.AddTasselliAuditEntryReader<AppDbContext>();
builder.Services.AddScoped<IAuditReadAccess, CompanyAuditReaders>();
builder.Services.AddTasselliAuditInspectionRecorder<IdentityDbContext>();
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddPolicy("audit-read", http => RateLimitPartition.GetFixedWindowLimiter(
        http.User.FindFirstValue(ClaimTypes.NameIdentifier)
            ?? http.Connection.RemoteIpAddress?.ToString() ?? "",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 120, Window = TimeSpan.FromMinutes(1) }));
    options.AddPolicy("audit-reveal", http => RateLimitPartition.GetFixedWindowLimiter(
        http.User.FindFirstValue(ClaimTypes.NameIdentifier)
            ?? http.Connection.RemoteIpAddress?.ToString() ?? "",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 30, Window = TimeSpan.FromMinutes(10) }));
});

// After UseAuthentication, so the policies see the signed-in subject;
// without one they fall back to the client IP.
app.UseRateLimiter();
app.MapTasselliAuditEntries(options =>
{
    options.ReadPermission = "audit.read";
    options.RevealPermission = "audit.reveal";
    options.ReadRateLimitPolicy = "audit-read";
    options.RevealRateLimitPolicy = "audit-reveal";
    options.RequireStepUp = routes =>
        routes.RequireTasselliAssurance(
            AuthenticationAssurance.MultiFactor,
            TimeSpan.FromMinutes(5),
            allowElevation: true
        );
});
```

| Route | Needs |
| --- | --- |
| `GET /audit/records/entries?partition=` | `ReadPermission`, a reader from `IAuditReadAccess`, `ReadRateLimitPolicy` |
| `GET /audit/records/entries/{id}?partition=` | the same |
| `GET /audit/records/entries/reveal?partition=` and `GET /audit/records/entries/{id}/reveal?partition=` | the above plus `RevealPermission`, the reader's `MayReveal`, the step-up and `RevealRateLimitPolicy` |

- Both permissions, both rate limiting policies, `RequireStepUp`,
  `IAuditReadAccess`, an `IAuditInspectionRecorder` and an `ISecretProtector`
  are required, or mapping throws at startup naming what is missing.
- `IAuditReadAccess.ResolveReaderAsync(principal, partition, ...)` decides per
  partition who reads now; null answers 404, so a partition the caller may
  not read looks like one that does not exist. The permission binder sees the
  partition in the query as well, as for export. A reader with the permission
  can page a company's whole plain history; protected values leave only
  through reveal or export.
- The list takes `entityType` (exact, or a prefix ending in `.` such as
  `sales.`), `entityKey` (the stored JSON array text, with an exact
  `entityType`), `action` (`created`, `modified`, `deleted`, `annotated`),
  `reasonCode` (see "Filter by the code of an act"), `fromUtc` (inclusive), `toUtc` (exclusive), `order`, `limit` (1 to 100,
  default 50) and `cursor`. A cursor belongs to the query that returned it;
  another query answers 400. Errors use the Tasselli result envelope: 400 for
  an invalid partition, query or cursor, 403 without a permission or the
  reveal right, 404 when the port answers null, the database is unknown or
  the id belongs to another partition, 429 from the rate limiter, 503
  `Audit.RecordUnavailable` when a reveal or recorded view cannot be recorded.
  On the reveal routes the step-up adds 401
  `Authentication.ReauthenticationRequired` or
  `Authentication.StepUpRequired` without a fresh enough authentication, 400
  `Authentication.InvalidProof` for a stale or spent proof (an
  authentic proof below the level is spent and answered as no proof) and
  409 `Impersonation.ActorRefused`. Every
  response the routes and the step-up write is `Cache-Control: no-store`; the
  rate limiter writes its 429 itself, so set the header in its
  `OnRejected` if you need it there.
- `order=recorded` (default) is newest first by `RecordedUtc`, the application
  clock at `SaveChanges`, taken before commit. A transaction that commits late
  can land behind a cursor already returned, and this order can differ from the
  chain order. `order=sequence` lists sealed entries only, highest sequence
  first: complete and stable, behind by the seal delay. Every item says whether
  it is sealed and its sequence. A page is a view, not a proof: export and
  verify for that.
- Each field carries `key`, `capture` (`plain`, `protected`, `excluded`),
  `old` and `new` for plain values, `format`, `ref`, `oldLabel` and
  `newLabel` when written, and `storeGenerated`. An item whose stored payload
  does not parse carries `fieldsError: "invalid"` instead of `fields`.
- With a database per tenant the reader follows the same rule as the writer
  and export (a database per tenant, or `PrefixedPartitionsOnly`): the
  partition's `s{Index}.` prefix names the database, opened as the application
  principal; an unprefixed partition or an unknown index answers 404. Every
  query filters on
  `Records:{partition}`, so an id of company B asked under company A answers
  404 even in the same database.

### Filter by the code of an act

"Every refund" is a question about the code you gave to the act with
`AuditReason`, such as `order.refunded`. `AuditEntryQuery.ReasonCode`, and
`reasonCode` on the list and on the reveal of a list, take the whole code, 1 to
100 characters; another length answers 400. The filter stays inside the partition
and combines with the others. The database compares the code: with a
case-insensitive collation, the default of SQL Server, `Order.Refunded` matches
too. A recorded view or reveal covers the code in its query hash.

The filter works without an index, only slower: the database walks the chain from
the newest entry until the page is full, so a rare code reads the whole chain,
which can take longer than your command timeout. A host that filters by code adds
the index, after the call that maps the tables, and generates a migration:

```csharp
modelBuilder.ApplyTasselliAuditTables("audit");
modelBuilder.ApplyTasselliAuditReasonCodeIndex();
```

- Every audited row then costs one more index write. That is why the index has a
  call of its own.
- The index gives the default order, `recorded`. With `order=sequence` the
  database can still walk the whole chain for a rare code, so use `recorded` with
  this filter.
- On a large table build the index without blocking writes: edit the generated
  migration as under "Migration" below, with `CREATE INDEX CONCURRENTLY` on
  PostgreSQL and `ONLINE = ON` on SQL Server where the edition has it.
- Update every node before a client sends `reasonCode`: a node of an older version
  ignores it and answers, or reveals, the page without the filter. An
  `IAuditEntryReader` of your own has to apply `ReasonCode` itself.

### Reveal protected values

A reveal adds `revealed: { "old", "new" }` to each protected field, or
`revealError: "unavailable"` when a value cannot be decrypted, and serves at
most 20 entries a page (the default limit there). An owned object replaced whole
has two fields of the same name, one with the old value and one with the new.

- The step-up is a fresh one: a proof in the step-up header, redeemed for
  that one request, or an open session elevation window, which serves several
  pages while it lasts. Set `allowElevation: true` for the window to count; a
  host that wants one proof per reveal sets no elevation lifetime.
- The floor is enforced: every assurance requirement declared on a reveal
  endpoint must be at least `MultiFactor` within `RevealMaximumAge` (5 minutes
  by default, at most 15), or mapping throws. Each request then checks what the
  Tasselli assurance wrapper enforced (`IAssuranceVerifiedFeature`), so a
  convention added later that lowers the requirement, or a requirement type
  nothing enforces, fails the request.
- A header proof is spent once the step-up admits the request, before the
  route runs: a reveal the route then refuses (400 for the query, 403
  `Audit.RevealDenied`, 404, 503) has used it, and the next attempt needs a new
  proof or an elevation window. A missing permission refuses before the proof
  is read and leaves it unspent.
- Impersonation sessions are refused (409 `Impersonation.ActorRefused`), also
  when the step-up convention allows impersonation.
- `Audit.Revealed` is written in `Access:<partition>` through every
  `IAuditInspectionRecorder` before any value is written. It carries
  `Records:<partition>`, the lowest and highest sealed sequence of the page (0
  and 0 when none is sealed), `Format` = `reveal:` plus `AuditEntryQuery.Hash()`
  (the SHA-256 of partition, filters, order, cursor and limit),
  `IncludesProtectedValues` and the human present. For unsealed entries the
  event names the query, not the entries. A failed record answers 503
  `Audit.RecordUnavailable` and reveals nothing.
- `RevealRateLimitPolicy` is separate from reads; 30 requests per 10 minutes
  per subject is a reasonable start.

### Record views

`RecordViews = true` writes `Audit.Viewed` for every list and get, with
`Format` = `view:` plus the query hash and no protected values; a failed record
answers 503 there too. It is off by default because `Access:<partition>` has
no retention in Tasselli: one row per page view would grow it without bound
and fill it with view noise, which your request logs already cover. Reveals,
exports, verifications and retirements are always recorded, and the access
chain grows with them.

### Migration

Generate a consumer migration after the upgrade. It adds the index
`(ChainId, EntityType, EntityKey, RecordedUtcTicks, Id)` and replaces
`(ChainId, RecordedUtcTicks)` with `(ChainId, RecordedUtcTicks, Id)` on
`audit_entries`, and widens `Format` of `authentication_audit_inspection` from
16 to 80 characters, enough for `reveal:` and 64 hex characters. No hashed
content changes.

- PostgreSQL: to build the indexes without blocking writes on a large table,
  create them concurrently in a migration of their own (Npgsql's
  `IsCreatedConcurrently()`, or `migrationBuilder.Sql(..., suppressTransaction:
  true)`). `CREATE INDEX CONCURRENTLY` cannot run inside a transaction; check
  the generated migration before you apply it. Not verified in Tasselli's
  tests.
- SQL Server: replacing `(ChainId, RecordedUtcTicks)` rebuilds an index on
  `audit_entries` and blocks writes to it while it runs; `ONLINE = ON` needs
  Enterprise edition or Azure SQL. Plan a window on large tables.
- Until the `Format` column is widened, PostgreSQL and SQL Server reject the
  71-character `reveal:` and `view:` values, so every reveal, and every read
  with `RecordViews`, answers 503 and shows nothing. Apply the identity
  database migration before mapping the routes.

## Verify an export

`tasselli-audit` verifies a JSON Lines export on any machine, without the
application, its database or the network. It is for an inspector who received
the file. It runs the same `AuditChainVerifier` as `VerifyBundleAsync`:

```sh
dotnet tool install --global Tasselli.Auditing.Tool
tasselli-audit verify records-default.jsonl --keys keys.json
```

`keys.json` holds the public keys you trust, published by the system that
produced the export, as a JSON array. `validFrom` and `validUntil` are
optional:

```json
[
  {
    "keyId": "audit-2026",
    "algorithm": "ES256",
    "publicKey": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE..."
  }
]
```

`--checkpoints anchors.jsonl` adds checkpoints you kept outside the database:
one JSON object per line, in the format an export writes. A line that is not a
checkpoint is ignored, so an earlier export works as the file. Such a
checkpoint beyond the export's last entry reports `Truncated`, even beyond the
range the manifest declares, because the manifest is not signed: when the
export covers only part of the chain, give only the checkpoints up to its end.
Entries that end before the manifest's `toSequence` also report `Truncated`,
and an export without entries is never valid. `--json` prints the result as one JSON
document with `status` (`valid`, `unauthenticated`, `retired` or `broken`), the chain, the
range, the counts, the first break and every issue with its `kind`, `sequence`
and `entryId`. Among the counts, `revealedValues` is how many decrypted values
the file shows; they are not proven.

| Exit code | Meaning |
| --- | --- |
| 0 | The export is consistent and a checkpoint signed by a trusted key covers its last entry. |
| 1 | The verifier reported at least one issue, including `Unauthenticated`. |
| 2 | Bad arguments, or the file is missing, unreadable or malformed. Nothing was verified. |

Read exit code 1 by its status. `unauthenticated` is not tampering: the export
is consistent, but no trusted key signed a checkpoint over its last entry, so
its origin is unproven. This happens when you give no `--keys` (the keys inside
the file prove nothing, and the output says so) or when entries follow the last
checkpoint. `broken` means an issue other than `Unauthenticated`: an altered
entry, a gap, a broken link, a bad signature, a removed tail or content that
nothing covers (`ContentAltered`). When the export shows revealed values, the text
output says that they are not proven, whatever the result. `retired` is
not tampering either: the export's range ends before the retirement it starts
after (`RangeRetired`), so no entry was checked.

The tool verifies the `Records` and `Access` streams. An export of an audit
stream your product defined needs its own hasher, so the tool refuses it with
exit code 2; verify it with `VerifyBundleAsync` and your hasher. The tool reads
exports only and has no database mode.

## Retire old entries

A chain grows forever unless you retire its oldest positions. Retention deletes
them only through a signed checkpoint `S`: every position up to `S` goes, the
checkpoint at `S` stays and becomes the chain's origin, and a signed
`audit_retirements` row records the retirement. Verification then starts after
`S` from the retirement's signed `ThroughChainHash`, which must equal the
checkpoint at `S`.

```csharp
services.AddTasselliSingleTenantDatabase<AppDbContext>(
    retentionContextFactory: provider => new RetentionFactory(provider)
);
services.AddTasselliAccessChainRecorder<IdentityDbContext>();
services.AddTasselliAuditRetention(options =>
{
    options.Signing = new AuditCheckpointSigningOptions
    {
        Keys = [new("retention-2026", retentionPem)],
    };
    options.Classes[""] = TimeSpan.FromDays(3653);
    options.Classes["r2"] = TimeSpan.FromDays(731);
    options.CheckpointKeys = checkpointPublicKeys;
});
```

This is the whole audit registration of the retention host, next to the
`AddDbContextFactory` of both contexts and the identity stores your host
already registers. It has no `AddTasselliAuditSealer`,
`AddTasselliAuditTenantSealer` or `AddTasselliAccessChain`: those run on the
sealer host.

Map `audit_retirements` in every context that retires, exports or verifies a
retired chain: `modelBuilder.ApplyTasselliAuditRetirements()` next to
`ApplyTasselliAuditTables()`, then generate your migration. Without the table a
retired chain is read from sequence 1 and its retired positions report
`MissingEntry` and `SequenceGap`.

The retention class is the last segment of a company partition:
`s12.c-acme.r2` is class `r2`, `s12.c-acme` and every other partition are class
`""`. Only chains of a class listed in `Classes` are retired. Because the class
is part of the chain id, every checkpoint and retirement signs it.

`AuditRetention.RetireAsync` runs over every database of the router;
`RetireDatabaseAsync` and `RetireChainAsync` take one database or one chain.
`PassInterval` (at least one minute) runs the same pass as a hosted service,
with one difference: `RetireAsync` stops at the first database that fails and
throws its error, while the hosted pass goes on with the next one. It logs the
index and the error type of a tenant database that failed, and the error of the
account database at the end. The next pass tries both again.

Each chain goes through these steps:

1. An interrupted retirement (rows at or below its sequence left) is finished
   first.
2. The newest checkpoint whose signed time is at least the class's retention
   period old, and whose sequence is below the latest capture switch of every
   pattern, is `S`.
3. The range up to `S` is verified with the trusted checkpoint keys; any issue
   refuses the run.
4. An `IAuditRetirementArchive`, when registered, copies the range to
   write-once storage. That copy holds personal data and needs its own end date.
5. `Audit.Retired` is recorded in `Access:<partition>` with format `retire`.
6. The run waits, at most `AttestationTimeout` (10 minutes), for the access
   sealer to seal that event. Its seal time `T` is the retirement time, not the
   retention host's clock. A timeout, or a `T` earlier than the checkpoint's
   time plus the class's minimum retention, refuses the run; the event stays
   and documents the attempt.
7. The retirement is signed with the retention key at `T`, stored once (a rerun
   finds the row through the unique `(ChainId, ThroughSequence)` index) and
   handed to every `IAuditCheckpointAnchor.AnchorRetirementAsync`.
8. Seals, their entries and pending rows are deleted by entry id in batches of
   `DeleteBatchSize`, one transaction each, then the checkpoints below `S`.

A refused run counts on `tasselli.audit.retirements_refused`; retired positions
count on `tasselli.audit.entries_retired`.

The built-in capture policy reads its switches from the chain, and a pattern
without a switch entry is captured. Retention therefore keeps, for every
pattern, its latest switch and any switch recorded within two minutes before
it, whether it is on or off, and stops at a checkpoint below them; the run logs
the sequence it stops before at `Information`. As in the policy, the latest
switch is the latest dated at most two minutes after the retention host's
clock; a switch dated later is kept too. A switch that is never recorded
again holds back retention of everything after it. To let retention pass it,
record the same value again with `IAuditCaptureSwitch.RecordAsync`: the new
entry becomes the latest and the old one can be retired.

### Keys and who holds them

Retirements are signed with their own keys, never the checkpoint keys: the
encoding has its own prefix, so a checkpoint signature never verifies a
retirement and the reverse, and `AuditVerificationKeys.RetentionKeys` lists
them apart from `Keys`. The retention host holds the retention key and the
retention database principal and must not hold the checkpoint key. With both it
can retire only through genuine checkpoints old enough; it cannot sign a newer
checkpoint that would make a shortened chain look whole.

`MinimumRetention` overrides, per class, the minimum that the retirement time
and every verifier enforce: `CreatedUtcTicks(S) + MinimumRetention <=
RetiredUtcTicks <= now`. It defaults to the class's retention period and may
not exceed it. Hosts that verify without retiring set the retention public keys
and the minimum retention in `AddTasselliAuditExport`
(`RetentionKeys`, `MinimumRetention`); a host that registers retention adds its
own.

The host does not start without a retention principal, without a retention key
valid now, or without the access chain's source and recorder
(`AddTasselliAccessChainRecorder`), which record `Audit.Retired` and read the
seal the sealer host writes. It also refuses to start when an
`IAuditCheckpointSigner` or any sealer (`AddTasselliAuditSealer`,
`AddTasselliAuditTenantSealer`, `AddTasselliAccessChain`) is registered in the
same container, and refuses a retention key whose key id or public key equals a
known checkpoint key. When retention keys are configured and the audit context
does not map `audit_retirements`, it logs a warning at start.

The retention host reaches the identity database as its application principal
(the factory `AddTasselliAccessChainRecorder` uses), never the sealer
principal: it inserts the `Audit.Retired` event and reads the access seals, and
must not be able to write them.

### Keep the old keys

A retired chain keeps its origin, the signed checkpoint at `S`, and the
retirement row beside it. Both must verify for as long as they stay in the
database, and that is often for good: a fully retired chain keeps its origin,
and chains of a class you do not list in `Classes`, and the access chains, are
never retired. So a public key stays published for as long as any checkpoint
or retirement it signed exists, which in most hosts means indefinitely:

- Keep the public key of every checkpoint key that ever signed a checkpoint
  still in the database: in `Signing.RetiredKeys` of the sealer, in
  `AuditExportOptions.PublicKeys` on a node that only verifies, and in
  `AuditRetentionOptions.CheckpointKeys` on the retention host. Retention
  verifies the range up to `S` first, and the origin checkpoint of an earlier
  run is in that range: with its key missing the checkpoint reports
  `CheckpointSignatureInvalid`, the chain `RetirementInvalid`, and every later
  run for that chain is refused.
- Keep the public key of every retention key that signed a retirement still in
  the database, or that a bundle you keep carries (`RetiredKeys` of
  `AuditRetentionOptions.Signing`, or `AuditExportOptions.RetentionKeys`).
  Without it the chain reports `RetirementInvalid`.
- Back up the retention private key the way you back up the checkpoint keys
  (see "Deploy it safely"). A lost retention key stops the next retirement,
  because the host does not start without a key valid now; it does not stop
  anything already signed from verifying, which needs only public keys.

### What a verification of a retired chain proves

| After retirement | Proven by |
| --- | --- |
| Every entry after `S` is unaltered, in order, with no gap | Recomputed hashes from the signed `ThroughChainHash`, equal to the signed checkpoint at `S` |
| When and through what point entries were retired | The retirement signed by a retention key; its time is the access sealer's seal of `Audit.Retired` |
| The content of retired entries | Nothing in the database; only your write-once copy |

The report states `RetiredThrough`, counts leftovers of an interrupted run in
`RetirementPending` (not an issue) and anchors below `S` in `AnchorsRetired`
(their entries are gone, so they are not checked; an anchor at `S` must match).
`RetirementInvalid` means the retirement does not hold: a bad signature, a
missing or disagreeing checkpoint at `S`, times that break the rule above, no
minimum retention for its class, or an `Audit.Retired` seal that names another
time or range. `RetirementUnattested` means the time is unproven: verifying from
the database without the access chain, or a bundle without a time-stamped
receipt. Like `Unauthenticated` it is not an integrity issue.

A fully retired chain (`S` is the head) is valid with no entries when its origin
is and no entry waits for its seal. A retention host that deletes before step 6
leaves a chain with missing entries and no origin until the retirement exists;
scheduled verification with an alert bounds that window.

A second residual: the retention principal holds `DELETE` on `audit_entries`
and `audit_pending`, so it can delete rows that were recorded but not yet sealed.
They never get a sequence, so the chain shows no gap. Only the product's own
records (the business rows each entry describes) reveal it.

A report is valid for the positions it checked, `[FromSequence, to]` after the
origin, and says nothing about the retired ones. A verdict on a retired chain
therefore needs `RetiredThrough` in the report and a retirement time that is
attested: a report with `RetirementUnattested` is not valid, whatever else it
found. Quote `RetiredThrough` with the verdict, so a reader sees how much of the
chain it covers.

A range that ends before the origin asks only for retired positions, and the
report says so with `RangeRetired`: verifying `fromSequence` 1 to `toSequence`
10 of a chain retired through 50 is not valid, checks no entry and states
`RetiredThrough` 50, on the verify route, from `VerifySourceAsync` and in the
tool. It is not an integrity issue and never raises
`tasselli.audit.verification_failures` on its own; the content of those
positions is only in your write-once copy. A range that ends at the origin
(`toSequence` 50) checks the retirement and the checkpoint at `S` and is valid
when they hold, which is how retention resumes an interrupted run. A range that
ends after the origin starts after it: `FromSequence` 51 and the
entries from there.

### Exports and bundles of a retired chain

An export starts after the origin and writes the retirement into the manifest
as `origin`, with the checkpoint at `S`. Inside a bundle only a time-stamped
anchor receipt attests the retirement time: the seal of `Audit.Retired` is a
plain field that whoever prepares the bundle could choose. Give
`VerifyBundleAsync` an `IAuditReceiptTime` that parses your anchor's receipt
format; without a parsable receipt the report adds `RetirementUnattested`. Use a
time-stamping anchor when retired chains are inspected from bundles.

`tasselli-audit verify` takes `--retention-keys keys.json` and one
`--minimum-retention <class>=<days>d` per class (`default` names the class
`""`, for example `--minimum-retention default=3653d --minimum-retention
r2=731d`), and refuses with exit code 2 a bundle with an origin when either is
missing. The tool cannot read a host's receipt format, so a retired bundle
reports `RetirementUnattested` there. A bundle's retirement checks catch a
changed origin, not a removed one: the manifest is not signed, so a bundle
without `origin` verifies as a partial export from its `FromSequence`. For a
verdict on a retired chain, verify from the database or require the
time-stamped receipt. Verify bundles of
retired chains with the current `tasselli-audit` tool.

## Run it on a database per tenant

This recipe puts the pieces above in deploy order for a host that keeps one
database per tenant. When you finish, each tenant database holds its own audit
tables and chains, one sealer host seals all of them, and export, change-log
reads and retention reach every chain in the database it was born in. The sections it names carry the details; this one gives the
order and what refuses to start when you skip a step.

### Which host registers what

| Host | Registers | Connects as |
| --- | --- | --- |
| Application nodes | The catalog, `AddTasselliAuditTrail<TContext>`, `AddTasselliAuditSessionActor`, and where they read or export `AddTasselliAuditEntryReader<TContext>`, `AddTasselliAuditExport` and the routes | `Application` in each tenant database; the identity database as its application principal |
| Sealer host | The catalog, `AddTasselliAuditTrail<TContext>`, `AddTasselliAuditTenantSealer<TContext>`, `AddTasselliAccessChain<IdentityDbContext>` | `Sealer` and `Application` in each tenant database; the identity database as its sealer principal, which also reads the catalog, and as an application principal for the key ring. Holds the checkpoint key |
| Retention host | The catalog, `AddTasselliAccessChainRecorder<IdentityDbContext>`, `AddTasselliAuditRetention` | `Retention` and `Application` in each tenant database; the identity database as an application principal and as its retention principal, which also reads the catalog. Holds the retention key, never the checkpoint key |

The catalog is
`AddTasselliTenantDatabases`, and the identity database is its account database.

An application node can also run the sealer. That gives up the separation of the
two: the process then reads the sealer connections, so whoever takes over the
application can write seals. The retention host stays a container of its own: it
refuses to start next to any sealer or checkpoint signer.

### The one rule: when partitions name databases

The writer, the capture policy, the change-log reader and export and verify
follow one rule, stated under "Database per tenant: the database prefix" and
"Databases per tenant": partitions name databases with a database per tenant,
or under the built-in router once `AuditPartitionOptions.PrefixedPartitionsOnly`
is set. A tenant sealer sets the option on its own node. In this recipe, set it
the same way on every node, as in Step 5.

### Step 1: Register the catalog

Register the [catalog](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant) on every
node, with the identity context as the account context. It implements the
router, so an index never changes or moves to another tenant, a context that it
opens names its database, and `Sealer` and `Retention` connect as their own
logins. Each node also registers the key ring of the provisioning process, which
opens the stored connections.

```csharp
public sealed class TenantDbContext(DbContextOptions<TenantDbContext> options) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.ApplyTasselliTenantIdentity("tenancy")
            .ApplyTasselliAuditTables("audit")
            .ApplyTasselliAuditRetirements("audit");
}

services.AddDbContextFactory<IdentityDbContext>(options => options.UseNpgsql(identityApplicationConnection));
services.AddTasselliTenantDatabases<IdentityDbContext, TenantDbContext>(
    (options, connectionString) => options.UseNpgsql(connectionString));
```

`IdentityDbContext` also maps `ApplyTasselliTenantCatalog("tenancy")`: in the
default schema, a right on all your tables would cover the sealer and retention
connections too. The contexts that the catalog opens apply every
`ConfigureDbContext<TenantDbContext>`, so they carry the audit interceptor and
the work hint without any call of yours. The provisioning process registers the
same catalog and writes its own entries, one for each change of a tenant.

### Step 2: Map the tables and migrate every database

Map the audit tables in the tenant context, as above, and generate your
migration. Your `ITenantDatabaseHost.MigrateAsync` applies it to every tenant
database before the tenant is active. Map the access chain tables and
`AuthenticationAuditInspectionConfiguration` in the identity context (see "Chain
the access events"): `Access:<partition>` lives there for every tenant. Add the
grants of "Grants with a database per tenant" in the same step.

### Step 3: Send every flow to its company's partition

Open the partition after your own tenant and company check, with the database
index of that tenant, which `ITenantDatabaseRouter.ForScopeAsync(scope)`
answers. The scope is the tenant id unless you set `TenantOfScope`:

```csharp
string partition = AuditPartitions.Company(database.Index, company.Key);
using (auditScope.BeginPartition(partition, "company-member"))
using (auditScope.Begin(correlationId: operation.Id.ToString("N")))
{
    await useCase.RunAsync(context, cancellationToken);
}
```

Every partition in such a host carries the `s{Index}.` prefix. A save into any
other partition fails with `Audit.InvalidPartition` and its business change
rolls back. The writer asks the router for the database the context is
connected to and requires it to equal the prefix, so a context of database A
cannot write into a chain of database B (see "Database per tenant: the
database prefix"). Entities you must keep for a legal duty and entities you
must not belong in different retention classes, which are different
partitions: see "Erasure and the audit trail".

### Step 4: Seal with one tenant sealer

The sealer host registers the catalog of Step 1 with two factories, which both
connect to the identity database as its sealer principal:

```csharp
services.AddTasselliTenantDatabases<IdentityDbContext, TenantDbContext>(
    (options, connectionString) => options.UseNpgsql(connectionString),
    catalog =>
    {
        catalog.AccountSealerContextFactory = provider => identitySealerFactory;
        catalog.CatalogContextFactory = provider => identitySealerFactory;
    });
```

This host also reads the sealer connections of the tenants, and does not start
without `CatalogContextFactory`. Do not give the application a right on them
instead: see
[Logins and connections](/tasselli-dotnet/0.41.0/en/tenant-databases#logins-and-connections). Then:

```csharp
services.AddTasselliAuditTrail<TenantDbContext>();
services.AddTasselliAuditTenantSealer<TenantDbContext>(options =>
{
    options.PrefixedPartitionsOnly = true;
    options.Signing.Keys = [new("audit-2026", checkpointPem)];
    options.CheckpointInterval = TimeSpan.FromHours(24);
});
services.AddTasselliAccessChain<IdentityDbContext>(
    options => options.ChainRefreshEvents = true,
    sealerContextFactory: provider => identitySealerFactory);
```

Pass the `DisconnectedUpdates` of the application nodes to `AddTasselliAuditTrail` here
too, or the host may not start. Set `PrefixedPartitionsOnly` only in the deploy that
moves every writer to prefixed partitions. The host reads the router's
list again every minute, so a database you add is sealed from the next
refresh. Use 24 hours for the checkpoint interval, as "Choose the checkpoint
interval" explains. `AddTasselliAccessChain` needs a registered checkpoint
signer, and the tenant sealer registers the default one. A test on SQLite seals
the `Access` chain of one company under the tenant sealer, verifies it, and
checks that the verification fails after a sealed event is changed.

The registrations refuse to start in these cases, for example, each naming the
fix:

| Registration | Refused when |
| --- | --- |
| `AddTasselliAuditTrail` | A mark, a rule or a declared field of a record is refused (see "What the host checks when it starts") |
| `AddTasselliAuditTenantSealer` | `PrefixedPartitionsOnly` is false, or `AddTasselliAuditSealer` is also registered |
| `AddTasselliAuditSealer` | The host registers `AddTasselliTenantDatabases` or `AddTasselliTenantDatabaseSource`; it seals one database, and partitions name databases there |
| `AddTasselliTenantDatabases` | A sealer is registered without `AccountSealerContextFactory` |
| `AddTasselliTenantDatabaseSource` | A sealer or the retention is registered and `Roles` does not have its role |
| `AuditPartitionOptions.PrefixedPartitionsOnly` | No `ITenantDatabaseRouter` is registered |
| `AddTasselliAuditRetention` | There is no retention key valid now, or no retention principal (`retentionContextFactory`, or `AccountRetentionContextFactory` with a database per tenant), a sealer or a checkpoint signer is in the same container, a retention key shares a key id or public key with a checkpoint key, or the access chain source and recorder are missing |

### Step 5: Export, read and verify

```csharp
services.Configure<AuditPartitionOptions>(options => options.PrefixedPartitionsOnly = true);
services.AddTasselliAuditExport(options => options.PublicKeys = checkpointPublicKeys);
services.AddTasselliAuditEntryReader<TenantDbContext>();
services.AddTasselliAuditInspectionRecorder<IdentityDbContext>();
```

Map the routes as in "Map the routes" and "Read the change log". Each request
names a partition, and your permission binder and `IAuditReadAccess` must
authorize the whole partition, `s{Index}.` included: company keys can repeat
across tenant databases, so `s1.c-acme` and `s2.c-acme` can be two companies.
Nodes that verify chains with retired positions also set `RetentionKeys` and
`MinimumRetention` on the export options.

### Step 6: Retire with a host of its own

The retention host registers the catalog of Step 1 with two factories, which both
connect to the identity database as its retention principal:

```csharp
services.AddTasselliTenantDatabases<IdentityDbContext, TenantDbContext>(
    (options, connectionString) => options.UseNpgsql(connectionString),
    catalog =>
    {
        catalog.AccountRetentionContextFactory = provider => identityRetentionFactory;
        catalog.CatalogContextFactory = provider => identityRetentionFactory;
    });
```

The registered `IDbContextFactory<IdentityDbContext>` stays the application one,
for the recorder and the key ring, and never reads the catalog here: the
application must have no right on the retention connections, which can delete audit
entries. Without `CatalogContextFactory` the host does not start. Then:

```csharp
services.AddTasselliAccessChainRecorder<IdentityDbContext>();
services.AddTasselliAuditRetention(options =>
{
    options.Signing = new AuditCheckpointSigningOptions { Keys = [new("retention-2026", retentionPem)] };
    options.Classes[""] = TimeSpan.FromDays(3653);
    options.Classes["r2"] = TimeSpan.FromDays(731);
    options.CheckpointKeys = checkpointPublicKeys;
    options.PassInterval = TimeSpan.FromHours(6);
});
```

The host opens every database as `Retention`, the account database included. In a
tenant database that principal needs its retention rights, `CONNECT` and `SELECT`
on `tenancy_identity`, and nothing else: see
[Logins and connections](/tasselli-dotnet/0.41.0/en/tenant-databases#logins-and-connections). Read
"Retire old entries" and "Keys and who holds them" before the first run.

### Move a company to another database

A chain never moves: its partition names the database it was born in and every
link hashes that name. Tasselli has no operation that moves a company, so the
steps are yours. Write a last entry in the old chain that names the new
partition and let a checkpoint cover it; open the company's new chain in the
target database under the target's prefix, with a first entry that names the old
chain id and its final checkpoint hash; keep the old chain read-only in its
database until its retention ends, or export it to write-once storage with its
own end date before you decommission the database. A company's full history is
then two partitions, and a read takes one partition per request.

## Build a company change log

This recipe builds the "history of this record" a product shows a company's
staff: what changed, who changed it, why, in the product's own words, with
protected values behind a fresh step-up. It keeps nothing in the trail that you
cannot keep for as long as the trail lives (see "Erasure and the audit trail").
A host with a database per tenant sets up the
partitions first, as in "Run it on a database per tenant"; a host with one
database writes to `default` or to a resolver partition ("Partitions and
tenancy") and follows the same steps.

### Step 1: Mark the records and name their fields

Give each entity a stable type name, and each field a stable key and a hint
that tells readers how to show it:

```csharp
modelBuilder.Entity<Invoice>(invoice =>
{
    invoice.Property(row => row.Version).IsConcurrencyToken();
    invoice.IsAuditedRecord(options => options
        .EntityType("sales.invoice")
        .ReasonRequired(AuditReasonRequirement.OnModifyAndDelete)
        .Field(row => row.Status, "status", AuditFieldHint.Enum<InvoiceStatus>(status => status.ToKey()))
        .Field(row => row.CustomerId, "customer", AuditFieldHint.Reference("sales.customer"))
        .Field(row => row.Total, "total", AuditFieldHint.Decimal)
        .Protect(row => row.BankDetails));
});
```

- The dotted type name lets a reader list a module with `entityType=sales.`.
- `Protect(row => row.BankDetails)` covers the whole object when `BankDetails` is
  an owned or complex type: every field below it is encrypted.
- A person or a company in a value is a `Reference`: the entry stores the key
  and the stable type, and your screen resolves the current name when it
  renders. A name stored as text stays in the trail for good.
- Enum labels are stable keys, never translated text. Translate them on the
  screen.
- Pin the audited shape with a test of `AuditModelSnapshot.Describe`, so a
  renamed key fails a test instead of splitting a field's history.

"Stable field keys and display hints" has the rules and what changes when you
adopt `Field` on a field that already has entries.

### Step 2: Record reasons and actors you can keep

- Ask for a reason on changes and send a code from your own catalogue,
  `new AuditReason("invoice.approved")`. Leave the text null: it is stored
  plain and hashed, and it can never be removed, so it must not carry anyone's
  data.
- Use `AddTasselliAuditSessionActor`. It leaves `DisplayName` null, and the
  plain snapshot cannot be erased, so keep it null. The screen resolves
  `actor.key` through your own user table: the key is
  `AuthenticationRules.SubjectKey(subject)`, so store it beside each user, or
  compute it when you render.
- Keep data you do not need to keep out of the trail: `Exclude` it. `Protect`
  limits who can read a value, not how long it stays: a protected value is kept
  until its chain is retired, like any other.

### Step 3: Scope and correlate each use case

Open the partition after your own company check, and tie the entries of one
operation together with the id of your own operation row:

```csharp
using (auditScope.BeginPartition(partition, "company-member"))
using (auditScope.Begin(new AuditReason("invoice.approved"), correlationId: operation.Id.ToString("N")))
{
    invoice.Approve();
    await context.SaveChangesAsync(cancellationToken);
}
```

A correlation id is at most 64 characters; without one, entries carry the
current trace id. Keep a longer operation key in your own row and put its row
id in the scope.

### Step 4: Let a company switch the log off

A company that may turn its change log off needs the chain policy
(`AddTasselliChainCapturePolicy`), so the trail itself shows when capture
stopped and started. The policy requires a router: a host with one database
registers `AddTasselliSingleTenantDatabase` first, and the host refuses to
start without one. Authorize the caller first, as "Switch capture per company"
explains. A company that never may needs nothing here: every entry is
captured.

### Step 5: Read the log

Register the reader and your access port, and map the routes as in "Read the
change log". The port decides, per partition, who reads now and who may reveal:

```csharp
public sealed class CompanyAuditReaders(ICompanyAccess companies) : IAuditReadAccess
{
    public async ValueTask<AuditReader?> ResolveReaderAsync(
        ClaimsPrincipal principal, string partition, CancellationToken cancellationToken)
    {
        string? subject = principal.FindFirstValue(ClaimTypes.NameIdentifier);
        if (subject is null || !AuditPartitions.TryParse(partition, out AuditCompanyPartition company))
        {
            return null;
        }
        // Your own check, per tenant database and company key, retention class aside.
        CompanyRole? role = await companies.RoleAsync(subject, company.Index, company.CompanyKey, cancellationToken);
        return role is null ? null : new AuditReader(subject, role.MayRevealAudit);
    }
}
```

`ICompanyAccess` and `CompanyRole` are your own. A null answer is a 404, so a
company the caller may not read looks like one that does not exist.
`AuditReader.SubjectKey` is only the inspector recorded when no user actor is
registered; set it to `AuthenticationRules.SubjectKey(subject)` of the
signed-in subject, not to the raw claim, so it matches the actor keys in
entries. Because the partition names a retention class (`s12.c-acme.r2`), the
log of one company is one partition per class: ask once for each.

A list answers one page, newest first, and each item looks like this (values
invented):

```json
{
  "id": "0197a3c4-5e1b-7c52-9d0e-1f2a3b4c5d6e",
  "recordedUtc": "2026-12-01T09:14:07.1234567Z",
  "action": "Modified",
  "entityType": "sales.invoice",
  "entityKey": "[\"3f2504e0-4f89-41d3-9a0c-0305e82c3301\"]",
  "actor": { "key": "9b2c...", "kind": "User", "onBehalfOfKey": null, "displayName": null },
  "reason": { "code": "invoice.approved", "text": null },
  "authority": "company-member",
  "correlationId": "5d0c8e0a7b1f4c3a9e6d2b4f8a1c7e30",
  "targetEntryId": null,
  "sealed": true,
  "sequence": 41,
  "fields": [
    { "key": "BankDetails", "capture": "protected" },
    { "key": "customer", "capture": "plain", "old": "c-17", "new": "c-42",
      "format": "reference", "ref": "sales.customer" },
    { "key": "total", "capture": "plain", "old": 120.5, "new": 130, "format": "decimal" }
  ]
}
```

Render it from the fields, not from the property names:

- Show `oldLabel` and `newLabel` when present, translated by your screen, and
  the value otherwise. Show a `reference` through `ref` and the value, with a
  placeholder when the record is gone.
- A `protected` field shows that it changed and no value. A reveal adds
  `revealed: { old, new }` or `revealError: "unavailable"`.
- A field with `storeGenerated` has no value. An item with
  `fieldsError: "invalid"` has no `fields`: show the entry and say the detail
  cannot be read.
- `sealed: false` means the chain does not cover the entry yet. A page is a
  view, not a proof: give an inspector an export (below).

### Step 6: Reveal protected values

Map the reveal routes with the step-up of "Reveal protected values". A screen
asks for the same query on the `/reveal` form after it has the step-up (a proof
in the step-up header, or an open elevation window), for at most 20 entries a
page. Show the reason you ask for it: every reveal is recorded in
`Access:<partition>` with the human present, and a screen that opens a window
once lets a reader page through one record's history without a proof per page.

### Step 7: Hand an inspector the proof

Export one partition and range as in "Export for inspection", and give the
inspector the public keys and `tasselli-audit` ("Verify an export"). Export up
to a checkpoint (`to`) to hand over a fully signed copy.

## Erasure and the audit trail

This section states the position the library takes and what it leaves to you.
It is a technical position, not legal advice: your counsel confirms it for your
product and your jurisdiction.

The audit trail is kept, not erased. `ISubjectEraser` leaves the audit trail
alone and adds one `Authentication.SubjectErased` event (see
[the access context](/tasselli-dotnet/0.41.0/en/access-context)). An entry is hashed into a chain, so
editing or deleting one breaks the chain by design. The only way entries leave
is retirement: whole positions up to a signed checkpoint, once the chain's
retention period has passed ("Retire old entries"). Per-subject key shredding
is not supplied: no part of the library encrypts entries per subject, and the
`Protected` capture is not a substitute, because its key scope is
(partition, entity type, field), not a subject.

What follows from that:

- GDPR Article 17(3)(b) covers records the controller must keep under a legal
  retention duty, and only those. Put an entity type in a chain with the long
  retention period only when such a duty covers it, for example accounting
  records in several EU member states. Every other entity type needs its own
  basis and a shorter period: write it to a chain with another retention class
  (`AuditPartitions.Company(index, company, "r2")`) and give that class a
  shorter period in `AuditRetentionOptions.Classes`. Retirement works per chain,
  so each class retires on its own schedule. Kept entries are processed only for
  the retention purpose and read only with the change-log permission. Whether an
  Article 18 restriction applies to them is for counsel to decide.
- One flow writes one partition, and a nested `BeginPartition` with another
  partition throws unless the outer scope is cross-partition, so a use case that
  changes entities of two classes saves them in two scopes, one after the other.
- The write-once copy of an `IAuditRetirementArchive` is a copy of personal
  data. It needs its own end date and its own deletion, or it outlives the
  period it was made for.
- Actor keys are pseudonyms, not anonymous. The key is the lowercase hex
  SHA-256 of the authority, a zero byte and the user id, so anyone who holds a
  user id and the authority can compute it, and the `EntityKey` of a user or
  person record can carry that user id. This is the same pseudonymization the
  erasure event describes for `erased:<ErasureId>`.
- `DisplayName` and the free text of an `AuditReason` are stored plain and
  hashed, so neither can be removed. Leave `DisplayName` null (the session actor
  does) and send reason codes, never text that can name a person.
- A value that names a person is a key with a `Reference` hint, not the name,
  unless the record itself is under the retention duty. The name then lives in
  your own tables, where erasure reaches it.

Tell your operators what the erasure table in
[the access context](/tasselli-dotnet/0.41.0/en/access-context) says: audit trail entries (the change
log) are kept until the retirement of their chain, and actor keys stay
computable from the user id.

## Deploy it safely

The chain proves integrity after sealing. The database permissions below keep
the application from rewriting history in the first place, and are the operator's
to apply. Tasselli ships no SQL; these scripts are examples to adapt.

1. Create three database principals: the application, the sealer and a migration
   owner that runs DDL and is not used at runtime; add a retention principal
   when you retire entries.
2. Apply the grants for your provider, then pass a `sealerContextFactory` for
   the sealer principal's connection to both `AddTasselliAuditSealer` and
   `AddTasselliAccessChain`. Only the first logs a warning when the factory is
   missing.
3. Turn on `READ_COMMITTED_SNAPSHOT` on SQL Server.
4. Keep every host on NTP and monitor the drift: the chain cannot detect a wrong
   clock.
5. Back up the signing keys and the audit tables, and test a restore. After a
   restore, the chains continue from the restored head: see the
   [recovery after a restore](/tasselli-dotnet/0.41.0/en/recovery-after-restore).

### Grant database permissions

The scripts assume the default table names and a schema named `audit` for the
operation tables and `security` for the identity tables; adjust both if you pass
other names (the configurations take a `table` argument) or use a naming
convention. Columns keep their EF property names.

| Principal | Tables | Rights |
| --- | --- | --- |
| Application | `audit_entries`, `audit_pending`, `authentication_audit`, `authentication_audit_chain`, `authentication_audit_inspection`, `authentication_audit_action`, `authentication_audit_access`, `authentication_audit_access_sources`, `authentication_access_context`, `access_pending` | `INSERT`, `SELECT` |
| Application | `audit_seals`, `audit_chain_heads`, `audit_checkpoints`, `access_seals`, `access_chain_heads`, `access_checkpoints` | `SELECT` |
| Application | `authentication_access_context`, `authentication_audit_access_sources` | also `DELETE`, for pruning and erasure |
| Application, with [verifications in the background](/tasselli-dotnet/0.41.0/en/audit-trail#the-worker) | `audit_verifications` | `SELECT`, `INSERT`, `UPDATE`, `DELETE` |
| Sealer | `audit_entries`, `authentication_audit`, `authentication_audit_chain`, `authentication_audit_inspection`, `authentication_audit_action`, `authentication_audit_access` | `SELECT` |
| Sealer | `audit_pending`, `access_pending` | `SELECT`, `DELETE` |
| Sealer | `audit_seals`, `access_seals`, `audit_checkpoints`, `access_checkpoints` | `INSERT`, `SELECT` |
| Sealer | `audit_chain_heads`, `access_chain_heads` | `SELECT`, `INSERT`, `UPDATE`: the sealer creates a head at genesis |
| Sealer | `audit_checkpoints`, `access_checkpoints` | `UPDATE` on the `ExternalReceipt` column only |
| Application, Sealer | `audit_retirements` | `SELECT` |
| Retention | `audit_entries`, `audit_seals`, `audit_pending`, `audit_checkpoints` | `SELECT`, `DELETE` |
| Retention | `audit_chain_heads` | `SELECT` |
| Retention | `audit_retirements` | `SELECT`, `INSERT`, and `UPDATE` on the `ExternalReceipt` column only |
| Retention host, identity database | `authentication_audit`, `authentication_audit_chain`, `authentication_audit_inspection`, `authentication_audit_action`, `authentication_audit_access`, `access_pending`, `access_seals` | The application principal's rights above, never the sealer principal |

No principal gets `UPDATE` on entries, seals or `authentication_audit`, and only
the retention principal, which runs no request, gets `DELETE` on entries and
seals. Skip the retention rows when you do not retire.
The application also needs your usual rights on the rest of the identity
tables; check them against your own workload.

PostgreSQL. Quote the column names, because PostgreSQL folds unquoted names to
lower case. Tasselli's PostgreSQL tests run this script on a fresh database and
retire a chain as `audit_retention`; still review it on a copy first:

```sql
-- Give the LOGIN roles a password, or grant audit_app, audit_sealer and
-- audit_retention to your existing login users instead.
CREATE ROLE audit_app LOGIN;
CREATE ROLE audit_sealer LOGIN;
CREATE ROLE audit_retention LOGIN;

GRANT USAGE ON SCHEMA audit, security TO audit_app, audit_sealer;
GRANT USAGE ON SCHEMA audit TO audit_retention;

GRANT INSERT, SELECT ON audit.audit_entries, audit.audit_pending,
    security.authentication_audit, security.authentication_audit_chain,
    security.authentication_audit_inspection, security.authentication_audit_action,
    security.authentication_audit_access, security.authentication_audit_access_sources,
    security.authentication_access_context, security.access_pending TO audit_app;
GRANT SELECT ON audit.audit_seals, audit.audit_chain_heads, audit.audit_checkpoints,
    security.access_seals, security.access_chain_heads,
    security.access_checkpoints TO audit_app;
GRANT DELETE ON security.authentication_access_context,
    security.authentication_audit_access_sources TO audit_app;

GRANT SELECT ON audit.audit_entries, security.authentication_audit,
    security.authentication_audit_chain, security.authentication_audit_inspection,
    security.authentication_audit_action, security.authentication_audit_access
    TO audit_sealer;
GRANT SELECT, DELETE ON audit.audit_pending, security.access_pending TO audit_sealer;
GRANT INSERT, SELECT ON audit.audit_seals, security.access_seals,
    audit.audit_checkpoints, security.access_checkpoints TO audit_sealer;
GRANT SELECT, INSERT, UPDATE ON audit.audit_chain_heads,
    security.access_chain_heads TO audit_sealer;
GRANT UPDATE ("ExternalReceipt") ON audit.audit_checkpoints TO audit_sealer;
GRANT UPDATE ("ExternalReceipt") ON security.access_checkpoints TO audit_sealer;

GRANT SELECT ON audit.audit_retirements TO audit_app, audit_sealer;
GRANT SELECT, DELETE ON audit.audit_entries, audit.audit_seals, audit.audit_pending,
    audit.audit_checkpoints TO audit_retention;
GRANT SELECT ON audit.audit_chain_heads TO audit_retention;
GRANT SELECT, INSERT ON audit.audit_retirements TO audit_retention;
GRANT UPDATE ("ExternalReceipt") ON audit.audit_retirements TO audit_retention;
```

SQL Server. **Not verified against a live SQL Server.** Test it on a copy of your
database first:

```sql
CREATE ROLE audit_app;
CREATE ROLE audit_sealer;
ALTER ROLE audit_app ADD MEMBER [app_user];
ALTER ROLE audit_sealer ADD MEMBER [sealer_user];

GRANT INSERT, SELECT ON OBJECT::audit.audit_entries TO audit_app;
GRANT INSERT, SELECT ON OBJECT::audit.audit_pending TO audit_app;
GRANT INSERT, SELECT ON OBJECT::security.authentication_audit TO audit_app;
GRANT INSERT, SELECT ON OBJECT::security.authentication_audit_chain TO audit_app;
GRANT INSERT, SELECT ON OBJECT::security.authentication_audit_inspection TO audit_app;
GRANT INSERT, SELECT ON OBJECT::security.authentication_audit_action TO audit_app;
GRANT INSERT, SELECT ON OBJECT::security.authentication_audit_access TO audit_app;
GRANT INSERT, SELECT ON OBJECT::security.authentication_audit_access_sources TO audit_app;
GRANT INSERT, SELECT ON OBJECT::security.authentication_access_context TO audit_app;
GRANT INSERT, SELECT ON OBJECT::security.access_pending TO audit_app;
GRANT SELECT ON OBJECT::audit.audit_seals TO audit_app;
GRANT SELECT ON OBJECT::audit.audit_chain_heads TO audit_app;
GRANT SELECT ON OBJECT::audit.audit_checkpoints TO audit_app;
GRANT SELECT ON OBJECT::security.access_seals TO audit_app;
GRANT SELECT ON OBJECT::security.access_chain_heads TO audit_app;
GRANT SELECT ON OBJECT::security.access_checkpoints TO audit_app;
GRANT DELETE ON OBJECT::security.authentication_access_context TO audit_app;
GRANT DELETE ON OBJECT::security.authentication_audit_access_sources TO audit_app;

GRANT SELECT ON OBJECT::audit.audit_entries TO audit_sealer;
GRANT SELECT ON OBJECT::security.authentication_audit TO audit_sealer;
GRANT SELECT ON OBJECT::security.authentication_audit_chain TO audit_sealer;
GRANT SELECT ON OBJECT::security.authentication_audit_inspection TO audit_sealer;
GRANT SELECT ON OBJECT::security.authentication_audit_action TO audit_sealer;
GRANT SELECT ON OBJECT::security.authentication_audit_access TO audit_sealer;
GRANT SELECT, DELETE ON OBJECT::audit.audit_pending TO audit_sealer;
GRANT SELECT, DELETE ON OBJECT::security.access_pending TO audit_sealer;
GRANT INSERT, SELECT ON OBJECT::audit.audit_seals TO audit_sealer;
GRANT INSERT, SELECT ON OBJECT::security.access_seals TO audit_sealer;
GRANT INSERT, SELECT ON OBJECT::audit.audit_checkpoints TO audit_sealer;
GRANT INSERT, SELECT ON OBJECT::security.access_checkpoints TO audit_sealer;
GRANT SELECT, INSERT, UPDATE ON OBJECT::audit.audit_chain_heads TO audit_sealer;
GRANT SELECT, INSERT, UPDATE ON OBJECT::security.access_chain_heads TO audit_sealer;
GRANT UPDATE (ExternalReceipt) ON OBJECT::audit.audit_checkpoints TO audit_sealer;
GRANT UPDATE (ExternalReceipt) ON OBJECT::security.access_checkpoints TO audit_sealer;

CREATE ROLE audit_retention;
ALTER ROLE audit_retention ADD MEMBER [retention_user];
GRANT SELECT ON OBJECT::audit.audit_retirements TO audit_app;
GRANT SELECT ON OBJECT::audit.audit_retirements TO audit_sealer;
GRANT SELECT, DELETE ON OBJECT::audit.audit_entries TO audit_retention;
GRANT SELECT, DELETE ON OBJECT::audit.audit_seals TO audit_retention;
GRANT SELECT, DELETE ON OBJECT::audit.audit_pending TO audit_retention;
GRANT SELECT, DELETE ON OBJECT::audit.audit_checkpoints TO audit_retention;
GRANT SELECT ON OBJECT::audit.audit_chain_heads TO audit_retention;
GRANT SELECT, INSERT ON OBJECT::audit.audit_retirements TO audit_retention;
GRANT UPDATE (ExternalReceipt) ON OBJECT::audit.audit_retirements TO audit_retention;

ALTER DATABASE CURRENT SET READ_COMMITTED_SNAPSHOT ON WITH ROLLBACK IMMEDIATE;
```

The default `READ COMMITTED` isolation makes the sealer's read wait for
uncommitted product inserts into `audit_pending`. `READ_COMMITTED_SNAPSHOT ON`
removes that wait; Tasselli cannot use a table hint, because it ships no SQL.
`WITH ROLLBACK IMMEDIATE` disconnects other sessions, so run it in a maintenance
window.

SQLite has no grants. The audit trail works on SQLite and the chain still
detects edits, but the application and the sealer share one database file, so
nothing stops the application from writing seals. Treat SQLite as integrity by
detection only, suitable for tests and single-node installs. Prefer WAL mode.
PostgreSQL needs no further setting.

Optional database features such as SQL Server ledger tables and write-once
backups are your choice and are not required. Row-level security is optional
too; "Row-level security" below describes the setup Tasselli tests.

#### Grants with a database per tenant

Each tenant database holds its own `audit_entries`, `audit_pending`,
`audit_seals`, `audit_chain_heads`, `audit_checkpoints` and
`audit_retirements`, so the `audit` rows of the table apply in every tenant
database, for the same three principals. The `security` rows apply once, in the
database your identity context connects to: the access chain, the inspection
events and `Audit.Retired` live there, whichever tenant a chain belongs to.

Do not run the scripts above in a tenant database. They name both schemas, and
they leave out what each of the three principals needs there besides the audit
tables: `CONNECT`, which other tenants must not have, and `SELECT` on
`tenancy_identity`, which every role reads with its own login before its work.
The statements for a tenant database, for PostgreSQL and SQL Server, and the table
of who may do what are in
[Logins and connections](/tasselli-dotnet/0.41.0/en/tenant-databases#logins-and-connections).

In the identity database, give the rights of the scripts above to the roles
`account_app`, `account_sealer` and `account_retention` of that page, in place of
`audit_app`, `audit_sealer` and `audit_retention`. Leave the `audit` objects out
when the identity context does not map them. It does when the provisioning process
registers the audit trail, whose own rights are on that page too.

Run the grants of a tenant database in your `ITenantDatabaseHost`, after every
migration, so that they hold before the tenant is active. Without them a creation
that requires these roles stops after step 5, and the pass of an existing database
fails.

With a database per tenant, each access role connects with the connection that
the catalog holds for it, and the account database with the factory you give for
it. Tasselli cannot see which principal a connection string names: one that
names the application principal for `Sealer` or `Retention` removes the
separation these tables describe, and Tasselli does not detect it (see
[tenant databases](/tasselli-dotnet/0.41.0/en/tenant-databases#logins-and-connections)). Test the roles
yourself: open each one and try an `UPDATE` of `audit_entries`, which every
principal must be refused.

### Row-level security

With a shared schema and a tenant column, row-level security can limit the
application principal to its own tenant's chains in every audit table. The
application principal only inserts into `audit_entries` and `audit_pending`
and only reads the other audit tables, so a policy that admits the chains of
the transaction's tenant is enough for it. The other principals work across
tenants:

| Principal | Reads and writes | Under row-level security |
| --- | --- | --- |
| Application | Its tenant's entries and pending rows; reads its tenant's seals, heads, checkpoints and retirements | A tenant policy |
| Sealer | Every chain with pending entries | Must see every chain |
| Retention | Every chain it retires | Must see every chain |
| Maintenance | Orphans across every chain, and requeues them into `audit_pending` | Must see every chain, and insert into `audit_pending` |
| Status | Reads the state of every chain, for `IAuditChainReader` | Must see every chain |

Give the sealer, retention and maintenance a factory each, and set
`RequireSealerContextFactory`, so nothing falls back to the application
principal. The sealer and maintenance factories go to `AddTasselliAuditSealer`;
the retention factory goes to `AddTasselliSingleTenantDatabase` (with a database
per tenant, to `AccountRetentionContextFactory`), as "Retire old entries" describes:

```csharp
builder.Services.AddTasselliSingleTenantDatabase<AppDbContext>(
    sealerContextFactory: provider => sealerFactory,
    retentionContextFactory: provider => retentionFactory
);
builder.Services.AddTasselliAuditSealer<AppDbContext>(
    options =>
    {
        options.Signing.Keys = [new AuditSigningKey("2026-11", pemFromVault)];
        options.RequireSealerContextFactory = true;
    },
    sealerContextFactory: provider => sealerFactory,
    maintenanceContextFactory: provider => maintenanceFactory
);
```

The overload with `maintenanceContextFactory` takes `sealerContextFactory` as
well; pass `sealerContextFactory: null` when you want only the maintenance
factory. An `AuditTrailMaintenance<TContext>` registered before
`AddTasselliAuditSealer` wins over both. Without `maintenanceContextFactory`
the orphan count and the requeue run as the application principal, which then
sees only the tenant of its transaction, or none: the count is too low and no
error says so. The status factory goes to `AddTasselliAuditChainReader`. When you
do not list the chains (see "List the chains"), leave out `audit_status`: its role
and grants, and its name in the policies below.

Write the policy on `ChainId`, as an exact match. A Records chain is `Records:`
followed by the partition, so with the tenant setting `acme` the policy admits
`Records:acme` and nothing else: not `Records:acme.eu`, which is another
partition, and not `Records:acmex`. A record your resolver sends to `default`
lands in `Records:default`, which a tenant policy refuses: either never answer
`default` for tenant data, or admit `Records:default` for the principal that
writes it.

Set the tenant once per transaction with `set_config(..., true)`. Connections
are pooled, so a session-wide setting would carry one tenant's value into the
next request that reuses the connection. A transaction-local setting ends with
the transaction, so every `SaveChanges` that writes audit rows must run inside
a transaction that set it first. Tasselli's own reads, such as export, the
change log reader and verification, open their own contexts: run them as a
principal with an open policy, or set the tenant for them yourself, for example
with a transaction interceptor. Tasselli does not test that part.

How the partition scope meets a `WITH CHECK` policy:

- `BeginPartition` sends every entry of the flow to the scope's partition. The
  tenant of the transaction must be the one that partition names, or the
  insert is refused and the whole `SaveChanges` rolls back, product rows
  included.
- A cross-partition scope (`Begin(..., crossPartition: true)`, or a nested
  `BeginPartition` under it) writes entries into several tenants' chains in
  one `SaveChanges`, which is one transaction. A policy that admits one tenant
  refuses it as a whole. Run those staff flows as a principal whose policy
  admits the tenants involved, or save once per tenant.

The recommended choice is an open policy per role: `USING (true)` and
`WITH CHECK (true)` limited with `TO` to the sealer, retention, maintenance and
status roles. Each role then sees every audit row, its grants still decide what
it may do with them, and the policies of your product tables do not change. The
alternative is `ALTER ROLE ... BYPASSRLS` for those roles. It is shorter, but a
role attribute applies across the whole server: the role bypasses every policy
of every table in every database, product tables included.

PostgreSQL row-level security for the audit tables. Run it after the grants
script; it adds a maintenance and a status role, keeps `app.tenant` as the
setting name and puts every audit table under `FORCE ROW LEVEL SECURITY`. Tasselli's PostgreSQL
tests run it, then write, seal, scan for orphans, requeue, retire and list the
chains under these roles:

```sql
CREATE ROLE audit_maintenance LOGIN;
GRANT USAGE ON SCHEMA audit TO audit_maintenance;
GRANT SELECT ON audit.audit_entries, audit.audit_seals TO audit_maintenance;
GRANT SELECT, INSERT ON audit.audit_pending TO audit_maintenance;

CREATE ROLE audit_status LOGIN;
GRANT USAGE ON SCHEMA audit TO audit_status;
GRANT SELECT ON audit.audit_entries, audit.audit_pending, audit.audit_seals,
    audit.audit_chain_heads, audit.audit_checkpoints TO audit_status;

-- True for the chain of the transaction's tenant; false while none is set.
CREATE FUNCTION audit.tenant_chain(chain text) RETURNS boolean
    LANGUAGE sql STABLE
    AS $$ SELECT coalesce(
        chain = 'Records:' || NULLIF(current_setting('app.tenant', true), ''),
        false) $$;
REVOKE ALL ON FUNCTION audit.tenant_chain(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit.tenant_chain(text) TO audit_app;

ALTER TABLE audit.audit_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_entries FORCE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_pending ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_pending FORCE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_seals ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_seals FORCE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_chain_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_chain_heads FORCE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_checkpoints FORCE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_retirements ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_retirements FORCE ROW LEVEL SECURITY;

-- The application: its tenant's chains only.
CREATE POLICY tenant_rows ON audit.audit_entries TO audit_app
    USING (audit.tenant_chain("ChainId")) WITH CHECK (audit.tenant_chain("ChainId"));
CREATE POLICY tenant_rows ON audit.audit_pending TO audit_app
    USING (audit.tenant_chain("ChainId")) WITH CHECK (audit.tenant_chain("ChainId"));
CREATE POLICY tenant_rows ON audit.audit_seals FOR SELECT TO audit_app
    USING (audit.tenant_chain("ChainId"));
CREATE POLICY tenant_rows ON audit.audit_chain_heads FOR SELECT TO audit_app
    USING (audit.tenant_chain("ChainId"));
CREATE POLICY tenant_rows ON audit.audit_checkpoints FOR SELECT TO audit_app
    USING (audit.tenant_chain("ChainId"));
CREATE POLICY tenant_rows ON audit.audit_retirements FOR SELECT TO audit_app
    USING (audit.tenant_chain("ChainId"));

-- Every chain for the principals that work across tenants; their grants
-- still limit what they may do.
CREATE POLICY every_chain ON audit.audit_entries
    TO audit_sealer, audit_retention, audit_maintenance, audit_status
    USING (true) WITH CHECK (true);
CREATE POLICY every_chain ON audit.audit_pending
    TO audit_sealer, audit_retention, audit_maintenance, audit_status
    USING (true) WITH CHECK (true);
CREATE POLICY every_chain ON audit.audit_seals
    TO audit_sealer, audit_retention, audit_maintenance, audit_status
    USING (true) WITH CHECK (true);
CREATE POLICY every_chain ON audit.audit_chain_heads
    TO audit_sealer, audit_retention, audit_maintenance, audit_status
    USING (true) WITH CHECK (true);
CREATE POLICY every_chain ON audit.audit_checkpoints
    TO audit_sealer, audit_retention, audit_maintenance, audit_status
    USING (true) WITH CHECK (true);
CREATE POLICY every_chain ON audit.audit_retirements
    TO audit_sealer, audit_retention, audit_maintenance USING (true) WITH CHECK (true);
```

If you ran the script of 0.39.2 or earlier, do not run it again: the policies exist.
Create the role `audit_status` with its grants, then add it to the policies. Without
them the list is empty and no error says so:

```sql
ALTER POLICY every_chain ON audit.audit_entries
    TO audit_sealer, audit_retention, audit_maintenance, audit_status;
ALTER POLICY every_chain ON audit.audit_pending
    TO audit_sealer, audit_retention, audit_maintenance, audit_status;
ALTER POLICY every_chain ON audit.audit_seals
    TO audit_sealer, audit_retention, audit_maintenance, audit_status;
ALTER POLICY every_chain ON audit.audit_chain_heads
    TO audit_sealer, audit_retention, audit_maintenance, audit_status;
ALTER POLICY every_chain ON audit.audit_checkpoints
    TO audit_sealer, audit_retention, audit_maintenance, audit_status;
```

The retention class variant. A company partition built with
`AuditPartitions.Company(index, companyKey)` is `s0.c-acme`, and its retention
class chains add the class after one more dot: `Records:s0.c-acme` and
`Records:s0.c-acme.r2`. A company key cannot contain a dot, so when the tenant
setting is always a whole company partition such as `s0.c-acme`, a chain that
starts with `Records:s0.c-acme.` can only be one of that company's classes.
Only then replace the function so the policies also admit those chains:

```sql
CREATE OR REPLACE FUNCTION audit.tenant_chain(chain text) RETURNS boolean
    LANGUAGE sql STABLE
    AS $$ SELECT coalesce(
        chain = 'Records:' || NULLIF(current_setting('app.tenant', true), '')
        OR starts_with(chain,
            'Records:' || NULLIF(current_setting('app.tenant', true), '') || '.'),
        false) $$;
```

Never use it with unprefixed tenant keys: with the setting `acme` it would
admit `Records:acme.eu`, another tenant's partition.

In each transaction that writes audit rows, before `SaveChanges`. The execution
strategy is there because a retrying strategy (`EnableRetryOnFailure`) refuses
a transaction the application opens outside it:

```csharp
IExecutionStrategy strategy = context.Database.CreateExecutionStrategy();
await strategy.ExecuteAsync(async () =>
{
    await using var transaction = await context.Database.BeginTransactionAsync(cancellationToken);
    await context.Database.ExecuteSqlAsync(
        $"SELECT set_config('app.tenant', {tenantKey}, true)", cancellationToken);
    await context.SaveChangesAsync(cancellationToken);
    await transaction.CommitAsync(cancellationToken);
});
```

A `DbTransactionInterceptor` that runs the same `set_config` when a
transaction starts does the same for every transaction of the context.

`FORCE` also puts the table owner under the policies. The migration owner runs
DDL, which policies do not affect; give it a policy of its own or `BYPASSRLS`
only if your migrations move audit rows. The access chain tables in the
`security` schema are left without policies here, so they stay readable across
tenants to every principal granted them, including the `Audit.Retired`
attestations that retention writes into each company's `Access:{company}`
chain.

SQL Server. **Not verified against a live SQL Server.** Create a security
policy with a `FILTER` predicate and a `BLOCK` predicate `AFTER INSERT` on
`audit_entries` and `audit_pending`, and a `FILTER` predicate on the other
audit tables. Each calls an inline table-valued function that compares
`ChainId` with the tenant read from `SESSION_CONTEXT`, and admits the sealer,
retention, maintenance and status roles inside the predicate itself, for example
with `IS_MEMBER('audit_sealer') = 1`, because SQL Server has no per-role policy.
Set the tenant with `sp_set_session_context` at the start of each transaction,
and never rely on a value that an earlier use of a pooled connection left
behind. Keep `READ_COMMITTED_SNAPSHOT ON`: the predicate adds reads to every
query, and without it the sealer waits for uncommitted product inserts as
described above. The status role:

```sql
CREATE ROLE audit_status;
ALTER ROLE audit_status ADD MEMBER [status_user];
GRANT SELECT ON OBJECT::audit.audit_entries TO audit_status;
GRANT SELECT ON OBJECT::audit.audit_pending TO audit_status;
GRANT SELECT ON OBJECT::audit.audit_seals TO audit_status;
GRANT SELECT ON OBJECT::audit.audit_chain_heads TO audit_status;
GRANT SELECT ON OBJECT::audit.audit_checkpoints TO audit_status;
```

## Errors and metrics

`AuditException` carries one of these codes. A save or append that fails writes
nothing:

| Code | Cause |
| --- | --- |
| `Audit.ActorMissing` | No actor: register an actor source or use `RunAs` |
| `Audit.ReasonRequired` | The record needs a reason and no scope supplied one |
| `Audit.DisconnectedUpdate` | A detached update with `DisconnectedUpdates.Refuse`, or a changed owned value whose owner the context does not track |
| `Audit.TransactionRequired` | A database-generated key without an explicit transaction |
| `Audit.PayloadTooLarge` | The serialized changes exceed 262,144 characters |
| `Audit.InvalidPartition` | A partition outside `[a-z0-9._-]{1,128}`, a context mismatch, a resolver answer outside the scope partition, or a partition that does not name the context's database |
| `Audit.PartitionChanged` | A modified record moved between partitions |
| `Audit.InvalidValue` | A malformed string, a NUL character or an invalid reason |

`Audit.ReasonRequired`, `Audit.PayloadTooLarge` and `Audit.InvalidValue` answer as
validation errors; the others are configuration problems and stay unexpected.

The meter `Tasselli.Auditing` publishes `tasselli.audit.entries`,
`tasselli.audit.seal_lag` (seconds, histogram),
`tasselli.audit.oldest_pending_age` (seconds, gauge),
`tasselli.audit.orphan_entries`, `tasselli.audit.pending_rejected`,
`tasselli.audit.content_mismatches`, `tasselli.audit.verification_failures`,
`tasselli.audit.observer_failures`, `tasselli.audit.capture_skipped` and
`tasselli.audit.capture_switches_ignored`. Retention adds
`tasselli.audit.retirements_refused` and `tasselli.audit.entries_retired`. The
tenant sealer adds `tasselli.audit.foreign_chains`,
`tasselli.audit.closed_chain_pending` and `tasselli.audit.chains_closed`,
tagged `tasselli.database` with the index.
Alert on a non-zero `retirements_refused`, `content_mismatches`, `orphan_entries`,
`verification_failures`, `foreign_chains` or `closed_chain_pending`, and on
`oldest_pending_age` when it is above a few minutes or absent.

`oldest_pending_age` is how long the oldest entry has waited for its seal, and 0
when none waits. Every pass of a sealer measures it, whether it seals or not, and
it goes on growing while a chain, or the whole pass, keeps failing. `seal_lag` is
recorded only when an entry is sealed, so it says how fast the sealer is and
stays silent when it stands still. The gauge is tagged `tasselli.audit.stream`
(`Records` or `Access`) and, for a tenant database, `tasselli.database` with the
index. It leaves out foreign and closed chains, which have their counters, and a
source of your own. A sealer that found nothing waiting and then makes no pass
for 5 minutes, or for three times `IdleInterval` when that is longer, reports no
value rather than an old 0, and so does a host whose sealer does not run. An entry
that waits in a tenant database that is retired is reported until the
host restarts.

Next: [the access context](/tasselli-dotnet/0.41.0/en/access-context) and
[strong authentication](/tasselli-dotnet/0.41.0/en/strong-authentication).
