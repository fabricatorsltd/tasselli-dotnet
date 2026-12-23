# RFC 0021: Recovery after a restore

- Status: Proposed
- Target version: Not scheduled
- Created: 2026-12-23
- Discussion: https://github.com/fabricatorsltd/tasselli-dotnet/discussions/53
- Tracking issue: None
- Supersedes: None
- Superseded by: None

## Summary

Tasselli does not make backups. The database server and the file storage already
do that, with tools their operators know. This RFC adds what those tools cannot
know: what must happen to Tasselli's own rows after a database goes back in time.

An opt-in recovery run ends the sessions that came back, holds mail that may
already have been sent, repeats erasures and revocations from a log the product
keeps elsewhere, and checks that protected values can still be read. A health
check reports a backup that is too old, and a read-only check compares the files
a product references with the files its storage holds. A host that registers
none of it sees no change.

## Motivation

A restore repairs the database and leaves the world as it is. The rows go back to
the restore point; the mail that was sent, the links people received and the
people who were erased do not. The application then starts, finds rows that look
like work to do, and does it again.

With the current source, a restored database has these effects:

| What comes back | Effect when the host starts |
| --- | --- |
| Sessions revoked after the restore point, in `interactive_sessions` and in the older refresh session store | They are valid again until they expire |
| A password, factor or recovery code replaced after the restore point | The old one works again, the new one does not |
| One-time links and login challenges used after the restore point | They look unused, and work again until they expire |
| `Pending` rows of the mail outbox and pending notification mail | Mail sent after the restore point is sent again |
| Pending webhook messages and deliveries | They are sent again with the same `webhook-id` |
| A webhook subscription deleted, disabled or moved to another URL after the restore point | Events go to the old endpoint again |
| An API key revoked after the restore point | It is active again |
| Security alerts waiting for delivery | They are sent again |
| People erased after the restore point | Their data is back |
| Data Protection keys kept in the same database | A key created later is gone, and values it protected outside the database cannot be read |
| Audit chains | The newest entries are gone, and later checkpoints kept elsewhere no longer match |

Today the guides ask the product to apply erasures again from its own log
(`docs/content/strong-authentication.md`) and to compare the decoy registry with
its export (`docs/content/intrusion-detection.md`). Nothing covers the rest, and
the product cannot do it well: several of these tables are internal to Tasselli.

Two more problems belong to the same moment:

- A backup that stopped working weeks ago is found on the day it is needed.
- Database and files are restored to different instants. Rows then point to files
  that are gone, and files stay that no row knows.

A copy of production in a test environment has the same problem in a worse form:
its first pass sends real mail to real people, and the pruner of provider grants
can revoke the grants of real users at their provider.

## Guide-level explanation

### Know that backups run

Your backup tool reports its result somewhere you choose. The host reads it
through a port, and needs no access to the backups:

```csharp
builder.Services.AddSingleton<IBackupStatusSource, BackupStatusFromMonitoring>();

builder.Services.AddHealthChecks().AddTasselliBackups(backups =>
{
    backups.Add("database", maximumAge: TimeSpan.FromHours(26));
    backups.Add("files", maximumAge: TimeSpan.FromHours(26),
        maximumRestoreTestAge: TimeSpan.FromDays(90));
});
```

The check answers Degraded when the last success is too old, when a failure is
newer than it, or when nobody tested a restore in time. It is not a readiness
check: an old backup is no reason to stop serving.

### Recover after a restore

```csharp
builder.Services.AddTasselliRecovery<AppDbContext>(options =>
{
    options.Environment = "production";
    options.Generation = builder.Configuration.GetValue<int>("Recovery:Generation");
});
builder.Services.AddScoped<IRecoveryHistory, SecurityLogHistory>();
```

`Generation` is a number you keep in the deployment configuration, outside the
database. It starts at 0. Register the recovery in every process that opens the
database, workers included. When you restore:

1. Stop every process.
2. Raise `Generation` by one, before you touch the database. From now on no process
   starts on this database until the recovery has run.
3. Restore the database and, when you need to, the files. Run your migrations if
   the backup is older than the current schema.
4. Look at what the recovery would do, then run it:

```csharp
if (args is ["recover", ..])
{
    await using AsyncServiceScope scope = app.Services.CreateAsyncScope();
    RecoveryReport report = await scope.ServiceProvider
        .GetRequiredService<IRecoveryRunner>()
        .RunAsync(new RecoveryRequest(restorePoint, stoppedAt, actorKey: "ops:restore")
        {
            Apply = args.Contains("--apply"),
        });
    Console.WriteLine(report.ToText());
    return report.Completed ? 0 : 1;
}
```

5. Start the processes.

`restorePoint` is the instant the data goes back to. `stoppedAt` is the instant
the old system stopped sending. Everyone signs in again. Mail that was waiting at
the restore point and could have been sent before `stoppedAt` is held, and the
report says how many items. An operator sends the ones that are needed with the
existing `RequeueUnknownAsync`, within 7 days by default.

### The history

`IRecoveryHistory` reads what the product wrote outside the database since the
restore point: people erased, people whose password or factor was replaced, API
keys revoked, webhook subscriptions withdrawn. Without it Tasselli cannot know any
of this. A host that has no such log says so with `options.WithoutHistory = true`,
and the recovery takes the careful side: it disables every webhook subscription
and lists in the report what an operator must check by hand. Erased people are then
back in the database and the host starts all the same. When the host registers an
`ISubjectEraser`, the report says this first.

### Open a copy safely

A test host has another `Environment`, so it refuses to start on a copy of
production. Run the same command there with `Purpose = RecoveryPurpose.Copy` and
`SourceEnvironment = "production"`. It
ends all outgoing work, whatever its date, disables every webhook subscription and
deletes the provider grants without calling the provider. It needs no production
keys. A copy still holds personal data, also of people erased after the backup: this
does not make it anonymous.

### Compare files and rows

```csharp
builder.Services.AddTasselliFileCheck<InvoiceFiles, InvoiceBucket>();
```

`InvoiceFiles` lists the file keys your rows reference, `InvoiceBucket` lists the
objects in your storage. The report counts missing and unused files and passes
each one to your code. Tasselli never deletes a file.

## Reference-level explanation

### Decisions

1. Tasselli starts no backup, holds no backup credential and restores nothing.
2. The recovery is a library call made by the host's own command. There is no HTTP
   route and it never starts by itself.
3. Without `Apply` a run writes nothing and takes no lease.
4. No process that registers the recovery starts on a database that is behind the
   configured generation or belongs to another environment.
5. When it is not known whether a mail was sent, it is held: people cannot unread
   it. Webhooks are sent again only to subscriptions the history does not name,
   because receivers can recognize a repeated `webhook-id`.
6. No handwritten SQL. One new table, only for hosts that register the recovery.

### Packages

| Package | Content |
| --- | --- |
| `Tasselli.Application` | `IRecoveryStep` and its models, so that every store package can bring its own step |
| `Tasselli.Recovery` (new) | The runner, the backup health check and the file check |
| `Tasselli.Recovery.EntityFrameworkCore` (new) | The state table and the start check |

Each step lives in the package that owns the rows, because the webhook and
detection records are internal. The registration of a feature also registers its
step. Nothing resolves it in a host without the recovery.

### Public surface

```csharp
public interface IRecoveryRunner
{
    Task<RecoveryReport> RunAsync(
        RecoveryRequest request,
        CancellationToken cancellationToken = default);

    Task AcknowledgeStepAsync(
        string stepName,
        string actorKey,
        CancellationToken cancellationToken = default);
}

public sealed record RecoveryRequest(
    DateTimeOffset RestorePoint,
    DateTimeOffset StoppedAt,
    string ActorKey)
{
    public bool Apply { get; init; }
    public RecoveryPurpose Purpose { get; init; } = RecoveryPurpose.Production;
    public string? SourceEnvironment { get; init; }
    public bool Restart { get; init; }
    public bool AcceptUnreadableKeys { get; init; }
    public bool AcceptIncompleteErasures { get; init; }
}

public enum RecoveryPurpose { Production = 0, Copy = 1 }

public sealed class RecoveryOptions
{
    public string Environment { get; set; } = "";    // required, 1 to 64 characters
    public int Generation { get; set; }              // 0 or more
    public bool WithoutHistory { get; set; }
    public TimeSpan MaxClockSkew { get; set; } = TimeSpan.FromMinutes(5);
}

public interface IRecoveryStep
{
    string Name { get; }
    RecoveryStage Stage { get; }
    Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken);
}

public enum RecoveryStage
{
    Keys = 0, Access = 1, Outgoing = 2, BeforeErasure = 3, Erasure = 4,
    Product = 5, Audit = 6,
}

public interface IRecoveryHistory
{
    IAsyncEnumerable<RecoveryEvent> ReadAsync(
        DateTimeOffset since, CancellationToken cancellationToken);
}

public abstract record RecoveryEvent;
public sealed record SubjectErased(SubjectErasureRequest Request) : RecoveryEvent;
public sealed record SubjectToSecure(AuthenticationSubject Subject) : RecoveryEvent;
public sealed record ApiKeyRevoked(string KeyId) : RecoveryEvent;
public sealed record WebhookWithdrawn(Guid SubscriptionId) : RecoveryEvent;
```

A request is refused when `StoppedAt` is before `RestorePoint`, when either is in
the future, or when `ActorKey` is empty. An event that names a subject, key or
subscription the database does not have is counted and is not a failure: it was
created after the restore point. The start fails when neither a history nor
`WithoutHistory` is registered. A product adds its own `IRecoveryStep` in
`BeforeErasure` or `Product`, for example to pause a job that would repeat a
reminder.

A report has, for each step, its name, its result (`Done`, `WouldChange`,
`Failed`, `NotApplicable`) and counts by name. It holds no address, subject or
key. Erasures that are not complete appear by `ErasureId`. `Completed` is true only
when `Apply` was set and no step failed.

### State and start check

The table `recovery_state` has one row. The host adds the mapping and its own
migration, as for every Tasselli table.

| Columns | Use |
| --- | --- |
| `Environment`, `Generation`, `Steps` | The last completed recovery, with the names of the steps that ran or were acknowledged |
| `RestorePoint`, `StoppedAt`, `Purpose` | The values of that recovery |
| `RunId`, `TargetGeneration`, `RequestHash`, `StagesDone` | The run in progress; empty when there is none |
| `LeaseToken`, `LeaseExpiresUtcTicks` | Who is running it |

At start, before any hosted service starts, the host reads the row:

- `Generation` below the configured one: the start stops, and the error names both.
  A higher one is accepted, so processes can be updated one at a time.
- Another `Environment`: the start stops.
- A run in progress: the start stops.
- A registered step that is not in `Steps`, when a recovery has run: the start
  stops. The command ran in a process that does not know this feature, for example
  an API without the webhook worker, or the step is new. See "Missing steps".
- No row and `Generation` 0: the row is created with the environment.
- No row and a higher `Generation`, no table, or a database that does not answer:
  the start stops.

**Missing steps.** The error names them and the two ways to go on:

- The step should have run. With every process stopped, the operator runs the
  command again from the process that has it. The generation is already reached, so
  only the missing steps run, with the restore point, stop instant and purpose kept
  in the row. Other values are refused.
- The step is new: a feature added later, a product step, or a package upgrade that
  brings one. The operator calls `AcknowledgeStepAsync`, which records the name and
  the actor without running it. The changelog of each release names its new steps.

Tasselli does not guess which case it is.

**A run.** The purpose must match where the data comes from:

| Row | `Production` | `Copy` |
| --- | --- | --- |
| Environment of this host, behind the generation | Runs | Refused |
| Environment of this host, generation reached | Only missing steps, otherwise refused | Refused |
| Another environment | Refused | Runs |
| No row | Runs when `SourceEnvironment` is this host's environment | Runs when `SourceEnvironment` is another one |

Without a row nobody knows where the data comes from, so a request without
`SourceEnvironment` is refused. When the row exists and `SourceEnvironment` is set,
the two must be equal. The command therefore cannot end every session of a healthy
system, stop the outgoing work of production, or open a copy as if it were
production because someone forgot the purpose.

A run claims the row with a lease and renews it. The steps of Tasselli that use the
same database context check the lease in the transaction of each page, so an operator
whose run lost it writes nothing more. The eraser, product steps and steps in
another context check it before each call: one call can still finish after the lease
is lost, which is harmless because every step can run twice.

Stages run in order and a failure stops the run. The next run starts at the first
stage not in `StagesDone`. It is refused when its restore point, stop instant or
purpose differ from those of the run in progress; the two `Accept` choices may
change. `Restart` begins again at the first stage with new values, for a mistyped
instant or a backup that was taken during a run.

The restored row carries the generation of the backup, which is lower than the
configured one. That is how a restore is noticed, and it works only after someone
raises the number.

### Stage 1: keys

The step reads a sample of protected rows from each registered store, up to 100
each, and tries to unprotect them. When a store has rows and none can be read, the
run stops before it changes anything: the usual cause is a key ring that was not
restored. When only some fail, the report counts them.

If the keys are really lost, `AcceptUnreadableKeys` continues. Accounts whose data
cannot be read then need a new enrollment, which is the product's work. `Copy`
skips this stage and the two of erasure, and no other step that `Copy` runs decrypts
a value, so nobody has to copy production keys to a test environment.

A sample does not prove that every value can be read. `AddTasselliKeyRing` stays
the check for the current key.

### Stage 2: access

In pages, by primary key:

- every live session is revoked in `interactive_sessions` and in the older refresh
  session store, and the session versions are raised as today's "revoke all" does.
  The version of an account is inside its encrypted payload: in `Copy`, and for an
  account that cannot be read, only the session rows are revoked;
- the sessions have no column for a reason, so the run id is only in the audit event;
- login continuations, provider login intents, challenges, one-time intents,
  action confirmations and remembered factors are deleted;
- action limits stay: they only refuse, and they expire;
- each `ApiKeyRevoked` is revoked again;
- for each `SubjectToSecure` the stored password is removed. This is a new store
  operation. In the same transaction it raises the credential version and clears the
  completed proofs, as a password change does.

**Why the password is removed.** The password that comes back is the one somebody
replaced, perhaps because it was stolen. The existing "password change required"
mark does not help: by default it changes nothing at login, and with
`RequireChangeAtLogin` a correct login with an old password that meets the policy
clears it. Even a mark that held would let whoever knows the old password choose
the next one. Without a stored password the person needs a reset link or another
factor. The product checks first that the address of the account is still the right
one, because it went back too. It also stops any import of old hashes:
`ImportAsync` with `IfAbsent` would fill the empty place with the old password.

Factors and recovery codes of a `SubjectToSecure` stay as they are in the database:
removing them could lock the person out. The report counts these accounts, and the
guide tells the product to review them.

The report always names what the database cannot show:

- factors and recovery codes replaced after the restore point work again;
- access rules, runtime blocks, notification preferences and unsubscribes are those
  of the restore point;
- a refresh token of an external provider may have been replaced, and its next use
  then fails;
- webhook receipts are gone, so a provider that repeats a delivery is accepted.
  The effects of the first one are gone too;
- a webhook signing secret rotated after the restore point is the old one again;
- the decoy registry must be compared with its export, as the guide says today.

### Stage 3: outgoing work

**Mail outbox.** A row changes to `UnknownOutcome` when it is `Pending`, `Leased`
or `Submitting` and its due time is not after `StoppedAt` plus `MaxClockSkew`. That
is the state Tasselli already uses for mail whose outcome it does not know, so
`RequeueUnknownAsync` and `AbandonUnknownAsync` work as they do today.

- `CompletedUtcTicks` is set, so that the payload is purged after
  `UnknownPayloadRetention`, 7 days by default. After that the mail cannot be sent.
- `NotifyPending` is false: `OnUnknownOutcomeAsync` is not called for held rows.
- `LastError` is `Recovery.Held`, so that they can be found.

A row due later cannot have been sent and stays `Pending`. If it was cancelled or
superseded after the restore point, that is lost and it will be sent: the report
counts these rows.

**Notifications.** A mail delivery due by the same instant ends as `Dropped` and
its waiting recipients as `Skipped`. A digest due by then ends as `Skipped`; a later
one stays. Unlike the outbox, a dropped notification mail cannot be sent again. The
notification itself stays in the inbox.

**Webhooks.** Each `WebhookWithdrawn` subscription is disabled before anything is
sent, and the worker ends its waiting deliveries as it does today for a disabled
one. With `WithoutHistory` every subscription is disabled: the operator confirms the
endpoints, enables them and calls `RecoverAsync`. For the others nothing changes. A
delivery is repeated with the same `webhook-id`, as after a crash, and one older
than `MaximumAge` expires. The report counts those that will.

**Security alerts.** They are sent again. Their receivers are the product's own
security team, and a repeated alert is better than a lost one.

**Copy.** Everything not finished ends, whatever its due time:

| Row | End state |
| --- | --- |
| Mail | `Cancelled`, payload removed |
| Notification mail, its recipients, digests | `Dropped`, `Skipped`, `Skipped` |
| Webhook message without a delivery | Closed without fan-out |
| Webhook delivery | `Failed`, with a new end reason `Recovered` |
| Security alert | Its failed state |
| Webhook subscription | `Disabled` |
| Provider grant and the key row of its store | Deleted, without a call to the provider |

Mail and events created after the restore point are lost with their rows. A
product that creates them again from its own data creates new ids, and Tasselli
cannot recognize them. Its deduplication markers after the restore point are gone
too.

### Stage 4 and 5: erasures

`BeforeErasure` belongs to the product. The rules of `ISubjectEraser` do not change:
the subject must first be unknown to the product's resolver, and a host with an
`ISubjectErasureGate` must have a committed claim. The restore rolled both back, so
a product with erasures registers a step that applies them again.

For each `SubjectErased` the next stage calls the existing `ISubjectEraser` with the
original `ErasureId`:

- Only `Completed` counts. `Refused` fails the stage: the claim is missing.
- `Incomplete` with a `RerunAfter` is normal at the first call, because some stores
  ask for a second one. The step waits that long plus `MaxClockSkew` and calls again
  with the same id, once for all subjects.
- What is still `Incomplete` fails the stage. When the cause is a provider that does
  not answer, the operator can continue with `AcceptIncompleteErasures`. The report
  lists the ids, and the product calls the eraser again later.

`since` is the restore point. The history itself returns also the erasures that were
asked for earlier and finished later. It must outlive the oldest backup in use: an
erasure whose log entry has expired cannot be repeated.

`Copy` skips both stages: the eraser decrypts some values, and a test host does not
have the keys. The report says that erased people may be in the copy.

### Stage 6 and 7: product and audit

`Product` runs what the product registered. The last stage then writes one audit
event, `Recovery.Completed`, with the run id, the restore point and the actor key.

The audit chains continue from the restored head. A checkpoint kept elsewhere for a
later entry is reported as `Truncated` by a verification that trusts it, and as
`CheckpointMismatch` once the chain has grown past it. That is correct: entries
were lost. The event explains why.

### Tenant databases

The first version supports one database. With an `ITenantDatabaseRouter` that lists
more than the account database, the start fails with an error that says so. A gate
that looked only at the account database would let the dispatchers send from every
tenant database that nobody recovered.

A host that keeps mail, detection or identity in separate databases restores all of
them to the same point. The runner cannot check this, and the guide says so.

A database for each tenant follows RFC 0017, whose check of the identity row at each
connection is the right place to compare a generation for each database.

### Backup status

```csharp
public interface IBackupStatusSource
{
    ValueTask<BackupStatus?> ReadAsync(
        string name, CancellationToken cancellationToken);
}

public sealed record BackupStatus(
    DateTimeOffset? LastSuccess,
    DateTimeOffset? LastFailure,
    DateTimeOffset? LastRestoreTest);
```

| Case | Result |
| --- | --- |
| Success within `maximumAge` and newer than any failure | Healthy |
| No status, no success, a success too old or in the future, or a newer failure | Degraded |
| `maximumRestoreTestAge` set, and no test or an older one | Degraded |
| The source throws or does not answer within 5 seconds | Degraded, with the error type only |

The tag is `backup`, not `ready`. The ages are also gauges,
`tasselli.backup.age` and `tasselli.backup.restore_test_age`, with the name as the
only tag.

### File check

```csharp
public interface IFileReferences
{
    IAsyncEnumerable<string> ListAsync(CancellationToken cancellationToken);
    ValueTask<IReadOnlySet<string>> ReferencedAsync(
        IReadOnlyList<string> keys, CancellationToken cancellationToken);
}

public interface IFileInventory
{
    IAsyncEnumerable<StoredFile> ListAsync(CancellationToken cancellationToken);
    ValueTask<bool> ExistsAsync(string key, CancellationToken cancellationToken);
}

public sealed record StoredFile(string Key, DateTimeOffset LastModified);
```

The check reads the references and asks the storage for each one, then reads the
storage and asks the product in batches of 500. It keeps one batch in memory and
needs no order from either side. `ExistsAsync` runs 8 at a time by default.

A stored file counts as unused only when it is older than `GracePeriod`, 24 hours
by default, because an upload can finish before its row is committed. A missing
file is checked a second time before it is reported, because the row can be
deleted during the check: both the storage and `ReferencedAsync` are asked again.
The check compares keys, not contents.

An unused file is not always waste. After a restore of the database alone, it can be
the only copy of something newer. A storage that was restored may also give its
objects a new `LastModified`, which hides them for the grace period.

The guide adds one rule for the product: keep a deleted file for longer than the
oldest restore point you may use. Without it, each restore leaves rows that point
to files deleted since. Versioning or a delayed deletion in the storage does this
without code.

### Existing code this touches

| Code | Change |
| --- | --- |
| `Tasselli.Authentication.EntityFrameworkCore` | Steps for `Keys` and `Access`, removal of a stored password, deletion of provider grants in `Copy` |
| `Tasselli.Infrastructure` (mail, notifications, older sessions, API keys) | Steps for `Access` and `Outgoing` |
| `Tasselli.Webhooks.EntityFrameworkCore` | Steps for `Keys` and `Outgoing` |
| `Tasselli.Detection.EntityFrameworkCore` | A step for `Outgoing` |
| Guides | A new page "Backups and recovery", links from production, erasure and audit |

No existing public member changes. No worker changes: the host does not start them.

### Test plan

- Each step on SQLite, PostgreSQL and SQL Server, applied twice with the same
  result, and stopped between two pages and run again.
- A real round trip: create sessions, links, mail and webhooks, copy the database,
  go on working, restore the copy, recover, start the workers. No session works,
  no mail due before `StoppedAt` is sent, and mail due later is.
- The start check: lower, equal and higher generation, another environment, a run in
  progress, a missing step, missing row, missing table, unreachable database.
- Two runs at the same time: one is refused. A run that lost its lease writes
  nothing more. A resume with another restore point is refused.
- Every cell of the table of purposes, with a forgotten `Purpose` on a test host and a
  database without a row.
- A missing step runs alone with the stored values; an acknowledged one does not run.
- A restart with corrected instants gives the result of a single run.
- A run without `Apply` sends no write command.
- A key ring without the needed key stops the run before any write, and `Copy`
  completes without it. `AcceptUnreadableKeys` completes with accounts nobody can read.
- An erasure that asks for a second call, one that is refused, and a provider that
  does not answer.
- An old password does not work for a `SubjectToSecure`, with every enforcement mode.
- `Copy` leaves no outgoing work of any kind and calls no external address. A test
  lists the registered workers, so a new one without a step fails it.
- The file check with files added and removed while it runs.

### Delivery plan

1. The backup health check. It depends on nothing else.
2. The recovery for one database, with every step above. It ships whole: a partial
   recovery that opens the gate is worse than none.
3. The file check.
4. Tenant databases, with RFC 0017.

## Security considerations

- **Who can run it.** Anyone who can run the host's command with its
  configuration. That person can already read and write the database. No route
  exists, so no web request can end every session.
- **The gate fails closed.** A database behind the generation, of another
  environment or that cannot be read stops the start. The cost is an outage when the
  number is raised by mistake; the error says how to go back.
- **The gate depends on a person.** Without a raised number a restored database
  looks normal. The procedure raises it before the restore, so an automatic restart
  in between does not start.
- **A process without the registration has no gate.** The guide says to register the
  recovery wherever the database is opened.
- **A copy made before the table existed** has no environment to compare. A test host
  with generation 0 would adopt it, so the guide sets the first generation of a test
  host to 1, and the run then asks for `SourceEnvironment`.
- **An acknowledged step** is a statement by the operator. A wrong one leaves the rows
  of that feature untreated, so it is recorded with its actor.
- **Someone who can write the database** can set the generation. The gate protects
  from mistakes, not from an attacker with those credentials.
- **A stolen session or password** is a common reason for a revocation just before
  an incident. Ending every session therefore has no option. Old passwords, API keys
  and webhook endpoints need the history.
- **The history is trusted.** Whoever can write it can remove passwords, revoke keys
  and erase people at the next recovery. Protect it like the erasure records.
- **Stateless tokens** issued before the stop stay valid until they expire. Start
  the host after the longest lifetime of the session assertions.
- **Ransom.** An application that can delete its own backups lets whoever controls
  it delete them. Tasselli asks for no such access, and the guide recommends an
  identity the application does not have.
- **The report and the logs** hold names and counts. Exceptions appear as types.
- **The history says who was erased.** The product protects it and lets it expire,
  but not before the oldest backup in use.
- **An unauthenticated caller** learns nothing. The health check names only the
  configured backups, and hosts should not publish the details of their checks.

## Drawbacks

- It is code that runs on the worst day, and rarely. The dry run, the copy mode and
  regular restore tests are there to make it run more often.
- Everyone signs in again, also after a restore of a few minutes.
- Every future store with outgoing work or credentials needs a step.
- A number that someone has to raise is a weak signal.

## Rationale and alternatives

- **A backup engine in Tasselli.** It would be worse than `pgBackRest`, SQL Server
  or a managed service, and it would give the application access to its backups.
- **Only a guide.** The product cannot write to internal tables, and a list of
  queries by hand is what fails under pressure.
- **Detect the restore automatically.** A counter kept in a second system could
  show that the database went back. It adds a dependency to every start and can
  stop healthy hosts when the second system loses data.
- **Start in a mode where workers wait.** Each worker would need to know the mode,
  and one that does not would send. Not starting is simpler and safer.
- **Send held mail again by default.** The outbox already chose not to resend when
  the outcome is unknown. A restore is the same case for many rows.
- **One option for each kind of data.** The first draft had them. Fewer choices are
  easier to get right on a bad day, and the history carries the details.
- **Keep sessions opened long before the restore point.** The database cannot say
  which of them were revoked later.

## Prior art

- [PostgreSQL continuous archiving](https://www.postgresql.org/docs/current/continuous-archiving.html)
  restores to an instant and starts a new timeline, so that the two histories are
  not confused. The generation has a similar purpose for the application.
- [Amazon S3 versioning](https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html)
  keeps deleted objects, which is the file half of the problem.
- [Standard Webhooks](https://www.standardwebhooks.com/) gives each message an id
  that a receiver uses to recognize a repetition.

## Unresolved questions

1. **Webhooks after a restore.** Recommended: send again to subscriptions the history
   does not name. A receiver that ignores the id would act twice.
2. **Hosts without a history.** Recommended: allow them, with every webhook
   subscription disabled and a list of manual checks. Refusing them would be safer
   and would keep small products from using the recovery at all.
3. **Audit chains.** Recommended: continue the restored chain and record the event.
   Starting a new chain would keep old checkpoints valid, but every export would
   have to follow two chains.
4. **Order with RFC 0017.** Recommended: ship the recovery for one database first.

## Future possibilities

- A `dotnet` tool that checks a restored copy without the host and writes a signed
  result for auditors.
- Writing security events to a log outside the database, so that revocations after
  the restore point can be repeated without product code.
- Replacing personal data in a copy for test environments.
