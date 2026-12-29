# RFC 0021: Recovery after a restore

- Status: Implemented
- Target version: 0.40.0
- Created: 2026-12-23
- Discussion: https://github.com/fabricatorsltd/tasselli-dotnet/discussions/53
- Tracking issue: [#69](https://github.com/fabricatorsltd/tasselli-dotnet/issues/69)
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

Today the guides describe this as work by hand. They ask the product to apply erasures
again from its own log (`docs/content/strong-authentication.md`), to compare the decoy
registry with its export (`docs/content/intrusion-detection.md`) and, with a database
for each tenant, to end sessions, replace passwords and remove waiting mail one step at
a time (`docs/content/tenant-databases.md`). A host with one database has no such
procedure, and no product can do it well: several of these tables are internal to
Tasselli.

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
    options.Generation = builder.Configuration.GetValue<int?>("Recovery:Generation");
});
builder.Services.AddScoped<IRecoveryHistory, SecurityLogHistory>();
```

`Generation` is a number you keep in the deployment configuration, outside the
database, in one value that every process reads. It starts at 0, and a process
without it does not start. Register the recovery in every process that opens the
database, workers included, with the same history. When you restore:

1. Stop every process.
2. Raise `Generation` by one, before you touch the database. From now on no process
   that reads the new number starts on this database until the recovery has run.
3. Restore the database and, when you need to, the files. Run your migrations if
   the backup is older than the current schema.
4. Look at what the recovery would do, then run it from the process that registers the
   most stores, with its password participants:

```csharp
// Before Build: a command that finds no usable key must not add one.
if (args is ["recover", ..])
{
    builder.Services.AddDataProtection().DisableAutomaticKeyGeneration();
}

// After Build, in place of Run: no worker starts.
if (args is ["recover", ..])
{
    await using AsyncServiceScope scope = app.Services.CreateAsyncScope();
    RecoveryReport report = await scope.ServiceProvider
        .GetRequiredService<IRecoveryRunner>()
        .RunAsync(new RecoveryRequest(restorePoint, ActorKey: "ops:restore")
        {
            StoppedAt = stoppedAt,
            Apply = args.Contains("--apply"),
        });
    Console.WriteLine(report.ToText());
    return report.Succeeded ? 0 : 1;
}
```

5. Start the processes.

`restorePoint` is the instant the data goes back to. `stoppedAt` is the instant the
old system stopped sending. Without it the run takes its own start, which can only
hold too much. Everyone signs in again. Mail that was waiting at the restore point and
could have been sent before `stoppedAt` is held, and the report says how many items.
An operator lists the outbox by the state `UnknownOutcome` and sends the ones that are
needed with the existing `RequeueUnknownAsync`, within 7 days by default. Links and
invitations made with one-time intents stop working, also those inside held or later
mail, and the product sends new ones.

### The history

`IRecoveryHistory` reads what the product wrote outside the database since the
restore point: people erased, people whose password or factors were replaced, API
keys revoked, webhook subscriptions withdrawn, mailboxes disconnected (RFC 0022).
Without it Tasselli cannot know any
of this. A host that has no such log says so with `options.WithoutHistory = true`,
and the recovery takes the careful side: it disables every webhook subscription
and lists in the report what an operator must check by hand. Erased people are then
back in the database and the host starts all the same. When the host registers an
`ISubjectEraser`, the report says this first.

### Open a copy safely

A test host has another `Environment`, so it refuses to start on a copy of
production. Run the same command there with `Purpose = RecoveryPurpose.Copy` and
`SourceEnvironment = "production"`. It ends all outgoing work, whatever its date,
disables every webhook subscription and deletes the provider grants and the consents of
mailboxes without calling the provider. It reads no history and needs no production keys. A copy still holds
personal data, also of people erased after the backup: this does not make it
anonymous. A restore test uses `Copy` too, because after a `Production` run the host
sends webhooks and revokes grants for real.

### Compare files and rows

```csharp
builder.Services.AddTasselliFileCheck<InvoiceFiles, InvoiceBucket>();
```

`InvoiceFiles` lists the file keys your rows reference, `InvoiceBucket` lists the
objects in your storage. `IFileCheck.RunAsync` passes each missing or unused file to
your code and returns the counts. Tasselli never deletes a file.

## Reference-level explanation

### Decisions

1. Tasselli starts no backup, holds no backup credential and restores nothing.
2. The recovery is a library call made by the host's own command. There is no HTTP
   route and it never starts by itself.
3. Without `Apply` a run writes nothing and takes no lease. The command turns off the
   automatic creation of Data Protection keys, which is the one write Tasselli does not
   control.
4. No process that registers the recovery starts on a database that is behind the
   configured generation or belongs to another environment.
5. When it is not known whether a mail was sent, it is held: people cannot unread
   it. Webhooks are sent again only to subscriptions the history does not name,
   because receivers can recognize a repeated `webhook-id`.
6. No handwritten SQL. One new table, only for hosts that register the recovery.

### Packages

| Package | Content |
| --- | --- |
| `Tasselli.Application` | `IRecoveryStep`, `IRecoveryHistory` and their models, so that every store package can bring its own step |
| `Tasselli.Recovery` (new) | The runner, the backup health check and the file check |
| `Tasselli.Recovery.EntityFrameworkCore` (new) | The state table, its checks and the audit step |

Each step lives in the package that owns the rows, because the webhook and
detection records are internal. Each store registration adds its own steps, because two
processes of one product often register different stores. Their names are published and
do not change. Nothing resolves them in a host without the recovery.

| Stage | Steps (`tasselli.` + name) | Package |
| --- | --- | --- |
| `Keys` | `accounts.keys`, `provider-grants.keys` | `Tasselli.Authentication.EntityFrameworkCore` |
| `Keys` | `mail.keys`, `mailbox-grants.keys`, `calendar-grants.keys`; mail can have its own protector | `Tasselli.Infrastructure` |
| `Keys` | `webhooks.keys` | `Tasselli.Webhooks.EntityFrameworkCore` |
| `Access` | `sessions`, `challenges`, `factors`, `passwords`, `login-continuations`, `oidc-login-intents`, `external-login-intents`, `one-time-intents`, `action-confirmations`, `remembered-factors` | `Tasselli.Authentication.EntityFrameworkCore` |
| `Access` | `refresh-sessions`, `api-keys` | `Tasselli.Infrastructure` |
| `Outgoing` | `mail`, `notifications`, `mailbox-grants`, `calendar-grants` | `Tasselli.Infrastructure` |
| `Outgoing` | `webhooks` | `Tasselli.Webhooks.EntityFrameworkCore` |
| `Outgoing` | `alerts`, `decoys` | `Tasselli.Detection.EntityFrameworkCore` |
| `Outgoing` | `provider-grants` | `Tasselli.Authentication.EntityFrameworkCore` |
| `Erasure` | `erasure` | `Tasselli.Recovery` |
| `Audit` | `audit` | `Tasselli.Recovery.EntityFrameworkCore` |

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
    string ActorKey)
{
    public DateTimeOffset? StoppedAt { get; init; }  // the start of the run by default
    public bool Apply { get; init; }
    public RecoveryPurpose Purpose { get; init; } = RecoveryPurpose.Production;
    public string? SourceEnvironment { get; init; }
    public bool Restart { get; init; }
    public bool AcceptNewerRows { get; init; }
    public bool AcceptUnreadableKeys { get; init; }
    public bool AcceptIncompleteErasures { get; init; }
}

public enum RecoveryPurpose { Production = 0, Copy = 1 }

public sealed class RecoveryOptions
{
    public string Environment { get; set; } = "";    // required, 1 to 64 characters
    public int? Generation { get; set; }             // required, 0 or more
    public bool WithoutHistory { get; set; }
    public TimeSpan MaxClockSkew { get; set; } = TimeSpan.FromMinutes(5);
}

public interface IRecoveryStep
{
    string Name { get; }
    RecoveryStage Stage { get; }

    // False when this process cannot use the store, such as a table it does not map.
    ValueTask<bool> AppliesAsync(CancellationToken cancellationToken) => new(true);

    Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken);

    // The newest creation instant in the rows of this step, or null.
    Task<DateTimeOffset?> NewestRowAsync(CancellationToken cancellationToken)
        => Task.FromResult<DateTimeOffset?>(null);
}

public enum RecoveryStage
{
    Keys = 0, Access = 1, Outgoing = 2, BeforeErasure = 3, Erasure = 4,
    Product = 5, Audit = 6,
}

public abstract class RecoveryContext
{
    public abstract Guid RunId { get; }
    public abstract RecoveryRequest Request { get; }    // with the resolved StoppedAt
    public abstract DateTimeOffset HoldUntil { get; }   // StoppedAt plus MaxClockSkew
    public abstract bool WithoutHistory { get; }
    public abstract IAsyncEnumerable<RecoveryEvent> HistoryAsync(
        CancellationToken cancellationToken);

    // Renews the lease, or throws when another run has it. Before each page or call.
    public abstract Task ContinueAsync(CancellationToken cancellationToken);
}

public enum RecoveryOutcome { Done = 0, WouldChange = 1, Failed = 2, NotApplicable = 3 }

public sealed record RecoveryStepResult(
    RecoveryOutcome Outcome,
    ImmutableDictionary<string, long> Counts);

public sealed record RecoveryStepReport(string Name, RecoveryStepResult Result);

public sealed record RecoveryReport(
    Guid RunId,
    RecoveryPurpose Purpose,
    bool Applied,                       // false for a dry run
    bool Succeeded,                     // no step failed, dry run included
    DateTimeOffset? NewestRow,
    ImmutableArray<RecoveryStepReport> Steps,
    ImmutableArray<Guid> IncompleteErasures)
{
    public string ToText();
}

public interface IRecoveryHistory
{
    IAsyncEnumerable<RecoveryEvent> ReadAsync(
        DateTimeOffset since, CancellationToken cancellationToken);
}

public abstract record RecoveryEvent;
public sealed record SubjectErased(SubjectErasureRequest Request) : RecoveryEvent;
public sealed record SubjectToSecure(
    AuthenticationSubject Subject,
    bool Password,                      // it was replaced
    FactorResetScope Factors) : RecoveryEvent;
public sealed record ApiKeyRevoked(string KeyId) : RecoveryEvent;
public sealed record WebhookWithdrawn(Guid SubscriptionId) : RecoveryEvent;
public sealed record MailboxDisconnected(string ConnectionId) : RecoveryEvent;  // RFC 0022
```

A request is refused when `StoppedAt` is before `RestorePoint`, when either is in
the future, or when `ActorKey` is not 1 to 128 ASCII letters, digits, `.`, `_`, `:`
or `-`. An event that names a subject, key, subscription or mailbox the database does
not have is counted and is not a failure: it was created after the restore point. A step reads `Request.Apply`: without it, it counts
and answers `WouldChange`. A product registers its own `IRecoveryStep` in
`BeforeErasure` or `Product`, for example to pause a job that would repeat a reminder.

The history is read from the restore point less `MaxClockSkew`, because the clock of
the log can be behind, and a repeated event does no harm. `ReadAsync` throws when its
log does not reach back that far.

A report has, for each step, its name, its outcome and counts by name. It holds no
address, subject or key. Erasures that are not complete appear by `ErasureId`. A step
that does not apply appears as `NotApplicable`. The recovery is complete when both
`Applied` and `Succeeded` are true. The text of a dry run says that nothing was
written, and never that it succeeded.

### State and start check

The table `recovery_state` has one row. The host maps it with
`modelBuilder.ApplyTasselliRecovery(schema)` and generates its own migration.

| Columns | Use |
| --- | --- |
| `Environment`, `Generation` | Those of the last completed recovery, written when it completes |
| `RestorePoint`, `StoppedAt`, `Purpose` | The values of the last recovery, written when it starts |
| `Steps` | Each step of it as done, skipped by `Copy` or acknowledged, with the tables it worked on, and the run that did it when that run had no history |
| `RunId`, `LeaseToken`, `LeaseExpiresUtcTicks` | The run in progress; empty when there is none |

The check is an `IHostedLifecycleService` and does its work in `StartingAsync`, as
the check of the tenant database router does today. The host calls every
`StartingAsync` before the first `StartAsync`, so the order of registration does not
matter: no worker runs and no request arrives before it, because the web server is a
hosted service too. It does not cover what a host does before `Run`, in the
constructor of a hosted service, or in a `StartingAsync` of its own that is registered
earlier.

The login of each process needs to read the table, and the first process that starts
needs to insert the row. The start stops when:

- `Generation` is below the configured one. The error names both. A higher one is
  accepted with a warning in the log, so processes can be updated one at a time;
- `Environment` is another one;
- a run is in progress;
- a recovery has run, which means that `RestorePoint` has a value, and a step that
  applies here is not in `Steps`, or not with every table it works on here;
- a mail dispatcher is registered whose table no `mail` step of this process works on.
  A process has one step for each store, on the first context that registers it, so a
  second outbox would send mail that the recovery never held;
- there is no row and the configured `Generation` is above 0. With 0 the row is created.
  When two processes try at once, the second one finds the primary key taken and
  reads the row;
- there is no table, or the database does not answer;
- the host has several databases (see "Tenant databases");
- neither a history nor `WithoutHistory` is registered. Every process needs one,
  because a missing step can run from any of them.

The command never starts the host, so `RunAsync` makes the last three checks itself
before any write. In `Production` it also reads the history once, and refuses when that
throws, or when a person was erased, no `ISubjectEraser` is registered and `erasure` is
not yet in `Steps`.

**Which steps a process asks for.** Only those that apply. A process cannot use a
table that its context does not map, and one that maps it asks for the step. `erasure`
applies where an `ISubjectEraser` is registered, and `audit` where an `IAuditTrail` is
and the context maps its table. A new recovery empties `Steps`, so a step of an
earlier one never opens the gate.

`erasure` also records `erasure/<name>` for each registered erasure store and
`erasure/participant:<name>` for each `ISubjectErasureParticipant`. A process with an
eraser asks for those names too, or it would start with rows that the command could not
reach. When one is missing, `erasure` runs again there.

A step that works on tables also records `<step>/<schema.table>` for each of them, from
the model of its context. Two processes can register one store with two contexts that
map other tables: the second one then asks for the step with its own table, and the
step runs there. Two databases with the same table names look the same, and a host
with several databases is refused only when a router says so. When a migration renames
such a table or moves it to another schema after a recovery, the next start asks for
the step under the new name, and the operator acknowledges it.

**Missing steps.** The error names them and the two ways to go on:

- The step should have run. With every process stopped, the operator runs the
  command again from the process that has it. The generation is already reached, so
  only the missing steps run, after the keys are read again, with the restore point,
  stop instant and purpose of the row, and their names are added. Other values are
  refused.
- The step is new: a feature added later, a product step, or a package upgrade that
  brings one. The operator calls `AcknowledgeStepAsync` with the name in the error,
  which records it, with its tables, and the actor without running it. The call is refused while a run is
  in progress, when no recovery has run, for a name that is not missing in this
  process, and on a database that is behind the generation or of another environment.
  The changelog of each release names its new steps.

**A run.** The purpose must match where the data comes from:

| Row | `Production` | `Copy` |
| --- | --- | --- |
| Environment of this host, behind the generation | Runs | Refused |
| Environment of this host, generation reached, steps missing | Runs them if it is the stored purpose | Runs them if it is the stored purpose |
| Environment of this host, generation reached, nothing missing | Refused | Refused |
| Another environment | Refused | Runs |
| No row | Runs when `SourceEnvironment` is this host's environment | Runs when `SourceEnvironment` is another one |

Without a row nobody knows where the data comes from, so a request without
`SourceEnvironment` is refused. When the row exists and `SourceEnvironment` is set,
the two must be equal. A run without a row creates it with `SourceEnvironment` and
generation 0, so a run that crashed is resumed under the same rules.

**Newer rows.** A database restored to `RestorePoint` holds nothing newer. The runner
asks the steps for their newest row, and refuses when one is later than `RestorePoint`
plus `MaxClockSkew`. `sessions`, `factors` with the sign-in events, `refresh-sessions`
and `audit` answer, and the report says when none did. This stops most runs against a
system that was never restored, such as a test host that points at production, but not
where nobody signed in since. A resume, a `Restart` with the same restore point and a
run of missing steps skip the check, because the run itself writes audit rows. A
`Restart` with another restore point makes it: the run in progress can have come with
the backup, and then nothing has checked this database. When its own rows are the
newer ones, `AcceptNewerRows` goes on.

No index answers these queries, the one that orders the accounts for `accounts.keys`
and the ones that look for sessions still open. They get 10 minutes instead of the 30
seconds of the provider; a host that has set a longer time, or none, keeps it.

The normal answer to this error is to restore again. A later restore point would pass
and lose every event before it, so the error says never to move it. When the rows have
a known cause, such as a migration that writes audited rows, `AcceptNewerRows` goes on
with the true restore point.

**Lease and pages.** A run claims the row with one conditional update on the primary
key, whose affected count decides, as the outbox does. Each step calls `ContinueAsync`
before each page, each erasure and each call to product code, and while it waits. That
renews the lease for 10 minutes. `Steps` and the completion are written only while the
row holds the same `LeaseToken`. The steps live in packages that do not know the state
table, so the lease is not part of the transaction of a page. A page ends long before
the lease does, unless its process was suspended: the operator ends the old command
before another one starts.

A page selects up to 500 primary keys of rows that still have to change, and changes
those keys only, as the webhook maintenance does: on SQL Server an update with a wider
filter can deadlock. Changed rows leave the selection, so a stopped step goes on where
it was. The steps of the sessions, whose ended rows stay in the table, read each page
after the last key of the one before, and at the end once more from the start. Transactions run in the execution strategy of the context. SQLite allows one
writer, so the lease is renewed between pages and not during one.

**Resume and restart.** Steps run in the order of their stages and a failure stops the
run. The next run goes on with the steps that are not in `Steps`, after it has read the
keys again, because another process can have another key ring. It is refused when its
restore point, stop instant or purpose differ from the row; a stop instant that is left
out means the stored one, and the `Accept` choices may change. `MaxClockSkew` is not
stored and has to stay the same between two attempts.

An attempt can have no history and the next one can have it, once the log is repaired.
The steps that this run did without the history are then not done, for the run and for
the start check, and run again; every step can. The other direction keeps what was
done. The webhook subscriptions that the first attempt disabled stay disabled, and the
report of the attempt that begins the repetition says so. A completed recovery repeats nothing, and `Copy`, which reads no
history, is not affected. The report lists what has to be checked by hand while any
step of the recovery was done without a history, also in later attempts and in runs of
missing steps.

`Restart` begins again
with new values, and needs a run in progress. It is refused when that run only adds the
missing steps of a completed recovery, because hosts have worked on the database since.
It can hold more, with a later stop instant. It does not release what an earlier
attempt held or dropped: for that, and after a completed run, restore again.

**Rows of tenants.** The tables of Tasselli are not tenant owned, so the steps see the
rows of every tenant without a tenant, as the workers do. `recovery_state` joins the
list of tables that a host with `AddTasselliTenantRows` does not have to declare. A
step of the product over its own tenant owned rows uses
`ITenantRows.RunAcrossTenantsAsync` to write, and
`IgnoreQueryFilters([TenantRows.FilterName])` on each query.

### Stage 1: keys

Each step reads the newest protected rows of its store, up to 100, and tries to
unprotect them: a key ring that is too old fails on those first. It writes nothing,
also where the store itself would wrap a key again. When a store has rows and none can
be read, the run stops before any store changes: the usual cause is a key ring that
was not restored. The row of `recovery_state` is written by then, so the next run is a
resume. When only some fail, the report counts them. `mailbox-grants.keys` also needs
the key of the account hashes: when that one cannot be read, no row counts as readable,
because nobody could connect a mailbox.

If the keys are really lost, `AcceptUnreadableKeys` continues. Accounts whose data
cannot be read then need a new enrollment, which is the product's work. `Copy`
skips this stage and the two of erasure, and no other step that `Copy` runs decrypts
a value, so nobody has to copy production keys to a test environment.

### Stage 2: access

In pages, by primary key:

- every live session is revoked in `interactive_sessions`. The session version of the
  account stays as it is, because every use of a session checks its row. Only a
  completed proof depends on the version alone, and it lives 5 minutes at most. The run
  waits until the restore point plus `MaxClockSkew` plus 5 minutes before it completes,
  and a dry run does not;
- the older refresh sessions are revoked and the counter of their users is raised in the
  same transaction, as today's "revoke all" does, because its access tokens carry that
  number;
- login continuations, provider login intents, challenges, one-time intents,
  action confirmations and remembered factors are deleted. A pending approval by QR code
  is a challenge. One-time intents can live 30 days and also carry the links of the
  product, such as invitations: the database cannot say which were used, so the report
  counts them;
- action limits stay: they only refuse, and they expire;
- each `ApiKeyRevoked` is revoked again;
- each `SubjectToSecure` gets a random password when the password was replaced, and a
  reset of the factors that were replaced.

**A random password.** The password that comes back is the one somebody replaced,
perhaps because it was stolen. The step writes a random one through the existing store
operation, as the guide for tenant databases does by hand. An import with `IfAbsent`
then finds the place taken, and each `IPasswordWriteParticipant` of the command's
process runs, so what a product ties to the password changes too. The account still
counts as one with a password, but the person needs a reset link or another factor.
The product checks first that the address of the account is still the right one,
because it went back too.

- The store operation creates an account that does not exist, so the step looks first
  and counts the event instead.
- An account without a stored password gets none. The report counts it, because an
  import can still fill the place.
- When the account or the old hash cannot be read, the step deletes the password.
- A participant that refuses fails the step, and the report names its type.

**Factors.** A stolen passkey signs in without a password. The event says which factors
or recovery codes were replaced, and the existing factor reset removes those. The reset
is idempotent by an event id, so each event gets its own, made from the run, the subject
and the factors: a second event with other factors is not lost. An event that names no
factor makes no call. In an account that cannot be read the factors do not work anyway.

The report always names what the database cannot show:

- without a history: passwords and factors replaced, and API keys revoked, after the
  restore point, and where mailboxes are connected by consent, those disconnected or
  changed to small messages;
- recovery codes used after the restore point work again;
- an API consumer disabled since is enabled, and its scopes are the old ones;
- access rules, runtime blocks, notification preferences, unsubscribes and opt-outs
  from usage are those of the restore point;
- a refresh token of an external provider may have been replaced, and its next use
  then fails. A grant received since is still valid at the provider and unknown here;
- a Data Protection key revoked since is valid again;
- webhook receipts are gone, so a provider that repeats a delivery is accepted.
  The effects of the first one are gone too;
- a webhook signing secret rotated after the restore point is the old one again;
- the decoy registry must be compared with its export, as the guide says today;
- external login providers and mailbox connections that the host manages at run time
  are rows of the product, and go back with them;
- where mailboxes are connected by consent, a consent given since is lost here and still
  valid at the provider.

### Stage 3: outgoing work

**Mail outbox.** A row changes to `UnknownOutcome` when it is `Pending`, `Leased`
or `Submitting` and its due time is not after `StoppedAt` plus `MaxClockSkew`. That
is the state Tasselli already uses for mail whose outcome it does not know, so
`RequeueUnknownAsync` and `AbandonUnknownAsync` work as they do today.

- `CompletedUtcTicks` is set, so that the payload is purged after
  `UnknownPayloadRetention`, 7 days by default. After that the mail cannot be sent.
- `NotifyPending` is false: `OnUnknownOutcomeAsync` is not called for held rows.
- `UnknownAttempts` goes up by one, as for every attempt with an unknown outcome. So
  mail that is sent again and then fails for good ends as `UnknownOutcome` and not as
  `Failed`, and an erasure keeps its row without the person instead of deleting it.
- `LastError` is `Recovery.Held`. `IMailOutbox` finds these rows by their state, not by
  this text.

A row due later cannot have been sent and stays `Pending`. If it was cancelled or
superseded after the restore point, that is lost and it will be sent: the report
counts these rows.

**Notifications.** A mail delivery due by the same instant ends as `Dropped` and
its waiting recipients as `Skipped`. A digest due by then ends as `Skipped`; a later
one stays. The rows end with the same fields as when the dispatcher ends them. Unlike
the outbox, a dropped notification mail cannot be sent again. The notification itself
stays in the inbox. Realtime notices stay: they carry no content and expire.

**Webhooks.** Each `WebhookWithdrawn` subscription is disabled before anything is
sent, and the worker ends its waiting deliveries as it does today for a disabled
one. Test messages and challenges are the exception, because the worker sends them
whatever the state of the subscription: the step ends those itself. For the other
subscriptions nothing changes. A delivery is repeated with the same `webhook-id`, as
after a crash, and one older than `MaximumAge` expires. The report counts those that
will.

With `WithoutHistory` every subscription is disabled. The operator confirms the
endpoints, enables them and calls `RecoverAsync`, which works on an enabled
subscription, takes up to 10,000 messages a call and reaches back as far as
`Retention`. With `VerifyEndpoints`, a subscription that never proved its endpoint has
to do so first.

**Security alerts.** They are sent again. Their receivers are the product's own
security team, and a repeated alert is better than a lost one. The report counts
them.

**Provider grants.** They stay, because a deleted one would remain valid at the
provider with no owner. A grant bound to an account after the restore point is unbound
again. The pruner compares the instant it was received with `UnboundLifetime`, so it
usually revokes the grant at its first pass, and that person has to consent again. The
report counts the unbound grants and those that already wait for their revocation.

**Mailboxes connected by consent (RFC 0022).** Each consent that a `MailboxDisconnected`
names ends as at a disconnect: its row is deleted and one in `mailbox_revocations` stays
with the token, which the host revokes after it starts. One that cannot be read is
deleted without a revocation. All the others stay, and with `WithoutHistory` nothing is
written. The report counts those that stay for each provider, those ended by the
history, those already ended, those that cannot be read, the rows that wait for a
revocation and the names that the database does not know.

**Decoys.** A backup can be older than the decoys. When the registry has no rows, the
step writes the empty ones that the next start would write, because the erasures read
them.

**Audit verifications.** No step touches them. One that was waiting starts again, reads
only the restored chain and expires.

**Copy.** Everything not finished ends, whatever its due time:

| Row | End state |
| --- | --- |
| Mail | `Cancelled`, payload removed |
| Finished mail | Same state, payload removed, `NotifyPending` false: no requeue, no call to the observer |
| Notification mail, its recipients, digests | `Dropped`, `Skipped`, `Skipped` |
| Webhook message without a delivery | Closed without fan-out |
| Webhook delivery, test messages included | `Failed`, with the end reason `Disabled` |
| Security alert | Its failed state |
| Webhook subscription | `Disabled` |
| Provider grant, then the key row of its store | Deleted, without a call to the provider |
| Mailbox consent and waiting revocation, then the key row of their store | Deleted, without a call to the provider and without reading a token |
| Decoy registry | Deleted: a host with another decoy key does not start on it. The next start creates an empty one |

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
original `ErasureId`. Without `Apply` it only counts the events.

- Only `Completed` counts. `Refused` fails the stage: the claim is missing.
- `Incomplete` with a `RerunAfter` is normal at the first call, because some stores
  ask for a second one. The step waits that long plus `MaxClockSkew` and calls again
  with the same id, once for all subjects. It waits for one hour at most: a provider
  can ask for a day, and that erasure stays `Incomplete` without a wait.
- What is still `Incomplete` fails the stage. With `AcceptIncompleteErasures` the run
  goes on when the only unfinished stores are the one of the provider grants and
  `mailbox_revocations`, because a provider does not answer. `mailbox_grants` is not
  accepted: it is unfinished only while a consent of the person is still there. The
  report lists the ids, and the product calls the eraser again later. Any other cause
  can leave the person in the database, and fails.

The eraser asks the decoy registry about each subject, and a hosted service loads it.
The command starts none, so the step first calls the existing
`IDecoyCatalog.RefreshAsync`. A registry that cannot be read leaves the erasure
`Incomplete`.

The history also returns the erasures that were asked for before the restore point and
finished after it. It must outlive the oldest backup in use: an erasure whose log entry
has expired cannot be repeated.

`Copy` skips both stages and records their steps as skipped: the eraser decrypts some
values, and a test host does not have the keys. The report says that erased people may
be in the copy.

### Stage 6 and 7: product and audit

`Product` runs what the product registered. The last stage then writes one audit
event, `recovery.completed`, with the run id, the restore point and the actor key.

The audit chains continue from the restored head. A checkpoint kept elsewhere for a
later entry is reported as `Truncated` by a verification that trusts it, and as
`CheckpointMismatch` once the chain has grown past it. That is correct: entries
were lost. The event explains why.

### Tenant databases

The first version supports one database. The start and the run fail when the
registered `ITenantDatabaseRouter` is not the one of
`AddTasselliSingleTenantDatabase`. The kind of router decides, without reading a list:
a catalog without tenants lists only the account database, and its first tenant can
come later. These hosts follow "Restore a tenant database" and "Restore the account
database" in `docs/content/tenant-databases.md`. A host that gives
`AddTasselliDetectionDatabases` an identity database for each tenant is not supported
either. It can do so without a router, so the check does not see it and the guide says
so.

A host that keeps mail, detection or identity in separate databases restores all of
them to the same point. The runner cannot check this, and the guide says so.

The identity row of RFC 0017 does not replace `recovery_state`: it says whose a database
is, and a restored copy carries the same row.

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

public interface IFileCheck
{
    Task<FileCheckReport> RunAsync(
        Func<FileFinding, CancellationToken, ValueTask> onFound,
        CancellationToken cancellationToken = default);
}

public enum FileFindingKind { Missing = 0, Unused = 1 }
public sealed record FileFinding(FileFindingKind Kind, string Key);
public sealed record FileCheckReport(
    long Referenced, long Stored, long Missing, long Unused);

public sealed class FileCheckOptions
{
    public TimeSpan GracePeriod { get; set; } = TimeSpan.FromHours(24);
    public int Parallelism { get; set; } = 8;
}
```

The check reads the references and asks the storage for each one, then reads the
storage and asks the product in batches of 500. It keeps one batch in memory and
needs no order from either side. `ExistsAsync` runs up to `Parallelism` at a time.

A stored file counts as unused only when it is older than `GracePeriod`, because an
upload can finish before its row is committed. A missing file is checked a second time
before it is reported, because the row can be deleted during the check: both the
storage and `ReferencedAsync` are asked again. The check compares keys, not contents.

An unused file is not always waste. After a restore of the database alone, it can be
the only copy of something newer.

The guide adds one rule for the product: keep a deleted file for longer than the
oldest restore point you may use. Without it, each restore leaves rows that point
to files deleted since. Versioning or a delayed deletion in the storage does this
without code.

### Existing code this touches

| Code | Change |
| --- | --- |
| `Tasselli.Authentication.EntityFrameworkCore` | Steps for `Keys`, `Access` and `Outgoing`, deletion of a password that cannot be read |
| `Tasselli.Infrastructure` (mail, notifications, older sessions, API keys) | Steps for `Keys`, `Access` and `Outgoing` |
| `Tasselli.Webhooks.EntityFrameworkCore` | Steps for `Keys` and `Outgoing` |
| `Tasselli.Detection.EntityFrameworkCore` | Steps for `Outgoing` |
| `Tasselli.Application` | The contracts, and `Tasselli.Recovery` may read the names of the erasure stores |
| `Tasselli.Tenancy.EntityFrameworkCore` | `Tasselli.Recovery.EntityFrameworkCore` may see which router is the one of a single database |
| `Tasselli.Tenancy.Rows.EntityFrameworkCore` | `Tasselli.Recovery.EntityFrameworkCore` joins the list of Tasselli's own tables |
| Guides | A new page "Backups and recovery", links from production, erasure and audit |

No existing public member changes. No worker changes: the host does not start them.

### Test plan

- Each step on SQLite, PostgreSQL and SQL Server, applied twice with the same
  result, and stopped between two pages and run again.
- A real round trip: create sessions, links, mail and webhooks, copy the database,
  go on working, restore the copy, recover, start the workers. No session works,
  no mail due before `StoppedAt` is sent, and mail due later is.
- `RunAsync` without a history, with one that is too short, with an erased person and no
  eraser, with several databases or without the table writes nothing. So does a first
  run on a database with a newer row, and `AcceptNewerRows` runs it.
- A history that is there again after an attempt without it: the steps run again, also
  after an erasure that stopped while it waited, and not after a completed recovery.
- The start check: lower, equal and higher generation, another environment, a run in
  progress, a missing step, a step on another table, a mail dispatcher without a step, missing row, missing table, unreachable database.
- Two runs at the same time: one is refused. A run that lost its lease stops at its
  next `ContinueAsync`: at most the page or call in progress finishes. A resume with
  another restore point is refused.
- Every cell of the table of purposes, with a forgotten `Purpose` on a test host and a
  database without a row.
- A missing step runs alone with the stored values, after a `Copy` too; an
  acknowledged one does not run. Two processes with different stores or erasure
  participants: the second one does not start, and after its own run both do. A store
  without its table stops nobody. A step of an earlier recovery does not count.
- A run without `StoppedAt` that crashed is resumed. A restart with a later stop instant
  holds what the first attempt left.
- A run without `Apply` sends no write command, also with a key ring without a usable
  key.
- The check stops the host before the `StartAsync` of a service that is registered
  first, and with `ServicesStartConcurrently`.
- A host with `AddTasselliTenantRows` starts, and the steps change the rows of two
  tenants. A host with `AddTasselliTenantDatabases` and no tenant is refused.
- A key ring without the needed key stops the run before any store changes, and `Copy`
  completes without it. `AcceptUnreadableKeys` completes with accounts nobody can read.
- An erasure that asks for a second call, one that is refused, a provider that does not
  answer or asks for a day, and a host with decoys whose services never started, with a
  registry that is full, empty or unreadable.
- A waiting test message to a withdrawn endpoint is not sent.
- An old password or a replaced passkey does not work for a `SubjectToSecure`, also
  after an import with `IfAbsent`, and two events reset both their factors. A
  completed proof of the restore point does not work either.
- `Copy` leaves no outgoing work of any kind and calls no external address, and the host
  starts afterwards with other keys. A test lists the registered workers, each with its
  step or the reason it needs none, so a new one fails it.
- The file check with files added and removed while it runs.

### Delivery plan

1. The backup health check. It depends on nothing else.
2. The recovery for one database, with every step above. It ships whole: a partial
   recovery that opens the gate is worse than none.
3. The file check.
4. A database for each tenant, in an RFC of its own.

## Implementation notes

The implementation follows the RFC. These are the places where it differs or adds to
it; the sections above are updated to match.

- **The runner.** `WithoutHistory = true` wins over a registered history, for a host
  whose log was lost. `MaxClockSkew` is between zero and one day. The environment is
  compared with its case. A dry run is refused too while another run holds a live
  lease. A resumed run does not list the steps that an earlier attempt completed.
- **The log of the runner.** For a failed step and a failed read of the history it has
  the types of the exceptions, the inner ones included, and their stack traces. It
  never has a message, which can hold data. The exception for a failed read of the
  history has no inner exception, because a command prints that with its message.
- **What a mark holds.** The id of the run that did the step without a history, and not
  only that there was none: a completed recovery and a run of missing steps then need
  no other sign that its marks are settled.
- **The wait for proofs** comes before the audit step and again before the completion,
  so that the event is not written early.
- **Restart at generation 0** is allowed also for missing steps: there the row cannot
  tell them from a first recovery.
- **Which rows are the newest.** An account has no date, so `accounts.keys` orders
  the accounts by their newest row in `authentication_audit`, those without one last. A
  provider grant counts as readable only when the key row of its authority can be read
  too.
- **An outage is not an unreadable key.** Data Protection reports a key store that does
  not answer as a decryption error. The steps look at the cause, and an outage stops
  the run and deletes no password.
- **`webhooks.keys`** fails when no signing secret can be read or no message can be
  read, because the two have different protectors.
- **Passwords.** The random password is written as a set password that revokes
  everything, so the security version of that one account goes up. A participant that
  refuses is counted as `refused by` and its type. An attempt that died after its
  writes and before its mark replaces the passwords once more and runs the
  participants again. All other steps find their work done.
- **Counters of refresh sessions** go up once for each page that has sessions of the
  user.
- **One-time intents** are counted twice: all the deleted ones, and as `unused` those
  that still looked valid.
- **Webhooks.** A disabled subscription gets the reason `Person`, a new version and the
  actor of the request as the one who changed it last. It has no audit entry of its
  own and calls no observer.
- **Rows ended in a copy** have no failure code. The `repeated` alerts of
  `Production` include those that are too old and will expire.
- **Decoys.** A registry with 1 to 63 rows is left as it is, and the host does not
  start on it.
- **Erasures.** The wait is computed store by store, so a provider that asks for a day
  does not hide a store that asks for two minutes, and the limit of one hour includes
  `MaxClockSkew`. When the step fails anyway it does not wait. All events run, also two
  with one `ErasureId`, each in its own service scope. A provider grant whose account
  key cannot be read is not a provider that does not answer, and
  `AcceptIncompleteErasures` does not cover it. The ids that it accepts are only in the
  report of the attempt that ran the erasure: a resumed run does not list them.
- **A process that erases** needs `AddTasselliIdentityErasure` and the strong
  authentication store, so it also registers the steps of that store.
- **Backup check.** A failure at the instant of the success, and a restore test in the
  future, are Degraded. Dates in the future have no tolerance. The check is named
  `tasselli-backups`, and the tag of the gauges is `tasselli.backup.name`.
- **File check.** An unused file is confirmed too, by the storage and then by the
  product. A key listed twice can be reported twice when the two are in different
  batches. A second registration replaces the pair.
- **Background services.** `RecoveryCoverageTests` lists each table and each hosted
  service of the packages with its step or the reason it needs none. A new one fails it.

## Security considerations

- **Who can run it.** Anyone who can run the host's command with its
  configuration. That person can already read and write the database. No route
  exists, so no web request can end every session.
- **The gate fails closed.** A database behind the generation, of another
  environment or that cannot be read stops the start. The cost is an outage when the
  number is raised by mistake; the error says how to go back.
- **The gate depends on a person.** Without a raised number a restored database
  looks normal. The procedure raises it before the restore, so an automatic restart
  in between does not start. A process that still reads the old number passes, so all of
  them read one shared value.
- **What has no gate.** A process without the registration, one that kept running
  through the restore, and a command that uses the services without starting the host.
- **A copy made before the table existed** has no environment to compare. A test host
  with generation 0 would adopt it, so the guide sets the first generation of a test
  host to 1, and the run then asks for `SourceEnvironment`.
- **An acknowledged step** is a statement by the operator. A wrong one leaves the rows
  of that feature untreated.
- **Someone who can write the database** can set the generation. The gate protects
  from mistakes, not from an attacker with those credentials.
- **A stolen session or password** is a common reason for a revocation just before
  an incident. Ending every session therefore has no option. Old passwords, API keys
  and webhook endpoints need the history.
- **The history is trusted.** Whoever can write it can replace passwords, reset
  factors, revoke keys and erase people at the next recovery, and it says who was
  erased. Protect it like the erasure records.
- **Stateless tokens** issued before the stop stay valid until they expire: session
  assertions, access tokens of the older session store, and tokens of the product that
  copy a session version. Start the host after the longest of these lifetimes.
- **Ransom.** An application that can delete its own backups lets whoever controls
  it delete them. Tasselli asks for no such access, and the guide recommends an
  identity the application does not have.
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
- **Only a guide.** The guide for tenant databases shows how long the list by hand is.
  The product cannot write to internal tables, and such a list is what fails under
  pressure.
- **Detect the restore automatically.** A counter kept in a second system could
  show that the database went back. It adds a dependency to every start and can
  stop healthy hosts when the second system loses data.
- **Start in a mode where workers wait.** Each worker would need to know the mode,
  and one that does not would send. Not starting is simpler and safer.
- **Send held mail again by default.** The outbox already chose not to resend when
  the outcome is unknown. A restore is the same case for many rows.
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

Accepted on 2026-12-26 with the recommendation of each question below.

1. **Webhooks after a restore.** Recommended: send again to subscriptions the history
   does not name. A receiver that ignores the id would act twice.
2. **Hosts without a history.** Recommended: allow them, with every webhook
   subscription disabled and a list of manual checks. Refusing them would be safer
   and would keep small products from using the recovery at all.
3. **Audit chains.** Recommended: continue the restored chain and record the event.
   Starting a new chain would keep old checkpoints valid, but every export would
   have to follow two chains.
4. **One database or many.** Recommended: ship the recovery for one database first. RFC
   0017 is built, and a database for each tenant keeps its procedure by hand until then.

## Future possibilities

- A `dotnet` tool that checks a restored copy without the host and writes a signed
  result for auditors.
- Writing security events to a log outside the database, so that revocations after
  the restore point can be repeated without product code.
- Replacing personal data in a copy for test environments.
