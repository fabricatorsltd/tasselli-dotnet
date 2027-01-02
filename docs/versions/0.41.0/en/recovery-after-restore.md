# Recover after a restore

You restored the database from a backup. The rows went back in time and the
world did not: mail was sent, sessions were revoked and people were erased after
the backup was made. Start the application as it is and it does that work again.

The recovery is a command of your own host that you run between the restore and
the start. It ends the sessions that came back, holds mail that may already have
been sent, repeats erasures and revocations from a log that you keep outside the
database, and records itself in the audit trail. Until it succeeds, the hosts do
not start.

On the day itself, go to the [runbook](/tasselli-dotnet/0.41.0/en/recovery-after-restore#runbook). The
rest of this page is what you prepare before.

## What the recovery does

- **It makes no backup and restores nothing.** Your database server and your
  file storage do that. Tasselli holds no backup credential.
- **It never starts by itself** and has no HTTP route. Your command calls
  `IRecoveryRunner`.
- **It never deletes a file.**
- **It works on one database.** A host with a database for each tenant is
  refused when it starts and follows
  [Restore a tenant database](/tasselli-dotnet/0.41.0/en/tenant-databases#restore-a-tenant-database).
  A host that gives `AddTasselliDetectionDatabases` an identity database for each
  tenant is not supported either, and nothing detects it.

You need it when your database holds sessions, passwords, waiting mail or
webhooks of Tasselli, or people you may have to erase. A host that registers
none of it sees no change.

Install `Tasselli.Recovery` and `Tasselli.Recovery.EntityFrameworkCore`.

## Prepare before you need it

### Register the recovery

Register it in every process that opens the database, workers and provisioning
included, each with the same history:

```csharp
builder.Services.AddTasselliRecovery<AppDbContext>(options =>
{
    options.Environment = builder.Configuration["Recovery:Environment"]!;
    options.Generation = builder.Configuration.GetValue<int?>("Recovery:Generation");
});
builder.Services.AddSingleton(new SecurityLog("/mnt/security-log/events.jsonl"));
builder.Services.AddScoped<IRecoveryHistory, SecurityLogHistory>();
```

It needs an `IDbContextFactory<AppDbContext>`, and a process with the mail outbox
needs one for the context of the mail too. Each store that you register
brings its own step of the recovery.

A process has one step for each store, on the first context that registers it. So
the host does not start when a mail dispatcher takes its mail from another table
than that step. Register the outbox and its dispatcher with the same context, and
keep a second outbox in a process of its own. Two outboxes with the same table
name in two databases look like one: nothing detects them.

Tables are compared by their name in the model. Give the same schema to every
context that maps the same table, and write it out when connections have different
search paths. The check knows only the dispatchers added with
`AddTasselliMailOutboxDispatcher` or `AddTasselliTenantMailOutboxDispatcher`, not one
that you register by hand.

### Add the table

Map `recovery_state` in the same context, generate a migration and apply it:

```csharp
protected override void OnModelCreating(ModelBuilder modelBuilder) =>
    modelBuilder.ApplyTasselliRecovery();
```

The table has one row. Every process reads it when it starts, so every login
needs to read it. The first process to start adds the row, so that login needs
to insert. The command changes it, and changes the rows of your stores.

### Set the environment and the generation

| Option | Value |
| --- | --- |
| `Environment` | Required, 1 to 64 characters, compared with its case: `production`, `staging` |
| `Generation` | Required, 0 or more. One value for every process, kept in the deployment configuration and never in the database |
| `WithoutHistory` | `true` when you have no history |
| `MaxClockSkew` | How far the clocks of the database, the history and the old system can be apart. 5 minutes by default, at most one day |

Start with `Generation` 0. You raise it by one before each restore. A process
does not start while the database is behind its number. A process with a lower
number than the database starts and logs a warning: update its configuration.

On a host that receives copies of production, start with 1. A copy made before
`recovery_state` existed has no row, and a host at 0 would adopt it without a
word. A new empty database on such a host then needs one run of the command
before the host starts, with `sourceEnvironment` set to the host's own name.

A process also stops at start when the database belongs to another environment,
a recovery is not finished, a step of that process has not run, or not on the
tables it maps, the table is missing or cannot be read, or no history is registered and `WithoutHistory` is
not set.

This protects you from mistakes, not from someone who can write the database.
Nothing stops a process that does not register the recovery, one that kept
running through the restore, or a command that uses your services without
starting the host.

### Keep a history outside the database

`IRecoveryHistory` tells the recovery what happened after the restore point.
The restored database cannot: the rows that said it are gone. So the log lives
**outside the database**, on storage that the restore does not take back.

| Event | Write it when | The recovery then |
| --- | --- | --- |
| `SubjectErased` | A person is erased | Erases the person again |
| `SubjectToSecure` | A password is changed, reset or removed; a factor or the recovery codes are replaced, removed or reset | Sets a random password when `Password` is true, resets every factor of the kinds you name |
| `ApiKeyRevoked` | An API key is revoked | Revokes it again |
| `WebhookWithdrawn` | A subscription is deleted, disabled or moved to another URL | Disables it |
| `MailboxDisconnected` | A [connected mailbox](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#after-a-restore) is disconnected, or loses a permission, from large to small messages or no more reading | Ends that consent |
| `CalendarDisconnected` | A [calendar connection](/tasselli-dotnet/0.41.0/en/connecting-calendars#after-a-restore) is disconnected | Ends that consent |

**A removed factor counts as much as a replaced one.** A stolen passkey that its
owner removed is back after the restore, and works again unless the log names the
person. Write `SubjectToSecure` for:

- a factor removed by the person or by an administrator, and a factor reset, with
  the kind in `Factors`: `Passkeys`, `Totp`, `DeviceKeys` or `Recovery`. A reset has
  no single factor: the person loses all the passkeys and enrolls the others again;
- new recovery codes, with `Recovery`;
- a password changed, reset or removed, and one that your product or an
  administrator made invalid until it is changed, with `Password = true`.

Rules for the log:

- Write each event before you act on it. A repeated event does no harm, and an
  event whose action failed only makes the recovery more careful.
- For an erasure, store the **whole** `SubjectErasureRequest` with its
  `ErasureId`, every slice of a large one. Write it once the erasure cannot be
  cancelled any more, and again when it answers `Completed`. Then an erasure
  asked for before the restore point and finished after it is returned too.
- `ReadAsync` returns the events since the instant it receives, and throws when
  the log does not reach back that far.
- `NewestAsync` returns the instant of the newest entry, of any kind. Write an entry
  with only `At` once a day, so that a quiet log and one that lost its end look
  different: the report shows the instant and warns when the old system stopped more
  than a day after it. Without the method the report says `not known`.
- Keep it longer than the oldest backup you may restore. An erasure that left
  the log cannot be repeated.
- It holds logins and addresses of erased people, and whoever can write it can
  reset passwords and erase people at the next recovery. Protect it like your
  erasure records.
- Do not encrypt it with the key ring that lives in the restored database.

A small implementation, one JSON document on each line. The first line has only
`At`: the instant from which the log is complete. When you remove old lines,
write that line again with the new instant.

```csharp
public sealed record SecurityLogEntry(DateTimeOffset At)
{
    public SubjectErasureRequest? Erasure { get; init; }
    public AuthenticationSubject? Secured { get; init; }
    public bool Password { get; init; }
    public FactorResetScope Factors { get; init; }
    public string? ApiKeyId { get; init; }
    public Guid? WebhookId { get; init; }
}

// The file must be on storage that the database backup does not cover.
public sealed class SecurityLog(string path)
{
    // Two requests that append at the same time can lose a line.
    private readonly SemaphoreSlim _gate = new(1, 1);

    public async Task AppendAsync(
        SecurityLogEntry entry,
        CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            await File.AppendAllTextAsync(
                path,
                JsonSerializer.Serialize(entry) + "\n",
                cancellationToken);
        }
        finally
        {
            _gate.Release();
        }
    }

    public IAsyncEnumerable<string> ReadAsync(
        CancellationToken cancellationToken) =>
        File.ReadLinesAsync(path, cancellationToken);
}

public sealed class SecurityLogHistory(SecurityLog log) : IRecoveryHistory
{
    public async IAsyncEnumerable<RecoveryEvent> ReadAsync(
        DateTimeOffset since,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        bool complete = false;
        await foreach (string line in log.ReadAsync(cancellationToken))
        {
            SecurityLogEntry entry =
                JsonSerializer.Deserialize<SecurityLogEntry>(line)!;
            if (!complete)
            {
                if (entry.At > since)
                {
                    break;
                }
                complete = true;
            }
            if (entry.At < since)
            {
                continue;
            }
            if (entry.Erasure is { } erasure)
            {
                yield return new SubjectErased(erasure);
            }
            if (entry.Secured is { } person)
            {
                yield return new SubjectToSecure(
                    person, entry.Password, entry.Factors);
            }
            if (entry.ApiKeyId is { } key)
            {
                yield return new ApiKeyRevoked(key);
            }
            if (entry.WebhookId is { } subscription)
            {
                yield return new WebhookWithdrawn(subscription);
            }
        }
        if (!complete)
        {
            throw new InvalidOperationException(
                "The security log does not reach back far enough.");
        }
    }

    public async Task<DateTimeOffset?> NewestAsync(
        CancellationToken cancellationToken)
    {
        DateTimeOffset? newest = null;
        await foreach (string line in log.ReadAsync(cancellationToken))
        {
            DateTimeOffset at =
                JsonSerializer.Deserialize<SecurityLogEntry>(line)!.At;
            newest = at < newest ? newest : at;
        }
        return newest;
    }
}
```

A file serves one writing process. With several, keep the same entries in
storage that accepts them all, such as a log service or an object store that
refuses deletes.

**Without a history**, set `options.WithoutHistory = true`. It wins over a
registered history, so you can also set it on the day, when the log is lost.
The price:

- every webhook subscription is disabled;
- people erased after the restore point are back, and stay;
- passwords and factors replaced, removed or reset after it, and API keys revoked
  after it, work again;
- [mailboxes](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#after-a-restore) disconnected after it are
  connected again, and those changed to small messages or to sending only have the
  larger permission again. The report says what to check before you start the processes;
- [calendar connections](/tasselli-dotnet/0.41.0/en/connecting-calendars#after-a-restore) disconnected after it
  are connected again and can be read, and published to.

When erased people may be back, the report says so before the steps, their
mailboxes and calendars included. It lists what you then have to check by hand, also when a later
attempt or another process has a history. Is the log back before the recovery has succeeded?
Remove `WithoutHistory` and run the same command again: it repeats every step that
an attempt of this run did without the history. The webhook subscriptions which
that attempt disabled stay disabled. After a recovery that succeeded nothing is
repeated.

### Add the command

The command builds your host and never runs it, so that no worker starts and no
request arrives. It takes every value of a run from its arguments: nobody should
change code on the day.

Before `Build`, stop Data Protection from creating a key. A dry run then writes
nothing at all:

```csharp
if (args is ["recover" or "acknowledge", ..])
{
    builder.Services.AddDataProtection().DisableAutomaticKeyGeneration();
}
```

After `Build`, in place of `Run`:

```csharp
if (args is ["recover" or "acknowledge", ..])
{
    string[] names = args[0] == "acknowledge"
        ? ["step", "actor"]
        : ["restorePoint", "actor", "stoppedAt", "apply", "purpose",
            "sourceEnvironment", "restart", "acceptNewerRows",
            "acceptUnreadableKeys", "acceptIncompleteErasures"];
    Dictionary<string, string> values = [];
    foreach (string argument in args.Skip(1))
    {
        if (argument.Split('=', 2) is not [string name, string value]
            || !names.Contains(name)
            || !values.TryAdd(name, value))
        {
            throw new ArgumentException(
                $"'{argument}' is not name=value, not known or repeated.");
        }
    }
    await using AsyncServiceScope scope = app.Services.CreateAsyncScope();
    IRecoveryRunner runner =
        scope.ServiceProvider.GetRequiredService<IRecoveryRunner>();
    if (args[0] == "acknowledge")
    {
        await runner.AcknowledgeStepAsync(values["step"], values["actor"]);
        return 0;
    }
    // Without its offset a local time would be read as another instant.
    DateTimeOffset Instant(string text) =>
        DateTime.TryParseExact(
            text,
            ["yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK", "yyyy-MM-dd'T'HH:mmK"],
            CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind,
            out DateTime time)
        && time.Kind != DateTimeKind.Unspecified
            ? DateTimeOffset.Parse(text, CultureInfo.InvariantCulture)
            : throw new ArgumentException(
                $"'{text}' is not like 2026-12-26T02:00:00Z, with an offset.");
    bool Flag(string name) => values.GetValueOrDefault(name, "false") switch
    {
        "true" => true,
        "false" => false,
        _ => throw new ArgumentException($"{name} is true or false."),
    };
    RecoveryReport report = await runner.RunAsync(
        new RecoveryRequest(Instant(values["restorePoint"]), values["actor"])
        {
            StoppedAt = values.TryGetValue("stoppedAt", out string? stopped)
                ? Instant(stopped)
                : null,
            Apply = Flag("apply"),
            Purpose = Enum.Parse<RecoveryPurpose>(
                values.GetValueOrDefault("purpose", "Production"),
                ignoreCase: true),
            SourceEnvironment = values.GetValueOrDefault("sourceEnvironment"),
            Restart = Flag("restart"),
            AcceptNewerRows = Flag("acceptNewerRows"),
            AcceptUnreadableKeys = Flag("acceptUnreadableKeys"),
            AcceptIncompleteErasures = Flag("acceptIncompleteErasures"),
        });
    Console.WriteLine(report.ToText());
    return report.Succeeded ? 0 : 1;
}
```

Run it from the process that registers the most stores, erasure participants and
password participants, with its password hasher and the decoy key of production.
When more than one process has steps, begin with the one that has your
[`BeforeErasure` step](/tasselli-dotnet/0.41.0/en/recovery-after-restore#erasures).

### Watch the backups

A backup that stopped weeks ago is found on the day you need it. Tell Tasselli
where your backup tool writes its result, and add the health check:

```csharp
builder.Services.AddSingleton<IBackupStatusSource>(
    new BackupStatusFiles("/var/lib/backup-status"));

builder.Services.AddHealthChecks().AddTasselliBackups(backups =>
{
    backups.Add("database",
        maximumAge: TimeSpan.FromHours(26),
        maximumRestoreTestAge: TimeSpan.FromDays(90));
    backups.Add("files", maximumAge: TimeSpan.FromHours(26));
});
```

A source that reads one JSON file for each backup, with `LastSuccess`,
`LastFailure` and `LastRestoreTest`:

```csharp
public sealed class BackupStatusFiles(string folder) : IBackupStatusSource
{
    public async ValueTask<BackupStatus?> ReadAsync(
        string name,
        CancellationToken cancellationToken)
    {
        string path = Path.Combine(folder, name + ".json");
        if (!File.Exists(path))
        {
            return null;
        }
        await using FileStream file = File.OpenRead(path);
        return await JsonSerializer.DeserializeAsync<BackupStatus>(
            file, cancellationToken: cancellationToken);
    }
}
```

The check `tasselli-backups` is `Degraded` when a backup has no status, its last
success is too old, a failure is not older than that success, its restore test is
missing or too old, or the source throws or takes more than 5 seconds. Its tag
is `backup`, not `ready`: an old backup is no reason to stop serving. Do not
publish the details of your health checks.

The gauges `tasselli.backup.age` and `tasselli.backup.restore_test_age` carry the
tag `tasselli.backup.name`. They have values only after the check has run.

Give the backups an identity that the application does not have, so that whoever
controls the application cannot delete them.

### Keep the key ring

A key ring stored in the database goes back with it. A key created after the
restore point is gone, and so is whatever it protected outside the database.

- Keep a copy of the key ring table after each new key. Data Protection creates
  one about every 90 days.
- Keep the decryption certificates and the application name. See
  [the key ring](/tasselli-dotnet/0.41.0/en/secret-protection).

## Runbook

1. **Stop every process**: application, workers, scheduled jobs, provisioning
   and any tool that writes. A process checks the database only when it starts,
   so one left running goes on sending and writing on the restored data. Note the
   instant the last one stopped sending: it is `stoppedAt`.
2. **Raise `Generation` by one** in the configuration of every process, before you
   touch the database. Raised by mistake, with nothing restored? Set it back.
3. **Save what only the damaged database has**, when you can still read it: the
   rows of `DataProtectionKeys`, and `authentication_audit`, which tells what
   changed since the backup.
4. **Choose the restore point and restore.** The restore point is the instant the
   data goes back to, as your backup tool reports it. When in doubt, take the
   **earlier** instant: a later one silently leaves out events of the history.
   Restore every database that you keep apart, such as mail, detection or
   identity, to the same point; nothing checks this. Restore the files when you
   need to.
5. **Prepare the database.** Insert the saved keys whose `FriendlyName` is
   missing and let the server give the `Id`. Run your migrations when the backup
   is older than the current schema.
6. **Dry run.** It writes nothing.

   ```sh
   dotnet MyApp.dll recover actor=ops:restore \
     restorePoint=2026-12-26T02:00:00Z stoppedAt=2026-12-26T09:14:00Z
   ```

   A backup older than `recovery_state` has no row. Add
   `sourceEnvironment=production`, the environment the data comes from.

   Compare the `Newest row` of the report with your restore point. **A newest row
   much older than the restore point is a warning**: the restore point can be too
   late, for example a local time given as UTC, and every event of the history
   before it is left out without a word. It is normal only when nobody used the
   application in between.
7. **Read the [report](/tasselli-dotnet/0.41.0/en/recovery-after-restore#read-the-report).** Fix what
   failed, or decide which `accept` value is right.
8. **Run.** The same command with `apply=true`. When another process registers
   other stores or erasure participants, run it there too, before step 10, with the
   same values but without `sourceEnvironment`: the first run has written it.
   Keep the report of every
   attempt. A run does not complete before 5 minutes plus `MaxClockSkew` after
   the restore point, and can wait up to an hour for erasures.
9. **Wait for old tokens to expire.** Tokens that are checked without the
   database stay valid: session assertions, access tokens of the older session
   store and tokens of your own. A token issued after the restore point can match
   the new session counter.
10. **Start the processes** with the new `Generation`.
11. **Work through what is left**: held mail, disabled webhooks, links to send
    again and the manual checks of the report. Then make a new backup.
12. **Tell your users.** Everyone signs in again, and remembered devices are
    asked for their factor again. Some people have to reset their password: check
    their address first, which went back too. Links and invitations sent before
    no longer work. Recovery codes used since the backup work again, so ask those
    people to create new ones.

### The values of a run

| Argument | Property | When you pass it |
| --- | --- | --- |
| `restorePoint` | `RestorePoint` | Always. With its offset, such as `Z`, or the command above refuses it, and every digit you have |
| `actor` | `ActorKey` | Always. 1 to 128 ASCII letters, digits, `.`, `_`, `:` or `-`, no spaces |
| `stoppedAt` | `StoppedAt` | Always on the first run. Without it the run takes its own start, which holds more mail |
| `apply` | `Apply` | `true` to change data |
| `purpose` | `Purpose` | `Copy` for [a copy](/tasselli-dotnet/0.41.0/en/recovery-after-restore#open-a-copy-for-test-or-development); `Production` by default |
| `sourceEnvironment` | `SourceEnvironment` | When the database has no row, and for a copy. Not in a second process |
| `restart` | `Restart` | To [begin again](/tasselli-dotnet/0.41.0/en/recovery-after-restore#interrupted-or-failed-runs) a run that did not finish |
| `acceptNewerRows` | `AcceptNewerRows` | When you chose an earlier restore point on purpose, or know why rows are newer than it, such as a run that you begin again |
| `acceptUnreadableKeys` | `AcceptUnreadableKeys` | When keys are really lost. At every attempt |
| `acceptIncompleteErasures` | `AcceptIncompleteErasures` | When only the provider of the grants, of the connected mailboxes or of the connected calendars did not answer |

The restore point and the stop instant cannot be in the future, and the system
cannot have stopped before the restore point.

### When the command refuses

It checks these before it changes anything, and says which one applies:

| The message says | Do this |
| --- | --- |
| The database does not say which environment it comes from | Add `sourceEnvironment` |
| It belongs to another environment | On a test host use `purpose=Copy`. Otherwise you are on the wrong database |
| It is at the generation already and no step is missing | After a run that succeeded, do nothing more: start the processes. Raise `Generation` only if you restored again, or restored before raising it |
| It has a row after the restore point | Look at the instant in the message. Later than anything the backup can hold, such as close to `stoppedAt`: the database was not restored, or to another instant; restore it again. Within the backup, because you chose an earlier restore point on purpose, or because of a known cause such as a migration that writes audited rows, or with `restart=true` the run that you begin again: keep your restore point and add `acceptNewerRows=true`. **Never move the restore point later to get past this**: every event before it would be lost |
| Another run works on this database | End that process. Its lease ends within 10 minutes |
| The recovery has other values | Use the values of the message, or `restart=true` |
| The history could not be read | Repair the log, or accept the price of `WithoutHistory`. The log of the command has the stack trace |
| The history has erased people and there is no `ISubjectEraser` | Run from the process that erases |
| `recovery_state` could not be read, or call `ApplyTasselliRecovery` | Apply the migration |
| This host has a router of tenant databases | Follow [the restore of tenant databases](/tasselli-dotnet/0.41.0/en/tenant-databases#restore-a-tenant-database) |

### Read the report

The first line says `succeeded` or `failed`, or that it was a dry run and nothing
was written. `RecoveryReport.Applied` says the same to your code: only a run that
applied and succeeded lets the hosts start. Then the report has one line for each
step, the events and the newest entry of the history, the newest row the steps found,
the `ErasureId` of each incomplete erasure and what you have to check by hand. It holds
no address, person or key.

**Check the `History` line before you apply.** A log that lost its last entries, or
that went back together with the database, gives fewer events and nothing else shows
it. A warning says that the old system stopped more than a day after the newest entry,
and a line of the manual checks says that there was no event at all. Neither stops the
run: when nothing happened, both are correct. `HistoryEvents` and `NewestHistoryEntry`
of `RecoveryReport` tell your code the same.

`Newest row: not known` only says that no step could tell. Only a first run looks
for it, and a restart with another restore point: a resumed run and a run of missing
steps always say it.

| Outcome | Meaning | Do this |
| --- | --- | --- |
| `Done` | The step finished | Read its counts |
| `WouldChange` | Dry run: the counts say what would change | Nothing |
| `NotApplicable` | This process does not map the table, or a copy skips the step | A process that maps it asks for the step when it starts |
| `Failed` | The run stopped here. A count can carry the type of the exception, and the log of the command has its stack trace, without the message | Fix the cause and run again |

| Step (`tasselli.` and) | Counts |
| --- | --- |
| `accounts.keys`, `provider-grants.keys` | `readable`, `unreadable` |
| `mail.keys`, `webhooks.keys` | `read`, `unreadable` |
| `sessions`, `refresh-sessions` | `revoked` |
| `challenges`, `login-continuations`, `oidc-login-intents`, `external-login-intents`, `action-confirmations`, `remembered-factors` | `deleted` |
| `one-time-intents` | `deleted`, and `unused`: links that still looked valid |
| `factors` | `reset`, `unreadable`: accounts that need a new enrollment, `unknown` |
| `passwords` | `replaced`, `removed`, `without password`, `unknown`, `refused by ...` |
| `api-keys` | `revoked`, `unknown` |
| `mail` | `held`, `later`; in a copy `ended`, `cleared` |
| `notifications` | `dropped`, `digests`, `recipients`, and `pushes` where the push table is mapped |
| `webhooks` | `disabled`, `ended`, `repeated`, `expired`, `messages`, `unknown`; in a copy `disabled`, `closed`, `ended` |
| `alerts` | `repeated`; in a copy `ended` |
| `decoys` | `created`; in a copy `deleted` |
| `provider-grants` | `unbound`, `waiting for revocation`; in a copy `deleted` |
| `mailbox-grants.keys` | `readable`, `unreadable` |
| `mailbox-grants` | `kept` and the id of each provider, such as `kept google-mail`; `ended`: by the history; `ended before`, `unreadable`, `waiting for revocation`, `unknown`; in a copy `deleted`, `deleted revocations` |
| `calendar-grants.keys` | `readable`, `unreadable` |
| `calendar-grants` | The same counts as `mailbox-grants` |
| `erasure` | `erased`, `incomplete`, and one count for each cause |
| `audit` | `written` |

`unknown` counts events about something the database does not have, because it
was created after the restore point. That is not a failure. In a resumed run
`mailbox-grants` or `calendar-grants` also counts there what the interrupted run had
already ended, and
`ended` has only what this one ended.

The counts that say what will still go out, or what you have to decide:

- `held`: mail waiting for you to [send or drop it](/tasselli-dotnet/0.41.0/en/recovery-after-restore#held-mail);
- `later`: mail that will be sent when it is due;
- `repeated`: webhook deliveries or alerts that will be sent again;
- `expired`: webhook deliveries too old to be sent;
- `messages`: webhook messages not yet fanned out.

**The decoys.** A registry with only some of its rows, 1 to 63, is left as it is,
and the host does not start on it. Recover it from the
[escrow export](/tasselli-dotnet/0.41.0/en/intrusion-detection#export-the-escrow-and-recover-from-a-lost-key).

**The keys.** The first steps read up to 100 of the newest protected rows of each
store. A step fails when a store has rows and none can be read; some unreadable
rows are only counted. The usual cause is a key ring that was not restored, so
restore it. An outage of the key store fails the step too. `mailbox-grants.keys`
counts every row as unreadable when the key that the store of the mailboxes keeps
in its own table cannot be read, and `calendar-grants.keys` does the same for the store
of the calendars. If the keys are lost,
pass `acceptUnreadableKeys=true`. The ring still needs a usable key, because
passwords and factors are written. Without the option, a key ring without keys also
stops `mailbox-grants` and `calendar-grants` before they write. With it, the consents named by your history
that cannot be read end without a revocation: remove their access at the provider
by hand.

**The passwords.** A dry run does not call your password participants, so it
cannot tell that one will refuse. After `removed` and `without password`, an
import with `IfAbsent` can fill the empty place with an old password: stop such
imports, or check those people. For `removed` your participants did not run. A
resumed `passwords` step gives every named person a new random password and runs
the participants again.

## What happens to your data

| Data | In `Production` | Afterwards |
| --- | --- | --- |
| Interactive sessions and older refresh sessions | Ended, all of them | People sign in again |
| Login continuations, provider login intents, challenges, pending QR approvals, action confirmations, remembered factors | Ended | People start again |
| One-time links, invitations included | Ended | Your product sends new ones |
| Action limits | Kept | They expire by themselves |
| Passwords and factors | Kept; those named by the history are replaced or reset | A reset link, or another factor |
| API keys | Kept; those named by the history are revoked | |
| Mail due by the stop instant plus `MaxClockSkew` | Held as `UnknownOutcome` | See [held mail](/tasselli-dotnet/0.41.0/en/recovery-after-restore#held-mail) |
| Mail due later | Kept, and sent when due | Also mail cancelled or superseded after the restore point |
| Mail already finished whose observer was still to be told | Kept | The observer can be called again |
| Notification mail and digests due by the same instant | Ended | Cannot be sent again. The notification stays in the inbox |
| Notification pushes that wait, whenever they are due, and the [removals](/tasselli-dotnet/0.41.0/en/notifications#take-a-push-off-the-devices) that wait | Ended | Cannot be sent again. The notification stays in the inbox |
| Notification inbox, realtime notices, later digests | Kept | |
| Webhook deliveries | Sent again with the same `webhook-id` | Receivers recognize the repetition |
| Webhook subscriptions | Those named by the history are disabled; without a history all are | See [disabled webhooks](/tasselli-dotnet/0.41.0/en/recovery-after-restore#disabled-webhooks) |
| Security alerts | Sent again | Tell your security team |
| Provider grants | Kept | Those waiting for revocation, and usually those `unbound`, are revoked at the provider soon after the start; that person consents again |
| Consents of connected mailboxes | Kept; those the history names are ended | Without a history, [disconnected mailboxes are connected again](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#after-a-restore) |
| Consents of connected calendars, and the calendars created for them | Kept; consents that the history names are ended | Without a history, [disconnected calendars are connected again](/tasselli-dotnet/0.41.0/en/connecting-calendars#after-a-restore) |
| Decoy registry | Kept | Compare it with its export |
| Audit chains | Continue from the restored head, with one `recovery.completed` event | A later checkpoint kept elsewhere is reported as `Truncated`, or `CheckpointMismatch` once the chain has grown past it. That is correct |
| Audit verifications that waited | Kept | They start again or expire |
| Erased people | [Erased again](/tasselli-dotnet/0.41.0/en/recovery-after-restore#erasures) | |

The recovery knows nothing about your own tables. Register an `IRecoveryStep` at
the `Product` stage for work of your own, such as pausing a job that would repeat
a reminder. With
[rows of tenants](/tasselli-dotnet/0.41.0/en/tenant-isolation), such a step writes through
`ITenantRows.RunAcrossTenantsAsync` and queries with
`IgnoreQueryFilters([TenantRows.FilterName])`.

### Held mail

List the outbox by the state `UnknownOutcome` with `IMailOutbox.QueryAsync`. The
list also has the mail that was unknown before the restore. Send what is needed
with `RequeueUnknownAsync`, drop the rest with `AbandonUnknownAsync`.

Mail that you send again and that fails for good ends as `UnknownOutcome` once
more, and not as `Failed`: the first copy may have arrived before the restore.

You have `UnknownPayloadRetention`, 7 days by default, from the recovery run;
`CompletedRetention` limits it too. After that the call answers `PayloadPurged`.

A one-time link inside held mail, or inside mail sent later, is dead. Issue a new
link in place of sending that mail again.

### Disabled webhooks

The recovery disables a subscription without an audit entry or an observer call.
The `ActorKey` of the run becomes the last editor of the subscription.

- **Never enable a subscription the history calls withdrawn.** It keeps its
  earlier proof of the endpoint, so enabling asks for no new challenge.
- A URL changed after the restore point is the old one again, unless the history
  names the subscription.
- A disabled subscription ends its waiting deliveries at the next maintenance of
  the worker. Enabled before that, it still sends them.
- Without a history, confirm each endpoint, enable it and call `RecoverAsync`. It
  takes up to 10,000 messages a call and reaches back as far as `Retention`. With
  `VerifyEndpoints`, a subscription that never proved its endpoint does so first.
  Messages not yet fanned out when the host starts, counted as `messages`, go to
  no disabled subscription; let the fan-out finish before `RecoverAsync`.

## Open a copy for test or development

Run the same command on a host with **another** `Environment`:

```sh
dotnet MyApp.dll recover actor=ops:copy purpose=Copy \
  sourceEnvironment=production restorePoint=2026-12-26T02:00:00Z apply=true
```

That host also registers a history, or sets `WithoutHistory`; a copy reads no
history. It needs no production keys. It:

- ends all outgoing work, whatever its date;
- disables every webhook subscription;
- deletes the provider grants, and the consents and waiting revocations of
  connected mailboxes and calendars, without calling a provider or reading a token, and
  forgets the calendars that Tasselli created;
- deletes the decoy registry;
- ends sessions and links;
- runs your `Product` steps and records itself in the audit trail;
- skips the key checks and the erasures.

Its limits:

- **It is not anonymous.** It holds personal data, also of people erased after
  the backup.
- API keys keep working. Passwords and factors work only where the host can read
  the key ring of production.
- Your own tables and integrations are untouched. Handle them in a `Product`
  step that looks at `Request.Purpose`.
- What the copy creates from then on is sent for real. Point its mail and other
  connections at test services.

**Never start production on a copy.** Its row now names the test environment.

Use `Copy` for a restore test too. After a `Production` run the host sends
webhooks and revokes grants for real.

## Erasures

The restore brought erased people back. It also rolled back what made them
unknown to your resolver, and the claim of your
[erasure gate](/tasselli-dotnet/0.41.0/en/subject-erasure#schedule-a-reversible-deletion). The erasure
refuses a claim that is missing. So register a step at the `BeforeErasure` stage:

```csharp
public sealed class CloseErasedAccounts(IAccountClosing accounts) : IRecoveryStep
{
    public string Name => "product.close-erased-accounts";

    public RecoveryStage Stage => RecoveryStage.BeforeErasure;

    public async Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken)
    {
        long closed = 0;
        await foreach (RecoveryEvent item in
            context.HistoryAsync(cancellationToken))
        {
            if (item is not SubjectErased erased)
            {
                continue;
            }
            if (context.Request.Apply)
            {
                await context.ContinueAsync(cancellationToken);
                await accounts.CloseForErasureAsync(
                    erased.Request.Subject,
                    erased.Request.ErasureId,
                    cancellationToken);
            }
            closed++;
        }
        return new(
            context.Request.Apply
                ? RecoveryOutcome.Done
                : RecoveryOutcome.WouldChange,
            ImmutableDictionary<string, long>.Empty.Add("closed", closed));
    }
}

// Yours: make the person unknown to the resolver and, with a gate, commit the
// claim with this ErasureId. A second call changes nothing.
public interface IAccountClosing
{
    Task CloseForErasureAsync(
        AuthenticationSubject subject,
        Guid erasureId,
        CancellationToken cancellationToken);
}
```

```csharp
builder.Services.AddScoped<IRecoveryStep, CloseErasedAccounts>();
```

A step of your own must be safe to run twice, write nothing without
`Request.Apply`, and call `ContinueAsync` before each call that changes data. Its
name never changes and does not start with `tasselli.`.

The recovery then calls your [`ISubjectEraser`](/tasselli-dotnet/0.41.0/en/subject-erasure) with each
original `ErasureId`. A store that asks for a second call gets one after the
delay it asks for, when that is at most an hour. The process that erases needs
`AddTasselliIdentityErasure` and `AddStrongAuthenticationStore`; without them the
step fails with `InvalidOperationException`.

The stage fails when an erasure is refused or stays incomplete. The other people
are still erased. The report lists the `ErasureId`s and the causes. Pass
`acceptIncompleteErasures=true` only when a provider does not answer: the
unfinished stores are then `provider_grants`, `mailbox_revocations`
([connected mailboxes](/tasselli-dotnet/0.41.0/en/connecting-mailboxes)) or `calendar_revocations`
([connected calendars](/tasselli-dotnet/0.41.0/en/connecting-calendars)), one or more. Then call the eraser
again later for those ids. An unfinished `mailbox_grants` or `calendar_grants` is not
accepted, because the person's consent is still there: fix the cause in the log, such as a key store
that does not answer, and run again.

The revocation of an erased person's Google mailbox or calendars waits 15 minutes. The run waits
for it once, with `MaxClockSkew` about 20 minutes, and then revokes by itself.

Keep the report of each attempt: a resumed run does not list the ids that an
earlier attempt accepted. If an attempt with `acceptIncompleteErasures` was
interrupted, call the eraser again for every erasure of the history; repeats are
safe. An erasure whose store reports unreadable rows stays incomplete, and no
`accept` value covers it.

## Interrupted or failed runs

**The application stays closed until a run succeeds.** That is on purpose.

- **A run failed.** Fix the cause and run the same command again. It goes on with
  the steps that are not done; the key checks run every time. The report does not
  list the steps done before.
- **The process of a run died.** Its lease can block the next run, dry runs
  included, for up to 10 minutes. Then run the same command again.
- **The values must be the same.** Restore point and purpose as before. Leave
  `stoppedAt` out, or give the stored one. The `accept` values can change. Do not
  change `MaxClockSkew` between two attempts: the second one would hold other mail.
- **You need other values.** Add `restart=true`. It runs every step again, and
  can hold more, with a later stop instant. It releases nothing that an earlier
  attempt held or dropped: for that, restore again. With another restore point it
  looks for newer rows as a first run does, and finds those that the attempt before
  wrote: look at the instant, then add `acceptNewerRows=true`. A run that only adds
  missing steps to a completed recovery cannot restart.

**Another process does not start** after a completed recovery and names steps
that the last recovery did not run. It registers other stores or erasure
participants, or maps the records of a store to another table: the step is then
named with that table, such as `tasselli.mail/crm.mail_outbox`. Choose one:

- The step should have run. With every process stopped, run the command from that
  process with the same restore point and purpose, and `apply=true`. Do not raise
  `Generation`. Only the missing steps and the key checks run.
- The step is new, such as one that an upgrade or your own code added later, or a
  migration has renamed its table or moved it to another schema since, and its rows
  need nothing. Record it without running it:

  ```sh
  dotnet MyApp.dll acknowledge actor=ops:restore step=tasselli.api-keys
  ```

  Copy the name from the error, in full: a part of the erasure looks like
  `tasselli.erasure/participant:orders`. A wrong acknowledgment leaves those
  rows untreated.

This applies after every recovery the database has had, also months later.

**The audit event cannot be written.** The step `tasselli.audit` fails, the
recovery never completes and the step cannot be acknowledged while the run is
open. Look at the permissions on the audit tables and at your
`IAuditPartitionResolver`: the event is written by a service actor, with no
company selected. Fix it and run again. On a large audit table, finding the
newest entry can take minutes.

## Check the files

Database and files can be restored to different instants. The file check compares
the keys that your rows reference with the files your storage holds:

```csharp
builder.Services.AddSingleton(new InvoiceBucket("/srv/invoices"));
builder.Services.AddTasselliFileCheck<InvoiceFiles, InvoiceBucket>();
```

`IFileReferences` lists what the rows name. Take a context from the factory in
each method, because the check asks while the list is still open:

```csharp
public sealed class InvoiceFiles(IDbContextFactory<AppDbContext> factory)
    : IFileReferences
{
    public async IAsyncEnumerable<string> ListAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        await using AppDbContext context =
            await factory.CreateDbContextAsync(cancellationToken);
        await foreach (string key in context.Set<Invoice>()
            .Select(invoice => invoice.FileKey)
            .AsAsyncEnumerable()
            .WithCancellation(cancellationToken))
        {
            yield return key;
        }
    }

    public async ValueTask<IReadOnlySet<string>> ReferencedAsync(
        IReadOnlyList<string> keys,
        CancellationToken cancellationToken)
    {
        await using AppDbContext context =
            await factory.CreateDbContextAsync(cancellationToken);
        return await context.Set<Invoice>()
            .Where(invoice => keys.Contains(invoice.FileKey))
            .Select(invoice => invoice.FileKey)
            .ToHashSetAsync(StringComparer.Ordinal, cancellationToken);
    }
}
```

`IFileInventory` lists what the storage holds. `ExistsAsync` is called for
several keys at the same time:

```csharp
public sealed class InvoiceBucket(string root) : IFileInventory
{
    public async IAsyncEnumerable<StoredFile> ListAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        await Task.Yield();
        foreach (FileInfo file in new DirectoryInfo(root)
            .EnumerateFiles("*", SearchOption.AllDirectories))
        {
            cancellationToken.ThrowIfCancellationRequested();
            yield return new(
                Path.GetRelativePath(root, file.FullName).Replace('\\', '/'),
                file.LastWriteTimeUtc);
        }
    }

    public ValueTask<bool> ExistsAsync(
        string key,
        CancellationToken cancellationToken) =>
        new(File.Exists(Path.Combine(root, key)));
}
```

Run it in a scope:

```csharp
await using AsyncServiceScope scope = app.Services.CreateAsyncScope();
FileCheckReport counts = await scope.ServiceProvider
    .GetRequiredService<IFileCheck>()
    .RunAsync((finding, cancellationToken) =>
    {
        Console.WriteLine($"{finding.Kind}: {finding.Key}");
        return ValueTask.CompletedTask;
    });
```

Each finding is `Missing`, a referenced file that is not stored, or `Unused`, a
stored file that no row references. The counts are `Referenced`, `Stored`,
`Missing` and `Unused`. A key referenced by several rows can be reported twice.
The check compares keys, not contents.

**Do not delete an unused file at once.** After a restore of the database alone,
it can be the only copy of something newer. A file is unused only when it is
older than `GracePeriod`, 24 hours by default, because an upload can end before
its row is committed. Keep deleted files longer than the oldest restore point you
may use, with versioning or delayed deletion in the storage.

## What the recovery cannot know

The report repeats the first part of this list. Check what matters to you.

- Recovery codes used after the restore point work again.
- An API consumer disabled since is enabled, and its scopes are the old ones.
- Access rules, runtime blocks, notification preferences, unsubscribes and
  opt-outs from usage are those of the restore point.
- A refresh token of an external provider may have been replaced, and its next
  use then fails. A grant received since is still valid at the provider and
  unknown here.
- A Data Protection key revoked since is valid again.
- Webhook receipts are gone: a provider that repeats a delivery is accepted, and
  the effects of the first one are gone too.
- A webhook signing secret rotated since is the old one again.
- Whether the decoy registry matches its export.
- External login providers and mailbox connections that you manage at run time
  went back too.
- The consent of a [mailbox](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#after-a-restore) or of
  [calendars](/tasselli-dotnet/0.41.0/en/connecting-calendars#after-a-restore) connected after the restore point
  is lost here and still valid at the provider.
- Which calendars may be read is as it was at the restore point.
- A calendar that Tasselli created after the restore point is unknown here and stays at
  the provider. So do the events published after it.
- Mail and events created after the restore point are gone, with their
  deduplication markers. What your product creates again has new ids.
- What your own tables and your other systems did in the meantime.
