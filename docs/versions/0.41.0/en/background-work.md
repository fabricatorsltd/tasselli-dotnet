# Schedule work and submit mail reliably

Tasselli supplies calculation, rendering, transport adapters and
a mail outbox with a dispatcher, a delivery log and redacted previews.
Products own business recurrence, campaigns and recipient consent.

## Calculate an occurrence

CronScheduleCalculator.Next accepts a five-field cron expression, explicit system
timezone and UTC reference instant. It returns the next UTC occurrence exclusively
after that instant. Define handling for DST, timezone-data updates and month ends
in the product's scheduling contract.

Alternate weeks/months and invoice-draft lead time are business rules. A cron timer
does not by itself preserve an invoice recurrence or prevent duplicate drafts.

## Persist before delivery

Write the domain change and the mail in one database transaction, then let a
worker submit it outside that transaction. Tasselli supplies that
outbox; a product that keeps its own outbox follows the same rules: lease the
item, recheck current rights, render, submit, persist the outcome and never hold
the business transaction across SMTP or HTTP.

### Map the outbox and register it

The outbox lives in your `DbContext` and works on SQLite, PostgreSQL and SQL
Server. Apply the configurations, then generate a migration; Tasselli ships
none.

```csharp
protected override void OnModelCreating(ModelBuilder modelBuilder)
{
    modelBuilder.ApplyConfiguration(new MailTemplateConfiguration("mail"));
    modelBuilder.ApplyConfiguration(new MailOutboxConfiguration("mail"));
    modelBuilder.ApplyConfiguration(new MailOutboxMarkerConfiguration("mail"));
    modelBuilder.ApplyConfiguration(new MailDeliveryLogConfiguration("mail"));
    modelBuilder.ApplyConfiguration(new MailPreviewConfiguration("mail"));
}
```

```csharp
builder.Services.AddTasselliDataProtectionEf<AppDbContext>(environment, options =>
{
    options.ApplicationName = "app";
    options.KeyEncryptionCertificate = certificate;
});
builder.Services.AddTasselliMailTemplates(options =>
{
    options.Locales.Add("en");
    options.Locales.Add("it");
    options.DefaultLocale = "en";
});
builder.Services.AddTasselliMailTemplateStore<AppDbContext>();
builder.Services.AddTasselliGraphSystemMail(configureGraph);
builder.Services.AddTasselliMailOutbox<AppDbContext>(options =>
{
    options.MessageIdDomain = "mail.example.com";
    options.DefaultFrom = "Example <noreply@example.com>";
});
builder.Services.AddTasselliMailOutboxDispatcher<AppDbContext>();
builder.Services.Configure<HostOptions>(options =>
    options.ShutdownTimeout = TimeSpan.FromSeconds(120)
);
```

- `AddTasselliMailOutbox` registers `IMailOutboxWriter`, `IMailOutbox`,
  `IMailDeliveryLog`, `IMailPreviewReader`, the default renderer and the
  default classifier. Payloads are encrypted with `IBinarySecretProtector`,
  which `AddTasselliDataProtection` registers.
- `AddTasselliMailOutboxDispatcher` adds the hosted dispatcher and requires
  `DefaultFrom`. API-only hosts that only enqueue leave it out.
- An item without `Sender` uses the system `IMailTransport`; an item with a
  `Sender` uses `IConnectedMailTransport` with that connection id.
- The dispatcher never cancels a submission when the host stops. Set
  `HostOptions.ShutdownTimeout` to at least `SubmitTimeout` plus 30 seconds, the
  time the dispatcher allows for recording the result. The .NET default is 30
  seconds and `SubmitTimeout` defaults to 60. A stop during rendering releases
  the item unchanged, and no other rendering starts. Allow at least 65 seconds when
  a renderer or a locale resolver of your own can ignore its token: the stop waits
  for it until its limit.

### Enqueue inside your transaction

`IMailOutboxWriter.EnqueueAsync` adds tracked rows to your context. Your own
`SaveChanges` writes the mail with the business change, or rolls both back.
Columns you add in the configuration's `customize` hook are shadow properties
that you set on the returned record:

```csharp
MailOutboxEnqueueResult queued = await writer.EnqueueAsync(
    new MailOutboxItem("app", "welcome", user.Email, model)
    {
        CorrelationKey = "signup:" + user.Id,
        Context = contextJson,
        Subject = new AuthenticationSubject(authority, user.Id),
    },
    db,
    ct
);
if (queued.Record is { } record)
{
    db.Entry(record).Property("SendingTeamId").CurrentValue = teamId;
}
await db.SaveChangesAsync(ct);
```

`IMailOutbox.EnqueueAndSaveAsync` does the same in its own context. Each item
gets the Message-ID `{id:N}@{MessageIdDomain}`, which every attempt reuses.
`Context` holds at most 2000 characters of non-secret product data; it reaches
`IMailOutboxLocaleResolver`, the renderer and the observer.

Set `Subject` to the account the mail is for whenever you know it: account mail such as password reset and email login links, and
product mail to a user. The row stores only its account key, in the
`SubjectKey` column, and the [subject erasure](/tasselli-dotnet/0.41.0/en/subject-erasure#before-you-call-it)
then finds the mail by that key even when you no longer know the address, and
never redacts it by spelling for another subject. Notification and digest
mail set it already. An invalid subject (blank authority, empty user id) is
refused with `ArgumentException`. Take `Subject` only from your own records of
who the mail is for: a wrong `Subject` makes that other subject's erasure
delete or redact the mail, while the real recipient's erasure leaves it alone
and counts it `Protected`.

The outbox maps a nullable `SubjectKey` column (64 characters)
and its index: generate the migration, which holds one `AddColumn` and one
`CreateIndex` on `mail_outbox`. A host that cannot add the column yet calls
`Ignore(r => r.SubjectKey)` in the `customize` hook; it then stores no key
and the erasure matches its mail by spelling only.

### Find the mail of a request

The dispatcher sends a mail later, outside the trace of the request that queued it.
One more model call, after the outbox is mapped, keeps the trace id of the request on
the row:

```csharp
modelBuilder.ApplyConfiguration(new MailOutboxConfiguration("mail"));
modelBuilder.ApplyTasselliMailTraceId();
```

Generate the migration: it adds the nullable column `TraceId` (32 characters) and its
index to `mail_outbox`. Apply it before you deploy the code with the call, and build
the index online on a large table. The `X-Tasselli-TraceId` that a user quotes then
leads to the mail, and `MailOutboxEntry.TraceId` leads from a mail to the logs of its
request:

```csharp
OffsetPage<MailOutboxEntry> mails = await outbox.QueryAsync(
    new MailOutboxFilter { TraceId = traceId },
    page,
    ct
);
```

- **What is stored** is the W3C trace id of the activity that is current at the
  enqueue, and nothing else of the trace. A request that was not sampled gives its id
  too. A background job gives its own, and code without a W3C activity gives none.
- **A duplicate** leaves the first row as it is, so a repeated request finds nothing
  under its own id.
- **The mail of a notification** takes the
  [id of the notification](/tasselli-dotnet/0.41.0/en/notifications#find-the-notifications-of-a-request), or
  none when that column is not mapped. A digest has many origins, so its mail has none.
  Neither takes the trace of the worker that makes it.
- **Rows without an id**, from before the call or from a node of an older version, stay
  as they are: nothing is filled in later.
- **The id stays in the host.** No header and no text of a mail carries it, and the
  entry that a renderer or a locale resolver receives has null there. The erasure
  clears it on the rows that it keeps, and it goes with the row at the end of the
  retention.
- **The search reads the whole database**, like every filter of this table, which has no
  tenant. In a shared database one id can return the mail of several tenants.
- **It is a search key, never a permission.** Unless you
  [choose whose trace context to trust](/tasselli-dotnet/0.41.0/en/observability#trust-incoming-trace-context),
  every caller can choose the trace id of its request.

Without the call nothing is stored, and a query with `TraceId` throws an
`InvalidOperationException` that names it. The call throws when a `TraceId` column of
your own is already there; without the call that column stays yours. An `IMailOutbox` of
your own must apply the filter, and an `IMailOutboxWriter` of your own must store the
id: no error says that one does not. That writer cannot see which notification a mail
comes from. Leave the id null for the mail that the notification worker makes: the
current activity there is the one of the worker.

### Attach files to a queued mail

`MailOutboxItem.Attachments` takes the same `MailAttachment` records
as a direct send (see [attachments](/tasselli-dotnet/0.41.0/en/connected-mail#attachments) for the
allowlist, file names and limits). Inside the transaction that closes the
period, with the PDF and the CSV export of that revision stored in the same
transaction:

```csharp
var item = new MailOutboxItem("reports", "report.ready", contact.Email, model)
{
    CorrelationKey = $"report:{report.Id}:{report.Revision}",
    Attachments =
    [
        MailAttachment.FromReference("R-2026-0142.pdf", "application/pdf",
            new("report.pdf", report.Id, report.Revision, pdf.Length, pdf.Sha256Hex)),
        MailAttachment.FromReference("R-2026-0142.csv", "text/csv",
            new("report.csv", report.Id, report.Revision, csv.Length, csv.Sha256Hex)),
    ],
};
await writer.EnqueueAsync(item, db, ct);
await db.SaveChangesAsync(ct);
```

Register `AddTasselliMailAttachments` when you change the allowlist or the
bounds, and your `IMailAttachmentSource` for references:

```csharp
builder.Services.AddTasselliMailAttachments(options =>
{
    options.MaximumTotalBytes = 20 * 1024 * 1024;
});
builder.Services.AddSingleton<IMailAttachmentSource, ReportAttachmentSource>();
```

- **By value or by reference.** `MailAttachment.FromContent` stores the bytes in
  the encrypted model payload, up to 8 MiB for one item
  (`MailAttachment.MaximumStoredContentBytes`); the whole payload must still fit
  `MaximumPayloadBytes`, 12 MiB by default, which leaves about 7 MiB for files
  next to a 1 MiB model and 4 MiB of images. Larger files go by reference. A
  reference stores only `(kind, record id, revision)`, the length and the
  SHA-256, and your source returns the bytes when the mail is sent.
- **Durable before the row.** The dispatcher may claim the row a moment after
  the commit, so store the referenced bytes in the same transaction or commit
  them first.
- **Writer refusals.** `EnqueueAsync` throws `MailAttachmentException` with
  `NotAllowed` when the attachments break the policy (count, names, media types,
  limits, references) and with `TooLarge` when the by-value bytes pass 8 MiB.
  With an `ITenantDatabaseRouter` registered it also throws
  `InvalidOperationException` when the router does not know the context, because
  the item must record the database it was written to.
- **Resolution.** The dispatcher resolves references after rendering and before
  the item moves to `Submitting`, as a `Prepare` failure, so a resolution failure
  is never an unknown outcome. The rendered payload holds no attachment bytes, so
  every attempt resolves again and the digest pins them: a retry, a resend or a
  requeue sends the bytes pinned at enqueue, or nothing. If the stored report
  changed after enqueue the item fails with `AttachmentMismatch`; if the mail
  does not fit the sender's transport it fails with `MessageTooLarge`.
- **Memory.** Referenced bytes are held in memory while the mail is sent,
  within the node-wide `MailAttachmentOptions.MaximumInFlightBytes` budget (256
  MiB by default). An item that cannot get memory waits at most half its
  remaining lease and then goes back to `Pending`, due after `PollInterval`,
  without spending an attempt. The peak per item is higher than its reserved
  length: composing the MIME adds base64 copies, roughly three times the
  attachment bytes in all, so leave headroom above `MaximumInFlightBytes`.
- **Previews and erasure.** The preview holds the rendered body only and never
  lists or stores attachments. See [erase a subject's mail](/tasselli-dotnet/0.41.0/en/background-work#erase-a-subjects-mail).

The failure reasons stored on the row and passed to the observer are
`AttachmentNotAllowed`, `AttachmentMissing`, `AttachmentMismatch`,
`AttachmentTooLarge` and `AttachmentUnavailable`, next to the existing ones.
`MailFailure` gains no value, so a custom classifier that switches on it keeps
its behaviour.

### Deduplicate and supersede

- **Deduplication.** An item with a `DeduplicationKey` also writes a marker. A
  second item with the same key returns `Duplicate`. A marker can stand for
  several mails: `AddMarkerAsync(key, db)` writes one without an item, and
  `ExistingMarkersAsync(keys, db)` reads which keys already exist and returns
  them as you spelled them, so a case-insensitive collation never makes a later
  insert collide. Stored markers match by the column collation, and markers
  added but not yet saved match without case. A
  concurrent duplicate surfaces as a `DbUpdateException` from your
  `SaveChanges`; on PostgreSQL that aborts your transaction, so retry the whole
  transaction or use `EnqueueAndSaveAsync`, which reports the race as
  `Duplicate`. Markers are never purged unless you set `MarkerRetention`.
- **Supersede.** Items that share a `SupersedeKey` replace each other until one
  is submitted. Exactly one survives: the newest by creation time, then by id in
  the database's own Guid order. Enqueueing inside a transaction supersedes
  older Pending items at once; the dispatcher checks again before it sends and
  before it records any failure.

### What the dispatcher does

Each poll claims up to `BatchSize` due items with one conditional update per
row, so several dispatchers on several nodes can share the table. For each item
it renders once, stores the encrypted result, moves the item to `Submitting`
and submits. Every later attempt sends the same content.

The locale resolver and the renderer have 30 seconds together for each item. Then
their token is cancelled and the dispatcher goes on without them: the item ends
`Failed` with `RenderFailed`, without a retry, and the others are sent. The Scriban
renderer stops a template that is still running at its next step, and gives each match
of a regular expression one second.

What ends within a second after the limit still counts. A mail returned then is sent,
and an error goes to the [classifier](/tasselli-dotnet/0.41.0/en/background-work#classify-failures). The
default one retries a database, timeout or I/O error, such as the one of a query that
the token stopped: the item is rendered again after its back-off, up to `MaxAttempts`
times and for up to 30 seconds each.

A slow text of one customer then holds the other items that use it: they stay
`Pending`, for every node, and spend no attempt. The items that wait have the same
database, app, sender and template, and:

- the same locale and [variant](/tasselli-dotnet/0.41.0/en/mail-templates#variants-in-the-outbox), when the
  rendering named a variant. It counts even when the time ends in a common text or
  layout that is used with it;
- the same `Context`, when no variant was named and the item has one. Give each customer
  a value of its own, because customers with the same value wait together.

Any other text may belong to everybody and is never held: each slow item takes its own
30 seconds, and the mail behind it is sent after them.

The first wait is one minute and each further one in a row lasts twice as long, up to
one hour; each node counts for itself. After a wait up to `Parallelism` items are tried
together. A rendering that ends in time but takes more than five seconds is sent, and
its text waits for one minute, which does not make the next wait longer. A faster one
makes the next wait a minute again, and so does an hour after the end of the last wait.

So each slow text delays the mail of the others by about 30 seconds each time, and
several slow texts of one customer add up. The mail that shares a held text waits for
the whole time, once for each slow item. A text that you correct is used when its wait
ends. The node logs one warning for each wait, with the template key and the item id. A
slow preview holds only the previews of its text.

Your own `IMailOutboxRenderer` or `IMailOutboxLocaleResolver` must observe its token.
One that ignores it runs on in the background, in a service scope that only the two of
them share, and what it returns is dropped. Until it ends:

- its variant is not rendered again, not even after its wait; when it named none, no
  item with the same sender and template is;
- once four texts of one sender are in this state, nothing more is rendered for that
  sender in that database and app, and once sixteen of the node are, nothing more is
  rendered at all. Previews count only for the sixteen. Each case logs one warning with
  the item ids and the template keys. Items already rendered are still sent.

The same holds while the services of that scope take longer than the 30 seconds to
close, but a mail that was rendered in time is sent.

A row that already has a `RenderedPayload` is not rendered, even when it was
inserted that way, so a check inside a custom `IMailOutboxRenderer`, such as a
limit per recipient, does not run for it. Both payloads of a row are encrypted
with the mail protection key and bound to its id, so only code that can use that
key can produce them. Give a less trusted process that inserts rows no access to
the key. If it must enqueue mail itself, it needs the key for the model: then
have the database refuse any insert or update by that process that stores a
non-null `RenderedPayload`. Do not deny the column itself, because enqueueing
writes null to it.

Items a stopped node left behind are recovered once their `Lease` ends: a leased
item is claimed again, and a `Submitting` one becomes an unknown outcome. The
dispatcher looks for them when it starts and then every 30 seconds, at the first
poll after that, so a recovery can start up to 30 seconds later than the next
poll. While more of them wait it looks again with every batch, and it claims
them before the pending items. A failed look is retried at the next poll, then
every 30 seconds while it keeps failing. `DispatchOnceAsync` always looks.

| Result | Item state | Observer |
| --- | --- | --- |
| Accepted by the transport | `Accepted`; payloads are deleted | none |
| Retry with attempts left | `Pending` after a back-off | none |
| Fail, or Retry with no attempts left | `Failed` | `OnFailedAsync` |
| Unknown outcome | `UnknownOutcome` | `OnUnknownOutcomeAsync` |
| A newer item with the same supersede key | `Superseded` | none |

The back-off doubles from `BackOffBase` up to `BackOffMax`, with 20% jitter,
and honours a Retry-After up to `MaxRetryAfter`. A 429, an SMTP 421 or an
explicit Retry-After pauses that sender on the node; other senders continue (with
the tenant dispatcher, the pause holds for that sender in that database).
Every submission attempt writes one delivery log row.

One sender does not hold the places of the others. A sender is the `Sender` of the
item, a connected mailbox, or the system transport when it is null:

- **Turns.** A batch takes one item of each sender, then a second one of each, and so
  on, and sends them in that order. A sender alone still fills the batch. When long
  backlogs of connected mailboxes fill the read of the due items, up to 9 more reads
  look past them for other senders. The backlog of the system transport is not looked
  past: use a [lane](/tasselli-dotnet/0.41.0/en/background-work#keep-places-for-urgent-mail) for the mail that
  cannot wait behind your own newsletter.
- **Timeouts.** After three sends in a row that ran out of time, the sender is paused
  on the node for `BackOffBase`, and each further timeout doubles the pause, up to 5
  minutes or `MaxRetryAfter` when that is shorter. With a higher `Parallelism` the sends
  already under way count too, so the first pause can be longer. Any other answer of
  the server starts the count again. The items that wait spend no attempt.
- **What still waits.** A batch ends with its slowest send, so a server that answers
  just before `SubmitTimeout` slows the others without a pause. Lower `SubmitTimeout`
  or raise `Parallelism` when customers connect servers of their own.

### Keep places for urgent mail

The dispatcher takes the items due first, so a security notice queued after a large
newsletter waits for all of it. A lane keeps places in every batch for the items you
name by template key or app id:

```csharp
builder.Services.AddTasselliMailOutbox<AppDbContext>(options =>
{
    options.MessageIdDomain = "mail.example.com";
    options.DefaultFrom = "Example <noreply@example.com>";
    options.Lanes.Add(new MailOutboxLane
    {
        TemplateKeys = { "password.reset", "security.alert" },
        Reserved = 3,
    });
});
```

- **Which items.** An item belongs to a lane when its app id is in `AppIds` or its
  template key is in `TemplateKeys`. An item of two lanes waits in both, takes one
  place and is sent once.
- **Places.** With `BatchSize` 10 and the lane above, a batch takes up to 3 notices
  and up to 7 other items, in each group the expired leases first and the senders in
  turns, and sends the notices first. The places one group does not need go to the other, so a backlog on
  either side never holds back the other. An item of no lane is always sent: the
  `Reserved` places of all the lanes add up to less than `BatchSize`, or the start
  fails.
- **How long a notice waits.** `Reserved` counts places in a batch, not sends at the
  same time. A new notice waits for the batch in progress, at most about
  `ceil(BatchSize / Parallelism)` times `SubmitTimeout` plus rendering and attachment
  reads, and then for the notices due before it. A lower `BatchSize` or a higher
  `Parallelism` shortens that wait.
- **Pauses.** A sender that is throttled or times out is paused in every lane, so a pause of the system
  transport holds its notices too. Give urgent mail its own `Sender` when the bulk
  mail can exhaust the provider's limit. The items of a paused sender are not read
  until the pause ends, so a long backlog of theirs leaves no place empty.
- **Changes and deploys.** The row stores nothing about lanes: they need no
  migration and apply to mail already in the queue. Each claim is still one
  conditional update per row, so nodes with different lanes never send an item twice.
- **Tenant databases.** The tenant dispatcher applies the lanes to each database's
  batch.

Each lane adds one read to every batch, and a second one to a batch that also looks
for expired leases. The read of the due items follows the `(State, DueUtcTicks)`
index and checks the app id and the template key of each row until it has enough, so
a lane with little mail reads through the whole due backlog. In the same way, looking
past the backlog of a paused sender or of a busy connected mailbox reads through that
backlog, so send a very large mailing in parts with `NotBefore`.

Name the urgent mail in a lane, not the bulk mail. With the bulk in a lane, the read
of all the other mail goes through that backlog instead, and an index does not help
it, because it looks for the rows that match no lane.

If your backlogs grow large, add an index on the column your lanes name and generate
the migration. A lane that names both app ids and template keys needs one index for
each column:

```csharp
modelBuilder.ApplyConfiguration(new MailOutboxConfiguration("mail", customize: b =>
    b.HasIndex(r => new { r.State, r.TemplateKey, r.DueUtcTicks })));
```

On SQL Server without `READ_COMMITTED_SNAPSHOT`, a lane with little mail can also
wait for transactions that have enqueued items and are not committed yet, because
its read reaches the newest due rows. A read that times out ends the batch for every
lane, with an error in the log, and a later poll tries again.

### Classify failures

`IMailFailureClassifier` sees every error with its stage (`Prepare`, `Render`
or `Submit`), except a [refusal by the renderer](/tasselli-dotnet/0.41.0/en/background-work#refuse-a-mail-while-rendering),
and decides `Retry`, `Fail` or `Unknown`. The default classifier
retries database, timeout and I/O errors while rendering and a missing
template, fails other render errors, a regular expression that ran out of time
included, and unreadable payloads, keeps a transport
`UnknownOutcome` unknown, fails `Rejected` and `MessageTooLarge`, and retries
every other transport failure. It also fails an attachment that is not
allowed, does not match its digest or is too large, retries one that the source
cannot return yet (`AttachmentUnavailable`), and retries a missing one only on the
item's first attempt (`AttachmentMissing`), unless no `IMailAttachmentSource` is
registered, which fails at once.

A `MailSubmissionException` with `Hold` set, other than `UnknownOutcome`, means
that the mail waits for a person, as for a
[consent that ended](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#when-a-consent-ends). The default
classifier tries it again every 15 minutes, or every `MaxRetryAfter` when that is
shorter, without spending an attempt, and only the first of these tries is logged. A classifier of your own does the same with
`MailFailureVerdict.SpendsAttempt = false`; one that ignores `Hold` treats the
failure as any other.

After the item reached `Submitting`, the dispatcher accepts a `Retry` only for
an error known to mean that nothing was sent:

- a `MailSubmissionException` whose `Failure` is `Unavailable`,
  `InvalidConfiguration`, `AuthenticationRequired`, `AccessDenied`,
  `Throttled`, `Rejected` or `MessageTooLarge`.

Any other verdict after submission started, a `Fail` or an invalid value
included, becomes `Unknown`, so a custom classifier cannot weaken the no-resend
default. A bare `OperationCanceledException` is unknown too: an HTTP timeout
can fire after the message left. A transport that knows nothing was sent throws
a `MailSubmissionException` with one of the failures above. A verdict with no
reason, an undefined decision or a negative delay is replaced by the default
classifier's verdict, and an unknown verdict's `RetryAfter` delays an automatic
resend.

### Refuse a mail while rendering

A custom `IMailOutboxRenderer` that must not send an item, because the recipient
is over a limit or the address is blocked, throws `MailOutboxRejectedException`
with a short code. Register it after `AddTasselliMailOutbox`:

```csharp
public sealed class LimitedRenderer(
    TemplateMailOutboxRenderer templates,
    RecipientLimits limits
) : IMailOutboxRenderer
{
    public async Task<MailOutboxRendering> RenderAsync(
        MailOutboxEntry entry,
        JsonElement model,
        string? locale,
        ImmutableArray<MailInlineImage> itemImages,
        CancellationToken ct
    )
    {
        if (!await limits.AllowsAsync(entry.Id, entry.Recipient, ct))
        {
            throw new MailOutboxRejectedException("RecipientLimit");
        }
        return await templates.RenderAsync(entry, model, locale, itemImages, ct);
    }
}
```

```csharp
builder.Services.AddScoped<TemplateMailOutboxRenderer>();
builder.Services.AddScoped<IMailOutboxRenderer, LimitedRenderer>();
```

- **Final.** The item ends `Failed` on that attempt. It is not retried, and the
  registered classifier is not asked. The payloads are deleted, the observer gets
  `OnFailedAsync` with the code as `Reason` and no `Failure`, and the delivery log
  gets one `Failed` row with the code in `Error`.
- **Where it counts.** Thrown by the renderer or by an `IMailOutboxLocaleResolver`,
  directly or as the inner exception of another error, such as one of a template
  engine. Thrown while sending, it is an ordinary error.
- **The code** has 1 to 64 ASCII letters, digits, `.`, `-` or `_`; anything else,
  an address included, is an `ArgumentException`. The dispatcher's log line
  carries the item id and the state, not the recipient.
- **Precedence stays the same.** When a newer item with the same supersede key
  exists, the item ends `Superseded` and the observer is not called. When an
  earlier attempt has an unknown outcome, the mail may have been delivered: the
  item ends `UnknownOutcome` with the code, and the observer gets
  `OnUnknownOutcomeAsync`.
- **Count by `entry.Id`, not by call.** A stored rendering is sent as it is, so a
  retry after a failed submission does not ask the renderer again. It is asked again
  when a render error is retried, when the text of the item had to wait, when the node
  stopped before the rendering was stored and, with previews on, once after the send. A
  rejection for the preview only skips the preview.

### Handle unknown outcomes

By default an unknown outcome is never resent. An operator can call
`RequeueUnknownAsync(id)` to send it again with the same Message-ID, or
`AbandonUnknownAsync(id)` to mark it `Failed`. A requeue after the payload aged
out returns `PayloadPurged`.

`ResendUnknownOutcome = true` resends automatically while attempts remain,
with the same Message-ID and the same stored content. Each attempt still logs
`UnknownOutcome`, and an item that runs out of attempts stays `UnknownOutcome`.
An item that ever had an unknown attempt never ends `Failed`. The residual risk
of this option:

- A receiver may get the mail twice. Deduplication by Message-ID is not
  guaranteed by any mailbox provider.
- A node that is slow but alive can be outlived by its lease, and another node
  may resend in parallel. `Lease` must be at least twice `SubmitTimeout` plus ten
  times `MailAttachmentOptions.SourceTimeout` plus `MaxClockSkew`, which makes this
  rare, not impossible.
- Microsoft Graph keeps the caller's Message-ID on the wire (verified with a
  live canary). The Gmail API path is not verified; the log stores the
  provider message id either way.

After a restore of the database, the [recovery](/tasselli-dotnet/0.41.0/en/recovery-after-restore#held-mail) holds as
`UnknownOutcome` the mail that may already have been sent.

### Observe failures

`IMailOutboxObserver` receives `Failed` and `UnknownOutcome` items inside the
dispatcher's transaction. Add tracked changes to the given context; the
dispatcher saves and commits them with the item's state and log row. If the
observer throws, the state is committed without it and the call is delivered
again during maintenance, so the observer runs at least once. After
`MaxObserverAttempts` failed calls (10 by default) the call is dropped and only
the item id is logged. A superseded item is never delivered, including one
superseded between its claim and its submission.

A custom `IMailOutboxRenderer` must take every secret from the model it
receives. The preview leak check only knows the values in that model, so a
value the renderer loads from elsewhere is never searched for.

### Read and map the delivery log

`IMailDeliveryLog` stores one row per attempt with `Accepted`, `Failed` or
`UnknownOutcome`, and queries it newest first, 100 rows per page at most.
`Transport` holds `MailTransportNames.Smtp`, `Graph` or `Gmail`, or the name a
custom transport sets. Text is truncated to the lengths you map.

An existing table can be mapped in place. Rename columns, convert ticks with
`TicksAsDateTimeOffset` (SQL Server and PostgreSQL only) and `Ignore()` the
optional columns you do not want; filtering on an ignored column throws.

```csharp
modelBuilder.ApplyConfiguration(new MailDeliveryLogConfiguration(
    "mail", "EmailRows", optionalIndexes: false, customize: b =>
    {
        b.Property(r => r.Recipient).HasColumnName("ToEmail");
        b.Property(r => r.TemplateKey).HasMaxLength(50);
        b.Property(r => r.Locale).HasMaxLength(5);
        b.Property(r => r.Status).HasConversion<byte>().HasColumnType("tinyint");
        b.Property(r => r.AttemptedUtcTicks).HasColumnName("CreatedAt")
            .HasConversion(MailDeliveryLogConfiguration.TicksAsDateTimeOffset);
        b.HasIndex(r => r.AttemptedUtcTicks).HasDatabaseName("IX_EmailRows_CreatedAt");
        b.Property(r => r.OutboxItemId).HasColumnName("OutboxMessageId");
        b.Property(r => r.Transport).HasConversion(transportCode).HasColumnType("tinyint");
        b.Ignore(r => r.AppId);
        // Ignore the other optional columns the table does not have.
    }));
modelBuilder.ApplyConfiguration(new MailOutboxMarkerConfiguration(
    "mail", "MailDeliveryKeys", b =>
    {
        b.Ignore(r => r.ItemId);
        b.Ignore(r => r.ExpiresUtcTicks);
        b.Property(r => r.CreatedUtcTicks).HasColumnName("CreatedAt")
            .HasConversion(MailOutboxMarkerConfiguration.TicksAsDateTimeOffset);
    }));
```

When the outbox and the log appear in one `UNION` query, map their tick
columns with the same converter on both sides. A converted column on one side
and a plain `bigint` on the other translates, but fails on the server.
`DueUtcTicks` and `LeaseExpiresUtcTicks` must stay ticks on SQLite; otherwise
the dispatcher throws before it claims anything.

### Store redacted previews

Previews are off by default. With `MailPreviewOptions.Enabled`, the dispatcher
renders each accepted mail again with a masked model and stores the result
encrypted for `RetentionDays`. `IMailPreviewReader.ReadAsync(itemId)` returns
it. Masking fails closed:

- every value under a property whose name contains one of `SecretNameParts`
  (`url`, `link`, `href`, `token`, `code`, `secret`, `password`, `pass`,
  `passcode`, `pin`, `key`, `otp`, `verification`, `reset`, `invite`). It
  becomes `MaskedText` for the locale, `[redacted]` by default;
- every string containing `://` or starting with `tel:`, `sms:`, `data:`,
  `javascript:`, `mailto:` or `www.`, whole and wherever it is. Inside `href`
  and `src` it becomes `MaskedLinkValue` (`#`); in visible text it becomes
  `MaskedLinkText` for the locale.

Other strings are kept. The preview is refused when a masked value, or a part
of one, still appears in it. The parts come only from masked link values and
secret-named values: each piece of 16 or more characters with a digit, split
on `/`, `?`, `&`, `=`, `#`, `:` and whitespace. The search covers the raw,
HTML-encoded, URL-encoded and JSON-escaped forms, and the HTML- and URL-decoded
content, ignoring case. Mail addresses and `mailto:` values are masked but not
searched for, because recipient addresses legitimately appear in bodies.

The residual risk: a secret or a short code in a free-text member whose name
matches no `SecretNameParts` entry is neither masked nor searched for, and a
value derived from a secret, such as a substring, is not detected. Name such
members accordingly, or add their names to `SecretNameParts`. The `pin` part
also matches names such as `Shipping`; remove it if that masks too much.

Personal data is masked too, by default. With
`MaskPersonalData` (true unless you set it false), every value under a
property whose name contains one of `PersonalNameParts` (`name`, `email`,
`phone`, `address`, `recipient`, `user`) becomes the masked text, and so does
each such value and each of the item's own addresses (recipient, sender, Cc,
Bcc, Reply-To, with their display names) wherever it still appears after
rendering. Personal values never refuse a preview: names often occur in the
template text too, so they are replaced, not searched for. Names typed into the
template, values under a property that matches no part, and values derived
from one (a first name split from a full name) are not masked. Narrow or extend
`PersonalNameParts` instead of switching the feature off. A host that sets
`MaskPersonalData = false` stores the addresses and personal values encrypted
in new previews; a [subject erasure](/tasselli-dotnet/0.41.0/en/subject-erasure)
then has to anonymize them, with the gaps it lists, so state the choice in your
records of processing. Stored previews stay as stored until
they expire. Retention is unchanged.

### Erase a subject's mail

`AddTasselliMailErasure<TContext>()` adds the outbox, the delivery log, the
markers and the previews to the [subject erasure](/tasselli-dotnet/0.41.0/en/subject-erasure). Rows are
found by the subject's account key and, when they carry no key, by the exact
recipient spellings the request names; a row keyed to another subject is never
touched and is counted in `Protected`. Unsent rows are
deleted. Sent and possibly sent rows keep their retention: the recipient
becomes `erased@erased.invalid`, both payloads go (so an `UnknownOutcome` row
can never be sent again, and `RequeueUnknownAsync` answers `PayloadPurged`),
the account key is cleared, and every non-null `LastError`, `Error` and
`ProviderErrorCode` becomes `erased:<ErasureId>`, like the rendered `Subject` in the
delivery log. The [trace id](/tasselli-dotnet/0.41.0/en/background-work#find-the-mail-of-a-request) of the
request is cleared.
What you wrote on the item goes too: `CorrelationKey`, `Context`,
`SupersedeKey` and `DeduplicationKey` become null, and so does the `CorrelationKey`
of the delivery log, so neither table can be searched by them any more. The marker of
each of these items is deleted, found by its `ItemId` or, in a table that does not map
it, by the `DeduplicationKey` of the item. When neither is mapped, the marker stays and
is yours to clear, like the shadow columns you added. A completed row is never cancelled
or abandoned, so its retention deadline does not move. Rows in flight are left for a retry after
the lease. Queued mail of other recipients loses the subject's Cc, Bcc and
Reply-To entries and is still sent, and keeps its attachments. An observer
redelivery of a redacted row sees the placeholder as recipient, and no correlation
key or context.

Deleting or redacting a row removes its by-value attachment bytes with the
payload. The erasure does not read file names or by-value bytes: a file in another
recipient's queued mail that mentions the subject stays until that row is sent and
purged after `CompletedRetention`. Referenced bytes belong to your product, so your
own participant erases them. With one database per tenant, register
`AddTasselliTenantMailErasure()` instead: it runs these steps on every database of
the router and reports one entry per database, for example `mail:3`, under the
participant `tasselli.mail`. A database that fails is reported `Failed` and the
next one still runs; rerun the erasure with the same `ErasureId`. Start fails when
`AddTasselliMailErasure<TContext>` is registered as well, and when it is registered
next to `AddTasselliTenantMailOutboxDispatcher`, which would leave the other tenant
databases unerased.

### Options

| Option | Default | Rule |
| --- | --- | --- |
| `MessageIdDomain` | required | host name |
| `DefaultFrom` | required by the dispatcher | |
| `BatchSize`, `Parallelism` | 10, 1 | 1-100, 1-16 |
| `Lanes` | empty | at most 8, each with up to 32 app ids and 32 template keys; `Reserved` at least 1, in all less than `BatchSize` |
| `PollInterval`, `SubmitTimeout` | 5 s, 60 s | |
| `Lease`, `MaxClockSkew` | 10 min, 30 s | `Lease` at least `2 * SubmitTimeout + 10 * SourceTimeout + MaxClockSkew`, 7.5 min with the defaults; at most 1 h |
| `MaxAttempts` | 6 | 1-50 |
| `BackOffBase`, `BackOffMax`, `MaxRetryAfter` | 30 s, 1 h, 1 h | 24 h or less |
| `ResendUnknownOutcome` | false | |
| `CompletedRetention`, `UnknownPayloadRetention` | 30 d, 7 d | |
| `MarkerRetention`, `DeliveryLogRetention` | null (never purge) | 1-3650 d when set |
| `MaximumModelBytes`, `MaximumPayloadBytes` | 1 MiB, 12 MiB | payload 6-16 MiB |
| `ProtectionAuthority` | `mail` | |
| `MaintenanceInterval`, `PurgeBatchSize` | 5 min, 500 | `PurgeBatchSize` also sizes the erasure batches |
| `MaxObserverAttempts` | 10 | 1-100 |

An `UnknownOutcome` item keeps its payload for `UnknownPayloadRetention`, so it
can be requeued, and is purged with the other completed items after
`CompletedRetention`.

`MailOutboxOptions` validates `Lease` against the configured
`MailAttachmentOptions.SourceTimeout`, 30 seconds by default. The memory wait
lasts up to half of the remaining lease, and the reads come after it, so even at
the minimum valid `Lease` a slow source can let the lease expire before the item
moves to `Submitting`. That move is conditional on a live lease, so it refuses
safely: nothing is sent twice, the item is claimed again later and that attempt
is spent. Raise `Lease` when your attachment sources are slow.

### Isolation and connection pools

Each claim and mark is one statement keyed by the item id and its lease token,
so correctness does not depend on the isolation level. A pooled SQL Server
connection left at `SERIALIZABLE` by other code keeps the statements correct
but can hold range locks longer and cause deadlocks; the dispatcher treats a
lost claim as skipped and retries a mark up to three times.

The dispatcher holds no connection while it renders or sends a mail, and its own
statements use at most `Parallelism` connections at a time (1 by default, at most 16).
It still shares the pool with your requests, so requests that use up the pool can
delay a mark after a send. To keep the two apart, register the dispatcher with a context
type of its own over the same database, whose connection string differs. The provider
then gives it another pool:

```csharp
public class AppDbContext : DbContext
{
    public AppDbContext(DbContextOptions<AppDbContext> options) : base(options) { }
    protected AppDbContext(DbContextOptions options) : base(options) { }
    // OnModelCreating maps the outbox, as above.
}

public sealed class MailDispatchDbContext(DbContextOptions<MailDispatchDbContext> options)
    : AppDbContext(options);
```

```csharp
string mail = new NpgsqlConnectionStringBuilder(connectionString)
{
    ApplicationName = "app-mail",
    MaxPoolSize = 5,
}.ConnectionString;
builder.Services.AddDbContextFactory<MailDispatchDbContext>(options => options.UseNpgsql(mail));
builder.Services.AddTasselliMailOutbox<AppDbContext>(configureOutbox);
builder.Services.AddTasselliMailOutboxDispatcher<MailDispatchDbContext>();
```

- This replaces `AddTasselliMailOutboxDispatcher<AppDbContext>()`. With both, one of the
  two dispatchers still uses the shared pool.
- Keep the largest size of the pool at `Parallelism` or above.
- `IMailOutbox`, `IMailPreviewReader` and the erasure stay on `AppDbContext`, and
  migrations too: pass `--context AppDbContext` to `dotnet ef`. The dispatcher writes the
  delivery log and the previews through its own context, which maps them because it
  derives from yours.
- Only the statements of the dispatcher move. The templates, your renderer, attachment
  source and other services use the context they ask for.
- An `IMailOutboxObserver` gets the context of the dispatcher. What you registered for
  `AppDbContext` does not reach the other type. If the observer writes audited records,
  add `UseTasselliAuditTrail(provider)` to the options of the new context, not a second
  `AddTasselliAuditTrail`, which would list the same chains twice. If it writes
  [rows of a tenant](/tasselli-dotnet/0.41.0/en/tenant-isolation#what-the-rows-enforce), also call
  `AddTasselliTenantRows<MailDispatchDbContext>()`.
- With one database for all tenants, the dispatcher has no tenant when it saves, whichever
  context it uses. An observer that writes rows of a tenant therefore saves them itself,
  inside the tenant; the save is part of the dispatcher's transaction. If it only adds
  them, the save fails and counts as a failed call of the observer. Here your code put
  the tenant id in the `Context` of the item:

  ```csharp
  public Task OnFailedAsync(MailOutboxOutcome outcome, DbContext context, CancellationToken cancellationToken) =>
      tenants.RunAsync(outcome.Context!, async token =>
      {
          context.Add(new Complaint { Reason = outcome.Reason });
          await context.SaveChangesAsync(token);
      }, cancellationToken);
  ```

- Count the new pool in [the connection limit](/tasselli-dotnet/0.41.0/en/production#database-connections):
  call `AddTasselliConnectionLimitCheck<MailDispatchDbContext>()` too.
- `AddTasselliTenantMailOutboxDispatcher` has no such option. It opens each database
  with the connection of its tenant, so it shares the pool of that tenant only.

`ProbeKeyRingAsync(sampleSize)` decrypts stored payloads. Run it before you
change the Data Protection application name, certificate or key storage; an
unreadable payload fails its item with `PayloadUnreadable`.

### Give the outbox its own key ring

The outbox protects its payloads and previews with the registered
`IBinarySecretProtector`, like the other modules. `AddTasselliMailOutboxProtector`
gives it another one, for example over a key ring that only the processes that
handle mail can open:

```csharp
builder.Services.AddTasselliMailOutboxProtector(_ =>
    new DataProtectionSecretProtector(
        DataProtectionProvider.Create(
            new DirectoryInfo("/var/lib/app/mail-keys"),
            protection => protection
                .SetApplicationName("app-mail")
                .ProtectKeysWithCertificate(mailCertificate)
        )
    )
);
```

The writer, both dispatchers, `IMailOutbox`, `ITenantMailOutbox`, the previews and
the mail erasure then use it, and every other module keeps the registered one. That
one stays required, also in a process that only handles mail. Register the same
outbox protector in every process that enqueues, dispatches, reads previews or
erases mail. Code that builds `EfMailOutbox`, `EfMailPreviewStore` or
`MailOutboxDispatcher` with `new` passes it as `outboxProtector`: without it they use
the registered one, and a dispatcher that differs from the writer ends each item
`Failed`. Tasselli does not check the storage of this key ring, as
`AddTasselliDataProtection` does for the main one: keep the keys encrypted, on
storage that all those processes share and that survives a deploy.
`ProtectionAuthority` is not a substitute: it separates purposes inside one key
ring.

Tasselli never tries a second key, so what another protector wrote is unreadable.
Drain the outbox before you switch, in either direction:

1. Stop everything that enqueues and let the dispatcher send the rest. Send or
   cancel the items that wait for a `NotBefore`, and requeue or abandon the
   `UnknownOutcome` ones, which keep their payload.
2. Check that no payload is left: `ProbeKeyRingAsync(1)` returns `Sampled` 0, on
   every tenant database.
3. Delete the rows of `mail_previews`, or wait until they expire. A preview the new
   protector cannot open reads as null and leaves a subject erasure `Incomplete`.
4. Stop every process and start them all with the new protector. A rolling deploy
   mixes the two.

An item that was not drained ends `Failed` with `PayloadUnreadable`, its payloads
are deleted and the mail is lost.

### Dispatch the outbox of every tenant database

A host with one database per tenant writes the outbox
row inside the tenant transaction, because `IMailOutboxWriter.EnqueueAsync`
works on any context. `AddTasselliTenantMailOutboxDispatcher<TContext>` sends
those rows: it passes every database of the
[tenant catalog](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant) with
`TenantDatabasePasses`, as the notification dispatcher does. Apply
`MailOutboxConfiguration` and the marker mapping to the tenant context that the
dispatcher opens.

```csharp
builder.Services.AddTasselliMailOutbox<TenantDb>(options =>
{
    options.MessageIdDomain = "mail.example.com";
    options.DefaultFrom = "Example <noreply@example.com>";
});
builder.Services.AddTasselliTenantMailOutboxDispatcher<TenantDb>(options =>
{
    options.DatabaseParallelism = 4;
});
```

Use it instead of `AddTasselliMailOutboxDispatcher<TContext>`. The router lists
the account database too, so two loops would pass it: the start fails when both
dispatchers are registered. The call requires an `ITenantDatabaseRouter` and
`RequireTenantDatabaseAccess(Application)`, and `DefaultFrom`. It reuses
`MailOutboxOptions` (`BatchSize`, `Parallelism`, `Lease`, back-off, retention and
`PollInterval`) and adds:

| `MailOutboxTenantDispatcherOptions` | Default | Rule |
| --- | --- | --- |
| `DatabaseParallelism` | 4 | 1 to 256 databases passed at the same time |
| `IdleInterval` | 30 s | the ceiling of the interval, which doubles while a database finds no work; `PollInterval` to 1 day |

Each pass handles one database: it opens a context with
`router.OpenAsync(database, Application)`, claims at most `BatchSize` due items
and processes them with `Parallelism`, then runs that database's own maintenance
when its `MaintenanceInterval` is due. At the first pass after each 30 seconds it
recovers the expired rows of that database before claiming the due ones, so on an
idle database a recovery also waits for the next pass, up to `IdleInterval`. A
database whose context does not map the outbox is logged once and skipped; a
database whose pass throws is skipped for the passes' `FailureDelay`, and the
other databases continue. A database that claimed an item, or marked a full batch
of expired `Submitting` rows, is passed again at once, after the other due
databases, so one busy tenant cannot starve the rest: with `D`
databases due, one waits at most `ceil(D / DatabaseParallelism)` batch durations.
One batch lasts at most about `ceil(BatchSize / Parallelism)` times
`SubmitTimeout`, plus rendering and the attachment source calls. Polling cost grows
with the number of databases; see
[passes over every database](/tasselli-dotnet/0.41.0/en/tenant-databases#passes-over-every-database).

- **Work hint.** `AddTasselliTenantMailOutboxDispatcher` attaches a
  `TenantDatabaseWorkHintInterceptor<MailOutboxRecord>` to `TContext`, so a save
  that commits outbox rows passes that database at once on the writing node. A
  second context type, such as an account context, gets it with
  `AddTasselliTenantMailOutboxWorkHint<TOtherContext>()` after the dispatcher; for
  context options built by hand add the registered `MailOutboxWorkHintForwarder`
  as an interceptor. Other nodes rely on polling.
- **Pauses.** A throttled sender is paused per node and in memory, keyed by
  `(database index, sender)`. A pause for the system transport (no sender) is
  shared by every database, because they all use the same mailbox; a pause for a
  connection holds only that tenant's connection.
- **Connected mail.** The dispatcher gives the database index of the pass to
  `IMailConnectionAuthority`, to `IConnectedMailTransport` and to your
  `IMailAttachmentSource`; see [database index](/tasselli-dotnet/0.41.0/en/connected-mail#database-index).
  `MailOutboxEntry.DatabaseIndex` and `MailFailureContext.DatabaseIndex` carry it
  to the renderer, the locale resolver, the classifier and the observer, and
  `MailDispatchContext.DatabaseIndex` holds it for code that opens the database
  itself.
- **Suspended tenants.** Their mail, and the maintenance of their database,
  wait until they are resumed, under the age limits of the items.
- **Several nodes.** Every state change is a conditional statement, so dispatchers
  on several nodes can share a tenant database without sending twice.
- **Enqueue from outside the tenant request.** `ITenantMailOutbox.For(TenantDatabase)`
  returns an `IMailOutbox` on one database, `EnqueueAndSaveAsync` included, saving
  in a context the router opens there. Use it from a job that is not in a tenant
  scope.

```csharp
IMailOutbox outbox = tenantOutbox.For(database);
await outbox.EnqueueAndSaveAsync(item, ct);
```

Every new item records the index of the database it was written to, and the
dispatcher refuses a payload whose recorded index differs from the database it
read the row in (`PayloadUnreadable`). A payload copied between databases is never
sent, and no reference is resolved in the wrong one. On a host with one database, no
index and index 0 are the same: a mail queued before you register
`AddTasselliSingleTenantDatabase`, or a store that registers it, is still sent. Update
every host that shares the outbox before one of them does. Drain the outbox before you
add a router over several databases.

### Mail meter

The meter `Tasselli.Mailing` publishes these instruments. Tags are bounded enum
names and transport names; none carries a database index, a tenant, a sender,
an address, a reference or a file name.

| Instrument | Type | Tag | Counts |
| --- | --- | --- | --- |
| `tasselli.mail.outbox.claimed` | counter | none | Items claimed for a send attempt |
| `tasselli.mail.outbox.completed` | counter | `state` | Items that ended, by `MailOutboxState` name |
| `tasselli.mail.outbox.sender_paused` | counter | none | Sender pauses set after a failed send |
| `tasselli.mail.attachments.resolved` | counter | none | Attachments resolved by reference |
| `tasselli.mail.attachments.failed` | counter | `reason` | Attachments that could not be resolved: a `MailAttachmentFailure` name, or `Busy` when the memory budget stayed full |
| `tasselli.mail.attachments.bytes` | histogram, `By` | none | Size of each attachment resolved by reference |
| `tasselli.mail.graph.large_messages` | counter | `outcome` | Graph large mail by `Sent`, `AlreadySent` or `Failed` |
| `tasselli.mail.graph.drafts_deleted` | counter | none | Graph drafts of earlier or failed attempts that were deleted |
| `tasselli.mail.mailbox.calls` | counter | `provider` | Mailbox reading calls for a known connection |
| `tasselli.mail.mailbox.messages` | counter | `provider` | Messages listed in the pages read |
| `tasselli.mail.mailbox.bytes` | counter, `By` | `provider` | Bytes read from attachments and original messages |
| `tasselli.mail.mailbox.failures` | counter | `provider`, `failure` | Reading calls and downloads that failed, by `MailFailure` name |
| `tasselli.mail.mailbox.flows` | counter | `provider`, `outcome` | Flows that connect a mailbox |
| `tasselli.mail.mailbox.renewals` | counter | `provider`, `outcome` | Renewals of connected mailboxes |
| `tasselli.mail.mailbox.consents_ended` | counter | `provider` | Consents that a renewal found ended |
| `tasselli.mail.mailbox.revocations` | counter | `provider`, `outcome` | Tries to end the consent of a disconnected mailbox at its provider |

`AddTasselliObservability` subscribes it; a host with its own OpenTelemetry setup
adds `AddMeter("Tasselli.Mailing")`. A rising
`attachments.failed` with `Busy` says the node's attachment memory is too small for
the mail you queue; `Mismatch` says a stored revision changed after enqueue.
Logs carry the item id, the database index, the attempt, the state and exception
types, never an address, a file name or a reference.

## Calendar meter

The meter `Tasselli.Calendars` publishes these instruments of
[connected calendars](/tasselli-dotnet/0.41.0/en/connecting-calendars). No tag names a connection, a
calendar, an event or a database.

| Instrument | Type | Tag | Counts |
| --- | --- | --- | --- |
| `tasselli.calendars.calls` | counter | `provider` | Calendar reading calls for a known connection |
| `tasselli.calendars.events` | counter | `provider` | Events returned by the windows read |
| `tasselli.calendars.failures` | counter | `provider`, `failure` | Calendar reading calls that failed, by `CalendarFailure` name |
| `tasselli.calendars.publish_calls` | counter | `provider` | Calendar publishing calls for a known connection |
| `tasselli.calendars.publish_failures` | counter | `provider`, `failure` | Calendar publishing calls that failed, by `CalendarFailure` name |
| `tasselli.calendars.flows` | counter | `provider`, `outcome` | Flows that connect calendars |
| `tasselli.calendars.renewals` | counter | `provider`, `outcome` | Renewals of connected calendars |
| `tasselli.calendars.consents_ended` | counter | `provider` | Consents that a renewal found ended |
| `tasselli.calendars.revocations` | counter | `provider`, `outcome` | Tries to end the consent of disconnected calendars at their provider |

The instruments of reading and publishing tag `provider` with the `CalendarProvider`
name, the others with the id of your provider. `AddTasselliObservability` subscribes the
meter; a host with its own OpenTelemetry setup adds `AddMeter("Tasselli.Calendars")`.

The background pass of `AddTasselliCalendarGrants` runs on each node, at start and
every five minutes. It revokes the consents of disconnected calendars and renews those
not renewed for 30 days.

## Render reviewed templates

ITemplateRenderer accepts reviewed Scriban text and JSON data. Unknown variables
fail, HTML-mode strings are escaped and output/execution bounds apply. It does not
expose arbitrary CLR services or filesystem includes. Reviewed HTML remains trusted
content; this adapter is not a hostile-template sandbox. When its token is cancelled,
rendering stops at the next step of the template, and each match of a regular
expression has one second: pass a token that ends in time when you call it outside the
mail outbox. The call blocks its thread meanwhile, and one step that searches a very
long text can take some seconds more.

## Understand SMTP success

IMailTransport.SubmitAsync reports SMTP acceptance, not inbox delivery. Required
STARTTLS is the default; implicit TLS is explicit. Cleartext to a named trusted relay and relaxed certificate validation require
separate explicit per-connection policies; neither is an automatic fallback.
Keep strict validation for normal provider connections. See
[SMTP trust and certificate policy](/tasselli-dotnet/0.41.0/en/connected-mail#smtp-certificate-policy)
and [runtime configuration](/tasselli-dotnet/0.41.0/en/secret-protection).

Use a stable MessageId for traceability, but do not promise exactly-once delivery
from MessageId alone. A disconnect after server acceptance creates an uncertain
outcome; the worker must preserve that uncertainty.

For an end-to-end setup path, follow [outgoing mail](/tasselli-dotnet/0.41.0/en/mail-setup).

Next: [Cronos API](/tasselli-dotnet/0.41.0/en/api.tasselli.scheduling.cronos),
[MailKit API](/tasselli-dotnet/0.41.0/en/api.tasselli.mailing.mailkit) and
[template API](/tasselli-dotnet/0.41.0/en/api.tasselli.templating.scriban).
