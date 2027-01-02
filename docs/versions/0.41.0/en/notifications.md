# Notifications

Notifications give each person an inbox per
product scope with an unread count, mail that is immediate or collected into a
digest, a realtime nudge when something new arrives, a push to their phones and
browsers if you turn it on, preferences per type and channel, and a one-click unsubscribe in every mail a person can opt out of.
Tasselli stores and delivers them; your product decides who is notified, what
the text says and how the inbox looks.

This guide follows the order in which you build it, starting with
[how the parts fit together](/tasselli-dotnet/0.41.0/en/notifications#how-it-fits-together) and
[the setup](/tasselli-dotnet/0.41.0/en/notifications#set-up): types, ports and store, publishing,
reading, delivery, unsubscribe, security notices, per-tenant databases and
erasure. It ends with a [go-live checklist](/tasselli-dotnet/0.41.0/en/notifications#go-live) and the
[reference](/tasselli-dotnet/0.41.0/en/notifications#reference).

The existing `IRealtimePublisher`, `NotificationAudience` and `RealtimeNotice`
are realtime routing types and do not change; the new types are named
`Inbox...` and `Notification...`.

## How it fits together

Five terms carry the rest of this guide.

| Term | Meaning |
| --- | --- |
| Scope | A boundary your product owns, such as a company or a workspace, written as an opaque string. `tasselli:account` is Tasselli's own scope for security notices and is merged into every scope an inbox reads |
| Type | A registered key such as `helpdesk.ticket.assigned`, with a category, channel defaults and the catalog keys of its title and text, unless [each publication carries them](/tasselli-dotnet/0.41.0/en/notifications#texts-in-the-publication) |
| Publisher app | The caller that publishes, granted the type prefixes it may use |
| Audience | One subject, or one group that your product expands into subjects |
| Channel | In-app (the inbox and the realtime nudge), mail (immediate or digest), or [push](/tasselli-dotnet/0.41.0/en/notifications#push) to each phone or browser |

A publication is written in the caller's transaction: the notification, its
texts in the locales of the recipients and one pending delivery per channel the
type allows. A hosted dispatcher then claims the deliveries. It sends the
realtime nudge, expands a group, applies each person's preferences and enqueues
mail through `IMailOutbox`. The inbox reads (`INotificationInbox`, the HTTP
routes) and the hub serve the signed-in person; the unsubscribe route serves a
mailbox provider.

| Package | Holds |
| --- | --- |
| `Tasselli.Application` | The contracts and ports in `Tasselli.Application.Notifications`, the options, the error codes, the message formatter and the CLDR plural rules; no persistence |
| `Tasselli.Infrastructure` | The type registration, the store, the writer, the inbox reads, the dispatcher, the notification erasure and the security notifications |
| `Tasselli.Notifications.AspNetCore` | The inbox routes, the realtime hub and the one-click unsubscribe route |
| `Tasselli.Tenancy.EntityFrameworkCore` | The per-tenant database router that notifications and the audit trail share (see [tenant databases](/tasselli-dotnet/0.41.0/en/tenant-databases)) |

Your product keeps four things: the three ports (who may read, which catalog
tenant applies, where to mail), the translation catalogs, the routes with their
authorization and rate limiting policies, and the screens. The SvelteKit Kit
serves the inbox routes to the browser through `@tasselli/sveltekit-bff/notifications`
and answers the unsubscribe prefix with `@tasselli/sveltekit-bff/node-server`
or `@tasselli/sveltekit-bff/unsubscribe-worker` (see
[One-click unsubscribe](/tasselli-dotnet/0.41.0/en/notifications#one-click-unsubscribe)).

## Set up

1. Register the types and grants
   ([Register types and grants](/tasselli-dotnet/0.41.0/en/notifications#register-types-and-grants)).
2. Implement `IInboxAccess`, `IInboxCatalogScope` and
   `IInboxRecipientDirectory` ([Ports](/tasselli-dotnet/0.41.0/en/notifications#ports)).
3. Map the eleven tables in each database that holds notifications, generate
   your migration and call `AddTasselliNotifications<TContext>()`
   ([Store](/tasselli-dotnet/0.41.0/en/notifications#store)).
4. Add the dispatcher with `AddTasselliNotificationDispatcher<TContext>()`
   ([Dispatch](/tasselli-dotnet/0.41.0/en/notifications#dispatch)). Without it no realtime nudge and no
   mail is sent; the inbox still reads.
5. Map the inbox routes ([HTTP routes](/tasselli-dotnet/0.41.0/en/notifications#http-routes)) and, for
   a live bell, the hub ([Realtime hub](/tasselli-dotnet/0.41.0/en/notifications#realtime-hub)).
6. When a type that is not mandatory allows mail, set the unsubscribe keys and a
   public origin, map the unsubscribe route and answer its prefix outside your
   web app ([One-click unsubscribe](/tasselli-dotnet/0.41.0/en/notifications#one-click-unsubscribe)),
   and serve the mail templates ([Mail templates](/tasselli-dotnet/0.41.0/en/notifications#mail-templates)).
7. Optional: [Push](/tasselli-dotnet/0.41.0/en/notifications#push),
   [Withdraw notifications](/tasselli-dotnet/0.41.0/en/notifications#withdraw-notifications),
   [Security notifications](/tasselli-dotnet/0.41.0/en/notifications#security-notifications),
   [Per-tenant databases](/tasselli-dotnet/0.41.0/en/notifications#per-tenant-databases) and
   [Erasure](/tasselli-dotnet/0.41.0/en/notifications#erasure).

Then go through the [go-live checklist](/tasselli-dotnet/0.41.0/en/notifications#go-live).

## Register types and grants

Every type a product publishes is registered at start, with the translation
catalog keys of its title and text or with `PublisherTexts()`, and granted to the publisher apps that may
publish it:

```csharp
services.AddTasselliNotificationTypes(types => types
    .Add("helpdesk.ticket.assigned", t => t
        .Catalog(appId: "helpdesk", titleKey: "notify.ticket.assigned.title", textKey: "notify.ticket.assigned.text")
        .Category("tickets")
        .Defaults(inApp: InboxSetting.On, mail: InboxSetting.Daily)
        .Allow(InboxChannel.InApp, InboxChannel.Mail)
        .Sample(JsonSerializer.SerializeToElement(new { name = "Ada" })))
    .Grant("helpdesk", "helpdesk."));
```

- `AddTasselliNotificationTypes` is in `Tasselli.Infrastructure`. Each call
  throws `ArgumentException` at once for a bad key, grant, catalog key,
  category, default or sample. A host may call it more than once; at start the
  host builds one `NotificationTypeRegistry` from every call and stops when a
  key is registered twice or a type is covered by no grant.
- `Allow` defaults to in-app only. Without `Defaults`, an allowed channel
  starts On (in-app) or Immediate (mail) and a channel the type does not allow
  is always Off. In-app and push accept On and Off; mail accepts Immediate,
  Daily, Weekly and Off.
- `InboxChannel.Push` starts On where it is allowed; the third argument of
  `Defaults` says otherwise. What the device shows is in
  [Push](/tasselli-dotnet/0.41.0/en/notifications#push).
- `Mandatory()` locks the allowed channels: in-app and push On, mail Immediate,
  never in a digest. A default that says otherwise is refused.
- `Sample` gives the parameters the start-time pattern check formats; their
  names are the declared parameters.
- `PublisherTexts()` in place of `Catalog(...)` registers a type whose
  [publications carry their texts](/tasselli-dotnet/0.41.0/en/notifications#texts-in-the-publication).
  A type with both, or with neither, is refused.

## Keys and scopes

| Item | Rule |
| --- | --- |
| Type key | 3 to 160 characters, at least two lowercase segments separated by `.`; each segment starts with a letter or digit, then letters, digits, `_` or `-`. `digest` is therefore never a type key |
| Reserved types | `tasselli.` is Tasselli's own prefix; `Add` and `Grant` refuse it |
| Grant prefix | One or more type segments, each followed by `.` (`helpdesk.`, `helpdesk.tickets.`); a grant covers the keys that start with it |
| Publisher app | The mail template identifier grammar: `[a-z0-9][a-z0-9._-]{0,127}` |
| Scope | 1 to 200 ASCII letters, digits, `.`, `_`, `:`, `/` or `-`, opaque to Tasselli |
| Reserved scopes | `tasselli:` in any case; `tasselli:account` holds Tasselli's security notifications |
| Source and group keys | 1 to 200 characters, not blank, no control or format characters and no unpaired surrogate |
| Parameters | An object of at most 20 string or safe integer values in 2048 UTF-8 bytes; names follow `[A-Za-z_][A-Za-z0-9_]{0,63}`. The bytes are the raw JSON text as given, whitespace and escapes included, and the store keeps that text |

`NotificationKeys` exposes each rule and the caps as constants.

## Ports

The product implements three ports, and two more for
[push](/tasselli-dotnet/0.41.0/en/notifications#push). Tasselli caches none of their answers.

| Port | Answers |
| --- | --- |
| `IInboxAccess` | The reader of a scope (subject, groups with `JoinedAt`, locale), group expansion, which subjects or items are visible now (`VisibleToAsync`, `VisibleItemsAsync`, `VisibleDigestItemsAsync`), group locales, visible types and the scope choices |
| `IInboxCatalogScope` | The catalog tenant whose overrides apply to product types in a scope; null for base catalogs only |
| `IInboxRecipientDirectory` | Address (null: no mail), locale and IANA time zone per subject |

A group member sees notifications created at or after the instant the member
joined the group.

## Store

`AddTasselliNotifications<TContext>()` registers the writer, `IInboxPublisher`,
`INotificationInbox`, the type registry and its start check (also when no type
is registered) and, unless a router is registered already, such as the one of
`AddTasselliTenantDatabases`, `AddTasselliSingleTenantDatabase<TContext>()`. The host maps the eleven tables
in every database that holds notifications and generates the migrations, as
for the mail outbox:

```csharp
protected override void OnModelCreating(ModelBuilder modelBuilder) =>
    modelBuilder.ApplyTasselliNotifications(schema: "notify");

services.AddSingleton<ITranslationCatalogSource, ProductCatalogs>();
services.AddTasselliNotifications<AppDbContext>(options =>
{
    options.Locales = ["en", "it"];
    options.CatalogAuthority = "helpdesk";
});
```

Each table has its own configuration class taking `(schema, table, customize)`,
for example `new NotificationConfiguration("notify", "notifications", row =>
...)`; `customize` runs last and may add shadow columns.

| Table | Holds |
| --- | --- |
| `notifications` | One row per publication; unique on scope, publisher app and source key |
| `notification_texts` | Title and text per stored locale, with the catalog revision (null for the texts of a publication) |
| `notification_mentions` | Mentioned subjects |
| `notification_reads` | Single reads and removals per subject |
| `notification_read_marks` | Read-all watermarks per subject and scope |
| `notification_deliveries` | One row per channel, claimed by the dispatcher |
| `notification_recipients` | Mail recipients of a delivery |
| `notification_digests` | Digest mails per subject, scope and period; the subject's authority and user id until the digest ends |
| `notification_preferences` | Stored settings per subject, scope, type and channel |
| `notification_digest_settings` | Digest switch, hour and weekday per subject and scope |
| `notification_unsubscribe_targets` | Targets of unsubscribe tokens; a digest target stores an empty type, so its unique index holds on every provider |

[Push](/tasselli-dotnet/0.41.0/en/notifications#push) adds a twelfth table, `notification_pushes`, with a
call of its own. A host without push does not have it. Two more calls add one nullable
column each to `notifications`: the
[trace id](/tasselli-dotnet/0.41.0/en/notifications#find-the-notifications-of-a-request) and the
[withdrawal key](/tasselli-dotnet/0.41.0/en/notifications#withdraw-notifications).

Subject columns hold the account key of `AuthenticationRules.SubjectKey`.
Instants are UTC ticks. The tables run on SQLite and PostgreSQL in tests and on
SQL Server 2022 through the `Category=Postgres` suite; the SQL Server DDL is
checked without filtered indexes.

## Publish

A publication is one event for one audience in one scope. The writer adds it to
your transaction, the publisher saves it on its own, and the dispatcher
delivers it afterwards.

### Publication

`InboxPublication(Scope, PublisherApp, Type, Audience, SourceKey)` carries a
tone, parameters, a link, an actor (left out of the audience), at most 8
mentions, an optional lifetime and, for a type with `PublisherTexts`, its texts. `InboxAudience.ForSubject` and
`InboxAudience.ForGroup` build the audience. `IInboxPublisher` publishes and
saves in its own context and answers `Duplicate = true` for a source key
already published by the same app in the same scope.

### Write a publication

`INotificationWriter` adds a publication to the caller's context;
nothing is saved until the caller saves, so the notification commits or rolls
back with the business change. `PrepareAsync` resolves the texts before the
transaction opens; a prepared publication is valid for one minute, after which
`PublishAsync` resolves the texts again. `IInboxPublisher.PublishAndSaveAsync`
opens a context on the scope's database itself and answers `Duplicate = true`
when a concurrent publication of the same source key won. It resolves the
texts before it opens that context, so a replayed publication still reads the
catalogs once before the duplicate is found.

`PublishAsync` checks, in this order:

1. The shape: scope, publisher app, source key, a registered type the app is
   granted, texts that fit the type, parameters, link, actor, at most 8
   mentions, lifetime, and no group in the account scope. A failure throws `ArgumentException` and adds
   nothing. Types under `tasselli.` and scopes under `tasselli:` are refused:
   only Tasselli's own security publisher reaches them. `Grant` refuses the
   publisher app `tasselli` in any case.
2. The store guard: `ITenantDatabaseRouter.IndexOfAsync(context)` must equal
   the database of the scope (the account database for `tasselli:account`);
   otherwise `Notifications.WrongStore` and nothing is added.
3. The source key among added and stored rows: a match returns
   `Duplicate = true` before any catalog read or budget use.
4. The texts, unless prepared. An `IInboxCatalogScope` that answers an empty
   tenant throws `InvalidOperationException`; null means base catalogs only.
   A type with `PublisherTexts` asks no port and reads no catalog here.
5. `PublishBudget`, when set: over budget throws `ActionLimit.Exceeded` before
   anything is added. A publication whose default pattern fails spends no
   budget, and Tasselli's own security notices and the moves of workflows never
   spend it. The budget is per publisher app, not per scope: one busy scope can
   use an app's whole budget, an accepted trade-off that keeps the limiter to
   one key. The registered `IActionLimiter` records the acquisition in its own
   storage, so it is not rolled back with the caller's transaction.
6. The rows: the notification, its texts and mentions, and one pending
   delivery per channel the type allows.

A link is a path starting with a single `/` (no `//`, `\`, control or format
characters), or an `https` URL without user info whose origin is in
`AllowedLinkOrigins`.

### Find the notifications of a request

One more model call keeps the trace id of the request on each notification:

```csharp
modelBuilder.ApplyTasselliNotifications(schema: "notify");
modelBuilder.ApplyTasselliNotificationTraceId();
```

Generate the migration: it adds the nullable column `TraceId` (32 characters) and its
index to `notifications`. Apply it before you deploy the code with the call, in every
database that holds notifications, and build the index online on a large table. The
column is a shadow property, so you read it in your own context:

```csharp
NotificationRecord[] found = await db.Set<NotificationRecord>()
    .Where(row => EF.Property<string?>(row, "TraceId") == traceId)
    .ToArrayAsync(ct);
```

- **What is stored** is the W3C trace id of the activity that is current when you
  publish, as for [queued mail](/tasselli-dotnet/0.41.0/en/background-work#find-the-mail-of-a-request). A
  source key that is already published keeps the id of the first publication.
- **A mail made from the notification** takes its id when the outbox has the column too,
  and none without this one. It never takes the trace of the dispatcher.
- **A digest** has many origins, so its mail has no id. Each notification in it keeps its
  own.
- **Nobody outside the host sees it.** The inbox, its routes and the hub do not return
  it. The [erasure](/tasselli-dotnet/0.41.0/en/notifications#erasure) clears it on the notifications that it
  keeps, and it goes with the notification at the end of its lifetime.

Without the call nothing is stored and no error says so: the mails made from the
notifications just have no id. The call throws when a `TraceId` column of your own is
already there.

### Withdraw notifications

An order is cancelled, and what you published about it is no longer true. Give every
publication about it the same `WithdrawalKey`, and withdraw them all with one call.

Add one more model call, and generate the migration:

```csharp
modelBuilder.ApplyTasselliNotifications(schema: "notify");
modelBuilder.ApplyTasselliNotificationWithdrawal();
```

It adds the nullable column `WithdrawalKey` (64 characters) and its index to
`notifications`. Apply it before you deploy the code with the call, in every database that
holds notifications, and build the index online on a large table. Notifications that were
already there have no key and cannot be withdrawn.

```csharp
await writer.PublishAsync(
    new InboxPublication(scope, "shop", "shop.order.shipped", audience, $"shipped-{order.Id}")
    {
        WithdrawalKey = $"order-{order.Id}",
    },
    db, ct);

// Later, in the transaction that cancels the order:
order.Cancel();
await writer.WithdrawAsync(scope, "shop", $"order-{order.Id}", db, ct);
await db.SaveChangesAsync(ct);
```

`WithdrawAsync` works like a publication: it changes your context, and nothing happens
until you save and commit. It answers how many notifications it withdraws. Calling it
twice, or for a key that has nothing, changes nothing. It reaches only what the same app
published in the same scope, and the key is compared exactly, case included.

The source key cannot do this: it names one publication, the withdrawal key names what
they are about.

Once the withdrawal is committed:

- **Inbox.** The notifications are in no list and no count, also those already read. Open
  inboxes get a [realtime](/tasselli-dotnet/0.41.0/en/notifications#realtime) notice and read again.
- **Not sent yet.** A mail, a digest entry or a push that waits is not sent. A mail that
  waits in the outbox is taken back with `IMailOutbox.CancelAsync`; an outbox of your own
  that throws `NotSupportedException` there still sends it.
- **Being sent.** What is on its way in that moment can still go out: one push to a device,
  one mail, or one batch of up to 50 mails on its way to the outbox, which is then taken
  back as above. A mail stays in the outbox if the process stopped between queuing it and
  noting its id.
- **Sent.** A push that was sent is
  [taken off the devices](/tasselli-dotnet/0.41.0/en/notifications#take-a-push-off-the-devices), as far as the
  phone lets it. A mail that was delivered is not recalled. Neither is a digest mail that is
  already in the outbox, because it carries other notifications too.

A publication after the withdrawal is a new notification, with the same withdrawal key
and with the same source key too, also in the same save. Until the withdrawal is
committed the old source key is taken: a publication of it from another transaction
answers `Duplicate = true`, and is not repeated later. The commits decide between the two:
a publication that commits after the withdrawal read the rows is not withdrawn.

The call loads the notifications of the key into your context, so keep a key to one thing,
not to a whole customer. If the erasure of a person deletes one of them between the call
and your save, the save throws `DbUpdateConcurrencyException`. Run your transaction again on a
new context, or after `db.ChangeTracker.Clear()`: the old context still holds the deleted row.
The retention does not get in the way, because with the column it waits an hour after a
notification expires. The column holds a hash of scope, app and key. Without the model call, a publication
with a key and `WithdrawAsync` throw `InvalidOperationException`.

### Texts

This section is about the types with a catalog; for the others see
[Texts in the publication](/tasselli-dotnet/0.41.0/en/notifications#texts-in-the-publication).

Texts are stored in the default locale plus the recipients' locales: the
directory locale of a subject audience, or `IInboxAccess.GroupLocalesAsync` of
a group, at most 16 in all. For each locale the first success wins: the tenant
pattern (the tenant from `IInboxCatalogScope`), the base pattern, then the same
two for each parent locale; a locale that ends on the default's text stores no
row of its own. A missing catalog or key, a malformed pattern or a parameter
the pattern cannot use moves to the next candidate and counts the
`tasselli.notifications.text_fallbacks` metric with the type and locale, never
a value. Only the default locale's base pattern fails the publication, with
`InvalidOperationException`: a parameter it needs that the publisher did not
pass, a pattern shipped broken, or a catalog outage with no snapshot of it.
Tasselli's own types always read the base catalog, so a tenant cannot rewrite
a security notice.

Catalog snapshots are cached in process per authority, app, tenant and locale
for `CatalogCacheDuration`. When the source throws or exceeds `CatalogTimeout`,
the last good snapshot is served at any age and
`tasselli.notifications.stale_catalogs` counts it. The cache holds at most 1,024
entries; past that, the entries nobody asked for in the last 10 minutes go
first, then the least recently used, and a key that was dropped has no last
good snapshot to serve if its source then fails.

At start the host formats the base patterns of every type with a catalog in every
configured locale with the type's `Sample`. A failure in the default locale
stops the start; one in another locale logs a warning and counts
`tasselli.notifications.start_check_warnings`, since publications fall back.
The check also reports a declared sample parameter that no pattern uses, the
sign of an apostrophe that swallowed a placeholder. A catalog source that loads
lazily may answer differently later; the check does not cover that case. The
rules translators follow are in
[Write patterns for translators](/tasselli-dotnet/0.41.0/en/notifications#write-patterns-for-translators).

Patterns use the message formatter (named placeholders and plural selection,
see [presentation and localization](/tasselli-dotnet/0.41.0/en/presentation-localization#notification-message-formatter)) with
`NotificationOptions.PluralRules`, the generated CLDR table by default; the
host stops at start when a configured locale has no plural rule.

### Texts in the publication

Some texts are not in a catalog, because they are written while the application runs:
an administrator writes one for each step of a workflow, for example. Register the type
with `PublisherTexts()` and pass the texts with each publication:

```csharp
services.AddTasselliNotificationTypes(types => types
    .Add("helpdesk.workflow", t => t
        .PublisherTexts()
        .Allow(InboxChannel.InApp, InboxChannel.Mail))
    .Grant("helpdesk", "helpdesk."));

var publication = new InboxPublication(scope, "helpdesk", "helpdesk.workflow", audience, sourceKey)
{
    Texts =
    [
        new InboxPublicationText("en", "Closed: Printer on fire", "Ada closed the ticket."),
        new InboxPublicationText("it", "Chiuso: Stampante in fiamme", "Ada ha chiuso il ticket."),
    ],
};
```

- **Locales.** One text for each locale, each in `NotificationOptions.Locales`, and one in
  the default locale. All of them are stored, whatever the locales of the recipients. A
  reader whose locale has no text gets the one of its parent locale, then the default one.
- **Plain text.** The writer replaces no placeholder: `{name}` stays as it is. `Params` are
  stored as for any type, but they do not change the text. Write the values into the text
  before you publish.
- **Limits.** As for a formatted pattern: a title is one line of at most 160 characters,
  a text has at most 1,000, control characters are removed and a longer text is cut and
  ends with `...`.
- **Refused** with `ArgumentException`, before anything is read: a publication of this type
  without texts, without the default locale, with a locale that is not configured or is
  there twice, or with a blank title. So is a publication with texts for a type that has a
  catalog.

Preferences, digests, the realtime nudge and mail work as for any type. The start check
has no pattern to check for it. The host still registers an `ITranslationCatalogSource`,
also when every type has `PublisherTexts`.

### Write patterns for translators

Translators write the patterns in your catalog, so the rules of the
[notification message formatter](/tasselli-dotnet/0.41.0/en/presentation-localization#notification-message-formatter)
reach them. Give them these:

- Use the placeholders the type declares and no others. A type's `Sample`
  names its parameters; a pattern that needs a parameter the publisher did not
  pass fails the publication in the default locale and falls back in another.
- Write plurals with `plural` and always an `other` branch, as in
  `{n, plural, one {# file} other {# files}}`. An exact `=0` branch wins over a
  category. Languages with more than two categories need their own branches:
  do not reuse the English pair.
- An apostrophe before a placeholder swallows it: in `l'{name}` it opens a
  quoted span. Write `l''{name}` or use the typographic apostrophe U+2019,
  which is plain text. An apostrophe elsewhere, as in `dell'ordine`, needs no
  escape. The start check reports a declared parameter that no pattern uses.
- Only named placeholders and `plural` exist: no dates, numbers, `select` or
  ordinals. Format a date or a number in your product and pass it as a
  string.
- Pass the number of a plural as a JSON number, not as a string.
- Patterns are plain text for the interface, and the mail template encodes
  them for HTML. A title is one line of at most 160 characters and a text keeps
  its newlines up to 1000; a parameter value is cut at 120 characters. Keep
  markup and links out of the pattern: the link is its own field.
- A parameter value goes into the text as it is, also in mail. Check a value that a
  person writes, such as a name, where the person writes it: its length, and that it
  holds no web address. Or publish a value of yours.
- Provide the keys for every locale in `NotificationOptions.Locales`. A
  missing key falls back to the parent locale, then to the default locale, and
  counts on `tasselli.notifications.text_fallbacks`.

Developers check the catalog with the start check (see [Texts](/tasselli-dotnet/0.41.0/en/notifications#texts)):
it formats every type's `Sample` in every configured locale, stops the start
for the default locale and warns for the others.

## Read the inbox

`INotificationInbox` serves one product scope merged with the account scope.
Every call resolves the reader through `IInboxAccess` first; a malformed or
`tasselli:` scope, a null reader or a scope the router does not know throws
`Notifications.NotFound` before any database opens.

- Visible: not expired; the reader's subject, or a group of the reader with
  the notification created at or after the group's `JoinedAt`; not authored by
  the reader; on in-app for the reader (a stored Off mutes a type, a type whose
  default is Off shows once turned on, a mandatory type ignores preferences,
  and a type without the in-app channel never shows). At most 256 groups, one
  predicate of at most 512 group parameters plus a few fixed ones; registered
  type exclusions are SQL constants, so the parameter count does not grow
  with the registry and stays below SQL Server's 2100. A group row in the
  account scope is never visible. Scopes and group keys are compared exactly, also
  on a database that ignores case, in the page, the unread count and the marks.
- `ListAsync`: newest first by creation instant, the id breaking ties on the
  provider, 1 to 50 per page. The cursor holds one position per database
  index, so the scope's store and the account store page independently.
  `Unread` counts up to 999.
- `MarkReadAsync`: a read row in the database that holds the notification,
  idempotent; an invisible id throws `Notifications.NotFound`.
- `RemoveAsync`: takes one visible notification out of the inbox of the reader, for good.
  The others of a group keep it. It is then like one that was read: no digest carries it
  and no push that waits is sent, while an immediate mail still goes. A push that was sent is
  [taken off the devices](/tasselli-dotnet/0.41.0/en/notifications#take-a-push-off-the-devices) of that person,
  which is asked after the removal is stored: when a failure comes between the two, the call
  throws and a repeated one asks again. Removing it again
  changes nothing; an invisible id throws `Notifications.NotFound`. A mandatory one throws
  `Notifications.Mandatory` until the person has read it. It needs no migration.
- `ReadAllAsync`: a watermark at the newest visible row of the scope and one
  of the account scope. A notification committed later with an older creation
  instant counts as read; the window is bounded by the publisher's
  transaction.
- `PreferencesAsync`, `SetPreferenceAsync`, `SetDigestAsync`: the digest
  settings (enabled, 08:00, Monday without a row) and the registered product
  types `VisibleTypesAsync` allows. A write on a mandatory type throws
  `Notifications.Mandatory`; a setting the channel does not accept, an hour
  outside 0 to 23 or a weekday outside 1 to 7 throws
  `Notifications.InvalidSetting`.

## HTTP routes

`Tasselli.Notifications.AspNetCore` maps the inbox for the signed-in caller:

```csharp
builder.Services.AddRateLimiter(options =>
    options.AddPolicy("inbox", http => /* a partition per subject */));
app.MapTasselliNotifications("/notifications", "notifications", "inbox");
```

The authorization and rate limiting policy names are required: a blank name
throws `ArgumentException`, and a host without `AddTasselliNotifications` or an
`IInboxAccess` throws `InvalidOperationException` at mapping. Use a
per-subject partition for the inbox policy. Every write but GET, HEAD and
OPTIONS passes the session handler's browser write check (`X-Session-CSRF`)
before the route runs; a browser write without it answers 401. A write body
must be a JSON object of at most 8 KiB; a larger body, another content type or
malformed JSON answers 400 `Notifications.InvalidSetting`, and so does a
repeated query value, `scope` included, on every route. `scope` is a query
value; a missing, empty, malformed or `tasselli:` scope answers 404.

| Method and path | Body | Answer |
| --- | --- | --- |
| `GET /notifications?scope=&after=&limit=` | | 200 `{ items: [{ id, type, tone, title, text, link, locale, createdAt, read }], unread, unreadCapped, nextAfter }`; `limit` 1 to 50, default 20; `after` is the previous `nextAfter`; 400 `Notifications.InvalidSetting` for a `limit` out of range or not a number, a malformed `after` or a repeated query value |
| `GET /notifications/unread?scope=` | | 200 `{ unread, capped }`, up to 999 |
| `POST /notifications/{id}/read?scope=` | `{}` | 204, idempotent; 404 when not visible or not an id |
| `POST /notifications/{id}/remove?scope=` | `{}` | 204, idempotent; 404 when not visible or not an id; 409 `Notifications.Mandatory` for a mandatory one that was not read |
| `POST /notifications/read-all?scope=` | `{}` | 204 |
| `GET /notifications/scopes` | | 200 `{ scopes: [{ scope, label }] }` from `IInboxAccess.ScopesAsync` |
| `GET /notifications/preferences?scope=` | | 200 `{ digest: { enabled, hour, weekday }, types: [{ type, category, mandatory, channels: { inApp, mail } }] }` |
| `PUT /notifications/preferences/{type}?scope=` | `{ channel, setting }` | 204; 400 `Notifications.InvalidSetting`; 409 `Notifications.Mandatory`; 404 for an invisible type |
| `PUT /notifications/preferences/digest?scope=` | `{ enabled, hour, weekday }` | 204; 400 out of range |

In a [staff impersonation](/tasselli-dotnet/0.41.0/en/strong-authentication#impersonate-a-user-as-staff) the
five writes answer 409 `Impersonation.ActorRefused` with the action
`tasselli.notifications`; the reads work.

`tone` is `info`, `success`, `warning` or `error`; `channel` is `inApp`,
`mail` or `push`; `setting` is `on` or `off` for `inApp` and `push`, and
`immediate`, `daily`, `weekly` or `off` for `mail`. `channels` also has `push` for
a type that allows it, and only for such a type. Other spellings and numbers answer 400. A 200
body is the `value` of the Tasselli result envelope
(`{ "isSuccess": true, "value": ... }`); a failure is the envelope with
`error.code` and `traceId`. Answers carry `Cache-Control: no-store`.

## Realtime hub

```csharp
builder.Services.AddTasselliNotificationHub();
app.MapTasselliNotificationHub("/hubs/notifications", "notifications");
```

`AddTasselliNotificationHub` uses the hub registration of
`AddTasselliRealtime`: detailed errors off, 64 KiB messages, the
immediate-close registry and the periodic re-authentication. The hub closes a
connection when its authentication expires. A blank route or policy throws
`ArgumentException`; a host without `AddTasselliNotificationHub`,
`AddTasselliNotifications` (its options name the groups) or an `IInboxAccess`
throws `InvalidOperationException` at mapping.

A connection joins nothing until it invokes `Watch(scope)`. `Watch` resolves
the reader, leaves the groups of the previous `Watch` and joins the subject's
group in the scope, the subject's group in `tasselli:account` and one group
per reader group. Group names are `InboxRealtimeGroups.Name`: a SHA-256 of
`NotificationOptions.CatalogAuthority`, the scope, the audience kind and the
stored audience key, never sent to the client. Notices arrive as the `inbox`
event with `{ v }`, a random value the client ignores.

`AddTasselliNotificationHub` also registers the `IInboxRealtimeChannel` the
dispatcher sends through, unless the host registered its own first, or
replaces it with `AddSingleton`: it sends
`inbox` with `{ v }` to the group `Watch` joined for the notification's
scope, audience kind and audience key, so a watcher of another scope or
group receives nothing. A send reaches the connections of the node that
runs the pass; with several nodes, the hub needs the product's SignalR
backplane.

| Outcome | The invocation error the client reads | Client action |
| --- | --- | --- |
| Malformed or `tasselli:` scope, null reader | `An unexpected error occurred invoking 'Watch' on the server. HubException: Notifications.Denied` | Stop |
| A second `Watch` within 2 seconds, a reader port that throws or takes more than 5 seconds | `An unexpected error occurred invoking 'Watch' on the server. HubException: Notifications.Unavailable` | Retry with jitter |

Both refusals leave the previous groups. A reader port that throws or times
out is logged as a warning with the exception type only. A reader with an
invalid subject or group aborts the connection. Match the code at the end of
the message.

A browser reaches the hub through the BFF's realtime relay (see
[Serve realtime hubs through the BFF](/tasselli-dotnet/0.41.0/en/bff-authentication#serve-realtime-hubs-through-the-bff)),
and the Kit calls `Watch(scope)` after every connect. A notice sent while a
connection was down is lost, so the client reads the inbox again after each
reconnect. A product that cannot use the relay can read the same notices as
server-sent events: the Kit's `notifications.stream` opens its own hub
connection per stream and republishes each `inbox` notice.

## Dispatch

`AddTasselliNotificationDispatcher<TContext>()` registers the hosted
dispatcher on top of `AddTasselliNotifications<TContext>()`. It runs one pass
per database of the router (`TenantDatabasePasses`, at most `Parallelism`
databases at a time) and attaches a work hint to `TContext`: a save that
commits delivery rows passes that database at once on the publishing node.
Other nodes find the work by polling, at most `IdleInterval` later.

A database whose contexts are of another `DbContext` type, such as an account
database, gets the same hint with
`AddTasselliNotificationWorkHint<TOtherContext>()`, called after the
dispatcher registration. For context options built by hand, add the
registered `NotificationWorkHintForwarder` as an interceptor:

```csharp
services.AddTasselliNotificationWorkHint<AccountDbContext>();
// Or: options.AddInterceptors(
//     provider.GetRequiredService<NotificationWorkHintForwarder>());
```

```csharp
services.AddTasselliNotificationHub(); // the realtime channel
services.AddTasselliNotificationDispatcher<AppDbContext>(options =>
{
    options.PublicOrigin = "https://app.example.com";
    options.ProductName = "Helpdesk";
});
```

Every claim and transition is a conditional `ExecuteUpdate` keyed by the
delivery id and, for mail, its lease token, so dispatchers on several nodes
share a database without locks held across a port call.

### Realtime

A pass claims up to `BatchSize` pending realtime deliveries, each with one
statement from Pending to Done (the one of a withdrawal stays Leased until the
[removals](/tasselli-dotnet/0.41.0/en/notifications#take-a-push-off-the-devices) of its pushes are asked
for), then sends one `InboxNotice` per claimed row
through the registered `IInboxRealtimeChannel`, bounded by `PublishTimeout`.
The notice names the scope, the audience kind and its stored key for the
channel's routing; the only value meant for the client is `V`, a fresh random
64-bit value per notice, never a counter, an id or a type. A failed send is
counted (`tasselli.notifications.realtime.failed`) and never retried: realtime
is at most once, and the client reads the inbox again. After a send that
times out (or a channel that ignores its token outlives `PublishTimeout`),
the rest of the batch is counted as failed without a send, so a
hanging channel cannot hold the pass. A notice older than
`RealtimeBacklog` is marked Dropped without a send. A host that runs the
dispatcher without the hub (and without a channel of its own) claims notices
and counts them (`tasselli.notifications.realtime.unsent`) without a send.

### Mail

A pass claims one mail delivery (Pending, or Leased with an expired lease),
adding one attempt, and runs one page of its fan-out; the database is passed
again at once while the fan-out has pages left. A page of a mandatory
notification goes first in every pass, also while a large group is under way. The
mail then waits in the outbox with all the other mail: set
`MandatoryTemplateKey`, store a template with that key for app `tasselli`, and give
it a [lane](/tasselli-dotnet/0.41.0/en/background-work#keep-places-for-urgent-mail). While the store does not
hold it, the mail is not sent: the outbox tries again with a warning, and after
`MaxAttempts` the item ends Failed. A page:

1. Expands the audience outside any transaction: `IInboxAccess.ExpandAsync`
   with pages of 200 for a group, or the publication's subject, which the
   writer stores in the delivery's cursor. The actor is left out.
   `MaxGroupRecipients` ends the expansion: it counts the recipient rows
   earlier pages wrote plus the members of this page, so members skipped
   earlier (not visible, mail Off, digest off) do not count and the
   expansion may read more members than the cap. The page cap below counts
   pages read, not rows. Then one `VisibleToAsync` call
   (rights now and `JoinedAt`), one `IInboxRecipientDirectory` call (address,
   locale, time zone) and one read of the page's preferences and digest
   settings.
2. Chooses each subject's mode: a mandatory type mails at once; otherwise the
   stored mail setting or the type default; Off skips; Daily or Weekly with
   the scope's digest switched off skips; Daily or Weekly with it on is a
   digest recipient, whose period is computed from the time zone the
   directory returned on this page (UTC when unknown).
3. In one short transaction (A), inserts the digest rows the page's digest
   recipients need and does not find, then in another (B) renews the lease
   (guarded by its token), attaches the digest recipients and inserts the
   page's recipient rows it does not hold yet (see [Digest](/tasselli-dotnet/0.41.0/en/notifications#digest)). A
   retry finds the rows of an earlier attempt and reuses their ids.
4. Enqueues the Immediate recipients in batches of 50, renewing the lease before
   each batch. The EF outbox writes a batch in one transaction, and falls back
   to one mail at a time when the batch fails; with your own `IMailOutbox` or
   `IMailOutboxWriter`, each recipient is one `EnqueueAndSaveAsync` call, marked
   before the next. Each mail has `DeduplicationKey = "tn:" + recipientId`, template
   `NotificationMailTemplates.NotificationKey` of app
   `NotificationMailTemplates.AppId`, the stored text in the first locale of
   the directory locale's fallback chain, and a model of `Title`, `Text`,
   `Link`, `Tone` and `ProductName`, never the parameters. A relative link
   becomes absolute with `PublicOrigin` and is left out without it. For a
   type that is not mandatory, the batch's unsubscribe targets are written
   first and each mail carries its one-click headers (see
   [One-click unsubscribe](/tasselli-dotnet/0.41.0/en/notifications#one-click-unsubscribe)). A
   recipient without an address, or with one the outbox refuses, is Skipped;
   a duplicate deduplication key counts as sent.
5. Stores the next cursor. The cursor moves only after the page's mails are
   enqueued, so a fan-out that loses its lease or its node is retried from the
   same page and the outbox drops the mails already sent.

When the cursor is exhausted the delivery is Done; a Security notification's
address snapshot is cleared in the same statement. A fan-out retried more than
6 times is Failed (`Notifications.Attempts`); an expansion the dispatcher
cannot store (a product cursor over 198 characters) is Failed
(`Notifications.Expansion`), as is an expansion that runs more than
`MaxGroupRecipients + 1` pages under one lease (a product cursor that never
ends; every page must carry at least one member). Every end of a delivery
also clears its cursor, which names the subject of a single-subject
audience. Mail retries after that belong to the outbox and reach
`IMailOutboxObserver`. Digest recipients belong to their digest, not to the
delivery: they stay Pending until the digest mail is sent.

`ExpandAsync` cursors must be keyset-stable: the same cursor answers the same
position even when members join or leave, as a cursor on the member key
does. A retry expands the page again from its stored cursor, and an offset
cursor that shifted meanwhile can skip a subject whose recipient row the
first attempt wrote; that row is then marked Skipped.

The no-double-mail guarantee rests on the outbox markers: the
`mail_outbox_markers` table (`MailOutboxMarkerConfiguration`) must be mapped
in the outbox's context. Without it every enqueue with a deduplication key
throws, so the fan-out fails loudly and is retried; it never sends without
the check.

When a registered type allows mail, start fails without `IMailOutbox`,
`IInboxAccess` and `IInboxRecipientDirectory`.

### Digest

A subject whose mail setting for the type is Daily or Weekly, with the
scope's digest switched on, gets one digest mail per period instead of one
mail per notification. Mandatory types never go to a digest.

- **Period.** The next occurrence, after the page runs, of the subject's
  digest hour (Daily) or of that hour on the ISO weekday (Weekly, 1 is Monday
  and 7 is Sunday), in the time zone the directory returned (UTC when
  unknown). A local time in a daylight saving gap moves to the next valid
  minute; one that happens twice takes the first. The period key is the
  local date (`d:2026-12-03`) or the ISO week (`w:2026-W49`, so Friday
  2027-01-01 is in `w:2026-W53`).
- **Transaction A.** Inserts the missing `(subject, scope, period)` digest
  rows in ascending subject key order, at most 50 per transaction, in one
  batch under one savepoint. When another fan-out inserted one of them
  first, the batch is rolled back to the savepoint (on PostgreSQL an error
  otherwise aborts the whole transaction) and the rows are inserted one by
  one, each under its own savepoint, reading the committed row on a
  conflict. EF's own savepoints are off inside A, so a transaction never
  holds more than 51, below PostgreSQL's 64 cached subtransactions. On SQL
  Server with `XACT_ABORT ON` a conflict dooms the transaction, so the
  rollback to the savepoint throws; the fan-out is then retried after its
  lease and finds the committed rows. Ports are never called inside A or B.
- **Transaction B (attach).** In ascending subject key order, so two
  fan-outs lock digest rows in the same order and cannot deadlock, one
  guarded statement per subject adds one item to its digest while that
  digest is still Pending, then the recipient row is written with the digest
  id. On PostgreSQL and SQL Server the updated digest row stays locked until
  B commits, so a claim of it waits for the attach.
- **Roll-over.** A digest claimed or finished since A takes no attach: the
  subject moves to the next period, whose row is created as in A, and is
  attached in a follow-up transaction. After three periods the item is
  mailed at once, as an Immediate recipient.
- **Claim, then load.** A due digest is claimed with one guarded statement
  (Pending, or Leased with an expired lease, to Leased, adding one attempt);
  only then are its recipient rows read, so every item attached before the
  claim is in the mail and none can attach after it.
- **Send.** Items the subject read (singly or by a read-all watermark) or
  that expired are dropped, and so are those whose type the subject has turned Off
  for mail since. Then one `IInboxAccess.VisibleDigestItemsAsync` call
  keeps the items the subject may see now (each comes with its type, source and
  link; by default it asks `VisibleItemsAsync`) and one `IInboxRecipientDirectory`
  call gives the address and locale. With nothing left, or no address, the
  digest is Skipped. Otherwise the scope's digest unsubscribe target is
  written (see [One-click unsubscribe](/tasselli-dotnet/0.41.0/en/notifications#one-click-unsubscribe)), the lease is renewed under its token (a
  digest another node took over meanwhile is left to it), then one
  `IMailOutbox.EnqueueAndSaveAsync` with
  `DeduplicationKey = "td:" + digestId`, template
  `NotificationMailTemplates.DigestKey` and a model of `ProductName`,
  `Count`, `More` and at most 50 `Items` (newest first, each with `Title`,
  `Text`, `Link` and `Tone`), never the parameters, with the one-click
  unsubscribe headers of the digest; an item without a
  stored text is left out of the mail and of `Count` and `More`, and its
  recipient row ends Skipped. The digest is then Done,
  with the mail item id, and in the same transaction its sent recipient rows
  are Done and every other one Skipped, so no recipient stays Pending under a
  finished digest. Those rows are read after the claim and changed by
  primary key: a statement filtered on the digest inside that transaction
  would scan on SQL Server and deadlock with a fan-out inserting recipient
  rows while it attaches.
- **Retries.** A digest that fails is retried after its lease; claimed more
  than 6 times it is Failed (`Notifications.Attempts`) and its recipient rows
  Skipped; a row without a valid subject is Failed at once
  (`Notifications.Subject`). A digest that throws counts on
  `tasselli.notifications.digest.errors` and the batch goes on with the
  next one.
- **Stored identity.** A digest row keeps the subject's authority and user
  id in plain text (`SubjectAuthority`, `SubjectUserId`), because the ports
  need the subject and the subject key is a hash, as a single-subject mail
  delivery keeps them in its cursor. They live from the first attach until
  the digest ends (Done, Skipped or Failed clears them): up to a day for a
  Daily digest and up to 7 days for a Weekly one, plus the retries of a
  failing send. Subject erasure deletes the Pending digests by subject key.
- **Settings.** A changed hour, weekday or switch applies from the next
  attach; a Pending digest keeps its due instant. Changing the hour or
  weekday leaves `enabled_changed_utc_ticks` as it was, so the digest
  unsubscribe links of earlier mails stay valid.

A digest becomes due without a work hint, so it is sent at most
`IdleInterval` after its instant.

### Push

A type that allows push reaches each phone and browser of a person with the title, the
text, the link and the id of the notification, in the language of that person.
Nothing changes for a host where no type allows it.

1. Allow the channel on the types that need it:

```csharp
.Add("helpdesk.ticket.assigned", t => t
    .Catalog("helpdesk", "notify.ticket.assigned.title", "notify.ticket.assigned.text")
    .Allow(InboxChannel.InApp, InboxChannel.Push)
    .PushTitleOnly())
```

2. Call `modelBuilder.ApplyTasselliNotificationPush(schema: "notify")` beside
   `ApplyTasselliNotifications`, in every database that holds notifications, the
   account database included, and generate the migration.
3. Register the two ports as services:

| Port | What it does |
| --- | --- |
| `IInboxPushDevices` | `FindAsync` answers the devices of up to a page of people in a scope, each as a string of yours; `ForgetAsync` removes one that no longer exists |
| `IInboxPushSender` | Sends one `InboxPush` to one device and answers `Sent`, `Gone`, `Retry` or `Refused` |

For phones and browsers kept by Tasselli the sender is ready: see
[Send the notifications to phones](/tasselli-dotnet/0.41.0/en/sending-push#send-the-notifications-to-phones).

The host does not start when a type allows push and a port or the table is
missing. A database that does not open at start is logged and not checked.

**What others can read.** A push passes through Apple, Google or the push service
of a browser, which receives it encrypted, and a locked device shows it to whoever holds it. By default it carries the title and the text.
For a type with private content choose one of these:

- `PushTitleOnly()` leaves the text out.
- `PushText(...)` shows a fixed text in place of both, such as "You have a new
  message". Give one `InboxPublicationText` for each locale; the default locale is
  required.

The id, the type and the link are always in the push. The link is the one of the
publication, so keep secrets and names out of it.

**How it is sent.** The dispatcher reads the audience in pages, as for mail, and
writes one row for each device in `notification_pushes`. Each row has its own
state, so a retry after one device failed does not reach the others again. Writing
the rows and sending run apart from realtime, mail, digests and retention: a device
store or a provider that hangs does not hold them.

- Before each send, retries included, the dispatcher skips a notification that was read,
  removed or [withdrawn](/tasselli-dotnet/0.41.0/en/notifications#withdraw-notifications), a person who turned
  push off, a device that `FindAsync` no longer answers and a person who may no longer see
  the notification. It asks `IInboxAccess.VisibleToAsync` once for each notification of the
  pushes it takes together, within `PushTimeout`. When that fails, nothing is sent, and the push is tried
  again as after a `Retry`.
- At most 20 pushes of a database run at the same time on a node. When one ends,
  others start within a moment. 5 of these places are for the newest pushes that were never tried, so a new
  one does not wait behind many that hang. There is a limit: Tasselli does not know which
  provider a device belongs to, so when new pushes for one that hangs keep coming faster than
  they time out, they can fill those 5 places too, and the others are slowed down. A retry
  has no such place: it waits behind the older pushes. And every `PushTimeout` the node stops
  taking pushes of the database until those on their way end, so one that hangs can hold the
  others for up to about one more `PushTimeout`. A shorter `PushTimeout` reduces all of this.
- When the rows are written, your ports have one `PushTimeout` for each page of up to 200
  people. A page that takes longer is tried again after `Lease`.
- The table holds the SHA-256 of the device string, not the string. So `FindAsync`
  must always answer the same text for the same device.
- `Retry` and a send that throws or passes `PushTimeout` are tried again after 15
  seconds, then after three times as long each time, or after the delay of the
  answer when it is longer. There are at most 6 attempts.
- `Gone` calls `ForgetAsync` once. `Refused` ends that push only.
- A push is dropped `PushMaxAge` after the publication, 1 hour unless you say
  otherwise, or when the notification expires. The same instant is the
  `ExpiresAt` of the send.

A push can arrive twice, for example when a process stops between the send and
its mark. Both carry the same `NotificationId` and `CollapseId`, so the device or
your app can replace the first. The [security notifications](/tasselli-dotnet/0.41.0/en/notifications#security-notifications)
of Tasselli are not pushed.

### Urgent pushes

Some pushes wait for the person now and are worth nothing soon after, such as a request to
approve a sign-in. Say so on the type:

```csharp
.Add("shop.signin.approve", t => t
    .PublisherTexts()
    .Allow(InboxChannel.Push)
    .PushUrgent())
```

- **On the phone.** The push asks to pass a Focus and the scheduled summary of an iPhone, and on
  Android and in a browser your app can give it a channel of its own. Your app has a part in
  this: see [Show an urgent push](/tasselli-dotnet/0.41.0/en/sending-push#show-an-urgent-push).
- **On the way.** It does not wait for the ordinary pushes before it. The fan-out takes its page
  first in each pass, and it is sent by a loop of its own, with 20 more places for each database
  on a node. This loop runs only when a type is urgent. Two waits are left: a page of the fan-out
  that has begun ends first, up to one `PushTimeout` for a mandatory and one for an ordinary page
  when your ports hang; and an urgent push whose process stopped is taken over by the ordinary
  loop, after `Lease`. Urgent pushes do wait for each other.

Use it for what happens now or within the hour, never for news or offers. Apple tells the
person how an urgent push works the first time one arrives, and offers to turn it off. The
person can do that at any time, and then it arrives like any other. Nothing tells you.

Urgent is not shorter: the type has no age of its own. `PushMaxAge` is an option of the host,
for all its types. When an old request must not arrive, lower it for all, or
[withdraw](/tasselli-dotnet/0.41.0/en/notifications#withdraw-notifications) the notification once the request has
ended.

Take `PushUrgent` off the last type that has it only when no such push waits: those left are not
sent.

A sender of your own reads `InboxPush.Urgent`. The limits of a handle count urgent pushes too.

### Take a push off the devices

A push stays in the notification centre of a phone until somebody clears it. Tasselli asks
the phone to take it off when:

- you [withdraw](/tasselli-dotnet/0.41.0/en/notifications#withdraw-notifications) the notification: on the devices of
  everyone who got it;
- a person removes it with `RemoveAsync`, from any device or from the web: on all the devices
  of that person.

A notification that is only read stays. Apple asks for two or three silent pushes an hour
at most, and the reads would use them up.

It is on for every host with push. The dispatcher calls `IInboxPushSender.RemoveAsync` for
each push that was sent, also for one that was on its way in that moment. A retry or a stop
can repeat the call for the same push, so your method must allow that. With
`AddTasselliPushNotifications` this works for the phones behind handles; a sender of your
own that does not have the method answers `Refused`, and the push stays. **Your app has to
do the rest**: it gets a silent push with the key `remove` and clears the notification. See
[Take a notification off the phone](/tasselli-dotnet/0.41.0/en/sending-push#take-a-notification-off-the-phone) for
the code. An app that does not know the key may show an empty notification, so update the
app first, or set `PushRemovalWindow` to zero, which turns this off.

**It is not guaranteed.** Our side is: the request is stored in the database, with the
withdrawal or before `RemoveAsync` returns, so a stop does not lose it. A removal is tried again like a push (6 attempts) and ends after a day.
What the phone does with it is not:

| Device | What can keep the notification there |
| --- | --- |
| iPhone | The system decides when to wake the app and can skip it. It keeps only the newest silent push that waits, so of several withdrawals at once one may count. It does not wake an app the person closed by force. |
| Android | A silent push has normal priority: a phone that sleeps gets it when it wakes. |
| Browser | Nothing is sent, because a push that shows nothing can cost the page its subscription. An open page closes it by itself. |

So let the app compare what is in the notification centre with the inbox each time it opens.

An iPhone that is off or offline does not get the removal later. Apple keeps one push per app
for it, and a removal could take the place of one that the person has not seen yet.

- A push can be taken off for `PushRemovalWindow` after it was sent, 7 days unless you say
  otherwise. For that time its row in `notification_pushes` keeps who the person is (authority
  and user id), which `FindAsync` needs. It is cleared when the removal ends, and the row is
  deleted when the window does.
- `FindAsync` is asked again, so a phone the person no longer has gets nothing. Who may see the
  notification and who turned push off is not asked: a removal shows nothing.
- Removals have a loop and 10 places of their own for each database on a node, so they never
  take the place of a push. The 10 are sent together, and the next ones wait until all have
  ended.
- A withdrawal marks its pushes 200 at a time, so a large group holds no notice, no push
  and no other withdrawal. When the database fails, this is tried again until the
  withdrawal is a day old.
- When `RemoveAsync` runs in a process without the dispatcher, the removal waits for the
  next pass, at most `IdleInterval`. When the call fails, repeat it: that asks for the
  removal again.
- When a process stops between a send and its mark, nobody knows whether the push arrived.
  It counts as one that may have: when its notification is withdrawn or removed, it is
  taken off too, once the `Lease` of that send has ended, or at its next try when the
  provider asked to wait.
- A push that timed out counts as not sent. If it arrived all the same, it stays.

### Mail templates

`NotificationMailTemplates.Packaged` holds the `tasselli.notification` and
`tasselli.notification-digest` templates of app `tasselli` in `en` and `it`. Serve it through the host's
template store like any packaged template: combine it with the product's own
package for `AddTasselliPackagedMailTemplateStore`, or sync it into the EF
store:

```csharp
await store.SyncAsync(
    NotificationMailTemplates.Packaged,
    MailTemplateSyncMode.InsertMissing,
    timeProvider.GetUtcNow(),
    cancellationToken
);
```

Only one template store answers, and each locale of the fallback chain is
looked up in it in order. With `InsertMissing` a row the operator stored or
edited for a locale is kept and wins over the packaged one; locales without a
stored row get the packaged row. So with a stored `it` row and the packaged
`en` and `it`, Italian recipients get the stored text and English recipients
the packaged one. `ReplaceChanged` puts the packaged rows back over edits.

### Retention

Each database runs the purge every `MaintenanceInterval`, in batches of `PurgeBatchSize`:
expired notifications (an hour later when the [withdrawal
key](/tasselli-dotnet/0.41.0/en/notifications#withdraw-notifications) is mapped), and withdrawn ones an hour after
their last delivery ended, or an hour after the last removal, up to about two days later,
when a push had to be [taken off a device](/tasselli-dotnet/0.41.0/en/notifications#take-a-push-off-the-devices),
with their texts, mentions, reads, deliveries and recipient rows; realtime deliveries one
day after they ended; pushes one day after they expired, and sent ones at the end of
`PushRemovalWindow`; finished digests after 30 days; unsubscribe targets once expired; and,
once a day per database and node, read rows covered by the subject's read-all watermark.
Mail outbox markers follow `MailOutboxOptions.MarkerRetention`, which never purges by
default; keep it at least the notification lifetime plus the retry window (for example 120
days) so a late retry cannot send a mail twice.

## One-click unsubscribe

Mail of a type that is not mandatory, immediate or digest, carries the RFC
2369 `List-Unsubscribe` header with an https URL and the RFC 8058
`List-Unsubscribe-Post: List-Unsubscribe=One-Click` header. Mandatory mail,
Tasselli's security notices included, carries neither. The URL is
`PublicUnsubscribeOrigin` (or `PublicOrigin`) + `UnsubscribePath` + a token.
Three parts make it work: the route in the backend, a public path that reaches
that route without passing through your web app's form handling, and a sender
that keeps both headers on the way out.

### Map the route

```csharp
builder.Services.AddTasselliNotifications<AppDbContext>(options =>
    options.UnsubscribeKeys =
    [
        new(1, [.. Convert.FromBase64String(secrets["notifications:unsubscribe:1"])]),
    ]);
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddPolicy("unsubscribe", http => /* a partition per client address */);
});
app.UseRateLimiter();
app.MapTasselliNotificationUnsubscribe(
    NotificationUnsubscribeEndpoints.DefaultPattern, // "/notifications/unsubscribe/{token}"
    "unsubscribe");
```

The route is anonymous, has no antiforgery check and requires the named rate
limiting policy. Mapping throws `ArgumentException` for a blank policy or a
pattern that does not end with `/{token}`, and `InvalidOperationException`
without `AddTasselliNotifications` or without a key.

| Method | Request | Answer |
| --- | --- | --- |
| `POST` | `application/x-www-form-urlencoded` or `multipart/form-data`, at most 8 KiB (boundaries and part headers included), with exactly one field `List-Unsubscribe` equal to `One-Click` | 200 with an empty body, whatever the outcome |
| `GET` | | 303 to `PreferencesUrl` when set, else 404; changes nothing and does not read the token |

Every answer, refusals included, carries `Cache-Control: no-store`,
`Referrer-Policy: no-referrer` and `X-Robots-Tag: noindex`. A wrong content
type, a larger body, a missing, repeated or different field, a bad token and
an error of the store all answer the same empty 200, so the answer tells
nothing about the token. The time an answer takes is not made uniform. With
the rate limiter, set `RejectionStatusCode` to 429 and a `Retry-After`: the
kit's forwarders pass a 429 on and turn other statuses into the empty 200, so
a rejection left at the default 503 reaches the mailbox provider as a success
and that unsubscribe is lost. One-click POSTs come from the mailbox
providers' servers, a few addresses that carry every recipient's clicks:
size the limit for that volume per address, or partition by something other
than the address, never by a value of the request body.

### Where the URL must point

Mailbox providers post the form from their own servers, without the app's
`Origin` and without cookies. SvelteKit refuses such a POST before any hook
runs, and turning its origin check off is not acceptable. So the URL names a
path that something else answers before SvelteKit, and that something forwards
to the route above. There are three layouts:

| Layout | What answers the public prefix | Use it when |
| --- | --- | --- |
| Node | `startNodeServer({ unsubscribe })` from `@tasselli/sveltekit-bff/node-server`, a pre-handler in front of adapter-node | The app runs as a Node server |
| Cloudflare Workers | `createUnsubscribeWorker` from `@tasselli/sveltekit-bff/unsubscribe-worker`, a Worker of its own on a route for the prefix | The app runs on Workers, whose adapter has no custom entry |
| Proxy | A reverse proxy or an edge rule that sends only the prefix to the backend | You run no Kit forwarder, or a proxy already fronts the backend |

Three values name the same path and must agree: `UnsubscribePath` (what the
mail's URL names), the forwarders' `prefix` and `upstream` options, and the
pattern you give `MapTasselliNotificationUnsubscribe`. They default to
`/notifications/unsubscribe/`, and to the pattern
`/notifications/unsubscribe/{token}`. Change them together. A proxy that does
not rewrite paths needs the public prefix and the backend pattern to be equal.

The forwarders pass the method, the token segment (format-checked: `u1.`, then
35 and 43 base64url characters), a `Content-Type` of
`application/x-www-form-urlencoded` or `multipart/form-data` and at most 8 KiB
of body. They add `X-Bff-Secret` and `X-Bff-Client-IP` and nothing else: no
cookie, no query string, no other header. Every POST answers an empty 200,
except a 429 with `Retry-After` when the backend limits the client. A GET
changes nothing: the backend's 303 to `PreferencesUrl` passes only when its
`Location` is a local path or an `https` URL that does not name the backend,
and anything else answers 404. Set `PreferencesUrl` to a public page of your
app, never to a backend host.

The route stays anonymous: the token is its only credential. `X-Bff-Secret`
proves the forwarded client address to `UseBffClientIp`; it does not gate the
route, and a request that reaches the backend directly with a valid token has
the same effect.

The rate limiter sees the client address that `UseBffClientIp` resolves. Run
it before `UseRateLimiter` and set `Network:TrustBffClientIpHeader` and
`Network:BffClientIpSecret` to the secret the forwarders send as
`X-Bff-Secret` (see
[the trusted client address](/tasselli-dotnet/0.41.0/en/request-security#trusted-client-address)).
Without that, the limiter sees the forwarder's own address, and one sender can
spend the limit for every recipient.

### Deploy on Node

Start the app with the Kit's wrapper instead of `build/index.js`, passing
`unsubscribe` with the BFF configuration. The wrapper answers the prefix before
adapter-node's handler and forwards to the backend named in that configuration.

- `prefix`, `upstream`, `tls` and `headers` are options of `unsubscribe`; the
  defaults match the backend defaults above.
- Behind a reverse proxy, set adapter-node's `ADDRESS_HEADER` and `XFF_DEPTH`.
  Without them every click carries the proxy's address and the backend limit
  counts all recipients as one client. A request whose header is missing, or
  holds fewer addresses than `XFF_DEPTH`, is not forwarded: it gets the same
  empty 200 and that unsubscribe is lost.
- The wrapper reaches the backend by its origin; a service binding cannot be
  used on Node. When `createBff` got its own `send` port, give `tls` (or
  `realtime.tls`) and set `customSend`, or the wrapper exits with code 1 at
  start.
- A build without a realtime hub passes `realtime: false`.

### Deploy on Cloudflare Workers

adapter-cloudflare generates the app's Worker with no custom entry, so deploy
the forwarder as a Worker of its own, on a route for the prefix of your custom
domain, for example `app.example.com/notifications/unsubscribe/*`.

- It reaches the backend through the service binding that `BACKEND_BINDING`
  names, or at the backend origin, and needs the same variables as the app
  (`PUBLIC_ORIGIN`, the backend origin or binding, `BFF_SECRET`, the locales).
- The client address is `CF-Connecting-IP`; a request without one is not
  forwarded.
- A `*.workers.dev` host carries no routes. An app served only there gives the
  unsubscribe Worker its own host, and `PublicUnsubscribeOrigin` names it.
- Not verified: a route on a custom domain. The forwarder was exercised on a
  `workers.dev` host and in local runs.

### Deploy behind a proxy

A reverse proxy or an edge rule may send only the prefix to the backend. The
mail's URL names the public origin, never the backend's own host.

- Set `X-Bff-Secret` and `X-Bff-Client-IP` on the forwarded request, from the
  connecting address, and replace any value the client sent. The proxy holds
  the same secret as `Network:BffClientIpSecret`, in its secret store.
- A proxy that cannot add headers needs its own per-client rate limit on the
  prefix. The backend limit then sees the proxy as one client, so relax that
  policy: a burst of clicks answered with 429 reaches the mailbox provider as a
  failure and those unsubscribes are lost.
- Do not cache the prefix. The answers carry `Cache-Control: no-store`.

### Check the deployment

Post a well-formed token that no key signed (the forwarders refuse a malformed
one before the backend) and read the answer from outside your network:

```bash
base=https://app.example.com/notifications/unsubscribe
token="u1.$(printf 'A%.0s' $(seq 35)).$(printf 'A%.0s' $(seq 43))"
curl -i -X POST --data 'List-Unsubscribe=One-Click' "$base/$token"
curl -i "$base/$token"
```

The POST answers 200 with an empty body and the three headers above; the GET
answers 303 to `PreferencesUrl`, or 404 when it is not set. Nothing changes, since
no key signed the token. To prove the request reached the route, watch
`tasselli.notifications.unsubscribes` with outcome `Refused` rise by one on the
backend: if it does not move, a forwarder or the web app answered. To prove an
effect, send a notification mail to a test mailbox, post the form to the URL in
its `List-Unsubscribe` header and read the preferences: the type's mail
setting is Off.

### Token

`u1.` + base64url(payload) + `.` + base64url(HMAC-SHA256), 82
characters. The 26-byte payload holds the key id, the store index of the
database (`TenantDatabase.Index`), the id of a `notification_unsubscribe_targets`
row and the issue time in Unix seconds; no subject, address, scope or type. A
token is accepted only in its canonical spelling, signed by a configured key
of its id, issued at most 5 minutes ahead of the clock and less than
`UnsubscribeTokenLifetime` ago, naming a store the router knows and a target
row that has not expired.

### Keys and rotation

Keep each secret (at least 32 random bytes) in the
secret store. The first key signs and every key verifies. To rotate, put the
new key first, keep the old one after it for `UnsubscribeTokenLifetime`, then
remove it; mail signed with a removed key stops working. Start fails without a
key when a type that is not mandatory allows mail, and the dispatcher's start
fails without `PublicUnsubscribeOrigin` or `PublicOrigin` then.

### Effect

A type target sets that subject's mail setting for the type in
the scope to Off; a digest target turns the scope's digest switch off and
keeps the hour, the weekday and every per-type setting. Nothing else changes:
no in-app setting, no other scope, no mandatory type, no read, no sign-in. A
type that is gone, mandatory or no longer sends mail is left alone. The
effect is idempotent, and every write is guarded on the database, so it never
overwrites a newer choice:

- a type token issued before the preference row's last update is ignored;
- a digest token issued before the digest switch last changed is ignored, while
  an edit of the hour or weekday does not void it.

A digest whose switch is off when it is due is Skipped, so an unsubscribe
also stops the digest already pending. A preference or digest setting is
inserted only while the target row exists, in the same transaction, and
subject erasure deletes the targets first, so an unsubscribe racing an erasure
writes nothing for the erased subject.

So an old mail cannot undo a later choice to turn mail back on. The issue time
has one-second precision, and a token issued within the second of a later
write counts as issued before it.

### Targets

One row per (subject, scope, type) and one per (subject, scope)
digest, reused by every mail to it, written before the mail is enqueued: one
read per batch of 50 immediate recipients (or per digest), an insert of the
missing rows and one guarded update of the rows whose expiry falls less than
30 days beyond the new token's expiry, which moves it 60 days beyond. So a
busy target is written about once a month, and its expiry is never lowered.
A row the purge deleted while a batch ran is inserted again, so no mail names
a purged target. Raising `UnsubscribeTokenLifetime` later does not extend the
existing rows: their expiry moves only when a new mail reaches the threshold,
so a link of an earlier mail may stop working before the longer lifetime
ends.
The rows outlive the notifications, recipients and digests the retention
purges, so a link keeps working for its whole lifetime, and they are purged
at their own expiry.

### Logs

The path holds the token, so every place that records a request path holds a
credential until its target expires. A leaked token can only turn off one mail
type or one digest for one subject in one scope (see Effect above). Tasselli never
logs it: its request logs and spans use the route template
(`/notifications/unsubscribe/{token}`), the route logs only error types, and
raw framework request logs are off unless you set
`ObservabilityOptions.IncludeFrameworkRequestLogs` (see
[the disclosure rules](/tasselli-dotnet/0.41.0/en/observability#disclosure-is-intentional)). What you
add yourself is yours to redact:

- The ASP.NET Core hosting log (`Microsoft.AspNetCore.Hosting.Diagnostics`)
  writes the raw path at Information. Keep it off, or raise that category to
  Warning, or redact the path under the prefix.
- HTTP logging and W3C logging record the path when their request path
  fields are on (`HttpLoggingFields.RequestPath`, `W3CLoggingFields.UriStem`):
  leave them out for the prefix.
- Reverse proxies, load balancers, CDNs and firewalls write the URL in their
  access logs: mask the segment after the prefix, or drop the prefix from the
  log.
- On Workers, Workers Logs and Logpush record the request URL of the
  unsubscribe Worker: redact or exclude it. The forwarders never log the path.
- A tracing or APM agent you add may record the full URL or `url.path`.

### DKIM and Exchange

One-click unsubscribe needs both headers to arrive, and Gmail and Yahoo count
it only when a DKIM signature covers both. The sending provider signs the
message, not Tasselli, so Tasselli cannot guarantee it.

- Check the `h=` tag of a delivered `DKIM-Signature` header: it must list
  `List-Unsubscribe` and `List-Unsubscribe-Post` (RFC 8058 section 3.1). Whether
  it does depends on the sender.
- Exchange Online (Microsoft 365 through Graph, and expected through SMTP
  submission) drops `List-Unsubscribe-Post` and signs a fixed list of headers
  that covers neither, so one-click works only with senders that keep it (see
  [List-Unsubscribe through Microsoft 365](/tasselli-dotnet/0.41.0/en/transactional-mail#list-unsubscribe-through-microsoft-365)).
- Notification mail carries an https link and no `mailto`. Where the
  `List-Unsubscribe-Post` header is dropped, a mailbox that offers the link
  opens it in a browser with a GET, which answers 303 to `PreferencesUrl` or
  404 and changes nothing. With Microsoft 365 as the sender, set
  `PreferencesUrl` so that the link lands on a page where the person can turn
  the type off.

## Security notifications

`AddTasselliSecurityNotifications()`, on top of
`AddTasselliNotifications<TContext>()`, publishes Tasselli's own notices to
the person concerned, in the account scope `tasselli:account`, so they show in
every product scope. It listens as an `IPostLoginHook` and an
`ISecurityEventObserver` and changes nothing in the authentication flows.
Start fails without `AddTasselliNotifications`, and a second call throws.

```csharp
services.AddTasselliNotifications<AppDbContext>();
services.AddTasselliSecurityNotifications(options =>
{
    options.SignedInMail = false;          // the default: signed-in is in-app only
    options.ImpersonationNotices = true;   // opt-in, off by default
});
```

| Type (`SecurityNotificationTypes`) | Source | Kind | Channels |
| --- | --- | --- | --- |
| `tasselli.security.signed-in` | `IPostLoginHook`; an impersonation start is skipped | Mandatory | In-app; mail with `SignedInMail` |
| `tasselli.security.password-changed` | `PasswordChanged`, `PasswordSet` | Mandatory | In-app and mail |
| `tasselli.security.password-reset` | `PasswordReset` | Mandatory | In-app and mail |
| `tasselli.security.password-reset-issued` | `PasswordResetIssued` (staff) | Mandatory | In-app and mail |
| `tasselli.security.factor-added` | `FactorEnrolled` | Mandatory | In-app and mail |
| `tasselli.security.factor-removed` | `FactorRemoved` | Mandatory | In-app and mail |
| `tasselli.security.recovery-codes-regenerated` | `RecoveryCodesRegenerated` | Mandatory | In-app and mail |
| `tasselli.security.factors-reset` | `FactorsReset` (staff) | Mandatory | In-app and mail |
| `tasselli.security.login-provider-unlinked` | `LoginProviderUnlinked` | Mandatory | In-app and mail |
| `tasselli.security.impersonation-started` | `ImpersonationStarted` | Opt-in, mutable | In-app |
| `tasselli.security.impersonation-ended` | `ImpersonationEnded` | Opt-in, mutable | In-app |

`PasswordImportedReplace` and `SessionAssuranceRaised` publish nothing.

| Option (`SecurityNotificationOptions`) | Default | Meaning |
| --- | --- | --- |
| `Mail` | true | Mail for every type marked "in-app and mail"; false keeps them in-app only |
| `SignedInMail` | false | Mail for signed-in too; needs `Mail` |
| `ImpersonationNotices` | false | Registers the two impersonation types |
| `PublishTimeout` | 2 seconds | 100 ms to 30 seconds per notice |

The options are read and checked when `AddTasselliSecurityNotifications`
runs; invalid options throw `ArgumentException` there.

**Mandatory.** The person cannot mute the channels the product chose, and
their mail is always immediate, never in a digest. The preference list does
not show the mandatory types. The impersonation types are not mandatory:
once the product enables them they start On, the preference list shows them
in every scope, and a person's setting is stored once in the account store
and applies to every scope.

**Read state.** Every session of a person reads the same inbox and may mark a
notice as read, the session that a signed-in notice is about included. Set
`SignedInMail` when a person must learn of a sign-in outside the product; the audit
trail keeps the event whatever happens to the notice.

**Texts.** The packaged catalog of app `tasselli` holds the titles and texts
in `en` and `it`, under the keys `<type>.title` and `<type>.text`. The texts
are read with a null tenant, so a tenant catalog never changes them. An
operator overrides any key in the base catalog of app `tasselli` (authority
`CatalogAuthority`); the keys it leaves out keep the packaged pattern, and the
packaged patterns answer alone during a catalog outage. The parameters are the
login method (`LoginMethods`) for signed-in and the factor
(`StrongAuthenticationMethods`) for the factor types, as an integer
`method`; no address, device, IP or staff name. With a `DefaultLocale` other
than `en` or `it` the operator must provide every key in that locale's base
catalog, or start fails.

**Address snapshot.** The publisher reads the subject's address from
`IInboxRecipientDirectory` with the texts and keeps it on the mail delivery,
so the mail goes to the address the account had when the change happened,
even if it changes before sending; a notice published without an address is
not mailed, even if one appears later. The dispatcher clears the snapshot when
the delivery is Done or Failed. Tasselli does not own address changes: when a
person changes their email, the product must notify the old address itself.
`IInboxAccess.VisibleToAsync` and the directory must answer for
`tasselli:account`; a subject the access port hides gets no mail.

**Budget and failures.** The hooks pass the request's token; the publisher
ignores it and runs each notice in its own service scope on its own token,
bounded by `PublishTimeout`, so a client disconnect does not drop the notice
and a slow store cannot hold the login longer than the budget. A store that
ignores its token is abandoned at the budget. An abandoned publication keeps
its service scope and a database connection until the store returns, so size
the connection pool for the publications a slow database can leave behind.
At most 64 publications run at once, counting those abandoned at the budget
whose store has not returned; a notice beyond that is dropped and counted with
the error `Saturated`. The security texts never wait on the catalog source for
more than 250 ms or a quarter of `PublishTimeout`, whichever is shorter: one
read per locale runs in the background, the packaged texts (under the last good
operator catalog) answer meanwhile, and a failed read is not retried for 30
seconds. The start check waits up to `CatalogTimeout` for the source, so a
malformed operator override in the default locale stops the start. A failure or timeout is counted
on `tasselli.notifications.security.failed` (tags: type and error type) and
logged without identifiers, and the request goes on; the
`authentication_audit` row stays the durable record.

**Replays.** Source keys make a replayed hook or event a duplicate:
`session:<session id>` for signed-in, and
`<event kind>:<subject key>:<OccurredAt ticks>` for the events, plus the staff
subject's key for the impersonation types, so two impersonations ended by one
cascade at the same instant stay two notices.

Mandatory mail carries no `List-Unsubscribe` header, and the opt-in types send
no mail.

## Per-tenant databases

A host with a database per tenant calls
[`AddTasselliTenantDatabases`](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant)
before `AddTasselliNotifications`, once for all features, or
[`AddTasselliTenantDatabaseSource`](/tasselli-dotnet/0.41.0/en/tenant-databases#your-own-list-of-tenants)
when it keeps its own list of tenants. Every
database the router lists maps the eleven tables, the account database
included; the account database may use another `DbContext` type than the
tenant databases, since the router hands out plain `DbContext` instances.

- A product scope belongs to the tenant with the same id;
  `TenantCatalogOptions.TenantOfScope` says which tenant when yours differ. An
  unknown scope is `Notifications.NotFound` on reads.
- The router knows the database of the account context and of every tenant
  context that it opened. The writer refuses with `Notifications.WrongStore`,
  before adding anything, a tenant context that you built yourself, a context on
  another database than the scope's, and a `tasselli:account` publication on any
  database but the account one.
- Reads open the scope's database and the account database with
  `TenantDatabaseAccess.Application`, only after the reader resolved. The list
  merges both newest first; on an equal creation instant the scope's row comes
  first, and the cursor keeps one position per database index, so a database
  that runs out of rows leaves the other paging. Mark read writes in the
  database that holds the notification; read-all writes one watermark in each.
- Indexes are non-negative, unique and stable across restarts: the cursor and
  the dispatcher name a database by its index.

An account database of another context type gets the dispatcher's work hint
through `AddTasselliNotificationWorkHint<TOtherContext>()` (see
[Dispatch](/tasselli-dotnet/0.41.0/en/notifications#dispatch)).
The tenant contexts that the catalog opens apply every
`ConfigureDbContext<TenantDb>`, so call
`AddTasselliNotificationWorkHint<TenantDb>()` when the dispatcher was registered
for another type, or publications into a tenant wait for the database's next poll
(up to 30 seconds).

A database whose pass fails is skipped for 30 seconds, a fixed delay and not
an option; a work hint does not shorten it, and the other databases keep their
own schedule meanwhile.

## Erasure

`AddTasselliNotificationErasure()` adds the notification stage to the subject
erasure (see [Erase a data subject](/tasselli-dotnet/0.41.0/en/subject-erasure)).
Call it after `AddTasselliNotifications` and `AddTasselliSubjectErasure`:

```csharp
builder.Services.AddTasselliNotificationErasure();
```

The stage (`SubjectErasureStage.Notifications`, 150) runs after the first mail
pass and before detection, and again after the identity stage, before the
last mail pass, so a notification a product participant or a security notice
wrote meanwhile is removed in the same run. Each pass opens every database `AllAsync` lists, the
account database included, with `TenantDatabaseAccess.Application`, and finds
the subject by its account key:

| Rows | Action |
| --- | --- |
| Notifications addressed to the subject | Deleted with their texts, mentions, reads, deliveries (address snapshot included) and recipient rows |
| Notifications the subject wrote (`Actor`, or an `ActorKeys` value) or that mention it | Kept: author cleared, each `MailAddresses` value replaced with `erased@erased.invalid` and each `PreviewTexts` value with `[redacted]` in titles and texts (cut to 160 and 1000 characters), parameters set to `{}`, the [trace id](/tasselli-dotnet/0.41.0/en/notifications#find-the-notifications-of-a-request) cleared, the subject's mention row deleted; the link and the hash of the [withdrawal key](/tasselli-dotnet/0.41.0/en/notifications#withdraw-notifications) stay, since your product controls them |
| `tasselli:account` notifications whose source key names the subject as the staff member of an impersonation (its account key, or the SHA-256 of one of `ActorKeys`) | Kept and redacted as above; that key in the source key replaced with a random `erased-` token |
| Delivery address snapshots equal to one of `MailAddresses` | Cleared |
| Reads, removals, read-all watermarks, preferences, digest settings, digests, recipient rows, pushes and unsubscribe targets of the subject | Deleted |

Actor keys are compared without case. Group notifications that do not
mention the subject are not touched. Mail the
dispatcher already enqueued is erased by the mail stage, by address.

The report holds one entry per database, `notifications:<index>`: `Deleted`
counts the rows deleted, `Redacted` the notifications redacted plus the
address snapshots cleared, summed over both passes. A redaction batch that
would change nothing stops that database as `Partial`, and the run is
`Incomplete`. A database that fails (it cannot
be opened, or a statement throws) is `Failed` with `Erasure.ParticipantFailed`
and logged with its index; the other databases are still erased and the run
is `Incomplete`. Every step can run again, so a rerun with the same
`ErasureId` finishes the failed database. A notification is redacted in the
same save that clears its author and deletes the mention, so a failure never
leaves a row the rerun cannot find. A decoy run opens every database in both
passes and runs the same lookups, writes nothing and reports zeros. A legacy erasure looks up
only the legacy account key.

Your product makes the subject unknown to `IInboxAccess` and the recipient
directory before it calls the eraser. A notification published after the
second pass is removed by a rerun.

After a restore of the database, the
[recovery](/tasselli-dotnet/0.41.0/en/recovery-after-restore#what-happens-to-your-data) ends the notification mail
that may already have been sent, and every push that still waits, with the removals that
wait. A copy takes nothing off a phone any more. What was withdrawn or removed after the
backup is back: withdraw again what is still not true.

## Go live

Check each item before the first notification reaches a person.

**Store and delivery**

- The eleven tables are mapped in every database that holds notifications, the
  account database included, and your migration ran before any node publishes.
- The dispatcher runs on every node that should deliver. A context of another
  type has the work hint
  ([Per-tenant databases](/tasselli-dotnet/0.41.0/en/notifications#per-tenant-databases)).
- With several nodes, the hub has the product's SignalR backplane and a
  distributed `ISessionEndChannel` is registered
  ([Immediate close on revocation](/tasselli-dotnet/0.41.0/en/strong-authentication#immediate-close-on-revocation)).
- When a type allows push, `notification_pushes` is mapped in the same databases,
  and you chose what a locked device may show ([Push](/tasselli-dotnet/0.41.0/en/notifications#push)).
- The `mail_outbox_markers` table is mapped in the outbox's context, and
  `MailOutboxOptions.MarkerRetention` covers the notification lifetime plus the
  retry window ([Retention](/tasselli-dotnet/0.41.0/en/notifications#retention)).

**Mail and unsubscribe**

- `PublicOrigin` names your https origin and the mail templates are served in
  every configured locale ([Mail templates](/tasselli-dotnet/0.41.0/en/notifications#mail-templates)).
- Your sending domain passes SPF, DKIM and DMARC
  ([Transactional mail](/tasselli-dotnet/0.41.0/en/transactional-mail)).
- At least one unsubscribe key of 32 random bytes is in the secret store, and
  you know how to rotate it ([Keys and rotation](/tasselli-dotnet/0.41.0/en/notifications#keys-and-rotation)).
- The route is mapped with a 429 rejection status, a rate limit sized for
  mailbox providers and `UseBffClientIp` before `UseRateLimiter`.
- A forwarder or a proxy answers the prefix, `PreferencesUrl` is a public page,
  and the check in [Check the deployment](/tasselli-dotnet/0.41.0/en/notifications#check-the-deployment)
  passes from outside your network.
- A delivered mail shows both headers in its `DKIM-Signature`, or you accept
  that your sender (Microsoft 365, for one) does not offer one-click.
- The token path is redacted in every log ([Logs](/tasselli-dotnet/0.41.0/en/notifications#logs)).

**Texts**

- The catalog holds every key of the types that use one, in every configured
  locale, the start check
  reports no warning, and translators know the apostrophe rule
  ([Write patterns for translators](/tasselli-dotnet/0.41.0/en/notifications#write-patterns-for-translators)).

**People and privacy**

- The erasure stage is registered after `AddTasselliSubjectErasure`, and your
  product makes a subject unknown to the ports before it calls the eraser
  ([Erasure](/tasselli-dotnet/0.41.0/en/notifications#erasure)).
- `DefaultLifetime` and the purge match your retention policy.
- When a person changes their email, your product notifies the old address
  ([Address snapshot](/tasselli-dotnet/0.41.0/en/notifications#security-notifications)).

**Operations**

- You alert on the failure counters in [Metrics](/tasselli-dotnet/0.41.0/en/notifications#metrics) and
  you sized the database for your volume ([Load figures](/tasselli-dotnet/0.41.0/en/notifications#load-figures)).

## Reference

Options, error codes, metrics and load figures in one place.

### Notification options

| Option | Default | Range |
| --- | --- | --- |
| `NotificationOptions.DefaultLifetime` | 90 days | 1 to 365 days |
| `NotificationOptions.AllowedLinkOrigins` | empty: relative links only | `https` origins without path or user info |
| `NotificationOptions.Locales`, `DefaultLocale` | `en`, `en` | at most 16 locales, the default among them, each with a plural rule |
| `NotificationOptions.PluralRules` | `InboxPluralRules.Cldr` | rules for every configured locale |
| `NotificationOptions.CatalogAuthority` | `app` | 1 to 128 characters, the authority passed to `ITranslationCatalogSource` |
| `NotificationOptions.CatalogCacheDuration` | 30 seconds | 0 (no cache) to 1 hour |
| `NotificationOptions.CatalogTimeout` | 2 seconds | 100 ms to 30 seconds |
| `NotificationOptions.MaxGroupRecipients` | 10 000 | 1 to 1 000 000 subjects reached through one group publication |
| `NotificationOptions.PublishBudget` | null: off | `Max` 1 to 1000 per `Window` of 1 second to 366 days, per publisher app |
| `NotificationOptions.UnsubscribeKeys` | empty | at most 8 `NotificationUnsubscribeKey(Id, Secret)`, ids 1 to 255 and distinct, secrets of at least 32 bytes; required when a type that is not mandatory allows mail |
| `NotificationOptions.UnsubscribeTokenLifetime` | 180 days | 7 to 365 days |
| `NotificationOptions.PreferencesUrl` | null: GET of the unsubscribe route answers 404 | a local path with one leading `/` or an `https` URL without user info, printable ASCII, at most 2048 characters |

The host stops at start when an option is out of range.

### Dispatcher options

| Option | Default | Range |
| --- | --- | --- |
| `BatchSize` | 50 | 1 to 500 realtime deliveries per pass |
| `Lease` | 2 minutes | 30 seconds to 1 hour |
| `RealtimeBacklog` | 5 minutes | 1 second to 1 day |
| `PublishTimeout` | 2 seconds | 100 ms to 30 seconds per realtime send |
| `PushMaxAge` | 1 hour | 1 minute to 1 day; a later push is dropped |
| `PushTimeout` | 15 seconds | 1 second to half of `Lease`, per push and per page of people |
| `PushRemovalWindow` | 7 days | 1 to 30 days after a push was sent, or zero to [take none off](/tasselli-dotnet/0.41.0/en/notifications#take-a-push-off-the-devices) |
| `Parallelism` | 4 | 1 to 256 databases at a time, for the pushes counted apart |
| `PollInterval` | 1 second | at least 10 ms; the interval after work or a hint |
| `IdleInterval` | 30 seconds | `PollInterval` to 1 day, the ceiling of the idle doubling |
| `MaintenanceInterval` | 5 minutes | 1 minute to 1 day |
| `PurgeBatchSize` | 500 | 1 to 10 000 |
| `PublicOrigin` | null: relative links left out of mail | an `https` origin without path or user info |
| `ProductName` | empty | at most 100 characters |
| `MandatoryTemplateKey` | null: `tasselli.notification` | a template key; the host's template store must hold it for app `tasselli` |
| `PublicUnsubscribeOrigin` | null: `PublicOrigin` | an `https` origin without path or user info; one of the two is required when a type that is not mandatory allows mail |
| `UnsubscribePath` | `/notifications/unsubscribe/` | starts and ends with `/`, letters, digits, `-`, `.`, `_` and `~`, at most 128 characters; origin and path at most 430 characters |

### Error codes

| Code | Meaning |
| --- | --- |
| `Notifications.WrongStore` | The publishing context is not the database the scope routes to |
| `Notifications.NotFound` | No reader, no database or no visible notification |
| `Notifications.Mandatory` | A preference write on a mandatory type, or the removal of a mandatory notification that was not read |
| `Notifications.InvalidSetting` | A setting the channel does not accept, or a digest value out of range |
| `Notifications.Denied` | The hub refused the scope; the client stops |
| `Notifications.Unavailable` | A product port failed or timed out; the client retries |

`NotificationException` carries one of these codes (or `ActionLimit.Exceeded`).
`UseTasselliExceptionHandler` answers `Notifications.NotFound` with 404,
`Notifications.Mandatory` with 409, `Notifications.InvalidSetting` with 400 and
`ActionLimit.Exceeded` with 429 and `Retry-After`; `Notifications.WrongStore`
is a programming error and stays a 500.

### Metrics

Every counter is on the `Tasselli.Notifications` meter. Tags never carry an
identifier or a value; logs carry error types and codes only.

| Metric | Counts | Tags |
| --- | --- | --- |
| `tasselli.notifications.text_fallbacks` | A candidate text failed and resolution moved on | type, locale, reason, tenant (true or false) |
| `tasselli.notifications.stale_catalogs` | A last good catalog snapshot served because the source failed or timed out | |
| `tasselli.notifications.start_check_warnings` | A start check failure in a locale other than the default | |
| `tasselli.notifications.realtime.sent` | Notices sent | |
| `tasselli.notifications.realtime.failed` | Sends that failed or timed out, never retried | error type |
| `tasselli.notifications.realtime.dropped` | Notices older than `RealtimeBacklog`, not sent | |
| `tasselli.notifications.realtime.unsent` | Notices claimed while no channel is registered | |
| `tasselli.notifications.mail.enqueued` | Mails enqueued to the outbox | |
| `tasselli.notifications.mail.skipped` | Recipients with no address or one the outbox refuses | |
| `tasselli.notifications.mail.cancelled` | Mails of withdrawn notifications taken back from the outbox | |
| `tasselli.notifications.mail.leases_lost` | Fan-outs that lost their lease | |
| `tasselli.notifications.mail.errors` | Fan-out passes that threw and will be retried | |
| `tasselli.notifications.mail.failed` | Deliveries that ended Failed | |
| `tasselli.notifications.mail.recipient_caps` | Fan-outs that reached `MaxGroupRecipients` | |
| `tasselli.notifications.digest.sent` | Digest mails enqueued | |
| `tasselli.notifications.digest.skipped` | Digests with nothing left to send, or no address | |
| `tasselli.notifications.digest.errors` | Digest sends that threw and will be retried | |
| `tasselli.notifications.digest.failed` | Digests that ended Failed | |
| `tasselli.notifications.digest.roll_overs` | Attaches that moved to the next period | `result=immediate` when an item gave up on the digest |
| `tasselli.notifications.push.sent` | Pushes sent | |
| `tasselli.notifications.push.skipped` | Pushes not needed any more | reason: `read` (also removed), `off`, `withdrawn`, `hidden` (may no longer see it), `device`, `type` |
| `tasselli.notifications.push.dropped` | Pushes too late to send | stage: `fan_out` (a whole notification), `send` (one device) |
| `tasselli.notifications.push.gone` | Devices that no longer exist | |
| `tasselli.notifications.push.refused` | Pushes the sender refused | |
| `tasselli.notifications.push.retried` | Sends that will be tried again | |
| `tasselli.notifications.push.failed` | Pushes and fan-outs that ended Failed | error type |
| `tasselli.notifications.push.removals` | Attempts to take a sent push off a device | outcome: `sent`, `skipped` (no longer a device of the person), `dropped` (older than a day), `gone`, `refused` (browsers too), `retried`, `failed` |
| `tasselli.notifications.push.errors` | Exceptions and timeouts: a pass, one send or removal, or a `ForgetAsync` | error type |
| `tasselli.notifications.push.leases_lost` | Fan-outs, sends and removals that lost their lease | |
| `tasselli.notifications.push.recipient_caps` | Fan-outs that reached `MaxGroupRecipients` | |
| `tasselli.notifications.withdrawn` | Notifications withdrawn, counted once the withdrawal is committed; one that two calls withdraw at the same moment can count twice | |
| `tasselli.notifications.purged` | Expired notifications deleted by the retention purge (tag `table=notifications`) | |
| `tasselli.notifications.security.failed` | Security notices that failed or ran out of their budget | type, error type |
| `tasselli.notifications.unsubscribes` | One-click requests | outcome: `Applied`, `Unchanged`, `Superseded`, `Refused` |
| `tasselli.notifications.unsubscribe.refused_bodies` | POSTs refused before the token was read | |

Alert on any rise of `mail.failed`, `digest.failed`, `mail.errors`,
`digest.errors`, `push.failed`, `push.errors` and `security.failed`, and on `mail.leases_lost` that keeps
rising. A few `Refused` unsubscribes are normal, since scanners post to the
URL; a jump after a key rotation means a removed key still signs mail in the
inbox.

### Load figures

The estimates come from the design; the measured figures come from three runs on
PostgreSQL 16.16 on one 10-core machine with 24 GB, with the opt-in load tests
(`TASSELLI_TEST_LOAD=1`). A pass runs three claim queries (realtime,
mail and, when a non-mandatory type allows mail, digest), so 1 000 idle
databases at a 30-second interval are about 100 small indexed queries per
second per node. Each notice costs one reader resolution and one count query
per watcher; the Kit waits 0 to `spreadMs` (2 seconds by default), coalesces
the reads and reads only the count unless the bell is open.

| Measurement | Estimate | Pass threshold | Measured |
| --- | --- | --- | --- |
| Unread count for one reader among 10 000 readers | none | p95 at most 50 ms | 0.60 ms p95 in each run (262 100 rows) |
| 1 000 idle databases at the 30-second `IdleInterval` | about 100 queries per second per node (INFERRED) | at most 200 queries per second per node | 150 statements per second per node: 100 for the claim queries, 50 for the retention purge (15 statements per database every 5 minutes) |
| One notice to 10 000 watchers | about 5 000 reads per second (INFERRED) | the coalesced count reads finish within `spreadMs` plus 3 seconds | 2.3 to 3.8 s, in process, 40 pooled connections |

The idle run predates two savings of the purge: with nothing to delete it now
runs 8 statements per database, about 27 per second per node for 1 000 databases
(INFERRED), plus 2 more once a day per database for the read rows.

The idle run used 1 000 router indexes on one physical database, so the cost of
a connection pool per database is not measured; the hub run had no BFF hop and
one node. A measured figure above its threshold is not a defect by itself. Size your own
database for your volume: the dispatcher's `Parallelism`, `IdleInterval` and
`BatchSize` are the knobs, and the product may cache its reader answer briefly.
