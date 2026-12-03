# Notification contracts

Planned for **0.32.0**. This page lists the contracts in
`Tasselli.Application.Notifications`: the ports a product implements, the type
registry, the key grammar, the options and the error codes, and the store in
`Tasselli.Infrastructure.Notifications`: the tables, the writer, the inbox
reads and the preference storage. The dispatcher, hub and HTTP routes that use
them are not in this build yet, and this page grows into the full guide when
they land.

The existing `IRealtimePublisher`, `NotificationAudience` and `RealtimeNotice`
are realtime routing types and do not change; the new types are named
`Inbox...` and `Notification...`.

## Register types and grants

Every type a product publishes is registered at start, with the translation
catalog keys of its title and text, and granted to the publisher apps that may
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
  is always Off. In-app accepts On and Off; mail accepts Immediate, Daily,
  Weekly and Off.
- `Mandatory()` locks the allowed channels: in-app On, mail Immediate, never
  in a digest. A default that says otherwise is refused.
- `Sample` gives the parameters the start-time pattern check formats; their
  names are the declared parameters.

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

The product implements three ports. Tasselli caches none of their answers.

| Port | Answers |
| --- | --- |
| `IInboxAccess` | The reader of a scope (subject, groups with `JoinedAt`, locale), group expansion, which subjects or items are visible now (`VisibleToAsync`, `VisibleItemsAsync`), group locales, visible types and the scope choices |
| `IInboxCatalogScope` | The catalog tenant whose overrides apply to product types in a scope; null for base catalogs only |
| `IInboxRecipientDirectory` | Address (null: no mail), locale and IANA time zone per subject |

A group member sees notifications created at or after the instant the member
joined the group.

## Publication

`InboxPublication(Scope, PublisherApp, Type, Audience, SourceKey)` carries a
tone, parameters, a link, an actor (left out of the audience), at most 8
mentions and an optional lifetime. `InboxAudience.ForSubject` and
`InboxAudience.ForGroup` build the audience. `IInboxPublisher` publishes and
saves in its own context and answers `Duplicate = true` for a source key
already published by the same app in the same scope.

## Options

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

The host stops at start when an option is out of range.

## Error codes

| Code | Meaning |
| --- | --- |
| `Notifications.WrongStore` | The publishing context is not the database the scope routes to |
| `Notifications.NotFound` | No reader, no database or no visible notification |
| `Notifications.Mandatory` | A preference write on a mandatory type |
| `Notifications.InvalidSetting` | A setting the channel does not accept, or a digest value out of range |
| `Notifications.Denied` | The hub refused the scope; the client stops |
| `Notifications.Unavailable` | A product port failed or timed out; the client retries |

`NotificationException` carries one of these codes (or `ActionLimit.Exceeded`).
`UseTasselliExceptionHandler` answers `Notifications.NotFound` with 404,
`Notifications.Mandatory` with 409, `Notifications.InvalidSetting` with 400 and
`ActionLimit.Exceeded` with 429 and `Retry-After`; `Notifications.WrongStore`
is a programming error and stays a 500.

## Store

`AddTasselliNotifications<TContext>()` registers the writer, `IInboxPublisher`,
`INotificationInbox`, the type registry and its start check (also when no type
is registered) and, unless the host registered its own router,
`AddTasselliSingleTenantDatabase<TContext>()`. The host maps the eleven tables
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
| `notification_texts` | Title and text per stored locale, with the catalog revision |
| `notification_mentions` | Mentioned subjects |
| `notification_reads` | Single reads per subject |
| `notification_read_marks` | Read-all watermarks per subject and scope |
| `notification_deliveries` | One row per channel, claimed by the dispatcher |
| `notification_recipients` | Mail recipients of a delivery |
| `notification_digests` | Digest mails per subject, scope and period |
| `notification_preferences` | Stored settings per subject, scope, type and channel |
| `notification_digest_settings` | Digest switch, hour and weekday per subject and scope |
| `notification_unsubscribe_targets` | Targets of unsubscribe tokens; a digest target stores an empty type, so its unique index holds on every provider |

Subject columns hold the account key of `AuthenticationRules.SubjectKey`.
Instants are UTC ticks. The tables run on SQLite and PostgreSQL in tests and on
SQL Server 2022 through the `Category=Postgres` suite; the SQL Server DDL is
checked without filtered indexes.

### Publish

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
   granted, parameters, link, actor, at most 8 mentions, lifetime, and no
   group in the account scope. A failure throws `ArgumentException` and adds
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
5. `PublishBudget`, when set: over budget throws `ActionLimit.Exceeded` before
   anything is added. A publication whose default pattern fails spends no
   budget, and Tasselli's own security notices never spend it. The budget is
   per publisher app, not per scope: one busy scope can use an app's whole
   budget, an accepted trade-off that keeps the limiter to one key. The
   registered `IActionLimiter` records the acquisition in its own storage, so
   it is not rolled back with the caller's transaction.
6. The rows: the notification, its texts and mentions, and one pending
   delivery per channel the type allows.

A link is a path starting with a single `/` (no `//`, `\`, control or format
characters), or an `https` URL without user info whose origin is in
`AllowedLinkOrigins`.

### Texts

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
`tasselli.notifications.stale_catalogs` counts it.

At start the host formats the base patterns of every registered type in every
configured locale with the type's `Sample`. A failure in the default locale
stops the start; one in another locale logs a warning and counts
`tasselli.notifications.start_check_warnings`, since publications fall back.
The check also reports a declared sample parameter that no pattern uses, the
sign of an apostrophe that swallowed a placeholder. A catalog source that loads
lazily may answer differently later; the check does not cover that case.

Patterns use the message formatter (named placeholders and plural selection,
see [presentation and localization](doc:presentation-localization#notification-message-formatter)) with
`NotificationOptions.PluralRules`, the generated CLDR table by default; the
host stops at start when a configured locale has no plural rule.

### Read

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
  account scope is never visible.
- `ListAsync`: newest first by creation instant, the id breaking ties on the
  provider, 1 to 50 per page. The cursor holds one position per database
  index, so the scope's store and the account store page independently.
  `Unread` counts up to 999.
- `MarkReadAsync`: a read row in the database that holds the notification,
  idempotent; an invisible id throws `Notifications.NotFound`.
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
before the route runs, and a write body must be a JSON object of at most
8 KiB. `scope` is a query value; a missing, repeated, malformed or `tasselli:`
scope answers 404.

| Method and path | Body | Answer |
| --- | --- | --- |
| `GET /notifications?scope=&after=&limit=` | | 200 `{ items: [{ id, type, tone, title, text, link, locale, createdAt, read }], unread, unreadCapped, nextAfter }`; `limit` 1 to 50, default 20; `after` is the previous `nextAfter` |
| `GET /notifications/unread?scope=` | | 200 `{ unread, capped }`, up to 999 |
| `POST /notifications/{id}/read?scope=` | `{}` | 204, idempotent; 404 when not visible or not an id |
| `POST /notifications/read-all?scope=` | `{}` | 204 |
| `GET /notifications/scopes` | | 200 `{ scopes: [{ scope, label }] }` from `IInboxAccess.ScopesAsync` |
| `GET /notifications/preferences?scope=` | | 200 `{ digest: { enabled, hour, weekday }, types: [{ type, category, mandatory, channels: { inApp, mail } }] }` |
| `PUT /notifications/preferences/{type}?scope=` | `{ channel, setting }` | 204; 400 `Notifications.InvalidSetting`; 409 `Notifications.Mandatory`; 404 for an invisible type |
| `PUT /notifications/preferences/digest?scope=` | `{ enabled, hour, weekday }` | 204; 400 out of range |

`tone` is `info`, `success`, `warning` or `error`; `channel` is `inApp` or
`mail`; `setting` is `on` or `off` for `inApp` and `immediate`, `daily`,
`weekly` or `off` for `mail`. Other spellings and numbers answer 400. A 200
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

| Outcome | The invocation error the client reads | Client action |
| --- | --- | --- |
| Malformed or `tasselli:` scope, null reader | `An unexpected error occurred invoking 'Watch' on the server. HubException: Notifications.Denied` | Stop |
| A second `Watch` within 2 seconds, a reader port that throws or takes more than 5 seconds | `An unexpected error occurred invoking 'Watch' on the server. HubException: Notifications.Unavailable` | Retry with jitter |

Both refusals leave the previous groups. A reader with an invalid subject or
group aborts the connection. Match the code at the end of the message.
