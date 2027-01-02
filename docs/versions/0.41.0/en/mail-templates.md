# Store localized mail templates

Keep transactional mail templates in the database, one row per app, key and
locale, and render them into `OutgoingMail` through the existing
`ITemplateRenderer`. Tasselli owns the locale allowlist, the fallback chain
and the revision; the product owns the template text, who may edit it and when
mail is sent.

## Register templates and the store

Reference `Tasselli.Templating.Scriban` and `Tasselli.Infrastructure`:

```csharp
services.AddTasselliMailTemplates(options =>
{
    options.Locales.Add("en");
    options.Locales.Add("it");
    options.Locales.Add("it-CH");
    options.DefaultLocale = "en";
});
services.AddTasselliMailTemplateStore<AppDbContext>();
```

`AddTasselliMailTemplates` also registers the Scriban renderer with its
default bounds. Startup fails when the allowlist is empty, has invalid or
case-insensitive duplicate tags, or does not contain the default. Call it once:
a second call throws `InvalidOperationException` before it
registers anything, instead of running both configure callbacks. The store uses
the host's `IDbContextFactory<AppDbContext>`. Apply the mapping and generate the
migration with your own EF tooling; Tasselli ships no migrations:

```csharp
modelBuilder.ApplyConfiguration(new MailTemplateConfiguration("mail"));
```

The `mail_templates` table is keyed by `AppId`, `Key` and `Locale` and holds the
subject, text and optional HTML sources, the HTML escaping mode, the revision
and the last update in UTC ticks.

## Ship templates with the application

Templates that the product owns, such as system
mail, can ship as JSON files inside the application instead of rows that a
person edits. Write one file per app and locale:

```json
{
  "format": 1,
  "appId": "app",
  "locale": "it",
  "templates": [
    {
      "key": "password-reset",
      "subject": "Reimposta la password, {{ Name }}",
      "text": "Apri {{ Link }}",
      "html": "<p>Apri <a href=\"{{ Link }}\">il link</a></p>",
      "htmlKind": "Html"
    }
  ]
}
```

- `format` must be `1`. `appId`, `locale`, `templates`, and each entry's `key`
  and `subject` are required; `text`, `html`, `htmlKind` and
  `layout` are optional. An entry needs `text`, `html` or both.
  `htmlKind` is `Html` (the default) or `HtmlExplicitEscaping`.
- There is no revision field: each revision is computed with
  `ComputeRevision()`, as for stored rows.
- Unknown or duplicate properties, comments, trailing commas, a nesting depth
  above 8, invalid identifiers or tags, and content outside the
  [bounds](/tasselli-dotnet/0.41.0/en/mail-templates#bounds) are rejected. The same (app, key, locale) may appear once
  across all files; locales are compared without case.

Load the files with `PackagedMailTemplates`, from embedded resources or from
any `IFileProvider`. Loading reads and validates every file, so invalid content
throws `InvalidDataException` while the host registers services, and an empty
match also throws, so a mistyped prefix cannot start a host with no templates:

```csharp
// <EmbeddedResource Include="MailTemplates/*.json" /> in the project file.
PackagedMailTemplates packaged = PackagedMailTemplates.FromAssembly(
    typeof(Program).Assembly,
    "MyApp.MailTemplates."
);
// Or: PackagedMailTemplates.FromFileProvider(
//     builder.Environment.ContentRootFileProvider, "MailTemplates");
```

`FromAssembly` reads the resources whose names start with the prefix and end
with `.json`; `FromFileProvider` reads the `.json` files directly inside the
directory. The locale comes from the file content, not from the file name, and
must use the allowlist spelling: rows are matched by exact locale, so a file
with `IT` is never served for an allowlisted `it`. Name embedded files
`{locale}.json`, such as `it.json`: MSBuild moves a resource named like
`app.it.json` into a satellite assembly, where `FromAssembly` does not look,
unless the item sets `WithCulture="false"`.

A modular host can keep each module's templates in its own assembly and combine
the packages before registering them. `Combine` throws `InvalidDataException`
when the same (app, key, locale) appears in more than one package, comparing
locales without case:

```csharp
PackagedMailTemplates packaged = PackagedMailTemplates.Combine(
    PackagedMailTemplates.FromAssembly(typeof(IdentityModule).Assembly, "MyApp.Identity.MailTemplates."),
    PackagedMailTemplates.FromAssembly(typeof(BillingModule).Assembly, "MyApp.Billing.MailTemplates.")
);
```

### Serve them read-only

```csharp
services.AddTasselliMailTemplates(options => { /* allowlist */ });
services.AddTasselliPackagedMailTemplateStore(packaged);
```

`PackagedMailTemplateStore` is an `IMailTemplateStore` with no database: reads
take 1 to 16 locales, as with the EF store, and match app, key and locale by
their exact spelling. `SaveAsync` and `DeleteAsync` throw
`NotSupportedException`. Rows carry their computed revision and `UpdatedAt` set
to the Unix epoch. Register one store: `AddTasselliPackagedMailTemplateStore`
throws when an `IMailTemplateStore` is already registered, so calling it after
`AddTasselliMailTemplateStore` fails at startup. The reverse order does not
fail: `AddTasselliMailTemplateStore` uses `TryAdd` and silently keeps the
packaged store. A packaged locale
that is not in the allowlist is never served.

### Seed them into the database

To serve packaged templates from `mail_templates` through the EF store, sync
the package, for example in a startup or deployment step:

```csharp
var store = new EfMailTemplateStore<AppDbContext>(dbContextFactory);
MailTemplateSyncResult result = await store.SyncAsync(
    packaged,
    MailTemplateSyncMode.InsertMissing,
    timeProvider.GetUtcNow(),
    cancellationToken
);
```

`SyncAsync` syncs by (app, key, locale) without hand-written SQL: it reads the
stored revisions once per app and chunk of 64 packaged keys, adds missing rows
in one `SaveChanges`, and then, with `MailTemplateSyncMode.ReplaceChanged`,
replaces each row whose revision differs with one conditional update.
`InsertMissing` only adds missing rows and keeps every stored row, so edits made
through `SaveAsync` survive every deploy. `ReplaceChanged` also replaces rows
edited through `SaveAsync`, even when the package did not change; use it only
when the package owns those keys. A replacement applies only while the row
still has the revision that sync read: a row edited or deleted by a concurrent
writer in between is skipped and counted in `Conflicted`. A row that a
concurrent sync already moved to the packaged revision counts as `Unchanged`.
Rows absent from the package are kept. Running it again with the same package
changes nothing. When a concurrent writer inserts one of the missing rows
first, `SyncAsync` reads again once.

## Choose the locale

`MailTemplateLocales.Chain(requested)` builds an explicit fallback chain: the
requested tag, then each parent obtained by removing the last subtag, then the
default. Only allowlisted values are kept, in their configured casing. With the
configuration above:

| Requested | Chain |
| --- | --- |
| `it-CH` or `IT-ch` | `it-CH`, `it`, `en` |
| `it-IT` | `it`, `en` |
| `fr-FR`, `xx`, empty or malformed | `en` |

A requested locale can come from a client header. It never widens what the
store is asked for: every lookup reads only allowlisted locales, at most the
chain's length, in one query. Tags are checked with a bounded pattern; the
service does not call `CultureInfo` on client input.

## Render a mail

```csharp
LocalizedMail mail = await templates.RenderAsync(
    "app",
    "password-reset",
    requestLocale,
    JsonSerializer.SerializeToElement(new { Name = user.DisplayName, Link = link }),
    cancellationToken
);
await transport.SubmitAsync(
    mail.ToOutgoingMail(messageId, "noreply@app.example", [user.Email])
);
```

- The subject and the text body render as `TemplateOutputKind.Text`. In a rendered
  subject each run of control, format and line or paragraph separator characters,
  such as a line break, a bidirectional override or an invisible joiner in a name,
  becomes one space, so the subject is always one line. An emoji built from several
  others shows as its parts. A subject longer than 500 characters is cut there, and
  a blank one is rejected.
- The HTML body renders with the row's `HtmlKind`: `Html` escapes values, and
  `HtmlExplicitEscaping` leaves escaping to the template's `html.escape` calls.
  `Html` also escapes the characters `&`, `<`, `>`, `"` and `'` in the names of the
  fields, for a template that prints them; a field is still found by its own name. Do
  not add `html.escape` to a name there, and compare a name in its escaped form, such
  as `"R&amp;D"`.
- Escaping does not check where a link goes. Build every link in your application, or
  check that an address a person typed starts with `https://`, before it goes into the
  data.
- `LocalizedMail` carries the resolved `Locale` and `Revision` for audit.
- `ResolveAsync` returns the resolved `MailTemplate` without rendering, for
  callers that split digests with `TemplateBatchComposer`.

## Reference inline images

Templates may reference images as `cid:` URLs. Pass the images when building
the message:

```csharp
OutgoingMail outgoing = mail.ToOutgoingMail(
    messageId,
    from,
    [recipient],
    [new MailInlineImage("logo", "image/png", logoBytes)]
);
```

The transports validate the images and require each one to be referenced from
the HTML body. Images are not stored in the template row.

## Wrap mail in a layout

A template can name a layout row of the same app
with `LayoutKey`. Rendering then works in two passes: the template renders
first, and the layout renders around it.

```csharp
await templates.SaveAsync(
    "app",
    "frame",
    "en",
    new MailTemplateContent(
        "[App] {{ subject }}",
        null,
        "<div data-mail-text=\"skip\">{{ html.escape subject }}</div><main>{{ body }}</main>"
    )
    {
        HtmlKind = TemplateOutputKind.HtmlExplicitEscaping,
    },
    null,
    now
);
await templates.SaveAsync(
    "app",
    "password-reset",
    "en",
    new MailTemplateContent(
        "Reset your password",
        null,
        "<p>Open <a href=\"{{ Link }}\">the link</a></p>"
    )
    {
        LayoutKey = "frame",
    },
    null,
    now
);
```

- The layout renders with `subject`, `text`, `body` and `data`. `body` is the
  rendered HTML of the template and `data` is the original model. The HTML slot
  is called `body` because `html` is the escaping helper in
  `HtmlExplicitEscaping` templates.
- Only `body` may be printed raw in the layout's HTML, because it is already
  escaped HTML. `subject`, `text` and every `data.*` value are plain text and
  must go through `html.escape`, or a subject such as `<img onerror=...>`
  becomes markup.
- The layout is resolved through the locale chain of the template's resolved
  locale, so an Italian template uses an Italian layout when there is one and
  the default layout otherwise.
- The layout row must use `HtmlExplicitEscaping` and must not name a layout of
  its own; otherwise rendering throws `InvalidOperationException`. A missing
  layout throws `MailTemplateNotFoundException`.
- `LocalizedMail.LayoutKey` and `LayoutRevision` record the layout used.
- `ApplyLayoutAsync(content, appId, layoutKey, data)` wraps parts you rendered
  yourself, such as each `TemplateBatchComposer` part.
- Fixed images of a layout, such as a logo, come from an `IMailLayoutImages`
  that the host registers. The default outbox renderer attaches only those the
  final HTML references by `cid:`; an image id that an item image also uses is
  an error.

## Derive the text from HTML

A template or layout with HTML may leave
`TextSource` null. The text is then derived from the rendered HTML by
`IMailTextDeriver`; `HtmlMailTextDeriver` is registered by
`AddTasselliMail`, `AddTasselliConnectedMail`,
`AddTasselliGraphSystemMail` and `AddTasselliGoogleSystemMail`.
`LocalizedMailTemplates` without a deriver throws when it meets a null
`TextSource`.

- `head`, `style`, `script`, `title` and `template` elements, elements with the
  `hidden` attribute or an inline `display:none`, and any element marked
  `data-mail-text="skip"`, such as a preheader or a logo link, are skipped.
- A link becomes `label (url)` for an `http` or `https` URL that differs from
  its label. `mailto:`, `cid:` and `#` links keep only the label, and a link
  whose only content is images is dropped.
- Block elements and `br` start new lines, list items start with `- `, entities
  are decoded, whitespace is collapsed and at most one blank line is kept.
- Input over 1,048,576 characters throws `TemplateLimitException`.

Without a layout, the derived text comes from the template's own HTML.
With a layout, a template's text is its rendered `TextSource` or its derived
HTML, and the final text is the layout's `TextSource` rendered with `text`, or
the text derived from the final HTML.

## Edit templates and revisions

`IMailTemplateStore.SaveAsync` creates or replaces a row and sets its revision
from the content: `MailTemplateContent.ComputeRevision()` is a SHA-256 of the
subject, text and HTML sources, the HTML mode and the layout key. Every edit
therefore changes the revision, and seed migrations can compute the same value.
Content without a layout and with a text source keeps its revision when you
add layouts, so stored revisions stay valid. Pass the revision
you read as `expectedRevision` to reject concurrent edits; `null` is returned on
conflict. Save through `LocalizedMailTemplates.SaveAsync`, which stores the
allowlisted spelling of the locale and rejects others; the store alone accepts
any well-formed tag, and a row whose locale is not allowlisted is never served.

Each render asks the database which rows and revisions exist, with one indexed
query, so an edited or newly added row applies on the next render on every
instance. When the host registers an `ICacheService`, for example with
`AddTasselliCache`, the sources themselves come from it: an entry is keyed by
its revision, which is a hash of the sources, so it never goes stale and needs
no invalidation. The first render of a revision runs a second query to fill the
cache. A cache that fails, or returns something that does not match its
revision, costs a read of the database; one that does not answer costs up to a
quarter of a second more. A row whose stored revision is not `ComputeRevision()`
of its content is not put in the cache. If you change the sources with your own
SQL, set the new revision too: with the old one, a cached copy of the old text
is sent until it expires. With a
[rule for what leaves the process](/tasselli-dotnet/0.41.0/en/caching#choose-what-leaves-the-process), name
`MailTemplateContent` in it to share the sources.

```csharp
builder.Services.AddTasselliMailTemplateStore<AppDbContext>(options =>
{
    options.CacheDuration = TimeSpan.FromHours(6); // default 1 hour
    // options.Cache = false; reads the whole rows on every render
});
```

The Scriban parse cache is keyed by a SHA-256 of each source as well.

### Who may edit a template

A template decides where every value of its model goes, so whoever edits it handles
those values. Give each template key to the people you trust with its model:

| Template | Who edits it |
| --- | --- |
| Password reset, sign-in link, confirmation, invitation, one-time code | Only the people who run the host. Ship them with the application |
| Texts without a secret in the model, such as a newsletter or an order notice | A customer can edit them, for that customer's own mail |
| A layout | The people trusted with every template that names it: it receives the whole model as `data` |

- **Check the key on the server on every save.** Keep a list of the keys a customer may
  edit, refuse all the others, and check the `LayoutKey` too. Variants need the same
  rule: your `IMailTemplateVariants` returns a customer's text only for those keys.
- **Offer words instead of the template.** To let a customer change the tone of a
  message that carries a link, keep the template yours and pass their greeting or
  signature as a value of the model. `Html` escapes it; with `HtmlExplicitEscaping`
  print it through `html.escape`, or their text becomes markup.
- **The limits of the renderer do not judge a text.** They bound the output, the loops
  and what a template can reach, not how long it runs or what it does with its model.
- **Give each customer a variant of its own to edit.** In the outbox the mail of a slow
  variant [waits](/tasselli-dotnet/0.41.0/en/background-work#what-the-dispatcher-does), and the mail of the
  others goes on. A slow text that customers share is not held: each of its items makes
  the mail behind it wait, for up to 30 seconds.

Show a preview before saving. Render the text with fixed sample data, never with the
data of a real person or a working link, and show the HTML in a frame without scripts
or access to your page:

```csharp
using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
limit.CancelAfter(TimeSpan.FromSeconds(5));
LocalizedMail preview = await Task
    .Run(() => templates.RenderAsync(edited, SampleData, limit.Token), limit.Token)
    .WaitAsync(limit.Token);
```

The token limits the time: a template that is still running stops at its next step. One
step alone, such as a search in a very long text, can go on for some seconds, and the
call would hold your request until then.
`Task.Run` with `WaitAsync` ends the request on time and leaves that step to finish in
the background, so also limit how many previews one person can start.

```html
<iframe sandbox srcdoc="(the encoded HtmlBody)"></iframe>
```

## Variants

A host may want other words for the same mail, by theme, sales channel, kind of
customer or anything else. A `MailTemplateVariant` is a value of the host, 1 to
128 printable ASCII characters, that you give when you render. Tasselli does not
read it: it passes it to your `IMailTemplateVariants` and puts it in the cache
key. You store the texts, decide who may edit them and handle conflicts between
edits.

Register your implementation beside `AddTasselliMailTemplates` and any store,
with `Tasselli.Infrastructure`:

```csharp
services.AddTasselliMailTemplateVariants<OwnTexts>();

public sealed class OwnTexts(IOwnTextTable table) : IMailTemplateVariants
{
    public async Task<IReadOnlyList<MailTemplate>> ReadAsync(
        string appId,
        string key,
        IReadOnlyList<string> locales,
        MailTemplateVariant variant,
        CancellationToken cancellationToken
    )
    {
        // database:theme or database:theme:version, as the host built it.
        string[] parts = variant.Value.Split(':');
        var rows = await table.ReadAsync(
            short.Parse(parts[0], CultureInfo.InvariantCulture),
            parts[1],
            appId,
            key,
            locales,
            cancellationToken
        );
        return
        [
            .. rows.Select(row =>
            {
                var content = new MailTemplateContent(row.Subject, row.Text, row.Html)
                {
                    LayoutKey = row.LayoutKey,
                };
                return new MailTemplate(
                    appId,
                    key,
                    row.Locale,
                    content,
                    content.ComputeRevision(),
                    row.UpdatedAt
                );
            }),
        ];
    }
}
```

`ReadAsync` returns the texts that the value has among the given locales, or an
empty list. Take everything that selects a text from its arguments, never from
the current user or tenant: the outbox renders without them. Each returned text
must have the app and key asked for, one of the locales, at most once, valid
content and a revision of 1 to 64 characters. Anything else fails the render and
is not cached.

For each locale of the fallback chain, the variant's text comes first and then
the common one: a person who reads Italian gets the common Italian text before
the variant's English one. Layouts follow the same order with the same variant,
so a variant can have its own frame around a common text, or its own text in
the common frame. `ResolveAsync`, both `RenderAsync` and `ApplyLayoutAsync` take
the variant together with a cancellation token. A call without a variant never
reaches your code. A call with a variant and no registered
`IMailTemplateVariants` throws `InvalidOperationException`: the common words
would be the wrong ones.

### What goes in the value

Two renders with the same value may get the same texts. Put in it whatever tells
your texts apart, the tenant database included when the host has several:
otherwise two tenants with the same value share a cache entry and one gets the
text of the other.

With an `ICacheService`, the answer of `ReadAsync`, an empty one included, is
cached under a hash of the variant, app, key and locales. A cache that fails or
is slow costs a call of your code, while an error of your code always fails the
render.

A value with a version shows an edit on the next render, because the new version
is a new cache key:

```csharp
LocalizedMail mail = await templates.RenderAsync(
    "app",
    "invoice",
    requestLocale,
    data,
    new MailTemplateVariant($"{databaseIndex}:{theme.Id}:{theme.TextVersion}"),
    cancellationToken
);
```

Without the version, as in `$"{databaseIndex}:{theme.Id}"`, an edit can take
as long as `CacheDuration`:

```csharp
services.AddTasselliMailTemplateVariants<OwnTexts>(options =>
{
    options.CacheDuration = TimeSpan.FromMinutes(5); // default 1 hour
    // options.Cache = false; calls ReadAsync on every render
});
```

### Variants in the outbox

The default outbox renderer asks an optional `IMailOutboxVariantResolver` for
the variant of an item. `Context` is the value that the host set when it
enqueued the mail:

```csharp
services.AddScoped<IMailOutboxVariantResolver, ItemTheme>();

public sealed class ItemTheme : IMailOutboxVariantResolver
{
    public MailTemplateVariant? Resolve(MailOutboxEntry entry) =>
        entry.Context is { } theme
            ? new($"{entry.DatabaseIndex ?? 0}:{theme}")
            : null;
}
```

Without a resolver, or when it returns null, the mail renders with the common
texts. The same entry must give the same variant on every node. This value has no
version, so an edited text can take as long as `CacheDuration`. Previews render
through the same path after the send, so they show the same words unless the
text was edited in between.

An error of your code fails the render. In the outbox, as for any render, the
default classifier tries again only after database, timeout and I/O errors; any
other exception, a missing `IMailTemplateVariants` included, fails the item.

## Bounds

| Field | Limit |
| --- | --- |
| `AppId`, `Key` | Lower-case identifiers, at most 128 characters |
| `Locale` | BCP 47 style tag, at most 35 characters |
| Allowlist | 1 to 64 locales |
| Variant value | 1 to 128 printable ASCII characters |
| Revision of a variant text | 1 to 64 characters |
| Subject source | 2000 characters |
| Text and HTML sources | 65,536 characters each |
| Packaged files | 1 to 64 per package, each at most 4 MiB with 1 to 256 templates |
| Combined packages | At most 16384 templates in total |

Rendering keeps the renderer's own source, model and output budgets.

## Move an existing template table

An existing host may store `LegacyMailTemplate` rows keyed by `Key` and
`Locale`, with one body, an `IsHtml` flag and a hand-bumped `Version`. To move
onto this API:

1. Configure the allowlist with the locales the host serves and a default
   locale, which keeps the current canonical fallback. Keep reading the `x-locale` header in
   `RequestLocale`, but pass its first segment unchanged: the chain now does
   the region fallback and the allowlist check.
2. Apply `MailTemplateConfiguration("mail")` and add a migration that creates
   `mail_templates` next to `LegacyMailTemplates`.
3. Seed the new rows from the legacy seed data with app ID `app`, the same keys
   and locales, the legacy subject column as `SubjectSource` and the legacy body column as
   `HtmlSource` with `HtmlKind = HtmlExplicitEscaping`, because the stored bodies
   already call `html.escape`. Compute each revision with `ComputeRevision()`
   when generating the seed. `Id`, `Version` and `CreatedAt` are dropped.
4. `OutgoingMail` needs a text part. Write a plain-text `TextSource` for each
   template; until then an empty `TextSource` sends an empty text part.
5. In the host's template renderer, replace the legacy `FindAsync` with
   `LocalizedMailTemplates.ResolveAsync("app", key, locale)` and render with
   `RenderAsync`. `RenderPartsAsync` keeps `TemplateBatchComposer` over the
   resolved `Content.HtmlSource` and `Content.HtmlKind`.
6. Drop the compiled-template cache keyed by `Version`; the parse cache already
   follows content. Remove `LegacyMailTemplates` in a later release, once nothing
   reads it.

## Supported providers

The store uses only provider-neutral EF operations: the locale filter is a
disjunction of plain parameters, not a collection or JSON parameter, and an
insert conflict is detected by re-reading the row after a `DbUpdateException`,
not by a provider error code. Tasselli runs the store against SQLite,
PostgreSQL and SQL Server 2022. `SyncAsync` runs against SQLite only: for SQL
Server the read and the insert it sends are checked without a live server, so
try it on yours before release.

Next: [mail setup](/tasselli-dotnet/0.41.0/en/mail-setup) and
[presentation localization](/tasselli-dotnet/0.41.0/en/presentation-localization).
