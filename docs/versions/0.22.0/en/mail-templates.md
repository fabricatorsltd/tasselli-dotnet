# Store localized mail templates

Keep transactional mail templates in the database, one row per app, key and
locale, and render them into `OutgoingMail` through the existing
`ITemplateRenderer`. Foundation owns the locale allowlist, the fallback chain
and the revision; the product owns the template text, who may edit it and when
mail is sent. Available since **0.22.0**.

## Register templates and the store

Reference `Fabricators.Templating.Scriban` and `Fabricators.Infrastructure`:

```csharp
services.AddFoundationMailTemplates(options =>
{
    options.Locales.Add("en");
    options.Locales.Add("it");
    options.Locales.Add("it-CH");
    options.DefaultLocale = "en";
});
services.AddFoundationMailTemplateStore<AppDbContext>();
```

`AddFoundationMailTemplates` also registers the Scriban renderer with its
default bounds. Startup fails when the allowlist is empty, has invalid or
case-insensitive duplicate tags, or does not contain the default. The store uses
the host's `IDbContextFactory<AppDbContext>`. Apply the mapping and generate the
migration with your own EF tooling; Foundation ships no migrations:

```csharp
modelBuilder.ApplyConfiguration(new MailTemplateConfiguration("mail"));
```

The `mail_templates` table is keyed by `AppId`, `Key` and `Locale` and holds the
subject, text and optional HTML sources, the HTML escaping mode, the revision
and the last update in UTC ticks.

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

- The subject and the text body render as `TemplateOutputKind.Text`. A rendered
  subject that is empty, longer than 998 characters or contains a control,
  format or separator character, such as a line break or a bidirectional
  override, is rejected.
- The HTML body renders with the row's `HtmlKind`: `Html` escapes values, and
  `HtmlExplicitEscaping` leaves escaping to the template's `html.escape` calls.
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

## Edit templates and revisions

`IMailTemplateStore.SaveAsync` creates or replaces a row and sets its revision
from the content: `MailTemplateContent.ComputeRevision()` is a SHA-256 of the
subject, text and HTML sources and the HTML mode. Every edit therefore changes
the revision, and seed migrations can compute the same value. Pass the revision
you read as `expectedRevision` to reject concurrent edits; `null` is returned on
conflict. Save through `LocalizedMailTemplates.SaveAsync`, which stores the
allowlisted spelling of the locale and rejects others; the store alone accepts
any well-formed tag, and a row whose locale is not allowlisted is never served.

There is no template lookup cache. Each render runs one indexed query, and the
Scriban parse cache is keyed by a SHA-256 of each source, so an edited or newly
added row applies on the next render on every instance. Add your own cache only
if it is keyed by the resolved row (app, key, resolved locale and revision),
never by the requested locale.

## Bounds

| Field | Limit |
| --- | --- |
| `AppId`, `Key` | Lower-case identifiers, at most 128 characters |
| `Locale` | BCP 47 style tag, at most 35 characters |
| Allowlist | 1 to 64 locales |
| Subject source | 2000 characters |
| Text and HTML sources | 65,536 characters each |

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
not by a provider error code. Foundation runs the store against SQLite and
PostgreSQL. For SQL Server it checks the generated DDL and the SQL each store
operation sends, without a live server; run your own integration tests against
your SQL Server before release.

Next: [mail setup](/dotnet-foundation/0.22.0/en/mail-setup) and
[presentation localization](/dotnet-foundation/0.22.0/en/presentation-localization).
