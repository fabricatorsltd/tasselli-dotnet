# Notification contracts

Planned for **0.32.0**. This page lists the contracts in
`Tasselli.Application.Notifications`: the ports a product implements, the type
registry, the key grammar, the options and the error codes. The store,
dispatcher, hub and HTTP routes that use them are not in this build yet, and
this page grows into the full guide when they land.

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
| Source and group keys | 1 to 200 characters, not blank, no control or format characters |
| Parameters | An object of at most 20 string or safe integer values in 2048 UTF-8 bytes; names follow `[A-Za-z_][A-Za-z0-9_]{0,63}` |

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

## Error codes

| Code | Meaning |
| --- | --- |
| `Notifications.WrongStore` | The publishing context is not the database the scope routes to |
| `Notifications.NotFound` | No reader, no database or no visible notification |
| `Notifications.Mandatory` | A preference write on a mandatory type |
| `Notifications.InvalidSetting` | A setting the channel does not accept, or a digest value out of range |
| `Notifications.Denied` | The hub refused the scope; the client stops |
| `Notifications.Unavailable` | A product port failed or timed out; the client retries |
