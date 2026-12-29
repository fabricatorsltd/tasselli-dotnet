# Build a product with Tasselli

Tasselli provides reusable .NET building blocks for product backends. Choose
the capabilities your host needs, retain ownership of your domain and deployment,
and upgrade through explicit NuGet versions. It does not install a business application or own
your customer directory, tenant membership, database migrations or frontend.

## Choose your path

- First integration: [create a working API](doc:first-api).
- Package access: [configure NuGet and run a cache consumer](doc:getting-started).
- Identity: [choose browser, native or machine authentication](doc:authentication-paths).
- Outgoing email: [configure SMTP, Microsoft 365 or Google Workspace](doc:mail-setup).
- Google Cloud and Microsoft Entra ID: [create the applications](doc:provider-applications).
- A person's mailbox: [connect Microsoft 365 or Gmail by consent](doc:connecting-mailboxes).
- A person's calendar: [connect Google or Microsoft 365, read events and publish your own](doc:connecting-calendars).
- Incoming email: [read a connected mailbox](doc:reading-mailboxes) of Microsoft 365 or over IMAP.
- Security reviewer: [record where sign-ins come from](doc:access-context).
- Compliance reviewer: [keep a tamper-evident audit trail](doc:audit-trail).
- Security operator: [detect an intrusion with decoys and alerts](doc:intrusion-detection), then [prove it with a drill](doc:security-drill).
- Product architect: [choose package boundaries](doc:packages).
- API author: [secure browser and machine requests](doc:request-security).
- Product with several services: [sign the calls between them](doc:signed-calls).
- Operator: [configure logs and request measurements](doc:observability).
- Operator: [recover after a restore of the database](doc:recovery-after-restore), and prepare for it.
- App developer: [use the authoring contract](doc:authoring).
- Documentation frontend author: [consume the content bundle](doc:documentation).

## Scope

A host turns on each capability below by registering it. A host that registers
nothing keeps its schema and behavior, and a migration is needed only for the
tables a host maps. A registered capability applies its defaults without further
configuration, such as the default OIDC scopes, the standard `OTEL_*` variables
that observability reads, and the per-account limits on reset and email-link
mail.

- Authentication: opt-in [password](doc:passwords) credentials with protected
  Argon2id storage, a runtime password and MFA policy, [login routes](doc:identity-http)
  over a server-side login continuation, [signed session assertions](doc:bff-authentication),
  [staff impersonation](doc:strong-authentication), [session listing](doc:mobile-authentication#list-the-subjects-sessions)
  and [email confirmation](doc:identity-http#confirm-an-email-address) by a
  subject-bound link or a grouped six-character code.
- Native and browser clients: a native app can
  [use a device key as a factor](doc:native-app#use-a-device-key-as-a-factor),
  an Android app that shows the site in a WebView can use
  [the passkeys of its browser sessions](doc:strong-authentication#accept-passkeys-from-an-android-apps-webview),
  and hub connections [close on revocation](doc:strong-authentication#immediate-close-on-revocation).
- Providers: [OIDC scopes](doc:oidc-scopes-profile#configure-exact-scopes) default
  to `openid email profile` for Google and Microsoft, [runtime external providers](doc:runtime-external-login#sign-in-through-tasselli)
  can end in a Tasselli login, and a provider that cannot force a fresh login may opt
  in to [reauthentication from a recent provider session](doc:identity-http#choose-the-freshness).
  Provider-only users can
  [reauthenticate at their OIDC provider](doc:identity-http#reauthenticate-through-an-external-provider).
- Authorization: an owner-keyed [permission router](doc:authorization),
  [endpoint assurance](doc:authorization#combine-permission-and-assurance) with
  opt-in `ResultEnvelope` denials, durable [action limits](doc:action-limits),
  [action confirmation](doc:action-confirmation) with a typed phrase, fresh
  authentication or both, and [conditional access](doc:conditional-access) with
  trusted network zones.
- Audit and detection: an [operation audit trail](doc:audit-trail) with a hash
  chain, signed checkpoints, offline verification and export, an
  [access context](doc:access-context), [intrusion detection](doc:intrusion-detection)
  with decoys and durable alerts, a [security drill](doc:security-drill) for test
  environments, and [subject erasure](doc:subject-erasure).
- Mail and notifications: a durable [mail outbox](doc:background-work#persist-before-delivery)
  with a delivery log and redacted previews, [mail template](doc:mail-templates)
  layouts, [transactional mail](doc:transactional-mail) with `List-Unsubscribe`
  headers, [attachments](doc:connected-mail#attachments) by value or by reference,
  a [tenant dispatcher](doc:background-work#dispatch-the-outbox-of-every-tenant-database),
  and [notifications](doc:notifications) with an inbox, realtime and mail delivery.
- Data and collaboration: [tenant isolation](doc:tenant-isolation),
  [tenant databases](doc:tenant-databases),
  [single-use emailed intents](doc:one-time-intents),
  [document presence](doc:presence) and
  [workflows drawn at run time](doc:workflows).
- Runtime: [presentation](doc:presentation-localization) with a zoned
  calendar-day clock, and [observability](doc:observability), which reads the
  standard `OTEL_*` variables to
  [choose where telemetry goes](doc:observability#choose-where-telemetry-goes).

Consumers retain their explicitly selected release line. The exported version
must match compiled assemblies; select an explicit package version from the feed.
Page status distinguishes released capabilities from future integrations.

Strong authentication supplies backend integrations, while client bridges and
physical-device acceptance remain product-owned. [Read its boundaries](doc:strong-authentication)
before exposing any method in a product.

## What you get

The dependency-free Kernel contains results, errors and identity primitives.
Application defines provider-neutral ports. Optional adapters implement cache,
diagnostics, mail, templates, schedules, validation, realtime and MCP. The host
selects adapters explicitly; installing a package does not configure middleware,
credentials, persistence, access policies or remote services.

Start with a working integration, then follow the corresponding concept and API
reference. Generated signatures supplement authored guides; missing API summaries
are reported instead of guessed.

## Follow a complete integration path

For a browser product, continue from the first API through
[authentication selection](doc:authentication-paths), [the BFF](doc:bff-authentication),
[local sessions](doc:mobile-authentication) and [presentation](doc:presentation-localization).
For a worker, start with [mail setup](doc:mail-setup), [protected secrets](doc:secret-protection)
and [durable execution](doc:background-work). For modular applications, review
[persistence composition](doc:module-persistence) before adding shared mappings.

The [reference introduction](doc:api-reference) connects these tasks to the exact
package contracts. Use [troubleshooting](doc:troubleshooting) at the failing boundary.
