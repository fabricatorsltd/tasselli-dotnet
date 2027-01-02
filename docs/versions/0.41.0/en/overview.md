# Build a product with Tasselli

Tasselli provides reusable .NET building blocks for product backends. Choose
the capabilities your host needs, retain ownership of your domain and deployment,
and upgrade through explicit NuGet versions. It does not install a business application or own
your customer directory, tenant membership, database migrations or frontend.

## Choose your path

- First integration: [create a working API](/tasselli-dotnet/0.41.0/en/first-api).
- Package access: [configure NuGet and run a cache consumer](/tasselli-dotnet/0.41.0/en/getting-started).
- Identity: [choose browser, native or machine authentication](/tasselli-dotnet/0.41.0/en/authentication-paths).
- Outgoing email: [configure SMTP, Microsoft 365 or Google Workspace](/tasselli-dotnet/0.41.0/en/mail-setup).
- Google Cloud and Microsoft Entra ID: [create the applications](/tasselli-dotnet/0.41.0/en/provider-applications).
- A person's mailbox: [connect Microsoft 365 or Gmail by consent](/tasselli-dotnet/0.41.0/en/connecting-mailboxes).
- A person's calendar: [connect Google or Microsoft 365, read events and publish your own](/tasselli-dotnet/0.41.0/en/connecting-calendars).
- Incoming email: [read a connected mailbox](/tasselli-dotnet/0.41.0/en/reading-mailboxes) of Microsoft 365 or over IMAP.
- Security reviewer: [record where sign-ins come from](/tasselli-dotnet/0.41.0/en/access-context).
- Compliance reviewer: [keep a tamper-evident audit trail](/tasselli-dotnet/0.41.0/en/audit-trail).
- Security operator: [detect an intrusion with decoys and alerts](/tasselli-dotnet/0.41.0/en/intrusion-detection), then [prove it with a drill](/tasselli-dotnet/0.41.0/en/security-drill).
- Product architect: [choose package boundaries](/tasselli-dotnet/0.41.0/en/packages).
- API author: [secure browser and machine requests](/tasselli-dotnet/0.41.0/en/request-security).
- Product with several services: [sign the calls between them](/tasselli-dotnet/0.41.0/en/signed-calls).
- Operator: [configure logs and request measurements](/tasselli-dotnet/0.41.0/en/observability).
- Operator: [recover after a restore of the database](/tasselli-dotnet/0.41.0/en/recovery-after-restore), and prepare for it.
- App developer: [use the authoring contract](/tasselli-dotnet/0.41.0/en/authoring).
- Documentation frontend author: [consume the content bundle](/tasselli-dotnet/0.41.0/en/documentation).

## Scope

A host turns on each capability below by registering it. A host that registers
nothing keeps its schema and behavior, and a migration is needed only for the
tables a host maps. A registered capability applies its defaults without further
configuration, such as the default OIDC scopes, the standard `OTEL_*` variables
that observability reads, and the per-account limits on reset and email-link
mail.

- Authentication: opt-in [password](/tasselli-dotnet/0.41.0/en/passwords) credentials with protected
  Argon2id storage, a runtime password and MFA policy, [login routes](/tasselli-dotnet/0.41.0/en/identity-http)
  over a server-side login continuation, [signed session assertions](/tasselli-dotnet/0.41.0/en/bff-authentication),
  [staff impersonation](/tasselli-dotnet/0.41.0/en/strong-authentication), [session listing](/tasselli-dotnet/0.41.0/en/mobile-authentication#list-the-subjects-sessions)
  and [email confirmation](/tasselli-dotnet/0.41.0/en/identity-http#confirm-an-email-address) by a
  subject-bound link or a grouped six-character code.
- Native and browser clients: a native app can
  [use a device key as a factor](/tasselli-dotnet/0.41.0/en/native-app#use-a-device-key-as-a-factor),
  an Android app that shows the site in a WebView can use
  [the passkeys of its browser sessions](/tasselli-dotnet/0.41.0/en/strong-authentication#accept-passkeys-from-an-android-apps-webview),
  and hub connections [close on revocation](/tasselli-dotnet/0.41.0/en/strong-authentication#immediate-close-on-revocation).
- Providers: [OIDC scopes](/tasselli-dotnet/0.41.0/en/oidc-scopes-profile#configure-exact-scopes) default
  to `openid email profile` for Google and Microsoft, [runtime external providers](/tasselli-dotnet/0.41.0/en/runtime-external-login#sign-in-through-tasselli)
  can end in a Tasselli login, and a provider that cannot force a fresh login may opt
  in to [reauthentication from a recent provider session](/tasselli-dotnet/0.41.0/en/identity-http#choose-the-freshness).
  Provider-only users can
  [reauthenticate at their OIDC provider](/tasselli-dotnet/0.41.0/en/identity-http#reauthenticate-through-an-external-provider).
- Authorization: an owner-keyed [permission router](/tasselli-dotnet/0.41.0/en/authorization),
  [endpoint assurance](/tasselli-dotnet/0.41.0/en/authorization#combine-permission-and-assurance) with
  opt-in `ResultEnvelope` denials, durable [action limits](/tasselli-dotnet/0.41.0/en/action-limits),
  [action confirmation](/tasselli-dotnet/0.41.0/en/action-confirmation) with a typed phrase, fresh
  authentication or both, and [conditional access](/tasselli-dotnet/0.41.0/en/conditional-access) with
  trusted network zones.
- Audit and detection: an [operation audit trail](/tasselli-dotnet/0.41.0/en/audit-trail) with a hash
  chain, signed checkpoints, offline verification and export, an
  [access context](/tasselli-dotnet/0.41.0/en/access-context), [intrusion detection](/tasselli-dotnet/0.41.0/en/intrusion-detection)
  with decoys and durable alerts, a [security drill](/tasselli-dotnet/0.41.0/en/security-drill) for test
  environments, and [subject erasure](/tasselli-dotnet/0.41.0/en/subject-erasure).
- Mail and notifications: a durable [mail outbox](/tasselli-dotnet/0.41.0/en/background-work#persist-before-delivery)
  with a delivery log and redacted previews, [mail template](/tasselli-dotnet/0.41.0/en/mail-templates)
  layouts, [transactional mail](/tasselli-dotnet/0.41.0/en/transactional-mail) with `List-Unsubscribe`
  headers, [attachments](/tasselli-dotnet/0.41.0/en/connected-mail#attachments) by value or by reference,
  a [tenant dispatcher](/tasselli-dotnet/0.41.0/en/background-work#dispatch-the-outbox-of-every-tenant-database),
  and [notifications](/tasselli-dotnet/0.41.0/en/notifications) with an inbox, realtime and mail delivery.
- Data and collaboration: [tenant isolation](/tasselli-dotnet/0.41.0/en/tenant-isolation),
  [tenant databases](/tasselli-dotnet/0.41.0/en/tenant-databases),
  [single-use emailed intents](/tasselli-dotnet/0.41.0/en/one-time-intents),
  [document presence](/tasselli-dotnet/0.41.0/en/presence) and
  [workflows drawn at run time](/tasselli-dotnet/0.41.0/en/workflows).
- Runtime: [presentation](/tasselli-dotnet/0.41.0/en/presentation-localization) with a zoned
  calendar-day clock, and [observability](/tasselli-dotnet/0.41.0/en/observability), which reads the
  standard `OTEL_*` variables to
  [choose where telemetry goes](/tasselli-dotnet/0.41.0/en/observability#choose-where-telemetry-goes).

Consumers retain their explicitly selected release line. The exported version
must match compiled assemblies; select an explicit package version from the feed.
Page status distinguishes released capabilities from future integrations.

Strong authentication supplies backend integrations, while client bridges and
physical-device acceptance remain product-owned. [Read its boundaries](/tasselli-dotnet/0.41.0/en/strong-authentication)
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
[authentication selection](/tasselli-dotnet/0.41.0/en/authentication-paths), [the BFF](/tasselli-dotnet/0.41.0/en/bff-authentication),
[local sessions](/tasselli-dotnet/0.41.0/en/mobile-authentication) and [presentation](/tasselli-dotnet/0.41.0/en/presentation-localization).
For a worker, start with [mail setup](/tasselli-dotnet/0.41.0/en/mail-setup), [protected secrets](/tasselli-dotnet/0.41.0/en/secret-protection)
and [durable execution](/tasselli-dotnet/0.41.0/en/background-work). For modular applications, review
[persistence composition](/tasselli-dotnet/0.41.0/en/module-persistence) before adding shared mappings.

The [reference introduction](/tasselli-dotnet/0.41.0/en/api-reference) connects these tasks to the exact
package contracts. Use [troubleshooting](/tasselli-dotnet/0.41.0/en/troubleshooting) at the failing boundary.
