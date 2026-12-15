# Build a product with Tasselli

Tasselli provides reusable .NET building blocks for product backends. Choose
the capabilities your host needs, retain ownership of your domain and deployment,
and upgrade through explicit NuGet versions. It does not install a business application or own
your customer directory, tenant membership, database migrations or frontend.

## Choose your path

- First integration: [create a working API](/tasselli-dotnet/0.35.0/en/first-api).
- Package access: [configure NuGet and run a cache consumer](/tasselli-dotnet/0.35.0/en/getting-started).
- Identity: [choose browser, native or machine authentication](/tasselli-dotnet/0.35.0/en/authentication-paths).
- Outgoing email: [configure SMTP, Microsoft 365 or Google Workspace](/tasselli-dotnet/0.35.0/en/mail-setup).
- Security reviewer: [record where sign-ins come from](/tasselli-dotnet/0.35.0/en/access-context).
- Compliance reviewer: [keep a tamper-evident audit trail](/tasselli-dotnet/0.35.0/en/audit-trail).
- Security operator: [detect an intrusion with decoys and alerts](/tasselli-dotnet/0.35.0/en/intrusion-detection), then [prove it with a drill](/tasselli-dotnet/0.35.0/en/security-drill).
- Product architect: [choose package boundaries](/tasselli-dotnet/0.35.0/en/packages).
- API author: [secure browser and machine requests](/tasselli-dotnet/0.35.0/en/request-security).
- Operator: [configure logs and request measurements](/tasselli-dotnet/0.35.0/en/observability).
- App developer: [use the authoring contract](/tasselli-dotnet/0.35.0/en/authoring).
- Documentation frontend author: [consume the content bundle](/tasselli-dotnet/0.35.0/en/documentation).

## Release and scope

This bundle describes **0.35.0**. [Document presence](/tasselli-dotnet/0.35.0/en/presence) shows who
else has a record open, with beat, leave and read routes and a hub that sends
content-free change notices; it adds one table that the host migrates. Mail can
carry [attachments](/tasselli-dotnet/0.35.0/en/connected-mail#attachments) by value or by reference, a
[tenant dispatcher](/tasselli-dotnet/0.35.0/en/background-work#dispatch-the-outbox-of-every-tenant-database)
sends the outbox of every tenant database, and Microsoft Graph can send large
mail as a draft with upload sessions. Observability reads the standard `OTEL_*`
variables to [choose where telemetry goes](/tasselli-dotnet/0.35.0/en/observability#choose-where-telemetry-goes),
and `OtlpEndpoint` is now a base URI. A native app can
[use a device key as a factor](/tasselli-dotnet/0.35.0/en/native-app#use-a-device-key-as-a-factor) for
step-up, action confirmation and an optional login second factor, with one
nullable column that the host migrates.
In version 0.34.0 an endpoint can
[confirm a sensitive action](/tasselli-dotnet/0.35.0/en/action-confirmation) with a typed phrase,
fresh authentication or both, and spend a one-use ticket in the handler's
transaction. [Conditional access](/tasselli-dotnet/0.35.0/en/conditional-access) names trusted network
zones and adds a second factor, a fresh step-up or a refusal at login, refresh,
step-up and tenant entry, with source blocks and country conditions that can
only deny. Opt-in relaxations can remember a second factor or accept an older
step-up inside listed zones.
Both add tables that the host migrates.
In version 0.33.3 an Android app that shows the site in a WebView can use
[the passkeys of its browser sessions](/tasselli-dotnet/0.35.0/en/strong-authentication#accept-passkeys-from-an-android-apps-webview),
once its signing key is listed.
In version 0.33.2 a provider that cannot force a fresh login,
such as Google, may opt in to
[reauthentication from a recent provider session](/tasselli-dotnet/0.35.0/en/identity-http#choose-the-freshness),
a weaker guarantee whose proof and audit code say so. The padding of reset,
email link and email confirmation requests ends at its minimum rather than on
a timer tick, which had kept the request's own work time modulo the tick.
In version 0.33.1 a
[provider reauthentication](/tasselli-dotnet/0.35.0/en/identity-http#reauthenticate-through-an-external-provider)
may return to a page with a query and takes Google's bare issuer, a missing
`auth_time` is logged with its cause, and `UseBffClientIp` registered twice
keeps the authenticated address.
Version 0.33.0 lets provider-only users
[reauthenticate at their OIDC provider](/tasselli-dotnet/0.35.0/en/identity-http#reauthenticate-through-an-external-provider)
and get a Primary step-up proof, so a TOTP or passkey enrollment raises their
session to MultiFactor. The [subject erasure](/tasselli-dotnet/0.35.0/en/subject-erasure) has its own
guide; it matches queued mail by the subject's key and leaves mail of another
subject at the same address alone, keeps the attempt limits of a login that now
belongs to another account, and reports a run `Incomplete` while a rerun is
owed, when the account was recreated or when a participant leaves a declared
store out ([read the report](/tasselli-dotnet/0.35.0/en/subject-erasure#read-the-report)). Hosts
generate the `mail_outbox` migration for the new `SubjectKey` column and
register `AddTasselliSecurityAlerts` before `AddTasselliDetectionErasure`
(breaking changes).
Version 0.32.0 adds
[notifications](/tasselli-dotnet/0.35.0/en/notifications): an inbox store, realtime and mail
delivery with a digest, one-click unsubscribe and Tasselli's own security
notices, with inbox routes and a hub in the new
`Tasselli.Notifications.AspNetCore` package. The new
`Tasselli.Tenancy.EntityFrameworkCore` package routes notifications and the
audit trail to [tenant databases](/tasselli-dotnet/0.35.0/en/tenant-databases). The audit trail gains
stable field keys and display hints, partitions per company and database,
[a change log read API](/tasselli-dotnet/0.35.0/en/audit-trail#read-the-change-log) with reveal, and
[retention by checkpoint](/tasselli-dotnet/0.35.0/en/audit-trail#retire-old-entries); hosts generate
migrations and apply new grants
([upgrade from 0.31.0](/tasselli-dotnet/0.35.0/en/audit-trail#upgrade-from-0310)). Hub connections
now [close on revocation](/tasselli-dotnet/0.35.0/en/strong-authentication#immediate-close-on-revocation),
and a factor enrollment under a fresh primary proof replaces a native client's
tokens (a breaking change for native clients).
Version 0.31.0 defaults the Google and Microsoft
[OIDC scopes](/tasselli-dotnet/0.35.0/en/oidc-scopes-profile#configure-exact-scopes) to
`openid email profile`, so their signed name claim (and Google's picture claim)
reach the external identity; Apple keeps `openid email`. Hosts that want the previous
consent request set the scopes explicitly.
Version 0.30.0 adds
[email confirmation](/tasselli-dotnet/0.35.0/en/identity-http#confirm-an-email-address) by a
subject-bound link or a grouped six-character code,
[session listing](/tasselli-dotnet/0.35.0/en/mobile-authentication#list-the-subjects-sessions) next to
session revocation, which also accepts a step-up proof, and
[login through Tasselli](/tasselli-dotnet/0.35.0/en/runtime-external-login#sign-in-through-tasselli)
for runtime external providers, with EF stores for the login intents and client
secrets read from configuration. Subject erasure now fails a run whose
registered login intent store it cannot reach. The PostgreSQL integration
suites also run against SQL Server 2022.
Version 0.29.1 fixes one-time token parsing: a
non-canonical [one-time intent](/tasselli-dotnet/0.35.0/en/one-time-intents) token is refused instead
of throwing.
Version 0.29.0 renames the product to Tasselli: every
package, namespace, type, extension method, tool, wire name and telemetry name
that carried `Fabricators` or `Foundation` now carries `Tasselli`, and stored
format labels keep their old bytes. Versions 0.28.0 and earlier shipped as
`Fabricators.*` packages. It also identifies every user by an immutable Guid
(see [user ids](/tasselli-dotnet/0.35.0/en/strong-authentication#user-ids); a breaking change), adds
[subject erasure](/tasselli-dotnet/0.35.0/en/subject-erasure) and per-account
limits on reset and email-link mail, and adds a subject index to
[one-time intents](/tasselli-dotnet/0.35.0/en/one-time-intents), for which hosts generate a
migration.
Version 0.28.0 added, each opt-in,
[intrusion detection](/tasselli-dotnet/0.35.0/en/intrusion-detection): decoy accounts and decoy API
credentials, honeypot routes, durable alerts to a webhook or a mailbox, and a
[security drill](/tasselli-dotnet/0.35.0/en/security-drill) for test environments, in three new
packages. A host that registers nothing keeps its schema and behaviour; a
migration is needed only for the detection tables a host maps. It also moved
to the Mozilla Public License 2.0.
Version 0.27.0 added an [operation audit trail](/tasselli-dotnet/0.35.0/en/audit-trail) with a hash
chain, signed checkpoints, offline verification and export, an
[access context](/tasselli-dotnet/0.35.0/en/access-context) and access chain for authentication events
and an OIDC registration handle for unlinked identities; a migration is needed
only for the audit tables a host maps.
Version 0.26.0 added a runtime password and MFA policy,
[login routes](/tasselli-dotnet/0.35.0/en/identity-http) over a server-side login continuation,
[password](/tasselli-dotnet/0.35.0/en/passwords) change, reset and staff-issued reset, known but
blocked accounts, [signed session assertions](/tasselli-dotnet/0.35.0/en/bff-authentication) and
[staff impersonation](/tasselli-dotnet/0.35.0/en/strong-authentication); its migration must be applied
before 0.26.0 is deployed, see
[upgrade from 0.25.0](/tasselli-dotnet/0.35.0/en/identity-http#upgrade-from-0250).
Version 0.25.0 added opt-in password credentials with protected Argon2id
storage, a Tasselli MFA policy with identity routes for factors, step-up,
password reauthentication and discoverable passkey login, and
[endpoint assurance](/tasselli-dotnet/0.35.0/en/authorization#combine-permission-and-assurance) with
opt-in `ResultEnvelope` denials.
Version 0.24.0 added session elevation, a durable
[mail outbox](/tasselli-dotnet/0.35.0/en/background-work#persist-before-delivery) with a delivery log
and redacted previews, and [mail template](/tasselli-dotnet/0.35.0/en/mail-templates) layouts.
Version 0.23.0 added `List-Unsubscribe` headers on
[transactional mail](/tasselli-dotnet/0.35.0/en/transactional-mail), templates shipped with the
application, configurable translation catalog bounds and a zoned calendar-day
clock ([presentation](/tasselli-dotnet/0.35.0/en/presentation-localization)), a key ring probe before
clearing factor summaries and [exception logging](/tasselli-dotnet/0.35.0/en/observability)
containment after the response started. Version 0.22.0 added restricted
sessions, trusted factor resets, an owner-keyed
[permission router](/tasselli-dotnet/0.35.0/en/authorization), request correlation, app-only Graph and
Gmail system senders, [single-use emailed intents](/tasselli-dotnet/0.35.0/en/one-time-intents),
durable [action limits](/tasselli-dotnet/0.35.0/en/action-limits) and localized database mail
templates, and version 0.22.1 the `TasselliExceptionLogging` policy.
Consumers retain their explicitly selected release line. The exported version
must match compiled assemblies; select an explicit package version from the feed.
Page status distinguishes released capabilities from future integrations.

Strong authentication supplies backend integrations, while client bridges and
physical-device acceptance remain product-owned. [Read its boundaries](/tasselli-dotnet/0.35.0/en/strong-authentication)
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
[authentication selection](/tasselli-dotnet/0.35.0/en/authentication-paths), [the BFF](/tasselli-dotnet/0.35.0/en/bff-authentication),
[local sessions](/tasselli-dotnet/0.35.0/en/mobile-authentication) and [presentation](/tasselli-dotnet/0.35.0/en/presentation-localization).
For a worker, start with [mail setup](/tasselli-dotnet/0.35.0/en/mail-setup), [protected secrets](/tasselli-dotnet/0.35.0/en/secret-protection)
and [durable execution](/tasselli-dotnet/0.35.0/en/background-work). For modular applications, review
[persistence composition](/tasselli-dotnet/0.35.0/en/module-persistence) before adding shared mappings.

The [reference introduction](/tasselli-dotnet/0.35.0/en/api-reference) connects these tasks to the exact
package contracts. Use [troubleshooting](/tasselli-dotnet/0.35.0/en/troubleshooting) at the failing boundary.
