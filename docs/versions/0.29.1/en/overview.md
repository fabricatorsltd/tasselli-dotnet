# Build a product with Tasselli

Tasselli provides reusable .NET building blocks for product backends. Choose
the capabilities your host needs, retain ownership of your domain and deployment,
and upgrade through explicit NuGet versions. It does not install a business application or own
your customer directory, tenant membership, database migrations or frontend.

## Choose your path

- First integration: [create a working API](/tasselli-dotnet/0.29.1/en/first-api).
- Package access: [configure NuGet and run a cache consumer](/tasselli-dotnet/0.29.1/en/getting-started).
- Identity: [choose browser, native or machine authentication](/tasselli-dotnet/0.29.1/en/authentication-paths).
- Outgoing email: [configure SMTP, Microsoft 365 or Google Workspace](/tasselli-dotnet/0.29.1/en/mail-setup).
- Security reviewer: [record where sign-ins come from](/tasselli-dotnet/0.29.1/en/access-context).
- Compliance reviewer: [keep a tamper-evident audit trail](/tasselli-dotnet/0.29.1/en/audit-trail).
- Security operator: [detect an intrusion with decoys and alerts](/tasselli-dotnet/0.29.1/en/intrusion-detection), then [prove it with a drill](/tasselli-dotnet/0.29.1/en/security-drill).
- Product architect: [choose package boundaries](/tasselli-dotnet/0.29.1/en/packages).
- API author: [secure browser and machine requests](/tasselli-dotnet/0.29.1/en/request-security).
- Operator: [configure logs and request measurements](/tasselli-dotnet/0.29.1/en/observability).
- App developer: [use the authoring contract](/tasselli-dotnet/0.29.1/en/authoring).
- Documentation frontend author: [consume the content bundle](/tasselli-dotnet/0.29.1/en/documentation).

## Release and scope

This bundle describes **0.29.1**. It fixes one-time token parsing: a
non-canonical [one-time intent](/tasselli-dotnet/0.29.1/en/one-time-intents) token is refused instead
of throwing.
Version 0.29.0 renames the product to Tasselli: every
package, namespace, type, extension method, tool, wire name and telemetry name
that carried `Fabricators` or `Foundation` now carries `Tasselli`, and stored
format labels keep their old bytes. Versions 0.28.0 and earlier shipped as
`Fabricators.*` packages. It also identifies every user by an immutable Guid
(see [user ids](/tasselli-dotnet/0.29.1/en/strong-authentication#user-ids); a breaking change), adds
[subject erasure](/tasselli-dotnet/0.29.1/en/access-context#erase-a-data-subject) and per-account
limits on reset and email-link mail, and adds a subject index to
[one-time intents](/tasselli-dotnet/0.29.1/en/one-time-intents), for which hosts generate a
migration.
Version 0.28.0 added, each opt-in,
[intrusion detection](/tasselli-dotnet/0.29.1/en/intrusion-detection): decoy accounts and decoy API
credentials, honeypot routes, durable alerts to a webhook or a mailbox, and a
[security drill](/tasselli-dotnet/0.29.1/en/security-drill) for test environments, in three new
packages. A host that registers nothing keeps its schema and behaviour; a
migration is needed only for the detection tables a host maps. It also moved
to the Mozilla Public License 2.0.
Version 0.27.0 added an [operation audit trail](/tasselli-dotnet/0.29.1/en/audit-trail) with a hash
chain, signed checkpoints, offline verification and export, an
[access context](/tasselli-dotnet/0.29.1/en/access-context) and access chain for authentication events
and an OIDC registration handle for unlinked identities; a migration is needed
only for the audit tables a host maps.
Version 0.26.0 added a runtime password and MFA policy,
[login routes](/tasselli-dotnet/0.29.1/en/identity-http) over a server-side login continuation,
[password](/tasselli-dotnet/0.29.1/en/passwords) change, reset and staff-issued reset, known but
blocked accounts, [signed session assertions](/tasselli-dotnet/0.29.1/en/bff-authentication) and
[staff impersonation](/tasselli-dotnet/0.29.1/en/strong-authentication); its migration must be applied
before 0.26.0 is deployed, see
[upgrade from 0.25.0](/tasselli-dotnet/0.29.1/en/identity-http#upgrade-from-0250).
Version 0.25.0 added opt-in password credentials with protected Argon2id
storage, a Tasselli MFA policy with identity routes for factors, step-up,
password reauthentication and discoverable passkey login, and
[endpoint assurance](/tasselli-dotnet/0.29.1/en/authorization#combine-permission-and-assurance) with
opt-in `ResultEnvelope` denials.
Version 0.24.0 added session elevation, a durable
[mail outbox](/tasselli-dotnet/0.29.1/en/background-work#persist-before-delivery) with a delivery log
and redacted previews, and [mail template](/tasselli-dotnet/0.29.1/en/mail-templates) layouts.
Version 0.23.0 added `List-Unsubscribe` headers on
[transactional mail](/tasselli-dotnet/0.29.1/en/transactional-mail), templates shipped with the
application, configurable translation catalog bounds and a zoned calendar-day
clock ([presentation](/tasselli-dotnet/0.29.1/en/presentation-localization)), a key ring probe before
clearing factor summaries and [exception logging](/tasselli-dotnet/0.29.1/en/observability)
containment after the response started. Version 0.22.0 added restricted
sessions, trusted factor resets, an owner-keyed
[permission router](/tasselli-dotnet/0.29.1/en/authorization), request correlation, app-only Graph and
Gmail system senders, [single-use emailed intents](/tasselli-dotnet/0.29.1/en/one-time-intents),
durable [action limits](/tasselli-dotnet/0.29.1/en/action-limits) and localized database mail
templates, and version 0.22.1 the `TasselliExceptionLogging` policy.
Consumers retain their explicitly selected release line. The exported version
must match compiled assemblies; select an explicit package version from the feed.
Page status distinguishes released capabilities from future integrations.

Strong authentication supplies backend integrations, while client bridges and
physical-device acceptance remain product-owned. [Read its boundaries](/tasselli-dotnet/0.29.1/en/strong-authentication)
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
[authentication selection](/tasselli-dotnet/0.29.1/en/authentication-paths), [the BFF](/tasselli-dotnet/0.29.1/en/bff-authentication),
[local sessions](/tasselli-dotnet/0.29.1/en/mobile-authentication) and [presentation](/tasselli-dotnet/0.29.1/en/presentation-localization).
For a worker, start with [mail setup](/tasselli-dotnet/0.29.1/en/mail-setup), [protected secrets](/tasselli-dotnet/0.29.1/en/secret-protection)
and [durable execution](/tasselli-dotnet/0.29.1/en/background-work). For modular applications, review
[persistence composition](/tasselli-dotnet/0.29.1/en/module-persistence) before adding shared mappings.

The [reference introduction](/tasselli-dotnet/0.29.1/en/api-reference) connects these tasks to the exact
package contracts. Use [troubleshooting](/tasselli-dotnet/0.29.1/en/troubleshooting) at the failing boundary.
