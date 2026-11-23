# Build a product with foundation

foundation provides reusable .NET building blocks for product backends. Choose
the capabilities your host needs, retain ownership of your domain and deployment,
and upgrade through explicit NuGet versions. It does not install a business application or own
your customer directory, tenant membership, database migrations or frontend.

## Choose your path

- First integration: [create a working API](doc:first-api).
- Package access: [configure NuGet and run a cache consumer](doc:getting-started).
- Identity: [choose browser, native or machine authentication](doc:authentication-paths).
- Outgoing email: [configure SMTP, Microsoft 365 or Google Workspace](doc:mail-setup).
- Security reviewer: [record where sign-ins come from](doc:access-context).
- Compliance reviewer: [keep a tamper-evident audit trail](doc:audit-trail).
- Product architect: [choose package boundaries](doc:packages).
- API author: [secure browser and machine requests](doc:request-security).
- Operator: [configure logs and request measurements](doc:observability).
- App developer: [use the authoring contract](doc:authoring).
- Documentation frontend author: [consume the content bundle](doc:documentation).

## Release and scope

This bundle describes **0.26.0**. It adds, each opt-in, a runtime password and
MFA policy from a product provider, [login routes](doc:identity-http) for
passwords, the second factor, email links and browser OIDC over a server-side
login continuation, [password](doc:passwords) change, reset and staff-issued
reset, known but blocked accounts, transient logins, a post-login hook, a
security event observer, [signed session assertions](doc:bff-authentication)
for a stateless BFF and [staff impersonation](doc:strong-authentication). It
removes `LegacyStepUpHeader`, and the schema migration must be applied before
0.26.0 is deployed; read
[upgrade from 0.25.0](doc:identity-http#upgrade-from-0250) first.
Version 0.25.0 added opt-in password credentials with protected Argon2id
storage, a Foundation MFA policy with identity routes for factors, step-up,
password reauthentication and discoverable passkey login, and
[endpoint assurance](doc:authorization#combine-permission-and-assurance) with
opt-in `ResultEnvelope` denials.
Version 0.24.0 added session elevation, a durable
[mail outbox](doc:background-work#persist-before-delivery) with a delivery log
and redacted previews, and [mail template](doc:mail-templates) layouts.
Version 0.23.0 added `List-Unsubscribe` headers on
[transactional mail](doc:transactional-mail), templates shipped with the
application, configurable translation catalog bounds and a zoned calendar-day
clock ([presentation](doc:presentation-localization)), a key ring probe before
clearing factor summaries and [exception logging](doc:observability)
containment after the response started. Version 0.22.0 added restricted
sessions, trusted factor resets, an owner-keyed
[permission router](doc:authorization), request correlation, app-only Graph and
Gmail system senders, [single-use emailed intents](doc:one-time-intents),
durable [action limits](doc:action-limits) and localized database mail
templates, and version 0.22.1 the `FoundationExceptionLogging` policy.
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
