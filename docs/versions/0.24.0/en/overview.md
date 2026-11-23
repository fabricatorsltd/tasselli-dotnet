# Build a product with foundation

foundation provides reusable .NET building blocks for product backends. Choose
the capabilities your host needs, retain ownership of your domain and deployment,
and upgrade through explicit NuGet versions. It does not install a business application or own
your customer directory, tenant membership, database migrations or frontend.

## Choose your path

- First integration: [create a working API](/dotnet-foundation/0.24.0/en/first-api).
- Package access: [configure NuGet and run a cache consumer](/dotnet-foundation/0.24.0/en/getting-started).
- Identity: [choose browser, native or machine authentication](/dotnet-foundation/0.24.0/en/authentication-paths).
- Outgoing email: [configure SMTP, Microsoft 365 or Google Workspace](/dotnet-foundation/0.24.0/en/mail-setup).
- Product architect: [choose package boundaries](/dotnet-foundation/0.24.0/en/packages).
- API author: [secure browser and machine requests](/dotnet-foundation/0.24.0/en/request-security).
- Operator: [configure logs and request measurements](/dotnet-foundation/0.24.0/en/observability).
- App developer: [use the authoring contract](/dotnet-foundation/0.24.0/en/authoring).
- Documentation frontend author: [consume the content bundle](/dotnet-foundation/0.24.0/en/documentation).

## Release and scope

This bundle describes **0.24.0**. It adds
[session elevation](/dotnet-foundation/0.24.0/en/strong-authentication#session-elevation), which lets one
fresh step-up cover sensitive calls for a few minutes, a durable
[mail outbox](/dotnet-foundation/0.24.0/en/background-work#persist-before-delivery) with a delivery log
and opt-in redacted previews, [mail template](/dotnet-foundation/0.24.0/en/mail-templates) layouts with
text derived from HTML, and combined template packages for modular hosts. Mail
needs a schema migration: `mail_templates.TextSource` becomes nullable and gains
`LayoutKey`, and the outbox adds four tables. The `/elevate` route is mapped on
every host and answers 403 until elevation is configured, session responses
gain `elevatedUntil` and `elevatedAssurance`, and a missing template throws
`MailTemplateNotFoundException`.
Version 0.23.0 added `List-Unsubscribe` headers on
[transactional mail](/dotnet-foundation/0.24.0/en/transactional-mail), templates shipped with the
application, configurable translation catalog bounds and a zoned calendar-day
clock ([presentation](/dotnet-foundation/0.24.0/en/presentation-localization)), a key ring probe before
clearing factor summaries and [exception logging](/dotnet-foundation/0.24.0/en/observability)
containment after the response started. Version 0.22.0 added restricted
sessions, trusted factor resets, an owner-keyed
[permission router](/dotnet-foundation/0.24.0/en/authorization), request correlation, app-only Graph and
Gmail system senders, [single-use emailed intents](/dotnet-foundation/0.24.0/en/one-time-intents),
durable [action limits](/dotnet-foundation/0.24.0/en/action-limits) and localized database mail
templates, and version 0.22.1 the `FoundationExceptionLogging` policy.
Consumers retain their explicitly selected release line. The exported version
must match compiled assemblies; select an explicit package version from the feed.
Page status distinguishes released capabilities from future integrations.

Strong authentication supplies backend integrations, while client bridges and
physical-device acceptance remain product-owned. [Read its boundaries](/dotnet-foundation/0.24.0/en/strong-authentication)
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
[authentication selection](/dotnet-foundation/0.24.0/en/authentication-paths), [the BFF](/dotnet-foundation/0.24.0/en/bff-authentication),
[local sessions](/dotnet-foundation/0.24.0/en/mobile-authentication) and [presentation](/dotnet-foundation/0.24.0/en/presentation-localization).
For a worker, start with [mail setup](/dotnet-foundation/0.24.0/en/mail-setup), [protected secrets](/dotnet-foundation/0.24.0/en/secret-protection)
and [durable execution](/dotnet-foundation/0.24.0/en/background-work). For modular applications, review
[persistence composition](/dotnet-foundation/0.24.0/en/module-persistence) before adding shared mappings.

The [reference introduction](/dotnet-foundation/0.24.0/en/api-reference) connects these tasks to the exact
package contracts. Use [troubleshooting](/dotnet-foundation/0.24.0/en/troubleshooting) at the failing boundary.
