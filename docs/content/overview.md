# Build a product with foundation

foundation provides reusable .NET building blocks for product backends. Choose
the capabilities your host needs, retain ownership of your domain and deployment,
and upgrade through explicit NuGet versions. It does not install an example product or own
your customer directory, tenant membership, database migrations or frontend.

## Choose your path

- First integration: [create a working API](doc:first-api).
- Package access: [configure NuGet and run a cache consumer](doc:getting-started).
- Identity: [choose browser, native or machine authentication](doc:authentication-paths).
- Outgoing email: [configure SMTP, Microsoft 365 or Google Workspace](doc:mail-setup).
- Product architect: [choose package boundaries](doc:packages).
- API author: [secure browser and machine requests](doc:request-security).
- Operator: [configure logs and request measurements](doc:observability).
- App developer: [use the authoring contract](doc:authoring).
- Documentation frontend author: [consume the content bundle](doc:documentation).

## Release and scope

This bundle describes **0.23.0**. It adds `List-Unsubscribe` headers on
[transactional mail](doc:transactional-mail),
[mail templates](doc:mail-templates) shipped with the application,
configurable translation catalog bounds and a zoned calendar-day clock
([presentation](doc:presentation-localization)), and a key ring probe before
clearing [factor summaries](doc:strong-authentication). It needs no schema
change but changes three behaviors: a second `AddFoundationMailTemplates` call
fails, `ClearFactorSummariesAsync` throws without clearing when a payload does
not decrypt, and with `Redacted` or `None`
[exception logging](doc:observability), an exception after the response started
or a handler failure no longer reaches the ASP.NET Core and Kestrel logs.
Version 0.22.0 added restricted sessions, trusted factor resets and bulk factor
summaries, an owner-keyed [permission router](doc:authorization),
[request correlation](doc:observability), app-only Graph and Gmail system
senders with inline images, [single-use emailed intents](doc:one-time-intents),
durable [action limits](doc:action-limits) and localized database mail
templates, with a schema migration. Version 0.22.1 added the
`FoundationExceptionLogging` policy and the checks that finish the factor
summary backfill.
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
