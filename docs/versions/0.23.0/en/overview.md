# Build a product with foundation

foundation provides reusable .NET building blocks for product backends. Choose
the capabilities your host needs, retain ownership of your domain and deployment,
and upgrade through explicit NuGet versions. It does not install a business application or own
your customer directory, tenant membership, database migrations or frontend.

## Choose your path

- First integration: [create a working API](/dotnet-foundation/0.23.0/en/first-api).
- Package access: [configure NuGet and run a cache consumer](/dotnet-foundation/0.23.0/en/getting-started).
- Identity: [choose browser, native or machine authentication](/dotnet-foundation/0.23.0/en/authentication-paths).
- Outgoing email: [configure SMTP, Microsoft 365 or Google Workspace](/dotnet-foundation/0.23.0/en/mail-setup).
- Product architect: [choose package boundaries](/dotnet-foundation/0.23.0/en/packages).
- API author: [secure browser and machine requests](/dotnet-foundation/0.23.0/en/request-security).
- Operator: [configure logs and request measurements](/dotnet-foundation/0.23.0/en/observability).
- App developer: [use the authoring contract](/dotnet-foundation/0.23.0/en/authoring).
- Documentation frontend author: [consume the content bundle](/dotnet-foundation/0.23.0/en/documentation).

## Release and scope

This bundle describes **0.23.0**. It adds `List-Unsubscribe` headers on
[transactional mail](/dotnet-foundation/0.23.0/en/transactional-mail),
[mail templates](/dotnet-foundation/0.23.0/en/mail-templates) shipped with the application,
configurable translation catalog bounds and a zoned calendar-day clock
([presentation](/dotnet-foundation/0.23.0/en/presentation-localization)), and a key ring probe before
clearing [factor summaries](/dotnet-foundation/0.23.0/en/strong-authentication). It needs no schema
change but changes three behaviors: a second `AddFoundationMailTemplates` call
fails, `ClearFactorSummariesAsync` throws without clearing when a payload does
not decrypt, and with `Redacted` or `None`
[exception logging](/dotnet-foundation/0.23.0/en/observability), an exception after the response started
or a handler failure no longer reaches the ASP.NET Core and Kestrel logs.
Version 0.22.0 added restricted sessions, trusted factor resets and bulk factor
summaries, an owner-keyed [permission router](/dotnet-foundation/0.23.0/en/authorization),
[request correlation](/dotnet-foundation/0.23.0/en/observability), app-only Graph and Gmail system
senders with inline images, [single-use emailed intents](/dotnet-foundation/0.23.0/en/one-time-intents),
durable [action limits](/dotnet-foundation/0.23.0/en/action-limits) and localized database mail
templates, with a schema migration. Version 0.22.1 added the
`FoundationExceptionLogging` policy and the checks that finish the factor
summary backfill.
Consumers retain their explicitly selected release line. The exported version
must match compiled assemblies; select an explicit package version from the feed.
Page status distinguishes released capabilities from future integrations.

Strong authentication supplies backend integrations, while client bridges and
physical-device acceptance remain product-owned. [Read its boundaries](/dotnet-foundation/0.23.0/en/strong-authentication)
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
[authentication selection](/dotnet-foundation/0.23.0/en/authentication-paths), [the BFF](/dotnet-foundation/0.23.0/en/bff-authentication),
[local sessions](/dotnet-foundation/0.23.0/en/mobile-authentication) and [presentation](/dotnet-foundation/0.23.0/en/presentation-localization).
For a worker, start with [mail setup](/dotnet-foundation/0.23.0/en/mail-setup), [protected secrets](/dotnet-foundation/0.23.0/en/secret-protection)
and [durable execution](/dotnet-foundation/0.23.0/en/background-work). For modular applications, review
[persistence composition](/dotnet-foundation/0.23.0/en/module-persistence) before adding shared mappings.

The [reference introduction](/dotnet-foundation/0.23.0/en/api-reference) connects these tasks to the exact
package contracts. Use [troubleshooting](/dotnet-foundation/0.23.0/en/troubleshooting) at the failing boundary.
