# Build a product with foundation

foundation provides reusable .NET building blocks for product backends. Choose
the capabilities your host needs, retain ownership of your domain and deployment,
and upgrade through explicit NuGet versions. It does not install a business application or own
your customer directory, tenant membership, database migrations or frontend.

## Choose your path

- First integration: [create a working API](/dotnet-foundation/0.22.1/en/first-api).
- Package access: [configure NuGet and run a cache consumer](/dotnet-foundation/0.22.1/en/getting-started).
- Identity: [choose browser, native or machine authentication](/dotnet-foundation/0.22.1/en/authentication-paths).
- Outgoing email: [configure SMTP, Microsoft 365 or Google Workspace](/dotnet-foundation/0.22.1/en/mail-setup).
- Product architect: [choose package boundaries](/dotnet-foundation/0.22.1/en/packages).
- API author: [secure browser and machine requests](/dotnet-foundation/0.22.1/en/request-security).
- Operator: [configure logs and request measurements](/dotnet-foundation/0.22.1/en/observability).
- App developer: [use the authoring contract](/dotnet-foundation/0.22.1/en/authoring).
- Documentation frontend author: [consume the content bundle](/dotnet-foundation/0.22.1/en/documentation).

## Release and scope

This bundle describes **0.22.1**. Version 0.22.0 added restricted setup and
enrollment-only sessions, trusted factor resets with an audit actor key and bulk
factor summaries ([strong authentication](/dotnet-foundation/0.22.1/en/strong-authentication)), an
owner-keyed [permission router](/dotnet-foundation/0.22.1/en/authorization), [request correlation](/dotnet-foundation/0.22.1/en/observability)
with trusted W3C trace context, app-only Graph and Gmail
[system senders](/dotnet-foundation/0.22.1/en/transactional-mail) with inline images,
[single-use emailed intents](/dotnet-foundation/0.22.1/en/one-time-intents), durable
[action limits](/dotnet-foundation/0.22.1/en/action-limits) and localized [mail templates](/dotnet-foundation/0.22.1/en/mail-templates).
It needs a schema migration and changes some existing behavior: incoming trace
context is dropped by default, error bodies gain `traceId` and a second mail
transport registration fails at startup. Version 0.22.1 adds a
`FoundationExceptionLogging` policy to `UseFoundationExceptionHandler`, answers a
client-error 404 instead of rethrowing it when the response body is buffered,
and adds `CountPendingFactorSummariesAsync` and a key-ordered
`ClearFactorSummariesAsync` to finish and check the factor summary backfill.
Consumers retain their explicitly selected release line. The exported version
must match compiled assemblies; select an explicit package version from the feed.
Page status distinguishes released capabilities from future integrations.

Strong authentication supplies backend integrations, while client bridges and
physical-device acceptance remain product-owned. [Read its boundaries](/dotnet-foundation/0.22.1/en/strong-authentication)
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
[authentication selection](/dotnet-foundation/0.22.1/en/authentication-paths), [the BFF](/dotnet-foundation/0.22.1/en/bff-authentication),
[local sessions](/dotnet-foundation/0.22.1/en/mobile-authentication) and [presentation](/dotnet-foundation/0.22.1/en/presentation-localization).
For a worker, start with [mail setup](/dotnet-foundation/0.22.1/en/mail-setup), [protected secrets](/dotnet-foundation/0.22.1/en/secret-protection)
and [durable execution](/dotnet-foundation/0.22.1/en/background-work). For modular applications, review
[persistence composition](/dotnet-foundation/0.22.1/en/module-persistence) before adding shared mappings.

The [reference introduction](/dotnet-foundation/0.22.1/en/api-reference) connects these tasks to the exact
package contracts. Use [troubleshooting](/dotnet-foundation/0.22.1/en/troubleshooting) at the failing boundary.
