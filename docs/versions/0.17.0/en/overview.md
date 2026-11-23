# Build a product with foundation

foundation provides reusable .NET building blocks for product backends. Choose
the capabilities your host needs, retain ownership of your domain and deployment,
and upgrade through explicit NuGet versions. It does not install a business application or own
your customer directory, tenant membership, database migrations or frontend.

## Choose your path

- New consumer: [install your first packages](/dotnet-foundation/0.17.0/en/getting-started).
- Product architect: [choose package boundaries](/dotnet-foundation/0.17.0/en/packages).
- API author: [secure browser and machine requests](/dotnet-foundation/0.17.0/en/request-security).
- Operator: [configure logs and request measurements](/dotnet-foundation/0.17.0/en/observability).
- App developer: [use the authoring contract](/dotnet-foundation/0.17.0/en/authoring).
- Documentation frontend author: [consume the content bundle](/dotnet-foundation/0.17.0/en/documentation).

## Release and scope

This bundle describes **0.17.0**. It covers secret protection and SMTP verification,
reviewed host composition, bounded template/metadata caches, SMTP certificate
policies, personal API credentials and machine clients,
trusted IP allowlists, the OIDC bridge and connected SMTP/Graph mail. Consumers retain their explicitly selected release line.
Its version must match compiled
assemblies; consumers select an explicit package version from the feed. Page
status distinguishes released capabilities from future integrations.

Strong authentication supplies backend integrations, while client bridges and
physical-device acceptance remain product-owned. [Read its boundaries](/dotnet-foundation/0.17.0/en/strong-authentication)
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
