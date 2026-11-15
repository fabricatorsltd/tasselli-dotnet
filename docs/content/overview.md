# Build a product with foundation

foundation provides reusable .NET building blocks for product backends. Choose
the capabilities your host needs, retain ownership of your domain and deployment,
and upgrade through explicit NuGet versions. It does not install an example product or own
your customer directory, tenant membership, database migrations or frontend.

## Choose your path

- New consumer: [install your first packages](doc:getting-started).
- Product architect: [choose package boundaries](doc:packages).
- API author: [secure browser and machine requests](doc:request-security).
- Operator: [configure logs and request measurements](doc:observability).
- App developer: [use the authoring contract](doc:authoring).
- Documentation frontend author: [consume the content bundle](doc:documentation).

## Release and preview

The latest published baseline is **0.6.0**. This documentation bundle describes
the **0.7.0-preview.1 source increment**, which is unreleased. The bundle
version must match compiled assemblies; a source version is never proof of a
published package. Page status distinguishes released capabilities, preview work
and planned integrations.

Strong authentication is being implemented and verified separately from the
released baseline. [Read its integration boundaries](doc:strong-authentication)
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
