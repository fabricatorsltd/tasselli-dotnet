# Create your first API

Build a small .NET 10 HTTP service with invariant technical JSON, structured logs
and an OpenAPI document. This tutorial uses the published 0.40.0 packages. It needs
no database, identity provider, collector or frontend.

## Before you start

Install a .NET 10 SDK and complete [NuGet feed configuration](/tasselli-dotnet/0.40.0/en/getting-started#configure-package-sources).
Keep the package-read credential in your credential provider or runtime environment.
The source repository is not required: the application references NuGet packages.

## Create the application

```sh
dotnet new web --framework net10.0 --name FirstApi
dotnet add FirstApi package Tasselli.Kernel.AspNetCore --version 0.40.0
dotnet add FirstApi package Tasselli.OpenApi --version 0.40.0
dotnet add FirstApi package Tasselli.Observability --version 0.40.0
```

Replace `FirstApi/Program.cs` with this complete program:

```csharp
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;
using Tasselli.Observability;
using Tasselli.OpenApi;
using Microsoft.AspNetCore.Builder;

TasselliRuntime.UseInvariantCulture();
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddTasselliRuntimeDefaults();
builder.Services.AddTasselliOpenApi("First Tasselli API");
builder.AddTasselliObservability(options =>
{
    options.ServiceName = "first-api";
    options.ServiceVersion = "1.0.0";
});

await using var app = builder.Build();
app.MapGet("/hello", () => new
{
    service = "first-api",
    amount = 1234.56m,
    timestamp = TimeProvider.System.GetUtcNow(),
});
app.MapTasselliOpenApi();
await app.RunAsync();
```

The process opts into invariant culture before creating the host. Runtime JSON
requires numeric JSON values and offset-qualified timestamps; display preferences
are a separate concern. The log service name identifies this application, while
the package version identifies its Tasselli dependency.

## Run and exercise it

```sh
dotnet run --project FirstApi --no-launch-profile -- --urls http://localhost:5200 --environment Development
```

Open `/hello` at `http://localhost:5200`, or request it with your HTTP client.
The response contains `service: "first-api"`, the JSON number `1234.56` and a current
offset-qualified timestamp. The timestamp varies; punctuation and decimal parsing
do not depend on the workstation's locale.

Open `/openapi/v1.json` for the machine-readable schema and `/scalar` for the API
reference UI. The document includes `GET /hello`. Look at the application's console:
logs are structured JSON with the configured service identity.

This exact source is compiled as an independent package consumer and exercised
through real HTTP, including JSON, OpenAPI and Scalar, by the verification runner.
It is a public demonstration endpoint, not an authentication or tenant model.

## Understand the production difference

Stop the process and run with `--environment Production`. `/hello` still works;
OpenAPI and Scalar are not exposed without an explicit choice. This is the default
disclosure boundary, not a missing deployment asset. Protect the schema and UI with the
same product policy when enabling them in production, or
[publish them to everybody](/tasselli-dotnet/0.40.0/en/host-compatibility#publish-a-written-contract).

The example sends no telemetry to an external collector. Configure a trusted OTLP
endpoint when ready; see [observability](/tasselli-dotnet/0.40.0/en/observability). Do not enable response
measurements just to confirm that logs work: those have their own
[permission/environment gate](/tasselli-dotnet/0.40.0/en/authorization).

## Add one capability at a time

| Your next requirement | Continue with |
| --- | --- |
| Browser, PWA or Capacitor sign-in | [Choose the authentication path](/tasselli-dotnet/0.40.0/en/authentication-paths) |
| Client locale and timezone | [Runtime defaults](/tasselli-dotnet/0.40.0/en/runtime-defaults) and [presentation](/tasselli-dotnet/0.40.0/en/presentation-localization) |
| SMTP or Microsoft 365 delivery | [Configure outgoing email](/tasselli-dotnet/0.40.0/en/mail-setup) |
| Several modules sharing an EF model | [Compose persistence](/tasselli-dotnet/0.40.0/en/module-persistence) |
| Cached read models | [Cache safely](/tasselli-dotnet/0.40.0/en/caching) |

Keep [package ownership](/tasselli-dotnet/0.40.0/en/packages) nearby: adding an adapter does not create
users, tables, permissions, background jobs or business workflows.
