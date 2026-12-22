# Stable dependency baseline

Checked against the official NuGet version indexes on 2026-12-22. The product
decision is to stay on the .NET/EF 10 line: SDK 10.0.404, .NET packages and EF
Core 10.0.16. Npgsql remains at its latest stable provider for EF 10, 10.0.4; EF
11 is outside this baseline.

All other explicitly managed packages use their latest stable releases at that
check, with exact central versions and regenerated lockfiles. Transitive pinning
remains enabled. This does not force every indirect dependency to its newest major
version independently of the owning package's compatibility requirements.

libsodium was added on 2026-12-21 for the password hasher. It replaces
Isopoh.Cryptography.Argon2, which now serves the tests only.

libsodium stays at 1.0.22, because NSec 26.4 accepts no later version and a host
that uses both could not restore. Three more packages stay behind their latest
stable release: ModelContextProtocol 2.5.0 and Serilog.Extensions.Hosting 11
bring the .NET 11 packages, and Scalar.AspNetCore 3 is a new major version.
Microsoft.CodeAnalysis.CSharp stays at 4.8.0 on purpose, so that every compiler
that can build net10.0 loads the analyzer.

| Package | Pin |
| --- | --- |
| Microsoft.EntityFrameworkCore | 10.0.16 |
| Microsoft.Extensions.DependencyInjection.Abstractions | 10.0.16 |
| Microsoft.Extensions.Diagnostics.HealthChecks | 10.0.16 |
| Microsoft.Extensions.Hosting.Abstractions | 10.0.16 |
| Microsoft.Extensions.Logging.Abstractions | 10.0.16 |
| ZiggyCreatures.FusionCache | 2.10.0 |
| libsodium | 1.0.22 |
| System.Security.Cryptography.Pkcs | 10.0.16 |
| Microsoft.Extensions.Options.ConfigurationExtensions | 10.0.16 |
| Microsoft.EntityFrameworkCore.Relational | 10.0.16 |
| Microsoft.Extensions.Hosting | 10.0.16 |
| StyleCop.Analyzers | 1.3.180 |
| Microsoft.CodeAnalysis.CSharp | 4.8.0 |
| Microsoft.AspNetCore.SignalR.Client | 10.0.16 |
| Serilog.Extensions.Hosting | 10.0.0 |
| Serilog.Sinks.Console | 6.1.2 |
| Microsoft.AspNetCore.Authentication.OpenIdConnect | 10.0.16 |
| Serilog.Formatting.Compact | 3.1.0 |
| OpenTelemetry.Extensions.Hosting | 1.22.0 |
| OpenTelemetry.Instrumentation.AspNetCore | 1.22.0 |
| OpenTelemetry.Instrumentation.Http | 1.22.0 |
| OpenTelemetry.Instrumentation.SqlClient | 1.22.0 |
| OpenTelemetry.Exporter.OpenTelemetryProtocol | 1.22.0 |
| Cronos | 0.13.0 |
| MailKit | 5.2.0 |
| MimeKit | 5.2.0 |
| Scriban | 7.7.0 |
| Scalar.AspNetCore | 2.21.0 |
| Swashbuckle.AspNetCore | 11.0.1 |
| FluentValidation | 12.2.0 |
| Scrutor | 7.0.0 |
| ModelContextProtocol | 2.4.0 |
| ModelContextProtocol.AspNetCore | 2.4.0 |
| Isopoh.Cryptography.Argon2 (test-only) | 2.0.0 |
| Npgsql.EntityFrameworkCore.PostgreSQL | 10.0.4 |
| Microsoft.AspNetCore.TestHost | 10.0.16 |
| Microsoft.EntityFrameworkCore.InMemory | 10.0.16 |
| Microsoft.EntityFrameworkCore.Sqlite | 10.0.16 |
| SQLitePCLRaw.bundle_e_sqlite3 | 3.0.5 |
| Microsoft.EntityFrameworkCore.SqlServer (test-only) | 10.0.16 |
| Microsoft.NET.Test.Sdk | 18.13.0 |
| xunit | 2.9.3 |
| xunit.runner.visualstudio | 4.0.2 |
| coverlet.collector | 10.1.1 |

The formatter manifest pins CSharpier 1.4.0. Global SDK selection is stored in
`global.json` and uses the regular user/system SDK installation, never a
temporary SDK folder. CI installs the pinned SDK on Windows, Linux and macOS.

MailKit 5 sending now uses SmtpSendRequest; Swashbuckle 11 uses the current
Microsoft.OpenApi namespace. The full gate verifies runtime OpenAPI/Scalar and
SMTP behavior, package restores, installed tools and external package consumers.
Products adopt this baseline by explicitly upgrading their package references.

Sources: [NuGet service index](https://api.nuget.org/v3/index.json),
[.NET 10 release metadata](https://dotnetcli.blob.core.windows.net/dotnet/release-metadata/10.0/releases.json).

## Local verification, 2026-11-16

The complete `./scripts/verify.sh` gate passed on macOS with SDK 10.0.404:
locked restore, unused-using/style/analyzer checks, CSharpier/member layout,
zero-warning Release build, 243 Tasselli tests and 225 integration tests,
28 packed packages, independent NuGet consumers, installed tools, negative
authoring checks and deterministic documentation export. The 11 PostgreSQL tests
skipped by the SDK-only gate passed separately with `./scripts/verify.sh postgres`
against a disposable real PostgreSQL server: **479 tests passed in total**.

The NuGet advisory audit, including transitive packages across the solution's
30 projects, returned no reported vulnerabilities at this check. This is a feed
snapshot, not a guarantee about future advisories.

Review addressed ambiguous handler registration, keyed/default DI separation,
exception-message exposure, invalid module names and compatibility with manually
registered modules. Cache tests cover concurrency, private rendering data, source
changes, expiry, capacity, disabled mode and warm-cache cancellation. Real SMTP
TLS tests cover strict rejection, explicit insecure acceptance, preserved connected
mail configuration, connection isolation and no cleartext downgrade.

The increment does not change external
SMTP relays or production environments. Remote CI supplies Windows/Linux/macOS
verification for the published commit.

## Consumer alignment after release

1. Select SDK 10.0.404 and the .NET/EF 10.0.16 baseline; keep Npgsql 10.0.4.
2. Pin every consumed Tasselli package to the same new release and regenerate
   lockfiles with central transitive pinning enabled.
3. Use `AddTasselliHandlers` for the reviewed handler composition API. The consumer
   contribution's original `AddFabricatorsHandlers` name was unreleased and is
   intentionally not retained as an alias.
4. Update custom OpenAPI code from `Microsoft.OpenApi.Models` to the current
   `Microsoft.OpenApi` types as required by Swashbuckle 11. Recheck custom filters.
5. Select SMTP certificate relaxation only in the authorized connection profile
   when needed. Leave strict validation as the default.
6. Run each consumer's real integration suite, including PostgreSQL, session/
   revocation freshness and BFF-only browser access before integration.
