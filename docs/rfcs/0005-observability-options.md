# RFC 0005: Observability options

- Status: Implemented
- Target version: 0.35.0
- Created: 2026-12-13
- Discussion: [#6](https://github.com/fabricatorsltd/tasselli-dotnet/discussions/6)
- Tracking issue: [#10](https://github.com/fabricatorsltd/tasselli-dotnet/issues/10)
- Supersedes: None
- Superseded by: None

## Summary

Tasselli 0.35.0 lets `AddTasselliObservability` produce complete telemetry
without a second OpenTelemetry setup in the host. When `OtlpEndpoint` or
`ServiceName` is not set, the standard `OTEL_EXPORTER_OTLP_ENDPOINT` and
`OTEL_SERVICE_NAME` settings apply, and the standard switches that turn
export off are honoured. New opt-in options add .NET runtime metrics and
database telemetry. Database command spans come from a Tasselli EF Core
interceptor whose tags are safe by construction, so they work the same on
SQLite, PostgreSQL, SQL Server and any other relational EF Core provider.
Driver-level
telemetry is an opt-in, extensible list of providers, filtered by a
processor and metric views that keep only allowed tags and drop failing
driver spans. `IncludeFormattedMessage` becomes an option, off by default.
The Tasselli meters missing from the subscription list are added.

## Motivation

A developer runs a local OTLP collector or dashboard and wants one trace per
request with its database work, plus process metrics, from a Tasselli host.
Today that takes extra wiring, and the obvious way to get it is a second
OpenTelemetry setup, for example a service-defaults template, next to
`AddTasselliObservability`. Both then add an OTLP exporter to the same
providers, so spans, metrics and logs leave twice, and the second setup does
not apply Tasselli's redaction rules.

The gaps in the current source:

- Exporters exist only when `OtlpEndpoint` is set, and the value is applied
  to each exporter as `x.Endpoint`
  (`src/Tasselli.Observability/ObservabilityRegistration.cs:136-141`,
  `:152-157`, `:159-178`). A dashboard that injects
  `OTEL_EXPORTER_OTLP_ENDPOINT` into the process gets nothing until the host
  copies the value into the option.
- `ServiceName` is required (`:76`), so `OTEL_SERVICE_NAME` is never enough
  and is always overridden by `AddService` (`:110-116`).
- Tracing has the Tasselli sources and HttpClient (`:127-135`); metrics have
  three names and HttpClient (`:144-151`). Nothing records runtime metrics
  or database commands. `RequestTimingDbInterceptor` records only a duration
  for Server-Timing
  (`src/Tasselli.Observability.EntityFrameworkCore/RequestTimingDbInterceptor.cs:6-15`).
- `IncludeFormattedMessage` is fixed to false (`:172`) with no way to change
  it and no written rationale; only `IncludeScopes` has one
  (`docs/content/observability.md:115-116`).
- The meter list (`:146-150`) holds `Tasselli.Observability`,
  `Tasselli.Mcp` (an `ActivitySource` only, so the entry has no effect) and
  `Tasselli.Authentication`. `Tasselli.Realtime`
  (`src/Tasselli.Realtime.SignalR/RealtimeConnectionRegistry.cs:16`),
  `Tasselli.Notifications`
  (`src/Tasselli.Infrastructure/Notifications/NotificationCatalog.cs:13`),
  `Tasselli.Detection` (`src/Tasselli.Detection/DetectionTelemetry.cs:12`)
  and `Tasselli.Auditing` (`src/Tasselli.Auditing/AuditScope.cs:129`) are
  missing, so their counters never reach the exporter.

ASP.NET Core traces and metrics are not a gap: `AddTasselliHttpDiagnostics`
already adds them with the route-based URL sanitizing
(`src/Tasselli.Observability.AspNetCore/RequestDiagnostics.cs:223-242`).
This RFC does not add them again.

## Guide-level explanation

A host that runs next to a local collector:

```csharp
builder.AddTasselliObservability(options =>
{
    // ServiceName and OtlpEndpoint may be left unset: OTEL_SERVICE_NAME and
    // OTEL_EXPORTER_OTLP_ENDPOINT apply.
    options.IncludeRuntimeMetrics = true;
    options.IncludeDatabaseTraces = true;
    options.IncludeDatabaseMetrics = true;
});
builder.Services.AddTasselliHttpDiagnostics();
builder.Services.AddDbContext<AppDbContext>(db =>
    db.UseSqlite(connectionString)); // or UseNpgsql, UseSqlServer, ...
builder.Services.AddTasselliDatabaseTracing<AppDbContext>();
```

```text
OTEL_SERVICE_NAME=orders-api
OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4317
```

The collector receives one trace per request: the ASP.NET Core server span,
Tasselli spans, HttpClient spans and one `Tasselli.Database` span per EF
Core command, whatever the provider. A database span carries the database
system, the operation when EF Core knows it, the duration and, on failure,
the exception type. It never carries SQL text, parameters, connection
details or an error message. ADO.NET commands run outside EF Core get no
`Tasselli.Database` span; on SQLite, or on a provider without its own
diagnostics, they get no database span at all.

A host that also wants the driver's own spans and pool metrics, or runs
ADO.NET commands outside EF Core, adds providers:

```csharp
options.DatabaseProviders = DatabaseProviderTelemetry.Npgsql;
// A provider Tasselli does not know, by its ActivitySource and Meter names:
options.AdditionalDatabaseSources.Add("MySqlConnector");
options.AdditionalDatabaseMeters.Add("MySqlConnector");
```

Driver spans keep only an allowlist of tags, and a driver span that failed
is not exported, because its error text can quote values. Do not add a second
OpenTelemetry setup or another OTLP exporter: telemetry would leave twice,
and an exporter registered before `AddTasselliObservability` runs before
the Tasselli processor.

## Reference-level explanation

### Options

New members of `ObservabilityOptions`
(`src/Tasselli.Observability/ObservabilityRegistration.cs:16-29`):

| Member | Default | Effect |
| --- | --- | --- |
| `IncludeRuntimeMetrics` | `false` | `AddMeter("System.Runtime")` |
| `IncludeDatabaseTraces` | `false` | `AddSource("Tasselli.Database")` |
| `IncludeDatabaseMetrics` | `false` | `AddMeter("Microsoft.EntityFrameworkCore")` |
| `DatabaseProviders` | `None` | driver telemetry for known providers |
| `AdditionalDatabaseSources` | empty | `AddSource` for each name |
| `AdditionalDatabaseMeters` | empty | `AddMeter` for each name |
| `IncludeFormattedMessage` | `false` | the OTLP logger option |

The names describe the result, database command spans and metrics, rather
than the mechanism, so a later EF Core or provider change does not rename
them. "Provider" is the term EF Core and ADO.NET use for the driver. Names
in the lists must be non-blank and at most 200 characters, or registration
throws.

### Database spans

`Tasselli.Observability.EntityFrameworkCore` gains
`public sealed class DatabaseActivityInterceptor : DbCommandInterceptor`,
next to `RequestTimingDbInterceptor`, and core gains the constant
`ObservabilityRegistration.DatabaseSourceName = "Tasselli.Database"`. The
interceptor starts an activity in each `*Executing` method and keeps it in a
`ConditionalWeakTable<DbCommand, Activity>`. It ends the activity on every
path: `NonQueryExecuted`, `ScalarExecuted`, `CommandFailed`,
`CommandCanceled` (EF Core Relational 10.0.15) and their async forms; for a
reader, at `DataReaderClosing`, so the span covers reading the rows, with
`DataReaderDisposing` as the fallback when a reader is never closed. A
command that ends on no path leaves its entry to the weak table, and its
activity is never exported. The `*Executing` overrides are not `async`
methods, so the `Activity.Current` they set stays in the caller's execution
context and driver spans started by the provider nest under the command
span; the ending path restores the parent. Its tags are an allowlist set
by construction; nothing is read from `DbCommand.CommandText` or
`DbCommand.Parameters`:

| Tag | Source |
| --- | --- |
| `db.system.name` | `Database.ProviderName` mapped to `sqlite`, `postgresql`, `microsoft.sql_server`, else `other_sql` |
| `db.operation.name` | `CommandSource`: `LinqQuery` gives `SELECT`, `ExecuteUpdate` and `BulkUpdate` give `UPDATE`, `ExecuteDelete` gives `DELETE`; omitted otherwise (`SaveChanges`, `FromSqlQuery`, raw SQL, migrations) |
| `error.type` | the exception's type name, on failure only |

`db.collection.name` is omitted: EF Core does not expose it on the command
event without the SQL. The span name is `db.operation.name` when set, else
`db.system.name`. On failure the status is `Error` with no description and
no exception event; a cancelled command gets `error.type`
`OperationCanceledException`. The duration is the span's. It works for
every relational EF Core provider (not Cosmos or in-memory) and needs no
third-party package. Spans are safe without the processor below, so using
the interceptor without `AddTasselliObservability` exports nothing unsafe.

Registration: `AddTasselliDatabaseTracing<TContext>()` adds the interceptor
through `services.ConfigureDbContext<TContext>`, the pattern of
`AddTasselliNotificationWorkHint`
(`src/Tasselli.Infrastructure/Notifications/NotificationDispatcherRegistration.cs:90-103`)
and of the audit trail (`src/Tasselli.Auditing.EntityFrameworkCore/AuditTrailRegistration.cs:66-73`);
`UseTasselliDatabaseTracing()` adds it to options built by hand. Tasselli
owns no context of its own: its EF adapters run on host contexts, and the
detection catalog (`IDetectionDatabaseCatalog.CreateIdentityContextAsync`)
and module factories are supplied by the host. So covering Tasselli's
database work means covering each host context; the guide lists the host
contexts Tasselli uses (identity, detection, notifications, audit, module)
and that factories built by hand need `UseTasselliDatabaseTracing()`.

### Database metrics

`IncludeDatabaseMetrics` subscribes to the EF Core 10.0.15 meter
`Microsoft.EntityFrameworkCore` (`.queries`, `.savechanges`,
`.active_dbcontexts`, compiled query cache hits and misses,
`.optimistic_concurrency_failures` and
`.execution_strategy_operation_failures`), the same on every
provider.

### Driver telemetry

`DatabaseProviderTelemetry` is a `[Flags]` enum:

| Member | What Tasselli adds | Why |
| --- | --- | --- |
| `None` | nothing | |
| `Npgsql` | `AddSource("Npgsql")`, `AddMeter("Npgsql")` | Npgsql 10 ships an `ActivitySource` and a `Meter` |
| `SqlClient` | `AddSqlClientInstrumentation()` on traces and metrics | Microsoft.Data.SqlClient 6.1 has only a `DiagnosticListener` |

What each provider emits, checked against the binaries Tasselli pins or EF
Core 10.0.15 pulls:

- **Npgsql 10.0.3:** `ActivitySource` and `Meter` named `Npgsql`; spans
  carry `db.query.text`, `db.npgsql.data_source` and other `db.*` tags;
  instruments are tagged with `db.client.connection.pool.name`.
  `Npgsql.OpenTelemetry` 10.0.4 only adds `AddNpgsql()` and depends on
  `Npgsql` 10.0.4, past the 10.0.3 baseline, so Tasselli subscribes by name.
- **Microsoft.Data.SqlClient 6.1.7:** a `DiagnosticListener`
  (`Microsoft.Data.SqlClient.WriteCommand*`) and EventSource counters, no
  `ActivitySource` or `Meter`. Spans and `db.client.operation.duration`
  need `OpenTelemetry.Instrumentation.SqlClient`.
- **Microsoft.Data.Sqlite 10.0.15:** no diagnostics. There is no SQLite
  member; the interceptor's spans are the only database spans on SQLite.
- **.NET 10 runtime:** the `System.Runtime` meter;
  `OpenTelemetry.Instrumentation.Runtime` 1.21.0 only subscribes to it on
  net10.0, so it is not added.

The one new third-party package:

| Package | Version | Stability | Tasselli package |
| --- | --- | --- | --- |
| `OpenTelemetry.Instrumentation.SqlClient` | 1.21.0 | Stable | `Tasselli.Observability` |

On net10.0 it depends only on `OpenTelemetry.Api.ProviderBuilderExtensions`
`[1.21.0, 2.0.0)`, `Microsoft.Extensions.Configuration` 10.0.0 and
`Microsoft.Extensions.Options` 10.0.0, within the pins at
`Directory.Packages.props:34-37`. Those three become new central pins
(`ProviderBuilderExtensions` 1.21.0, `Configuration` and `Options`
10.0.15, matching the family). It subscribes to the listener by name and
references no driver, so the core package gains no provider dependency.
Its `ActivitySource` and meter are named
`OpenTelemetry.Instrumentation.SqlClient` (inferred from the assembly).

### Driver span filter

`AddTasselliObservability` registers an internal `ActivityProcessor` ahead
of the exporters it adds. A database span is one from a driver source
(`Npgsql`, `OpenTelemetry.Instrumentation.SqlClient`,
`AdditionalDatabaseSources`) or one, from any other source, with a `db.*`
tag. On `OnEnd`, for each database span:

1. If it has an `exception` event, any `exception.*` tag, an
   `otel.status_description` tag or a status description, its
   `ActivityTraceFlags.Recorded` flag is cleared, so the exporters skip it.
   `Activity` has no API to remove an event, and a driver error text can
   quote a value (PostgreSQL `22P02`: `invalid input syntax for type uuid:
   "<value>"`). The parent span still records the failure.
2. Every tag not in the allowlist is removed. The allowlist is complete:
   `db.system.name`, `db.system`, `db.operation.name`, `db.operation`,
   `db.collection.name`, `db.response.status_code`,
   `db.operation.batch.size`, `server.address`, `server.port` and
   `error.type`. This drops the query text, summary and parameters under
   both the current and deprecated convention names, connection strings,
   user names, database names, returned rows and provider extras such as
   `db.npgsql.*`, and any tag a provider invents.
3. The display name is rebuilt from the allowed fields:
   `db.operation.name` and `db.collection.name` when present, else
   `db.system.name`, else `database`. It is never compared with query text.

Because the allowlist is complete, a host on another provider (MySQL,
Oracle) that lists its source in `AdditionalDatabaseSources` gets the same
fail-closed behavior without knowing the provider's tags. The residual is
the span name, which is rebuilt, and events other than `exception`, which
are kept; no supported provider records such events. The EF Core command
log stays dropped below Error (`ObservabilityRegistration.cs:191-205`).

### Driver metric views

For every instrument of a driver meter (`Npgsql`,
`OpenTelemetry.Instrumentation.SqlClient`, `AdditionalDatabaseMeters`),
Tasselli adds a view whose tag keys are the span allowlist plus
`db.client.connection.state`. Pool and data source
names are dropped, as on spans, so series from several data sources of one
provider merge.

### Configuration resolution

`AddTasselliObservability` resolves `OTEL_*` values once, at registration,
from `IHostApplicationBuilder.Configuration` or
`HostBuilderContext.Configuration`. The SDK binds the exporter options
later, from the `IConfiguration` in the container. The two match when every
configuration source is added before the call; environment variables
always are, because the default host adds them first. A source added after
the call can change what the SDK sends without changing what Tasselli
decided. The guide states this ordering rule; `writeToProviders`
(`:107`) is fixed at registration in the same way.

Service name: `ServiceName` when not blank, else `OTEL_SERVICE_NAME`, else
registration throws as today; at most 100 characters. Tasselli passes it to
`AddService` for both resources (`:110-116`, `:164-171`), so
`ServiceVersion` and `service.instance.id` stay. The SDK detector's
`OTEL_SERVICE_NAME` loses to `AddService` in the merge and carries the same
value. A `service.name` only in `OTEL_RESOURCE_ATTRIBUTES` does not count.

Endpoint, per signal (traces, metrics, logs):

1. `OTEL_SDK_DISABLED=true` or `OTEL_<SIGNAL>_EXPORTER=none` (`TRACES`,
   `METRICS`, `LOGS`): no exporter for that signal, even with
   `OtlpEndpoint`. An operator's off switch wins over code. Other values of
   `OTEL_<SIGNAL>_EXPORTER` are ignored; Tasselli adds only OTLP.
2. `OtlpEndpoint`: a base URI, with the same meaning as
   `OTEL_EXPORTER_OTLP_ENDPOINT`, overriding the endpoint variables. In
   the exporter's configure callback, when `x.Protocol` (bound by the SDK)
   is `HttpProtobuf`, Tasselli sets `x.Endpoint` to the base URI with
   `v1/traces`, `v1/metrics` or `v1/logs` appended to its path; for
   `Grpc` it sets the base URI unchanged. Today one URI is used unchanged
   for all three signals, so `http/protobuf` cannot work for more than one
   signal. Breaking change: a host that put a signal path such as
   `/v1/traces` in `OtlpEndpoint` must remove it; the CHANGELOG carries
   the migration note.
3. `OTEL_EXPORTER_OTLP_ENDPOINT` or `OTEL_EXPORTER_OTLP_<SIGNAL>_ENDPOINT`:
   the exporter is added and Tasselli sets nothing on it; the SDK resolves
   endpoint and path. Tasselli validates the value it sees (absolute
   `http` or `https`) or throws.

Otherwise no exporter is added and Serilog does not write to the providers.
The SDK applies `OTEL_EXPORTER_OTLP_HEADERS`, `_PROTOCOL`, `_TIMEOUT`,
`_COMPRESSION` and the certificate settings in every case; Tasselli never
reads them. `OTEL_TRACES_SAMPLER` and `OTEL_TRACES_SAMPLER_ARG` (both in
`OpenTelemetry.dll` 1.21.0) stay overridden by `SetSampler` with
`TraceSamplingRatio` (`:120-125`), as today; the guide states it.

At startup Tasselli logs one information event per signal: either export
enabled, with the source (option or variable name) and scheme, host and
port only, or export off, with the reason (no endpoint, `OTEL_SDK_DISABLED`
or `OTEL_<SIGNAL>_EXPORTER=none`).

### Formatted message

`IncludeFormattedMessage` maps to the OTLP logger option, replacing the
constant at `:172`. `IncludeScopes` stays false with its current rationale.

### Tasselli meters

`AddMeter` subscribes to `Tasselli.Observability`, `Tasselli.Authentication`,
`Tasselli.Auditing`, `Tasselli.Detection`, `Tasselli.Notifications`,
`Tasselli.Realtime` and, once RFC 0003 ships, `Tasselli.Presence`, always.
The `Tasselli.Mcp` entry is removed: it names an `ActivitySource`, which
stays in the tracing sources (`:127`). A meter whose package is
not loaded produces nothing. They carry no personal data by convention: the
tags are outcomes, reasons, sinks, severities, rule classes, database
indexes, and notification types and locales
(`NotificationCatalog.cs:15-16`), which name a catalog entry, never a
value. Detection reports decoy rules as `deception`
(`src/Tasselli.Detection/DetectionTelemetry.cs:5-7`), and RFC 0003 states
that no presence tag carries a resource, subject, session or client id. A
test reads every static `Meter` field of the `Tasselli.*` assemblies by
reflection and fails when a name is missing from the list.

### Documentation

`docs/content/observability.md` gains the `OTEL_*` precedence and ordering
rule, the database options per provider, the single-pipeline advice and
the `IncludeFormattedMessage` rationale; `docs/translations/it` and the
api-text translations follow; `docs/dependency-baseline.md` lists the new
package. `CHANGELOG.md` entries end with "(RFC 0005)", and one notes that
the newly subscribed Tasselli meters add metric series to existing hosts;
the `OtlpEndpoint` path change carries a migration note.

### Test plan

Database tests run the same cases on SQLite, PostgreSQL and SQL Server,
using the server switch in `tests/Tasselli.Testing/TestServer.cs:20-56`
and the CI jobs that already provide both servers:

- Interceptor: one span per query, `SaveChanges` command and bulk
  operation, with exactly the allowlisted tags; a reader span ends after
  its rows are read; a failing command (a conversion error carrying a
  value) gives `error.type`, status `Error`, no description and no event;
  a cancelled command ends its span; driver spans nest under it, sync and
  async.
- Driver spans: `Npgsql` on PostgreSQL and `SqlClient` on SQL Server, also
  with `OTEL_DOTNET_EXPERIMENTAL_SQLCLIENT_ENABLE_TRACE_DB_QUERY_PARAMETERS`,
  `..._ENABLE_RECORD_RETURNED_ROWS`, `..._ENABLE_TRACE_CONTEXT_PROPAGATION`
  (all three in the 1.21.0 net10.0 assembly) and each
  `OTEL_SEMCONV_STABILITY_OPT_IN` value: only allowlisted tags, so
  `db.statement`, `db.query.text`, `db.query.summary`, `db.user`,
  `db.query.parameter.*` and `db.response.returned_rows` are gone; a driver
  error carrying a value is not exported; on SQLite, no driver span.
- Metrics: the EF Core meter on all three; driver instruments without pool
  or data source tags; `Additional*` names subscribed.
- Filter without a database: a source emitting every `db.*` name, an
  invented tag, an `exception` event, `exception.*` and
  `otel.status_description` tags, and a status description.
- Resolution: option over variable for name and endpoint; signal variables;
  `OTEL_SDK_DISABLED` and each `OTEL_<SIGNAL>_EXPORTER=none`, including with
  `OtlpEndpoint`; the path rule for `HttpProtobuf`; invalid values throw;
  the startup event matches the outcome in every case.
- Meter reflection test; formatted message body on and off.

### Delivery plan

Tasselli 0.35.0, one commit per slice: configuration, runtime metrics,
meters and formatted message; the interceptor; the driver options, the
filter and the views; the guide with its Italian copy and the changelog
entry naming this RFC.

## Security considerations

- **Variables enable export.** An `OTEL_EXPORTER_OTLP_*ENDPOINT` in the
  environment or configuration now sends logs, traces and metrics to that
  address. A platform that injects these variables can start export the
  host owner did not choose. Controls: the startup event names the source
  and host of each enabled exporter; `OtlpEndpoint` wins over the endpoint
  variables; the off switches are honoured; the guide lists the variables.
- **Platform headers reach the host endpoint.** The SDK applies
  `OTEL_EXPORTER_OTLP_HEADERS` even when the host sets `OtlpEndpoint`, as
  it does today, so credentials a platform meant for its own collector are
  sent to the host's endpoint. Tasselli does not read or log them; the
  guide tells hosts that set `OtlpEndpoint` to clear or set the headers.
- **Database spans** from the interceptor carry only the database system,
  the operation when known, the duration and the exception type.
- **Driver spans** carry only the allowlisted tags, whatever the provider.
  A failing driver span is dropped because its event or status can quote
  values.
- **Driver metrics** keep allowlisted tags only; pool and data source names
  do not leave.
- **Runtime and EF Core metrics** carry GC, thread pool, exception counts,
  query and save counts. No request data.
- **Formatted message.** Argument values already leave as log attributes.
  With the option the body repeats them in text, so a collector filter that
  drops or hashes an attribute by name no longer removes the value. Off by
  default; the guide says to keep it off where such filters exist.
- **Fail-open cases.** The filter only runs before the exporters Tasselli
  adds. An exporter or `ActivityListener` registered before
  `AddTasselliObservability`, or outside the OpenTelemetry providers, sees
  driver spans unfiltered. A host processor added after Tasselli's that
  ignores `Recorded` can still read a failed span's events. A metric view
  the host adds on the same instrument creates a second stream, one per
  matching view, with the tags that view keeps. Interceptor spans depend on
  none of these.
- **New meters** carry no personal data (see above), so they are on by
  default.

Fail closed: an invalid name, endpoint or provider name stops startup. An
unreachable collector is handled by the SDK as today and never affects
requests.

## Drawbacks

- The process environment can now start export, which some operators will
  not expect.
- Hosts that put a signal path in `OtlpEndpoint` must change it.
- Failed driver spans are not exported, so their driver-level detail is
  lost; the interceptor span still shows the failure.
- Driver metrics lose the per-data-source split.
- Subscribing by name ties Tasselli to names EF Core and the drivers could
  change; the tests catch it.
- SQLite has no driver telemetry, so the providers are equal only at the
  interceptor level.

## Rationale and alternatives

- **`OpenTelemetry.Instrumentation.EntityFrameworkCore` 1.21.0-beta.2 for
  provider-neutral spans.** Rejected: a stable Tasselli package depending
  on a prerelease raises NU5104, which `TreatWarningsAsErrors`
  (`Directory.Build.props:8`) turns into a `dotnet pack` failure for the
  one family version (`Directory.Build.props:14`,
  `.github/workflows/publish.yaml:74`), and `docs/dependency-baseline.md`
  is a stable baseline. A separate package would hit the same rule. It
  also records SQL text and offers parameters behind a variable, so it
  would depend on the filter; the interceptor is safe by construction.
- **Redact provider spans with a deny-list and keep failed spans.**
  Rejected: a deny-list misses names it does not know, and exception
  events and status descriptions cannot be removed from an `Activity`.
- **Driver telemetry as the primary path.** Rejected: SQLite has none and
  SQL Server needs a package, so one option would mean different things
  per provider.
- **Resolve `OTEL_*` in deferred provider callbacks.** Rejected for now:
  exporters cannot be added from a deferred callback without building them
  by hand, and the ordering rule covers the real cases.
- **Read the variables and set `x.Endpoint` on the variable path.**
  Rejected: the SDK does not append the signal path to an endpoint set in
  code.
- **Ship `Npgsql.OpenTelemetry` or `OpenTelemetry.Instrumentation.Runtime`.**
  No behavior gained, and the first raises the Npgsql pin.
- **Do nothing.** Hosts keep adding a second setup, with duplicated
  telemetry and no SQL redaction.

## Prior art

- OpenTelemetry environment variables:
  <https://opentelemetry.io/docs/specs/otel/configuration/sdk-environment-variables/>;
  database span conventions:
  <https://opentelemetry.io/docs/specs/semconv/database/database-spans/>.
- .NET Aspire service defaults wire OTLP from `OTEL_EXPORTER_OTLP_ENDPOINT`
  with runtime, ASP.NET Core and HttpClient instrumentation; this RFC gives
  the same result inside Tasselli's redaction rules.
- OpenTelemetry .NET automatic instrumentation has
  `OTEL_DOTNET_AUTO_LOGS_INCLUDE_FORMATTED_MESSAGE`, off by default.

## Unresolved questions

1. Should an option opt out of the `OTEL_*` variables? Recommendation: no;
   `OtlpEndpoint` overrides the endpoint and the off switches exist.
2. Should a failed driver span be exported without its events by building a
   copy? Recommendation: no; the interceptor span covers the failure.
3. The EF Core meter's tag keys and whether a view without bucket settings
   keeps histogram advice are inferred; the tests confirm them before
   acceptance.

## Future possibilities

- An Aspire integration package on the product side.
- BFF spans in the Kit, in Kit 0.6, under a separate RFC.
- Redis and backplane instrumentation.
- Honouring `OTEL_TRACES_SAMPLER` when `TraceSamplingRatio` is not set.
- Resolving `OTEL_*` at provider build if the ordering rule proves
  insufficient.
