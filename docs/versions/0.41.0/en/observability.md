# Explain backend request time

Goal: correlate structured logs and traces, and expose the server's contribution
to a future page-performance panel without disclosing SQL or sensitive input.

## Configure the host

AddTasselliObservability configures compact Serilog JSON, trace correlation and
OpenTelemetry resources. Supply ServiceName and ServiceVersion. Each OTLP exporter
is enabled by OtlpEndpoint or by the standard `OTEL_*` variables; see
[choose where telemetry goes](/tasselli-dotnet/0.41.0/en/observability#choose-where-telemetry-goes). A
logging worker can use this package without ASP.NET or EF adapters.

AddTasselliHttpDiagnostics and UseTasselliRequestDiagnosticsWithPolicy add request
measurements. The optional EF interceptor measures command duration without
collecting SQL text or parameters. Add domain spans for meaningful product work;
do not put document bodies, credentials or customer identifiers into span names.

## Correlate requests

Every response from a host that calls
AddTasselliHttpDiagnostics or AddTasselliRequestCorrelation carries
`X-Tasselli-TraceId`; `UseTasselliRequestDiagnosticsWithPolicy` also sets it on the
responses it sees. Every Tasselli error body carries the same value in a
top-level `traceId` member. The value is the 32-hex W3C trace id of the current
activity. When the request has no W3C trace, it falls back to
`HttpContext.TraceIdentifier`. The correlation middleware pins it with
`TasselliTraceId.Pin` when the request starts, so a handler running under
another trace cannot make the body and header differ. Show it on error pages and ask users to quote it,
as with a Cloudflare Ray ID. It identifies one trace and contains no user data.

| Error body | Shape |
| --- | --- |
| `ToApiResult` failures, including validation | `{ "isSuccess": false, "value": null, "error": { ... }, "traceId": "..." }` |
| API key challenge and forbid, antiforgery rejection | the same envelope |
| `UseTasselliExceptionHandler` | the same envelope, 500 `General.Unexpected`, 4xx `General.BadRequest`, or the error of an `IClientErrorException` |
| Session, credential, OIDC and presentation rejections | their existing `code` or `error` member plus `traceId` |

Call `app.UseTasselliExceptionHandler()` first in the pipeline for unhandled
exceptions. The body never contains the exception message or type. By default
ASP.NET Core still logs the full exception, message included. Pass
`new TasselliExceptionHandlerOptions { Logging = TasselliExceptionLogging.Redacted }`
to log instead an Error whose message carries only the exception and inner
exception types, the `traceId` and their stack traces, or
`TasselliExceptionLogging.None` to log nothing for it. The Redacted event is
written inside the request logging scope, so scope properties such as the
request path still attach. Both suppress the diagnostics of the ASP.NET Core
exception handler: its log, its `HandledException` diagnostic event and the
`error.type` tag on request metrics. Both also keep two
exceptions away from ASP.NET Core and the server, which would otherwise log
them in full, message included
(`Microsoft.AspNetCore.Diagnostics.ExceptionHandlerMiddleware` events 1
`UnhandledException` and 3 `Exception`, `Microsoft.AspNetCore.Server.Kestrel`
event 13 `ApplicationError`, as of ASP.NET Core 10):

- An exception thrown after the response started aborts the request, so the
  client sees a truncated response as in Full mode. Redacted logs it as
  `Unhandled exception {ExceptionTypes} in trace {TraceId} after the response
  started; request aborted`. The exception no longer reaches hosting, so the
  server span and the request metric keep the status already sent, usually 200.
  Tasselli sets `error.type` to the exception type's full name on both and
  sets Error status on the span, never the message.
- A failure of the Tasselli handler itself answers an empty 500, or aborts the
  request if the handler already started the response, as Kestrel does in Full
  mode, with the `no-store` and `no-cache` headers of the ASP.NET Core exception
  handler. Redacted logs `Exception handler failed with {ExceptionTypes}` next
  to the redacted original exception. The metric and span get the same
  `error.type` and Error status for the original exception.

On the path after the response started, a client abort, an
`OperationCanceledException` or `IOException` once `RequestAborted` fired, still
reaches ASP.NET Core, which logs it at Debug without the exception. The request
log of `UseTasselliRequestDiagnosticsWithPolicy` keeps recording the exception type
name, as an Error. Apart from those cache headers, the response is the same in every
mode.

A client can reset its connection in the middle of a request body. The server may
report that to the code that reads the body an instant before `RequestAborted`
fires. In every mode Tasselli then waits for it, for a second at most, so ASP.NET
Core sees a client abort: it logs it at Debug, with status 499 if the response had
not started. If no abort follows, the exception is an unhandled one like any other.

Some requests can still end as an unhandled exception although the client left: over
HTTP/1.1, those whose client closes the connection without a reset before the whole
body arrived; over HTTP/2, rarely, those that the client cancels while it keeps the
connection open.

Not covered: an `IExceptionHandler` service you register yourself, middleware
placed before `UseTasselliExceptionHandler`, `Response.OnStarting` and
`Response.OnCompleted` callbacks, which Kestrel runs and logs itself as event 13
with the full exception, and the exception events OpenTelemetry tracing records when you enable
`RecordException`. If one of them can carry personal data, drop those entries
in the logging pipeline, for example in the Serilog callback of
`AddTasselliObservability`:

```csharp
builder.AddTasselliObservability(
    options => options.ServiceName = "orders",
    logger => logger.Filter.ByExcluding(entry =>
        entry.Exception is not null
        && entry.Properties.TryGetValue("SourceContext", out LogEventPropertyValue? source)
        && source is ScalarValue { Value: string category }
        && (category.StartsWith("Microsoft.AspNetCore.Diagnostics", StringComparison.Ordinal)
            || category.StartsWith("Microsoft.AspNetCore.Server", StringComparison.Ordinal))));
```

The filter drops the whole entry, not only its message, so keep Redacted on to
retain the Tasselli event for the exceptions the handler sees. An exception that
implements `IClientErrorException` with a non-null `ClientError` gets that error
and its status instead of a 500. A 404 from such an error is answered even when
the response body is buffered.
`StrongAuthenticationException` does so only for two codes, wherever they are
thrown: 403 `Authentication.SessionRestricted`, for example from
`SessionIdentity.RequireUnrestricted` or `LiftRestrictionAsync`, and 401
`Authentication.StepUpRequired`, for example from `RequireAssurance`, as on the
session endpoints. Every other code stays a 500. A credential bearer challenge
keeps its empty 401 body; the header still identifies it.

Tasselli keeps `X-Tasselli-TraceId` rather than the W3C `traceresponse`
header. `traceresponse` is still a Trace Context Level 2 draft, it exposes the
server span id and sampling flag, and existing BFFs already read the Tasselli
header. The header is no longer gated by diagnostic disclosure: a trace id grants
no access to telemetry. A shared cache that stores a response also replays the
trace id of the request that filled it, so correlate cached pages with care.

Each request opens a log scope with `TraceId` set to the same value, and the
Serilog enricher adds `TraceId` and `SpanId` to every event. OpenTelemetry log
records carry the trace id natively. Tasselli keeps `IncludeScopes` disabled
for OTLP because the ASP.NET Core hosting scope contains the raw request path.

Queued work runs later, in a trace of its own or in none. Where you ask for it, its row
keeps the trace id of the request, so the id leads to it: see
[mail](/tasselli-dotnet/0.41.0/en/background-work#find-the-mail-of-a-request),
[notifications](/tasselli-dotnet/0.41.0/en/notifications#find-the-notifications-of-a-request) and
[webhooks](/tasselli-dotnet/0.41.0/en/outbound-webhooks#find-the-webhooks-of-a-request).

## Trust incoming trace context

ASP.NET Core creates the request activity from `traceparent`, `tracestate` and
`baggage` before any middleware runs. Plain ASP.NET Core trusts every caller, so
a browser or attacker can choose the trace id, force sampling and inject baggage.
Tasselli replaces the hosting `DistributedContextPropagator` and applies
`RequestCorrelationOptions.IncomingTraceContext`:

| Mode | Behavior |
| --- | --- |
| `None` (default) | every request starts a new root trace |
| `Trusted` | only a TCP peer in `TrustedNetworks`, or a caller presenting `TrustedClientSecret`, continues its trace |
| `Any` | every caller continues its trace, as plain ASP.NET Core does |

The default is `None` because an untrusted parent lets a caller join our traces
to its own, choose the sampling decision and attach baggage that downstream code
may log. An untrusted, malformed or repeated `traceparent` is dropped, and
Tasselli removes `traceparent`, `tracestate`, `baggage`, `Correlation-Context`
and `Request-Id` from the request, plus every header read by the current
OpenTelemetry default propagator. Removing them stops the OpenTelemetry ASP.NET
Core instrumentation from re-reading a parent. Only the W3C version `00`
format with non-zero lowercase ids is accepted; `tracestate` longer than 512
characters is dropped.

`TrustedNetworks` lists CIDR networks, and `/0` is rejected. They match the TCP
peer before forwarding middleware runs, so `X-Forwarded-For` and
`X-Bff-Client-IP` never grant trust. Trust a proxy only when it overwrites
`traceparent` with its own. If the BFF and public traffic share an ingress, load
balancer or sidecar, the network matches every caller: use the secret instead.
Several networks that together cover the address space, such as two `/1`
networks, are not rejected. "Authenticated client" means the shared secret in
`TrustedClientSecretHeaderName` (default `X-Tasselli-Trace-Secret`), compared
in constant time when the activity is created. ASP.NET Core authentication
schemes run later, so they cannot decide trust. Tasselli removes that header
from every request, so `X-Bff-Secret`, which `UseBffClientIp` needs, is rejected
at startup; keep it distinct from a renamed `SecretHeaderName` too. A propagator
that reads headers it does not list in `Fields` is not fully stripped. A
trusted caller also decides sampling through the `traceparent` flags.

`RecordUntrustedParent` adds the dropped parent as a span link and sets
`tasselli.trace.untrusted_parent` on the new root span. It is off by default
because the linked ids are caller-controlled. Registering another
`DistributedContextPropagator` after Tasselli fails at startup unless the mode
is `Any`.

```csharp
builder.Services.AddTasselliHttpDiagnostics();
builder.Services.AddTasselliRequestCorrelation(options =>
{
    options.IncomingTraceContext = TraceContextTrust.Trusted;
    options.TrustedNetworks = ["10.0.4.0/24"];
});
```

A SvelteKit BFF that mints its own `traceparent` must be trusted this way after
the upgrade. Otherwise the API starts a new trace and the id shown by the BFF
differs from `X-Tasselli-TraceId`.

## Order of the access gate

`AddTasselliAccess` installs its address resolution and gate after
request correlation, so gate logs carry the trace id. Registering a filter marked
`IRequestCorrelationStartupFilter` after `AddTasselliAccess` fails start (see
[start checks](/tasselli-dotnet/0.41.0/en/conditional-access#start-checks)).

## Response timing contract

Server-Timing describes backend work up to **response start**. It is not total
response streaming time, browser rendering time or page load time. Child cache/DB
measurements may overlap and must not be added blindly to request duration.

The frontend can correlate an authorized trace with its own request, hydration and
render measurements. It owns the final page-load visualization. Cross-origin
Timing-Allow-Origin and propagation through a BFF require explicit product policy.

## Disclosure is intentional

Timing disclosure defaults to disabled,
including in Development. Use the [public authorization gate](/tasselli-dotnet/0.41.0/en/authorization)
to require both explicit environment enablement and current diagnostic permission.
The low-level API retains an explicit Development bypass or a product-owned
`DisclosurePolicy` for compatibility. A caller header or
role alone must never grant diagnostics. Preserve `Cache-Control: no-store` at
the BFF/proxy and keep internal telemetry independent of response disclosure.

The public gate evaluates its registered policy quietly:
an ordinary denied disclosure emits no authorization-failure log and
does not deny the request. Real endpoint authorization still uses ASP.NET
policies and retains denial logging. Additional policy requirements and live
permission adapters remain enforced. The low-level middleware also
accepts `DisclosurePredicate`; when present, false never falls back to the
Development opt-in or the legacy policy.

The trace id header is always present; see
[correlate requests](/tasselli-dotnet/0.41.0/en/observability#correlate-requests).
The middleware omits timing and JSON headers when the response declares
caching/revalidation or carries validators/cache metadata. It preserves those
headers, including public CDN caching, rather than replacing them with no-store.
An existing no-store policy is preserved; a permitted diagnostic response with
no cache policy gets no-store. Place diagnostics outside response-cache writers
so its OnStarting callback sees their final policy. BFFs must preserve this
boundary rather than copying private timing into a public cached response.

EF command errors and hosting errors, including startup exceptions, are retained.
Successful SQL and raw ASP.NET request start/end events
remain suppressed by default; Tasselli supplies sanitized completion events.
`ObservabilityOptions.IncludeFrameworkRequestLogs` explicitly enables raw events
when a host needs them; they can contain full URLs and duplicate completion logs.
Failed SQL retains EF's default parameter redaction. Raw SQL literals and
EnableSensitiveDataLogging can still expose data; this is not a SQL sanitizer.

## Choose where telemetry goes

`AddTasselliObservability` resolves each signal
(traces, metrics, logs) once, when you call it, from the builder
configuration. Configuration sources you add after the call are not seen, so
add environment variables, files and secrets first. For each signal the first
rule that applies wins:

1. `OTEL_SDK_DISABLED=true`, or `OTEL_TRACES_EXPORTER=none`,
   `OTEL_METRICS_EXPORTER=none` or `OTEL_LOGS_EXPORTER=none` (case-insensitive)
   turns that signal off, even when `OtlpEndpoint` is set.
2. `ObservabilityOptions.OtlpEndpoint`.
3. `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`, `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT`
   or `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT`. Tasselli uses the value exactly as
   given and appends no path.
4. `OTEL_EXPORTER_OTLP_ENDPOINT`, which the OpenTelemetry SDK handles.
5. Nothing: the signal has no exporter. Serilog then writes to the logging
   providers only when logs export is on.

An endpoint must be an absolute `http` or `https` URI without user info, a
query or a fragment, or startup throws, so no credential rides in the
endpoint and the signal path appended to it stays intact. Send credentials
with `OTEL_EXPORTER_OTLP_HEADERS`. The
variables enable export: a platform that injects one starts sending logs,
traces and metrics to that address. `ServiceName` falls back to
`OTEL_SERVICE_NAME` when you leave it blank. Headers, protocol, timeout,
compression and certificates stay with the SDK's `OTEL_EXPORTER_OTLP_*`
variables, and the sampler stays `TraceSamplingRatio`.

The sampler follows the parent span, and applies `TraceSamplingRatio` to a
root. Without `AddTasselliHttpDiagnostics`, ASP.NET Core still starts a request
activity of its own, outside OpenTelemetry and never recorded;
Tasselli treats it as a root, so its flow and MCP spans are exported at the
ratio instead of being dropped. When that activity continues a caller's
`traceparent`, the caller's sampled flag still decides. The activity itself is
never exported, so the top Tasselli span of such a request points to a parent
that the backend does not have.

> **Platform headers.** The SDK applies `OTEL_EXPORTER_OTLP_HEADERS` even when
> you set `OtlpEndpoint`, so credentials a platform meant for its own
> collector go to yours. Tasselli does not read or log them. If you set
> `OtlpEndpoint`, set or clear that variable too.

At host start Tasselli logs one Information event per signal, category
`Tasselli.Observability`:

```text
Telemetry export for traces is on, from OTEL_EXPORTER_OTLP_ENDPOINT, to https://collector.internal:4317.
Telemetry export for logs is off: no endpoint.
```

The reason of an off signal is `no endpoint`, `OTEL_SDK_DISABLED` or
`OTEL_<SIGNAL>_EXPORTER=none`. The event names the source and the host, never
a path or a header. Check it after every deployment change. It says where
telemetry goes, not that it arrived: a port that speaks the other protocol shows
no error in the host log.

An `http` endpoint whose host is not loopback also logs one Warning per
endpoint, since the OTLP headers travel to it in cleartext:

```text
Telemetry export to http://collector.internal:4317 is not encrypted: the OTLP headers are sent in cleartext.
```

A cluster that exports over plain `http` to a service DNS name, such as
`http://otel-collector:4317`, logs this Warning on every start.

### `OtlpEndpoint` is a base URI

`OtlpEndpoint` means what `OTEL_EXPORTER_OTLP_ENDPOINT` means. The protocol is
gRPC unless you choose another, so point both at the gRPC port of the collector,
usually 4317; the URI is used as given. For OTLP over HTTP, usually on port 4318,
set `OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf`: Tasselli then appends
`v1/traces`, `v1/metrics` and `v1/logs`.

Do not put the signal path in the option, or over HTTP each signal posts to
`.../v1/traces/v1/traces`:

```csharp
options.OtlpEndpoint = new Uri("http://collector:4317");
```

### The formatted message

`IncludeFormattedMessage` is off by default. Argument values already leave as
log attributes; with the option the body repeats them in text, as Serilog
renders it (string arguments keep their quotes: `hello "world"`). A collector
rule that drops or hashes an attribute by name then no longer removes the
value. Keep the option off wherever such rules exist.

The MCP SDK's logs leave without body, attributes or exception, with or without
the option (see [MCP telemetry](/tasselli-dotnet/0.41.0/en/mcp#telemetry)). The redaction covers only
log exporters added after `AddTasselliObservability` on the same provider: an
exporter added before it gets the whole record.

## Add runtime and database telemetry

Every option here is off by default, so a host that sets none sees no change.

| Option | Adds |
| --- | --- |
| `IncludeRuntimeMetrics` | the .NET `System.Runtime` meter: CPU, memory, GC, thread pool, lock contention and exception counts. No request data. |
| `IncludeDatabaseTraces` | the `Tasselli.Database` spans of the EF Core interceptor |
| `IncludeDatabaseMetrics` | the `Microsoft.EntityFrameworkCore` meter |
| `DatabaseProviders` | driver spans and metrics: `Npgsql`, `SqlClient` or both (flags) |
| `AdditionalDatabaseSources`, `AdditionalDatabaseMeters` | the activity sources and meters of another driver, filtered like the known ones. Names must be non-blank, at most 200 characters and whole names, matched ignoring case as OpenTelemetry does: a name with `*` or `?` stops startup. |

### Command spans

Install `Tasselli.Observability.EntityFrameworkCore` and register the
interceptor for **every** DbContext of the host whose work should appear in
traces: the identity, detection, notification and audit contexts, and each
module context. A context you build by hand, such as one from a factory,
needs `UseTasselliDatabaseTracing()` in its options.

```csharp
builder.AddTasselliObservability(options =>
{
    options.ServiceName = "orders";
    options.IncludeDatabaseTraces = true;
    options.IncludeDatabaseMetrics = true;
    options.IncludeRuntimeMetrics = true;
    options.DatabaseProviders = DatabaseProviderTelemetry.Npgsql;
});
builder.Services.AddTasselliDatabaseTracing<OrdersContext>();
```

Each command, `SaveChanges` and bulk operation gets one span from
`DatabaseActivityInterceptor`. Its tags are `db.system.name` (`sqlite`,
`postgresql`, `microsoft.sql_server` or `other_sql`), `db.operation.name`
(`SELECT`, `UPDATE` or `DELETE`, when EF Core knows it) and, on failure,
`error.type`. A failed span has Error status and no description. It never
carries SQL text, parameters or an exception event.

The span starts once EF Core has built the command, so driver spans nest under
it even when the context has other interceptors. For a non-query or scalar
command it also covers opening the connection, and a failed open ends it with
`error.type`. Calling `AddTasselliDatabaseTracing` or
`UseTasselliDatabaseTracing` more than once for a context, adding your own
`DatabaseActivityInterceptor` instance, or an interceptor that replaces the
command in `CommandInitialized` still records one span per command.

When something throws after the span starts and before EF Core executes the
command, such as a later interceptor's `CommandInitialized`, no EF Core event
reports it. The span then ends with `error.type` `abandoned` and Error status
when EF Core closes or disposes the connection, or when the next command starts
on it, so its duration runs until then. With DbContext pooling EF Core closes
the connection without a `ConnectionClosing` event, and it never closes a
connection the host supplies: there the span ends at the next command on that
connection. On a synchronous call it also stays `Activity.Current` on that
thread until that moment. A connection that is never used again and that EF
Core never closes or disposes keeps the span open.

### Per provider

| Provider | Command spans | Driver spans and metrics |
| --- | --- | --- |
| SQLite | yes | none: the driver has no telemetry |
| PostgreSQL | yes | set `DatabaseProviders = Npgsql`: the `Npgsql` source and meter |
| SQL Server | yes | set `DatabaseProviders = SqlClient`: `OpenTelemetry.Instrumentation.SqlClient` 1.22.0, a dependency of `Tasselli.Observability` |
| Another | yes | list its source and meter in `AdditionalDatabaseSources` and `AdditionalDatabaseMeters` |

The EF Core meter has `microsoft.entityframeworkcore.active_dbcontexts`,
`queries`, `savechanges`, `compiled_query_cache_hits`,
`compiled_query_cache_misses`, `execution_strategy_operation_failures` and
`optimistic_concurrency_failures`, with no tags. After Tasselli's views,
Npgsql reports `db.client.operation.duration` (tags `db.system.name`,
`server.address`, `server.port`) and `db.client.connection.count` (tag
`db.client.connection.state`).

### The driver filter

Driver spans can quote SQL and values, so a filter runs before the exporters
Tasselli adds. It registers only when a database option is on.

- A driver span keeps only these tags: `db.system.name`, `db.system`,
  `db.operation.name`, `db.operation`, `db.collection.name`,
  `db.response.status_code`, `db.operation.batch.size`, `server.address`,
  `server.port` and `error.type`. Its name is rebuilt from them.
- A failed driver span is not exported: one with an exception event or
  exception tags, a status description, or Error status. The command span
  still shows the failure. Npgsql's `received-first-response` event is kept.
- Driver metrics keep the same tags plus `db.client.connection.state`. Pool
  and data source names do not leave the process.

The filter **fails open** in these cases, so avoid them:

- An exporter or `ActivityListener` registered before `AddTasselliObservability`,
  or outside the OpenTelemetry providers, sees driver spans unfiltered.
- A processor you add after Tasselli's that ignores `Recorded` can still read
  the events of a failed span.
- A metric view you add on the same driver instrument creates a second
  stream, with the tags that view keeps.
- With OTLP metrics export off, a driver meter you subscribe yourself on the
  main provider, by its name or a wildcard, is filtered by the view, but its
  exemplars follow your setting and carry the tags the view drops (see
  [One pipeline](/tasselli-dotnet/0.41.0/en/observability#one-pipeline)). With the export on, that
  subscription is dropped.

Command spans depend on none of these.

### One pipeline

Call `AddTasselliObservability` once and do not add a second OpenTelemetry
setup or exporter for the same signals. A second setup duplicates telemetry
and bypasses the filter and the allowlists. To extend the pipeline, call
`AddOpenTelemetry().WithMetrics(...)` or `.WithTracing(...)` after Tasselli
on the same builder: it configures the same providers.

An exemplar is one sample measurement that the SDK keeps next to a metric
point, with its time, its tags and the trace and span ids of the request that
produced it. A dashboard uses it to jump from a latency spike to one trace
behind it. Tasselli leaves the choice to you, the standard OpenTelemetry way:
set `OTEL_METRICS_EXEMPLAR_FILTER` (`always_on`, `trace_based` or
`always_off`), or call `SetExemplarFilter` in your own `WithMetrics` after
Tasselli. With neither, the SDK default applies (`AlwaysOff` in
OpenTelemetry .NET 1.22.0), where the specification's default is
`trace_based`.

An exemplar carries the tags a view drops as filtered attributes. The metrics
whose Tasselli views drop tags therefore never carry exemplars, whatever you
choose: `System.Net.Http` and `System.Net.NameResolution` when
`RedactOutboundHttpDestinations` is on, the database driver meters and the MCP
SDK meter (`Experimental.ModelContextProtocol`). While OTLP metrics export is on,
Tasselli exports them from a second meter provider with exemplars off. It has
the Tasselli views and the export interval, and it reads the OTLP endpoint,
protocol and headers and the resource attributes from the environment or the
configuration, as the main provider does. It is built with the main provider,
and flushed and disposed when the host disposes the main provider; a
`ForceFlush` of the main provider does not reach it. Without
`RedactOutboundHttpDestinations` no view drops an outbound HTTP tag, so those
two meters stay on the main provider and follow your setting.

The second provider exports only through Tasselli's OTLP metrics exporter. While
it exists, the main provider drops those meters: a reader or exporter you add to
it, such as Prometheus, does not receive them, and your own subscription to them
there, such as `AddHttpClientInstrumentation`, is dropped rather than exported
twice, unless a view of yours also matches the instrument, such as a bucket-only
view on `http.client.request.duration`: that view still makes its own stream on
the main provider, with every tag and with exemplars. Your own views, the
exporter options you set in code or through DI (`ConfigureOtlpExporter`,
`services.Configure<OtlpExporterOptions>`, headers set that way) and your
resource detectors reach the main provider only, so OTLP authentication headers
set in DI rather than in the environment or the configuration are not sent with
the exports of the second provider. With OTLP metrics export off there is no
second provider: Tasselli does not subscribe those meters, and a subscription of
yours on the main provider is filtered by the same views.

## Keep outbound destinations out of telemetry

`AddTasselliObservability` always records outbound HttpClient calls. It
removes `url.full` and the other URL tags from their spans, but the host and
port stay: on the spans, in the `System.Net.Http` metrics, in the exception
event of a failed request, and in the `dns.lookup.duration` metric of
`System.Net.NameResolution`. In a host that calls URLs its tenants or
customers choose, such as [outbound webhooks](/tasselli-dotnet/0.41.0/en/outbound-webhooks#operations-and-security),
that puts their host names in front of everyone who reads your telemetry and
adds a metric series per destination.

`RedactOutboundHttpDestinations` removes them. It is off by default, so a host
that does not set it sees no change. Turn it on in any host that calls
tenant- or customer-chosen URLs.

```csharp
builder.AddTasselliObservability(options =>
{
    options.ServiceName = "orders";
    options.RedactOutboundHttpDestinations = true;
});
```

With the option:

- Client spans of the `System.Net.Http` source lose `server.address`,
  `server.port`, `network.peer.address` and `network.peer.port`, and any URL
  tag. They keep the method, the status code, the protocol version,
  `error.type` and the status; a status description is cleared.
- The `exception` event that .NET adds to a failed request keeps
  `exception.type`. Its `exception.message` and `exception.stacktrace` are
  empty, since both quote host and port. A span whose exception event still
  carries text, added by other code, is not exported.
- `System.Net.Http` metrics keep only `http.request.method`,
  `http.response.status_code`, `http.connection.state`,
  `network.protocol.version`, `url.scheme` and `error.type`, plus the keys you
  list in `KeepOutboundHttpMetricTags`, such as tags you add with HttpClient
  metrics enrichment; other tags are dropped. Registration throws
  `ArgumentException` for a blank or repeated key and for a destination key,
  such as `server.address` or `url.full`. The histogram buckets do not change;
  to change them, see the view case below.
- `System.Net.NameResolution` metrics are not exported.

ASP.NET Core server spans, database spans and every other source keep their
tags.

The option **fails open** in these cases:

- It covers spans and metrics, not logs. The `IHttpClientFactory` logging
  handlers write the request URI, host and path included, under the
  `System.Net.Http.HttpClient` categories. Remove them with `RemoveAllLoggers()`
  on the client builder, or filter those categories, if your logs leave the
  process.
- An exporter or processor registered before `AddTasselliObservability`, or
  outside the OpenTelemetry providers, sees the span tags before they are
  removed.
- A metric view you add on a `System.Net.Http` or `System.Net.NameResolution`
  instrument creates a second stream, with the tags that view keeps. A view
  that only sets histogram buckets keeps every tag, `server.address`
  included: give it the same `TagKeys` as the list above.
- With OTLP metrics export off, `AddHttpClientInstrumentation` or
  `AddMeter("System.Net.Http")` in your own `WithMetrics` subscribes the meter
  on the main provider. The view removes the destination from its points, but
  its exemplars follow your setting and carry `server.address` and
  `server.port` (see [One pipeline](/tasselli-dotnet/0.41.0/en/observability#one-pipeline)). With the
  export on, that subscription is dropped.
- `KeepOutboundHttpMetricTags` refuses the destination keys it knows, not
  every key that could hold one. A key you add that carries the host under
  another name, such as `url.domain`, `destination.address` or
  `server.socket.address`, exports it.
- Only OpenTelemetry telemetry is redacted. The `System.Net.Http`
  `DiagnosticListener` and `EventSource` events carry the request, its full
  URL included, so an APM agent or a profiler that subscribes to them sees
  the destination and the path.
- The experimental sources `Experimental.System.Net.Http.Connections`,
  `Experimental.System.Net.NameResolution` and `Experimental.System.Net.Sockets`
  carry the host and the peer address. Tasselli does not add them; a host that
  adds them exports the destination.

The exception text is replaced by an `ActivityListener`, as the event is
created: from when the tracer provider is built until it is disposed, it
applies to every `System.Net.Http` activity in the process.

## Know what Tasselli records

Tasselli subscribes to these meters and activity sources in every host that
calls `AddTasselliObservability`. A name whose package the host does not load
produces nothing. A test fails the build when a Tasselli meter or source
exists but is not subscribed.

| Name | Meter | Source |
| --- | --- | --- |
| `Tasselli.Observability` | `tasselli.http.response_start.duration` (ms; tags `http.route`, `http.response.status_code`) | |
| `Tasselli.Auditing` | `tasselli.audit.*` | yes |
| `Tasselli.Authentication` | counters of the sign-in, session, access, action confirmation and erasure flows, such as `tasselli.access.decisions` and `tasselli.erasure.runs` | yes |
| `Tasselli.Detection` | `tasselli.detection.*` | |
| `Tasselli.Mailing` | `tasselli.mail.*` (see [mail meter](/tasselli-dotnet/0.41.0/en/background-work#mail-meter)) | |
| `Tasselli.Notifications` | `tasselli.notifications.*` | yes |
| `Tasselli.Push` | `tasselli.push.sends`, tags `platform` and `outcome` (see [push](/tasselli-dotnet/0.41.0/en/sending-push#operations)) | |
| `Tasselli.Realtime` | `tasselli.realtime.*` | yes |
| `Tasselli.Search` | `tasselli.search.*` (see [search observability](/tasselli-dotnet/0.41.0/en/search#observability)) | yes |
| `Tasselli.Tenancy` | `tasselli.tenancy.identity_mismatch`: checks that found a tenant database without the identity the catalog names | |
| `Tasselli.Usage` | `tasselli.usage.*` (see [search observability](/tasselli-dotnet/0.41.0/en/search#observability)) | |
| `Tasselli.Webhooks` | `tasselli.webhooks.*` (see [webhook metrics](/tasselli-dotnet/0.41.0/en/outbound-webhooks#audit-signals-and-metrics)) | |
| `Tasselli.Workflows` | `tasselli.workflows.recipients.skipped`: recipient fields that were empty, or held an address the mail outbox refuses, when a move ran (tag `effect`: `notify` or `mail`) | |
| `Tasselli.Mcp` | `tasselli.mcp.*` (see [MCP telemetry](/tasselli-dotnet/0.41.0/en/mcp#telemetry)) | yes |
| `Experimental.ModelContextProtocol` | the MCP SDK's own metrics, with caller text filtered out of spans and metrics (see [MCP telemetry](/tasselli-dotnet/0.41.0/en/mcp#telemetry)) | yes |

These metric series add to what a host already exports.
Check the cost of your metrics backend before you roll out.

Counters have no unit unless the guide says so. Two instruments to alert on:
`tasselli.audit.oldest_pending_age` (gauge, `s`) is how long the oldest audit
entry has waited for its seal, so it grows when the sealer stands still, and
`tasselli.audit.verification_failures` counts verification issues.
`tasselli.audit.seal_lag` (histogram, `s`) is the time from an entry being
recorded to its seal; it is recorded only when an entry is sealed. Notification failures are
`tasselli.notifications.realtime.failed`, `mail.failed`, `mail.errors`,
`security.failed`, `digest.failed`, `digest.errors`, `push.failed` and
`push.errors`, tagged with the error
type only.

### Flow spans

Each span below is always on. On failure it has Error status without a
description, plus `error.type`. Background loops emit a span only when they
find work.

| Source | Span | Tags |
| --- | --- | --- |
| `Tasselli.Authentication` | `tasselli.authentication.login` | `tasselli.login.step`, `.method`, `.factor`, `.outcome`, `tasselli.error.code` |
| | `tasselli.authentication.refresh` | `tasselli.refresh.outcome` |
| | `tasselli.authentication.step_up` | `tasselli.step_up.phase`, `.method`, `.assurance` |
| | `tasselli.authentication.erasure` | `tasselli.erasure.kind`, `.status`, `.stores`, `.stores_failed`, `.error_code` |
| `Tasselli.Auditing` | `tasselli.audit.seal` | `tasselli.audit.sealed`, `.batches` |
| | `tasselli.audit.checkpoint` | `tasselli.audit.final`, `.anchors`, `.written` |
| | `tasselli.audit.verify` | `tasselli.audit.input`, `.entries_checked`, `.checkpoints_verified`, `.issues`, `.first_issue` |
| `Tasselli.Notifications` | `tasselli.notifications.publish` | `tasselli.notification.trusted`, `.type`, `.duplicate` |
| | `tasselli.notifications.realtime_delivery` | `tasselli.notifications.claimed`, `.sent` |
| | `tasselli.notifications.mail_fan_out` | `tasselli.notifications.found` |
| | `tasselli.notifications.push_fan_out` | `tasselli.notifications.found` |
| | `tasselli.notifications.push_delivery` | `tasselli.notifications.claimed`, `.sent` |
| | `tasselli.notifications.push_removal` | `tasselli.notifications.claimed`, `.sent` |
| `Tasselli.Realtime` | `tasselli.realtime.connect` | `tasselli.realtime.registration`, `.outcome` |
| | `tasselli.realtime.session_check` | `tasselli.realtime.outcome` |
| | `tasselli.realtime.session_end` | `tasselli.realtime.aborted`, `.raised` |

Not instrumented: email link, password reset and email confirmation services,
digests, mail sending, retention passes and unsubscribe endpoints.

### Device key counters

The meter `Tasselli.Authentication` publishes two counters for the
[device key factor](/tasselli-dotnet/0.41.0/en/native-app#use-a-device-key-as-a-factor). The `step_up` span above
carries the phase `device-key` for its completion.

| Instrument | Tags and values |
| --- | --- |
| `tasselli.device_key.enrollments` | `outcome`: `enrolled`, `invalid`, `attestation_rejected`, `unavailable` |
| `tasselli.device_key.verifications` | `purpose`: `step-up`, `action`, `login`; `outcome`: `verified`, `invalid`, `unavailable` |

An enrollment completion counts once: `attestation_rejected` for a missing or rejected
attestation, `unavailable` when the attestation verifier failed or timed out, `invalid` for
any other refusal (a bad key, signature or challenge, a limit) and `enrolled` on success.
A signature check counts once per completion: `purpose` is `action` for a proof bound to an
action challenge when the challenge was read, and `step-up` otherwise, so a step-up refused
before its challenge is read counts as `step-up`; `unavailable` is a method the session cannot use,
and `invalid` is any other refusal, a failed signature included. A begin is not counted. No
key id, subject or client id is ever a tag or in a log line.

### Device key approval counters

[Approvals](/tasselli-dotnet/0.41.0/en/strong-authentication#approve-a-browser-request-with-a-device-key)
add these counters to the meter `Tasselli.Authentication`.

| Instrument | Tags and values |
| --- | --- |
| `tasselli.device_key_approval.requests` | `purpose`: `sign-in`, `step-up`, `action`, `account-change` |
| `tasselli.device_key_approval.outcomes` | `purpose` as above; `outcome`: `approved`, `redeemed`, `refused`, `reported`, `mismatch`, `expired` |
| `tasselli.device_key_approval.location` | `outcome`: `resolved`, `none`, `failed` |
| `tasselli.device_key_approval.wakes` | `outcome`: `sent`, `forgotten`, `asleep`, `limited`, `failed`, `expired`, `withdrawn`, `dropped` |

`requests` counts the codes a browser began. `refused` is a `cancelled` refusal in
the app, `reported` a `notMe` one and `mismatch` the last wrong number. `expired`
is counted when a browser polls a code after its expiry, once per approval per
process. An approval counts `approved` and later also `redeemed`, or `expired`
when it was never redeemed. A code replaced by a newer one, or never polled after
it expired, has no outcome, so the outcomes do not add up to the requests. No id,
number, key id, subject, location or push handle is ever a tag or in a log line.

`location` counts only on a host with an `IApproximateLocationResolver`, once for each
approval begun. `none` is a browser without a public address, or an address without a
location; `failed` is an exception, a timeout or an invalid value.

`wakes` counts only on a host with
[the push](/tasselli-dotnet/0.41.0/en/strong-authentication#wake-the-app-for-an-approval), once for each phone.
`sent` was handed over, which does not say that it arrived. `forgotten` is a handle that
was no longer valid, `asleep` a phone that cannot be reached, `limited` a refusal for too
many, `failed` a wake-up that failed twice, `expired` one with less than 10 seconds left,
`withdrawn` one whose handle was taken away, or whose person paused the wake-ups, while it
waited, and `dropped` one for which the queue had no place. An approval that wakes nobody, for the
limit or the pause of the person, is not counted. A failure also logs a warning with the
type of the error and the HTTP status.

At sign-in every poll is a `tasselli.authentication.login` span with
`tasselli.login.step` `second_factor` and `tasselli.login.factor`
`DeviceKeyApproval`; a poll that still waits has the outcome
`second_factor_required`. Count logins from the spans with `signed_in`.

### Signed call metrics

A receiver of [signed calls](/tasselli-dotnet/0.41.0/en/signed-calls#take-signed-calls) adds two instruments
to the meter `Tasselli.Authentication`.

| Instrument | Tags and values |
| --- | --- |
| `tasselli.signed_calls.requests` | `outcome`: `verified`, or the reason `unsigned`, `malformed`, `https`, `method`, `body`, `unknown-key`, `signature`, `receiver`, `age`, `context`; also `repeated`, `unrecorded`; `caller`: a configured name or `unknown` |
| `tasselli.signed_calls.age` (histogram, `s`) | `caller` |

The age is recorded for every call with a right signature, also for one that is too
old. It is negative when the clock of the caller is ahead, so it shows a clock that
drifts before calls fail. Requests on an open path are not counted.

A verified call to an endpoint with
[`RefuseRepeatedSignedCall`](/tasselli-dotnet/0.41.0/en/signed-calls#refuse-a-copy) counts a second time when
it is refused: `repeated` for a copy, and `unrecorded` when it could not be written
down.

### Identity cleanup counter

`AddTasselliIdentityCleanup` (see [clean up](/tasselli-dotnet/0.41.0/en/one-time-intents#clean-up)) adds one
counter to the meter `Tasselli.Authentication`.

| Instrument | Tags and values |
| --- | --- |
| `tasselli.identity_cleanup.failures` | `store`: `login_continuations`, `one_time_intents`, `oidc_login_intents`, `external_login_intents`, `action_limits` |

It counts each cleanup of one store that failed. The log line names the store and the
error type, never the message.

### Account change counter

In `FreshFactor` mode (see
[require a fresh factor for account changes](/tasselli-dotnet/0.41.0/en/strong-authentication#require-a-fresh-factor-for-account-changes))
the meter `Tasselli.Authentication` counts each account change check of a
subject with a factor.

| Instrument | Tags and values |
| --- | --- |
| `tasselli.account_change.checks` | `operation`: `password`, `enroll`, `remove`, `recovery_codes`; `outcome`: `allowed`, `proof_required`, `cooldown` |

An enrollment counts its pass once, at the completion, and a refusal where it
happens, at the begin or the completion. `proof_required` is a
change without a proof that meets the level and age, and `cooldown` a removal
refused by the recent factor cooldown. `Session` mode, the bootstrap rule and
a Recovery replacement enrollment count nothing. No subject or factor id is
ever a tag.

### Provider token counters

The meter `Tasselli.Authentication` publishes four counters for
[keeping and revoking provider tokens](/tasselli-dotnet/0.41.0/en/oidc-login#keep-and-revoke-provider-tokens).
The first two exist only in a host that sets `TokenRetention` on a provider or calls
`IProviderTokenRevocation`, the last two only in a host that registers
[the grant store](/tasselli-dotnet/0.41.0/en/oidc-login#let-tasselli-keep-and-revoke-the-grants).

| Instrument | Tags and values |
| --- | --- |
| `tasselli.provider_tokens.captures` | `origin`: `redirect`, `native-code`; `outcome`: `delivered`, `no-token`, `no-id-token`, `invalid`, `rejected`, `mismatch`, `audience-missing`, `secret-unavailable`, `unavailable`, `sink-failed` |
| `tasselli.provider_tokens.revocations` | `strategy`: `rfc7009`, `adapter`, `none`; `outcome`: `revoked`, `already-invalid`, `unsupported`, `rejected`, `unavailable` |
| `tasselli.provider_grants.pending` | An up-down counter with no tags: rows of the grant store waiting for revocation, as this node saw them change |
| `tasselli.provider_grants.unbound_link` | No tags: Link tokens the grant store refused because the completion named no subject |

A capture counts once per completed login or link of a provider with retention, and a
reauthentication counts nothing. `delivered` means every sink returned; `sink-failed` means a
sink threw or none was registered when the capture ran. `no-token` means the response had
nothing to keep, as for a returning Google user or a short-lived access token under
`Revocation`; it is logged at information level and the other failures at warning level.
`invalid` is counted once for each dropped member (a token or scope list outside the
bounds), so one capture can count `invalid` and still end `delivered`. The native outcomes
are explained in [redeem the Apple authorization code](/tasselli-dotnet/0.41.0/en/mobile-authentication#redeem-the-apple-authorization-code).
`rejected` is a provider that refused the code exchange, `unavailable` a network failure,
the 10 second budget, a 429 or a 5xx, and `mismatch` a code redeemed to another account's
ID token.

A revocation counts once per call. The strategy is `adapter` when a keyed adapter is
registered for the provider or driver, `none` for a provider that cannot revoke (Microsoft,
a driver without endpoints or adapter, an unknown fixed provider) and `rfc7009` otherwise.
The outcome is the lowercase result: see
[revoke a provider token](/tasselli-dotnet/0.41.0/en/oidc-login#revoke-a-provider-token). An alert on
`unavailable` or `rejected` watches the revocations your erasure and unlink code owes. No
provider id, client id, subject, token or error description is ever a tag. Logs carry the
provider id and an outcome code, and never a token, a code, a client id, a subject or an
exception text.

### Keep personal data out of tags

Tag values are closed sets: outcomes, kinds, counts, catalog ids and error
types. Never an email address, subject id, tenant id, token, path, query or
free text. A test checks every flow span against one tag allowlist. If you add
a span or metric, follow the same rule: a tag you cannot enumerate does not
belong on telemetry.

## Send telemetry to Prometheus, Tempo and Loki

The [collector config](https://github.com/fabricatorsltd/tasselli-dotnet/blob/main/docs/assets/observability/otel-collector.yaml)
receives OTLP and routes each signal. Run the contrib distribution of the
OpenTelemetry Collector with it, then point the host at the collector:

```bash
OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4317
```

```yaml
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
      http:
        endpoint: 0.0.0.0:4318
processors:
  memory_limiter:
    check_interval: 1s
    limit_mib: 512
  batch: {}
exporters:
  prometheus:
    endpoint: 0.0.0.0:8889
    add_metric_suffixes: true
    resource_to_telemetry_conversion:
      enabled: true
  otlp/tempo:
    endpoint: tempo:4317
    tls:
      insecure: true
  otlphttp/loki:
    endpoint: http://loki:3100/otlp
service:
  pipelines:
    metrics:
      receivers: [otlp]
      processors: [memory_limiter, batch]
      exporters: [prometheus]
    traces:
      receivers: [otlp]
      processors: [memory_limiter, batch]
      exporters: [otlp/tempo]
    logs:
      receivers: [otlp]
      processors: [memory_limiter, batch]
      exporters: [otlphttp/loki]
```

The file in the repository adds comments and a
[Prometheus scrape config](https://github.com/fabricatorsltd/tasselli-dotnet/blob/main/docs/assets/observability/prometheus.yml).
The `insecure` TLS setting is for a local network only.

### Prometheus names

The dashboard and the alert rules depend on how metric names reach
Prometheus. They assume the translation of the collector's Prometheus
exporter with `add_metric_suffixes: true` (the OpenTelemetry-to-Prometheus
"with suffixes" strategy):

- dots in names and labels become underscores;
- the unit is appended: `s` gives `_seconds`, `ms` gives `_milliseconds`,
  `By` gives `_bytes`; units in curly braces, such as `{call}`, are dropped;
- counters end in `_total`; histograms add `_bucket`, `_sum` and `_count`;
- resource attributes become labels because of
  `resource_to_telemetry_conversion`, so you filter on `service_name`.

So `tasselli.audit.seal_lag` (`s`) is `tasselli_audit_seal_lag_seconds_bucket`,
`tasselli.mcp.tool.calls` is `tasselli_mcp_tool_calls_total`, and
`dotnet.thread_pool.queue.length` is `dotnet_thread_pool_queue_length`. Keep
the OTLP temporality at the cumulative default.

If you change the strategy, for example to keep the original dots, the
queries stop matching and you must rewrite them.

### Prometheus 3 without a collector

Prometheus 3 can receive OTLP metrics itself, so a host that needs only
metrics does not need a collector. Start Prometheus with
`--web.enable-otlp-receiver`, keep its default translation (underscore
escaping with suffixes, the same names as above), promote the resource
attributes the dashboard filters on, and point only the metrics signal at it:

```yaml
otlp:
  promote_resource_attributes: [service.name, service.version]
```

```bash
OTEL_EXPORTER_OTLP_METRICS_ENDPOINT=http://prometheus:9090/api/v1/otlp/v1/metrics
OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
```

Use the general protocol variable: the exporter ignores
`OTEL_EXPORTER_OTLP_METRICS_PROTOCOL` and would speak gRPC. Tasselli sets a
signal endpoint variable as given, so the path stays intact.
Check the option names against the Prometheus version you run.

### Dashboard and alerts

- [Grafana dashboard](https://github.com/fabricatorsltd/tasselli-dotnet/blob/main/docs/assets/observability/tasselli-dashboard.json):
  time to response start and 5xx ratio, runtime saturation (CPU, working set,
  GC, thread pool queue, lock contention, exceptions), audit seal lag and
  verification failures, notification failures, MCP calls, refusals and
  duration. Import it and pick the Prometheus data source.
- [Alert rules](https://github.com/fabricatorsltd/tasselli-dotnet/blob/main/docs/assets/observability/tasselli-alerts.yaml):
  load them with `rule_files`. Thresholds are starting points.

The latency and error panels need `UseTasselliRequestDiagnosticsWithPolicy`,
because Tasselli does not add ASP.NET Core server metrics. The saturation
panels need `IncludeRuntimeMetrics`. These files were written against the
metric names in the code and have not been run against a live Prometheus and
Grafana, so check each panel after import.

## Mail instruments

The mail outbox and the Graph large-mail flow publish counters and
one histogram on the meter `Tasselli.Mailing`, such as
`tasselli.mail.outbox.completed` (tag `state`) and
`tasselli.mail.attachments.failed` (tag `reason`). `AddTasselliObservability`
subscribes the meter; a host with its own OpenTelemetry setup adds
`AddMeter("Tasselli.Mailing")`. Tags are bounded enum names; none carries a
database index, a tenant, a sender, an address, a reference or a file name. The
[mail meter](/tasselli-dotnet/0.41.0/en/background-work#mail-meter) lists every instrument.

## Calendar instruments

[Connected calendars](/tasselli-dotnet/0.41.0/en/connecting-calendars) publish counters on the meter
`Tasselli.Calendars`, such as `tasselli.calendars.failures` (tags `provider` and
`failure`). `AddTasselliObservability` subscribes it; a host with its own OpenTelemetry
setup adds `AddMeter("Tasselli.Calendars")`. The
[calendar meter](/tasselli-dotnet/0.41.0/en/background-work#calendar-meter) lists every instrument.

## Verify your deployment

Check structured logs locally, then confirm resource identity and trace propagation
at the real collector. Tasselli's loopback acceptance suite does not prove a
customer's collector, network policy or retention settings.

Next: [observability API](/tasselli-dotnet/0.41.0/en/api.tasselli.observability) and
[HTTP diagnostics API](/tasselli-dotnet/0.41.0/en/api.tasselli.observability.aspnetcore).
