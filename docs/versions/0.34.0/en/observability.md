# Explain backend request time

Goal: correlate structured logs and traces, and expose the server's contribution
to a future page-performance panel without disclosing SQL or sensitive input.

## Configure the host

AddTasselliObservability configures compact Serilog JSON, trace correlation and
OpenTelemetry resources. Supply ServiceName and ServiceVersion. OTLP exporters
are enabled only when OtlpEndpoint is explicitly configured. A logging worker can
use this package without ASP.NET or EF adapters.

AddTasselliHttpDiagnostics and UseTasselliRequestDiagnosticsWithPolicy add request
measurements. The optional EF interceptor measures command duration without
collecting SQL text or parameters. Add domain spans for meaningful product work;
do not put document bodies, credentials or customer identifiers into span names.

## Correlate requests

Available since **0.22.0**. Every response from a host that calls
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
`error.type` tag on request metrics. Since **0.23.0**, both also keep two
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
name. Apart from those cache headers, the response is the same in every mode.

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

Since 0.34.0, `AddTasselliAccess` installs its address resolution and gate after
request correlation, so gate logs carry the trace id. Registering a filter marked
`IRequestCorrelationStartupFilter` after `AddTasselliAccess` fails start (see
[start checks](/tasselli-dotnet/0.34.0/en/conditional-access#start-checks)).

## Response timing contract

Server-Timing describes backend work up to **response start**. It is not total
response streaming time, browser rendering time or page load time. Child cache/DB
measurements may overlap and must not be added blindly to request duration.

The frontend can correlate an authorized trace with its own request, hydration and
render measurements. It owns the final page-load visualization. Cross-origin
Timing-Allow-Origin and propagation through a BFF require explicit product policy.

## Disclosure is intentional

Starting in 0.14.0, timing disclosure defaults to disabled,
including in Development. Use the [public authorization gate](/tasselli-dotnet/0.34.0/en/authorization)
to require both explicit environment enablement and current diagnostic permission.
The low-level API retains an explicit Development bypass or a product-owned
`DisclosurePolicy` for compatibility. Published 0.13.0 enabled Development by
default; that default is changed by this source increment. A caller header or
role alone must never grant diagnostics. Preserve `Cache-Control: no-store` at
the BFF/proxy and keep internal telemetry independent of response disclosure.

Starting in **0.16.0**, the public gate evaluates its registered policy quietly:
an ordinary denied disclosure emits no authorization-failure log and
does not deny the request. Real endpoint authorization still uses ASP.NET
policies and retains denial logging. Additional policy requirements and live
permission adapters remain enforced. The low-level middleware also
accepts `DisclosurePredicate`; when present, false never falls back to the
Development opt-in or the legacy policy.

The trace id header is always present; see
[correlate requests](/tasselli-dotnet/0.34.0/en/observability#correlate-requests).
The middleware omits timing and JSON headers when the response declares
caching/revalidation or carries validators/cache metadata. It preserves those
headers, including public CDN caching, rather than replacing them with no-store.
An existing no-store policy is preserved; a permitted diagnostic response with
no cache policy gets no-store. Place diagnostics outside response-cache writers
so its OnStarting callback sees their final policy. BFFs must preserve this
boundary rather than copying private timing into a public cached response.

EF command errors and hosting errors, including startup exceptions, are retained
starting in 0.16.0. Successful SQL and raw ASP.NET request start/end events
remain suppressed by default; Tasselli supplies sanitized completion events.
`ObservabilityOptions.IncludeFrameworkRequestLogs` explicitly enables raw events
when a host needs them; they can contain full URLs and duplicate completion logs.
Failed SQL retains EF's default parameter redaction. Raw SQL literals and
EnableSensitiveDataLogging can still expose data; this is not a SQL sanitizer.

## Verify your deployment

Check structured logs locally, then confirm resource identity and trace propagation
at the real collector. Tasselli's loopback acceptance suite does not prove a
customer's collector, network policy or retention settings.

Next: [observability API](/tasselli-dotnet/0.34.0/en/api.tasselli.observability) and
[HTTP diagnostics API](/tasselli-dotnet/0.34.0/en/api.tasselli.observability.aspnetcore).
