# Expose capabilities through MCP

Keep developer documentation and application operations on separate servers. They
have different identities, trust boundaries and data-access policies.

## Developer documentation server

Tasselli.DeveloperMcp is a readonly stdio .NET tool. It exposes a reviewed,
embedded documentation catalog. It cannot inspect arbitrary local files, resolve
runtime secrets or act on customer data. The existing embedded catalog has not
yet been replaced by the new full documentation bundle.

## Application server

Tasselli.Mcp uses the official MCP SDK. Typed contributions declare their
capability descriptors and execution contracts. Progressive discovery and dispatch
keep a small external tool surface: discover the relevant capabilities, then call
one with explicit typed arguments. Bound discovery results; do not dump every app
schema into the client's context on startup.

The product must supply caller binding and tool authorization. Recheck rights at
dispatch time, including app activation, licenses, tenant/company scope, quotas,
required assurance and approvals. Discovery is not an authorization grant.

### Scopes of a tool

`RequiredScopes` is part of the contract that a client reads. Tasselli checks it only
when your `IMcpCallerBinder` says which scopes the caller holds. Each scope of a
credential or of an API key is a claim of its own, and the two use different claim types:

```csharp
public Task<McpCaller> BindAsync(ClaimsPrincipal principal, CancellationToken ct) =>
    Task.FromResult(new McpCaller(principal, ScopeKeyOf(principal))
    {
        GrantedScopes = ScopesOf(principal),
    });

private static ImmutableArray<string>? ScopesOf(ClaimsPrincipal principal)
{
    bool Has(string type) => principal.HasClaim(claim => claim.Type == type);
    ImmutableArray<string> Values(string type) =>
        [.. principal.FindAll(type).Select(claim => claim.Value)];

    // AddTasselliCredentialBearer: personal and service credentials.
    if (Has(CredentialHttpDefaults.IdClaim))
    {
        return Values(CredentialHttpDefaults.ScopeClaim);
    }
    // The API keys of consumers.
    if (Has(TasselliClaimTypes.KeyId))
    {
        return Values(TasselliClaimTypes.Scope);
    }
    // A session has no scopes. Any other caller is granted none.
    return Has(InteractiveSessionDefaults.SessionIdClaim) ? null : [];
}
```

A tool whose `RequiredScopes` are not all in `GrantedScopes` is then left out of the
search and answers `Mcp.ToolUnavailable` to a call; `IMcpToolAuthorization` still
decides on the others. Null `GrantedScopes` means that nobody checked the scopes and
the check is yours, so return null only for a kind of caller that has no scopes, a
session here. Give every other caller a list: an empty one means no scope at all, and
only the tools without `RequiredScopes` are left. Add a case for each other scheme that
your endpoint accepts.

### Cost of a search

A search asks `IMcpToolAuthorization` once for each tool that matches, whatever the
page size, because the revision covers all the tools that the caller may see. Register
the port with `AddScoped`, read the rights of the caller once and answer from memory.
Do not keep them for the next request, which must see a revoked right. Limit the rate
of the endpoint too, as below.

## Transport

Tasselli.Mcp.AspNetCore maps authenticated stateless Streamable HTTP. Configure
the host's authentication and policy before mapping it. A connector is not a
trusted native app simply because it can obtain an OAuth token.

The MCP specification asks a server to check the `Origin` header, which a browser
sends and other clients do not. Tasselli does not know your origins, so refuse the
others before the endpoint, above all when the policy accepts a cookie:

```csharp
string[] origins = ["https://assistant.example.com"];
app.Use((http, next) =>
{
    string? origin = http.Request.Headers.Origin;
    if (
        http.Request.Path.StartsWithSegments("/mcp")
        && origin is not null
        && !origins.Contains(origin)
    )
    {
        http.Response.StatusCode = StatusCodes.Status403Forbidden;
        return Task.CompletedTask;
    }
    return next(http);
});
app.UseRateLimiter(); // after UseRouting, or the policy does not apply
app.MapTasselliMcp("/mcp", "mcp").RequireRateLimiting("mcp");
```

## Telemetry

Tasselli subscribes to the `Tasselli.Mcp` meter
and source and to the MCP SDK's `Experimental.ModelContextProtocol` source and
meter in every host that calls `AddTasselliObservability` (see
[observability](/tasselli-dotnet/0.40.0/en/observability#know-what-tasselli-records)). Nothing here
records a caller-supplied string: tool names are catalog ids or `unknown`, and
every other tag is a closed set. The SDK's spans and metrics are filtered to
the same rule, as described under "The SDK's own telemetry".

### Spans

| Span | Tags |
| --- | --- |
| `execute_tool {tool}`, a child of the SDK's `tools/call call_tool` span | `gen_ai.operation.name` = `execute_tool`; `gen_ai.tool.name`; `tasselli.mcp.caller.kind`; `error.type` on failure |
| `tasselli.mcp.catalog.search` | `tasselli.mcp.caller.kind`, `tasselli.mcp.search.result_count`; `error.type` on failure |
| `tasselli.mcp.transport` | `tasselli.mcp.transport.outcome`, `tasselli.mcp.caller.kind`; `error.type` on failure |

`tasselli.mcp.caller.kind` is `anonymous`, `session`, `credential` or `other`;
the kind comes from the principal only, never from its tenant, client, account or scope.
`tasselli.mcp.transport.outcome` is `allowed`, `unauthenticated`, `forbidden`,
`body_too_large`, `failed` or `cancelled`. `cancelled` means the client went
away during the request; it is not an error and logs nothing. `error.type` is a
refusal code (`Mcp.InvalidArguments`, `Mcp.ToolUnavailable`,
`Mcp.ContractChanged`, `Mcp.OperationKeyRequired`, `Mcp.ResultTooLarge`, and
for searches `Mcp.InvalidSearch` and `Mcp.CatalogChanged`), a transport outcome
for a refused request, or the name of the exception type without its namespace,
such as `InvalidOperationException`. Every refusal now leaves an Error span, a
metric and a Warning log.

The span is `execute_tool {tool}` and the tag is `gen_ai.tool.name`, following
the OpenTelemetry conventions for generative AI tools. The tag is set before
authorization, so a refused call carries its catalog id or `unknown`.

The warnings are `MCP tool {ToolId} refused with {Reason}`,
`MCP tool {ToolId} failed with {ErrorType}`,
`MCP catalog search refused with {Reason}` and
`MCP catalog search failed with {ErrorType}` and, for a refused transport
request, `MCP transport request refused with {Reason}`, where the reason is the
transport outcome. A cancelled call logs nothing.

### Metrics

| Instrument | Unit | Tags |
| --- | --- | --- |
| `tasselli.mcp.tool.calls` | `{call}` | `gen_ai.tool.name`, `tasselli.mcp.caller.kind`, `tasselli.mcp.call.outcome` (`success`, `refused`, `failed`, `cancelled`), `error.type` |
| `tasselli.mcp.tool.call.duration` | `s` | the same |
| `tasselli.mcp.tool.result.size` | `By` | `gen_ai.tool.name`, `tasselli.mcp.caller.kind` |
| `tasselli.mcp.refusals` | `{refusal}` | `tasselli.mcp.operation` (`call`, `search`, `transport`), `tasselli.mcp.refusal.reason`, `tasselli.mcp.caller.kind`, and the tool for calls |
| `tasselli.mcp.catalog.searches` | `{search}` | `tasselli.mcp.caller.kind`, `tasselli.mcp.call.outcome`, `error.type` |
| `tasselli.mcp.transport.requests` | `{request}` | `tasselli.mcp.caller.kind`, `tasselli.mcp.transport.outcome` |

The call duration histogram has buckets from 10 ms to 300 s. The result size
histogram has buckets from 256 B up to 262144 B, the result limit; a result
refused as too large lands above the last bucket.

**Cardinality.** The tool tag takes one value per catalog tool, at most 10000
plus `unknown`. For a large catalog, drop it with a view on the same
OpenTelemetry providers; do not add a second setup:

```csharp
builder.Services
    .AddOpenTelemetry()
    .WithMetrics(metrics =>
        metrics.AddView(
            instrument =>
                instrument.Meter.Name == "Tasselli.Mcp"
                && instrument.Name is "tasselli.mcp.tool.calls"
                    or "tasselli.mcp.tool.call.duration"
                    or "tasselli.mcp.tool.result.size"
                ? new MetricStreamConfiguration
                {
                    TagKeys =
                    [
                        "tasselli.mcp.caller.kind",
                        "tasselli.mcp.call.outcome",
                        "error.type",
                    ],
                }
                : null));
```

Spans keep the tool name.

### The SDK's own telemetry

The SDK adds `mcp.server.operation.duration` and `mcp.server.session.duration`
and its own spans. As shipped, the SDK puts what the caller sent into them: the
span name is `{method} {tool or prompt name}`, and the tool name, prompt name,
resource URI, request id and the error message or tool output reach tags and
the status description. `AddTasselliObservability` filters both before any
exporter runs:

- Spans keep only `mcp.method.name`, `gen_ai.tool.name`,
  `gen_ai.operation.name`, `mcp.protocol.version`, `network.transport`,
  `network.protocol.name`, `error.type` and `rpc.response.status_code`. A
  method or protocol version the SDK does not define becomes `_OTHER`; a tool
  other than `search_tools` or `call_tool` becomes `unknown`. The span name is rebuilt
  from them, such as `tools/call call_tool`. An Error span keeps its status
  without a description. `mcp.session.id`, `jsonrpc.request.id`,
  `gen_ai.prompt.name` and `mcp.resource.uri` are removed.
- Metrics keep only `gen_ai.operation.name`, `network.transport`,
  `network.protocol.name`, `error.type` and `rpc.response.status_code`. A view
  cannot map values, so `mcp.method.name`, `gen_ai.tool.name` and
  `mcp.protocol.version` are dropped from the metrics: the SDK records an
  unknown method with the caller's text. Tool calls still stand apart with
  `gen_ai.operation.name` = `execute_tool`.
- Logs whose category starts with `ModelContextProtocol` keep only their
  category, level, event id and trace ids in the OTLP export. The SDK writes
  the client name and version, the method, the request id and exception
  messages that quote the tool name at every level, so the body, the
  formatted message, the attributes and the exception are removed. The
  console and the other Serilog sinks still get the whole event.

The filters run only in the providers that `AddTasselliObservability`
configures; a second OpenTelemetry setup does not get them. The log filter
covers only log exporters added after `AddTasselliObservability` on the same
provider, and an exporter added before it gets the whole record; with the OTLP
log export off Tasselli adds no filter, as it exports no logs.

### Caller trace context

The SDK continues the trace named in `params._meta.traceparent` and
`tracestate`. That would let any caller join our traces, choose the sampling
decision and put its `tracestate` text on every span below. `MapTasselliMcp`
removes `traceparent`, `tracestate`, `baggage`, `Correlation-Context` and
`Request-Id` from `params._meta` before the SDK reads the body, so the SDK span
nests under `tasselli.mcp.transport` and follows the HTTP request's trace and
[trust policy](/tasselli-dotnet/0.40.0/en/observability#trust-incoming-trace-context). That policy
applies only when the host registers request correlation, through
`AddTasselliRequestCorrelation` or `AddTasselliHttpDiagnostics`; without it the
ASP.NET Core default propagator accepts the caller's `traceparent` and
`baggage` headers. Other `_meta` fields are kept. To let callers continue their
trace, for example an agent you run yourself:

```csharp
app.MapTasselliMcp("/mcp", "mcp", trustCallerTraceContext: true);
```

### Authentication denials

`AddTasselliMcpHttp` wraps the registered `IPolicyEvaluator`. When the
decision for an MCP endpoint is challenged or forbidden, it records a
`tasselli.mcp.transport` span with outcome `unauthenticated` or `forbidden`,
the caller kind and `error.type`, plus one `tasselli.mcp.transport.requests`
and one `tasselli.mcp.refusals` count. The answer is unchanged. Host
authorization result handlers can run in any order, and
`AddTasselliAuthorizationResults` can come before or after; denials are still
recorded.

Two limits:

- A host `IPolicyEvaluator` registered **after** `AddTasselliMcpHttp` replaces
  the decorator. Its answer is kept and the telemetry is lost. Register yours
  first. At start the host logs a Warning when this happens.
- A rejection written by custom middleware before `UseAuthorization` is not
  covered.

## Contribution contract

Our own apps and third-party apps follow the same contribution rules. Keep tool
IDs stable and namespaced by publisher/app, validate bounded input, return safe
errors, and audit consequential work at the owning transaction boundary.

Next: [MCP ports](/tasselli-dotnet/0.40.0/en/api.tasselli.mcp.contracts),
[dispatcher API](/tasselli-dotnet/0.40.0/en/api.tasselli.mcp) and
[strong-authentication requirements](/tasselli-dotnet/0.40.0/en/strong-authentication).
