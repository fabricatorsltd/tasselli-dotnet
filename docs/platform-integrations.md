# Optional platform integrations

These are reusable adapters, not a business application installation or a production identity,
licensing, durable-job or fiscal implementation. No frontend is included.

Reviewed host composition helpers,
default metadata/template caches and the latest stable dependencies compatible
with the selected .NET/EF 10 baseline are supplied. See [dependency pins](dependency-baseline.md)
and [cache behavior](content/caching.md). Consumers select the release explicitly.

## Capability register

| Capability | Source state | Evidence / remaining boundary |
| --- | --- | --- |
| Public authorization and diagnostic capability gate | Supplied | [Authorization](content/authorization.md); products supply current identity/resource/grant adapters |
| Runtime secret protection and EF key-ring registration | Implemented | See [secret protection](secret-protection.md); products own records, key-ring migrations and old-format migration |
| Hostname relay opt-in, template-owned escaping, named timing, configurable docs and worker logging | Implemented | See [host compatibility](host-compatibility.md); no consumer migration or rollout is implied |
| `AddTasselliHandlers`, endpoint discovery, module ordering/model contributions | Implemented | Covers all handler shapes, explicit host overrides, invalid graphs and shared EF composition |
| Default bounded Scriban syntax and approved-assembly metadata caches | Implemented | Concurrent render isolation, expiry/capacity, source changes and discovery reuse tests |
| Central `net10.0`, SDK selection, transitive pinning, locked restore | Implemented | Shared verification gate; no consumer upgrade implied |
| EF-free FusionCache adapter and compatibility facade | Implemented | Cache behavior and independently restored cache-only package consumer |
| Serilog JSON, W3C correlation and configurable OpenTelemetry | Implemented | Host composition and log canary tests; real remote collector deployment remains product-owned |
| HTTP response-start and EF/cache child measurements | Implemented | HTTP/SQLite integration, parallel isolation and production disclosure-policy tests |
| Swashbuckle and Scalar | Implemented | Real document/UI responses; production routes absent without an explicit policy or anonymous publication |
| SignalR notification port/transport | Implemented | Real protocol clients and company-scoped groups; real product subscription policy remains required |
| Cronos next occurrence | Implemented | UTC, explicit timezone and DST checks; durable scheduling is not implemented |
| MailKit SMTP and Scriban rendering | Implemented | Loopback SMTP acceptance/rejection, strict inputs, HTML escaping, cancellation and output limits |
| FluentValidation and Scrutor | Implemented | Explicit approved assembly registration, handler decorators and Tasselli error mapping |
| Progressive typed MCP and HTTP transport | Implemented | Official SDK client, two-tool surface, revocation, strict JSON and bounded discovery tests |
| Separate developer documentation MCP | Implemented | Real stdio client and installed NuGet tool; only embedded docs are accessible |
| Authoring analyzer/formatter/layout kit | Implemented | Positive/negative package consumers and installed layout tool |
| Durable cron execution, mail retries, distributed backplanes | Product integration required | No lease, delivery or exactly-once guarantee is inferred from an adapter |
| App MCP contributions and real workload authorization | Planned in the consuming product | SDK composition, identity, licensing, approvals, quotas and audit gates still required |
| Publication and downstream adoption | Versioned release workflow | A version tag publishes verified packages; products upgrade their pinned references explicitly |

Run `dotnet run --project build/Tasselli.Build -p:RestoreLockedMode=true -- verify` from the repository root. The gate checks the new
and modified source, runs all existing and new tests, packs every package, and
restores consumers in a temporary directory without ProjectReferences. It installs
the developer MCP and source checker from those archives. No real recipient or
external telemetry collector is contacted by the acceptance suite.

Verified locally on macOS, 2026-11-15: the complete runner passed locked restore,
info-level analyzers, formatting/layout, a zero-warning Release build, **226
existing + 33 integration tests**, all **20 packages** and the independent
consumer/installed-tool checks. Windows and Linux use the same runner in the
CI matrix. Workflow results record remote platform verification and publication.

## Host composition

Application ports contain no FusionCache, MailKit, Scriban, Cronos, SignalR or MCP
SDK types. Select optional packages in the trusted host; a logging worker does not
need the HTTP, OpenAPI, realtime or EF adapters. The original Infrastructure cache
type and four methods remain a facade delegating to the EF-free implementation.

```csharp
using Tasselli.Caching.FusionCache;
using Tasselli.Mailing.MailKit;
using Tasselli.Observability;
using Tasselli.Observability.AspNetCore;
using Tasselli.OpenApi;
using Tasselli.Scheduling.Cronos;
using Tasselli.Templating.Scriban;

builder.AddTasselliObservability(options =>
{
    options.ServiceName = "product-api";
    options.ServiceVersion = "1.0.0";
    // Set OtlpEndpoint explicitly to enable remote exporters.
});
builder.Services.AddTasselliHttpDiagnostics();
builder.Services.AddTasselliCache();
builder.Services.AddTasselliScheduling();
builder.Services.AddTasselliTemplates();
builder.Services.AddTasselliMail(options =>
{
    options.Host = "smtp.example.test";
    // Bind username/password from the product's runtime secret provider.
});
builder.Services.AddTasselliOpenApi("Product API");

var app = builder.Build();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
app.UseTasselliRequestDiagnosticsWithPolicy();
app.MapTasselliOpenApi(); // Development only without a policy or AllowAnonymous.
```

Register authentication/authorization and their policies in the product before
mapping protected surfaces. Configure additional trusted Serilog sinks with the
optional `configureLogger` callback. Default output is compact JSON to console;
there is no process-global logger mutation or implicit collector endpoint.

## Cache, schedules, mail and validation

`CacheScope(tenant, company, app).Key(resource, revision)` produces unambiguous,
escaped scope segments. The host supplies trusted scope. Cache is never the
authority for authorization, licenses, quota consumption or ledger balances.
The default adapter uses FusionCache's local cache. Distributed storage/backplane,
serialization, invalidation and replica-convergence policy are explicit deployment
work. Do not distribute compiled Scriban template objects or per-render context.

`CronScheduleCalculator.Next(ScheduleDefinition, after)` accepts standard five-field
cron with an explicit system timezone ID and returns the next UTC instant,
exclusively after the input instant. It is a calculator, not a durable scheduler.
Products own persisted occurrences, leases, retries, timezone-data updates and
business recurrence: alternate months, month-end handling and invoice draft lead
time cannot be inferred from a timer. Recheck app/license/workload rights when a
job executes, rather than trusting the rights present when it was scheduled.

`IMailTransport.SubmitAsync` returns SMTP acceptance, not delivery. Required
STARTTLS is the default; implicit TLS is explicit. Unencrypted transport is allowed
only for numeric loopback test addresses. Certificate validation defaults to
`SmtpCertificateValidation.Strict`; a trusted SMTP profile may explicitly select
`SkipRevocationCheck` or `InsecureAcceptAny`. These settings apply to that SMTP
connection only and never downgrade required TLS. See [SMTP TLS policies](connected-mail.md#smtp-certificate-policy).
Use a stable MessageId and the product's durable outbox; transport failures
propagate. SMTP submission cannot join the product's database transaction and
MessageId is not an exactly-once/deduplication guarantee. Bodies and credentials
are not logged by the transport.

`ITemplateRenderer` accepts reviewed Scriban text and explicit JSON data only.
Unknown variables fail; filesystem includes and arbitrary CLR/service objects are
not exposed. HTML mode encodes string data; templates still contain trusted HTML.
Input/depth/loop/recursion/output bounds and cancellation apply per render. This is
not a hostile-code sandbox or hard CPU isolation. Product templates, recipients,
consent, localization and secret configuration stay outside Tasselli.

`TemplateRenderOptions` is separate from parsed-template cache
options. Defaults are 64 Ki characters of reviewed template source, 1 Mi
characters each for the JSON model and rendered output, and 10,000 loop
iterations. Trusted hosts can raise or lower any positive budget independently of
the [MIME/provider byte policy](connected-mail.md#rendering-and-message-size-policy).
Only syntax trees are cached: model data and rendered content remain private to
the operation. Pass the rendering configuration as the second callback to
`AddTasselliTemplates(configureCache, configureRendering)`.

`TemplateBatchComposer.ComposeAsync` accepts an explicit collection, a model
factory and one trusted template. It prepares numbered complete parts in input
order, initially capped at 500 items each, then splits model/output budget
failures further. A single oversized item or syntax/runtime error fails the
whole composition without a partial result. It bounds input to 50,000 items,
output to 100 parts and 16 Mi characters total. It never truncates a digest,
rewrites a subject, sends a message or retries a transport. Nested-loop or other
template errors still require fixing the template or trusted host budget.

The consumer chooses whether splitting is valid for that document, prepares all
HTML/text/subject parts, assigns durable operation/part identities and enqueues
through its outbox. Do not split arbitrary transactional documents or resend
already accepted parts after an ambiguous SMTP outcome. The helper provides
composition, not delivery scheduling, provider quotas or exactly-once mail.
It is never called automatically by a renderer or sender. Tasselli supplies
the sending tool; consumers own mailing lists, consents, unsubscribe content,
durable queues and pacing. No automatic splitting or queue/pacing engine is added.

## Shared module persistence

Status: supplied.
`Tasselli.Infrastructure.Persistence.IModuleDbContextFactory` returns a fresh
shared `DbContext` without exposing the host's concrete context type to modules.
The host registers its existing `IDbContextFactory<TContext>` and calls
`AddTasselliModuleDbContext<TContext>()` to add the scoped adapter. Repeating
the same registration is idempotent; selecting a different context or conflicting
factory registration fails instead of silently selecting one. A host with several
contexts registers each with a key, `AddTasselliModuleDbContext<TContext>("documents")`,
and a module asks for that key with `FromKeyedServices`. A missing host EF
factory fails DI resolution. Registration does not open or configure a database.

The caller disposes each context and owns its transaction/unit of work. Operations
that must share a transaction must share that context; separate factory calls do
not implicitly share one. The adapter does not supply tenant admission, row filters,
permissions, elevated credentials or a sandbox for untrusted module code.

For models that differ by approved module composition, implement
`IModuleModelContext.ModuleModels` and configure
`options.UseTasselliModuleModelCache()`. Supply one immutable `ModuleModelSet`
to both that property and `OnModelCreating` via `ModuleModels.ApplyTo(builder)`.
The set snapshots ordered `ModuleModelContribution(Id, Revision, Model)` entries.
It preserves dependency order rather than sorting or discovering modules itself.
Existing `IModuleModel`/`ApplyModuleModels` contracts remain unchanged.

```csharp
var models = new ModuleModelSet(
    [new("catalog", "2", new CatalogModel())],
    modelVariant: "shared-schema-v1");
services.AddSingleton(models);
services.AddDbContextFactory<ProductContext>(options =>
{
    options.UseNpgsql(connectionString);
    options.UseTasselliModuleModelCache();
});
services.AddTasselliModuleDbContext<ProductContext>();
```

The host owns `CatalogModel`, `ProductContext`, provider selection and authorized
runtime configuration in that example. No new provider dependency is introduced.

The EF key includes concrete context type, composition fingerprint and `designTime`.
The fingerprint includes ordered IDs, mapping revisions, implementation type and
an optional model variant. Increase a revision for a changed mapping/configuration;
include schema or other model-changing host settings in the variant. These values
are trusted host metadata, not request headers or user permissions. IDs/revisions
must be nonblank, control-free and at most 256 characters; the variant is
control-free and at most 1024 characters. Duplicate IDs are rejected.

Model implementations/configuration must be immutable for the snapshot lifetime.
Mutating a model contributor after calculating a key violates the host contract.
Keep the number of model variants finite and approved; do not create a new model
key for every user/request. Ordinary contexts without `IModuleModelContext` retain
type/design-time key semantics. No schema is migrated merely by using these APIs.

## Validation and handlers

`AddTasselliValidation(typeof(MyValidator).Assembly)` scans only selected
approved assemblies for `IValidator<T>`. Resolve `RequestValidation<T>` at an
application entry point and await its result. This is explicit validation, not an
automatically installed mediator pipeline. Domain constraints and transactional
invariants must still be enforced at their owning boundary.

To let a form show each error under its field, name the fields:

```csharp
services.AddTasselliValidation(
    options => options.NameFields = true, typeof(MyValidator).Assembly);
```

Each failure of a property is then a `FieldValidationError`, and its entry in
`error.errors` gains `field`: the property path in camel case, such as
`lines[0].postalCode`. A rule about the whole request has no field. The option is off by
default and applies to the whole application, also to validators of an assembly that
another call registered. Name each assembly in one call only: a second one adds its
validators again, and each failure then appears twice. The `description` is the text of the validator and can repeat what the person
typed: a page should have its own text for each code.

`AddTasselliHandlers(decorators, typeof(MyHandler).Assembly)` registers every
concrete `ICommandHandler<>`, `ICommandHandler<,>` and `IQueryHandler<,>` of the
selected assemblies, public or internal, as scoped services. The opt-in
`HandlerDecorators.Validation` runs `RequestValidation<T>` before the handler and
returns its `ValidationError` without calling it; register validators with
`AddTasselliValidation`. `HandlerDecorators.Logging` wraps validation and logs
start/completion at Information, NotFound at Debug, Failure/Problem at Error and
other errors at Warning, with error code and type only; a thrown exception is
logged by type at Error and rethrown, without its message or exception object.
Cancellation is logged at Debug and rethrown. An unkeyed closed handler interface
that is already registered is skipped, so per-module calls and explicit host
overrides never wrap a handler twice, and the first registration fixes its
decorators. Ambiguous implementations fail before DI is modified; register an
explicit host override to resolve them. Keyed registrations do not suppress the
default handler. Open generic handlers are not scanned. Discovery uses weak
assembly-keyed immutable metadata; see [default caches](content/caching.md).

## Observability and the future load-time widget

`UseTasselliRequestDiagnosticsWithPolicy` records backend time up to response start.
Default response disclosure is off, including in
Development. Prefer the [public authorization gate](content/authorization.md):
`UseTasselliRequestDiagnostics` requires both explicit environment enablement
and current permission. The low-level API retains explicit
`ExposeInDevelopment = true` or a product-owned `DisclosurePolicy` for
compatibility.
Trace correlation follows the same disclosure rule.
There is no blanket `Timing-Allow-Origin` header. Cross-origin/BFF exposure is a
product decision, including authorized propagation of the original trace.

Register `RequestTimingDbInterceptor` explicitly on each consuming EF context.
It measures command execution duration/count without collecting SQL or parameters.
Instrument cache operations explicitly with
`RequestMeasurements.Current?.Measure(TimingComponent.Cache)`; absent components
are omitted, rather than represented as measured zero. Async flow scopes are
isolated; parallel child measurements are aggregated atomically.

DB/cache durations are children of backend wall time and can overlap. Never add
them to backend duration to invent a total. Response-start timing does not measure
complete streaming/body delivery. The future frontend measures its navigation,
fetch/BFF and rendering separately; W3C trace correlation connects observations
without assuming synchronized clocks.

Default request logs contain normalized method, route template, status or error
class, rather than raw path/query or exception payloads. The default Serilog filter
excludes framework Hosting.Diagnostics and EF Database.Command events because
those can contain raw URLs/SQL; durations and failures remain available through
the safe instrumentation. This is not automatic redaction of arbitrary product,
third-party logger or custom trace attributes: consumers must review their data.
Default HTTP spans remove full URLs and query tags; server paths use route
templates and client paths are omitted. Real loopback client/server span tests
check those defaults. Review custom exported attributes before enabling a
collector. Do not add bodies, identity values, credentials or unbounded business
identifiers as trace attributes or metric labels.

## Realtime and OpenAPI

`AddTasselliRealtime<THub>` configures bounded SignalR messages and disables
detailed errors. `MapTasselliRealtime<THub>(route, policy)` requires a named
policy. The product authorizes subscriptions and derives `NotificationAudience`
from trusted tenant/company/app/channel context. `IRealtimePublisher` sends a
small change notice to its hashed scoped group; it is not a business event store.
Publish through the product outbox after commit, and let clients refresh currently
authorized state after reconnect. A group hash is routing, not authorization.
Scale-out and revocation of established subscriptions need product acceptance.

The mapping sets `CloseOnAuthenticationExpiration`, so a connection
closes once its authentication ticket's `ExpiresUtc` passes. Schemes that leave
it unset, such as a custom `IInteractiveSessionStore` that does not set
`SessionState.TokenExpiresAt`, do not close on expiry. With Tasselli
sessions every connection reconnects at least once per access lifetime (default
5 minutes). Each reconnect has a new connection id, so rejoin groups in
`OnConnectedAsync`; pushes sent during the gap are lost, so clients refresh state
after reconnecting. Use SignalR automatic reconnect and refresh credentials
inside `accessTokenFactory`, which is awaited before negotiate. A
registry also closes a revoked session's connections as soon as the revocation
commits (see
[Immediate close on revocation](content/strong-authentication.md#immediate-close-on-revocation)).
See [strong authentication](content/strong-authentication.md) for Tasselli sessions.

OpenAPI composes Swashbuckle with Scalar at `/openapi/v1.json` and `/scalar/v1`.
In production the mappings require an explicit named authorization policy;
without one, the routes are absent. Actual business schemas and authentication
schemes remain product-owned.

## Progressive application MCP

The common MCP adapter uses the official C# SDK and advertises exactly two tools:

- `search_tools(query?, owner?, offset?, limit?, catalogRevision?)` returns bounded,
  authorized descriptors and typed JSON schemas. Query filtering is optional.
- `call_tool(toolId, version, contractHash, arguments, operationKey?)` dispatches
  one discovered operation after rebinding the caller and checking policy again.

The host must register both `IMcpCallerBinder` and `IMcpToolAuthorization`; no
runtime allow-all policy is supplied. Bind current tenant/company/workload identity
server-side. App arguments, a prior search and an operation key never grant rights.
Unknown and denied operations share one unavailable error; malformed input and
internal failures return stable error codes without raw exception messages.

`TypedMcpTool<TInput,TOutput>` builds versioned contracts with strict JSON names,
missing/null/unknown/duplicate member checks and bounded input/output. Catalog
registration snapshots metadata and rejects duplicate IDs. IDs are owner-qualified,
for example `tasselli.accounting.journal.read`. Contract hashes detect drift,
not publisher authenticity. Authorization controls every contribution and is
rechecked at call time, including after license/app/membership changes.

The runtime gateway advertises conservative write/destructive hints because its
single dispatch tool can execute writes. Readonly gateways are a separate mode
that rejects write descriptors. Descriptors provide the actual per-capability
classification, required scopes and schemas.

```csharp
// Register product implementations, not values supplied by tool arguments.
services.AddScoped<IMcpCallerBinder, ProductCallerBinder>();
services.AddScoped<IMcpToolAuthorization, ProductToolPolicy>();
services.AddTasselliMcpHttp(approvedCatalog);
// After the product's authentication and authorization middleware:
app.MapTasselliMcp("/mcp", "McpAccess");
```

HTTP uses stateless Streamable HTTP and a named transport policy; descriptor policy
is a second gate. Writes require an operation key forwarded to the owning
transaction/idempotency coordinator. This adapter does not create a second ledger
transaction, deduplicate SMTP delivery or guarantee exactly-once effects. Products
own audit, approval, quotas, denial freshness and idempotency recovery. A consuming app SDK
could compose approved `IMcpToolContribution` providers from installed apps and
apply its Core/activation/company/agent rules. That integration is still planned.

This is typed discovery/dispatch, not arbitrary JavaScript/C# execution. Cloudflare's
[search-and-execute portal mode](https://developers.cloudflare.com/cloudflare-one/access-controls/ai-controls/mcp-portals/)
provides the same useful bounded-discovery principle. Its separate
[Code Mode](https://blog.cloudflare.com/code-mode-mcp/) executes scripts in a
sandbox; that extra execution facility is not included here, nor is an identical
token-saving percentage claimed.

## Separate developer MCP

`Tasselli.DeveloperMcp` is a readonly stdio .NET tool with embedded versioned
Tasselli documentation, contracts and examples. It exposes the same two-tool
protocol, with readonly annotations and a catalog that rejects writes. Its actual
capabilities are documentation search and bounded reads by discovered document ID.
It has no customer database, runtime administration, arbitrary path reader or
business operations. Application MCP is a separate endpoint/client registration,
using product identities and its own policy; do not mix these two authorities.

Install the released developer tool from the configured package feed:

```bash
dotnet tool install Tasselli.DeveloperMcp --version 0.6.0
tasselli-mcp
```

Configure the package feed and local tool manifest for the consuming environment.
The verification gate tests installation from locally packed archives without
publication. During source development use:

```bash
dotnet run --project samples/Tasselli.DeveloperMcp -c Release
```

Stdout is reserved for MCP; diagnostic logs go to stderr. Like any local process,
the tool inherits its host environment; the absence of a credentials/filesystem
capability is not an OS sandbox claim.

The stdio acceptance tests cover both current discovery and the `2025-11-25`
initialization handshake. Their discovery probe spans cold process startup, with
a separate bounded overall timeout, so a slow runner does not trigger premature
fallback to the legacy handshake.

## Authoring contract

`Tasselli.Authoring` is development-only: analyzer DLLs, a versioned global
configuration and formatter templates, with no runtime library. Reference it with
`PrivateAssets="all"`. Copy and merge its editor/formatter templates into a consumer;
do not import another repository's live files or discard generated-code exceptions.
CSharpier 1.4.0 supplies wrapping/blank lines with an 80-column target. Long atomic
strings/identifiers may need a deliberate source edit; the target is not a claim
that a formatter can split every token.

The selected StyleCop profile enforces accessibility ordering, explicit modifiers
and private fields, plus valid settings loading. Other StyleCop rules are deliberately
unselected; .NET diagnostics remain untouched. Standard SA1201 is not enabled:
its constructor-before-property convention conflicts with this product's requested
layout. `Tasselli.Authoring.Tool` supplies the Roslyn check `TAS0001` instead:
state/properties, constructors, public behavior, private helpers, then nested types.
It skips build/generated sources and migrations. The same profile and tool check
new Tasselli adapters themselves; existing source is not reformatted wholesale.

```bash
dotnet tool install Tasselli.Authoring.Tool --version 0.6.0
tasselli-source-check src tests
dotnet csharpier check src tests
```

Both packages and the formatter manifest belong in a future app SDK's
conformance workflow. Static checks do not sandbox native third-party code or
certify marketplace security.
