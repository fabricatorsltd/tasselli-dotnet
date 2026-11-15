# Explain backend request time

Goal: correlate structured logs and traces, and expose the server's contribution
to a future page-performance panel without disclosing SQL or sensitive input.

## Configure the host

AddFabricatorsObservability configures compact Serilog JSON, trace correlation and
OpenTelemetry resources. Supply ServiceName and ServiceVersion. OTLP exporters
are enabled only when OtlpEndpoint is explicitly configured. A logging worker can
use this package without ASP.NET or EF adapters.

AddFabricatorsHttpDiagnostics and UseFabricatorsRequestDiagnostics add request
measurements. The optional EF interceptor measures command duration without
collecting SQL text or parameters. Add domain spans for meaningful product work;
do not put document bodies, credentials or customer identifiers into span names.

## Response timing contract

Server-Timing describes backend work up to **response start**. It is not total
response streaming time, browser rendering time or page load time. Child cache/DB
measurements may overlap and must not be added blindly to request duration.

The frontend can correlate an authorized trace with its own request, hydration and
render measurements. It owns the final page-load visualization. Cross-origin
Timing-Allow-Origin and propagation through a BFF require explicit product policy.

## Disclosure is intentional

Timing and trace identifiers are emitted in Development or after DisclosurePolicy
approves the request. Production endpoints must not expose internal diagnostics
just because the caller sets a header. Keep policy checks on the server.

## Verify your deployment

Check structured logs locally, then confirm resource identity and trace propagation
at the real collector. Foundation's loopback acceptance suite does not prove a
customer's collector, network policy or retention settings.

Next: [observability API](doc:api.fabricators.observability) and
[HTTP diagnostics API](doc:api.fabricators.observability.aspnetcore).
