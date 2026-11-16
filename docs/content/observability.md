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

Starting in 0.14.0, timing and trace disclosure defaults to disabled,
including in Development. Use the [public authorization gate](doc:authorization)
to require both explicit environment enablement and current diagnostic permission.
The low-level API retains an explicit Development bypass or a product-owned
`DisclosurePolicy` for compatibility. Published 0.13.0 enabled Development by
default; that default is changed by this source increment. A caller header or
role alone must never grant diagnostics. Preserve `Cache-Control: no-store` at
the BFF/proxy and keep internal telemetry independent of response disclosure.

## Verify your deployment

Check structured logs locally, then confirm resource identity and trace propagation
at the real collector. Foundation's loopback acceptance suite does not prove a
customer's collector, network policy or retention settings.

Next: [observability API](doc:api.fabricators.observability) and
[HTTP diagnostics API](doc:api.fabricators.observability.aspnetcore).
