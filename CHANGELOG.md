# Changelog

## 0.6.0 (2026-11-15)

- Add optional cache, observability, HTTP/EF timing, OpenAPI, realtime, cron,
  SMTP, templating and validation adapters with provider-neutral application ports.
- Preserve the Infrastructure cache facade and move its implementation into an
  EF-free adapter. Keep existing Kernel/Application dependency boundaries.
- Add progressive typed MCP discovery/calling, mandatory host authority contracts
  and authenticated stateless HTTP. Package a separate readonly developer-docs MCP.
- Add a selected StyleCop authoring profile, formatter templates and a reusable
  Roslyn layout-check tool for first-party and third-party app developers.
- Centralize the target framework, enable transitive version pinning, lock restores
  and verify actual NuGet consumers/tools in the shared CI/release gate.
- Pin the SMTP dependency's PKCS transitive package to patched 10.0.14.


## 0.5.0 (2026-11-05)

- Add `FieldValidationError`, `RetryAfterError`, `LimitExceededError` and `ImpersonationRefusedError` as kernel
  error subtypes, declared on `Error` so they serialize without `ErrorPolymorphism.Register`.
- Answer `RetryAfterError` with 429 and a `Retry-After` header from `ToApiResult`.
- Add `Slug` and `ItalianTaxIds` validators in `Fabricators.Kernel.Validation`: kebab-case slugs, codice fiscale
  shape and check character, partita IVA check digit. Length is checked before a non-backtracking generated regex.

## 0.4.0 (2026-11-05)

- Require .NET 10; update the SDK, Microsoft libraries, FusionCache and test tooling to stable releases.
- Add an enforcing antiforgery gate for JSON writes, anonymous endpoint opt-in and reviewed opt-out.
  Cover inline/fallback authorization policies and identity-bound token re-minting in integration tests.
- Add authenticated BFF visitor-IP resolution with configurable protocol headers, startup validation,
  proof-header removal and no implicit trust in Cloudflare or X-Forwarded-For headers.
- Make API-key rate limiting use the same resolved address and IPv6 /64 partitioning.
  The legacy boolean overload remains source-compatible but no longer trusts raw Cloudflare headers.
- Cap `Email` input at 320 characters and match it with a non-backtracking generated regex,
  so pathological input can no longer stall validation.
- Document consumer middleware order, BFF obligations and incremental adoption.

This is a breaking consumer upgrade from 0.3.x. Consumers must target .NET 10, recompile,
configure the BFF trust boundary and explicitly wire the new middleware. Package publication
and consumer deployment are separate steps.
