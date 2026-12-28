# Browser request security integration

Tasselli provides backend primitives, not an application host. Each product owns its
routes, authorization policies, cookie names, Data Protection key persistence, BFF and deployment.

## Middleware order

Register the product's authentication and authorization as usual, then add token services:

```csharp
builder.Services.AddAntiforgeryEnforcement(options =>
{
    options.Cookie.Name = "Studio-XSRF";
});
```

The defaults use an HttpOnly, Secure, SameSite=Lax cookie and the `X-XSRF-TOKEN` request header.
Only an explicit local-development override should relax the Secure policy. Persist a
product-specific Data Protection key ring so restarts do not invalidate all sessions/tokens;
do not share encryption purposes or key ownership across independent products accidentally.

```csharp
ClientIpExtensions.EnsureHostForwardedHeadersOff(builder.Configuration);
app.UseForwardedHeaders(ClientIpExtensions.CreateForwardedHeadersOptions(options =>
{
    // Example only: replace with the actual connector's trusted address/network.
    options.KnownProxies.Add(IPAddress.Parse("10.0.0.10"));
    options.AllowedHosts.Add("studio.example.com");
}));
app.UseBffClientIp(builder.Configuration);
app.UseRouting();
// Request logging and rate limiting follow IP resolution.
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();
app.UseAntiforgery();
app.UseAntiforgeryEnforcement();
// Step-up challenges, side effects and endpoint execution follow the enforcing gate.
```

Place authentication before rate limiting instead if a product uses authenticated-user
partitions; IP resolution must still precede both. Register the rate-limit policies in DI.
A route only declares its policy: without `UseRateLimiter`, or with it before `UseRouting`,
there is no limit. The Tasselli routes then log a warning, once per policy, in the category
`Tasselli.RateLimiting`; a route of your own does not.
The examples require the usual ASP.NET Core namespaces, `System.Net` and
`Tasselli.Kernel.AspNetCore`.

Forwarded proto is required when the trusted BFF reports HTTPS over a plain-HTTP connector hop.
The helper never enables X-Forwarded-For and rejects a configuration that trusts every proxy.
Configure actual connector addresses or networks, not merely a `BehindCloudflare` flag.
A forgotten connector is not reported at the start: ASP.NET Core trusts loopback by default,
which is right for a proxy on the same machine, so the list is never empty by itself. The
headers of an unlisted proxy are ignored. The application then sees `http` and the internal
host: secure cookies, origin checks and absolute links fail. To confirm it, set the log level
of `Microsoft.AspNetCore.HttpOverrides` to `Debug` and look for `Unknown proxy`, which names
the address to add. When no proxy runs on the machine itself, clear `KnownProxies` and
`KnownIPNetworks` before you add yours: a list left empty then throws at the start.
Host-level `ASPNETCORE_FORWARDEDHEADERS_ENABLED=true` is rejected because it can rewrite the
socket IP before this pipeline. Do not add another middleware that processes X-Forwarded-For.

## Antiforgery contract

The enforcing gate validates unsafe requests to authorized endpoints, including inline and
fallback authorization policies. GET, HEAD, OPTIONS and TRACE must have no side effects and
are not token-validated. Explicit antiforgery metadata wins; the last convention takes precedence.

```csharp
app.MapPost("/login", Login).AllowAnonymous().RequireAntiforgery();
app.MapPost("/rooms/{id}/stage", Stage).RequireAuthorization();
app.MapPost("/machine/events", ReceiveEvent)
    .RequireAuthorization("MachineEvents")
    .DisableAntiforgery();
```

Anonymous access does not mean an unsafe cookie-authenticated action is CSRF-safe: creation,
capability exchange and other browser flows must explicitly select their protection. Review
every opt-out. Machine credentials, provider signatures, capability validation and origin
checks remain the product's responsibility.

An invalid or missing token pair returns HTTP 400 with a no-store Result envelope whose error
code is `Antiforgery.Invalid`. The endpoint and later side-effect middleware are not invoked.
An unauthorized request retains its 401/403 because authorization runs first. There is no
report-only bypass. Validation exceptions, paths and token-bearing headers are not logged.

The token endpoint is product-owned. After authentication resolves the current identity, it
calls `IAntiforgery.GetAndStoreTokens(context)` and returns the request token; ASP.NET sets the
cookie token. Forward both through the BFF without caching. Do not provide an endpoint that
claims success without actually validating the token pair.

### SvelteKit BFF obligations

The .NET package cannot invalidate a BFF's stored token or change its proxy behavior:

1. Relay the backend's antiforgery cookie and forward the matching request token as
   `X-XSRF-TOKEN` on protected writes.
2. Invalidate the stored request token when the authenticated identity changes. Re-mint it
   against the new access cookie, including an access cookie just refreshed by the BFF.
   Same-user access-token rotation does not require changing the pair.
3. On logout, clear both tokens. Concurrent token fetches for the same identity may retain
   the cookie token; avoid needlessly rotating that cookie during login.
4. On HTTP 400 with exactly `Antiforgery.Invalid`, re-mint and retry at most once. Do not
   retry on a generic 400 or keep retrying failed writes. Re-mint failure must not bypass validation.

Verify these obligations in a consuming
product; the Tasselli integration tests prove the backend identity-binding behavior only.

## Authenticated visitor IP

By default, consumers see the actual socket peer. The API does not independently trust
`CF-Connecting-IP`, `X-Forwarded-For` or the mere presence of a BFF IP header.

Configure the backend's `Network` section through runtime configuration:

```json
{
  "Network": {
    "TrustBffClientIpHeader": true,
    "ClientIpHeaderName": "X-Bff-Client-IP",
    "SecretHeaderName": "X-Bff-Secret"
  }
}
```

Supply `Network:BffClientIpSecret` separately from the secrets vault through the host's
environment-variable prefix. Use a randomly generated secret of at least 32 characters.
It must match the BFF runtime secret. Never place the secret in source, examples or telemetry.
Enabled forwarding without a sufficient secret fails during pipeline construction.

On **every** backend request, the BFF must remove client-supplied IP/proof headers and overwrite
them from trusted edge metadata and its runtime secret. Forward the proof only to the intended
backend, not third-party URLs. `CF-Connecting-IP` is trustworthy here only because the browser
request reached that Worker through Cloudflare's edge; a public non-Cloudflare ingress needs
its own trust verification.

The backend accepts one parseable, unscoped IP with one matching proof. Invalid, missing or
repeated values preserve the socket peer. Proof is compared through fixed-length hashes in
constant time and removed from request headers before downstream logging, even when forwarding
is disabled. Keep the backend ingress private/restricted; the proof is an additional boundary,
not a reason to expose administrative endpoints.

Use `context.GetClientIp()` for audit/login-abuse records. Use
`context.GetClientIpPartition()` for per-IP limits: IPv4-mapped IPv6 normalizes to IPv4 and native
IPv6 partitions by /64. API consumers use `ApiKeyRateLimitPartition.ResolveClientKey(context)`,
which prefers authenticated consumer identity and otherwise uses the same resolved IP partition.
Choose product-owned login failure counters and ban policy; Tasselli does not implement bans.

The retained boolean `ResolveClientKey(context, behindCloudflare)` overload ignores the flag.
It does not select rate-limit keys from forwarding headers on its own. Adopt
the forwarding middleware instead of expecting raw Cloudflare headers to select rate-limit keys.

## Verification boundary

Tasselli tests exercise actual ASP.NET token issuance/validation, routing, authorization and
rate limiting through TestServer, plus malformed forwarding inputs and configuration failures.
They do not prove a deployed Cloudflare Worker overwrites headers correctly, a production
firewall restricts ingress, or a consumer installed the package and middleware. Those checks
belong to each independently deployed application.
