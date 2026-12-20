# Protect browser and machine requests

Goal: enforce browser-write protection and distinguish human sessions from machine
credentials. A package reference alone does not secure an endpoint.

## Browser writes

Configure authentication and authorization in the product. Install an enforcing
antiforgery gate after authorization. Calling UseAntiforgery alone does not enforce
token validation on every JSON write. Anonymous cookie-based writes must opt in
with RequireAntiforgery; reviewed machine/webhook routes may opt out with
DisableAntiforgery while retaining their own authentication.

Expected failure: missing or invalid antiforgery proof rejects the write before
the handler changes data. A valid login cookie alone is insufficient.

## Trusted client address

Use GetClientIp or GetClientIpPartition for audit and rate-limit partitioning.
Never interpret raw Cloudflare or forwarded headers as authority. Authenticated
BFF forwarding is explicitly enabled and requires proof over an overwritten IP
header. Tasselli strips forwarding proof before downstream middleware.

## API keys

IApiKeyManager returns random key material once. Persistence stores hashes. The
host registers its EF context, both API-consumer/key configurations, the named
authentication scheme and scope authorization. Issuance and revocation are
administrative operations. A scope does not establish tenant membership.

The lifecycle hydrates the key snapshot before startup completes. Later failures
may use the last good snapshot only within MaximumStaleAge, then resolution fails
closed. Cross-replica revocation convergence follows RefreshInterval; immediate
global invalidation requires product infrastructure.

`ApiKeyAuthenticationOptions.AdmitAsync` is where the product plugs that check
in. It runs after a key matches, through the snapshot, `Validator` or `Keys`,
with the request, the principal (consumer and key id claims when the snapshot
resolved it) and the request's cancellation token, and answers whether the
request may go on, for a product that rechecks the client or the credential on
every request (revoked, suspended, plan changed). A missing, oversized or
unknown key never reaches it. `false` or an exception fails as an unknown key
does, with the same 401, and an exception logs only its type. The snapshot
records usage when the key matches, before the hook, so a refused key still
updates its last-used time. The hook runs on every request with a matching key,
before the rate limiter, so a refused client can still drive the hook's backing
store at full request rate: cache what it reads and keep it fast:

```csharp
builder.Services
    .AddAuthentication()
    .AddApiKey(options =>
        options.AdmitAsync = (context, principal, cancellationToken) =>
            context.RequestServices
                .GetRequiredService<IClientStanding>()
                .IsActiveAsync(
                    principal.FindFirstValue(TasselliClaimTypes.KeyId),
                    cancellationToken
                )
    );
```

`IClientStanding` stands for the product's own service.

## Human sessions

In the released legacy stack, refresh rows and the session counter share one database. Revocation
updates them transactionally. IUserSessionStore is the counter's sole owner.
Products implement IAccessTokenIssuer and enforce the counter on protected
requests. Refresh-token replay evidence must remain until expiry.

A separate complete opaque-token session adapter provides
cookie/CSRF and native bearer/binding profiles, atomic rotation and authoritative
request validation. Its counter has one writer in the authentication/session
store. It does not automatically adopt legacy sessions. Its X-Session-CSRF proof
is distinct from the older antiforgery convention; preserve anonymous-write
protection and explicitly configure product policies when adopting it. See
[strong authentication and sessions](/tasselli-dotnet/0.37.0/en/strong-authentication).

## Verify the boundary

Exercise missing tokens, stale snapshots, forged forwarded headers, revoked keys,
insufficient scopes and cross-tenant access through the actual host pipeline.
These checks belong beside the product's authorization integration tests.

Next: [strong authentication](/tasselli-dotnet/0.37.0/en/strong-authentication) and
[Kernel HTTP API](/tasselli-dotnet/0.37.0/en/api.tasselli.kernel.aspnetcore).
