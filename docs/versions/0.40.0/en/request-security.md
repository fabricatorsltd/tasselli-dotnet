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

A BFF may add `X-Forwarded-Proto` and `X-Forwarded-Host` where it sends its requests
to the API. Take both from the public address in its own configuration, never from the
request of the browser. The API believes them only from the proxies you list in
`CreateForwardedHeadersOptions`. Do not send the client address in `X-Forwarded-For`:
Tasselli does not read it there.

## API keys

IApiKeyManager returns random key material once. Persistence stores hashes. The
host registers its EF context, both API-consumer/key configurations, the named
authentication scheme and scope authorization. Issuance and revocation are
administrative operations. A scope does not establish tenant membership. A key
outlives the session that issued it, so refuse `IssueAsync` in a staff impersonation:
Tasselli does not know who asks.

The lifecycle hydrates the key snapshot before startup completes. Later failures
may use the last good snapshot only within MaximumStaleAge, then resolution fails
closed. Cross-replica revocation convergence follows RefreshInterval; immediate
global invalidation requires product infrastructure.

Once registered, that provider answers for every API key scheme of the host. A
scheme added with `AddApiKey` that also sets `Keys` or `Validator` stops the
start: the message names the scheme and what to remove, so keys left in the
settings after a move to the provider are neither accepted nor forgotten. When
such keys arrive with a later options reload, or the scheme was added with
`AddScheme`, its requests fail instead. `Keys` and `Validator` are for a host
without the provider.

A scheme without `Keys` accepts every active key of the provider. To keep it for a
few clients, require a scope on its endpoints or refuse the others in `AdmitAsync`.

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

With `AdmitAsync` a client cannot tell a revoked key from an outage of the
product's own store: both answer 401, and an automatic client stops retrying.
Set `EvaluateAdmissionAsync` instead to tell them apart. It runs at the same
point, with the same arguments and on every request with a matching key, and
returns an `ApiKeyAdmission`. Setting both hooks fails options validation:

```csharp
options.EvaluateAdmissionAsync = async (context, principal, cancellationToken) =>
    await context.RequestServices
        .GetRequiredService<IClientStanding>()
        .IsActiveAsync(
            principal.FindFirstValue(TasselliClaimTypes.KeyId),
            cancellationToken
        )
        ? ApiKeyAdmission.Admitted
        : ApiKeyAdmission.Refused;
```

- `Admitted` lets the request go on, and `Refused` answers the 401 of an unknown
  key.
- `Unavailable(retryAfter)` says that the check could not be made. The request is
  not authenticated, and its challenge answers 503 with `Retry-After`, no
  `WWW-Authenticate` and the error `Authentication.ApiKeyCheckUnavailable`. The
  delay is rounded up to whole seconds and kept between one second and one hour;
  without one it is 30 seconds.
- An exception or a timeout in the hook counts as `Unavailable()` and logs only
  its type. Only the cancellation of the request itself passes through.

An unknown key answers 401 without a call to the hook, so a 503 confirms to its
sender that the key matches: only someone who already holds a matching key learns
that the check is unavailable.

An unavailable check gives no authentication result instead of a failure, so code
that counts `AuthenticateResult.Failure` does not take an outage for an attack on
credentials. What follows from that:

- An endpoint that allows anonymous access runs without the key's identity, as it
  does for a refused key.
- When another scheme of the policy authenticates the request, the request goes on
  with that identity alone. If that identity is not allowed, the API key scheme
  answers 503 instead of 403, because the key may have granted what is missing.
- ASP.NET Core challenges every scheme of a policy in turn, and the API key scheme
  writes a body, so list it last: a scheme challenged after it that sets a status
  fails on the started response. Of several API key schemes, the first one
  challenged answers. `WithTasselliDenials()` writes one answer for the whole
  policy, 503 when any API key scheme of the policy is unavailable; see
  [authorization](/tasselli-dotnet/0.40.0/en/authorization).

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
[strong authentication and sessions](/tasselli-dotnet/0.40.0/en/strong-authentication).

## Verify the boundary

Exercise missing tokens, stale snapshots, forged forwarded headers, revoked keys,
insufficient scopes and cross-tenant access through the actual host pipeline.
These checks belong beside the product's authorization integration tests.

Next: [strong authentication](/tasselli-dotnet/0.40.0/en/strong-authentication) and
[Kernel HTTP API](/tasselli-dotnet/0.40.0/en/api.tasselli.kernel.aspnetcore).
