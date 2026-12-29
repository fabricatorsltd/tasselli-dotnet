# RFC 0025: Signed calls between services

- Status: Implemented
- Target version: 0.40.0
- Created: 2026-12-25
- Discussion: https://github.com/fabricatorsltd/tasselli-dotnet/discussions/54
- Tracking issue: [#73](https://github.com/fabricatorsltd/tasselli-dotnet/issues/73)
- Supersedes: None
- Superseded by: None

## Summary

A product that is split into several services gets a way to sign the HTTP calls
between them. The service that a person uses has authenticated that person with
a Tasselli session. It calls an internal service for the person and signs the
request: the person, the account, the method, the path, the query and the body.
The internal service checks the signature before routing and gives its endpoints
a verified, typed call.

Each calling service has one private key, which no other service has. A service
that it calls has the public half in a file, as with the `authorized_keys` of
SSH. So a receiver holds no secret and needs no connection back. Both files are
read again every minute: a new key restarts nothing, and a new version of a
service changes nothing at the others. The format is a fixed profile of HTTP
Message Signatures (RFC 9421) with ECDSA P-256. It is opt-in: a host that
registers nothing sees no change. No release is planned yet.

## Motivation

A product often starts as one web application and later moves a part of it to a
service of its own on a private network. The first service, the *caller*, has
the Tasselli session of the person. The second one, the *receiver*, must know
for whom it works. Two parts of Tasselli are close, and neither covers this:

- `client_credentials` gives a bearer token for 5 minutes, 15 at most ([API
  credentials](../api-credentials.md)). It identifies a workload, names no
  person and is good for every request that the workload may make.
- The session assertion is a signed statement about a session for the BFF. It
  [never authorizes an API call](../content/bff-authentication.md).

So a product forwards the session cookie, and each internal service can then act
as the person everywhere. Or it trusts the network, and any process there can
ask for any account. Or it writes its own HMAC, and has to solve the exact text,
the clock, the key change, redirects and retries alone. And with a shared
secret, each service that can check a call can also forge one.

The first version fits a first adopter: one hop, and a person and an account in
every call. The receiver checks membership, role and account state in its own
database, so none of them is sent: a copy can be out of date. Requests have no
body in the first release, and small JSON commands follow. There is no proxy between the two,
and TLS uses an internal certificate authority.

## Guide-level explanation

### What a change touches

| What happens | Where something changes | What restarts |
| --- | --- | --- |
| A new version of a service, one more instance of it, another machine, a renewed TLS certificate | That service, and DNS | That service |
| The caller sends one more value in the [context](#the-context) | The caller. A receiver ignores the value until a version of it reads it | The caller |
| A new key of the caller, planned or after a theft | [The key file of the caller, and the file with its public key at each receiver](#change-a-key) | Nothing |
| A caller is locked out or retired | Its file at each receiver, which gets the word `none` | Nothing |
| A new internal certificate authority for TLS | The roots file of each caller, before the first certificate changes | Nothing |
| A new caller | The receiver: a file with the public key of that caller, and new code, because its endpoints name who may call them | That receiver |
| A new receiver | The caller, which gets new code to call it | That caller |
| A service gets another address | The options of the services that call it | Those callers |

Only the last three rows restart a service because of another one, and they are
the rows that change who talks to whom, or where. Services start in any order,
and one that was down for days needs only the current files.

The name of a service is part of every signed call, so choose one that stays.

Some updates have an order. A new version of the signature format comes in two
releases of Tasselli, and every receiver gets the first one before a caller gets
the second. And a rollback must not go behind what the other side relies on: a
key, a format version, or a value that it requires or that limits a call.

### The key

The caller has one private key for all its receivers. The name of the receiver
is signed, so a call for one is refused by the others. The options take only the
path of the file, so no key ends up in an environment variable.

```sh
(umask 077; openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
  -pkeyopt ec_param_enc:named_curve > edge.pem)
(umask 022; openssl pkey -in edge.pem -pubout > edge.pub.pem)
```

Each receiver gets a copy of `edge.pub.pem`. It is no secret: with it a service
can check a call and cannot make one. A service refuses a file that anybody but
its owner can write.

The second line is for the `openssl` of macOS, which otherwise writes a form
that .NET does not accept there.

### Change a key

Nothing restarts and no call is lost:

1. Make a new pair, and add its public key to the file at each receiver. The
   file now has both.
2. Put the new private key in the file of every instance of the caller.
3. Remove the old public key at each receiver.

After each step, look at the log. Each service writes the ids of its keys at
start, when they change and once a day. Go on only when the newest of these
entries shows the ids that you expect, for every instance at both ends.

When the private key is stolen, do not wait between the steps: put the new
public key alone in the file at every receiver, and the new private key at the
caller. Calls are refused until both have read their files, about a minute. Then
look at the same log entries: a receiver that still shows the old id accepts the
stolen key.

A rollback or the next deployment must not bring an old file back, so look at
these entries after it too.

A bad file never stops a running service. It goes on with the keys that it has
and logs an error. But a service that starts with such a file stops, so repair
it before the next restart.

In a container, mount the folder and replace the file with a rename, or mount
the single file and write it in place. A rename often does not reach a file that
is mounted alone, and a [`subPath` of
Kubernetes](https://kubernetes.io/docs/concepts/configuration/secret/) receives
no update at all. A service takes a changed file only when two reads agree, so
it never uses half a file.

### The receiver

```csharp
builder.Services.AddTasselliSignedCallReceiver(options =>
{
    options.Name = "orders-eu";
    options.Callers["edge"] = new()
    {
        PublicKeysFile = "/run/config/edge.pub.pem",
        Authority = "example",
    };
    options.OpenPaths.Add("/health/live");
}, CallJson.Default.CallContext);

app.MapGet("/orders", async (HttpContext http, OrderAccess access, CancellationToken ct) =>
{
    SignedCall call = http.GetSignedCall();
    // Membership, role and account state come from this service's database.
    OrderReader? orders = await access.FindAsync(call.Subject, call.AccountId, ct);
    return orders is null ? Results.NotFound() : Results.Ok(await orders.ListAsync(ct));
}).RequireSignedCall("edge");
```

There is no `Use...` call to place. The host now gives the same 401 to every
request without a valid signature, whether the path exists or not. Only an open
path, here the one of a health probe, answers without a call.

`RequireSignedCall` names the callers that an endpoint admits, as the
configuration calls them. Every other endpoint must be an open path: one that
names no caller stops the start. Take the account from `call.AccountId`: an
account id in the path is signed too, but nothing has compared the two.

A copied request is accepted for about a minute. For a read this is acceptable,
and a receiver takes reads only until it opens [commands](#commands): any method
but GET and HEAD gets the 401.

### The caller

```csharp
builder.Services.AddTasselliSignedCallSigner(options =>
{
    options.Name = "edge";
    options.KeyFile = "/run/secrets/edge.pem";
    options.Authority = "example";
});
builder.Services.AddTasselliSignedCallClient("orders-eu", options =>
{
    options.Receiver = "orders-eu";
    options.BaseAddress = new Uri("https://orders-eu.example.internal");
    options.TrustedRootsFile = "/run/config/internal-ca.pem";
});

// In an endpoint with a session; clients is the IHttpClientFactory.
using var request = new HttpRequestMessage(HttpMethod.Get, "/orders?state=open");
request.SignFor(http.GetSignedCallPerson(accountId),
    new CallContext { Channel = "web" }, CallJson.Default.CallContext);
using HttpResponseMessage response = await clients.CreateClient("orders-eu").SendAsync(request, ct);
```

`GetSignedCallPerson` takes the user from the Tasselli session. The code gives
the person for each request, and without one the client throws and sends
nothing. The person who uses the product sees no difference.

### The context

The context is what the product adds to each call: a small, flat record.

```csharp
public sealed record CallContext
{
    public required string Channel { get; init; }
    public string? Locale { get; init; }
}

[JsonSourceGenerationOptions(JsonSerializerDefaults.Strict,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Skip)]
[JsonSerializable(typeof(CallContext))]
internal sealed partial class CallJson : JsonSerializerContext;
```

A receiver ignores a member that it does not know, and one without a context
type ignores the whole context. So a caller can send a new member at any time.
The rest is strict: a call with a repeated member, a wrong type or without a
`required` member is refused.

A receiver may require a member only after every caller sends it, and a caller
stops sending it only after no receiver requires it. A member that limits what a
call may do goes the other way: an older receiver ignores it, so all of them
must read it before a caller relies on it.

## Reference-level explanation

Implemented in 0.40.0. Line references are to `main` at `0e540dbc`.

### The signature

The caller sends seven headers. Each value has one accepted form.

| Header | Value |
| --- | --- |
| `Content-Digest` | `sha-256=:<base64>:`, the SHA-256 of the body bytes as sent. Always present; without a body, the digest of zero bytes |
| `X-Tasselli-Receiver` | The name of the receiver |
| `X-Tasselli-User` | The user id: a GUID in lowercase `D` form, never the empty one |
| `X-Tasselli-Account` | The account id, a text of the product |
| `X-Tasselli-Context` | `:<base64>:`, the context as UTF-8 JSON. Without a context it is `{}`, so `:e30=:` |
| `Signature-Input` | The label `tasselli`, the covered parts and the parameters |
| `Signature` | `tasselli=:<base64>:`, the signature of the signature base: 64 bytes, `r` and then `s` (RFC 9421, section 3.3.4) |

The covered parts are always these eight, in this order: `@method`, `@path`,
`@query`, `content-digest`, `x-tasselli-receiver`, `x-tasselli-user`,
`x-tasselli-account`, `x-tasselli-context`. Four parameters follow: `created`,
the Unix time in seconds; `keyid`, the name of the caller, a slash and the
[thumbprint](#keys) of its key; `nonce`, the request id, 128 random bits as 32
lowercase hex characters, new for each attempt; and `tag`, always
`tasselli-call-v1`, which is the format version.

`@path` and `@query` are the request target as sent, cut before the first `?`,
with percent-encoding untouched. Without a query, `@query` is a single `?` (RFC
9421, section 2.2.7). So a target with a `?` and nothing after it is refused: it
would give the same text. There is no `alg`, because every key is a P-256 key,
and no `expires`, because the receiver decides the age. RFC 9421 lets an
application set such rules (section 3.2.1).

The receiver has no parser for structured fields. It reads `created`, `keyid`
and `nonce` at their fixed places in `Signature-Input`, writes the whole header
again from them and compares the two texts. Then it builds the signature base
from the request that arrived. RFC 9421 advises against relying on the label,
because an intermediary may change it (section 7.2.5). Here there is none.

Only the covered parts can be trusted, so not `Host`, `traceparent` or any other
header. No other header may choose the endpoint: `RequireHost` stops the start,
and a request with `X-HTTP-Method-Override` is refused. What an endpoint decides
on belongs in the context.

Any change to the parts or the rules is a new `tag`. The release that brings one
accepts both and still sends the old one. A later release sends the new one. So
services get a new Tasselli version one by one, and a receiver needs the first
of the two releases before one of its callers gets the second.

A call without a user or an account is refused. Calls without a person, if they
are ever needed, get their own `tag`, parts and type, and an endpoint asks for
them by name.

### Example

The key is `test-key-ecc-p256` of RFC 9421 (appendix B.1.3). Its private half is
published there too, so it is good for an example only. The caller is `edge`,
the context is `{"channel":"web"}` and the time is 2026-12-25T10:00:00Z.

```http
GET /orders?state=open&customer=R%26D HTTP/1.1
Host: orders-eu.example.internal
Content-Digest: sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:
X-Tasselli-Receiver: orders-eu
X-Tasselli-User: 2f1c8d6e-5b7a-4c39-9e40-8a6d3b1f7c25
X-Tasselli-Account: acct-1042
X-Tasselli-Context: :eyJjaGFubmVsIjoid2ViIn0=:
Signature-Input: tasselli=("@method" "@path" "@query" "content-digest" "x-tasselli-receiver" "x-tasselli-user" "x-tasselli-account" "x-tasselli-context");created=1798192800;keyid="edge/ydQXMtvbsOsZyFir-Y7A8t7fKEM1gbKPvyFkdpu4fvI";nonce="6f1d0c5e9a7b4823b5c4e2d19f8a3076";tag="tasselli-call-v1"
Signature: tasselli=:xzylSQN7j/HiB/0UuVRz+yDP43tYZc6uwceUCGUHOezcX9FCLVexkE1FvJR9Xm412wAsq4rfK+DfG/25NN0Igw==:
```

Both sides build this signature base: nine lines, one LF between them and none
at the end. No line is folded, here or above.

```text
"@method": GET
"@path": /orders
"@query": ?state=open&customer=R%26D
"content-digest": sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:
"x-tasselli-receiver": orders-eu
"x-tasselli-user": 2f1c8d6e-5b7a-4c39-9e40-8a6d3b1f7c25
"x-tasselli-account": acct-1042
"x-tasselli-context": :eyJjaGFubmVsIjoid2ViIn0=:
"@signature-params": ("@method" "@path" "@query" "content-digest" "x-tasselli-receiver" "x-tasselli-user" "x-tasselli-account" "x-tasselli-context");created=1798192800;keyid="edge/ydQXMtvbsOsZyFir-Y7A8t7fKEM1gbKPvyFkdpu4fvI";nonce="6f1d0c5e9a7b4823b5c4e2d19f8a3076";tag="tasselli-call-v1"
```

ECDSA uses a random number, so your own signature of the same lines looks
different.

### Packages

The contracts go to `Tasselli.Application` and the HTTP parts to
`Tasselli.Authentication.AspNetCore`, as for API credentials. There is no new
package and no new dependency: `Microsoft.Extensions.Http` is in the ASP.NET
Core shared framework. The [smaller](../content/packages.md)
`Tasselli.Kernel.AspNetCore` does not know `AuthenticationSubject`, the audit
port and the signals.

The code uses source-generated JSON and no reflection, so trimming and native
AOT stay possible within the [limits of
today](../content/production.md#not-supported). A host that calls neither `Add`
method gets no filter and no scheme.

### Public types

```csharp
// Tasselli.Application.Security.SignedCalls
/// <summary>A verified call. ToString shows the caller and the request id only.</summary>
public sealed record SignedCall(string Caller, string RequestId, AuthenticationSubject Subject, string AccountId);
/// <summary>For whom a call is made. GetSignedCallPerson builds it; only a test builds one by hand. ToString shows neither member.</summary>
public sealed record SignedCallPerson(AuthenticationSubject Subject, string AccountId);
// Tasselli.Authentication.AspNetCore
public static class SignedCallDefaults
{
    public const string Scheme = "TasselliSignedCall";
    public const string CallerClaim = "tasselli:call_caller";
    public const string RequestIdClaim = "tasselli:call_id";
    public const string AuthorityClaim = "tasselli:call_authority";
    public const string UserClaim = "tasselli:call_user";
    public const string AccountClaim = "tasselli:call_account";
}
public sealed class SignedCallSignerOptions
{
    public string Name { get; set; } = "";
    public string KeyFile { get; set; } = "";
    public string Authority { get; set; } = "";
}
public sealed class SignedCallReceiverOptions
{
    public string Name { get; set; } = "";
    public IDictionary<string, SignedCallerOptions> Callers { get; }
    public IList<string> OpenPaths { get; }
    public int MaximumCommandBytes { get; set; }
    public TimeSpan MaximumAge { get; set; } = TimeSpan.FromSeconds(60);
    public TimeSpan ClockLead { get; set; } = TimeSpan.FromSeconds(10);
}
public sealed class SignedCallerOptions
{
    public string PublicKeysFile { get; set; } = "";
    public string Authority { get; set; } = "";
}
public sealed class SignedCallClientOptions
{
    public string Receiver { get; set; } = "";
    public Uri? BaseAddress { get; set; }
    public string? TrustedRootsFile { get; set; }
}
public sealed class SignedCallException : Exception { public HttpStatusCode StatusCode { get; } }
public interface ISignedCallRecorder
{
    Task<bool> TryRecordAsync(string caller, string requestId, DateTimeOffset until, CancellationToken cancellationToken);
}
```

| On | Members |
| --- | --- |
| `IServiceCollection` | `AddTasselliSignedCallReceiver(Action<SignedCallReceiverOptions> configure)`, `AddTasselliSignedCallReceiver<TContext>(Action<SignedCallReceiverOptions> configure, JsonTypeInfo<TContext> typeInfo)`, `AddTasselliSignedCallSigner(Action<SignedCallSignerOptions> configure)`, `IHttpClientBuilder AddTasselliSignedCallClient(string name, Action<SignedCallClientOptions> configure)`, `AddTasselliAuditSignedCallActor()` |
| `IEndpointConventionBuilder` | `RequireSignedCall(params string[] callers)`, `RefuseRepeatedSignedCall()` |
| `HttpContext` | `SignedCall GetSignedCall()`, `TContext GetSignedCallContext<TContext>()`, `SignedCallPerson GetSignedCallPerson(string accountId)` |
| `HttpRequestMessage` | `SignFor(SignedCallPerson person)`, `SignFor<TContext>(SignedCallPerson person, TContext context, JsonTypeInfo<TContext> typeInfo)` |
| Tests, in `Tasselli.Authentication.AspNetCore` | `HttpClient SignedCallTestClient.Create(SignedCallSignerOptions signer, SignedCallClientOptions options, HttpMessageHandler transport, TimeProvider clock)`, `string SignedCallTestClient.PublicKey(SignedCallSignerOptions signer)` |

The user id is a GUID, as in `AuthenticationSubject`. The authority is not sent.
It is a fixed fact of each caller, written on both sides, and the client refuses
a person of another authority. The check cannot notice that the two sides
differ: the receiver then looks for a person that its database does not have.

A context type stops the start unless its options are those of
`JsonSerializerDefaults.Strict` with `UnmappedMemberHandling` set to `Skip`,
each member is required or nullable, and each is a string, a boolean, an
integer, a `Guid` or a `DateTimeOffset`. `Strict` alone would refuse a call as
soon as its caller sends a new member. And an ordinary property that is missing
would silently keep its default. In a positional record a nullable parameter
also needs the default value `null`.

### Keys

**The private key.** `KeyFile` is PEM text, 4 KiB at most, with one P-256 key in
a `PRIVATE KEY` or `EC PRIVATE KEY` block. It is used for nothing else: the
session assertion has a key of its own
(`src/Tasselli.Authentication.AspNetCore/SessionAssertions.cs`).

**The public keys.** `PublicKeysFile` is PEM text, 4 KiB at most, with one to
three P-256 keys, each in a `PUBLIC KEY` block. The receiver accepts all of
them. In place of keys the file can have the single word `none`, with or without
a line break, which locks the caller out. The log then shows `none` for this
caller.

**Faults.** A file has a fault when it is missing, unreadable or empty, when it
has any other block or text, when a key is of another kind, is not a point of
the curve, is there twice or is already in use for another caller, and when its
group or others can write to it. So a private key in the file of a receiver is a
fault. A fault at start stops the start. A private key that others can read logs
a warning, because some container platforms mount secrets that way. The mode is
read from the open file. On Windows there is no mode, and the access list is up
to the operator. An error names the path and the line number, never the content.

**Reading again.** Every minute a service opens each path again, checks the mode
and compares the bytes with those in use. When they differ, it reads once more
five seconds later, and only two equal reads count. Without this, two keys that
are written in place could be read as one. A good content replaces the earlier
keys, and a key that is no longer there is refused from then on. A fault changes
nothing: the service goes on with the keys that it has, logs an error, and
raises a [signal](#reports) after an hour. The service does not wait for a
change notice of the file system: some mounted volumes send none.

**The key id** is the name of the caller, a slash and the thumbprint of the key
(RFC 7638): the SHA-256 of `{"crv":"P-256","kty":"EC","x":"...","y":"..."}` in
base64url without padding, 43 characters. Both ends compute it from the key. The
receiver looks for a key only among those of the named caller.

**The root certificates.** `TrustedRootsFile` of a client is a PEM file with the
internal root certificates. They replace the system roots, like
`ExclusiveTrustedRoots` (`src/Tasselli.Kernel/Net/GuardedHttpOptions.cs:111`).
The start stops when the file is set and is missing, unreadable, without a
certificate, or writable for its group or others, so nothing falls back to the
system roots. The file is read again every minute, and a fault changes nothing.
New connections use the new roots, and a connection lives for two minutes at
most.

All times and timers use the `TimeProvider` of the host, so a test moves the
clock and does not wait.

### Place and order

`WebApplication` puts routing in front of the middleware of `Program.cs`, unless
the host calls `UseRouting` itself, so a check there often runs too late. An
`IStartupFilter` installs this one, like the access gate
(`src/Tasselli.Authentication.AspNetCore/TasselliAccess.cs:915`, [Place the
gate](../content/conditional-access.md#place-the-gate)). It runs after request
correlation, so the 401 has a trace id, and before routing, `UseBffClientIp`,
`UseRateLimiter`, authentication and authorization. If routing
already chose an endpoint or authentication ran before it, it answers 503, and
throws in Development, like the gate.

Two more mistakes stop the start, as they do for the gate: request correlation
that is registered after the receiver, and `ASPNETCORE_FORWARDEDHEADERS_ENABLED`
(`src/Tasselli.Authentication.AspNetCore/TasselliAccess.cs:732`). With the
second one any peer could declare that its plain HTTP request came over HTTPS.

| Request | Answer |
| --- | --- |
| GET or HEAD whose raw target equals an entry of `OpenPaths`, which has no query | Passes without a call, also over plain HTTP. The seven headers are removed from it, and `RequireSignedCall` still refuses it. This is for health probes |
| POST, PUT, PATCH or DELETE | 401 even with a signature, unless the receiver opens [commands](#commands) |
| Any other method | 401 even with a signature |
| OPTIONS, `OPTIONS *` included | No exception. Browsers do not call a receiver, so a CORS preflight gets the 401 |
| CONNECT, `Connection: Upgrade`, extended CONNECT | 401 even with a signature or on an open path, because no signature covers what follows. So there are no WebSockets |
| Plain HTTP | 401. Credentials need HTTPS too (`src/Tasselli.Authentication.AspNetCore/CredentialHttp.cs`) |

The rate limiter can divide by caller and by user. A request without a valid
signature costs one check of a signature at most, a fraction of a millisecond,
and no database access. A receiver is a whole host: it cannot also serve
browsers in the first version. So it has no session, and makes no signed calls.

### Verification

The first failure ends the request:

1. HTTPS, GET or HEAD, no upgrade, no `X-HTTP-Method-Override`, no body
   (`IHttpRequestBodyDetectionFeature.CanHaveBody`), or a
   [command](#commands) whose headers fit, a target that starts with
   `/`, each of the seven headers once and in its form, and `Signature-Input`
   equal to the text written again.
2. The named caller has a key with this thumbprint, and the signature is right.
   An unknown key id ends here, without cryptography. Key ids are no secret, so
   the shorter time tells nothing of use.
3. The receiver name is `Name`, and the age is in the window.
4. The digest is that of the body, which is empty for a read, and the context is
   valid for its type. Without a type it is not read.

After step 2 the values come from the caller, so a wrong clock is logged as a
wrong clock. The check then stores the call and removes the seven headers, so no
later code can read them raw or log them.

Each failure gives the same 401: a `ResultEnvelope` with the code
`SignedCalls.Unauthorized`, `Cache-Control: no-store` and the challenge that RFC
9110 asks for (section 15.5.2), `WWW-Authenticate: TasselliSignedCall`.

### Commands

`MaximumCommandBytes` is 0 by default, and then a receiver takes reads only. The
401 comes before routing, so no endpoint could open its own method, and an update
of Tasselli must not make an endpoint reachable that was not. Any other value, up
to 65,536, opens POST, PUT, PATCH and DELETE.

A command has no body, or one of `application/json` without a charset or with
`utf-8`. `Content-Type` and `Content-Encoding` are not signed. With a free
choice, somebody who copies a request could have the same bytes read as another
format, so every other type and every encoding is refused. A `Content-Length`
over the limit and an encoding are refused with the headers, and the type once the
body is there: over HTTP/2 a request without one can look as if it had one.

The body is read after step 3, so without a right signature nobody makes the
receiver wait for a body or keep one. A body without a length is read up to one
byte over the limit. Then the digest of the bytes that arrived is compared, the
age is checked again because a body can take its time, and the endpoint reads the
same bytes from memory. Trailers stay unsigned.

`RefuseRepeatedSignedCall` on an endpoint or group records the caller and the
request id after the authorization and before the endpoint. A second copy gets a
409 `SignedCalls.Repeated`, not the 401: the caller would read that as a fault of
its key or clock, and here the first copy may have done its work. A record that
fails gives a 503 `SignedCalls.Unavailable`, and the endpoint does not run. The
record stays when the endpoint fails, because nobody knows how far it came.

The records are rows of the `Idempotency-Key` store
(`src/Tasselli.Infrastructure/Idempotency/EfIdempotencyStore.cs`), so there is no
new table. Their key is a hash of the caller and the request id, and they are kept
an hour at least, longer than the longest window of six minutes with the clocks of
the nodes apart. They have no subject key: an erasure would delete them while the
copy still works. An `ISignedCallRecorder` of the product replaces them. The
`Idempotency-Key` header itself does not protect from a copy, because it is not
signed.

A retry has a new id and runs the command again. A command that must run once has
an id of the operation in its signed body, which the product saves with the
change.

The client keeps the body in memory and computes the digest for each attempt, so
a retry handler sends what was signed. .NET sends a request without a content
again by itself when a kept connection turns out to be closed. The client gives a
command without a body an empty content, which prevents that, and refuses
`Expect: 100-continue`, which would allow it again.

### What an endpoint gets

`RequireSignedCall` adds a policy on the scheme `TasselliSignedCall` alone, and
the list of callers. A verified caller that is not listed gets a 403. The filter
reads all endpoints at start, and the start stops for an endpoint

- without `RequireSignedCall`, unless it is an open path. So a new caller
  reaches only the endpoints that name it;
- with an empty list, with a caller that is not configured, or with
  `RequireSignedCall` twice, for example on it and on its group;
- with `RequireHost`, unless it is an open path, because `Host` is not signed;
- with `AllowAnonymous` on it or on its group, which would switch the list off;
- where anything else names another scheme: a policy, an `[Authorize]`
  attribute, or the default policy of the host. ASP.NET Core joins the policies
  of an endpoint and of its groups, and then one identity from any of their
  schemes can be enough. A signed call would pass a session policy of the group;
- when the default policy asks for more than an authenticated caller. ASP.NET Core
  leaves it out next to another policy, so it would be lost without a word.

The endpoints are read once: one that is added after the start is not checked.

A policy that names no scheme is checked against the signed call, so the default
policy of ASP.NET Core passes. In a host without a receiver, `RequireSignedCall`
fails when the endpoints are first built, like `RequireWebhookSignature`
(`src/Tasselli.Webhooks.AspNetCore/WebhookReceiver.cs`).

The principal has the five claims of `SignedCallDefaults`. It has no session
claim, no role and no assurance, and a policy for the interactive session names
the scheme `TasselliSession`, so it refuses a signed call. The principal has no
`NameIdentifier`, because the audit routes can read that claim from any scheme
(`src/Tasselli.Auditing.AspNetCore/AuditEntryEndpoints.cs`).

`UseTasselliTenant` of [RFC 0017](0017-tenant-isolation.md) takes the tenant
from the session, so `RequireTasselliTenant` answers a signed call with 401. The
receiver finds the account in its database, checks the membership, for example
through the permission ports
(`src/Tasselli.Kernel.AspNetCore/TasselliPermissionAuthorization.cs`), and opens
the tenant with `RunAsync`, as that RFC says for API keys.

### Limits

Options outside their range stop the start. Requests over a limit get the 401.

| Item | Default | Range |
| --- | --- | --- |
| `MaximumAge` | 60 seconds | 10 seconds to 5 minutes |
| `ClockLead`, how far `created` may be in the future | 10 seconds | 0 to 60 seconds |
| Context, as JSON before base64 | 4,096 bytes | fixed |
| Request target | 4,096 printable ASCII characters | fixed |
| Names of receiver and caller | 1 to 64 of `A-Z a-z 0-9 . _ -` | fixed |
| Account id | 1 to 128 of `A-Z a-z 0-9 . _ : -`, so no email address | fixed |
| `created` | 1 to 12 digits, no leading zero | fixed |
| Callers, open paths | 16 and 8 | fixed |
| `MaximumCommandBytes`, the largest body of a [command](#commands) | 0, reads only | 0 to 65,536 |
| Files with keys or roots | Read again every minute, and five seconds after a change; a key file has 4 KiB at most | fixed |

### The client

The signing handler is the primary handler of the named client, set in a
post-configure step. So every handler of the host, a retry handler included, is
outside it, and a later `ConfigurePrimaryHttpMessageHandler` does not replace
it. Each attempt gets a new `nonce` and `created`. The seven headers replace old
ones and are removed after it. Redirects, cookies and proxies are off.

The handler sends nothing and throws `InvalidOperationException` when the
scheme, host or port is not that of `BaseAddress`, when a read has a body or a
command one that breaks the [rules](#commands), when there is a `Host`,
`Authorization` or `Cookie` header, when the method is not GET, HEAD or that of a
command in uppercase, when the target ends with a `?` that starts no query, when the
person is missing or of another authority, or when a limit is exceeded. A
synchronous `Send` throws `NotSupportedException`. No trace header is sent, and
.NET then makes no client span.

A 401 becomes a `SignedCallException`: the receiver did not accept this service,
for example because of a key or a clock. It is not an `HttpRequestException`,
which retry handlers usually repeat. The caller must not pass it on as its own
401, because the browser would read that as the end of the session. A redirect
(300 to 303, 307, 308) becomes the same exception.

The start stops when `BaseAddress` is not an absolute `https` address, or when
the host has no `AddTasselliSignedCallSigner`. The client does not use
`GuardedHttpClientFactory`: that is for addresses that a customer types, and it
refuses `.internal` names. Two clients with the same `Receiver` and different
addresses log a warning at start: when two environments have one name, each
accepts the calls for the other.

`GetSignedCallPerson` throws without a session, in a restricted session and in
an impersonation, because the call has no place for the staff member. A
`SignedCallPerson` built by hand skips these checks. The caller's own endpoint
checks the assurance level and the account.

### Reports

No log entry, metric, signal or exception of this feature has the user, the
account, the context, the path, the query, a private key or a signature.

| Where | What |
| --- | --- |
| Log | One entry for each call, with the caller, the key id as sent and the address of the sender. A verified call has the request id. A refused one has the reason: `unsigned`, `malformed`, `https`, `method`, `body`, `unknown-key`, `signature`, `receiver`, `age` or `context`. A copy that is refused has a second entry, and so has a call that could not be recorded. A value in a wrong form is written as `unknown`. At start, at each change and once a day, one entry with the ids of the keys, and at a caller with the thumbprints of its root certificates. One entry for a file with a fault, repeated every hour while that lasts. The request logs of ASP.NET Core and `IHttpClientFactory` are separate, and the host configures them |
| Metrics | On the meter `Tasselli.Authentication`: the counter `tasselli.signed_calls.requests` with the tags `outcome` and `caller`, where a copy counts again as `repeated` and a call that could not be recorded as `unrecorded`, and the histogram `tasselli.signed_calls.age`, which shows a clock that drifts before calls fail |
| Signals | `tasselli.signed-call.invalid` (Medium) for a wrong signature or an unknown key id, and `tasselli.signed-call.stale` (Low) for a call outside the window: one an hour at most for each caller and network of a sender, an IPv4 address or an IPv6 /64, so one sender does not hide another. A node follows 4,096 senders; past that, new ones share one signal for each rule and caller. In metrics and signals, a name that is not configured counts as `unknown`. `tasselli.signed-call.keys` (Medium) when a key file has had a fault for an hour: until it is good again, no key can be withdrawn there |
| Security events | No new `SecurityEventKind`: its members report committed changes to an account (`src/Tasselli.Application/Security/StrongAuthentication/LoginEventContracts.cs:83`) |
| Audit | `AddTasselliAuditSignedCallActor` is opt-in. The actor of a signed call is the person, with the same subject key as at the caller, and the account id as `ContextKey`. That is what the caller named, before the receiver checks the membership, so a partition resolver does not choose from it alone. Without a signed call the source registered before it answers. With this method the check also opens an audit scope whose correlation id is the request id, in place of the trace id, and with it the log tells which service called |

### Test plan

| Area | Cases |
| --- | --- |
| Format | The example above; the vector B.2.4 of RFC 9421; each part and parameter changed alone; another order, label, space or parameter |
| Receiver | On real Kestrel with TLS, over HTTP/1.1 and HTTP/2: the same 401 for known and unknown paths, OPTIONS and each reason; probes; an upgrade on an open path; duplicates; trailers; a method override; percent-encoding; `UsePathBase`; a body, also chunked; both edges of the window; a signed DELETE; the 503 when something ran before, and the two mistakes that stop the start |
| Commands | Closed by default; each method over HTTP/1.1 and HTTP/2, with a length, chunked and without a body; a body that is changed, cut, longer or missing; both sides of the limit; other content types and encodings; a refusal while the body never arrives; copies at the same moment on SQLite, PostgreSQL and SQL Server, after a failure and with another `Idempotency-Key`; a retry handler; a kept connection that closes |
| Context | An unknown member passes, and one that is missing, repeated or null does not; a receiver without a type accepts any context; each kind of type and of options that stops the start |
| Client | A new id for each attempt of a retry handler on the same message; redirects; another host; a lowercase method; a certificate of another authority; an address without TLS and a file without certificates; no session, a restricted one and an impersonation |
| Keys | Each fault, at start and while the service runs, at both ends: the start stops, or the earlier keys stay and the log and the signal say so. A key change under load in its three steps, without a lost call and without a restart. A stolen key: refused after the next read. A rename, a write in place, and a read between the two keys of one. A repaired mode. `none`. A key that two callers have, at start and after a change. New root certificates |
| Endpoints | A signed call against the policies for a session, and a session against `RequireSignedCall`; each endpoint that stops the start, also with an `IAuthorizationPolicyProvider` of the host |
| Reports | Each reason in the log and in the counter, the ids of the keys at start, after a change and a day later, each signal with two senders, the audit actor |
| Opt-in | A host that registers nothing has no filter and no scheme |
| Secrets, AOT | No private key, signature, user or account in the output; a small caller and receiver published with native AOT |

The in-memory `TestServer` of .NET 10 leaves the raw target empty, so a receiver
answers every call through it with the 401. Our tests of the receiver, and those
of a product, run it on Kestrel. The test of a product has a key file of its
own, writes `SignedCallTestClient.PublicKey` to the `PublicKeysFile` of the
receiver and calls it with `SignedCallTestClient`, which signs over the handler
that the test gives. So it needs no second service. Like `GuardedHttpTestClient`
(`src/Tasselli.Kernel/Net/GuardedHttpTestClient.cs`) it is outside options and
DI, so no production option can replace the transport.

### Delivery plan

1. The format, the two kinds of key file and the vectors. Nothing public yet.
2. The receiver, for GET and HEAD.
3. The signer, the client and the test client.
4. [Commands](#commands): POST, PUT, PATCH and DELETE.

The first three parts shipped in 0.40.0. Part 4 follows in a later release. It
keeps the format and its `tag`, because the digest of the body was signed from the
start: an older receiver refuses a command with the 401. So a receiver is updated
and opened before its callers send one. Each part has its guide, the Italian copy
and a `CHANGELOG.md` entry.

## Security considerations

| Threat | Control |
| --- | --- |
| A process on the private network calls the receiver | The same 401 for every path, before routing. It learns that a receiver is there, and what the open paths answer |
| Someone changes a request on its way | TLS, and the signature over method, target, body, person, account and context |
| A request is copied and sent again | It works for the same request only, and for `MaximumAge` plus `ClockLead` at most, 70 seconds by default. An endpoint with a command can [refuse the copy](#commands) |
| A header without a signature changes how a request is read | `X-HTTP-Method-Override`, an encoded body and any content type but JSON in UTF-8 are refused, `ASPNETCORE_FORWARDEDHEADERS_ENABLED` and an endpoint with `RequireHost` stop the start |
| The caller sends to the wrong server | The client takes only `https`, with the internal roots if they are given, and never falls back to others |
| A request for one environment is sent to another | The name of the receiver is signed, so each environment needs its own name |
| Somebody else writes the public keys at a receiver | Who can do that can sign for any person toward that receiver. A file that its group or others can write is a fault. Mount it read-only, and guard the step of your deployment that writes it |
| The receiver is taken over, or a backup of it is stolen | It has its own data and public keys, and cannot make a call for anybody. It needs no connection to the caller, so the network can forbid one. That matters most for a receiver that handles files from outside |
| The private key of the caller is stolen | A thief who can reach a receiver can sign for any person, until the file of that receiver [no longer has the public half](#change-a-key) |
| The caller is taken over | It can sign for any person toward its receivers. Only the receiver's own checks limit it. The word `none` in its file at each receiver locks it out |
| A key change is not finished, or a rollback brings an old file back | Every service logs the ids of its keys at start, at each change and once a day, so an old one shows |
| A new caller reaches more than it should | Each endpoint names its callers, or the start stops |
| Two callers have the same key | Each could sign with the name of the other, so a key that another caller has is a fault of the file |
| A request asks for a weaker algorithm or an older version | Every key is a P-256 key, and the `tag` is a constant |
| A signed call is used as a session | Another scheme, other claims, no assurance. An endpoint that asks for both stops the start |
| The person loses access after the caller checked | The receiver checks its database on every call |
| Many requests without a valid signature | No body, database or file is read. A known key id costs one check of a signature, and each refusal writes a log entry. The host limits the connections: Kestrel has no limit by default (`MaxConcurrentConnections`) |
| Text from a person ends up in the path | It is signed as the caller wrote it. Escape it, and take the account from the call |

At start, a fault in a file with keys or roots stops the service. Later it is
reported and changes nothing. A wrong clock gives 401. TLS alone protects a
response. Only the caller can make a signature, but the receiver does not keep
it, so it is no proof for later. The request id identifies an attempt, not an
operation.

## Drawbacks

- A new key has to be copied to each receiver, by hand or by your deployment.
- Each calling service has one more secret.
- The check of a signature costs a fraction of a millisecond. HMAC takes
  microseconds.
- The clocks of the two hosts must agree within seconds.
- A receiver is closed as a whole: no browsers, WebSockets, gRPC or uploads.
- A receiver references the login packages, but registers nothing of them.

## Rationale and alternatives

Without this change each product writes this hop alone.

### Wire format

| Option | Why, or why not |
| --- | --- |
| **A fixed profile of RFC 9421 (chosen)** | It has names for method, path and query, an exact text to sign, and test vectors. The standard leaves much open, and a verifier that accepts whatever a request lists is easy to get wrong; a fixed list removes that. Section 1.4 asks an application to state the parts, the parameters, the key lookup and the algorithms, as this RFC does |
| A JWS for each request, as in DPoP (RFC 9449) | DPoP proves that a client holds the key of an access token, and here there is no token. The proof has copies of method and URL that the receiver must remember to compare, and leaves out the query and the body. With claims of our own for the rest it would be a private format in a JWS |
| The Standard Webhooks signer of the kernel | It covers an id, the time and the body (`src/Tasselli.Kernel/Webhooks/StandardWebhookSigner.cs`), which is right for a webhook. A call also needs the method, the path and the person |
| A format of our own | As small as this one, with no review from outside and no vectors |

### Who holds a key

Two questions decide: what does a change touch, and what can a service do that
somebody else has taken over?

| Option | A new key touches | A receiver that is taken over |
| --- | --- | --- |
| **One P-256 key for each caller, and the public half in a file at each receiver (chosen)** | The caller, and that public file at its receivers, in the right order. No restart | Cannot sign, and needs no way back to the caller |
| The same key, with the public half at an address of the caller that the receivers read every minute | The caller only | Cannot sign, but can reach the caller. DNS and the TLS key of the caller now decide who can sign, and a receiver that starts needs the caller |
| The same key, with a certificate for it from the internal authority in each request | The caller only | Cannot sign. But a stolen key works until its certificate ends, each key needs the authority, and a certificate that nobody renews stops the calls |
| HMAC, with key files read at start | Both ends of every pair, in the right order, each with a restart | Can sign for any person toward itself |
| HMAC, with key files that are read again | Both ends of every pair, in the right order | The same |

HMAC with files that are read again touches as many services as the chosen
option. The difference is what is copied: a secret for each pair, or one public
file for all receivers. RFC 9421 prefers asymmetric keys for this reason
(section 7.3.3).

The address is the easiest option for a key change. It is not in the first
version, because a receiver may handle files from outside, and then it should
have no way back to the service that people use. It can be added without a new
format, because the key id can also be computed from a JWK Set.

One key serves all receivers of a caller. A key for each receiver would not help
after a theft, because all of them lie at the caller. It would only limit a
mistake in a key change to one receiver.

### Other choices

| Option | Why not |
| --- | --- |
| The thumbprint alone as key id | Enough for the check. With the name, the log also says who claims to call when the key is not known |
| `@request-target` | One part instead of two, but RFC 9421 advises against it when versions other than HTTP/1.1 can be used (section 2.2.5) |
| `@authority` | Two isolated environments can have the same host names. A configured name says which one is meant |
| A middleware that the host places | Easy to put after routing, where a 404 or a 405 tells which paths exist |
| The session cookie, forwarded | Every internal service would hold a session that is valid everywhere |
| Mutual TLS alone | It names a service, not a person or a request. A host can use it under this design |
| Token exchange | It needs a token service to run and to trust, for one hop |

## Prior art

| Source | Use here, or difference |
| --- | --- |
| [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html), HTTP Message Signatures, and [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html), Digest Fields | A small, fixed part of both |
| [`authorized_keys`](https://man.openbsd.org/sshd.8#AUTHORIZED_KEYS_FILE_FORMAT) of OpenSSH | The same division: the private half stays with the caller, and each receiver has the public one in a file |
| [HTTP Message Signatures for automated traffic](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/), a draft of the web bot group | The thumbprint is the key id there too. A site reads the keys of a robot from an address on the public web. Here a receiver has them in a file |
| [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html), DPoP | The same idea of a new id for each proof and a short window |
| [Transaction Tokens](https://datatracker.ietf.org/doc/draft-ietf-oauth-transaction-tokens/), an OAuth draft | They carry the person and the context across many services, and need a token service |

## Unresolved questions

Should a staff member in an impersonation be able to make a signed call?
Recommended: not now. It needs a signed part for the staff member, and so a new
`tag`.

## Future possibilities

- A second port for signed calls in a host that also serves browsers.
- Calls without an account or without a person, each with its own `tag`.
- More than one hop, and signed responses. RFC 9421 has a form for responses.
