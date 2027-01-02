# Sign the calls between your services

A product that is split into several services signs the HTTP calls between them.
The service that a person uses, the **caller**, calls an internal service, the
**receiver**, for that person. The receiver checks the signature before routing
and gives its endpoints a verified, typed call: who called, for which person and
for which account.

Each caller has one private key. A receiver has the public half in a file, so it
holds no secret and needs no connection back to the caller. The design is in
RFC 0025. A host that registers nothing sees no change.

## What it covers and what it does not

- The signature covers the method, the path, the query, the body, the name of the
  receiver, the person, the account and the context. No other header can be trusted, so
  not `Host` and not `traceparent`.
- Only GET and HEAD are accepted, without a body, until the receiver [opens
  commands](/tasselli-dotnet/0.41.0/en/signed-calls#take-commands): POST, PUT, PATCH and DELETE.
- A copied request works again until it is too old, 60 seconds by default. For a
  read this is acceptable. For a command, the endpoint can refuse the copy.
- The receiver knows that the caller named this person and this account. It does
  not know whether the person belongs to the account: check membership, role and
  account state in your own database, on every call.
- A receiver is a whole host. It cannot also serve browsers, so it has no session,
  and no WebSockets, gRPC or uploads.

## Make a key pair

```sh
(umask 077; openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
  -pkeyopt ec_param_enc:named_curve > edge.pem)
(umask 022; openssl pkey -in edge.pem -pubout > edge.pub.pem)
```

`edge.pem` stays with the caller. Each receiver gets a copy of `edge.pub.pem`, which
is no secret: a service can check a call with it and cannot make one. Whoever can
write that file can sign for any person, so mount it read-only. A file that its
group or others can write is refused. One pair serves all the calls of a caller. Use
it for nothing else.

## Call another service

The types are in `Tasselli.Authentication.AspNetCore`, and `SignedCallPerson` in
`Tasselli.Application`.

### Register the signer and its clients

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
```

| Option | Value |
| --- | --- |
| `Name`, `Receiver` | 1 to 64 characters of `A-Z a-z 0-9 . _ -`. Both are signed, so choose names that stay, and another receiver name for each environment |
| `KeyFile` | The path of the private key, a PEM file of 4 KiB at most |
| `Authority` | The authority of your people, as in `AuthenticationSubject`. It is not sent: write the same one at the receiver |
| `BaseAddress` | An absolute `https` address |
| `TrustedRootsFile` | A PEM file with your internal root certificates, which replace those of the system for this client. `null`, the default, trusts the system roots |

An option or a file with a fault stops the start, and so does a client without a
signer. An empty `TrustedRootsFile` is a fault too, so a setting that is missing
never means the system roots. Two clients with the same `Receiver` and different
addresses log a warning: each of the two receivers accepts the calls for the
other.

### Make a call

```csharp
app.MapGet("/my-orders", async (
    HttpContext http, IHttpClientFactory clients, CancellationToken ct) =>
{
    using var request = new HttpRequestMessage(HttpMethod.Get, "/orders?state=open");
    request.SignFor(http.GetSignedCallPerson("acct-1042"),
        new CallContext { Channel = "web" }, CallJson.Default.CallContext);
    using HttpResponseMessage response =
        await clients.CreateClient("orders-eu").SendAsync(request, ct);
    response.EnsureSuccessStatusCode();
    return Results.Text(await response.Content.ReadAsStringAsync(ct), "application/json");
}).RequireAuthorization();
```

Check the account and the assurance level in your endpoint before the call. An
account id has 1 to 128 characters of `A-Z a-z 0-9 . _ : -`, so it cannot be an
email address. Escape a text from a person that becomes part of the path or the
query: it is signed as you wrote it.

`GetSignedCallPerson` takes the person from the Tasselli session and throws a
`StrongAuthenticationException` when there is nobody to sign for:

| Situation | Code | Answer with `UseTasselliExceptionHandler` |
| --- | --- | --- |
| No session | `Authentication.InvalidSession` | 500: require a session on the endpoint |
| A [restricted session](/tasselli-dotnet/0.41.0/en/strong-authentication) | `Authentication.SessionRestricted` | 403 |
| An impersonation | `Impersonation.ActorRefused`, action `tasselli.signed-call` | 409 |

A signed call has no place for the staff member of an impersonation. Do not build
a `SignedCallPerson` by hand to get around this; only a test does.

The context is optional. It is a small, flat record of 4,096 bytes as JSON at most,
written as [the receiver reads it](/tasselli-dotnet/0.41.0/en/signed-calls#read-the-context), and `SignFor` writes it at once.
Each member is `required` or nullable, and is a string, a boolean, an integer, a
`Guid` or a `DateTimeOffset`. The client does not check this: a receiver that reads
the context refuses anything else. It ignores a member that it does not know, so you
can send a new one at any time. Before you rely on a member that limits what a call
may do, every receiver must read it.

### Send a command

Set the method and a JSON content on the request. Both are signed:

```csharp
using var request = new HttpRequestMessage(HttpMethod.Post, "/orders/1042/cancel")
{
    Content = JsonContent.Create(new CancelOrder(commandId, "late")),
};
request.SignFor(http.GetSignedCallPerson("acct-1042"));
```

The body has 65,536 bytes at most and is `application/json` in UTF-8. The client
keeps it in memory, so a retry handler sends the same bytes again. A command may
also have no body.

Update the receiver and set its `MaximumCommandBytes` before a caller sends the
first command. Until then the receiver answers with the 401.

### What the client refuses

The client sends nothing and throws `InvalidOperationException` when

- the request has no person, or one of another authority;
- the scheme, host or port is not that of `BaseAddress`;
- the method is not `GET`, `HEAD`, `POST`, `PUT`, `PATCH` or `DELETE`, in
  uppercase;
- a GET or HEAD has a body, or the body of a command is too large, is not
  `application/json` in UTF-8 or has a `Content-Encoding`;
- a command has `Expect: 100-continue`, with which .NET could send it twice;
- the request, or `DefaultRequestHeaders`, has a `Host`, `Authorization` or
  `Cookie` header;
- the target has more than 4,096 characters, or ends with a `?` that starts no
  query;
- the account id or the context is over its limit.

Send with the asynchronous methods: a synchronous `Send` throws
`NotSupportedException`.

The client uses no proxy, keeps no cookies and sends no trace headers such as
`traceparent` or `baggage`. .NET makes the client span in the same step as these
headers, so there is no client span either; start an activity around the call when
you want one. A header that your code sets on a request is still sent, but a
receiver can trust only what is signed.

### Handle the answer

A 401 or a redirect throws a `SignedCallException` with the `StatusCode`. A 401
means that the receiver did not accept this service, for example because of a key
or a clock. Never pass it on as your own 401: a browser reads that as the end of
its session. The log of the receiver has the reason. Every other status, a 403
included, comes back as an ordinary response.

The signature is made after every handler that you add to the client. So a retry
handler gets a new time and a new request id for each attempt, and a handler that
changes the path has the new path signed. A primary handler that you set is not
used. There is one exception: when a kept connection turns out to be closed, .NET
can send the same GET or HEAD again by itself, with the same request id. The client
prevents this for a command.

A command that ends without an answer, for example with an `HttpRequestException` or
a timeout, may have run. A retry is a new call and [runs it
again](/tasselli-dotnet/0.41.0/en/signed-calls#run-a-command-once).

A `SignedCallException` is not an `HttpRequestException`, so the usual retry
handlers do not repeat it.

## Take signed calls

### Register the receiver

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
```

There is no `Use...` call to place: the check runs before everything in
`Program.cs`. From now on the host gives the same 401 to every request without a
valid signature, whether the path exists or not.

Call it after `AddTasselliRequestCorrelation` or `AddTasselliHttpDiagnostics`, or
the start stops. A startup filter of yours that adds routing or authentication
goes after it. When authentication already ran, or routing already chose an
endpoint, the request gets a 503, and an exception in Development.

| Option | Default | Range |
| --- | --- | --- |
| `Name` | none | The name of this service, 1 to 64 of `A-Z a-z 0-9 . _ -`. Use another one in each environment, or a call for one is good in the other |
| `Callers` | empty | 16 at most, by name |
| `Callers[...].PublicKeysFile` | none | A PEM file with one to three public keys, 4 KiB at most, or the word `none` |
| `Callers[...].Authority` | none | The identity authority of the persons, 128 characters at most. It is not sent: write the value that the caller has |
| `OpenPaths` | empty | 8 at most |
| `MaximumCommandBytes` | 0 | 0 to 65,536, the largest body of a [command](/tasselli-dotnet/0.41.0/en/signed-calls#take-commands). With 0 only GET and HEAD are accepted |
| `MaximumAge` | 60 seconds | 10 seconds to 5 minutes |
| `ClockLead` | 10 seconds | 0 to 60 seconds, how far the clock of a caller may be ahead |

A value outside its range stops the start. So does
`ASPNETCORE_FORWARDEDHEADERS_ENABLED`, because any peer could then declare that
its plain HTTP request came over HTTPS.

### Name the callers of each endpoint

```csharp
app.MapGet("/orders", async (HttpContext http, OrderAccess access, CancellationToken ct) =>
{
    SignedCall call = http.GetSignedCall();
    // Membership, role and account state come from this service's database.
    OrderReader? orders = await access.FindAsync(call.Subject, call.AccountId, ct);
    return orders is null ? Results.NotFound() : Results.Ok(await orders.ListAsync(ct));
}).RequireSignedCall("edge");
```

`RequireSignedCall` names the callers that an endpoint or a group admits, as
`Callers` writes them. A verified caller that is not named gets a 403. Take the
account from `call.AccountId`: an account id in the path is signed too, but
nothing has compared the two.

The start stops for an endpoint

- without `RequireSignedCall`, unless it is an open path;
- with `RequireSignedCall` twice, for example on it and on its group, or with a
  caller that `Callers` does not have;
- with `RequireHost`, because `Host` is not signed, unless it is an open path;
- with `AllowAnonymous`, which would switch the list off;
- with a policy that names another authentication scheme, also when it is the
  default policy of the host;
- when the default policy of the host asks for more than an authenticated caller.
  ASP.NET Core leaves it out next to `RequireSignedCall`, so give that policy a
  name and use it on the endpoint.

A named policy without a scheme is checked against the call. Its principal has the
claims of `SignedCallDefaults` and no role, no session claim and no name
identifier. `RequireTasselliTenant` reads the session, so it refuses a signed
call: open the tenant with `RunAsync` after your own check.

Middleware that answers without an endpoint, such as static files, is behind the
signature but has no list of callers: every configured caller reaches it. So does an
endpoint that is added after the start, for example by a reverse proxy that reads
its routes again: the endpoints are read once. A host that calls `UseRouting` itself
also calls `UseAuthorization` after it.

A rate limiter can divide by `GetSignedCall().Caller` or by the person: the call
is there before every middleware of `Program.cs`. On an open path there is none,
and `GetSignedCall` throws.

### Take commands

`MaximumCommandBytes` opens POST, PUT, PATCH and DELETE for the whole host. Look at
your endpoints before you set it: one that maps such a method and has
`RequireSignedCall` can be called from then on.

```csharp
options.MaximumCommandBytes = 16 * 1024;
```

```csharp
app.MapPost("/orders/{id}/cancel", async (
    string id, CancelOrder command, HttpContext http, OrderAccess access, CancellationToken ct) =>
{
    SignedCall call = http.GetSignedCall();
    OrderWriter? orders = await access.FindWriterAsync(call.Subject, call.AccountId, ct);
    return orders is null ? Results.NotFound() : await orders.CancelAsync(id, command, ct);
}).RequireSignedCall("edge").RefuseRepeatedSignedCall();
```

The body is read only after the signature, the receiver name and the age are right.
It is compared with the signed digest before routing, and the endpoint then reads
it from memory. A body must be `application/json`, with no charset or with
`utf-8`, and without `Content-Encoding`: these headers are not signed, so no other
value is accepted. A command without a body needs none of them.

#### Refuse a copy

`RefuseRepeatedSignedCall()` lets each signed request through once. It writes the
caller and the request id down after the authorization and before the endpoint runs.

| Answer | What it means |
| --- | --- |
| 409 `SignedCalls.Repeated` | A copy of this request arrived before, on this node or another. What it did is not known here: it may have failed |
| 503 `SignedCalls.Unavailable` | The request could not be written down, and the endpoint did not run |

By default the record goes to the table of
[`AddTasselliIdempotencyStore`](/tasselli-dotnet/0.41.0/en/idempotency-key), in the account database, and
its purge deletes it after a day. No Idempotency-Key is needed for this. To keep the
records elsewhere, register an `ISignedCallRecorder` of your own as a singleton. All
nodes of a receiver must share what it writes, and of two copies at the same moment
one gets `true`.

The start stops for an endpoint that has it without `RequireSignedCall`, twice, or
without a store.

#### Run a command once

A retry is not a copy: it has a new request id, and the endpoint runs again. When a
command must run once, put an id of the operation in its body, which is signed, and
save it in the same transaction as the change, in a column with a unique index. A
header such as `Idempotency-Key` is not signed, so whoever copies a request can
change it.

### Read the context

The context is a small, flat record that your product adds to each call.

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

`http.GetSignedCallContext<CallContext>()` returns it. A member that the type does
not have is ignored, so a caller can send a new one at any time. A call with a
repeated member, a wrong type or without a `required` member gets the 401, and so
does a value for which the type throws. Without a context type the receiver does not
read the context.

`AddTasselliSignedCallReceiver` throws unless the options are those above (the
naming policy is yours), each member is `required` or nullable, and each is a
string, a boolean, an integer, a `Guid` or a `DateTimeOffset`. A nullable
parameter of a positional record also needs the default value `null`.

A receiver may require a member only after every caller sends it. A member that
limits what a call may do goes the other way: every receiver must read it before
a caller relies on it, because an older one ignores it.

### Open a path for a health probe

A GET or HEAD whose target is exactly an entry of `OpenPaths` passes without a
call, also over plain HTTP. `/health/live/`, `/health/live?x=1` and
`/Health/live` are other targets and get the 401. An entry has no
percent-encoding and no empty or dot segment.

An endpoint is an open path when its whole pattern is an entry. `/health/{kind}`
is not one, because it has other targets too. With `UsePathBase` the target has
the base and the pattern does not, so add both.

### What is refused

| Request | Answer |
| --- | --- |
| No signature, a wrong one, an unknown or removed key, another receiver, too old or too far ahead | 401 |
| One of the seven headers missing, twice or in another form | 401 |
| POST, PUT, PATCH or DELETE while `MaximumCommandBytes` is 0 | 401, also with a signature |
| Any other method but GET and HEAD, `X-HTTP-Method-Override`, CORS preflights | 401, also with a signature |
| A GET or HEAD with a body, also an empty chunked one | 401 |
| A command whose body is not the signed one, is too large, is not JSON in UTF-8 or is encoded | 401 |
| A second copy, on an endpoint with `RefuseRepeatedSignedCall` | 409 `SignedCalls.Repeated` |
| CONNECT, `Connection: Upgrade` | 401, also on an open path |
| Plain HTTP | 401, except on an open path |

Every 401 is the same `ResultEnvelope` with the code `SignedCalls.Unauthorized`,
`Cache-Control: no-store` and `WWW-Authenticate: TasselliSignedCall`. Only the log
says why. A cookie or an `Authorization` header next to a signature changes
nothing: the person is the one of the signature.

The check reads no database or file, and a body only after a right signature. Kestrel has no limit of connections by
default, so set `MaxConcurrentConnections`.

### Name the actor in the audit trail

`AddTasselliAuditSignedCallActor()` makes the person of the call the [audit
actor](/tasselli-dotnet/0.41.0/en/audit-trail#name-the-actor), with the same subject key as at the caller.
The account id becomes `ContextKey`, which the partition check compares. It is what
the caller named, before your check of the membership, so do not choose a partition
from it alone. An account id may have uppercase letters and `:`, which a partition
name cannot: map it in your partition resolver. The entries of a call have its
request id as correlation id, in place of the trace id, and with it the log tells
which service called. Call it after the registration of another `IAuditActorSource`,
which still answers outside a call.

### Read the log, the metrics and the signals

None of them has the person, the account, the context, the path, the query, the body
or a signature. The request logs of ASP.NET Core are separate and have the path.

**Log.** One entry for each call: `Information` with the request id for a verified
one, `Warning` with the reason for a refused one. Both have the caller, the key id
and the address of the sender. The reason is `unsigned`, `malformed`, `https`,
`method`, `body`, `unknown-key`, `signature`, `receiver`, `age` or `context`. A
request on an open path has no entry. A copy that `RefuseRepeatedSignedCall` refuses
has a second entry, a `Warning`, and a call that it could not write down an `Error`.

**Metrics.** On the meter `Tasselli.Authentication`, in
[observability](/tasselli-dotnet/0.41.0/en/observability#signed-call-metrics).

**Signals,** through `ISecuritySignalWriter` when one is registered:

| Rule | Severity | When |
| --- | --- | --- |
| `tasselli.signed-call.invalid` | Medium | A wrong signature or an unknown key id. Once an hour for each caller and network of a sender |
| `tasselli.signed-call.stale` | Low | A right signature outside the window: a copied request or a wrong clock. Once an hour for each caller and network of a sender |
| `tasselli.signed-call.keys` | Medium | A key file has had a fault for an hour: until it is good again, no key can be withdrawn there |

A network is an IPv4 address or an IPv6 /64. Each node follows 4,096 of them an
hour. Past that, new senders share one signal an hour for each rule and caller. A
caller that is not in `Callers` counts as `unknown`.

## Change a key

Nothing restarts and no call is lost:

1. Make a new pair, and add its public key to the file at each receiver. The file
   now has both.
2. Put the new private key in the file of every instance of the caller.
3. Remove the old public key at each receiver.

After each step look for the log entry `Signed calls use these keys`. Each service
writes it with the ids of its keys at start, when they change and once a day. Go on
only when the newest entry of every instance shows the ids that you expect. Look at
them after a rollback too, which can bring an old file back.

When the private key is stolen, do not wait between the steps: put the new public
key alone at every receiver and the new private key at the caller. Calls are
refused until both have read their files, about a minute. To lock a caller out,
write the word `none` in its file at each receiver.

A service reads its files every minute, and takes a changed one only when two
reads five seconds apart agree. A file with a fault changes nothing while the
service runs: it goes on with the keys that it has and logs an error every hour.
At start the same fault stops the service, so repair it before the next restart.

When two callers have to swap their keys, write `none` in one of the two files
first: a key that another caller still has is a fault. A private key that others can
read only logs a warning.

In a container mount the folder and replace the file with a rename, or mount the
single file and write it in place. A `subPath` of Kubernetes receives no update.

### Change the root certificates of a client

`TrustedRootsFile` is read like a key file. It has 256 KiB at most, and a
certificate that is not a root is a fault. To move to a new certificate authority,
add its root certificate to the file before the first server certificate changes,
and remove the old one at the end. New roots count from the next request, on a new
connection. The log entry above has their thumbprints too.

## Test a receiver

Run it on Kestrel with HTTPS. The in-memory `TestServer` leaves the raw target of
a request empty, so a receiver answers every call through it with the 401.

`SignedCallTestClient` signs like the client above, over a handler that your test
gives, so the test of a receiver needs no second service:

```csharp
var signer = new SignedCallSignerOptions
{
    Name = "edge", KeyFile = testKeyPath, Authority = "example",
};
await File.WriteAllTextAsync(publicKeysPath, SignedCallTestClient.PublicKey(signer));

// Start the receiver on Kestrel with TLS, then:
using HttpClient client = SignedCallTestClient.Create(
    signer,
    new() { Receiver = "orders-eu", BaseAddress = receiverAddress },
    new SocketsHttpHandler { AllowAutoRedirect = false },
    TimeProvider.System);
```

Give the handler the root certificate of your test, because `TrustedRootsFile` is
not read here. Turn redirects off, as above: a handler that follows them would send
the signed headers on. With a clock of your own you can test a call that is too
old.
