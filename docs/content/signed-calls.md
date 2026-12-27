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

- The signature covers the method, the path, the query, the name of the receiver,
  the person, the account and the context. No other header can be trusted, so
  not `Host` and not `traceparent`.
- Only GET and HEAD are accepted. A call with a body, or with another method, is
  refused even with a signature.
- A copied request works again until it is too old, 60 seconds by default. For a
  read this is acceptable.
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

`edge.pem` stays with the caller. Each receiver gets a copy of `edge.pub.pem`,
which is no secret: a service can check a call with it and cannot make one.
Whoever can write that file can sign for any person, so mount it read-only. A
file that its group or others can write is refused.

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
- with `RequireHost`, because `Host` is not signed;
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
signature but has no list of callers: every configured caller reaches it. A host
that calls `UseRouting` itself also calls `UseAuthorization` after it.

A rate limiter can divide by `GetSignedCall().Caller` or by the person: the call
is there before every middleware of `Program.cs`. On an open path there is none,
and `GetSignedCall` throws.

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
repeated member, a wrong type or without a `required` member gets the 401.
Without a context type the receiver does not read the context.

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
| Any method but GET and HEAD, `X-HTTP-Method-Override`, CORS preflights | 401, also with a signature |
| A body, also an empty chunked one | 401 |
| CONNECT, `Connection: Upgrade` | 401, also on an open path |
| Plain HTTP | 401, except on an open path |

Every 401 is the same `ResultEnvelope` with the code `SignedCalls.Unauthorized`,
`Cache-Control: no-store` and `WWW-Authenticate: TasselliSignedCall`. Only the log
says why. A cookie or an `Authorization` header next to a signature changes
nothing: the person is the one of the signature.

The check reads no body, database or file. Kestrel has no limit of connections by
default, so set `MaxConcurrentConnections`.

### Name the actor in the audit trail

`AddTasselliAuditSignedCallActor()` makes the person of the call the
[audit actor](doc:audit-trail#name-the-actor), with the same subject key as at the
caller. The account id becomes `ContextKey`, which the partition check compares.
The entries of a call have its request id as correlation id, in place of the trace
id, and with it the log tells which service called. Call it after the registration
of another `IAuditActorSource`, which still answers outside a call.

### Read the log, the metrics and the signals

None of them has the person, the account, the context, the path, the query or a
signature. The request logs of ASP.NET Core are separate and have the path.

**Log.** One entry for each call: `Information` with the request id for a verified
one, `Warning` with the reason for a refused one. Both have the caller, the key id
and the address of the sender. The reason is `unsigned`, `malformed`, `https`,
`method`, `body`, `unknown-key`, `signature`, `receiver`, `age` or `context`. A
request on an open path has no entry.

**Metrics.** On the meter `Tasselli.Authentication`, in
[observability](doc:observability#signed-call-metrics).

**Signals,** through `ISecuritySignalWriter` when one is registered:

| Rule | Severity | When |
| --- | --- | --- |
| `tasselli.signed-call.invalid` | Medium | A wrong signature or an unknown key id. Once an hour for each caller and address of a sender |
| `tasselli.signed-call.stale` | Low | A right signature outside the window: a copied request or a wrong clock. Once an hour for each caller and address of a sender |
| `tasselli.signed-call.keys` | Medium | A key file has had a fault for an hour: until it is good again, no key can be withdrawn there |

Each node follows 4,096 senders an hour. Past that, new senders share one signal
an hour for each rule and caller. A caller that is not in `Callers` counts as
`unknown`.

## Change a key

Nothing restarts and no call is lost:

1. Make a new pair, and add its public key to the file at each receiver. The file
   now has both.
2. Put the new private key in the file of every instance of the caller.
3. Remove the old public key at each receiver.

After each step look at the log. Each service writes the ids of its keys at start,
when they change and once a day. Go on only when the newest entry of every
instance shows the ids that you expect. Look at them after a rollback too, which
can bring an old file back.

When the private key is stolen, do not wait between the steps: put the new public
key alone at every receiver and the new private key at the caller. Calls are
refused until both have read their files, about a minute. To lock a caller out,
write the word `none` in its file at each receiver.

A service reads its files every minute, and takes a changed one only when two
reads five seconds apart agree. A file with a fault changes nothing while the
service runs: it goes on with the keys that it has and logs an error every hour.
At start the same fault stops the service, so repair it before the next restart.

In a container mount the folder and replace the file with a rename, or mount the
single file and write it in place. A `subPath` of Kubernetes receives no update.

## Test a receiver

Run it on Kestrel with HTTPS. The in-memory `TestServer` leaves the raw target of
a request empty, so a receiver answers every call through it with the 401.
