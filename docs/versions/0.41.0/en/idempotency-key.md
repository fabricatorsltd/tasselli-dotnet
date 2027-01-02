# Run a request once with Idempotency-Key

A client that loses the answer to a `POST` does not know whether the order was
created. With an `Idempotency-Key` header it sends the same request again, and
gets the first response instead of a second order.

`AcceptTasselliIdempotencyKey` adds this to a write endpoint. It is opt-in for
each endpoint, and a request without the header runs as before.

| You need | From |
| --- | --- |
| The endpoint filter | `Tasselli.Authentication.AspNetCore` |
| The store, a table with an hourly purge | `Tasselli.Infrastructure` |
| Protection of the stored responses | `Tasselli.Security.DataProtection`, or your own `IBinarySecretProtector` |

## Register it

```csharp
builder.Services.AddTasselliDataProtection();
builder.Services.AddTasselliIdempotency();
builder.Services.AddTasselliIdempotencyStore<AppDbContext>();
```

`AddTasselliIdempotencyStore` creates its contexts with
`IDbContextFactory<AppDbContext>`. Map the table in the context and generate the
migration with EF Core:

```csharp
protected override void OnModelCreating(ModelBuilder modelBuilder)
{
    base.OnModelCreating(modelBuilder);
    modelBuilder.ApplyTasselliIdempotency();
}
```

The key ring must be shared by the nodes and survive a restart, as
[Key ring and runtime secrets](/tasselli-dotnet/0.41.0/en/secret-protection) says. Without the old keys
a repeat answers 409 `Idempotency.ResponseNotRecorded`.

## Mark an endpoint

```csharp
app.MapPost("/orders", async (
        OrderInput input,
        OrderService orders,
        CancellationToken cancellationToken) =>
    {
        Order order = await orders.CreateAsync(input, cancellationToken);
        return Results.Created($"/orders/{order.Id}", order);
    })
    .RequireAuthorization()
    .AcceptTasselliIdempotencyKey("orders.create", policy => policy.Required = true);
```

The operation name is 1 to 64 characters of `[a-z0-9.-]`. Give each endpoint its
own name and keep it: after a rename Tasselli no longer finds the requests
recorded under the old one.

| Policy | Default | Meaning |
| --- | --- | --- |
| `Required` | false | A request without the header answers 400 |
| `RecordResponse` | true | False when the response carries a secret; see [What is recorded](/tasselli-dotnet/0.41.0/en/idempotency-key#what-is-recorded) |

The endpoint must be a minimal API that maps only `POST`, `PUT`, `PATCH` or
`DELETE`. Any other endpoint stops the application when its endpoints are built.
So does a handler that takes only the `HttpContext` and returns no value,
because ASP.NET Core gives it no filters: let it return an `IResult`.

It is an endpoint filter. The authorization of the endpoint and the filters
added before it run on every repeat, those of its route groups too. A filter
added after it does not run on a repeat, so call `AcceptTasselliIdempotencyKey`
after the filters that authorize.

> [!WARNING]
> What the handler checks by itself is not checked on a repeat, and neither is a
> tenant that it enters with `RunInTasselliTenantAsync`. A person who lost the
> right to the data after the first request still gets the recorded response
> until `Window` ends. Check on the endpoint instead, with
> `RequireTasselliTenant` or a filter added before the key, or set
> `RecordResponse = false`.

A middleware that reads the body before the endpoint calls `EnableBuffering`
first; otherwise a request with a key throws, because Tasselli can no longer
compare its body. A form that was already parsed, for example to check an
antiforgery token in it, is compared by its fields and files.

## What the client sends

The client creates a random key for each operation, for example a UUID, and
sends it again only with the same request. A key is 16 to 128 characters of
`[A-Za-z0-9_-]`.

The same request means the same method, path, query, `Content-Type`, `If-Match`
and body, byte for byte. Keep the serialized body for the repeat instead of
building it again. A multipart body needs the same boundary. An antiforgery token
in a form is part of the body: send it in its header, so that a new token does
not make another request.

| Answer | What the client may conclude | What to do |
| --- | --- | --- |
| The response with `Idempotency-Replayed: true` | The first request succeeded and this is its response; it did not run again | Go on |
| 400 `Idempotency.KeyRequired`, `Idempotency.InvalidKey` | It did not run | Fix the header |
| 401 | This request did not run: the caller is not known. If it is a repeat, the first one may have | Sign in, repeat with the same key |
| 409 `Idempotency.InProgress` with `Retry-After` | Nothing yet: the first request still runs, or its process died | Wait, repeat with the same key |
| 409 `Idempotency.ResponseNotRecorded` | The request with this key succeeded, and its response cannot be shown | Read the resource; do not send it with a new key |
| 413 `Idempotency.BodyTooLarge` | It did not run | Send a smaller body |
| 422 `Idempotency.KeyReused` | This request did not run; the key belongs to another request | Send it with a new key |
| 503 `Idempotency.Unavailable` with `Retry-After` | This request did not run. If it is a repeat, the first one may have | Repeat with the same key |
| Any other status without `Idempotency-Replayed` | The answer to this request. If it is a repeat, the first one may have run, for example when the caller lost its right in between | As without a key; the same key can run it again |
| No answer | Nothing | Repeat with the same key |

Each refusal by the check of the key writes one Information line of the category
`Tasselli.Idempotency` with the operation and the code.

A browser client can ask before it relies on keys: the
[authentication state](/tasselli-dotnet/0.41.0/en/identity-http#read-the-authentication-state) has
`features.idempotencyKey: true` on a host with the options and a store. It speaks of
the host: an endpoint without `AcceptTasselliIdempotencyKey` still ignores the header.

A client that shows a form keeps the key until it knows the outcome, and creates
a new one when the person changes the data.

A browser client that calls the API from another origin needs the headers in the
CORS policy:

```csharp
policy
    .WithHeaders("Content-Type", "Idempotency-Key")
    .WithExposedHeaders("Idempotency-Replayed", "Retry-After");
```

## Who gets a recorded response

Only the caller that sent the first request, for the same operation and in the
same tenant. The key alone opens nothing: Tasselli stores a hash of the tenant,
the caller, the operation and the key together. Two callers that choose the same
key have two requests.

| Request | Caller |
| --- | --- |
| Tasselli session | The person, in any of its sessions |
| Impersonation | The person together with the staff member; neither gets what the other did |
| API key | Its `ConsumerId`, so a rotated key of the same consumer finds its requests |
| Any other identity | What `TasselliIdempotencyOptions.Caller` returns |
| Anonymous | None: 401 |

The tenant is the one of the scope the endpoint runs in, and the one selected in
the session. A host that takes the tenant from a header or from the host name,
and does not run the endpoint in a Tasselli tenant, returns it from `Partition`:

```csharp
builder.Services.AddTasselliIdempotency(options =>
{
    options.Caller = http =>
        http.User.FindFirst("client_id")?.Value is { } client
            ? "partner|" + client
            : null;
    options.Partition = http => http.Request.Host.Host;
});
```

> [!WARNING]
> `Caller` must return a different name for each caller. Callers with one name
> get each other's responses. Return null when you cannot tell them apart: the
> request is then refused with an exception that names the option.

An API key without a `ConsumerId` is such a case: Tasselli does not guess, and
the request fails until `Caller` names it.

## What is recorded

A 2xx, and a 3xx, because a redirect often follows a write. After any other
status or an exception Tasselli forgets the key, and a repeat runs the operation
again. A handler that answers an error must therefore leave no change behind, and
one that did nothing answers an error, not a redirect to a sign-in page.

A repeat gets the status, the body and these headers: `Content-Type`,
`Content-Encoding`, `Content-Language`, `Content-Disposition`, `ETag`,
`Last-Modified`, `Link` and `Location`. Add your own with `ResponseHeaders`.

A success that is not the final answer, such as a 202 for work that waits on
something else, can free its key too. The handler calls `Forget`, and a repeat runs it
again instead of getting the 202 for the rest of `Window`:

```csharp
http.Features.Get<IIdempotencyFeature>()?.Forget();
return Results.Accepted();
```

The handler must then find by itself what the first request did, for example with
[the id of the keyed request](/tasselli-dotnet/0.41.0/en/idempotency-key#what-is-guaranteed). On an endpoint
with an action confirmation a repeat needs a new ticket. When `Lease` or the request
timeout ends before the response is written, the client gets 409
`Idempotency.InProgress` and sends the request again.

Some successful responses are not stored. Tasselli records only that the
request succeeded, and a repeat answers 409 `Idempotency.ResponseNotRecorded`:

- a response to which the endpoint adds a cookie;
- a response whose endpoint sets `Cache-Control: no-store`;
- a response that was still being written when `Lease` or the request timeout
  ended; the first request gets the 409 too, or a broken connection when a part of
  the response had already left;
- a body larger than `MaximumResponseBytes`, or recorded headers over 16 KiB;
- every response of an endpoint with `RecordResponse = false`.

> [!IMPORTANT]
> Use `RecordResponse = false` on an endpoint that returns a secret, such as a
> new API key. Do not rely on `no-store` there: when a middleware of yours sets it
> on all responses before the endpoint runs, Tasselli cannot see that this one is
> different. The `no-store` that a Tasselli session puts on its responses is told
> apart from the one of the endpoint.

The stored response is encrypted, and it opens only in its own row. The table
holds no key, no request body and no address: hashes, the operation name, the
tenant id and the subject key of the person.

## What is guaranteed

While the store works and the process lives, a request with a key has its effect
once within `Window`: concurrent repeats get a conflict, later ones the recorded
response.

The record and your change are two writes. When the process dies between them,
or the store fails after your change, Tasselli does not know that the change was
made. A repeat then answers `Idempotency.InProgress` until `Lease` has ended, and
after that it **runs the operation again**.

The same holds when the handler saves its change and then throws, or answers an
error because the answer of the database was lost: the change is there, and a
repeat runs again, at once or after `Lease`.

The change must be committed before the endpoint returns. A unit of work that a
middleware commits after the endpoint comes after the record: when that commit
fails, a repeat gets a success that never happened. Commit in the handler or in an
endpoint filter.

The nodes compare the end of `Lease` with their own clocks: keep them
synchronised. A clock that is ahead takes a running request over too early.

To exclude a second run, save the id of the keyed request with your change, under a
unique index. The second run then finds the row of the first, or fails to insert
it. The id does not cover the body, so compare what matters:

```csharp
app.MapPost("/payments", async (
        PaymentInput input,
        HttpContext http,
        AppDbContext db,
        CancellationToken cancellationToken) =>
    {
        // 64 characters; null when the request has no key.
        string? id = http.Features.Get<IIdempotencyFeature>()?.Id;
        Payment? made = id is null
            ? null
            : await db.Payments.SingleOrDefaultAsync(
                payment => payment.RequestId == id,
                cancellationToken);
        if (made is null)
        {
            made = new Payment { RequestId = id, Amount = input.Amount };
            db.Payments.Add(made);
            await db.SaveChangesAsync(cancellationToken);
        }
        else if (made.Amount != input.Amount)
        {
            // The key of an older request, after its record expired.
            return Results.UnprocessableEntity();
        }
        return Results.Ok(made);
    })
    .RequireAuthorization()
    .AcceptTasselliIdempotencyKey("payments.create");
```

When the operation calls another service, pass `Id` on as its idempotency key.

A client that goes away does not stop a request with a key: the handler goes on,
so the repeat finds the response. `HttpContext.RequestAborted` and the
`CancellationToken` of the handler end with `Lease`, and with the request timeout
of the endpoint. Pass the token on, and set `Lease` above the longest run of the
operation. A handler that ignores the token and runs longer than `Lease` can run
next to its repeat.

## With an action confirmation

An endpoint can have both, in any order, and one header serves both. The
[confirmation](/tasselli-dotnet/0.41.0/en/action-confirmation) always comes first, on repeats too:

- a request that gets a challenge is not recorded;
- a repeat with a ticket that was already spent answers 409
  `Authentication.ActionAlreadyCompleted`, which says that the operation is done;
- a repeat that is confirmed again spends its new ticket and gets the recorded
  response, and the operation does not run again.

## Options

| Option | Default | Range | Meaning |
| --- | --- | --- | --- |
| `Window` | 24 hours | 1 minute to 30 days | How long a repeat gets the recorded response |
| `Lease` | 5 minutes | 30 seconds to 1 hour | How long a running request holds its key |
| `MaximumBodyBytes` | 1 MiB | 1 KiB to 16 MiB | Largest request body with a key; it is held in memory |
| `MaximumResponseBytes` | 64 KiB | 0 to 1 MiB | Largest recorded body |
| `ResponseHeaders` | None | At most 16 | More headers for the repeat; `Set-Cookie` is refused |
| `Caller` | None | | Names a caller Tasselli does not know |
| `Partition` | None | | Separates the requests of one caller |

A response of an endpoint with a key is held in memory until it is recorded, up
to `MaximumResponseBytes`; a larger one is then streamed. Do not mark an endpoint
that streams events.

After `Window` the same key runs the operation again. Set it longer than your
clients retry.

## Tenants, purge and erasure

With a [database for each tenant](/tasselli-dotnet/0.41.0/en/tenant-databases) a record is in the
database of the tenant the endpoint runs in, and in the account database without
one. Map the table in both contexts. A handler that enters a tenant by itself has
its record in the account database.

An hourly purge deletes the records past `Window` in every database, up to 100,000
in each at a time, and goes on at once while more wait. Every new key adds a record
that stays for `Window`, so give a marked endpoint a rate limit for each caller with
`RequireRateLimiting`.

The [subject erasure](/tasselli-dotnet/0.41.0/en/subject-erasure) deletes the records of the person,
also those made while somebody impersonated it. Records of API keys and of
callers named by `Caller` have no subject: they stay until `Window` ends.

After a [restore](/tasselli-dotnet/0.41.0/en/recovery-after-restore) the records are as old as the data
beside them, so a repeat runs again exactly where its change is gone. That does
not hold for a change in another database or service.
