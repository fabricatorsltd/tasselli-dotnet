# Issue opaque tokens and protected cursors

`OpaqueTokenProtector<T>` in `Tasselli.Security.DataProtection` turns a small
record into encrypted, URL-safe text that expires. Use it for a position or a
reference that a client holds and sends back, such as a pagination cursor, a sync
cursor or a link to a document. Reading it needs no database.

A token is not single use and cannot be revoked on its own: until it expires,
whoever holds it can send it again. For a password reset, a sign-in link or
anything that must work once, use [one-time intents](/tasselli-dotnet/0.39.2/en/one-time-intents).

## Define a kind of token

Declare the record and a source-generated JSON context, then register one
protector per kind:

```csharp
public sealed record OrderPosition(DateTimeOffset CreatedAt, Guid Id);

[JsonSerializable(typeof(OrderPosition))]
internal sealed partial class OrdersJson : JsonSerializerContext;

services.AddSingleton(provider => new OpaqueTokenProtector<OrderPosition>(
    provider.GetRequiredService<IDataProtectionProvider>(),
    TimeProvider.System,
    purpose: "orders.cursor",
    version: 1,
    OrdersJson.Default.OrderPosition));
```

Three things separate the kinds. A token of one never reads as another:

- the purpose, 1 to 128 ASCII letters, digits, dots, hyphens and underscores;
- the version. Raise it when the shape or the meaning of the record changes.
  Older tokens then read as invalid;
- the .NET type of the record, with its namespace. Renaming or moving the type
  makes older tokens invalid too.

If you change the record and forget the version, a token whose JSON no longer
fits reads as invalid, but a field that still fits can be read with a new
meaning. Raise it for stricter validation too: an exception that the record's
own constructor or setter throws reaches the caller of `Read`.

The host supplies the [key ring](/tasselli-dotnet/0.39.2/en/secret-protection). Every instance needs
the same ring and application name.

## Issue and read

```csharp
OpaqueTokenBinding binding = OpaqueTokenBinding.To(
    tenantId.ToString(),
    subjectId.ToString());

string token = tokens.Issue(position, binding, TimeSpan.FromHours(1));

OpaqueTokenResult<OrderPosition> read = tokens.Read(token, binding);
if (read.IsValid)
{
    Use(read.Value);
}
```

The binding says who and what the token belongs to. `Read` requires it, so a
caller cannot forget the check: a token issued for another tenant or subject
reads as invalid. Take its parts from the authenticated request, never from the
token or from an unchecked parameter. `To` keeps the parts apart: `("a", "bc")`
and `("ab", "c")` differ, and so do null and an empty text. Give the parts one
fixed order. Use `OpaqueTokenBinding.None` only when whoever holds the token may
use it.

A binding is not an authorization. Check the current permissions on every read.
To end tokens when permissions change, add a permission revision to the parts.

| Status | Meaning | What to tell the client |
| --- | --- | --- |
| `Valid` | Authentic, for this kind and binding, not expired | |
| `Expired` | Authentic, for this kind and binding, expired | You may say that it expired |
| `Invalid` | Anything else: malformed, tampered, another kind or another binding | One generic answer; do not guess at the cause |

`Value` is null unless the token is valid. The expiry is checked after the
token is authenticated, so only a holder with the right binding learns that a
token expired. A token expires exactly at its expiry time. No token text
makes `Read` throw; only your own record can, as said above.

## Limits

- A lifetime is required, positive and at most 365 days. Keep it as short as the
  use allows: it is the only end of a token.
- A token has at most 2048 characters, about 1400 bytes of JSON. `Issue` throws
  for a larger record, and `Read` refuses longer text before any other work.
- The holder cannot read the record, but can see how long it is.
- A token is a credential for what it opens. Do not log it.
- Keep old keys in the ring at least as long as the longest token lifetime. A
  normal key rotation keeps the tokens. Revoking or deleting a key makes all its
  tokens invalid.
- If an instance cannot read the key ring, `Read` answers `Invalid`, because Data
  Protection does not tell the two apart. Watch the ring with the
  [key ring health check](/tasselli-dotnet/0.39.2/en/production).

## Protect a pagination cursor

`ProtectedCursor<T>` reads and writes the cursors of one `CursorRequest`. Create
it per request, with a binding that names the caller, every filter and the
order. Leave the limit out, because it may change between pages.

```csharp
var cursor = new ProtectedCursor<OrderPosition>(
    tokens,
    OpaqueTokenBinding.To(tenantId.ToString(), subjectId.ToString(), status, "newest"),
    TimeSpan.FromHours(1));

Result read = cursor.Read(request, out OrderPosition? after);
if (read.IsFailure)
{
    return read.ToApiResult();
}

List<Order> window = await ReadOrdersAsync(after, status, request.WindowSize);
return Results.Ok(CursorPage<Order>.FromWindow(
    request,
    window,
    order => cursor.Write(new(order.CreatedAt, order.Id))));
```

`after` is null on the first page. It is null after a failure too, so check the
result first. A cursor used with another filter, order, tenant or subject fails
with `Pagination.InvalidRequest`, like a tampered one. An expired cursor fails
with `Pagination.CursorExpired`, which tells the client to start again from the
first page. Both are validation errors.

A policy with a `MaximumCursorLength` below 2048 can refuse a longer cursor:
`CursorPage<T>` then throws. Keep filters in the binding, not in the record, so
the cursor stays short.

The text of a cursor differs on every answer. A
[change feed](/tasselli-dotnet/0.39.2/en/pagination#change-feeds) that stops before the head therefore
has to compare the positions itself to know that it moved forward.

## Existing tokens

The unsubscribe links of notifications and the cursor of the audit entries keep
their own formats. This API does not read or replace them.
