# Refuse stale writes with If-Match

`ConditionalRequests` in `Tasselli.Kernel.AspNetCore` checks the `If-Match`
header of a write against the current version of the resource (RFC 9110). Use
it on `PUT`, `PATCH` and `DELETE` routes of resources that carry a version, so
two clients that read the same version cannot overwrite each other. It has no
options and no registration; an endpoint that does not call it sees no change.

## Send the ETag

The ETag is the opaque tag of the resource without quotes, such as its version
as invariant text. `SetEntityTag` writes it as a strong ETag, with the quotes
the header needs, on the read and after each write.

```csharp
app.MapGet("/notes/{id:guid}", async (Guid id, NotesStore store, HttpContext http) =>
{
    // Scoped to the caller's tenant or owner: another tenant's note is null.
    Note? note = await store.FindAsync(id, http.User, http.RequestAborted);
    if (note is null)
    {
        return Results.NotFound();
    }
    http.Response.SetEntityTag(note.Version.ToString(CultureInfo.InvariantCulture));
    return Results.Ok(note);
});
```

A tag holds only visible ASCII characters other than the double quote;
anything else throws `ArgumentException`, a programming error.

## Check the write

Read the current version, pass it to `CheckIfMatch` and return the failure
before you write. A route that cannot create the resource answers 404 before
the check: RFC 9110 (13.2.1) ignores preconditions when the unconditional
answer would be neither a 2xx nor 412. Find the resource within the caller's
tenant or owner, so a resource the caller may not reach answers 404 before
`CheckIfMatch`. A route that finds it by id alone and checks ownership only in
the write answers 412 instead: that tells the caller the resource exists, and
`If-Match` guesses tell it the current version.

```csharp
app.MapPut("/notes/{id:guid}", async (Guid id, NoteInput input, NotesStore store, HttpContext http) =>
{
    // Scoped to the caller's tenant or owner: another tenant's note is null.
    Note? note = await store.FindAsync(id, http.User, http.RequestAborted);
    if (note is null)
    {
        return Results.NotFound();
    }
    Result check = http.Request.CheckIfMatch(
        note.Version.ToString(CultureInfo.InvariantCulture));
    if (check.IsFailure)
    {
        return check.ToApiResult();
    }
    Note saved = await store.UpdateAsync(note, input, http.RequestAborted);
    http.Response.SetEntityTag(saved.Version.ToString(CultureInfo.InvariantCulture));
    return Result.Success(saved).ToApiResult();
});
```

The examples use `System.Globalization`, `Tasselli.Kernel.Common` and
`Tasselli.Kernel.AspNetCore`; `NotesStore`, `Note` and `NoteInput` are the
product's own.

Pass `null` only on a `PUT` that creates the resource when it does not exist;
the row `If-Match: *` and the resource does not exist below applies to such
routes. A client that means to create should send `If-None-Match: *`, which
`CheckIfMatch` does not read, so keep `required: false` on a create-capable
route: `required: true` answers 428 to a create without `If-Match`.

| Request | Answer |
| --- | --- |
| No `If-Match`, `required: true` (the default) | 428 `Precondition.Required` |
| No `If-Match`, `required: false` | Success |
| `If-Match: *` and the resource exists | Success |
| `If-Match: *` and the resource does not exist | 412 `Precondition.Failed` |
| A strong tag in the list equals the current tag | Success |
| Only weak tags (`W/"7"`) or other tags | 412 `Precondition.Failed` |
| `*` together with tags, or a malformed header | 412 `Precondition.Failed` |

The comparison is the strong one of RFC 9110: the tags must be equal
character by character and neither may be weak, so a weak tag never allows a
write. Several `If-Match` lines form one list. Both failures use the Tasselli
error envelope with the request `traceId`, and their status comes from
`ErrorHttpStatus`, so a product override can still change it.

`PreconditionRequiredError` and `PreconditionFailedError` in
`Tasselli.Kernel.Common` carry the codes as `DefaultCode`; return them from your
own handlers when the version lives somewhere `CheckIfMatch` does not reach.

## The check does not lock

`CheckIfMatch` compares the version you read; another write can still land
between the check and your update. Make the update itself conditional on the
same version, for example with a concurrency token or an `ExecuteUpdate`
filtered on the version, and answer `PreconditionFailedError` when it changes
no row.
