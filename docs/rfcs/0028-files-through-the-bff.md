# RFC 0028: Files through the BFF

- Status: Accepted
- Target version: Not scheduled
- Created: 2026-12-25
- Discussion: https://github.com/fabricatorsltd/tasselli-dotnet/discussions/57
- Tracking issue: [#63](https://github.com/fabricatorsltd/tasselli-dotnet/issues/63)
- Supersedes: None
- Superseded by: None

## Summary

An application on the [SvelteKit Kit](https://github.com/fabricatorsltd/tasselli-sveltekit)
can send a file to its backend and give one back, with the session, the refresh and the
step-up that JSON calls have today.

- **Opt-in.** A route declares `upload` or `download`. Nothing changes for the others.
- **An upload is kept in memory**, up to 10 MiB, so the Kit can send it again after a
  refresh. It is read without the lock of the browser, so a slow phone does not stop the
  person's other writes.
- **Memory has a budget**, one for the transport of the application. When it is full, an
  upload is refused before it is read.
- **A download is streamed**, with no limit on its size.
- **The browser saves a file.** Only images and plain text can be shown, and the type that
  goes out comes from a list of the Kit, never from the backend.
- **Left out:** larger uploads, a PDF shown in the browser, ranges and resuming.

Downloads can ship first, alone.

## Motivation

The transport takes a body as a string and reads every answer as text. A PDF or an image
does not survive either way. So an application that has documents, exports or pictures gets
no help from the Kit with the session, the limits or the response headers of a file, where
a mistake loses a file, blocks a person's writes or runs a script on the application's own
origin. A webhook that a third party signed has the same problem, because its bytes must
arrive unchanged.

## Guide-level explanation

The route says that it takes or gives a file:

```ts
routes: [
  { method: 'POST', path: /^\/documents$/, idempotent: true, timeoutMs: 60_000,
    upload: { types: ['multipart/form-data'], maxBytes: 10_485_760 } },
  { method: 'GET', path: /^\/documents\/[0-9a-f-]{36}\/content$/, download: true },
],
```

```ts
import { fileResponse, withUpload } from '@tasselli/sveltekit-bff/files';

// src/routes/api/documents/+server.ts
export const POST: RequestHandler = async (event) => {
  try {
    const result = await withUpload(bff, event, '/documents', (context, file) =>
      bff.session.authenticatedUpstream(event, context, '/documents', { method: 'POST', ...file }));
    return json(result.data);
  } catch (error) {
    return errorResponse(error, event);
  }
};

// src/routes/api/documents/[id]/content/+server.ts
export const GET: RequestHandler = async (event) => {
  try {
    const path = `/documents/${encodeURIComponent(event.params.id)}/content`;
    return await bff.layer.withContext(event, async (context) =>
      fileResponse(await bff.session.call(event, context, path)));
  } catch (error) {
    return errorResponse(error, event);
  }
};
```

The page sends the form with `fetch`, the `X-App-CSRF` header and an `Idempotency-Key`. It
reads a failure with `requestError`, as for JSON. The file it gets back is saved;
`fileResponse(result, { inline: true })` lets the browser show an image or plain text.

A signed webhook has no session, so it goes through the transport of the BFF alone. Its
signature header goes through `extraHeaders`, as today:

```ts
{ method: 'POST', path: /^\/webhooks\/acme$/, upload: { types: ['application/json'], maxBytes: 262_144 } },

await forwardUpload(bff.transport, event, '/webhooks/acme', (file) =>
  bff.transport.upstream(event, '/webhooks/acme', { method: 'POST', ...file }));
```

## Reference-level explanation

### Public surface

```ts
interface RouteMatcher {
  /** Media types the route takes, and the most bytes of one body: 1 to 10_485_760. */
  upload?: { types: readonly string[]; maxBytes: number };
  /** A success answer is a file. An error is JSON, as on any route. */
  download?: boolean;
}
interface TransportOptions { uploadBudgetBytes?: number }   // createBff takes it too
interface UpstreamOptions { rawBody?: string | UploadBytes } // was string
interface StepUpWriteOptions { rawBody?: UploadBytes; contentType?: string } // instead of input
interface UpstreamResult { file?: UpstreamFile }
interface UpstreamFile {
  body: ReadableStream<Uint8Array>;
  contentType: string | null;
  contentDisposition: string | null;
  contentLength: number | null;
}

// '@tasselli/sveltekit-bff/files'
/** Holds the file for the Kit, which can let go of it. `blob()` throws after that. */
interface UploadBytes { readonly size: number; blob(): Blob }
interface UploadedBody { rawBody: UploadBytes; contentType: string; idempotencyKey?: string }
function withUpload<T>(bff, event, path, action: (context, file: UploadedBody) => Promise<T>,
  options?: { method?: HttpMethod; stepUp?: boolean }): Promise<T>;
function forwardUpload<T>(transport, event, path, action: (file: UploadedBody) => Promise<T>,
  options?: { method?: HttpMethod }): Promise<T>;
function fileResponse(result: UpstreamResult, options?: { inline?: boolean }): Response;
```

- **Which route.** Both functions look for `path` with the method that will be sent, which
  is the browser's unless `method` names another.
- **`forwardUpload` checks neither session nor CSRF.** It is for a caller that has neither.
- **The file is there for the action only.** Its memory is given back when the action ends.
- **At creation** the transport refuses `upload` on a GET or a `confirmable` route, and
  `download` with `redirect` or `conditional`: their answers have no file.
- **Bytes on a route without `upload`** answer 503 `Bff.InvalidConfiguration`, and the
  transport checks type and size again before the send.
- **The bytes are never decoded**, and the content type goes on as it came, with the
  boundary. A request with a `Content-Encoding` is refused with 415.

### An upload is kept, a download is streamed

| | Kept in memory | Streamed |
| --- | --- | --- |
| The session is renewed after the send | The Kit sends the same bytes again | The person has to send the file again |
| The person leaves half way | The backend sees nothing | The backend sees half a file |
| The backend refuses early | An answer | Perhaps a broken connection |
| Memory | Three times the file, or more | Little |

For an upload the first three rows decide. For a download none of them applies: the status
decides about a retry before the first byte of the file is read.

### Memory

**The ceiling of 10 MiB** lets two of the largest files travel at once in half of a Workers
isolate, which has [128 MB](https://developers.cloudflare.com/workers/platform/limits/#memory)
for the application and all its requests. In our runs on Node 26, the first send took 2.3 to
3.5 times the file as a `Blob`, and 5 to 7 times as an array of bytes. So the Kit keeps a
`Blob` and counts it three times. A repeat took more, until the memory of the first send was
collected, so this is measured again before uploads ship. The bytes are copied into blocks
of a fixed size as they arrive, and no chunk is kept: a file in tiny chunks costs no more.
Larger files belong in the object storage, sent there with a signed address.

**The budget** is `uploadBudgetBytes`: 64 MiB on Workers, which is two files of 10 MiB at
the same time, and 256 MiB on Node, which is eight. The transport tells them apart by
`WebSocketPair`, as the realtime relay does.

- **Each transport has its own.** Use the one of the BFF for everything, as the webhook
  above does. An application that creates a second one divides the budget between them.
- **What counts.** Three times the declared length, or three times `maxBytes` without one,
  reserved before the first byte is read and given back when the action has ended. A
  finished file that waits for the lock counts too.
- **One person gets at most half**, over all their browsers; while the Kit does not know the
  person, one browser does. All calls of `forwardUpload` together count as one person.
  Creation fails when the largest `maxBytes` does not fit in that half. On Workers this is
  one file of 10 MiB at a time, so a page sends several large files one after the other.
- **Full budget:** 503 `Bff.UploadsBusy`. **Own half full:** 429 `Bff.RateLimited`. Nothing
  was read or sent. `Retry-After` is the time until the first reservation in the way ends,
  at most 300 seconds.

**A reservation expires by itself.** On Workers nothing more runs of a request that ended,
so nobody may be there to give it back. Each reservation has an end, and every new upload
first drops those whose end has passed.

| While the upload | The reservation ends | A live request before that |
| --- | --- | --- |
| is read | 40 seconds after the last bytes | Gives up after 30 |
| waits for the lock | 2 minutes after the read | Drops the file: 503 `Bff.UploadsBusy`, nothing sent |
| is sent | 10 seconds after the time limit of the backend call under way | Aborts and drops the file: 503 `Bff.BackendUnavailable`, as after any call without an answer |

- **Every backend call of the action renews the last one**, a refresh and a repeat included.
  A slow send that is repeated stays counted, and a dropped one keeps its place for one time
  limit only. So give an upload route a short `timeoutMs`.
- **The action has 10 seconds** to start its first call, and at least as long between two.
- **The live request has a timer of its own** for each end. A file that it dropped is empty
  for the action too, unless the action took the `Blob` out.

**Other limits on the way.** On Node, adapter-node refuses more than its `BODY_SIZE_LIMIT`,
512 KB unless set, for the whole application: set it to the largest `maxBytes`. The Kit's
JSON routes keep their own limits of at most 64 KB.

### The session and the lock

A request that is not a GET holds the lock of its browser for the whole call. `withUpload`
therefore has three steps:

1. **Admit**, in a short `withContext`: `admitWrite`, a session credential (else 401
   `Bff.SignInRequired`), the route, type, length and idempotency key. It notes the binding
   of the session and the person, then reserves the memory.
2. **Read** the body with no context open and no lock held.
3. **Send**, in a second `withContext`. First comes the comparison below, then the action.

**The comparison.** The token of `admitWrite` belongs to the cookie of this request, so
checking it twice would say nothing about the session. Step 3 looks at the context instead,
before anything is bound, stored or sent:

- it must hold a session credential;
- with the same binding (`strategy.binding`), which a refresh does not change. A strategy
  without one is compared by the other two checks;
- and the same person (`context.subject`), when step 1 knew one.

If one of them fails, the answer is 409 `Bff.BindingChanged` and the file is dropped. After
a sign-out or another sign-in, the cookie of this request names a context that is gone, so
the first check fails. After an expiry the context is there without a credential.

**What the person sees.** The page is still open and the file still chosen. On this code
the page reads the state again and shows the sign-in, or who is signed in now. The person
sends the file again, or not.

**The lock is held for the send**, as for every write. That hop is between two servers and
has the time limit of the route. A refresh and a CSRF recovery work as today, with the same
bytes and the same key. A request that ends during step 2 on Workers holds no lock.

**A download** opens the context of a GET or HEAD, without the lock, and closes it when the
headers have arrived. The file follows after that. An export by POST holds the lock until
its headers.

### Time limits and a person who leaves

- **Reading** ends after 30 seconds without a byte and after 5 minutes in all, which is
  280 kbit/s for 10 MiB. Then, or when the browser goes away, the answer is 400
  `Bff.BodyIncomplete` and nothing is sent.
- **Sending** has the `timeoutMs` of the route, as today.
- **A download** has `timeoutMs` until the headers, and then the same time between two
  chunks, whichever side is slow. A person who pauses a download for longer loses it. The
  limit also ends a body that nobody reads, such as the one of a HEAD request.
- **When the browser leaves a download**, the call to the backend is aborted.
- **When the backend fails half way**, the BFF breaks the connection. It never ends the
  file as if it were complete.
- **`observe`** reports a download when its body has ended, with that outcome.

### CSRF and idempotency

- **CSRF** is checked before the first byte. It needs a header, so the page uses `fetch`; a
  plain HTML form cannot upload this way.
- **A key is required on an `idempotent` route.** Without a valid `Idempotency-Key` header
  `withUpload` answers 400 `Bff.InvalidRequest` before the read, and it puts the key in
  `file`. Without one, a person who tries again after a lost answer could store the file
  twice.
- **The backend compares the parts**, when it compares a repeated request at all. A browser
  writes a new multipart boundary each time, so the raw body differs. The guide says so.
- **The ceremony table and action confirmation** stay JSON only.

### Step-up

A proof lives for a minute, which a slow upload can outlast. So a file goes with an
elevation window or not at all. With `stepUp: true`, step 1 looks before the file travels:

| Case | What happens |
| --- | --- |
| A window is open | The upload goes on |
| A held proof, no window | The proof is spent on a window |
| Neither | 409 `Bff.StepUpRequired`: the person verifies, then sends |
| The strategy is `proofHeader()` | 503 `Bff.InvalidConfiguration` at once |
| The host opens no window, as by default (`ElevationLifetime`) | The same 503, when the first proof is to be spent; it stays unspent |
| The host limits the exchange (429) | The 429 with its wait; the proof stays unspent |
| The backend asks for a proof, and the window is still open when the refusal arrives | 503 `Bff.InvalidConfiguration`: the route wants a proof each time, and a 409 would let the person send the file again and again |
| The same, and the window has ended meanwhile | 409 `Bff.StepUpRequired`: the person verifies and sends again |

- **A proof for an account change or for an action** is not used and stays unspent.
- **A window can lapse** during the read: it lasts 1 to 15 minutes. Step 3 then answers 409
  `Bff.StepUpRequired` with nothing sent, and the file has to travel again.
- **The backend decides**, as for every step-up write. The action calls `stepUpWrite` with
  the file in place of the input.

**The better way is two calls:** upload a draft without step-up, then confirm it with a
small JSON write that has one. It works without a window and for a route that wants a proof
each time, and nobody sends a file twice. The guide puts this first.

### What the browser gets

`fileResponse` writes the headers itself:

| Header | Value |
| --- | --- |
| `Content-Type` | From the list below, else `application/octet-stream` |
| `Content-Disposition` | `attachment`, or `inline` when asked and allowed. The file name of the backend, written anew without control and direction characters; any other than plain ASCII goes in `filename*` as UTF-8 |
| `Content-Length` | The one of the backend, unless the answer was compressed |
| `X-Content-Type-Options` | `nosniff` |
| `Content-Security-Policy` | `default-src 'none'; style-src 'unsafe-inline'; sandbox` |
| `Cross-Origin-Resource-Policy` | `same-origin` |
| `Cache-Control` | `private, no-store` |
| `Accept-Ranges` | `none` |

| Type of the backend | Goes out as | Can be shown |
| --- | --- | --- |
| `image/png`, `image/jpeg`, `image/gif`, `image/webp`, `image/avif` | The same, from the Kit's own list | Yes |
| `text/plain` | `text/plain; charset=utf-8` | Yes |
| `application/pdf` | `application/pdf` | No, saved |
| Everything else, or none | `application/octet-stream` | No, saved |

- **The type has to match as a whole.** The value must be one media type with optional
  parameters, and the type must equal an entry. A backend often repeats what the uploader
  wrote, and a browser reads `application/pdf, text/html` as HTML. Such a list matches
  nothing here, and the header is written from the entry, never copied.
- **A script stays data.** With `nosniff` a page cannot load any of these types as a
  script, so a stored file does not get around a `script-src 'self'` policy.
- **An `<img>`** shows an attachment too, so a picture on a page needs no `inline`.
- **A text in another charset** than UTF-8 shows wrong characters; saved, it is intact.
- **Every other header of the backend is dropped**, also one that `responseHeaders` allows.
- **An error stays JSON:** 400 or more is an `AppError`. A success on a `download` route is
  a file whatever its type, JSON included. The request carries `Accept: */*`. A 204 has no
  file, and `fileResponse` answers it with an empty 204.

**These headers win over the handle.** `createHandle` runs later and writes every entry of
its `securityHeaders`, so a policy of the application would replace the sandbox. The handle
therefore recognises a file by the fixed headers of the table, all with their exact values,
as it recognises a page with a secret link by its referrer policy today. It keeps every
header of the table on such an answer and adds the others. An application's own handle
outside `createHandle` can still replace them; the guide warns about it.

### Left out: ranges, resuming and caching

A partial answer needs a strong validator that the browser keeps, and the handle marks
every private answer `no-store`. `Range` is not forwarded, and the [whole file is a valid
answer to it](https://www.rfc-editor.org/rfc/rfc9110#section-14.2). A 206 nobody asked for
is 502. A video that a person seeks in belongs in the object storage.

### Errors

New are 400 `Bff.BodyIncomplete`, 415 `Bff.UnsupportedMediaType` and 503 `Bff.UploadsBusy`.

### Compatibility

Additions only. The functions have a module of their own instead of new members on
`Transport` and `Bff`, so an application's own implementation or test double of these still
fits its type. `rawBody` takes more than before, and a custom `send` port gets a `Blob` only
for a route with `upload`. No .NET change is needed.

### Test plan

On Node and in workerd:

- **Bytes:** random content there and back, multipart, JSON with a byte order mark; each
  limit with and without a declared length.
- **Session:** during the read, a sign-out, an expiry, another person's sign-in and a new
  one of the same person: 409, and the backend gets no call at all. A refresh during the
  read, and another write of the browser, which both pass. A refresh and a CSRF recovery
  after the send, with the same bytes.
- **Memory:** a full budget, a full half, and what is given back after each outcome;
  requests dropped and live requests that reach the end, in each of the three phases; a
  file in chunks of one byte; a slow send that is refreshed and repeated, which stays
  counted; two files of 10 MiB, each sent twice, in an isolate with 128 MB.
- **Step-up:** each row of the table, and a window that lapses. A missing and a malformed
  key.
- **Answer:** each type, a list of types, SVG and JavaScript; the headers behind a handle
  with its own policy; a download cancelled, stalled, unread or broken by the backend.

**Not yet verified:**

| Question | Why it matters |
| --- | --- |
| What does a file of 10 MiB cost in workerd, sent once and sent twice? | We measured Node only. If three times is not enough, the default budget or the ceiling goes down |
| Does a browser show an early 409, 429 or 503 while it still sends? | It may report a network error instead |
| Does a length survive a wrapped stream on Workers? | Without it the browser shows no progress |
| Does a browser that leaves cancel the stream, on both runtimes? | Else the time limit ends it later |

### Delivery plan

1. Downloads, with `fileResponse` and the change in the handle.
2. Uploads, with the budget, after the first question above has its answer.
3. `stepUp: true`.

## Security considerations

| Threat | Scenario | Control |
| --- | --- | --- |
| A file runs as part of the application | Somebody uploads HTML, or a script with a false type, and sends the link | The type comes from the Kit's list; `nosniff`; the sandbox policy, also behind the handle |
| The file goes out under the wrong session | Someone else signs in during the read | Step 3 compares before the send |
| Memory | Many, slow or abandoned uploads | The budget, half of it for one person, reservations that expire |
| Nobody else can upload | Two accounts keep the budget full with slow files, or one account and the open webhook route | Not prevented in one process. A file keeps its place for at most 5 minutes of reading, 2 of waiting and the time limits of its calls. The rest of the application goes on; limit such clients at the edge |
| Anonymous uploads | A flood on the webhook route | No more than half the budget; a small `maxBytes`; a rate limit at the edge |
| A signature that no longer matches | The bytes change on the way | They are never decoded |

The Kit does not scan files or check that the content fits the type. That belongs in the
backend, which keeps the file. The backend sees each upload and download as a request of the
person, so there is no new audit entry.

## Drawbacks

- 10 MiB is too low for some applications.
- An answer has two ways through the transport, and the streamed one outlives the call.

## Rationale and alternatives

- **Stream uploads too.** It can come later as another value of `upload`.
- **A higher ceiling on Node only.** Memory allows it. The same route would then work on one
  runtime and fail on the other, so we start with one number.
- **Open the context of an upload without the lock**, as for a GET. One opening instead of
  two, but a conflict could turn a finished upload into an error.
- **One budget for the process**, across transports. It would need a global that two
  transports can set differently and that lives on between tests.

## Prior art

- [YARP](https://learn.microsoft.com/aspnet/core/fundamentals/servers/yarp/timeouts) streams
  both ways and ends a transfer that has gone quiet, as the download here. It never repeats
  a request.
- GitHub serves raw files with `nosniff` and the same sandbox policy.

## Unresolved questions

Accepted on 2026-12-25 with the recommendation of each question below.

1. **Is 10 MiB enough for an upload?** Recommended: yes, on both runtimes. With more, one
   large file fills the budget of an isolate. Raising it later breaks nobody.
2. **Show a PDF in the browser?** Recommended: not in the first version. With the type
   fixed by the Kit it can no longer run as HTML, but it is the only type that would need an
   exception from the sandbox, and nobody has tested the viewers. Adding it later breaks
   nobody.
3. **Require a key on every upload route**, also without `idempotent`? Recommended: no. The
   backend may not support one; the guide recommends it.

## Future possibilities

- Signed addresses for an object storage.
- Ranges for a public file with a validator.

## Implementation notes

Where the code differs from the text above, or answers a question that it left open:

**Downloads**

- **A HEAD request** does not wait for the time limit. `createHandle` ends the call to the
  backend and answers the headers alone. Without it, Node reads the whole file and drops it.
- **A download asks for `Accept-Encoding: identity`.** `fetch` on Node takes a compressed
  body that an intermediary cut in an orderly way for a whole one.
- **A length that does not match** the declared one fails the download, as a break does.
- **The length on Workers** survives only when the stream declares it (`expectedLength`),
  which the Kit does. A browser that leaves cancels the stream on both runtimes.
- **Refused as well:** `download` with `confirmable`, whose answer is read as JSON, and a
  205, which cannot have a body. `fileResponse` without a file is 503
  `Bff.InvalidConfiguration`, unless the status is 204.
- **When the context cannot be stored** after the headers, the file is cancelled.

**Uploads**

- **Memory in workerd, measured:** 10 MiB takes 22 MiB in the isolate and 32 with the copy
  of a send, the same when sent twice. Two such files, each sent twice, take 41 and 61. So
  the ceiling and the budget stay. This was a local run, which does not enforce the 128 MB.
- **A file in tiny chunks did cost more**, about 60 MiB for 1 MiB in chunks of one byte. On
  Workers the Kit now lets the runtime fill each block of 64 KiB, and the cost is gone. So
  "30 seconds without a byte" means there 30 seconds without a full block.
- **An early refusal** is an answer on Node. A browser shows it on a slow line only after it
  has sent everything, and it is often lost when a proxy closes the connection. Local
  workerd closes the connection: Chromium showed the code, WebKit not always, Firefox a
  network error.
- **The wait for the lock** ends after 110 seconds, 10 before the reservation.
- **An action without a backend call in time** loses the file, and the call that wants it is
  503. The action itself is not cut off, because it may still have work to do.
- **A call never shortens** the time that an earlier or parallel call gave.
- **A body that differs from its declared length** is 400 `Bff.BodyIncomplete`, and `upload`
  is refused with `bodyless` too.
- **`forwardUpload` does not require a key** on an `idempotent` route: a third party cannot
  be told to send one. A malformed one is refused.
- **The comparison does not see a tenant** that the product keeps in its own part of the
  context. The guide says how the action checks it.

**Step-up**

- **A held proof is spent on a window also while one is open**, as for a JSON write. The open
  one can be too weak for the route, or end during the read. When the host limits the
  exchange or opens no window, the upload goes on with the open one.
- **A new window that has already ended**, because the clocks differ, is 503
  `Bff.InvalidConfiguration` before the read.
- **`stepUpWrite` with a file** wants an open window and never spends a proof. A file with
  `fresh`, `accountChange` or `action` is a `TypeError`: all three send a proof with the
  write.

Not verified: a deployed Worker, whose edge may change `Accept-Encoding` or the length.
