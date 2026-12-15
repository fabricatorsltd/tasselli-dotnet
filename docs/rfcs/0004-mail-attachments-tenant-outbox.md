# RFC 0004: Mail attachments and a tenant outbox dispatcher

- Status: Implemented
- Target version: 0.35.0
- Created: 2026-12-13
- Discussion: [#5](https://github.com/fabricatorsltd/tasselli-dotnet/discussions/5)
- Tracking issue: [#9](https://github.com/fabricatorsltd/tasselli-dotnet/issues/9)
- Supersedes: None
- Superseded by: None

## Summary

Tasselli 0.35.0 lets a mail carry bounded file attachments and lets a host
with one database per tenant dispatch its mail outbox. An attachment is a
closed record with a file name, an allowlisted media type and either its
bytes or a reference to a record revision the host stores; a reference is
resolved by a host port when the mail is sent and checked against the
SHA-256 pinned at enqueue, so every attempt sends the same bytes.
Attachments count toward the existing MIME and provider budgets and fail
with a clear verdict when they do not fit. The Microsoft Graph adapters
gain an opt-in large-mail flow (draft, upload sessions up to 150 MB per
file, send) for mail over the single-request ceiling. A new hosted
dispatcher runs the outbox in every database of an `ITenantDatabaseRouter`
through `TenantDatabasePasses`, as the notification dispatcher does, with
pauses keyed by database and sender and one bounded batch per pass.

## Motivation

A business application often has to mail a document it already stores: a
customer asks for a copy, a record is approved, a period closes. The
typical message carries a PDF rendering of a record revision and the same
revision as structured XML, so the recipient can read it and a program can
import it. Today a Tasselli host cannot do this:

- `docs/connected-mail.md:69-71` states that no arbitrary headers or
  attachments are accepted and that the only extra body parts are the
  bounded inline images. `OutgoingMail`
  (`src/Tasselli.Application/Mailing/MailContracts.cs:7-29`) and
  `MailOutboxItem` (`src/Tasselli.Application/Mailing/MailOutbox.cs:16-57`)
  have no attachment member.
- Faking an attachment as an inline image does not work: the composer
  accepts PNG, JPEG and GIF only (`MailInlineImage`,
  `MailContracts.cs:46-60`) and rejects an image the HTML does not
  reference, precisely because clients show it as an attachment
  (`docs/connected-mail.md:177-179`).
- A host that builds its own MIME loses the composer's header and address
  controls, the size policy and the outbox's retry and erasure semantics.
- The roadmap asks for this change in this shape: a richer request that
  stays compatible and declared bounds for attachments
  (`docs/identity-mailing-roadmap.md:17`, `:67-68`).

Documents are larger than inline images. Graph's `sendMail` takes the
whole MIME as base64 in one request bounded at 4,000,000 bytes
(`GraphMailOptions.MaximumRequestBytes`,
`src/Tasselli.Mailing.MicrosoftGraph/GraphMailTransport.cs:18`), which
leaves about 2.1 MiB of raw content per mail (`docs/connected-mail.md:196-209`).
A signed PDF with scanned pages passes that easily. Microsoft documents a
separate flow for files up to 150 MB, which this RFC adopts.

The second gap is tenancy. A host with a database per tenant writes the
outbox row in the tenant transaction with `IMailOutboxWriter.EnqueueAsync`
(`src/Tasselli.Infrastructure/Mailing/MailOutboxWriter.cs:33-44`), which
works on any context. Nothing sends it: `MailOutboxDispatcher<TContext>`
(`src/Tasselli.Infrastructure/Mailing/MailOutboxDispatcher.cs:24-33`)
reads one `IDbContextFactory<TContext>`, so it sees one database. Since
0.32.0 the notification dispatcher and the audit tenant sealer already pass
every database of the router (`NotificationDispatcher.cs:69-79`); the mail
outbox is the remaining background worker that cannot.

## Guide-level explanation

### Terms

- **Attachment:** a file sent as its own body part with
  `Content-Disposition: attachment`, as opposed to an inline image, which
  the HTML shows.
- **By value:** the attachment's bytes travel inside the request or the
  outbox row.
- **By reference:** the outbox row stores only a reference `(kind, record
  id, revision)`, the length and the SHA-256 of the bytes; the host's
  `IMailAttachmentSource` returns the bytes when the mail is sent.
- **Large mail:** a Graph mail whose base64 MIME exceeds
  `MaximumRequestBytes`, sent as a draft plus uploads plus a send call.
- **Tenant dispatcher:** the outbox dispatcher that passes every database
  of the router instead of one context.

### Send a document from the outbox

```csharp
builder.Services.AddTasselliMailOutbox<TenantDb>(options => { /* as today */ });
builder.Services.AddTasselliMailAttachments(options =>
{
    options.MaximumTotalBytes = 20 * 1024 * 1024;
});
builder.Services.AddTasselliMail(options =>
{
    options.Host = "smtp.example.test";
    options.MaximumMimeBytes = 30L * 1024 * 1024; // room for 20 MiB of files in base64
});
builder.Services.AddSingleton<IMailAttachmentSource, ReportAttachmentSource>();
builder.Services.AddTasselliTenantMailOutboxDispatcher<TenantDb>();
```

Inside the transaction that closes the period, after the PDF and the CSV
export of that report revision are stored in the same transaction:

```csharp
var item = new MailOutboxItem("reports", "report.ready", contact.Email, model)
{
    CorrelationKey = $"report:{report.Id}:{report.Revision}",
    Attachments =
    [
        MailAttachment.FromReference("R-2026-0142.pdf", "application/pdf",
            new("report.pdf", report.Id, report.Revision, pdf.Length, pdf.Sha256Hex)),
        MailAttachment.FromReference("R-2026-0142.csv", "text/csv",
            new("report.csv", report.Id, report.Revision, csv.Length, csv.Sha256Hex)),
    ],
};
await outboxWriter.EnqueueAsync(item, tenantDb, ct);
await tenantDb.SaveChangesAsync(ct);
```

The referenced bytes must be durable before the outbox row commits: store
them in the same transaction, or commit them first. The dispatcher may
claim the row a moment after the commit.

The host returns the stored bytes for a reference in the database the
dispatcher names, and nothing else:

```csharp
sealed class ReportAttachmentSource(TenantDbFactory databases) : IMailAttachmentSource
{
    public async Task<Stream?> OpenAsync(MailAttachmentRequest request, CancellationToken ct)
    {
        if (request.DatabaseIndex is not { } index) return null;
        await using TenantDb db = await databases.OpenAsync(index, ct);
        return await Reports.OpenFileAsync(db, request.Reference, ct); // null when unknown
    }
}
```

The contact receives one mail with the rendered template as its body and
two files. If the stored PDF changed after enqueue, the SHA-256 differs and
the item fails with the reason `AttachmentMismatch` instead of sending
other bytes. If the mail is too large for the sender's transport, it fails
with `MessageTooLarge`, as an oversized body does today.

### Send directly

`OutgoingMail.Attachments` takes the same records. By-value attachments go
straight to the composer; a host that sends by reference directly calls an
adapter that has an `IMailAttachmentSource` registered.

```csharp
var mail = new OutgoingMail(messageId, from, [to], subject, text, html)
{
    Attachments = [MailAttachment.FromContent("statement.pdf", "application/pdf", bytes)],
};
await transport.SubmitAsync(mail, ct);
```

A direct connected send names its database explicitly:
`IConnectedMailTransport.SubmitAsync(connectionId, databaseIndex, mail,
ct)`. Tasselli never takes it from the request that happens to run the
send. A host without a router passes null (see [Database
index](#database-index)).

### Large mail over Graph

```csharp
builder.Services.Configure<GraphMailOptions>(options =>
{
    options.LargeMessages = true;           // needs Mail.ReadWrite as well as Mail.Send
    options.MaximumMimeBytes = 60L * 1024 * 1024;
});
```

Without `LargeMessages` nothing changes: a mail over the request ceiling
fails with `MessageTooLarge`. With it, such a mail is created as a draft
in the sending mailbox, its large files are uploaded and the draft is sent.
The draft can be seen in the mailbox's Drafts folder for the seconds the
upload takes.

## Reference-level explanation

Not implemented: everything below is new unless a path is cited as
existing. Out of scope: per-connection token sources, a Graph connection
check, delegated grant lifecycle, mailbox readers and template scopes (see
[Future possibilities](#future-possibilities)).

### Current source boundaries

- Outbox envelope v1: `[1][int32 header length][JSON header][image bytes]`,
  the header binding the item id, encrypted through `IBinarySecretProtector`
  under the scopes `outbox/model/v1` and `outbox/rendered/v1`
  (`MailOutboxEnvelope.cs:11-27`), with a 16 MiB plaintext cap
  (`ISecretProtector.cs:30`); `MaximumPayloadBytes` defaults to 12 MiB
  within 6 to 16 MiB (`MailOutbox.cs:444`, `:480`). A 0.34.0 dispatcher
  claims only `Pending` and expired `Leased` rows
  (`MailOutboxDispatcher.cs:416-434`), sweeps expired `Submitting` rows to
  `UnknownOutcome` (`:479-545`) and, with `ResendUnknownOutcome`, back to
  `Pending` (`:1019`); a `Failed` row has its payloads cleared (`:1057`).
- Connections: `IMailConnectionAuthority.ResolveAsync(connectionId,
  capability, ct)` and `IConnectedMailTransport.SubmitAsync(connectionId,
  mail, ct)` take no tenant (`MailConnections.cs:55-83`). `MailConnection`
  and `MailAccessToken` carry no database (`:37-52`, `:106-124`), and
  `MailMessageComposer.RequireToken` matches a token to a connection by id,
  revision and audience only (`MailMessageComposer.cs:143-164`).

### Public API

Records, the port, options and the exception live in
`Tasselli.Application`, namespace `Tasselli.Application.Mailing`, with no
dependency on MimeKit or on the tenancy package.

```csharp
/// <summary>
/// A file sent with Content-Disposition: attachment. A class, not a
/// record: ImmutableArray equality compares references.
/// </summary>
public sealed class MailAttachment
{
    public const int MaximumCount = 10;
    public const int MaximumFileNameLength = 120;
    public const int MaximumStoredContentBytes = 8 * 1024 * 1024; // by value
    public const long MaximumContentBytes = 150_000_000;          // one file

    public static MailAttachment FromContent(
        string fileName, string mediaType, ImmutableArray<byte> content);
    public static MailAttachment FromReference(
        string fileName, string mediaType, MailAttachmentReference reference);

    public string FileName { get; }
    public string MediaType { get; }
    public ImmutableArray<byte> Content { get; } // default when by reference
    public MailAttachmentReference? Reference { get; }
    public long Length { get; }                  // either form

    public override string ToString() => "[mail attachment]";
}

/// <summary>A stored record revision; Sha256 is 64 lower-case hex.</summary>
public sealed record MailAttachmentReference(
    string Kind, string RecordId, string Revision, long Length, string Sha256)
{
    public override string ToString() => "[mail attachment reference]";
}

/// <summary>DatabaseIndex: see "Database index".</summary>
public sealed record MailAttachmentRequest(
    MailAttachmentReference Reference,
    short? DatabaseIndex,
    Guid? OutboxItemId,
    string? AppId);

public interface IMailAttachmentSource
{
    /// <summary>
    /// The bytes of the referenced revision in the named database, or null
    /// when that database holds no such revision. Never look the reference
    /// up in another database. The caller disposes the stream.
    /// </summary>
    Task<Stream?> OpenAsync(
        MailAttachmentRequest request, CancellationToken cancellationToken);
}

public enum MailAttachmentFailure
{
    NotAllowed, Missing, Mismatch, TooLarge, Unavailable,
}

public sealed class MailAttachmentException(MailAttachmentFailure failure)
    : Exception("Mail attachment failed: " + failure)
{
    public MailAttachmentFailure Failure { get; } = failure;
}

public sealed class MailAttachmentOptions
{
    /// <summary>Extra media types and their allowed file extensions.</summary>
    public IDictionary<string, string[]> AdditionalMediaTypes { get; }

    // 1 to 150,000,000
    public long MaximumTotalBytes { get; set; } = 6 * 1024 * 1024;

    // Per node, referenced bytes; MaximumTotalBytes to 4 GiB
    public long MaximumInFlightBytes { get; set; } = 256L * 1024 * 1024;

    // 1 s to 5 min
    public TimeSpan SourceTimeout { get; set; } = TimeSpan.FromSeconds(30);
}

/// <summary>
/// The database of the item being dispatched, for the renderer and the
/// locale resolver only; null outside a dispatch.
/// </summary>
public static class MailDispatchContext
{
    private static readonly AsyncLocal<Holder?> Ambient = new();

    public static short? DatabaseIndex => Ambient.Value?.Index;

    // Begin sets a new holder; dispose clears holder.Index, so a captured
    // ExecutionContext reads null after the item.
    internal static IDisposable Begin(short? index);

    private sealed class Holder
    {
        public short? Index;
    }
}

// Changed signatures (MailConnections.cs:55-83); databaseIndex as defined
// under "Database index".
public interface IMailConnectionAuthority
{
    Task<MailConnection?> ResolveAsync(
        string connectionId,
        short? databaseIndex,
        MailCapability capability,
        CancellationToken cancellationToken);

    Task EnsureCurrentAsync(
        MailConnection connection,
        MailCapability capability,
        CancellationToken cancellationToken);
}

public interface IConnectedMailTransport
{
    Task<MailSubmission> SubmitAsync(
        string connectionId,
        short? databaseIndex,
        OutgoingMail message,
        CancellationToken cancellationToken = default);
}
```

`ConnectedMailTransport` resolves the connection through the authority
(`src/Tasselli.Mailing/ConnectedMailTransport.cs:28-32`), so it passes the
index on, and `ConnectedMailConnectionVerifier`
(`ConnectedMailConnectionVerifier.cs:26-30`) gains the same parameter.
`EnsureCurrentAsync` needs none: it reads `MailConnection.DatabaseIndex`.
The authority must look the id up only in the named database and set
`MailConnection.DatabaseIndex` to it. The transport refuses a connection
whose index differs from the one it asked for with
`MailFailure.InvalidConfiguration`, not the `Unavailable` of an unknown id
(`:33-35`): the authority answered, but wrongly, which is a host bug. The
default classifier retries it until `MaxAttempts`, which is intended: a
fixed authority lets queued mail go out.

Members added to existing types, each init-only and null by default:

| Type | Member | Set by |
| --- | --- | --- |
| `OutgoingMail`, `MailOutboxItem` | `ImmutableArray<MailAttachment> Attachments`, empty | the caller |
| `MailConnection` | `short? DatabaseIndex` | the authority, from the database it read the connection in |
| `MailAccessToken` | `short? DatabaseIndex` (constructor parameter) | the token source, copied from the connection |
| `MailOutboxEntry`, `MailFailureContext` | `short? DatabaseIndex` | the dispatcher, from the row's database |

`MailMessageComposer.RequireToken` also requires `token.DatabaseIndex ==
connection.DatabaseIndex`, and the guide tells token sources to key their
cache on `(database index, connection id, revision)`. Without that, a cache
keyed by connection id alone hands tenant A's token to tenant B once ids
repeat across databases. The `MailAccessToken` constructor gains the
parameter, a breaking change for host token sources that the changelog's
migration note covers (0.x allows it).

Existing constructors, deconstruction and the redacted `ToString` of
`OutgoingMail` and `MailOutboxItem` do not change, and a mail without
attachments keeps its MIME byte for byte. `MailAttachment` has no public
constructor, so the only shapes are the two factories: exactly one of
`Content` and `Reference` is set. An explicit `null` or default array fails
the send, as for `InlineImages`. `FromContent` wraps the caller's array
without a copy.

In `Tasselli.Mailing`, `MailMessageComposer.Create(OutgoingMail,
MailAttachmentPolicy)` is added; the existing overload uses
`MailAttachmentPolicy.Default`. `Create` accepts by-value attachments only
and throws `ArgumentException` for a reference, so a custom transport that
composes by itself cannot send an unverified file.
`MailAttachments.ResolveAsync(OutgoingMail, IMailAttachmentSource?,
MailAttachmentPolicy, short? databaseIndex, ct)` turns references into
verified content; the Tasselli adapters call it before composing.

### Media types and file names

The default allowlist, with the extensions a file name must end with:

| Media type | Extensions | Format check |
| --- | --- | --- |
| `application/pdf` | `.pdf` | starts with `%PDF-` |
| `application/xml`, `text/xml` | `.xml` | none, never parsed |
| `text/plain` | `.txt` | none |
| `text/csv` | `.csv` | none |
| `image/png`, `image/jpeg` | `.png`; `.jpg`, `.jpeg` | the signatures the inline images check |

The format check catches a caller that labels the wrong file; it is not a
safety control, since a PDF that starts with `%PDF-` can still carry
JavaScript. The media type is compared ignoring case and written
lower-case. Tasselli writes `charset=utf-8` on every `text/*` type and no
other parameter; a host cannot choose another charset. A host adds types
through `MailAttachmentOptions.AdditionalMediaTypes`, each with at least
one extension. The start fails when an added type has parameters, is not a
`type/subtype` token, or is one Tasselli refuses outright because a client
may run or render it as active content: `text/html`,
`application/xhtml+xml`, `image/svg+xml`, `application/javascript`,
`text/javascript`, any `message/*` or `multipart/*`, and
`application/octet-stream`. Archive types may be added; Tasselli never
opens them.

The allowlist does not make a file harmless to its reader. The guide names
the risks that stay with the product: a CSV cell that starts with `=`,
`+`, `-` or `@` runs as a formula in a spreadsheet (formula injection); an
XML file opened in a browser can run script through a stylesheet; a PDF can
carry JavaScript. Tasselli sends the bytes the product produced and does
not sanitize them.

A file name is checked in this order:

- a lone surrogate is refused before normalization, then the name is
  normalized to NFC;
- 1 to 120 characters, ending with an extension listed for its type,
  compared ignoring case;
- no character of the Unicode categories Cc, Cf, Zl, Zp, Co or Cs and no
  noncharacter (U+FDD0 to U+FDEF and every code point ending in FFFE or
  FFFF). Cf covers the bidirectional controls and the zero-width
  characters, so `report\u202Efdp.exe` cannot pass as a PDF;
- none of `/ \ : * ? " < > |`;
- does not start with `.` or a space and does not end with `.` or a space;
- its stem, the part before the first dot, is not a reserved device name
  ignoring case: `CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `COM0`
  to `COM9`, `LPT0` to `LPT9`, and `COM` or `LPT` followed by a
  superscript 1, 2 or 3;
- unique within the message under `OrdinalIgnoreCase`.

Non-ASCII names are written with RFC 2231 parameter encoding in both
`Content-Disposition: attachment; filename*=` and `Content-Type; name*=`;
an ASCII name is quoted. Every attachment uses base64 transfer encoding,
text and XML included, so line length and dot-stuffing never change its
bytes. The disposition is always `attachment`, no `Content-ID`,
`Content-Description` or other header is written, and there is no member
through which a caller could set one.

### MIME structure and budgets

Without attachments the tree is unchanged. With attachments the root is
`multipart/mixed`: its first part is the tree of today (text, or
`multipart/alternative` with the related HTML and images), followed by one
part per attachment in the given order.

Bounds, checked in this order before any token request or network call:

1. At most 10 attachments. Inline images keep their own, separate limit of
   10, so a mail can carry 10 of each.
2. Each attachment at most `MaximumContentBytes` (150,000,000), and all of
   them together at most `MailAttachmentOptions.MaximumTotalBytes`
   (6 MiB by default). Inline images keep their own 4 MiB.
3. The complete MIME against the transport's `MaximumMimeBytes`, the
   connection's ceiling and, for SMTP, the server's `SIZE`, as today.
   Base64 with CRLF adds about 37 %, so the 10 MiB default MIME budget
   holds about 7.3 MiB of raw attachments; the 6 MiB default leaves about
   1.8 MiB for bodies and images.
4. For Graph, the request ceiling, or the large-mail flow below.

`AddTasselliMailAttachments` fails the start when the base64 size of
`MaximumTotalBytes` (`4 * ceil(n / 3) * 78 / 76`) exceeds the
`MaximumMimeBytes` of a registered Tasselli transport (SMTP, Graph or
Gmail). A connection ceiling or a server `SIZE` can still be lower and is
checked per mail.

A failure in 1, 2 or the shape rules is `ArgumentException` for a direct
send and `MailAttachmentException(NotAllowed)` from the outbox writer and
the resolver; 3 and 4 are `MailSubmissionException` with
`MessageTooLarge`, so the existing classifier fails the item and does not
retry it. Nothing is truncated, split or sent without the file.

### Resolving a reference

The reference fields: `Kind` 1 to 64 of `[a-z0-9.-]`; `RecordId` 1 to 128
of `[A-Za-z0-9._:-]`; `Revision` 1 to 64 of the same alphabet; `Length` 1
to `MaximumContentBytes`; `Sha256` exactly 64 of `[0-9a-f]`. They are
validated when the item is enqueued.

The dispatcher resolves references after rendering and before the item
moves to `Submitting`, in `MailFailureStage.Prepare`, so a resolution
failure is never an unknown outcome. `MailAttachments.ResolveAsync` first
reserves the item's whole referenced length from the node's in-flight
budget in one step (below), then, for each reference:

1. Calls `OpenAsync` with the reference, the item's database index (see
   [Database index](#database-index); never a value from the envelope),
   the item id and the app id.
2. Reads at most `Length + 1` bytes into one buffer of `Length` bytes while
   hashing them. `SourceTimeout` covers the open call and the whole read.
3. Compares the length and then the digest.
4. Applies the format check and the bounds again on the resolved bytes.

| Outcome | Exception | Default verdict |
| --- | --- | --- |
| No source registered | `Missing` | Fail, `AttachmentMissing` |
| `OpenAsync` returns null on the item's first attempt | `Missing` | Retry once, `AttachmentMissing` |
| `OpenAsync` returns null on a later attempt | `Missing` | Fail, `AttachmentMissing` |
| More or fewer bytes than `Length`, or another digest | `Mismatch` | Fail, `AttachmentMismatch` |
| Bounds or the format check fail on the resolved bytes | `TooLarge` or `NotAllowed` | Fail, `AttachmentTooLarge` or `AttachmentNotAllowed` |
| The source throws, or `SourceTimeout` passes | `Unavailable`, the error as inner exception | Retry, `AttachmentUnavailable` |

`DefaultMailFailureClassifier` gains these cases ahead of its stage rules.
The referenced bytes must be durable before the outbox row commits; the
one retry of `Missing` covers a host that commits them just after, or a
read replica that lags. After that, a missing or changed revision never
becomes right by waiting, so it fails instead of spending `MaxAttempts`.
The source's own exception is never stored or logged, only its type.

Because the rendered envelope holds no attachment bytes (next section),
every attempt resolves again and the digest pins the bytes: a retry, a
`ResendUnknownOutcome` resend or a `RequeueUnknownAsync` sends exactly the
bytes that were pinned at enqueue, or nothing. By-value attachments are
read from the model envelope, which is never rewritten except by the
erasure, which keeps them.

**Memory.** Verifying before sending means holding the file: streaming
from the source while hashing would detect a mismatch only after the bytes
had left. Resolution makes one buffer of `Length` per file and wraps it with
`ImmutableCollectionsMarshal.AsImmutableArray`, without a second copy; the
composer's `MimePart` reads it through a read-only `MemoryStream`, and SMTP
and Gmail stream the MIME as today. Graph adds a base64 copy of the whole
MIME on the single-request path (`GraphSendMail.cs:59-76`), about 1.37
times the files; the large flow adds only the draft's base64 (within
4 MB) and one `UploadChunkBytes` slice at a time.

The dispatchers run up to `Parallelism` items (single database) or
`DatabaseParallelism` times `Parallelism` items (tenant dispatcher, up to
4,096) at once, so the per-item bound alone is not enough.
`MailAttachmentOptions.MaximumInFlightBytes` (256 MiB by default) is a
node-wide budget for referenced bytes, shared by both dispatchers and by
direct sends through the Tasselli adapters. By-value bytes are not in it:
they are decrypted with the envelope before any reservation
(`MailOutboxDispatcher.cs:605-618`) and stay bounded, as today, by
`MaximumPayloadBytes` times the items in flight.

- **One step.** An item reserves the sum of its references' `Length` at
  once, before the first `OpenAsync`; it never holds part of the budget
  while waiting for the rest. A zero-byte reservation (no references) is
  always granted and never queues behind a waiting item.
- **First refusal, then FIFO.** When a reservation does not fit, the item
  is queued and no later reservation is granted until the queued ones fit,
  in order, so small items cannot starve a large one. A dispatcher item
  waits at most until half its remaining lease; then it is released to
  `Pending`, due after `PollInterval`, without spending an attempt, as a
  paused sender is (`ReleaseAsync`, `MailOutboxDispatcher.cs:890-900`).
  The node remembers the released item's id, and when it claims that item
  again its reservation goes back to the head of the queue. To make the
  half-lease wait long enough to bound starvation, the `Lease` validation
  (`MailOutbox.cs:462`, today `2 * SubmitTimeout + MaxClockSkew`) becomes
  `Lease >= 2 * SubmitTimeout + MailAttachment.MaximumCount *
  SourceTimeout + MaxClockSkew`; with the defaults (60 s, 10 x 30 s,
  30 s) that is 7.5 minutes, so the 5-minute default `Lease` rises to 10
  minutes, a change the migration note lists. A direct send waits at most
  `SourceTimeout`, then fails with `MailFailure.Unavailable`.
- **Too large for the budget.** Option validation requires
  `MaximumInFlightBytes` to be at least `MaximumTotalBytes`, so a valid
  item always fits an empty budget; an item that would not fails at once
  with `AttachmentTooLarge` instead of waiting.
- **Release.** The reservation is released in a `finally` that covers a
  thrown error, a cancellation, a lost lease and every path that ends in
  `UnknownOutcome`, after the transport returns or throws; each path has a
  test.

### Database index

Every port that can touch tenant data gets the item's database index. It is
defined in one place:

| Host | Index passed and written to the v2 header |
| --- | --- |
| No `ITenantDatabaseRouter` registered | null, on both sides |
| A router, single-database dispatcher | `router.AccountDatabase.Index` (0 for `SingleTenantDatabaseRouter`, `SingleTenantDatabaseRouter.cs:54-60`) |
| A router, tenant dispatcher | the index of the database the pass reads |
| A direct send | the value the caller passes, null by default |

The source, the authority and `RequireToken` see the same value, and the
dispatcher compares it with the v2 header's `database`.

### Outbox envelope v2

The model envelope gets a second version; the rendered and preview
envelopes do not change.

```text
v1: [1][int32 header length][JSON header][image bytes]
v2: [2][int32 header length][JSON header][image bytes][attachment bytes]
```

The v2 header is the v1 header plus `database`, the index of the
database the row was written to (null on a host without a router), and an
`attachments` array, in order. A by-value entry is `{"name", "type",
"length"}` and its bytes follow the images; a by-reference entry is
`{"name", "type", "ref": {"kind", "id", "revision", "length", "sha256"}}`
and has no bytes. The reader accepts both versions, applies the same
length checks to the trailing bytes and still requires the bound item id
and routing columns. The protection scopes stay `outbox/model/v1` and
`outbox/rendered/v1`: the scope names the key purpose, the first byte names
the layout, so `ProbeKeyRingAsync` and key rotation are unchanged.

When an `ITenantDatabaseRouter` is registered, the writer asks
`IndexOfAsync` for the caller's context and refuses an item with
attachments when it answers null, as the notification writers refuse. Both
dispatchers compare `database` with the item's index as defined above and
treat a difference as an unreadable payload (`PayloadUnreadable`, fail): a
payload copied between databases, where the item id alone could in theory
repeat, is never sent, and no reference is resolved in the wrong database.

The writer emits v1 when the item has no attachments and v2 otherwise.
That is not a compatibility path for 0.34.0 nodes but a way to keep
in-flight mail: rows queued before and during the upgrade stay v1, and a
v1 row carries nothing that the database check protects.

**Mixed versions.** A v2 row never takes a state a 0.34.0 node acts on.
One new state is not enough: an old node also claims an expired `Leased`
row and, with `ResendUnknownOutcome`, sweeps an expired `Submitting` row
back to `Pending` (see [Current source
boundaries](#current-source-boundaries)). A v2 row therefore moves through
three stored values of the state column, 8 to 10, that are not public
`MailOutboxState` members: queued (as `Pending`), claimed (as `Leased`)
and sending (as `Submitting`). The 0.35.0 claim, sweep, release, retry,
requeue, cancel, supersede and maintenance statements include them, and
`MailOutboxEntry.State` and `MailOutboxFilter.State` report and match them
as `Pending`, `Leased` and `Submitting`. Terminal states are shared. The
column is an integer, so no migration follows. A 0.34.0 node never claims,
sweeps or resends such a row, so mail with attachments is not lost on a
mixed cluster; it waits until a 0.35.0 dispatcher runs. Upgrading every
dispatcher first remains the guidance, so that such mail is not delayed.

The upgrade note also says, for the mixed window:

- run subject erasure only on 0.35.0 nodes: the 0.34.0 erasure selects
  queued rows by public state (`MailErasure.cs:72-78`, `:487-575`), skips
  rows in states 8 to 10 and still reports success;
- a 0.34.0 writer supersedes only `Pending` rows
  (`MailOutboxWriter.cs:155-160`), so it does not supersede a state-8 row
  with the same key;
- a 0.34.0 `QueryAsync` shows the raw value 8, 9 or 10, and its
  `CancelAsync` returns false for such rows (`EfMailOutbox.cs:88`).

Every state comparison in the mail stores goes through one internal helper
(for example `OutboxStates.Pending` = {0, 8}, `Leased` = {1, 9},
`Submitting` = {2, 10}), and a test scans the mail store sources and fails
on a raw `MailOutboxState.Pending`, `Leased` or `Submitting` comparison
outside it.

The private values are time-boxed: 0.36.0 maintenance rewrites 8 to 0, 9 to
1 and 10 to 2, and the helper drops them.

The writer checks `MaximumStoredContentBytes` (8 MiB) for the by-value
bytes of one item, then, as today, the whole envelope against
`MaximumPayloadBytes`. With the 12 MiB default an item can hold the 1 MiB
model, 4 MiB of images and about 7 MiB of by-value files; anything larger
goes by reference. `MaximumPayloadBytes` keeps its 16 MiB cap, which is the
protector's plaintext cap, and the option bounds do not change.

`MailErasure.CopyAsync` round-trips the new `Attachments` member of
`ModelContent`, so removing an erased subject's address from another
recipient's mail keeps its attachments. An erasure that deletes or nulls a
row's payload removes its by-value bytes with it. The erasure does not
read or redact file names or by-value bytes: a file in another recipient's
queued mail that mentions the erased subject is kept until that row is sent
and purged by `CompletedRetention`. Referenced bytes belong to the host and
are erased by the host's own stage.

The preview store is unchanged: `MailPreviewCapture` stores the rendered
body only, and the preview neither lists nor holds attachments, since a
file name can carry personal data the preview's leak check does not see.

### Graph large mail

Two options on `GraphMailOptions`, read by the connected transport and the
app-only sender alike:

| Option | Default | Rule |
| --- | --- | --- |
| `LargeMessages` | `false` | needs `Mail.ReadWrite` in addition to `Mail.Send` |
| `UploadChunkBytes` | 3,932,160 | a multiple of 327,680, at most 3,932,160 |

Microsoft asks only that each range stay under 4 MB; the 320 KiB multiple
is our choice.

The switch rule: when `4 * ceil(mime / 3)` fits `MaximumRequestBytes`, the
mail goes through `sendMail` exactly as today, whatever its attachments.
Otherwise, without `LargeMessages`, it fails with `MessageTooLarge` and the
`ProviderRequest` limit kind, as today. With `LargeMessages`, the whole
MIME must still fit `MaximumMimeBytes` and the connection ceiling, and the
transport runs these steps, re-checking authority before the first write as
`admit` does now:

1. **Leftovers.** List drafts of the mailbox whose `internetMessageId`
   equals the mail's Message-ID (`GET users/{id}/mailFolders/drafts/messages`
   with `$filter` and `$select=id`, at most 5) and delete them. Then look
   for the same Message-ID in Sent Items; if found, an earlier attempt sent
   the mail, and the transport returns a `MailSubmission` without sending
   again. `ProviderMessageId` stays null: a Graph message id is longer than
   the 64 characters the delivery log maps (`MailDeliveryLog.cs:77`); the
   `request-id` of the lookup is reported instead. This check is best
   effort only: Exchange copies a sent mail to Sent Items asynchronously
   and may keep it in the Outbox folder for a while, so a miss proves
   nothing and the outbox's duplicate warning for `ResendUnknownOutcome`
   still applies.
2. **Draft.** Compose the MIME without the attachments that go by upload
   and `POST users/{id}/messages` with `Content-Type: text/plain` and the
   base64 body, within `MaximumRequestBytes`. Attachments stay in the draft
   MIME, smallest first, while the request fits. The 201 response must
   carry `isDraft` true and the expected `internetMessageId`; otherwise the
   draft is deleted and the mail fails with `Rejected` and the fixed
   `ProviderErrorCode` `DraftMessageIdMismatch`, which the default
   classifier fails without retry (`MailOutbox.cs:343-346`), since the same
   mailbox would do it again.
   Exchange stores the draft as an item and rebuilds the MIME when it
   sends, so the layout differs from the single-request path; the headers
   the composer writes are expected to survive, which the contract test
   checks.
3. **Files.** Each remaining attachment is added with `POST
   .../messages/{draft}/attachments` (a `fileAttachment` with
   `contentBytes`) when that JSON request fits `MaximumRequestBytes`, or
   otherwise through `POST .../attachments/createUploadSession` with
   `attachmentType` `file`, the name, the size and the media type, then
   `PUT` byte ranges of `UploadChunkBytes` in order to the returned
   `uploadUrl` until the final 201.
4. **Send.** `POST users/{id}/messages/{draft}/send`; 202 is acceptance and
   is reported with the `request-id`, as `sendMail` is.

The `uploadUrl` is pre-authenticated. The transport accepts it only when it
is an absolute https URL on `outlook.office.com` with no user info (or, with
`AllowUnencryptedLoopback`, the loopback host of the configured root),
sends no `Authorization` header to it, follows no redirect, never logs or
stores it, and deletes the session when a later step fails. The URL's query
carries the session token. The `HttpClient` metrics and traces of .NET
record `url.full` with the query redacted by default; Tasselli relies on
that default, says in the guide that a host must not turn it off
(`System.Net.Http.DisableUriRedaction`), and a test checks that the token
does not reach an `Activity` tag.

Outcome classification, which keeps the transport contract that every
failure other than `UnknownOutcome` means the mail was not sent:

| Failure in | Classified as | Cleanup |
| --- | --- | --- |
| Steps 1 to 3, a 401, 403, 413 or 429, or another 4xx except 408 | today's mapping (`AuthenticationRequired`, `AccessDenied`, `MessageTooLarge`, `Throttled` with `Retry-After`, `Rejected`) | delete the draft, best effort |
| Steps 1 to 3, a 408, any 5xx, a redirect, a timeout or a lost connection | `Unavailable`, never `UnknownOutcome`: nothing is sent until step 4 | delete the draft, best effort |
| Step 3, the documented minimum-size refusal | `Rejected` with the provider code | delete the draft |
| Step 4, an HTTP error status | today's mapping | delete the draft, best effort |
| Step 4, a timeout or a lost connection | `UnknownOutcome` | none: the draft may be in flight |

This is stricter than today's single request in one respect: a timeout
before step 4 is retried instead of left unknown. A crash in the middle
leaves the item `Submitting`; the lease sweep marks it `UnknownOutcome`
(`MailOutboxDispatcher.cs:479`), and with `ResendUnknownOutcome` the next
attempt starts at step 1, which removes the orphan draft and finds a mail
that was in fact sent. A draft whose item never runs again (failed for
good or abandoned, and whose delete also failed) stays in the mailbox;
the guide shows how to find such drafts by the outbox's Message-ID domain.

The outbox's `SubmitTimeout` bounds the whole flow (5 seconds to 10
minutes), and `TimeoutMilliseconds` bounds each request. A 150 MB file is
about 39 requests; at 50 Mbit/s the upload takes about 25 seconds, so a
host that sends such files raises `SubmitTimeout` and, with it, `Lease`.
The mailbox's own maximum send size still applies (Exchange Online lets
administrators set up to 150 MB); a refusal is `MessageTooLarge` or
`Rejected` and is not retried.

SMTP, connected SMTP and the Gmail sender need no new flow: attachments are
part of the MIME, which the MIME budget and the server's `SIZE` (SMTP) or
the 35 MiB media upload (Gmail) already bound.

### Tenant dispatcher

```csharp
public static IServiceCollection AddTasselliTenantMailOutboxDispatcher<TContext>(
    this IServiceCollection services,
    Action<MailOutboxTenantDispatcherOptions>? configure = null)
    where TContext : DbContext;

public sealed class MailOutboxTenantDispatcherOptions
{
    public int DatabaseParallelism { get; set; } = 4;                    // 1 to 256
    public TimeSpan IdleInterval { get; set; } = TimeSpan.FromSeconds(30); // PollInterval to 1 day
}

public interface ITenantMailOutbox
{
    /// <summary>
    /// Every IMailOutbox operation on one database, EnqueueAndSaveAsync
    /// included: it saves in a context the router opens on that database.
    /// </summary>
    IMailOutbox For(TenantDatabase database);
}
```

It registers an internal `MailOutboxTenantDispatcher` hosted service, the
work hint `TenantDatabaseWorkHintInterceptor<MailOutboxRecord>` on
`TContext` (a second context type gets it through
`AddTasselliTenantMailOutboxWorkHint<TOther>()`, as notifications do), and
`ITenantMailOutbox`. It requires `ITenantDatabaseRouter` and
`RequireTenantDatabaseAccess(Application)`, and reuses
`MailOutboxOptions`: `BatchSize`, `Parallelism`, `Lease`, back-off,
retention and `PollInterval` (the passes' `MinimumInterval`). The start
fails when `AddTasselliMailOutboxDispatcher<T>` is also registered, since
the router lists the account database too and two loops would pass it.

The claim, render, resolve, submit and mark code of
`MailOutboxDispatcher<TContext>` moves to an internal worker that takes a
context opener and a database index; the single-database dispatcher passes
its factory and a null index, and its behaviour does not change. A pass
over one database:

1. Opens contexts with `router.OpenAsync(database, Application)`; checks
   once per index that the model maps the outbox and logs and skips a
   database that does not.
2. Sweeps expired `Submitting` rows, claims at most `BatchSize` due items
   and processes them with `Parallelism`, as `DispatchOnceAsync` does.
3. Runs the maintenance of that database when its own `MaintenanceInterval`
   is due, tracked per index as `NotificationDispatcher` tracks
   `_maintenanceDue`.
4. Reports work when it claimed at least one item.

One batch per pass, and passes ordered by due time then index, give each
due database a turn before a busy one runs its next batch. With `D`
databases due at once, a database waits at most `ceil(D /
DatabaseParallelism)` batch durations for its turn, however many mails
another tenant has queued. One batch lasts at most about `ceil(BatchSize /
Parallelism)` times `SubmitTimeout` (10 items, `Parallelism` 1 and 60
seconds give 10 minutes in the worst case, when every submission times
out), plus the rendering and the source calls. A database whose pass throws
is skipped for the passes' `FailureDelay`; per-item back-off is unchanged.

**Tenant context.** The database index is passed explicitly wherever a
signature allows it: `MailAttachmentRequest.DatabaseIndex`,
`MailOutboxEntry.DatabaseIndex` (the locale resolver, the renderer and the
observer get the entry), `MailFailureContext.DatabaseIndex`, the
`databaseIndex` parameter of `IMailConnectionAuthority.ResolveAsync` and
`IConnectedMailTransport.SubmitAsync`, then `MailConnection.DatabaseIndex`,
which the token source copies into the token. The only ambient value is
`MailDispatchContext.DatabaseIndex`, for a renderer or locale resolver
that opens the database itself without reading the entry. It follows the
holder pattern of
`AccessContextAccessor`
(`src/Tasselli.Authentication/AccessContextAccessor.cs:20`):
an `AsyncLocal<Holder?>` whose holder the worker clears when the item
ends, so an `ExecutionContext` captured during the item (a timer, a
fire-and-forget task) reads null afterwards instead of a stale index. The
setter is internal. Both dispatchers set it to the item's index as defined
under [Database index](#database-index); direct sends leave it null.
Connection ids are only unique within a database: an authority
that finds no index, or no such connection in that database, returns null
and the send fails as an unknown connection does today
(`MailFailure.Unavailable`, `ConnectedMailTransport.cs:33-35`). The
authority sets `MailConnection.DatabaseIndex` to the database it read, and
`RequireToken` refuses a token of another database (see [Public
API](#public-api)).

**Pauses.** The pause dictionary moves from a key of sender to a key of
`(database index, sender)`, per node and in memory, as today. A pause for
the system transport (sender null) is shared by every database, because
all of them use the same mailbox; a pause for a connection holds only that
tenant's connection.

**Erasure.** `AddTasselliTenantMailErasure()` runs the mail erasure steps
on each database of the router and reports one entry per database index
under the store name `tasselli.mail`, so the report has the same shape for
every subject; a database that fails is reported `Failed` and the next one
still runs, as `EfNotificationErasure` does.

### Observability

A meter `Tasselli.Mailing` with counters
`tasselli.mail.outbox.claimed`, `tasselli.mail.outbox.completed` (tag
`state`), `tasselli.mail.outbox.sender_paused`,
`tasselli.mail.attachments.resolved` and `tasselli.mail.attachments.failed`
(tag `reason`), `tasselli.mail.graph.large_messages` (tag `outcome`) and
`tasselli.mail.graph.drafts_deleted`, and a histogram
`tasselli.mail.attachments.bytes`. Tags are bounded enums and transport
names; none carries a database index, a tenant, a sender, an address, a
reference or a file name. `LoggerMessage` logs carry the item id, the
database index (the existing passes already log it), the attempt, the
state and exception types.

### Errors

No HTTP surface is added, so no `Error` code or `ErrorHttpStatus` mapping
changes. Failure reasons stored on the row and passed to the observer are
`AttachmentNotAllowed`, `AttachmentMissing`, `AttachmentMismatch`,
`AttachmentTooLarge` and `AttachmentUnavailable`, next to the existing
ones (`MailOutbox.cs:338-376`). `MailFailure` gains no value, so custom
classifiers that switch on it keep their behaviour.

### Breaking changes

Tasselli is 0.x, so this RFC takes the clean shape and lists what breaks
in the changelog's migration note:

- `IMailConnectionAuthority.ResolveAsync` and
  `IConnectedMailTransport.SubmitAsync` gain a `short? databaseIndex`
  parameter after the connection id.
  Migration: a host without a router passes null and ignores it in its
  authority; a host with tenant databases looks the connection up only in
  the named database and sets `MailConnection.DatabaseIndex`. A custom
  `IConnectedMailTransport` adds the parameter and passes it on;
- the `MailAccessToken` constructor gains `databaseIndex`, and
  `RequireToken` refuses a token whose database differs from the
  connection's; token sources key their cache on `(database index,
  connection id, revision)`;
- the dispatcher's pause key and the new `DatabaseIndex` members on
  `MailConnection`, `MailOutboxEntry` and `MailFailureContext`;
- `IConnectedMailConnectionVerifier.VerifyAsync(connectionId, ct)`
  (`MailConnectionVerification.cs:15-21`) gains the same parameter;
- a tenant authority that does not set `MailConnection.DatabaseIndex`
  fails every connected send with `InvalidConfiguration`, retried until
  `MaxAttempts`, so the migration note puts it first;
- moving from the single-database dispatcher to the tenant dispatcher in a
  rolling deploy runs two loops on the account database while old and new
  nodes coexist: the start check sees one process only. Claims stay
  conditional, so nothing is sent twice, but the account database is
  passed twice as often until the old nodes stop.

### Persistence

No table or column changes: attachments live inside the encrypted
payload, and the tenant dispatcher uses the existing outbox mapping in each
tenant context. Hosts generate no migration for this RFC. A host that
dispatches tenant databases applies `MailOutboxConfiguration` and the
marker mapping to its tenant context.

### Test plan

- Unit: the factories and their exactly-one rule; media type and extension
  rules; each refused Unicode category, noncharacters and a lone surrogate
  before NFC; the stem before the first dot, `CONIN$`, `CONOUT$` and the
  superscript device names; `OrdinalIgnoreCase` duplicates; RFC 2231
  output for non-ASCII names; `charset=utf-8` on text types; reference
  validation; options start checks, the refused host media types and the
  `MaximumTotalBytes` against `MaximumMimeBytes` check included.
- Tokens: `RequireToken` refuses a token of another database; a cached
  token for connection `c1` in database 1 is not used for `c1` in
  database 2.
- Composer: the `multipart/mixed` tree with text only, with both bodies,
  with images; a mail without attachments byte-identical to 0.34.0; base64
  for text parts; no caller-controlled header reaches the output; the PDF
  and image signature checks.
- Size: a golden table of raw sizes against SMTP, Gmail and Graph budgets,
  equality accepted, `SizeViolation` set, no token requested before a size
  failure.
- Resolution: missing, short, long, wrong digest, a source that throws, one
  that hangs past `SourceTimeout` while opening and one that stalls while
  reading, one that returns a non-seekable stream; the database index
  passed is the row's; a mismatch fails without retry; `Missing` retried
  once on the first attempt and failed on the second.
- Memory: the in-flight budget shared by both dispatchers and direct sends;
  one-step reservation; first refusal blocking later small items until the
  queued one fits; a dispatcher item released without spending an attempt;
  a direct send failing `Unavailable` after `SourceTimeout`; release after
  a throw, a cancellation, a lost lease and each `UnknownOutcome` path; the
  start check of `MaximumInFlightBytes`; one buffer per resolved file
  (allocation test).
- Envelope: v1 rows still read and sent; v2 round trip with mixed forms;
  truncated trailing bytes, a forged length and an item id swap all
  unreadable; a v2 payload whose `database` differs from the row's
  database fails in both dispatchers, with `AccountDatabase.Index` used
  by the single-database dispatcher when a router exists and null without
  one; the writer refuses attachments
  when the router answers no index; the erasure rewrite keeps attachments;
  the key ring probe over v1 and v2.
- Mixed versions: a 0.34.0 dispatcher, run from the previous package in a
  test, never claims, sweeps or resends a v2 row in any of the three
  private states, including an expired claim and an expired sending row
  with `ResendUnknownOutcome`; `QueryAsync` reports them as `Pending`,
  `Leased` and `Submitting`.
- Dispatcher on SQLite, PostgreSQL 16 and live SQL Server 2022: retry and
  `ResendUnknownOutcome` resend the pinned bytes; a changed revision fails
  the item; preview holds no attachment.
- Graph, against a loopback fake on `AllowUnencryptedLoopback`: the switch
  rule at the request ceiling; a draft with small attachments only; mixed
  direct and upload attachments; chunk boundaries; failures and timeouts
  at each step with their classification and draft deletion; a crash
  between steps followed by a retry that deletes the orphan; a Sent Items
  hit returning acceptance with a null `ProviderMessageId`; a 5xx and a 408
  before the send step classified `Unavailable`; a Message-ID mismatch
  classified `Rejected` with `DraftMessageIdMismatch`; an `uploadUrl`
  on another host, with user info or redirecting, refused; no
  `Authorization` header on the PUT; the session token absent from every
  `Activity` tag and metric (redaction default).
- Graph contract, manual against a test tenant before release: Message-ID
  kept on a MIME draft, the `internetMessageId` filter, the exact minimum
  upload size, Bcc in a MIME draft, and composer headers such as
  `List-Unsubscribe`, `In-Reply-To` and `References` surviving in the sent
  mail.
- SMTP against a test server advertising `SIZE`; Gmail through its fake.
- Tenant dispatcher over three SQLite databases and a fake router: one
  batch per pass, a busy database not starving the others, pauses per
  `(index, sender)` and global for the system transport, maintenance per
  database, a failing database skipped, the work hint after commit, the
  index passed to the authority, the source, the entry and the failure
  context; a connection resolved in another database refused; the ambient
  value seen by the renderer and null in a task captured
  during an item and run after it, the start check
  against both dispatchers; two nodes on PostgreSQL and SQL Server sharing
  one tenant database without double sends.
- Logs and metrics: no address, file name, reference, `uploadUrl` or
  database index in metric tags (test sink).

### Delivery plan

Tasselli 0.35.0, one commit per slice:

1. Attachment contracts, options, policy and the composer, with the size
   checks in SMTP, Gmail and the single-request Graph path.
2. By-reference resolution, `IMailAttachmentSource` and the direct-send
   resolver.
3. Outbox envelope v2, the private states 8 to 10 behind the state helper
   and its source-scan test, writer and dispatcher support, the classifier
   reasons, the `Lease` bound and the erasure round trip. The 0.36.0
   tracking issue gets the rewrite of 8 to 10 back to 0 to 2.
4. Graph large mail.
5. Extract the outbox worker from `MailOutboxDispatcher<TContext>`, no
   behaviour change.
6. Tenant dispatcher, work hint, pause key, `ITenantMailOutbox` and the
   database index on the authority, the connected transport and the
   ambient renderer context.
7. Tenant mail erasure and the meter, with rows for the tenant dispatcher
   and the tenant erasure in the store table of
   `docs/engineering/persistence-rules.md` (next to the `EfMailOutbox` row
   at `:43`).
8. Guides (`connected-mail`, `transactional-mail`, `background-work`,
   `tenant-databases`, `subject-erasure`) with the Italian copies, the
   recipient-side risks and the upgrade guidance, the feature status rows,
   and changelog entries ending with "(RFC 0004)" with the migration note
   of [Breaking changes](#breaking-changes).

## Security considerations

| Threat | Effect if unhandled | Control in this design |
| --- | --- | --- |
| Header injection through a file name or media type | Extra headers or parts in the MIME | Names and types are validated and written by MimeKit as parameters with RFC 2231 encoding; no caller-set header exists; control characters are refused. |
| Malicious file names | `report\u202Efdp.exe`, path segments or device names fool the recipient or the client's save dialog | Extension bound to the media type; Cc, Cf, Zl, Zp, Co, Cs, noncharacters and lone surrogates refused; path characters and reserved names refused. |
| Content type spoofing | An executable sent as `application/pdf` | Fixed allowlist with extensions bound to each type, and active-content types that hosts cannot add. The format check only catches mislabelled files. |
| Active content inside allowed types | A CSV formula, a script in XML opened in a browser, JavaScript in a PDF | Not controlled by Tasselli, which never sanitizes the product's bytes; the guide names these risks for the product. |
| Oversized or bomb-like payloads | Memory or provider exhaustion | Count, per-file and total bounds before resolution and again on the resolved bytes; reads stop at `Length + 1`; Tasselli never decompresses, parses or renders an attachment. |
| A source returning another tenant's bytes | Cross-tenant disclosure to an external recipient | The source gets the database index of the row Tasselli read, not one from the payload, and must look up only there; the v2 header's `database` must equal it; the SHA-256 pinned in the encrypted, item-bound envelope must match. |
| A changed or swapped revision | A retry sends a different document than the one approved | Length and SHA-256 compared before `Submitting`; mismatch fails without retry. |
| Replay of a reference into another row | A writer with table access attaches a document to another mail | The envelope is encrypted and bound to the item id and routing columns (`MailOutboxEnvelope.cs:11-12`, `:159-160`); a copied payload is unreadable. |
| Cross-tenant connection use | Tenant A's mail sent through tenant B's mailbox, or with tenant B's cached token | Connection ids resolve within the database passed explicitly to the authority; a connection of another database is refused; `MailConnection` and `MailAccessToken` carry the database index and `RequireToken` compares it. |
| Memory exhaustion by parallel large mails | A node runs out of memory under `DatabaseParallelism` times `Parallelism` items | The node-wide `MaximumInFlightBytes` budget reserved before resolution; one buffer per file. |
| Leaking the upload URL | Anyone with the URL can write to the draft until it expires | Host pinned, never logged or stored, no redirects, session deleted on failure; .NET's default `url.full` query redaction relied on and tested. |
| Draft visibility and leftovers | Mailbox users and retention see a draft with the document, and an orphan can stay | Opt-in flow; drafts exist for the upload time and are deleted on known failure or by the next attempt; the guide states the exposure and how to find leftovers. |
| Broader Graph permission | `Mail.ReadWrite` app-only reads every mailbox of the directory | Off by default; the guide requires scoping the application to the sending mailboxes with Exchange application access policies or RBAC for applications. |
| Leaks through logs and metrics | File names, references or recipients reach a log store | Logs carry item id, database index, attempt and exception types; metric tags are bounded enums; `ToString` is redacted on every new record. |
| Source failure | Fail open would send without the file | Fail closed: `Unavailable` retries, `Missing` retries once then fails; the mail never leaves without an attachment it declares. |

What an attacker controls: the product decides what to attach, and the
recipient sees only what the product enqueued. An unauthenticated caller
reaches none of this: there is no endpoint. Attachments write no audit
rows; the delivery log records each attempt as today, and the product
already knows which revision it enqueued through its `CorrelationKey`.

## Drawbacks

- Three private state values for v2 rows widen every outbox statement and
  must be kept in step with the public states from now on.
- On a mixed cluster, mail with attachments waits until a 0.35.0
  dispatcher claims it; if only old dispatchers run, it waits
  indefinitely, though it is not lost. During the same window a 0.34.0
  node that runs the subject erasure counts v2 rows as `UnreadableCopies`
  and skips their copy-address rewrite, and its erasure and maintenance
  statements filtered on public states skip v2 rows while reporting
  success; a rerun after the upgrade completes them. A 0.34.0 writer does
  not supersede such rows, and a 0.34.0 query shows them as a raw 8, 9 or
  10 that its `CancelAsync` cannot cancel.
- The erasure does not redact file names or by-value bytes that mention
  the subject in another recipient's queued mail.
- Files are buffered in memory: up to `MaximumInFlightBytes` (256 MiB by
  default) per node, and a full budget delays large mail instead of
  failing it.
- The Graph large flow has four to forty requests where `sendMail` has one,
  needs a broader permission, leaves short-lived drafts in the mailbox and
  relies on an `internetMessageId` filter for clean-up and duplicate
  detection.
- Fair scheduling has a cost: with many tenant databases the passes poll
  each one, about 33 passes per second for 1,000 idle databases at the
  default ceiling (`docs/content/tenant-databases.md`).
- The ambient database index remains for the renderer and the locale
  resolver, as implicit state; both also get it on `MailOutboxEntry`.

## Rationale and alternatives

- **References only, or bytes only.** Bytes only cap documents at the
  envelope's 16 MiB and copy every file into the outbox table; references
  only make a small one-off file need a store. Both forms behind one closed
  record cost one union and keep one validation path.
- **An open `Headers` or `ContentDisposition` member.** The current design
  rejects caller headers for injection reasons (`docs/connected-mail.md:69-71`);
  a fixed disposition covers the use case.
- **Storing resolved bytes in the rendered envelope.** It would give byte
  identity without a source call per attempt, but caps a mail at 16 MiB and
  keeps document copies in the table until retention. The digest gives the
  same identity guarantee.
- **A new envelope only for referenced items, or a new column.** One more
  layout or a migration for every host, for no gain over a version byte.
- **Always writing v2 with the private states.** Old dispatchers would
  then stop sending every mail written by a new node, not only mail with
  attachments. Writing v1 when there is nothing to add costs one branch.
- **A documented deployment order only, or an `AllowAttachments`
  switch.** The order alone loses mail when it is not followed, and the
  switch is a compatibility path for an older 0.x release; three private
  state values remove the loss without either.
- **Graph JSON drafts instead of MIME drafts.** JSON `internetMessageHeaders`
  would not carry the composer's headers the same way (to verify), and the
  body would be rendered by Exchange instead of by the composer; a MIME
  draft keeps one composer for every path.
- **Globally unique connection ids instead of a database index.** The
  authority would search every database, and a duplicate id would route a
  mail through another tenant's mailbox.
- **An ambient index for the authority.** No signature change, but an
  authority would depend on hidden state, a direct send inside a tenant
  request would silently run with null, and a captured context could carry
  a stale value. Under 0.x the explicit parameter is the cleaner shape.
- **A dispatcher per database.** One hosted loop per tenant does not scale
  to thousands of databases and repeats what `TenantDatabasePasses` does.
- **Not doing it.** Products would compose MIME by hand around the
  composer's controls and run their own per-tenant loops, each with its own
  retry and erasure gaps.

## Prior art

- **MimeKit `BodyBuilder.Attachments`** builds the same `multipart/mixed`
  tree and encodes names with RFC 2231; Tasselli adds the allowlist and
  the bounds on top.
- **Microsoft Graph** documents `sendMail` with MIME up to the 4 MB
  request limit and, for larger files, drafts with upload sessions of 3 to
  150 MB, `Mail.ReadWrite`, a pre-authenticated `uploadUrl` without an
  `Authorization` header, ordered byte ranges under 4 MB, and a `send`
  call that answers 202.
- **The transactional outbox pattern** with a row per message; the
  per-tenant variant here follows the notification dispatcher of 0.32.0.

Sources:
[Attach large files to Outlook messages](https://learn.microsoft.com/en-us/graph/outlook-large-attachments),
[Create message](https://learn.microsoft.com/en-us/graph/api/user-post-messages),
[message: send](https://learn.microsoft.com/en-us/graph/api/message-send),
[Send Outlook messages from MIME](https://learn.microsoft.com/en-us/graph/outlook-send-mime-message),
[RFC 2231](https://www.rfc-editor.org/rfc/rfc2231),
[RFC 2183](https://www.rfc-editor.org/rfc/rfc2183).

## Unresolved questions

- **Message-ID on a MIME draft.** The leftover search and the Sent Items
  check assume Graph keeps the MIME `Message-ID` as `internetMessageId`
  and supports `$filter` on it. Not verified. Recommendation: make the
  contract test a release gate; if Graph rewrites it, tag the draft with a
  single-value extended property right after creation and filter on that,
  accepting that a crash between the two calls leaves an untagged draft.
- **Exact upload minimum.** Microsoft states "3 MB" for the smallest upload
  session. If that means 3 MiB, files between about 2,999,000 and
  3,145,727 bytes fit neither a direct attachment request nor an upload
  session. Recommendation: confirm in the contract test; if the gap is
  real, put such files in the draft MIME first and fail with
  `MessageTooLarge` only when that is impossible.
- **Bcc in a MIME draft.** Not verified that a `Bcc` header in draft MIME
  becomes `bccRecipients`. Recommendation: verify; otherwise patch the
  draft's `bccRecipients` before step 3.
- **Shared and delegated mailboxes.** Microsoft lists a known issue for
  large attachments in shared or delegated mailboxes. Recommendation:
  document it and keep the flow off for such connections until tested.
- **Orphan draft sweep.** Recommendation: no background sweep in 0.35.0;
  the next attempt cleans up, and the guide gives the query. Add a sweep
  if leftovers show up in practice.

## Future possibilities

- A token source keyed per application connection, planned for 0.36.0.
- A Graph connection check that verifies `Mail.Send` and `Mail.ReadWrite`
  before the first send.
- The lifecycle of delegated OAuth grants.
- Mailbox readers, planned for 0.36.0.
- Notifications that enqueue mail into the tenant database of the
  notification, now that the tenant dispatcher can send it.
- Temporary file buffering for referenced files over a threshold.
- In 0.36.0, maintenance rewrites the private outbox states 8, 9 and 10 to
  0, 1 and 2, and the state helper drops them.
- Company scope on templates is not planned.

## Implementation notes

The implementation follows the RFC. These are the places where it differs or
adds to it, written when slices 1 to 7 landed. The status stays Accepted until
the release.

- **Where the types live.** `MailAttachmentPolicy`, `MailAttachments` (with
  `ResolveAsync`), `MailAttachmentResolveContext` and the memory budget are in
  `Tasselli.Application`, not in `Tasselli.Mailing`, because the outbox
  dispatchers in `Tasselli.Infrastructure` resolve references too and that
  package does not depend on `Tasselli.Mailing`. `Tasselli.Mailing` keeps
  `MailMessageComposer.Create(OutgoingMail, MailAttachmentPolicy)`,
  `AddTasselliMailAttachments` and a thin
  `MailTransportAttachments.ResolveAsync`, which the SMTP, Gmail and Graph
  adapters call and which maps a failing source or a full budget to
  `MailFailure.Unavailable`.
- **A disposable result.** `MailAttachments.ResolveAsync` returns a
  `MailAttachmentResolution`, not an `OutgoingMail`: its `Mail` holds the
  verified bytes and disposing it returns the memory budget. The caller disposes
  it after the transport returns or throws.
- **Extra public members.** `MailAttachmentBusyException` (the budget stayed full
  for the wait the caller allowed), `MailAttachmentException.NoSource` (a
  `Missing` that no `IMailAttachmentSource` registration can fix, which the
  classifier fails at once instead of retrying once),
  `MailAttachmentPolicy.AllowedMediaType`, `MailAttachmentPolicy.From`,
  `MailAttachmentPolicy.EncodedSize` and `TryValidate`,
  `MailAttachmentResolveContext`, `MailTransportAttachments.ResolveAsync`, the
  `IsValid(TimeSpan)` and `IsValidForDispatch(TimeSpan)` overloads of
  `MailOutboxOptions`, and `MailOutboxWorkHintForwarder`.
- **Registration.** `AddTasselliMailOutbox` registers the attachment options and
  policy with their defaults, so an outbox item with attachments works without
  `AddTasselliMailAttachments`; that call is needed to change the allowlist or
  the bounds, and the start check of `MaximumTotalBytes` against
  `MaximumMimeBytes` runs only when it was called. `AdditionalMediaTypes` for a
  type that is already allowed adds extensions and keeps its format check.
- **No mixed-version protection.** Following the 0.x compatibility policy, the
  implementation ships none of the mixed-version machinery described above: no
  private states 8 to 10, no state helper and no source-scan test, so rows with
  attachments use `Pending`, `Leased` and `Submitting` and `RequeueUnknownAsync`
  always returns a row to `Pending`. The writer emits v2 for every item; v1
  payloads queued before the upgrade are still read and sent, and an erasure
  rewrite keeps the version it read. No deployment order is documented and no
  0.36.0 state rewrite is needed.
- **Writer refusal.** With an `ITenantDatabaseRouter` registered, any item
  written in a context the router does not know throws
  `InvalidOperationException`, because every payload records its database.
- **Direct sends by system transports.** `IMailTransport` has no database
  parameter, so the SMTP, Gmail and app-only Graph adapters resolve references
  with a null database index. Only `IConnectedMailTransport.SubmitAsync` and the
  outbox pass an index.
- **File names.** A non-ASCII name is written with RFC 2231 encoding in
  `iso-8859-1` when it is Latin-1 and in UTF-8 otherwise, the charset MimeKit
  picks; an ASCII name is quoted.
- **Graph large mail.** `LargeMessages` requires `MaximumRequestBytes` of at
  least 4,000,000, and the start fails otherwise. A file that fits neither one
  direct attachment request nor an upload session (the 3 MiB minimum), between
  the direct limit and 3 MiB, fails with `MessageTooLarge` and the
  `ProviderRequest` limit kind before any request; the alternative of keeping
  such a file in the draft MIME is not implemented. A refused upload URL fails
  with the `ProviderErrorCode` `UploadUrlRefused`, next to
  `DraftMessageIdMismatch`. The RFC names only `outlook.office.com` as the
  upload host, but a live run against a Microsoft 365 tenant got an
  `uploadUrl` on `outlook.office365.com`, so the transport accepts exactly
  these two hosts, over https on the default port. A cancellation or a timeout before the send call
  maps to `Unavailable`. The four unresolved questions about draft behaviour
  (Message-ID on a MIME draft, the exact upload minimum, `Bcc`, shared and
  delegated mailboxes) are not verified by the automated tests, which run
  against a loopback fake; they remain a release check against a test tenant.
- **Token and connection ports.** In `MailAccessToken` the `databaseIndex`
  parameter follows `connectionId` and precedes `connectionRevision`.
  `IConnectedMailConnectionVerifier` throws
  `MailConnectionVerificationException` with `InvalidConfiguration` for a
  connection of another database, as the transport does with
  `MailSubmissionException`. The migration differs from the text above: every
  authority sets `MailConnection.DatabaseIndex` to the `databaseIndex` it was
  given (null stays null), not only tenant hosts. `AddTasselliSingleTenantDatabase`
  registers a router, so the single-database dispatcher passes
  `router.AccountDatabase.Index` (0), and an authority that leaves the property
  null fails with `InvalidConfiguration` and the mail ends `Failed`.
- **Tenant erasure.** `AddTasselliTenantMailErasure()` reports the participant
  `tasselli.mail` with the store `mail:<index>` for each database, as the
  notification erasure reports its databases, rather than one store name for all.
- **Meter.** The `reason` tag of `tasselli.mail.attachments.failed` is a
  `MailAttachmentFailure` name or `Busy`; the `outcome` tag of
  `tasselli.mail.graph.large_messages` is `Sent`, `AlreadySent` or `Failed`.
- **Lease validation.** `MailOutboxOptions` takes the configured
  `MailAttachmentOptions.SourceTimeout` when it validates `Lease`, through the
  `IsValid(TimeSpan)` overloads, so lowering `SourceTimeout` lowers the bound.
- **Memory peak.** The budget counts each referenced file once, but composing
  the MIME adds base64 copies, so the real peak per item is roughly three times
  the attachment bytes.

**A bound that is not a guarantee.** The memory wait lasts up to half of the
remaining lease and the reads of `SourceTimeout` follow it, so even at the
minimum valid `Lease` a slow source can let the lease expire before the move to
`Submitting`; with the defaults the wait (up to 5 minutes), ten reads (5
minutes) and the rendering can together exceed the 10-minute lease. The move to `Submitting` is conditional on a live lease, so it
refuses safely: nothing is sent, the item is claimed again later and that
attempt is spent. The submission itself runs under the lease that the move to
`Submitting` renews. A host that attaches many large files from a slow source
raises `Lease`.
