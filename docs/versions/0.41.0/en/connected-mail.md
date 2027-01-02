# Connected SMTP and Microsoft Graph mail

Start with [configure outgoing email](/tasselli-dotnet/0.41.0/en/mail-setup) for the integration sequence.
This page is the detailed connection, token and delivery contract.

## SMTP certificate policy

SMTP supports a per-connection certificate policy for development and internal
servers, including hosts outside loopback. The default remains strict validation.

| `SmtpOptions.CertificateValidation` | Behavior |
| --- | --- |
| `Strict` | Validate the certificate, hostname, chain and revocation status |
| `SkipRevocationCheck` | Disable revocation checking; retain hostname, trust and validity checks |
| `InsecureAcceptAny` | Accept any presented server certificate, including self-signed, expired or mismatched names |

```csharp
services.AddTasselliMail(options =>
{
    options.Host = "smtp.internal.example";
    options.Port = 587;
    options.Security = SmtpSecurity.StartTls;
    options.CertificateValidation = SmtpCertificateValidation.SkipRevocationCheck;
});
```

For an untrusted/self-signed certificate, select `InsecureAcceptAny` explicitly
instead. Encryption is still required by `StartTls`/`Tls`; certificate identity
checking is what this option relaxes. It does not enable cleartext transport.
`SkipRevocationCheck` is the narrower setting when only `RevocationStatusUnknown`
prevents an otherwise valid chain from being accepted.

Connected mail copies this policy from the trusted
`ISmtpConnectionSettingsSource` snapshot. Products own authorization to configure
it; it is not an argument supplied by an email sender or an untrusted API caller.
The setting belongs to one SMTP client and does not change process-global TLS,
other mail profiles, Graph or OIDC. Unknown enum values fail configuration.

With the [address rule](/tasselli-dotnet/0.41.0/en/connected-mail#smtp-servers-that-customers-name) of
connected mail set, nothing is downloaded to check a certificate. `Strict` then
does not check revocation, as `SkipRevocationCheck`, and both refuse a server
that does not send its intermediate certificates.

Real loopback TLS acceptance tests cover STARTTLS and implicit TLS with an expired,
wrong-host, self-signed certificate: strict/revocation-only reject before SMTP
authentication; explicit insecure mode submits mail; a later strict connection
still rejects it. An SMTP server without STARTTLS cannot trigger a downgrade.

Status: supplied. This page covers sending and gives an overview of reading;
[read a connected mailbox](/tasselli-dotnet/0.41.0/en/reading-mailboxes) is the guide for incoming mail and
its attachments. The import job, webhooks, screens and product credential
persistence belong to your application. For the consent of a person's Microsoft 365
or Gmail mailbox, see
[connect a mailbox by consent](/tasselli-dotnet/0.41.0/en/connecting-mailboxes).

## Packages and compatibility

- `Tasselli.Application` owns provider-free connection, token-source, submission
  and mailbox reading ports. Existing OutgoingMail/MailSubmission constructors and
  deconstruction shapes remain unchanged. Optional Cc/Bcc/ReplyTo, InReplyTo and
  References use init properties. OutgoingMail.ToString is redacted.
- `Tasselli.Mailing` supplies dispatch and common bounded MIME composition,
  reusing MimeKit 4.16 already present through MailKit. It has no EF/web dependency.
- `Tasselli.Mailing.MailKit` retains the configured IMailTransport and adds a
  connection-bound SMTP provider, including password, anonymous and SASL XOAUTH2.
- `Tasselli.Mailing.MicrosoftGraph` adds Graph MIME submission using .NET HTTP
  primitives and the same composer; it does not pull in the SMTP adapter or Graph SDK.
- `Tasselli.Mailing.Google` adds an app-only Gmail API sender for one
  Google Workspace mailbox through a delegated service account, with the same composer
  and token cache and no Google SDK. See [transactional mail](/tasselli-dotnet/0.41.0/en/transactional-mail).
  It also sends from [connected Gmail mailboxes](/tasselli-dotnet/0.41.0/en/connected-mail#gmail-mailboxes).

Current submission bounds are 50 total To/Cc/Bcc recipients, 10 ReplyTo addresses,
50 References, 200 characters per message/thread ID and 500 subject characters.
Message size follows the byte policy below.
Header/address controls and default immutable collections
are rejected before external submission: the send fails with `Rejected`, which the
outbox does not try again. Every line break of the text and the HTML is sent as CR LF.
No arbitrary headers are accepted; the only
extra body parts are the bounded [inline images](/tasselli-dotnet/0.41.0/en/connected-mail#inline-images) and
the bounded [attachments](/tasselli-dotnet/0.41.0/en/connected-mail#attachments).
SMTP keeps blind recipients in its envelope without exposing a Bcc wire header;
Graph receives the Bcc MIME header for its own recipient processing. Bcc is not
included in incoming/public projections. AllowedSenders entries are
compared with the full parsed From address ignoring case, and a
From or recipient with an obsolete source route (`<@host:user@domain>`) is rejected.
Display names and Reply-To are not checked against AllowedSenders.

## Rendering and message size policy

Status: supplied.
Rendering is optional and independent of sending. `TemplateRenderOptions`
controls source, JSON model and output **characters**, plus loop iterations.
Defaults remain 65,536 / 1,048,576 / 1,048,576 characters and 10,000 iterations.
They do not limit time: when its token is cancelled, rendering stops at the next step
of the template, and each match of a regular expression has one second.
Trusted hosts may raise or lower these positive `int` budgets without the former
fixed upper ceilings. The renderer snapshots them when created; no request may
select its own budgets. These are resource guards, not email provider limits.

Both `SmtpOptions.MaximumMimeBytes` and `GraphMailOptions.MaximumMimeBytes`
default to **10,485,760 bytes (10 MiB)**. They count the complete serialized MIME:
headers, UTF-8/transfer encoding, multipart boundaries, bodies and CRLFs.
The transport counts without buffering the whole message, before submitting it.
`MailMessageComposer.Create` only composes MIME; it does not enforce transport
policy. The transport's final representation is the source of truth, not the
body's character count or the renderer's output budget.

```csharp
services.AddTasselliTemplates(
    configure: _ => { },
    configureRendering: options =>
    {
        options.MaximumModelCharacters = 8 * 1024 * 1024;
        options.MaximumOutputCharacters = 4 * 1024 * 1024;
    });
services.AddTasselliMail(options =>
{
    options.Host = "smtp.example.test";
    options.MaximumMimeBytes = 20L * 1024 * 1024;
});
```

`MailConnection.MaximumMimeBytes` is an optional trusted connection bound. It can
only tighten the transport's configured limit, never raise it. It is part of the
authority/revision snapshot and must be revalidated like every other field.
Connected SMTP obtains fresh trusted `SmtpOptions` per operation without restarting;
Graph transport options are snapshotted per transport instance. Changing a runtime
connection policy requires updating its authoritative revision.

SMTP enforces the smallest of host, connection and positive server-advertised
`SIZE`, using capabilities available after TLS/authentication. It measures the
MailKit-prepared representation before `MAIL FROM`, including when the server
omits `SIZE` or advertises zero. SMTP dot-stuffing/terminator are protocol framing,
not part of the MIME SIZE count. The server may enforce a stricter unadvertised
mailbox policy; a rejection remains authoritative and causes no automatic retry.

Graph sends the complete MIME as Base64 in a `text/plain` HTTP request.
`GraphMailOptions.MaximumRequestBytes` defaults to **4,000,000 bytes** and may
only be lowered: this adapter conservatively bounds the documented 4 MB Graph
write-request ceiling. It separately checks `4 * ceil(mimeBytes / 3)` before
requesting a token or sending HTTP. Raising the MIME budget cannot bypass this
provider bound. A Graph HTTP 413 is classified as `MessageTooLarge`; it does not
imply a discoverable numeric mailbox limit. Provider acceptance is still subject
to mailbox/tenant policy; Tasselli does not infer quota changes or delivery.

Local size rejection is `MailSubmissionException` with
`Failure = MailFailure.MessageTooLarge` and `SizeViolation`: limit kind, maximum
bytes and observed minimum bytes. Counting can stop at the first excess, so the
last value is a lower bound, not necessarily the entire message length. No body,
credentials, addresses or provider response are included. Equality is accepted;
zero/negative configured limits fail validation. Neither transport automatically
splits, truncates, retries, changes providers or sends an alternate message.

Tasselli supplies sending tools. Consumer applications own campaigns, lists,
consent, unsubscribe links/text, recipient eligibility, queue persistence, pacing,
provider throughput quotas and retry/reconciliation. No queue or pacing service
is added. The existing explicitly invoked `TemplateBatchComposer` remains a
composition helper for consumers that choose it; sending never invokes it.

Provider references: [Graph request size limits](https://learn.microsoft.com/en-us/graph/use-the-api)
and [Graph MIME submission](https://learn.microsoft.com/en-us/graph/outlook-send-mime-message).

## Inline images

`OutgoingMail.InlineImages` is an init-only
`ImmutableArray<MailInlineImage>` that defaults to empty. Existing constructors,
deconstruction and the redacted `ToString` are unchanged, and mail without images
keeps its previous MIME structure. `MailInlineImage` carries a Content-ID, a media
type, the content bytes and an optional `FileName`; its `ToString` is redacted too.

```csharp
var mail = new OutgoingMail(
    messageId,
    "noreply@example.com",
    [recipient],
    subject,
    text,
    "<img src=\"cid:logo\" alt=\"Example\">")
{
    InlineImages = [new("logo", "image/png", logoBytes) { FileName = "logo.png" }],
};
```

`MailMessageComposer.Create` validates every image before any token request or
network call and throws `ArgumentException` when a rule fails, which a send reports
as `MailSubmissionException` with `Rejected`:

- inline images require `HtmlBody`; the HTML must contain `cid:<Content-ID>` for
  every image. The `cid:` scheme matches in any case, the ID itself exactly, and
  not as part of a longer ID. An unreferenced image is rejected, because some
  clients show it as an attachment;
- the Content-ID uses ASCII letters, digits, `.`, `-`, `_` and at most one `@`, is
  at most 128 characters, does not contain `..`, does not start or end with `.` or
  `@` and has no `.` next to `@`. It is unique within the message ignoring case.
  Write it without angle brackets; the composer adds them;
- `MediaType` is exactly `image/png`, `image/jpeg` or `image/gif`, and the
  content must start with the matching PNG, JPEG or GIF signature;
- a message carries at most 10 images, each at most 1 MiB and together at most
  4 MiB of raw content. That is the composer bound; the transport limit below
  can be lower. `FileName` is optional, at most 100 characters of ASCII
  letters, digits, `.`, `-` and `_`, and does not start with `.`.

With both bodies the structure is `multipart/alternative` containing the text part
and a `multipart/related` part whose root is the HTML, followed by one base64 part
per image with `Content-Disposition: inline`. SMTP, connected SMTP, connected Graph
and the app-only Graph sender all compose through the same method.

The images count toward the MIME byte policy above: base64 with CRLF line breaks
adds about 37%, and the Graph request base64-encodes the whole MIME again, so raw
image bytes grow about 1.8 times against the 4,000,000-byte Graph request bound.
A message over a MIME or request limit fails with `MessageTooLarge` before a
token is requested. What fits in practice:

| Transport | Bound that applies | Raw inline images |
| --- | --- | --- |
| SMTP and connected SMTP | `MaximumMimeBytes`, 10 MiB by default | the full 4 MiB |
| Gmail, system sender or connected | `GmailOptions.MaximumMimeBytes`, 10 MiB by default | the full 4 MiB |
| Graph, connected or app-only | 4,000,000-byte request | about 2.1 MiB (2,190,000 bytes), less the bodies and headers |

The Graph figure is `4,000,000 / (4/3 * 78/76 * 4/3)`. Keep Graph mails with
images well under 2 MiB, or link larger images instead of embedding them.

`MailInlineImage.Content` is an `ImmutableArray<byte>`, which System.Text.Json
serializes as an array of numbers, and an explicit `null` for `InlineImages`
produces a default array that fails the send. An outbox that persists
`OutgoingMail` should store image bytes as base64 or as references to stored
assets, and rebuild the images before sending.

## Attachments

`OutgoingMail.Attachments` and
`MailOutboxItem.Attachments` are init-only `ImmutableArray<MailAttachment>`
members that default to empty. Existing constructors, deconstruction and the
redacted `ToString` are unchanged, and a mail without attachments keeps its MIME
byte for byte. An attachment is a file sent as its own body part with
`Content-Disposition: attachment`; an [inline image](/tasselli-dotnet/0.41.0/en/connected-mail#inline-images)
is the HTML's own picture. An explicit `null` produces a default array that fails
the send, as for `InlineImages`.

### Attach by value or by reference

`MailAttachment` has no public constructor. The two factories are the only
shapes, so exactly one of `Content` and `Reference` is set.

```csharp
var mail = new OutgoingMail(messageId, from, [to], subject, text, html)
{
    Attachments = [MailAttachment.FromContent("statement.pdf", "application/pdf", bytes)],
};
await transport.SubmitAsync(mail, ct);
```

`FromContent` takes an `ImmutableArray<byte>` and wraps it without a copy. Use it for
small files that exist only for this mail. `FromReference` carries no bytes: it
names a record revision your product stores, and Tasselli asks your
`IMailAttachmentSource` for the bytes when the mail is sent.

```csharp
MailAttachment.FromReference(
    "R-2026-0142.pdf",
    "application/pdf",
    new MailAttachmentReference("report.pdf", report.Id, report.Revision, pdf.Length, pdf.Sha256Hex));
```

| `MailAttachmentReference` member | Rule |
| --- | --- |
| `Kind` | 1 to 64 characters of `[a-z0-9.-]`; tells your source which store to read |
| `RecordId` | 1 to 128 characters of `[A-Za-z0-9._:-]` |
| `Revision` | 1 to 64 characters of the same alphabet as `RecordId` |
| `Length` | 1 to `MailAttachment.MaximumContentBytes` (150,000,000) |
| `Sha256` | exactly 64 lower-case hex characters, the digest of the bytes you pinned |

The source returns the bytes of that revision in the database Tasselli names, and
nothing else:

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

`MailAttachmentRequest` carries the reference, the `DatabaseIndex` of the item
(see [database index](/tasselli-dotnet/0.41.0/en/connected-mail#database-index)), and, for an outbox
item, the `OutboxItemId` and `AppId`. Look the reference up only in the
database it names: a source that searches another database can send one tenant's
document to another tenant's recipient. Return `null` for an unknown revision.
The caller disposes the stream.

A direct send through a system `IMailTransport` (SMTP, Gmail or Graph) gives the
source a null `DatabaseIndex`, even when an `ITenantDatabaseRouter` is registered.
On a host with a router, a source must refuse a null index, as the sample does,
rather than pick a database: send referenced attachments through the outbox, whose
worker passes the index of the row. The resolver does not authorize: when a
user-facing action picks the referenced record, check at enqueue time that the
user may send it.

Tasselli resolves a reference in this order, in the outbox after rendering and
before the item moves to `Submitting`, and in a direct send before it composes:

1. It reserves the whole referenced length from the node's memory budget in one
   step (below).
2. It calls `OpenAsync`, then reads at most `Length + 1` bytes into one buffer of
   `Length` bytes while hashing them. `MailAttachmentOptions.SourceTimeout` covers
   the open call and the whole read.
3. It compares the length and then the SHA-256 with the reference.
4. It applies the format check and the bounds again on the resolved bytes.

Every attempt resolves again, so a retry, a `ResendUnknownOutcome` resend or a
`RequeueUnknownAsync` sends exactly the bytes pinned at enqueue, or nothing. The
referenced bytes must be durable before the outbox row commits: store them in the
same transaction, or commit them first. A failure is a `MailAttachmentException`
whose `Failure` is one of the values below; the outbox classifier turns it into
the reason stored on the row.

| Outcome | `MailAttachmentFailure` | Outbox verdict and reason |
| --- | --- | --- |
| No `IMailAttachmentSource` registered | `Missing`, with `NoSource` true | Fail, `AttachmentMissing` |
| `OpenAsync` returns null on the item's first attempt | `Missing` | Retry once, `AttachmentMissing` |
| `OpenAsync` returns null on a later attempt | `Missing` | Fail, `AttachmentMissing` |
| More or fewer bytes than `Length`, or another digest | `Mismatch` | Fail, `AttachmentMismatch` |
| The bounds or the format check fail on the resolved bytes | `TooLarge` or `NotAllowed` | Fail, `AttachmentTooLarge` or `AttachmentNotAllowed` |
| The source throws, or `SourceTimeout` passes | `Unavailable`, the error as inner exception | Retry, `AttachmentUnavailable` |

The one retry of `Missing` covers a host that commits the bytes just after the
row, or a read replica that lags. After that, a missing or changed revision never
becomes right by waiting. The source's own exception is never stored or logged,
only its type. A direct send surfaces the same `MailAttachmentException`, except
that a failing source and a budget that stays full for `SourceTimeout` become a
`MailSubmissionException` with `MailFailure.Unavailable`.

`MailTransportAttachments.ResolveAsync(mail, source, policy, databaseIndex, ct)`
is the step every Tasselli adapter runs before it composes. It returns a
`MailAttachmentResolution` whose `Mail` holds the verified bytes; dispose it after
the transport returns or throws, because that returns the memory budget. A custom
transport that composes by itself uses it too: `MailMessageComposer.Create(mail,
policy)` accepts by-value attachments only and throws `ArgumentException` for a
reference, so it cannot send a file nobody verified.

### Media types and file names

The default allowlist and the extensions a file name must end with:

| Media type | Extensions | Format check |
| --- | --- | --- |
| `application/pdf` | `.pdf` | starts with `%PDF-` |
| `application/xml`, `text/xml` | `.xml` | none, never parsed |
| `text/plain` | `.txt` | none |
| `text/csv` | `.csv` | none |
| `image/png` | `.png` | the PNG signature |
| `image/jpeg` | `.jpg`, `.jpeg` | the JPEG signature |

The media type is compared ignoring case and written lower-case. Tasselli writes
`charset=utf-8` on every `text/*` type and no other parameter; you cannot choose
another charset. The format check catches a caller that labels the wrong file.
It is not a safety control: a PDF that starts with `%PDF-` can still carry
JavaScript.

To allow more, call `AddTasselliMailAttachments` and add types with their
extensions:

```csharp
builder.Services.AddTasselliMailAttachments(options =>
{
    options.AdditionalMediaTypes["application/zip"] = [".zip"];
});
```

Each type needs at least one extension (a dot and 1 to 15 lower-case letters or
digits, at most 16 extensions per type). The start fails when an added type has
parameters, is not a `type/subtype` token, or is one Tasselli refuses because a
client may run or render it as active content: `text/html`,
`application/xhtml+xml`, `image/svg+xml`, `application/javascript`,
`text/javascript`, any `message/*` or `multipart/*`, and
`application/octet-stream`. Adding extensions to a type that is already allowed
extends it and keeps its format check; a new type has none. Tasselli never opens
an archive or any other attachment.

A file name is checked in this order, and the first rule it breaks refuses the
attachment:

- a lone surrogate or a noncharacter (U+FDD0 to U+FDEF and every code point
  ending in FFFE or FFFF) is refused, then the name is normalized to NFC;
- 1 to 120 characters, ending with an extension listed for its media type,
  compared ignoring case;
- no character of the Unicode categories Cc, Cf, Zl, Zp, Co or Cs. Cf covers the
  bidirectional controls and the zero-width characters, so `report<U+202E>fdp.exe`
  cannot pass as a PDF;
- none of `/ \ : * ? " < > |`;
- it does not start with `.` or a space and does not end with `.` or a space;
- its stem, the part before the first dot, is not a reserved device name
  ignoring case: `CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `COM0` to
  `COM9`, `LPT0` to `LPT9`, and `COM` or `LPT` followed by a superscript 1, 2
  or 3;
- it is unique within the message ignoring case.

An ASCII name is written quoted. Any other name is written with RFC 2231
parameter encoding in both `Content-Disposition: attachment; filename*=` and
`Content-Type; name*=`, in `iso-8859-1` for a Latin-1 name and in UTF-8
otherwise. Every attachment uses base64 transfer encoding, text and XML
included, so line length and dot-stuffing never change its bytes. The
disposition is always `attachment`; no `Content-ID`, `Content-Description` or
other header is written, and no member lets a caller set one.

### Limits and defaults

| Bound | Default | Where it comes from |
| --- | --- | --- |
| Attachments per mail | 10 | `MailAttachment.MaximumCount`; inline images keep their own limit of 10 |
| File name length | 120 characters | `MailAttachment.MaximumFileNameLength` |
| One file | 150,000,000 bytes | `MailAttachment.MaximumContentBytes` |
| All attachments of one mail | 6 MiB | `MailAttachmentOptions.MaximumTotalBytes`, 1 to 150,000,000; inline images keep their own 4 MiB |
| By-value bytes of one outbox item | 8 MiB | `MailAttachment.MaximumStoredContentBytes`; larger files go by reference |
| Referenced bytes held in memory per node | 256 MiB | `MailAttachmentOptions.MaximumInFlightBytes`, from `MaximumTotalBytes` to 4 GiB |
| One source call, open and read | 30 s | `MailAttachmentOptions.SourceTimeout`, 1 s to 5 min |

The checks run in this order, before any token request or network call:

1. At most 10 attachments, each within the file and name rules.
2. Each file at most 150,000,000 bytes, and all together at most `MaximumTotalBytes`.
3. The complete MIME against the transport's `MaximumMimeBytes`, the connection's
   ceiling and, for SMTP, the server's `SIZE`, as for any mail.
4. For Graph, the request ceiling, or the [large-mail flow](/tasselli-dotnet/0.41.0/en/connected-mail#large-mail-over-microsoft-graph).

A failure in 1 or 2, or a shape rule, is `MailSubmissionException` with `Rejected`
for a direct send and `MailAttachmentException` with `NotAllowed` or `TooLarge` from the outbox
writer and the resolver. A failure in 3 or 4 is `MailSubmissionException` with
`MessageTooLarge`, which the outbox classifier fails without a retry. Nothing is
truncated, split or sent without its file.

Base64 with CRLF line breaks adds about 37%, so the raw bytes that fit are fewer
than the budget:

| Transport | Bound that applies | Raw attachments, bodies and images included |
| --- | --- | --- |
| SMTP and connected SMTP | `MaximumMimeBytes`, 10 MiB by default | about 7.3 MiB |
| Gmail, system sender or connected | `GmailOptions.MaximumMimeBytes`, 10 MiB by default | about 7.3 MiB |
| Graph without `LargeMessages` | 4,000,000-byte request | about 2.1 MiB |
| Graph with `LargeMessages` | `MaximumMimeBytes` and the mailbox's own size limit | up to the MIME budget |

For a mailbox connected by consent, the consent decides which of the two Graph
rows applies.

The 6 MiB default of `MaximumTotalBytes` leaves about 1.8 MiB for bodies and
images under the 10 MiB MIME default. To send more, raise both:

```csharp
builder.Services.AddTasselliMailAttachments(options =>
{
    options.MaximumTotalBytes = 20 * 1024 * 1024;
});
builder.Services.AddTasselliMail(options =>
{
    options.Host = "smtp.example.test";
    options.MaximumMimeBytes = 30L * 1024 * 1024; // room for 20 MiB of files in base64
});
```

`AddTasselliMailAttachments` fails the start when the base64 size of
`MaximumTotalBytes` (`4 * ceil(n / 3) * 78 / 76`) exceeds the `MaximumMimeBytes`
of a registered Tasselli SMTP, Graph or Gmail transport. A connection ceiling or
a server `SIZE` can still be lower and is checked for each mail. Without
`AddTasselliMailAttachments` the defaults above apply and that start check does
not run.

### Memory budget

Verifying before sending means holding the file: streaming from the source while
hashing would detect a mismatch only after the bytes had left. Resolution makes
one buffer of `Length` per file. The dispatchers run several items at once, so
the per-mail bound is not enough: `MaximumInFlightBytes` is a node-wide budget for
referenced bytes, shared by the outbox dispatchers and by direct sends through the
Tasselli adapters. By-value bytes are not in it; they travel decrypted with the
envelope and stay bounded by `MaximumPayloadBytes` times the items in flight.

- An item reserves the sum of its references' lengths at once, before the first
  `OpenAsync`, so it never holds part of the budget while it waits for the rest.
- When a reservation does not fit, it queues behind earlier ones in order, so
  small items cannot starve a large one. A dispatcher item waits at most half of
  its remaining lease, then goes back to `Pending` due after `PollInterval`
  without spending an attempt. The reads come after the wait, so even at the
  minimum valid `Lease` a slow source can let the lease expire before the item
  moves to `Submitting`: nothing is sent twice, but the attempt is spent. Raise
  `Lease` when your sources are slow. A direct send waits at most `SourceTimeout`, then
  fails with `MailFailure.Unavailable` (`MailAttachmentBusyException` inside the
  attachment step).
- An item that cannot fit an empty budget fails at once with `AttachmentTooLarge`.
  The start check keeps `MaximumInFlightBytes` at or above `MaximumTotalBytes`, so
  a valid item always fits.
- The reservation is released after the transport returns or throws, on every
  path, including a cancellation and a lost lease.
- The budget counts each file once, but the real peak per item is higher:
  composing the MIME adds base64 copies, roughly three times the attachment
  bytes in all. Size the process memory for that.

### What the allowlist does not protect

The allowlist does not make a file harmless to its reader. Tasselli sends the
bytes your product produced and does not sanitize them, so the risks below stay
with the product:

- **CSV formulas.** A cell that starts with `=`, `+`, `-` or `@` runs as a formula
  when the recipient opens the file in a spreadsheet. Escape such cells when you
  write the export, or send a format that has no formulas.
- **Scripts in XML.** An XML file that a recipient opens in a browser can run
  script through a stylesheet it references. Do not emit stylesheet references
  or other active content in XML you mail.
- **JavaScript in PDF.** A file that starts with `%PDF-` can still embed script
  and actions. Generate PDFs from your own renderer and strip active content you
  do not need.

A file name or a document body can also carry personal data. The outbox preview
holds the rendered body only and neither lists nor stores attachments, and the
subject erasure does not read file names or by-value bytes; see
[subject erasure](/tasselli-dotnet/0.41.0/en/subject-erasure#what-remains).

### MIME structure

Without attachments the tree is unchanged. With attachments the root is
`multipart/mixed`: its first part is the tree of today (the text part, or
`multipart/alternative` with the related HTML and images), followed by one part
per attachment in the order given. SMTP, connected SMTP, connected Graph, the
app-only Graph sender and both Gmail senders all compose through
`MailMessageComposer.Create(mail, policy)`; the overload without a policy uses
`MailAttachmentPolicy.Default`.

## Large mail over Microsoft Graph

Off by default, except for a mailbox
[connected by consent](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#large-and-small-messages), where the
consent decides. Graph's `sendMail` takes the whole
MIME as base64 in one request of at most 4,000,000 bytes, which leaves about
2.1 MiB of raw content. Microsoft documents a separate flow for files up to
150 MB: create a draft, add the files to it and send the draft. Tasselli
implements it for connected Graph and the app-only Graph sender behind
`GraphMailOptions.LargeMessages`:

```csharp
builder.Services.Configure<GraphMailOptions>(options =>
{
    options.LargeMessages = true;
    options.MaximumMimeBytes = 60L * 1024 * 1024;
});
```

For the app-only sender set `options.Graph.LargeMessages` in
`AddTasselliGraphSystemMail`. Without `LargeMessages` nothing changes: a mail over
the request ceiling fails with `MessageTooLarge`. A token source can decide for each
connection with `AllowsLargeMessagesAsync`: `true` takes the large route also with the
option off, `false` refuses also with it on, and `null`, the default, leaves it to the
option. The source of `AddTasselliMailboxTokens` answers from the consent; with it,
start fails when `MaximumRequestBytes` is below 4,000,000. With large messages, only a mail whose
`4 * ceil(mime / 3)` exceeds `MaximumRequestBytes` takes the new route; every
other mail still goes through `sendMail`, attachments or not.

| `GraphMailOptions` member | Default | Rule |
| --- | --- | --- |
| `LargeMessages` | `false` | needs the `Mail.ReadWrite` permission as well as `Mail.Send`; start fails when `MaximumRequestBytes` is below 4,000,000 |
| `UploadChunkBytes` | 3,932,160 | a multiple of 327,680 and at most 3,932,160; the size of one range of an upload session |

`MaximumRequestBytes` can only be lowered below its 4,000,000 default, so with
`LargeMessages` leave it alone. The whole MIME must still fit `MaximumMimeBytes`
and the connection's ceiling.

### Permission and exposure

The flow creates, reads and deletes drafts in the sending mailbox, so the
application or the user needs `Mail.ReadWrite`, not only `Mail.Send`. As an
application permission, `Mail.ReadWrite` in Entra reads and writes every mailbox
of the directory. Never grant it unscoped. Scope the application to the sending
mailboxes, with Exchange RBAC for Applications (recommended) or, for a grant made
in Entra, an Application Access Policy:

```powershell
New-ManagementRoleAssignment -App <client-id> -Role "Application Mail.ReadWrite" -CustomResourceScope "Example noreply"
Test-ServicePrincipalAuthorization -Identity <client-id> -Resource noreply@example.com
```

Use the scope you created for `Application Mail.Send` in the
[transactional mail guide](/tasselli-dotnet/0.41.0/en/transactional-mail#mode-a-restrict-the-app-with-rbac-for-applications)
and do not add the Entra `Mail.ReadWrite` permission, because Entra and RBAC
grants add up. For a delegated connection the user grants `Mail.ReadWrite`
through your consent flow or the
[one of Tasselli](/tasselli-dotnet/0.41.0/en/connecting-mailboxes); keep the connection limited to the mailbox it
selects. Microsoft lists a known issue for large attachments in shared and
delegated mailboxes, so test those connections before you enable the flow for
them. One shared mailbox was tried by hand on 2026-12-28 with an application
permission limited to it: files of 3,050,000 bytes and 5 MiB went out, and the same
application got `AccessDenied` for a mailbox outside the scope.

The draft is visible in the mailbox's Drafts folder for the seconds the upload
takes, and mailbox retention and journaling can see it. Enable the flow only
where that exposure is acceptable.

### The four steps

When a mail takes the large route, the transport re-checks the connection's
authority before the first write, as it does before `sendMail`, then runs:

1. **Leftovers.** It lists the mailbox's drafts whose `internetMessageId` equals
   the mail's Message-ID (`GET users/{id}/mailFolders/drafts/messages` with
   `$filter` and `$select=id`, at most 5) and deletes them. Then it looks for the
   same Message-ID in Sent Items. If it finds it, an earlier attempt sent the mail
   and the transport returns a `MailSubmission` without sending again. This check
   is best effort: Exchange copies a sent mail to Sent Items asynchronously, so a
   miss proves nothing and the duplicate warning for `ResendUnknownOutcome` still
   applies. `ProviderMessageId` stays null, because a Graph message id is longer
   than the 64 characters the delivery log keeps; `ProviderRequestId` carries the
   `request-id` of the lookup.
   For a direct send, give every mail its own `MessageId`: a draft left by
   another mail with the same Message-ID is deleted here, and a match in Sent
   Items stops this mail from being sent.
2. **Draft.** It composes the MIME without the attachments that go by upload and
   posts it to `users/{id}/messages` as `text/plain` base64, within
   `MaximumRequestBytes`. Attachments stay in the draft MIME, smallest first,
   while the request fits. The response must carry `isDraft` true and the
   expected `internetMessageId`; otherwise the draft is deleted and the mail
   fails with `Rejected` and the `ProviderErrorCode` `DraftMessageIdMismatch`,
   which the default classifier fails without a retry.
3. **Files.** Each remaining file is added with `POST .../attachments` as a
   `fileAttachment` when that JSON request fits `MaximumRequestBytes`, or
   otherwise through `createUploadSession`, then `PUT` ranges of
   `UploadChunkBytes` in order until the final 201. Microsoft gives 3 MB as
   the smallest file of an upload session. A file just under 3 MiB, about 2.9 MB
   or more with the default ceiling, does not fit a direct request and is tried as
   an upload. If Graph refuses it, the draft is deleted and the mail fails with
   `MessageTooLarge` and the `ProviderRequest` limit kind.
4. **Send.** `POST users/{id}/messages/{draft}/send`; 202 is acceptance and is
   reported with the `request-id`, as `sendMail` is.

The `uploadUrl` is pre-authenticated. The transport accepts it only when it is an
absolute https URL on `outlook.office.com` or `outlook.office365.com`, on the
default port, with no user info (or, with `AllowUnencryptedLoopback`, the
loopback host of the configured root). It sends
no `Authorization` header to it, follows no redirect, never logs or stores it and
deletes the upload session when a later step fails; a refused URL fails with the
`ProviderErrorCode` `UploadUrlRefused`. The URL's query carries the session
token. .NET records `url.full` with the query redacted by default, and Tasselli
relies on that: do not turn it off with `System.Net.Http.DisableUriRedaction`.

### Outcomes

The transport contract still holds: every failure other than `UnknownOutcome`
means the mail was not sent.

| Failure in | Classified as | Cleanup |
| --- | --- | --- |
| Steps 1 to 3: a 401, 403, 413 or 429, or another 4xx except 408 | The usual mapping: `AuthenticationRequired`, `AccessDenied`, `MessageTooLarge`, `Throttled` with `RetryAfter`, `Rejected` | Delete the draft, best effort |
| Steps 1 to 3: a 408, any 5xx, a redirect, a timeout, a cancellation or a lost connection | `Unavailable`, never `UnknownOutcome`: nothing is sent until step 4 | Delete the draft, best effort |
| Step 4: an HTTP error status | The usual mapping | Delete the draft, best effort |
| Step 4: a timeout or a lost connection | `UnknownOutcome` | None: the draft may be in flight |

This is stricter than the single request in one respect: a timeout before step 4
is retried instead of left unknown. A crash in the middle leaves the outbox item
`Submitting`; the lease sweep marks it `UnknownOutcome`, and with
`ResendUnknownOutcome` the next attempt starts at step 1, which removes the
orphan draft and finds a mail that was in fact sent.

The outbox's `SubmitTimeout` bounds the whole flow and `TimeoutMilliseconds`
bounds each request. A 150 MB file takes about 39 requests; at 50 Mbit/s the
upload takes about 25 seconds. A host that sends such files raises
`SubmitTimeout` and, with it, `Lease`. The mailbox's own maximum send size still
applies (Exchange Online lets administrators set up to 150 MB); a refusal is
`MessageTooLarge` or `Rejected` and is not retried.

A draft whose item never runs again, because it failed for good or was
abandoned and its delete also failed, stays in the mailbox. Find such drafts
with `GET users/{id}/mailFolders/drafts/messages?$select=id,internetMessageId,createdDateTime`
and keep those older than your `SubmitTimeout` whose `internetMessageId` ends
with `@` and your outbox's `MessageIdDomain`. The meter counts deleted drafts in
`tasselli.mail.graph.drafts_deleted` (see
[the mail meter](/tasselli-dotnet/0.41.0/en/background-work#mail-meter)).

Tasselli's own tests run the flow against a loopback fake. Whether Graph keeps
the MIME `Message-ID` as `internetMessageId` on a draft, supports the `$filter`
on it, keeps `Bcc` from MIME as a blind recipient and keeps headers such as
`List-Unsubscribe` and `In-Reply-To` on the sent mail is checked against a test
tenant before each release, not by the automated suite; check it in yours before
you rely on the duplicate check.

SMTP, connected SMTP and the Gmail senders need no new flow: attachments are part
of the MIME, which the MIME budget and the server's `SIZE` (SMTP) or the 35 MiB
media upload (Gmail) already bound.

## Product authority and credentials

Register `AddTasselliConnectedSmtp`, `AddTasselliGraphMail` and
`AddTasselliConnectedGmail`, or only those you need, then resolve
`IConnectedMailTransport` inside the product's authorized execution scope. Its
SubmitAsync receives an opaque connection selector, the
[database index](/tasselli-dotnet/0.41.0/en/connected-mail#database-index) of that connection and an
OutgoingMail request. Unknown/denied selectors return Unavailable. Duplicate provider registration fails
instead of choosing an arbitrary provider.

The host must supply `IMailConnectionAuthority`. ResolveAsync binds the caller and
capability to current connection data. EnsureCurrentAsync must revalidate **all**
snapshot fields, revision, enabled state and current caller grants immediately before
network submission. Checking an ID without validating a forged mailbox/sender/grant
snapshot does not satisfy this contract. Refuse with a `MailSubmissionException`, such as
`new MailSubmissionException(MailFailure.Unavailable)`. Any other exception during a send,
also one of the host's database, counts as `Unavailable`: the mail did not leave, and the
outbox tries it again. The same goes for the SMTP settings source and the token source,
and for a token source that returns null. `HostErrorType` of the failure has the type of
the original exception, and the log line of the outbox ends with it: never its message.
Neither client input nor the DTO is proof.
No allow-all authority or credential implementation is shipped.

Connection protocol, service/user ownership and delegated/application authorization
are independent fields. Graph requires an OAuth mode and a trusted selected mailbox.
It does not automatically send from /me or infer a mailbox from product login.
The current adapter selects /users/{mailbox}/sendMail, including for delegated grants;
the configured provider grant must authorize that exact mailbox and sender alias.
Keep identity login scopes/grants separate from mailbox authorization.

SMTP needs `ISmtpConnectionSettingsSource`, which returns runtime settings bound to
the exact connection snapshot. Password mode requires username/password; anonymous
mode rejects configured password credentials. OAuth mode uses a separate OAuthUsername
and `IMailAccessTokenSource`; password authentication is never a silent fallback.
The old deployment-level AddTasselliMail/IMailTransport path remains available
for already authorized system-mail callers. The
[app-only Microsoft Graph sender](/tasselli-dotnet/0.41.0/en/connected-mail#app-only-microsoft-graph-sender) can replace it.

Graph and Gmail require `IMailAccessTokenSource`; SMTP requires it only for OAuth. It must
acquire/cache tokens through the host's trusted OAuth implementation, serialize refresh,
protect persistence, recheck scopes/audience and fence disconnects. For app-only
Graph connections Tasselli supplies it: see
[app-only Graph tokens for each connection](/tasselli-dotnet/0.41.0/en/connected-mail#app-only-graph-tokens-for-each-connection).
For mailboxes that a person connects by consent, Tasselli supplies the source, the
consent and, with EF Core, the storage: see
[connect a mailbox by consent](/tasselli-dotnet/0.41.0/en/connecting-mailboxes).
MailAccessToken is runtime-only, redacts ToString, and does not serialize its bearer
value. Its lease is bound to connection ID, database index, revision, audience and an
expiry at least 30 seconds away. Do not accept a lease or connection snapshot from a public API.

The Graph adapter is scoped, so user/tenant authorities and token sources cannot
become singleton-captured state. Its pooled socket handler carries no default bearer
header or cookies; authorization is assigned per request. Resolve service ports from
a scope, including in background workers, and dispose scopes/transports correctly.

### SMTP servers that customers name

When a customer types the server of a connected mailbox, your host opens a
connection to an address it did not choose. Say which addresses are allowed when
you register connected SMTP:

```csharp
services.AddTasselliConnectedSmtp(options =>
    options.AllowAddress = GuardedHttpClientFactory.IsPublicAddress);
```

This call takes the place of `AddTasselliConnectedSmtp()`; do not keep both.
`IsPublicAddress`, in `Tasselli.Kernel.Net`, is the
[address rule of the guarded client](/tasselli-dotnet/0.41.0/en/guarded-http#address-rule). When some
customers use an internal server, name it as an exception:

```csharp
IPAddress[] relays = [IPAddress.Parse("10.20.0.25")];
services.AddTasselliConnectedSmtp(options =>
    options.AllowAddress = address =>
        GuardedHttpClientFactory.IsPublicAddress(address)
        || relays.Contains(address));
```

The rule holds for every mail and every connection check, whatever
`SmtpSecurity` the connection has:

- **What it is asked.** Tasselli resolves the server once and asks the rule for
  every address of the name, or for the address itself when the customer typed
  one. An IPv4-mapped IPv6 address is asked as IPv4.
- **When it refuses.** One address that is not allowed refuses the server, and
  so does an exception. The failure is `InvalidConfiguration`, and no connection
  is opened. A name that does not resolve and a server that does not answer stay
  `Unavailable`.
- **Where the connection goes.** To an address the rule allowed, without a
  second resolution. TLS still checks the certificate against the name.
- **How long it takes.** The resolution, the rule and the connection share one
  `SmtpOptions.TimeoutMilliseconds`. Keep the rule quick and free of I/O.
- **What it costs.** Nothing is downloaded to check the server's certificate.
  Revocation is not checked, even with `Strict`. The server must send its
  intermediate certificates: one that leaves them out is refused with
  `Unavailable` and the cause `Tls`, even where another client accepts it. Only
  `InsecureAcceptAny` still accepts it. Check
  the connections you already have when you turn the rule on.

Without `AllowAddress` every address is allowed. A host that constructs
`ConnectedSmtpTransport` itself has no rule until it passes the options to the
constructor.

Your `ISmtpConnectionSettingsSource` decides the rest of the connection:

```csharp
public async Task<SmtpConnectionSettings> ResolveAsync(MailConnection connection, CancellationToken ct)
{
    CustomerSmtp saved = await store.ReadAsync(connection, ct);
    if (saved.Port is not (465 or 587))
    {
        throw new MailSubmissionException(MailFailure.InvalidConfiguration);
    }
    return new(new SmtpOptions
    {
        Host = saved.Host,
        Port = saved.Port,
        Security = saved.Port == 465 ? SmtpSecurity.Tls : SmtpSecurity.StartTls,
        Username = saved.Username,
        Password = protector.OpenMailPassword(
            scope, saved.Host, saved.Port, saved.Username, saved.Password),
    });
}
```

- **Leave the address to the rule.** The name is resolved again when the
  connection opens, so a check of the address here does not decide where it
  goes.
- **Tie the password to its server.** `OpenMailPassword` refuses a server the
  password was not [sealed for](/tasselli-dotnet/0.41.0/en/mail-setup#store-the-password-of-a-connection),
  so a changed host never receives the old password.
- **Limit the network as well.** Let the nodes that send connected mail open
  connections to public addresses only, with a firewall or a network policy, and
  name each internal server they need as an exception.
- **Choose the ports and the security yourself.** Do not take
  `UnencryptedTrustedRelay`, `UnencryptedLoopback` or a relaxed certificate
  policy from the customer's settings.
- **Show the customer one answer.** Say that the server could not be used, and
  keep `Failure`, `Diagnostics` and `StatusCode` for your own logs. Limit how
  often a customer can check a connection.

This concerns connected mailboxes. The server of `AddTasselliMail` comes from
your own configuration and can be an internal relay: the rule does not apply to
it.

### Database index

Every port that can read tenant data receives the database index of
the item it works for. A connection id is unique only within its database, so the
index is explicit: Tasselli never takes it from the request that happens to run
the send.

| Host | Index passed |
| --- | --- |
| No `ITenantDatabaseRouter` registered | null |
| A router, single-database outbox dispatcher | `router.AccountDatabase.Index` (0 for the built-in router) |
| A router, [tenant outbox dispatcher](/tasselli-dotnet/0.41.0/en/background-work#dispatch-the-outbox-of-every-tenant-database) | the index of the database being passed |
| A direct send through `IConnectedMailTransport` | the value you pass, null by default |
| A direct send through a system `IMailTransport` | null, even with a router |

The index reaches `IMailConnectionAuthority.ResolveAsync(connectionId,
databaseIndex, capability, ct)`, `IConnectedMailTransport.SubmitAsync(connectionId,
databaseIndex, message, ct)`, `IConnectedMailConnectionVerifier.VerifyAsync(connectionId,
databaseIndex, ct)`, `MailAttachmentRequest.DatabaseIndex`, `MailOutboxEntry.DatabaseIndex`
and `MailFailureContext.DatabaseIndex`. Every authority sets
`MailConnection.DatabaseIndex` to the `databaseIndex` it was given, and null
stays null. A host with `AddTasselliSingleTenantDatabase` has a router, so its
outbox dispatcher passes 0: an authority that leaves the property null there
fails every connected send from the outbox with `InvalidConfiguration`.

What a host with a router must do:

- **The authority** looks the connection id up only in the named database, sets
  `MailConnection.DatabaseIndex` to it and returns null when that database holds
  none (the send then fails as `Unavailable`, like any unknown id). It must set
  the property: the transport compares it with the index it asked for and refuses
  a different value with `MailFailure.InvalidConfiguration`, because the authority
  answered but from the wrong database, which is a host bug. The default outbox
  classifier retries it until `MaxAttempts`, so a fixed authority lets queued mail
  go out; an authority that never sets the property fails every connected send
  that names a database. `ConnectedMailConnectionVerifier` applies the same check and throws
  `MailConnectionVerificationException` with `InvalidConfiguration`.
  `EnsureCurrentAsync` needs no parameter: it reads `MailConnection.DatabaseIndex`.
- **The token source** copies the connection's index into the token: the
  `MailAccessToken` constructor takes `databaseIndex` right after the connection
  id. `MailMessageComposer.RequireToken` refuses a token whose `DatabaseIndex`
  differs from the connection's with `InvalidConfiguration`. Key your token cache
  on `(DatabaseIndex, ConnectionId, ConnectionRevision)`: a cache keyed by
  connection id alone hands tenant A's token to tenant B as soon as ids repeat
  across databases.
- **A renderer or locale resolver** reads the index from `MailOutboxEntry.DatabaseIndex`.
  `MailDispatchContext.DatabaseIndex` holds it for code that opens the database
  itself without reading the entry; it is set for the item being dispatched and
  null outside a dispatch, in a direct send and in a task that outlives the item.

### App-only Graph tokens for each connection

A host that sends from the Microsoft 365 mailboxes of many customers with its own
identity does not have to write the token source. `AddTasselliGraphConnectionTokens`
requests, caches and renews the app-only token of each connection; the host only
opens the credential:

```csharp
builder.Services.AddTasselliGraphMail();
builder.Services.AddTasselliGraphConnectionTokens<MailboxCredentials>();

public sealed class MailboxCredentials(ICredentialVault vault) : IGraphConnectionCredentials
{
    public async Task<GraphApplicationCredential?> OpenAsync(MailConnection connection, CancellationToken ct)
    {
        var stored = await vault.FindAsync(connection.DatabaseIndex, connection.Id, connection.Revision, ct);
        return stored is null ? null : GraphApplicationCredential.FromCertificate(
            stored.DirectoryId, stored.ClientId, stored.LoadCertificate());
    }
}
```

It answers for Graph connections with `MailAuthentication.ApplicationOAuth`. Every
other request goes to the `IMailAccessTokenSource` the host registered before this
call, in the caller's scope and with its own lifetime; without one it fails with
`AuthenticationRequired`. A source registered after this call replaces it, and the
host does not start.

What the host must do:

- **Raise the connection revision** whenever the credential, the directory or the
  application changes, and never lower it. A higher revision drops the token of the
  lower one. A lower one fails with `InvalidConfiguration` and sends no request.
- **Look the credential up by `connection.DatabaseIndex`**, never by the current
  user or tenant. One request serves every caller of the same connection, so the
  port runs in a scope of its own and does not see their `AsyncLocal` values.
- **Return a new credential each time.** Tasselli disposes it, certificate
  included, after the token request.
- **Log its own errors.** The failure below keeps nothing of what the port threw.
- **Prove who owns the directory.** When many customers approved one application,
  the directory id must come from a validated sign-in of an administrator of that
  directory. The `tenant` value of the consent redirect passes through the browser
  and proves nothing alone. A customer who can type the id can send from the
  mailbox of another customer, and Tasselli cannot see the difference. One
  application shared by several directories has not been tested on Microsoft 365.

`GraphConnectionTokenCache.Forget(databaseIndex, connectionId)` removes a
disconnected mailbox from memory at once, on this node. Other nodes keep the token
until it expires, but the authority is asked again before every send. It does not
reach the tokens of mailboxes [connected by consent](/tasselli-dotnet/0.41.0/en/connecting-mailboxes).

| `GraphConnectionTokenOptions` | Default | Meaning |
| --- | --- | --- |
| `MaximumConnections` | 1,000 | 1 to 100,000. The least recently used connection leaves first, never one with a request in progress. About 12 KB each with a token of 2,000 characters |
| `TimeoutMilliseconds` | 10,000 | One deadline for the port and the token request together |
| `RefreshBeforeExpiry` | 5 minutes | As for the [system sender](/tasselli-dotnet/0.41.0/en/connected-mail#token-cache-and-outcomes) |
| `Authority` | `https://login.microsoftonline.com/` | Never part of the credential, so stored data cannot send it elsewhere |

Every failure happens before the mail is submitted, so the outbox never reads it as
an unknown outcome:

| Cause | `MailFailure` |
| --- | --- |
| The port throws, the deadline passes, the caller stops waiting, or `Forget` or a higher revision overtakes the request | `Unavailable` |
| The port returns null, or Entra ID refuses the credential | `AuthenticationRequired` |
| An invalid credential, certificate, directory or application | `InvalidConfiguration` |
| Entra ID asks to wait, for that connection only, or the cache is full of requests in progress | `Throttled` |

When Graph answers 401, the connected transport drops the token it used, and the
next send requests a new one.

### Check a Graph connection

`AddTasselliGraphConnectionVerifier` adds app-only Graph connections to
`IConnectedMailConnectionVerifier`. It needs `AddTasselliGraphConnectionTokens`. The
check requests a new token and sends nothing:

```csharp
builder.Services.AddTasselliGraphConnectionVerifier();

MailConnectionVerification result = await verifier.VerifyAsync(connectionId, databaseIndex, ct);
if (result.Scope == MailVerificationScope.Credentials)
{
    // Entra ID accepted the application. Whether it may send from this mailbox is not known yet.
}
```

Do not show the mailbox as ready because of this result. Exchange Online can limit an
application to some mailboxes, and the token does not say so: a refusal appears at
the first real send, as `AccessDenied`. To close the gap, send a test mail the person
asked for. An administrator can also run `Test-ServicePrincipalAuthorization`, which
tests only the grants made in Exchange and can answer yes before sending works.

After a success the next send on this node requests a new token too, so a permission
granted meanwhile applies. A failed check leaves the cached token in place.

| `MailFailure` of the check | Meaning |
| --- | --- |
| `AuthenticationRequired` | The certificate or secret is missing or was refused |
| `InvalidConfiguration` | Unknown directory or application, an invalid credential or mailbox id, or a connection that is not app-only |
| `AccessDenied` | The connection has no `VerifyConnection` capability |
| `Throttled`, `Unavailable` | Nothing is known: try again later. `Unavailable` also covers an unknown connection |

The SMTP check answers `Credentials` when it authenticated and `Unspecified` for an
anonymous connection. The login may belong to a relay, so it proves nothing about
the mailbox either. A verifier written by the host answers `Unspecified` unless it
sets `Scope`. Two verifiers for Graph stop the host at start.

### Gmail mailboxes

`AddTasselliConnectedGmail`, in `Tasselli.Mailing.Google`, sends from the Gmail
mailbox of a person who gave consent. The token comes from
[connect a mailbox by consent](/tasselli-dotnet/0.41.0/en/connecting-mailboxes), where Tasselli asks for
the consent, stores it and renews it (RFC 0022), or from a source of your own, as
below.

```csharp
builder.Services.AddScoped<IMailConnectionAuthority, MailboxAuthority>();
builder.Services.AddScoped<IMailAccessTokenSource, MailboxTokens>(); // your OAuth code
builder.Services.AddTasselliConnectedGmail();

// What MailboxAuthority returns for a Gmail mailbox:
new MailConnection(row.Id, row.Revision, MailProvider.Gmail, MailboxOwnership.User,
    MailAuthentication.DelegatedOAuth, row.Address, MailCapability.Send, [row.Address])
{
    DatabaseIndex = databaseIndex,
};
```

- **Scope.** The token needs `https://www.googleapis.com/auth/gmail.send` and nothing
  else. Google calls it a sensitive scope and
  [reviews the application](https://developers.google.com/identity/protocols/oauth2/production-readiness/sensitive-scope-verification)
  before people outside your organization can use it without a warning.
- **Mailbox.** `MailboxId` is the full address, and every request names it. `me` is
  refused, because it would send from whichever mailbox the token belongs to. A 403 for
  the token of another account becomes `AccessDenied`; this case has not been tried on
  Gmail itself.
- **Authentication.** Only `DelegatedOAuth`. `ApplicationOAuth` fails with
  `InvalidConfiguration`; for one mailbox of a Workspace, use the
  [system sender](/tasselli-dotnet/0.41.0/en/transactional-mail).
- **Token.** The source is asked for `MailTokenAudience.Gmail` and answers with the id,
  revision and [database index](/tasselli-dotnet/0.41.0/en/connected-mail#database-index) of the connection.
  The authority is asked before the token and again just before the mail leaves.
- **Refused token.** If your source keeps tokens in memory, implement
  `IRefusedTokenSource` of `Tasselli.Mailing` on the same class. After a 401 from Gmail
  or Graph, `Invalidate` receives the refused token: drop it if it is still the one you
  hold, and the next send asks for a new one. The method must not throw.
- **With app-only Graph tokens.** Register your source before
  `AddTasselliGraphConnectionTokens`, which passes Gmail requests and refused tokens on
  to it.
- **Limits.** `GmailOptions` has a timeout of 30 seconds and a MIME budget of 10 MiB by
  default. The budget can be raised up to the 35 MiB that Gmail accepts, and
  `MailConnection.MaximumMimeBytes` can lower it.
- **Outcomes.** Those of the
  [system sender](/tasselli-dotnet/0.41.0/en/transactional-mail#configure-tasselli-for-google-workspace). A
  connection cut after the upload began is `UnknownOutcome`.
- **No check and no reading.** `IConnectedMailConnectionVerifier` and `IMailboxReader`
  answer `Unavailable` for a Gmail connection, unless your host registers its own
  `IMailConnectionVerifier` or `IMailboxProviderReader`.

The outbox sends from these mailboxes like from any other
[connection](/tasselli-dotnet/0.41.0/en/background-work#persist-before-delivery). With your own source, a
sign-in that Google refuses is retried until `MaxAttempts`, then the item fails,
unless the source sets `MailSubmissionException.Hold`. A
[consent that ended](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#when-a-consent-ends) holds the mail.

## App-only Microsoft Graph sender

`AddTasselliGraphSystemMail` registers a Graph
`IMailTransport` for host-owned system mail, such as transactional messages, as an
alternative to SMTP from `AddTasselliMail`. Register one of the two: each
call throws `InvalidOperationException` when an `IMailTransport` is already
registered, in either order. Tasselli does not switch transports from
configuration: the host chooses the registration in code, typically from its own
setting, and loads the certificate itself.

The sender is bound to one mailbox, `MailboxId`, and calls
`/users/{MailboxId}/sendMail`. `From` must parse to an address listed in
`AllowedSenders`, compared on the full address ignoring case; otherwise the send
fails with `AccessDenied` before a token request or any HTTP call. The display name
and Reply-To are not checked. List only the mailbox's own primary address or its
aliases: any other address depends on SendAs rights in Exchange and is rejected
there. It uses the same MIME composition, size checks, redirect and cookie policy,
request-id correlation and status classification as `GraphMailTransport`.
Sovereign clouds are not supported.

### Authorization modes

The sender requests an app-only token for `https://graph.microsoft.com/.default`
and does not inspect which grant authorizes it, so the tenant can use either mode.
The [transactional mail guide](/tasselli-dotnet/0.41.0/en/transactional-mail#choose-an-authorization-mode)
has the step-by-step setup and the move from Mode B to Mode A.

| | Mode A, restricted (recommended) | Mode B, tenant-wide |
| --- | --- | --- |
| Grant | Exchange RBAC for Applications role `Application Mail.Send` over a management scope or administrative unit | Microsoft Graph `Mail.Send` application permission with admin consent in Entra |
| Scope | Mailboxes in the scope | Every mailbox in the tenant; only Tasselli's `MailboxId` and `AllowedSenders` limit the sender |
| Setup effort | Entra app plus Exchange Online PowerShell | Entra admin center only |
| Blast radius if the certificate leaks | The scoped mailbox | Any mailbox in the tenant |
| Propagation time | 30 minutes to 2 hours of Exchange caching | Not documented by Microsoft |

Do not combine them: Entra and RBAC for Applications permissions add up, so an
Entra `Mail.Send` grant removes the scoping of Mode A. Mode B suits a tenant
dedicated to the application's mail or a quick start that later moves to Mode A.
The legacy Application Access Policy can still restrict Mode B.

### Entra app registration

1. Register a single-tenant application in Microsoft Entra ID and note its
   application (client) ID and the directory (tenant) ID.
2. Mode A: the role assignment below grants `Mail.Send` for the scoped mailbox,
   so do not add the Microsoft Graph `Mail.Send` application permission in Entra,
   and remove it if it was granted: an Entra grant is tenant-wide and adds to the
   scoped role. Mode B: add `Mail.Send` as an application permission and grant
   admin consent; optionally restrict it with the legacy Application Access
   Policy.
3. Add a certificate credential (preferred) or a client secret.

### Restrict the app to one mailbox

This is Mode A, the recommended route: Exchange RBAC for Applications. In Exchange Online
PowerShell, use the object ID of the enterprise application (service principal),
not of the app registration:

```powershell
Connect-ExchangeOnline
New-ServicePrincipal -AppId <client-id> -ObjectId <service-principal-object-id> -DisplayName "Example system mail"
New-ManagementScope -Name "Example noreply" -RecipientRestrictionFilter "PrimarySmtpAddress -eq 'noreply@example.com'"
New-ManagementRoleAssignment -App <client-id> -Role "Application Mail.Send" -CustomResourceScope "Example noreply"
Test-ServicePrincipalAuthorization -Identity <client-id> -Resource noreply@example.com
```

The legacy route restricts a Mode B grant with an Application Access Policy over a
mail-enabled security group that contains only the mailbox:

```powershell
New-ApplicationAccessPolicy -AppId <client-id> -PolicyScopeGroupId noreply-senders@example.com -AccessRight RestrictAccess -Description "Example system mail"
Test-ApplicationAccessPolicy -AppId <client-id> -Identity noreply@example.com
```

RBAC for Applications changes take between 30 minutes and 2 hours to take effect
because Exchange caches them; `Test-ServicePrincipalAuthorization` bypasses that
cache, so it can report access before sending works. Tasselli does not call these
cmdlets or verify the tenant configuration.

### Certificate credential

The token source sends a signed JWT client assertion to
`https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token` with the scope
`https://graph.microsoft.com/.default`. The header carries `alg` (`PS256` by
default, `RS256` through `AssertionAlgorithm`), `typ` and `x5t#S256`, the base64url
SHA-256 thumbprint of the certificate. Microsoft documents `x5t#S256` with PS256;
RS256 is offered for compatibility and has not been verified against a live
tenant by Tasselli. The claims are `aud` set to the token
endpoint, `iss` and `sub` set to the client ID, a random `jti`, `nbf`, `iat` and
an `exp` five minutes later.

Use an RSA certificate of at least 2048 bits. Upload only the public part (`.cer`)
to the app registration and load the private key in the host from a protected
store, for example `X509CertificateLoader.LoadPkcs12FromFile`. The token source
keeps the certificate object it was configured with, so it must stay undisposed
for the life of the service provider, and rotating it requires a restart. A
key that cannot sign with the configured padding fails options validation at
startup; a key disposed later fails with `InvalidConfiguration` before any request.
`ClientSecret` is the alternative credential; exactly one of the two must be set.

### Configuration

```csharp
X509Certificate2 certificate = X509CertificateLoader.LoadPkcs12FromFile(
    certificatePath,
    certificatePassword);
builder.Services.AddTasselliGraphSystemMail(options =>
{
    options.MailboxId = "noreply@example.com";
    options.AllowedSenders.Add("noreply@example.com");
    options.Application.TenantId = "example.com";
    options.Application.ClientId = "<client-id>";
    options.Application.ClientCertificate = certificate;
});
```

`TenantId` is the directory GUID or a verified domain name; `common`,
`organizations` and `consumers` are rejected. The authority is fixed to
`https://login.microsoftonline.com/` and `options.Graph` is the same
`GraphMailOptions` profile as connected Graph, fixed to
`https://graph.microsoft.com/v1.0/`. Both accept a numeric HTTP loopback address
only with their own `AllowUnencryptedLoopback` for controlled fixtures. Options
are validated on start.

### Token cache and outcomes

`GraphApplicationTokenSource` is a singleton (an existing registration is kept).
It caches the token and starts a refresh `RefreshBeforeExpiry` (default five
minutes, at most half the lifetime) before expiry. While the cached token has more
than one minute left, callers keep receiving it and the refresh runs in the
background; if that refresh fails, the unexpired token remains in use. Concurrent
callers share one in-flight token request and its result, success or failure, and
cancelling a caller stops only its own wait. A `Throttled` or `Unavailable` failure
with Retry-After blocks token requests until that time, capped at 10 minutes;
callers then get a new exception with the remaining delay and no request is sent.
When Graph answers 401, the system sender drops the token it used so the next send
requests a new one.
Secrets, assertions and tokens never appear in exceptions or `ToString`, and the
package does not log. Token failures happen before any mail is submitted:

| Token endpoint result | `MailFailure` |
| --- | --- |
| `invalid_client` | `AuthenticationRequired` |
| `unauthorized_client`, `invalid_scope` and other 4xx | `InvalidConfiguration` |
| 429 | `Throttled`, with `RetryAfter` |
| 408, 5xx, network failure or timeout | `Unavailable`, with `RetryAfter` when sent |

The OAuth `error` value is kept in `ProviderErrorCode`; `error_description` is
discarded. Graph `sendMail` results map as follows:

| Graph result | `MailFailure` |
| --- | --- |
| 202 | accepted, `MailSubmission` |
| 401 | `AuthenticationRequired` |
| 403 | `AccessDenied` |
| 413 | `MessageTooLarge` |
| 429 | `Throttled`, with `RetryAfter` |
| other 4xx except 408 | `Rejected` |
| 503 | `Unavailable`, with `RetryAfter` |
| name resolution or TLS handshake failure | `Unavailable` |
| 408, 504, other 5xx, connection failure or timeout | `UnknownOutcome`, with `RetryAfter` when sent |

A 504 is a gateway timeout: Graph may already have accepted the message, so it stays
`UnknownOutcome` rather than transient, unlike 429 and 503. A 503 and failures that
occur before a connection exists mean nothing was submitted.

For 4xx responses, `ProviderErrorCode` carries the Graph `error.code` read from at
most 16 KiB of JSON, kept only when it is 1 to 64 ASCII letters, digits, `.`, `-`
or `_`. The rest of the body is never returned. Connected Graph submissions fill
the same property. `UnknownOutcome` may still have been delivered, so reconcile
before retrying it; nothing is retried automatically.

## Endpoint, TLS and error behavior

GraphMailOptions defaults to `https://graph.microsoft.com/v1.0/`, with a bounded
10-second timeout. Arbitrary remote origins, URI credentials/query/fragment and
other paths are rejected. Only an explicit numeric HTTP loopback override supports
controlled fixtures. National-cloud endpoints are not implemented by this profile.
Redirects are disabled. Errors never include provider bodies, bearer values or raw
SMTP replies. Standard TLS certificate validation is the default.

Required STARTTLS and implicit TLS do not downgrade automatically. Cleartext to a
named relay requires the explicit UnencryptedTrustedRelay policy; credentials
over cleartext require their own explicit opt-in. Numeric loopback has a separate
test mode. Per-connection certificate relaxation is available as documented above;
it does not disable validation globally. See [host compatibility](/tasselli-dotnet/0.41.0/en/host-compatibility).

The adapters return MailSubmission only after SMTP acceptance, Graph HTTP 202 or
Gmail HTTP 200.
The logical MessageId is not a delivery receipt, provider object ID or deduplication
key. Graph's optional ProviderRequestId is request correlation only.

Connected transports classify failure as Unavailable, InvalidConfiguration,
AuthenticationRequired, AccessDenied, Throttled, Rejected or UnknownOutcome.
The explicit `MessageTooLarge` outcome is described above.
Graph 401/403/429 preserve authentication/authorization/throttling distinctions;
ordinary 4xx rejection is explicit, while 408, 504, other 5xx and connection failure
after entering submission remain conservatively uncertain. Graph 503,
name resolution and TLS handshake failures are `Unavailable`. Retry-After supports delta/date forms,
bounded to 0-24 hours. No status causes an automatic retry or reauthentication replay.
SMTP command rejection has a known negative outcome; a dropped response after DATA
is UnknownOutcome. Until the server has asked for the content, a lost connection, a
timeout or a cancellation is Unavailable: nothing was sent. Cancellation after external
submission starts also cannot prove that no message was sent. Preserve that outcome with a non-cancelled cleanup workflow.

Rechecking grants cannot atomically cancel already in-flight SMTP/Graph processing.
SMTP/Graph cannot join the product DB transaction or promise exactly-once delivery.
The Tasselli outbox persists intents, retries known failures, keeps
unknown outcomes unknown unless the host opts into a resend, and logs every attempt;
see [the outbox](/tasselli-dotnet/0.41.0/en/background-work#persist-before-delivery). Products still own
audit, reconciliation and disclosure of ambiguous outcomes. No network call is
performed merely by service registration.

## Read a mailbox

`IMailboxReader` lists the new messages of a folder from a saved position, opens one
message and streams its attachments or its original form. It never changes the mailbox.
`AddTasselliGraphMailboxReader()` registers the reader for Microsoft 365 and
`AddTasselliImapMailboxReader<TSettings>()` the one for IMAP servers. Tasselli has no
background job and no message store. For another provider a host registers its own
`IMailboxProviderReader` and calls `AddTasselliMailboxReader`. A second reader for one
provider fails at start. Defined in RFC 0020. To set up the reader and import messages,
follow [read a connected mailbox](/tasselli-dotnet/0.41.0/en/reading-mailboxes).

- **What may be read.** Reading needs `MailCapability.Read` and the exact folder ids in
  `MailConnection.ReadableFolders`. Without them nothing can be read;
  `MailConnection.EveryFolder` allows all of them. `ListFoldersAsync` shows every folder
  name and needs `MailCapability.ListFolders`: give it to the screen that configures the
  connection, not to the import job. An `IMailConnectionAuthority` that compares
  snapshots has to compare `ReadableFolders` as well.
- **Database.** Every call names the
  [database index](/tasselli-dotnet/0.41.0/en/connected-mail#database-index) of the connection, null on a host
  without tenant databases. A cursor of another connection, database, mailbox or folder
  fails with `InvalidConfiguration`.
- **Import.** Save the messages and `Next` in one transaction, and only if the saved
  cursor is still the one that was read. Store `MailboxItemKey.Identity` with a unique
  index next to the connection, since a later page can repeat a message. Never use
  `InternetMessageId` for this: the sender writes it. A page with `Restart` has no
  `Next` and must not replace the saved cursor.
- **Untrusted content.** Names, types, HTML and files come from the sender. Sanitize
  HTML before you show it, store files under names of your own and scan them. Do not
  answer a message by yourself unless `IsAutomatic` is false.
- **Limits.** A page has 1 to 200 messages, a body 1,000,000 characters and a message 200
  listed attachments. A download needs a `maximumBytes` of at most 150 MB and must be
  disposed. Failures are `MailboxReadException`, without words of the message or the
  server. The [mail meter](/tasselli-dotnet/0.41.0/en/background-work#mail-meter) counts calls, messages, bytes
  and failures by provider.

## Verification boundaries

Real loopback SMTP tests cover old API compatibility, rich envelopes, password and
XOAUTH2, rejection and response loss. Graph tests use actual HTTP requests and MIME
parsing for delegated/application modes, authority/token isolation, revocation before
I/O, redirects, status classification, throttling and ambiguous cancellation/disconnect.
Connected Gmail has the same tests over a loopback upload endpoint and one run through
the outbox; nobody has sent from a real Gmail mailbox yet. What was tried by hand with
real accounts, and what was not, is in the guide of the
[consent flow](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#what-has-not-been-tried).
Independent packed consumers compile/run the new provider and provider-free reader
contracts. Existing session/MFA/PostgreSQL suites remain required regression gates.
The automated tests use no live mailbox or provider registration.

Protocol references: [Graph sendMail](https://learn.microsoft.com/en-us/graph/api/user-sendmail?view=graph-rest-1.0)
and [Graph throttling](https://learn.microsoft.com/en-us/graph/throttling).
