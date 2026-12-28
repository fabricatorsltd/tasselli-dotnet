# RFC 0020: Reading connected mailboxes

- Status: Accepted
- Target version: Not scheduled
- Created: 2026-12-22
- Discussion: https://github.com/fabricatorsltd/tasselli-dotnet/discussions/51
- Tracking issue: [#68](https://github.com/fabricatorsltd/tasselli-dotnet/issues/68)
- Supersedes: None
- Superseded by: None

## Summary

Tasselli gets two readers for the mailboxes a host connects: one for Microsoft
365 through Graph and one for any IMAP server. A reader lists new messages of a
folder from a saved position, opens one message, and streams its attachments or
its original form. It never changes the mailbox.

The host keeps the messages. Tasselli brings no table, no background job and no
screen. The reading contracts that exist today, which nothing implements, are
replaced.

## Motivation

A business application that sends mail for its customers soon needs the answers:
the reply to an invoice, the supplier's document, the notice that an address no
longer exists. Tasselli has the interface `IMailboxReader` and no
implementation, so each host has to write this itself.

The hard parts are the same for everyone:

- **Continuing without gaps.** Graph and IMAP remember a position in different
  ways, and both can lose it.
- **Not importing twice.** The same message can come back, and its `Message-ID`
  is written by the sender.
- **Hostile content.** Every byte comes from outside: names, sizes, HTML,
  nesting, headers.
- **Automatic mail.** An application that answers an absence notice can start a
  loop.

Writing the contract for both kinds of server at once keeps it from taking the
shape of the first one.

## Guide-level explanation

### Register a reader

```csharp
builder.Services.AddTasselliGraphMailboxReader();
builder.Services.AddTasselliImapMailboxReader<ImapSettings>();
```

A connection has one provider. A Microsoft 365 connection can both send and
read. IMAP is a provider of its own, so a mailbox that sends through SMTP needs
a second connection to be read, and the host links the two. Reading needs the
`Read` capability and the folders that may be read:

```csharp
new MailConnection(/* as for sending */)
{
    ReadableFolders = ["inbox-id"],
};
```

Without `ReadableFolders` nothing can be read.

### Import new messages

```csharp
MailboxReadPage page = await reader.ReadAsync(
    new MailboxReadRequest(connectionId, databaseIndex, folderId, saved.Cursor)
    {
        ReceivedSince = saved.Cursor is null ? saved.StartFrom : null,
    }, ct);

if (page.Restart is { } reason)
{
    // The position is no longer valid. Nothing was read.
    await store.PlanRestartAsync(saved, reason, ct);
    return;
}
foreach (MailboxMessage message in page.Messages)
{
    if (await store.ExistsAsync(message.Key.Identity, ct)) continue;
    MailboxContent? content = await reader.GetContentAsync(connectionId, databaseIndex, message.Key, ct);
    if (content is not null) store.Add(message, content);
}
await store.CommitAsync(page.Next!, replaces: saved.Cursor, ct);
```

The new messages and the cursor are saved in one transaction, and only if the
saved cursor is still the one that was read, so that two jobs cannot undo each
other. The same condition holds for the plan of a restart. If the process stops
before the commit, the next run reads the same page again. `page.HasMore` says
whether to ask again at once or at the next scheduled run.

### Read an attachment

```csharp
await using MailboxDownload? file = await reader.OpenAttachmentAsync(
    connectionId, databaseIndex, message.Key, attachment.Id, maximumBytes: 25_000_000, ct);
```

The name and the type come from the sender. Store the file under a name of your
own, scan it, and never decide from its type that it is safe.

## Reference-level explanation

### Contracts

They replace the ones in `MailboxReading.cs`.

```csharp
public interface IMailboxReader
{
    Task<ImmutableArray<MailboxFolder>> ListFoldersAsync(
        string connectionId, short? databaseIndex, CancellationToken cancellationToken = default);
    Task<MailboxReadPage> ReadAsync(
        MailboxReadRequest request, CancellationToken cancellationToken = default);
    Task<MailboxContent?> GetContentAsync(
        string connectionId, short? databaseIndex, MailboxItemKey key, CancellationToken cancellationToken = default);
    Task<MailboxDownload?> OpenAttachmentAsync(
        string connectionId, short? databaseIndex, MailboxItemKey key, string attachmentId,
        long maximumBytes, CancellationToken cancellationToken = default);
    Task<MailboxDownload?> OpenOriginalAsync(
        string connectionId, short? databaseIndex, MailboxItemKey key,
        long maximumBytes, CancellationToken cancellationToken = default);
}

public sealed record MailboxReadRequest(
    string ConnectionId, short? DatabaseIndex, string FolderId,
    MailboxReadCursor? Cursor = null, int PageSize = 50)
{
    /// <summary>Leaves out older messages of the first round. Refused together with a cursor.</summary>
    public DateTimeOffset? ReceivedSince { get; init; }
}

public sealed record MailboxReadPage(
    ImmutableArray<MailboxMessage> Messages, MailboxReadCursor? Next, bool HasMore)
{
    public MailboxRestart? Restart { get; init; } // CursorExpired, FolderReplaced or AccountChanged
}

public sealed record MailboxMessage(
    MailboxItemKey Key, string? InternetMessageId, string? Subject, MailboxAddressLine? From,
    DateTimeOffset? ReceivedAt, bool? HasAttachments, bool Unreadable);

public sealed record MailboxItemKey(
    MailProvider Provider, string MailboxId, string FolderId, string ItemId, string? Epoch, string? Account)
{
    public string Identity { get; } // 64 lowercase hexadecimal characters
}

public sealed record MailboxContent(
    ImmutableArray<MailboxAddressLine> To, ImmutableArray<MailboxAddressLine> Cc,
    ImmutableArray<MailboxAddressLine> ReplyTo, MailboxBody? Text, MailboxBody? Html,
    ImmutableArray<MailboxAttachment> Attachments, bool AttachmentsTruncated,
    MailboxReplyHeaders Headers, bool Incomplete);

public sealed class MailboxDownload : IAsyncDisposable
{
    public Stream Content { get; }
}
```

`IMailboxReader` is a facade. It resolves the connection, compares its database
index with the one asked for, as sending does, and hands over to the
`IMailboxProviderReader` of the connection's provider. A second reader for one
provider fails at start.

`HasAttachments` is a hint. Graph leaves out inline files, and the content has
the real list.

The list holds no bodies on purpose. A page of messages then has a small, known
size, and a host that finds a message it already has downloads nothing more.

### Who may read what

- `ReadAsync`, `GetContentAsync` and both downloads need `MailCapability.Read`.
  The authority is asked before the token or password is fetched and again
  before the first request, as for sending.
- `ReadableFolders` is a new property of `MailConnection`. Empty means no
  folder. `MailConnection.EveryFolder` allows all of them, and the host has to
  write it.
- An unset `ReadableFolders` means no folder too. Ids are compared exactly, and
  a folder does not include the ones inside it. An authority that compares
  snapshots must compare this property as well.
- Every call checks the folder. For Graph, a message key alone would open a
  message anywhere in the mailbox, so the reader asks for the current folder in
  the same request as the content. A download asks for it right before. A
  message moved in between those two requests can still be read, and the guide
  says so.
- **Gone or moved away.** `GetContentAsync` and the downloads give null for a
  message that no longer exists and for one that is now in a folder that is not
  allowed. An import then goes on, and the two cases look the same to the
  caller.
- **Null speaks only about the message**, never about the configuration. The
  reader first compares the folder in the key with `ReadableFolders` and fails
  with `AccessDenied` when it is no longer allowed. An IMAP account that differs
  from the key fails with `InvalidConfiguration`. Otherwise an import would skip
  a whole page because of a setting that someone corrects an hour later.
- `ListFoldersAsync` shows the names of every folder, because someone has to
  choose. It needs the new `MailCapability.ListFolders`, which a host gives to
  the screen that configures the connection and not to the import job. The
  shared check of a connection has to accept it.
- A key of another mailbox or provider is refused with `InvalidConfiguration`.
- Ids that go into a request are checked first: an attachment id of IMAP must be
  a part number of digits and points and nothing else, and those of Graph are
  escaped. An id that has another form finds nothing, like an unknown one.

### Identity of a message

`MailboxItemKey.Identity` is the value a host stores with a unique index, next
to its connection. It is a SHA-256 over the parts below, each with its length,
in lowercase hexadecimal. The ids of Graph differ by upper and lower case, and a
database that ignores case would otherwise take two messages for one.

| | Made of | Changes when |
| --- | --- | --- |
| Graph | Mailbox and immutable id | The message goes to an archive mailbox, or is exported and imported again |
| IMAP | Mailbox, account, folder, `UIDVALIDITY` and UID | The message moves to another folder, the server numbers the folder again, or the connection points to another account |
| Both | | The host writes `MailboxId` in another way, such as an address in place of an object id. Use a value that does not change |

- Every Graph request sends `Prefer: IdType="ImmutableId"`.
- The IMAP account is a hash of host, port and user name. Before opening a UID,
  the reader compares account and `UIDVALIDITY` with the key, so an old key
  never opens another message. A different `UIDVALIDITY` gives null, because the
  next read reports `FolderReplaced`.
- `InternetMessageId` is not an identity. The sender writes it, so two messages
  can share one, and someone could copy a known one to have a message ignored.

### Cursor

- A cursor holds the connection id, the database index, the provider, the
  mailbox, the folder and an opaque state. One that does not match the request
  fails with `InvalidConfiguration`.
- **The connection revision is no longer part of it.** A new password raises the
  revision, and reading a whole mailbox again for that would be waste. For IMAP
  the state holds the account. When that differs, the page has `Restart =
  AccountChanged`.
- **Size.** The state has at most 64 KB. When a server gives a longer one, the
  call fails and the saved cursor stays valid.
- It is sensitive and has no meaning to a client. It never leaves the server.
- **Rounds.** A round starts without a cursor or after a page with `HasMore ==
  false`, and ends with the next such page. `Next` is always set, except
  together with `Restart`. A null `Next` must never replace a saved cursor.
- **`ReceivedSince`** belongs to the first round and is kept in the cursor until
  that round ends. After it, every new message counts, whatever its date,
  because someone can move an old message into the folder.
- **Once per page.** A page never holds the same identity twice. Across pages it
  can come back.

### Graph

- The reader uses the delta query of one folder with `changeType=created`, and
  only the fields of the list. Entries that report a removal are skipped. An
  entry without the selected fields is a change of state and is skipped as well.
  A message moved into the folder counts as created, also when it left and came back.
- **Address.** Graph returns full URLs for the next page. The reader keeps only
  the token in them and builds the address again under the configured root, so a
  cursor can never send a bearer token to another host.
- **Order and repeats.** Microsoft guarantees neither the order nor that a
  message appears once. The unique index is what prevents a double import.
- **Page size.** It is a wish. When Graph returns more, the page holds all of
  it.
- **Lost position.** `410 Gone` and `syncStateNotFound` give `Restart =
  CursorExpired`. Microsoft names that code only as an example, so any other
  client error on a saved token, except one about sign-in, rights, waiting or the
  mailbox itself, does the same. The time a position stays valid is not fixed.
- **`ReceivedSince`** is applied by the reader and not sent as a filter, because
  Graph returns at most 5,000 messages of a filtered delta query. The first
  round therefore walks the whole folder, and pages can be empty while `HasMore`
  is true.
- **Bodies.** Graph gives one format for each request. The reader asks for none, so the
  body comes in its own: asked for HTML, Graph would convert a text. It cleans HTML by
  default, and the reader derives no text from it: `Text` is set only for a message that
  has no HTML.
- **A folder in the address protects nothing.** Graph opens a message through any folder,
  so only `parentFolderId` of the answer counts. A well-known name such as `inbox` is
  refused on the first page, since no message has it as `parentFolderId`.
- **A message Graph cannot give.** After a second failure the reader asks without body
  and headers, and then for the folder. When the folder answers, the message comes back
  as `Incomplete`. A page of the list that fails is asked for again with one entry.
- **Memory.** A JSON answer is read up to 8 MB. When a message is larger, the
  reader asks again without the body and sets `Incomplete`. The list of
  attachments is asked for without their content.
- **Permission.** For chosen mailboxes, the Exchange role `Application
  Mail.Read` and **no** `Mail.Read` grant in Entra ID. The two add up, so a
  grant in Entra ID opens every mailbox whatever the role says. `Mail.ReadBasic`
  is not enough, since it leaves out bodies and attachments.
- **Tokens** come from `IMailAccessTokenSource` with the audience
  `MicrosoftGraph`, so the source of RFC 0019 serves this too.

### IMAP

- **Settings.** `IImapConnectionSettingsSource` gives host, port, security, user
  name and password for the exact connection, like the one for SMTP. OAuth uses
  the token audience `Imap`.
- **Encryption** is required: TLS from the start on port 993, or a mandatory
  `STARTTLS` on port 143. The certificate must be valid. There is no setting
  that accepts any certificate.
- **Destination.** A customer often types the host name. The reader connects
  through the connector of the guarded HTTP client, which refuses private,
  loopback and link-local addresses and uses the address it checked. Nothing is
  downloaded to check the certificate, so the server must send its intermediate
  certificates, and revocation is not checked.
- **Exceptions** are options of the host at registration, never part of a
  connection: more ports, `AllowAddress`, a function that replaces the address
  rule as the one of connected SMTP does, and loopback without encryption for
  tests.
- **Signing in.** One mechanism is chosen and tried once, so that a refused
  password is not sent again under another one and does not lock the account.
- **Read only.** The folder is opened with `EXAMINE`, so the server itself
  refuses any change, the read flag included. When the server does not confirm
  that the folder is read-only, the call fails.
- **Position.** The state is the account, `UIDVALIDITY`, the highest UID that is
  done, the last UID of the round and the bound of the first round. At the start
  of a round the reader notes the last UID the folder has. The round covers the
  UIDs up to it in ascending order, and at its end that UID is the position,
  also when nothing matched. A message that a server returns outside the range
  is dropped, and the order of a search answer is not trusted, since RFC 4731
  promises none. The UIDs are searched in windows, because the answer for a whole
  large folder has no useful limit. An empty window moves the position on and
  makes the next one larger, so gaps in the numbers cost few searches.
- **Lost position.** Another `UIDVALIDITY` gives `Restart = FolderReplaced`.
- **`ReceivedSince`** uses the server's search from two days earlier, because
  that search ignores time and time zone, and then the exact time.
- **The list** asks for the UID, the time received, the size and a few header
  fields, not for the envelope or the structure. MailKit ends the connection on
  many malformed envelopes, and reads a malformed header field without harm.
  `HasAttachments` is then a guess from the content type. The structure is asked
  for one message at a time, with its content.
- **A message that breaks the list.** When a page still fails, the reader
  connects again and asks for each message alone. The failed page counts as the
  first failure of the first message it did not bring. One that fails twice, a
  server that stops answering included, while the server answers another command,
  is listed with its key and `Unreadable`. So is one whose header is too long to
  be read; the time received is set when the server gave it. After three such
  reconnections, or shortly before its deadline, the reader returns the messages
  done so far, at least one, with the position after the last of them and
  `HasMore` true. Many bad messages in a row then slow the import down and do
  not stop it.
- **A slow server.** When a list breaks or the deadline ends it, the messages
  that had arrived before the first missing one are done. A call that has
  nothing done yet goes on until its deadline: it moves the position or fails,
  and never returns an empty page with the same position. A server that is this
  slow and also leaves the first message for last makes every call fail: taking
  the later messages first could lose the earlier ones.
- **Memory.** MailKit loads a whole section before it returns a stream, and
  reads as much as the server announces. The reader therefore asks for sections
  in ranges of 256 KB and decodes them as they come. Under MailKit, the network
  stream has a limit of bytes for each command, and what a command may open in
  parentheses is limited as well, since each one costs far more memory than its
  byte. A range of a section has no limit of parentheses: its text may hold any
  number of them, and they cost no more than other bytes there. The connection
  is cut beyond either limit.
- **Connections.** One per call. A download owns its connection until it is
  disposed or its 10 minutes are over. The reader opens at most two at once for a connection id and
  database on each node, one of them for a download; a call without a place waits within
  its deadline.

### Starting again

After a `Restart`, the host calls `ReadAsync` without a cursor. What it passes
as `ReceivedSince` decides what can be missing:

- **Graph:** no bound. The identities are the same, so the unique index removes
  what is already there, and nothing is lost. Mail that the first import left
  out now comes in. A host that does not want it can pass the original bound,
  and then misses a message with an older date that was moved in since the last
  read.
- **IMAP:** the start of the last completed round, less one day. If no round was
  ever completed, the original bound. The host stores the time just before the
  first call of each round for this. The time of the last import is wrong: with
  a backlog, unread messages are older than that. A message with an old date
  that was moved into the folder after that start is not found, and only a full
  read finds it.
- **`AccountChanged`:** it is a first import, and the host chooses the bound
  again. The rounds of the old account say nothing about the new one. If only
  the host name of the server changed, the mailbox is the same and its messages
  come back with new identities, as below.
- **IMAP, double messages.** Every identity is new. The guide proposes to match
  old and new messages by `InternetMessageId`, time received and a hash of the
  original together. It warns that a match on the first alone lets a sender hide
  a message.

The reader never starts again by itself. It would look like new mail to a host
that did not expect it.

### Attachments and original

| Kind | Meaning | Download |
| --- | --- | --- |
| `File` | A file | Its decoded bytes |
| `Message` | A message inside the message | Its MIME form |
| `Item` | A calendar event or contact of Outlook | The form Graph gives |
| `Link` | A file in the sender's cloud storage | None; the address is not returned |

- The list gives id, name, type, size when known, content id and whether the
  part is inline. At most 200 entries; more sets `AttachmentsTruncated`.
- **Names** lose their path, control and direction characters and are cut to 255
  characters. The raw name is not exposed.
- **Download.** The bytes arrive as a stream that counts them and fails with
  `MessageTooLarge` past `maximumBytes`, whatever size the server declared.
  `maximumBytes` has no default and an upper limit of 150 MB.
- A message inside a message is not opened further. The host can parse the bytes
  it downloads.
- **`OpenOriginalAsync`** gives the MIME form of the message. With IMAP these
  are the bytes the server stores. A host needs them for signed mail, such as
  certified mail, whose value as evidence is in the exact bytes. With Graph the
  form is generated, because Outlook does not keep messages as MIME, so a
  signature may not verify. Tasselli verifies none.

### Conversations and automatic mail

`MailboxContent` has these headers, each with a limit:

- `InReplyTo` and `References`, at most 100 ids, the last ones kept;
- `AutoSubmitted`, `ListId` and `ReturnPath`, as received. An empty return path
  and a missing one are different values;
- `IsAutomatic`: true when `Auto-Submitted` has a value other than `no`, when
  the return path is present and empty, or when the message is a delivery
  report. It is null, for unknown, when the headers are missing or were cut.
  Headers without the empty line at their end count as cut.

What a host has to do with them:

- **Never answer** by itself unless `IsAutomatic` is false, and limit the
  answers to one address in any case, because many systems do not declare
  themselves.
- **Join a conversation** only when the id belongs to a mail sent from the same
  connection, or from the sending connection linked to it, and show when the
  sender is not one of its recipients. Anyone who saw the original can write
  these headers.
- **Not trust `From`.** It proves nothing about who wrote the message. The
  reader returns no verdict on SPF, DKIM or DMARC.

### Bodies

Text and HTML are decoded and cut at 1,000,000 characters each, with a flag.
HTML is not safe, not even after the cleaning Graph does. It must be sanitized
before it is shown, in a frame without scripts and without loading remote
images, which tell the sender that the message was opened. A body with an
unknown or broken encoding is decoded with replacement characters and does not
stop the import. When the deadline of the call comes after a part of the bodies
was read, that part is returned with `Incomplete`, because a slow line is no
faster the next time.

### Limits and failures

| Limit | Value |
| --- | --- |
| Messages in a page | 1 to 200, 50 by default |
| Nested parts of a message | 30 levels, 1,000 parts |
| Headers of a message | 256 KB |
| Time for one call | 30 seconds |
| Time for a download | 30 seconds without a byte, 10 minutes in all |

- Errors are `MailboxReadException` with a `MailFailure`, the wait the server
  asked for and safe diagnostics. Subject, addresses, names and server texts
  never appear in it, in logs or in traces.
- `MailSubmissionException`, which shared parts and token sources throw, is
  converted.
- **One bad message never blocks a folder.** `GetContentAsync` returns what can
  be read, with `Incomplete` set, also when that is nothing. An exception means
  that the call may work later or that the connection is at fault, never that
  this message is broken. The host stores an `Unreadable` or `Incomplete`
  message like any other, and shows it.
- Counters cover calls, messages, bytes and failures by provider, with no
  mailbox or folder name.

### Compatibility

- The new contracts break the old ones: `MailboxReadRequest`,
  `MailboxReadCursor`, `MailboxReadPage`, `IncomingMail`, `MailboxItemKey` and
  `IMailboxReader`. Tasselli has never shipped a reader, so this concerns only a
  host that wrote its own.
- Nothing changes for a host that only sends. `ReadableFolders` and
  `ListFolders` are additions.
- The IMAP reader lives in `Tasselli.Mailing.MailKit` and the Graph one in
  `Tasselli.Mailing.MicrosoftGraph`. No new dependency.

### Test plan

- Both readers pass one shared suite: paging, an empty page with more to come, a
  message repeated in one page and in the next, a first round with a bound over
  several pages, a restart during the first round, a message that moves between
  list and content, a cursor of another connection, database, mailbox or folder,
  a folder not allowed, a capability removed between two calls.
- Graph against a loopback server: a next page that points to another host,
  `410`, `syncStateNotFound`, an unknown error on a token, removals and changes
  of state in a page, throttling, a message moved to a folder that is not
  allowed, each kind of attachment, a size that lies.
- IMAP against a real server in a container and a scripted one: a new
  `UIDVALIDITY`, another account, a bound that matches nothing, a subject of 10
  KB, a server that announces more bytes than it was asked for or returns the
  last message again, a page full of unreadable messages, a folder or an account
  that changes between list and content, a connection cut in the middle, no
  `STARTTLS`, a host name that resolves to a private address and one that
  changes its answer.
  The shared suite passed against Dovecot 2.4.5 on 2026-12-26 with TLS,
  `STARTTLS` and a plain loopback connection. CI does not run that part: set
  `TASSELLI_TEST_IMAP` to a disposable server to repeat it.
- Hostile messages: deep nesting, thousands of parts, huge headers, broken
  encodings, names with paths and direction characters.
- After every test the mailbox is compared with its state before: no flag, no
  move, no deletion.
- By hand on a Microsoft 365 tenant: a message moved into the folder, a mailbox
  limited in Exchange, the headers of mail sent inside one tenant, and the
  original of a signed message against the bytes that were sent.

### Delivery plan

1. The contracts, the folder rule and the shared test suite.
2. The IMAP reader.
3. The Graph reader.
4. The guide, with a complete import job on EF Core.

Parts 2 and 3 are independent and can change places. The contracts ship together
with the first reader, not before.

## Security considerations

| Threat | Scenario | Control |
| --- | --- | --- |
| Reading too much | An import job for one folder reads the whole mailbox | `ReadableFolders` is empty by default and checked on every call |
| Mail of another tenant | Two databases hold the same connection id | The database index is in every call and in the cursor |
| Stolen token | A changed cursor points to a server of the attacker | Only the token of the position is kept; the address is built by the reader |
| Attack on the internal network | A customer enters an internal host name for IMAP | The address rules of the guarded client, on the address really used |
| Exhausted memory or disk | A crafted message, a file without end or a dishonest server | Sections read in ranges, a limit under MailKit and on JSON, a total time |
| Dangerous file or HTML | A person opens an attachment or a message | Data marked as untrusted; scanning, storage names and display belong to the host |
| Mail loop | The application answers an automatic reply | `IsAutomatic` and a limit on answers |
| False conversation | Someone puts their message in the thread of another customer | The rule about conversations above |
| Hidden message | A sender copies the `Message-ID` of a known message | The identity never uses it |

- **Failure mode.** Without a right, a folder or a valid certificate, nothing is
  read. A lost position is reported and never skipped.
- **Privacy.** Mail holds personal data of people who are not customers. The
  host needs a purpose, a retention time and an erasure path for what it
  imports.
- **What it does not protect.** A permission to read the whole directory reads
  every mailbox in it, even when an Exchange role names only a few.

## Drawbacks

- A large surface of hostile input, to maintain for as long as it exists.
- One call for each new message, on top of the list.
- The host still has to write the import job, its table and its schedule.
- Deletions and moves in the mailbox are not reported.

## Rationale and alternatives

- **Only Graph, or only IMAP.** Less work, and a contract shaped by one of them.
  Many Microsoft 365 tenants would need OAuth for IMAP anyway, and Graph does
  not reach other servers.
- **A finished import job with its tables.** Storage, retention, rights and the
  link to a customer differ too much from host to host. A complete example gives
  the same start without a schema to maintain.
- **Change notifications of Graph.** Faster, but they need a public address and
  still a regular read to fill the gaps. They can come later and only wake up
  the same reader.
- **Reporting deletions.** Graph can; IMAP needs an extension many servers lack.
  A host that archives mail usually keeps its copy.
- **Bodies in the list.** One call less for each message, and pages without a
  known size.
- **Waiting for an answer to `IDLE` in IMAP.** It holds one connection per
  mailbox all the time.

If nothing changes, a host with replies to handle writes all this itself.

## Prior art

- [Delta query for
  messages](https://learn.microsoft.com/graph/delta-query-messages) and
  [immutable ids](https://learn.microsoft.com/graph/outlook-immutable-id) in
  Microsoft Graph.
- [RFC 9051](https://www.rfc-editor.org/rfc/rfc9051), IMAP4rev2, on
  `UIDVALIDITY` and `EXAMINE`.
- [RFC 3834](https://www.rfc-editor.org/rfc/rfc3834) on automatic responses.
- [MailKit](https://github.com/jstedfast/MailKit), already used for SMTP.

## Unresolved questions

Accepted on 2026-12-26 with the recommendation of each question below. The IMAP
reader came first. Question 3 was tested on 2026-12-28 on a Microsoft 365 mailbox:
`changeType=created` reports moved messages, and the Graph reader uses it.

1. **Which reader first.** Recommended: IMAP, if certified mail is needed soon;
   Graph otherwise.
2. **Deletions.** Recommended: leave them out until a host needs them.
3. **Messages moved into a folder.** Microsoft does not say whether
   `changeType=created` reports them. Recommended: test it before the
   Graph reader is written, and read all changes if it does not. The contracts
   are the same in both cases.
4. **The old contracts in the meantime.** Recommended: keep them, with the
   database index, until the first reader replaces them.

## Future possibilities

- Notifications that wake up the reader.
- Gmail through its own API.
- Marking as read or moving, as a separate capability.
- Verification of signed and certified mail.
