# Read a connected mailbox

`IMailboxReader` reads the folders of a mailbox your customer connected, so your
application can import replies and incoming documents. Your application keeps
the messages: Tasselli brings no table, no job and no screen.

## What it does and does not

- It lists the new messages of one folder from a saved position, opens one
  message and streams its attachments or its original form.
- It never marks a message as read, moves it or deletes it. The folder is opened
  read-only, and a server that does not confirm that is refused. Deletions and
  moves in the mailbox are not reported.
- There is a reader for Microsoft 365, in `Tasselli.Mailing.MicrosoftGraph`, and
  one for IMAP servers, in `Tasselli.Mailing.MailKit`. Gmail has no reader of its
  own yet.

## Set it up

### Register the reader

```csharp
services.AddTasselliGraphMailboxReader();
services.AddTasselliImapMailboxReader<ImportImapSettings>();
```

Register the ones you need. For Microsoft 365, continue with
[its own section](/tasselli-dotnet/0.41.0/en/reading-mailboxes#read-microsoft-365).

`ImportImapSettings` is your `IImapConnectionSettingsSource`; the
[sample below](/tasselli-dotnet/0.41.0/en/reading-mailboxes#import-messages) has one. You also register
your `IMailConnectionAuthority`, the same
[authority](/tasselli-dotnet/0.41.0/en/connected-mail#product-authority-and-credentials) that sending
uses. A host that registers no reader sees no change.

A connection has one provider. One connection of Microsoft 365 can both send and
read. A mailbox that sends through SMTP needs a second
connection of `MailProvider.Imap` to be read, and your application links the two.

### Choose the folders

```csharp
new MailConnection(
    id, revision, MailProvider.Imap, MailboxOwnership.Service,
    MailAuthentication.Password, mailboxId, MailCapability.Read, [])
{
    ReadableFolders = [folderId],
};
```

`mailboxId` is your own stable name for the mailbox. It is part of every cursor
and identity, so never change how you write it.

- `ReadableFolders` is empty by default, and then nothing can be read. Ids are
  compared exactly, and a folder does not include the ones inside it.
- Store only ids that `ListFoldersAsync` returned. Nothing checks what you put
  there. `MailConnection.EveryFolder` allows every folder, and you have to write
  it yourself.
- `ListFoldersAsync` shows the name of every folder and needs
  `MailCapability.ListFolders`. Give it to the screen where someone configures
  the connection, not to the import job. Reading needs `MailCapability.Read`.
- An authority that compares snapshots has to compare `ReadableFolders` too.
- On a host with tenant databases, every call names the
  [database index](/tasselli-dotnet/0.41.0/en/connected-mail#database-index) of the connection.

### Read Microsoft 365

The connection has `MailProvider.MicrosoftGraph`, and `mailboxId` is the address or the
object id of the mailbox. The token comes from your `IMailAccessTokenSource`, with the
audience `MailTokenAudience.MicrosoftGraph`:
[`AddTasselliGraphConnectionTokens`](/tasselli-dotnet/0.41.0/en/connected-mail#app-only-graph-tokens-for-each-connection)
supplies it for `MailAuthentication.ApplicationOAuth`. For a mailbox that a person
[connected by consent](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#read-the-mailbox), their own or a shared
one, the token comes from the consent, which must cover `MailCapability.Read`.

**Permission.** A consent brings its own. Without a person, give the application the Exchange role `Application Mail.Read` over
the mailboxes it may read, with the steps of
[Mode A](/tasselli-dotnet/0.41.0/en/transactional-mail#mode-a-restrict-the-app-with-rbac-for-applications).
Do not grant `Mail.Read` in Microsoft Entra ID as well: the two add up, and that
grant opens every mailbox of the directory. `Mail.ReadBasic` is not enough, since it
leaves out bodies and files.

**Folder ids.** Store the ids `ListFoldersAsync` returns. A name such as `inbox` fails
with `InvalidConfiguration`, because messages name their folder by its id.

What differs from IMAP:

- A message keeps its identity when it moves to another folder. A message that someone
  moves into the folder is listed like a new one, and again if it left and came back.
- The first round walks the whole folder, also with `ReceivedSince`: Tasselli leaves
  out the older messages, and pages can be empty.
- A message has an HTML body or a text one, never both. Graph removes scripts from the
  HTML, which does not make it safe.
- `OpenOriginalAsync` gives a form that Graph generates, so a signature in it may not
  verify.
- An attachment of kind `Item` downloads as iCalendar or vCard. One of kind `Link` has
  no download.
- `Headers.IsAutomatic` is null for a message without headers, such as a draft.
- There is no limit on connections for each mailbox. Microsoft answers `Throttled`,
  with a wait, when there are too many requests.

The next two sections are about IMAP only.

### Encryption, port and sign-in

| `ImapSecurity` | Default port | Behaviour |
| --- | --- | --- |
| `Tls` (default) | 993 | TLS from the first byte |
| `StartTls` | 143 | `STARTTLS` is mandatory; a server without it is refused before the password is sent |
| `UnencryptedLoopback` | 993 | No encryption, for tests; needs `AllowUnencryptedLoopback` and a loopback address |

- A connection may use port 993 or 143. Add others to
  `ImapMailboxReaderOptions.AdditionalPorts`.
- The certificate must be valid for the host name. The server has to send its
  intermediate certificates, because none is downloaded. Revocation is not
  checked.
- With `MailAuthentication.Password`, set `UserName` and `Password`. With
  `DelegatedOAuth` or `ApplicationOAuth`, set `OAuthUserName` alone and register
  an `IMailAccessTokenSource`, which is asked for a token of
  `MailTokenAudience.Imap`. `Anonymous` is refused.
- One sign-in mechanism is tried once, so one call never sends a refused password twice.

### Addresses the reader may connect to

Your customer types the host name, so only public addresses are allowed. A name
that resolves to a private, loopback or link-local address is refused. To reach a
server on your own network, replace the rule when you register:

```csharp
services.AddTasselliImapMailboxReader<ImportImapSettings>(options =>
    options.AllowAddress = address =>
        address.Equals(IPAddress.Parse("10.0.0.25")));
```

The function replaces the public address rule. It does not add to it.

## Import messages

This job imports one folder with EF Core. It is compiled and tested in this
repository, on SQLite with a scripted provider reader. Generate the migration for
its two tables with your own provider. Keep both tables in the database that
holds the connection: a connection id is unique only there.

```csharp
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Mailing.MailKit;

namespace Tasselli.Integrations.Tests;

/// <summary>One folder of one connection that the application imports.</summary>
public sealed class ImportedFolder
{
    public int Id { get; set; }
    public required string ConnectionId { get; init; }
    public short? DatabaseIndex { get; init; }
    public required string FolderId { get; init; }

    /// <summary>The oldest time the next first round asks for.</summary>
    public DateTimeOffset? ReceivedSince { get; set; }

    /// <summary>The whole MailboxReadCursor as JSON; it never leaves the server.</summary>
    public string? Cursor { get; set; }
    public DateTimeOffset? RoundStartedAt { get; set; }
    public DateTimeOffset? CompletedRoundStartedAt { get; set; }

    /// <summary>Set when a person has to decide; the job waits until it is cleared.</summary>
    public MailboxRestart? Stopped { get; set; }

    /// <summary>Set after a failure that waiting does not fix.</summary>
    public MailFailure? Failure { get; set; }

    /// <summary>Changes with every save, so that a second run cannot overwrite the first.</summary>
    public int Version { get; set; }
}

public sealed class ImportedMessage
{
    public long Id { get; set; }
    public int FolderImportId { get; init; }
    public required string ConnectionId { get; init; }
    public required string Identity { get; init; }

    /// <summary>The whole MailboxItemKey as JSON, to read the message again.</summary>
    public required string Key { get; init; }
    public string? InternetMessageId { get; init; }
    public string? Subject { get; init; }
    public string? SenderName { get; init; }
    public string? SenderAddress { get; init; }
    public DateTimeOffset? ReceivedAt { get; init; }

    /// <summary>The server could not describe it: subject, sender and time are empty.</summary>
    public bool Unreadable { get; init; }
    public bool Incomplete { get; set; }

    /// <summary>MailboxContent as JSON: untrusted text of the sender.</summary>
    public required string Content { get; set; }
    public int AttemptsLeft { get; set; }
}

public sealed class MailboxImportContext(
    DbContextOptions<MailboxImportContext> options
) : DbContext(options)
{
    public DbSet<ImportedFolder> Folders => Set<ImportedFolder>();
    public DbSet<ImportedMessage> Messages => Set<ImportedMessage>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        modelBuilder.Entity<ImportedFolder>(folder =>
        {
            folder.Property(row => row.ConnectionId).HasMaxLength(200);
            folder.Property(row => row.FolderId).HasMaxLength(2048);
            folder.Property(row => row.Version).IsConcurrencyToken();
        });
        modelBuilder.Entity<ImportedMessage>(message =>
        {
            message.Property(row => row.ConnectionId).HasMaxLength(200);
            message.Property(row => row.Identity).HasMaxLength(64);
            message.Property(row => row.InternetMessageId).HasMaxLength(998);
            message.Property(row => row.Subject).HasMaxLength(998);
            message.Property(row => row.SenderName).HasMaxLength(998);
            message.Property(row => row.SenderAddress).HasMaxLength(320);
            message
                .HasIndex(row => new { row.ConnectionId, row.Identity })
                .IsUnique();
            message.HasIndex(row => new
            {
                row.FolderImportId,
                row.AttemptsLeft,
            });
            message
                .HasOne<ImportedFolder>()
                .WithMany()
                .HasForeignKey(row => row.FolderImportId);
        });
    }
}

public sealed class MailboxImportJob(
    IMailboxReader reader,
    IDbContextFactory<MailboxImportContext> databases,
    TimeProvider clock
)
{
    // A page is saved whole, and each new message is one more sign-in.
    private const int PageSize = 10;
    private const int PagesPerRun = 20;
    private const int RetriesPerRun = 20;
    private const int AttemptsToReadAgain = 3;

    /// <summary>
    /// Imports what is new. Null means run again at the usual time, a value
    /// means run again after it. A run that overlaps another one fails with
    /// DbUpdateConcurrencyException or on the unique index and stores nothing
    /// of its page; a DbUpdateException that comes back is not a race.
    /// </summary>
    public async Task<TimeSpan?> RunAsync(
        int folderImportId,
        CancellationToken cancellationToken = default
    )
    {
        try
        {
            for (int page = 0; page < PagesPerRun; page++)
            {
                if (!await ReadPageAsync(folderImportId, cancellationToken))
                {
                    await ReadAgainAsync(folderImportId, cancellationToken);
                    return null;
                }
            }
            return TimeSpan.Zero;
        }
        catch (MailboxReadException error)
            when (error.Failure
                    is MailFailure.Unavailable
                        or MailFailure.Throttled
            )
        {
            // The saved cursor is still valid. IMAP names no wait of its own.
            return error.RetryAfter ?? TimeSpan.FromMinutes(5);
        }
        catch (MailboxReadException error)
        {
            await StopAsync(folderImportId, error.Failure, cancellationToken);
            return null;
        }
    }

    // True when there is more to read now.
    private async Task<bool> ReadPageAsync(
        int folderImportId,
        CancellationToken cancellationToken
    )
    {
        await using MailboxImportContext database =
            await databases.CreateDbContextAsync(cancellationToken);
        ImportedFolder folder = await database.Folders.SingleAsync(
            row => row.Id == folderImportId,
            cancellationToken
        );
        if (folder.Stopped is not null || folder.Failure is not null)
        {
            return false;
        }
        MailboxReadCursor? cursor = folder.Cursor is null
            ? null
            : JsonSerializer.Deserialize<MailboxReadCursor>(folder.Cursor);
        // Taken before the first call of a round, and kept until it ends.
        DateTimeOffset started = folder.RoundStartedAt ?? clock.GetUtcNow();
        MailboxReadPage page = await reader.ReadAsync(
            new(
                folder.ConnectionId,
                folder.DatabaseIndex,
                folder.FolderId,
                cursor,
                PageSize
            )
            {
                // The cursor already holds the bound of its round.
                ReceivedSince = cursor is null ? folder.ReceivedSince : null,
            },
            cancellationToken
        );
        folder.Version++;
        if (page.Restart is { } reason)
        {
            await RestartAsync(database, folder, reason, cancellationToken);
            await database.SaveChangesAsync(cancellationToken);
            return folder.Stopped is null;
        }
        await AddNewAsync(database, folder, page, cancellationToken);
        // Also for an empty page: its position is further on.
        folder.Cursor = JsonSerializer.Serialize(page.Next);
        folder.RoundStartedAt = page.HasMore ? started : null;
        if (!page.HasMore)
        {
            folder.CompletedRoundStartedAt = started;
        }
        // One transaction: the messages and the position that follows them.
        await database.SaveChangesAsync(cancellationToken);
        return page.HasMore;
    }

    private async Task AddNewAsync(
        MailboxImportContext database,
        ImportedFolder folder,
        MailboxReadPage page,
        CancellationToken cancellationToken
    )
    {
        string[] identities =
        [
            .. page.Messages.Select(message => message.Key.Identity),
        ];
        List<string> known = await database
            .Messages.Where(row =>
                row.ConnectionId == folder.ConnectionId
                && identities.Contains(row.Identity)
            )
            .Select(row => row.Identity)
            .ToListAsync(cancellationToken);
        foreach (MailboxMessage message in page.Messages)
        {
            if (known.Contains(message.Key.Identity))
            {
                continue;
            }
            MailboxContent? content = await reader.GetContentAsync(
                folder.ConnectionId,
                folder.DatabaseIndex,
                message.Key,
                cancellationToken
            );
            if (content is null)
            {
                // Deleted or moved since the list was read.
                continue;
            }
            database.Messages.Add(
                new ImportedMessage
                {
                    FolderImportId = folder.Id,
                    ConnectionId = folder.ConnectionId,
                    Identity = message.Key.Identity,
                    Key = JsonSerializer.Serialize(message.Key),
                    InternetMessageId = message.InternetMessageId,
                    Subject = message.Subject,
                    SenderName = message.From?.Name,
                    SenderAddress = message.From?.Address,
                    // PostgreSQL takes UTC only, and a server sends any offset.
                    ReceivedAt = message.ReceivedAt?.ToUniversalTime(),
                    Unreadable = message.Unreadable,
                    Incomplete = content.Incomplete,
                    Content = JsonSerializer.Serialize(content),
                    AttemptsLeft = content.Incomplete ? AttemptsToReadAgain : 0,
                }
            );
        }
    }

    private static async Task RestartAsync(
        MailboxImportContext database,
        ImportedFolder folder,
        MailboxRestart reason,
        CancellationToken cancellationToken
    )
    {
        folder.Cursor = null;
        folder.RoundStartedAt = null;
        switch (reason)
        {
            case MailboxRestart.CursorExpired:
                // Identities stay the same, so read everything and lose nothing.
                folder.ReceivedSince = null;
                break;
            case MailboxRestart.FolderReplaced:
                // Without a completed round the first bound stays.
                if (folder.CompletedRoundStartedAt is { } completed)
                {
                    folder.ReceivedSince = completed.AddDays(-1);
                }
                break;
            default:
                // Another account: a person chooses where to begin.
                folder.Stopped = reason;
                folder.ReceivedSince = null;
                folder.CompletedRoundStartedAt = null;
                // The keys of the old account can no longer be opened.
                foreach (
                    ImportedMessage waiting in await database
                        .Messages.Where(row =>
                            row.FolderImportId == folder.Id
                            && row.AttemptsLeft > 0
                        )
                        .ToListAsync(cancellationToken)
                )
                {
                    waiting.AttemptsLeft = 0;
                }
                break;
        }
    }

    // Comes back to messages that were stored with a part missing.
    private async Task ReadAgainAsync(
        int folderImportId,
        CancellationToken cancellationToken
    )
    {
        await using MailboxImportContext database =
            await databases.CreateDbContextAsync(cancellationToken);
        ImportedFolder folder = await database.Folders.SingleAsync(
            row => row.Id == folderImportId,
            cancellationToken
        );
        if (folder.Stopped is not null || folder.Failure is not null)
        {
            return;
        }
        List<ImportedMessage> waiting = await database
            .Messages.Where(row =>
                row.FolderImportId == folderImportId && row.AttemptsLeft > 0
            )
            .OrderByDescending(row => row.AttemptsLeft)
            .ThenBy(row => row.Id)
            .Take(RetriesPerRun)
            .ToListAsync(cancellationToken);
        foreach (ImportedMessage row in waiting)
        {
            MailboxContent? content = await reader.GetContentAsync(
                folder.ConnectionId,
                folder.DatabaseIndex,
                JsonSerializer.Deserialize<MailboxItemKey>(row.Key)!,
                cancellationToken
            );
            if (content is { Incomplete: false })
            {
                row.Content = JsonSerializer.Serialize(content);
                row.Incomplete = false;
            }
            // Gone or whole ends it; a part that stays missing ends it later.
            row.AttemptsLeft = content is { Incomplete: true }
                ? row.AttemptsLeft - 1
                : 0;
            await database.SaveChangesAsync(cancellationToken);
        }
    }

    private async Task StopAsync(
        int folderImportId,
        MailFailure failure,
        CancellationToken cancellationToken
    )
    {
        await using MailboxImportContext database =
            await databases.CreateDbContextAsync(cancellationToken);
        ImportedFolder folder = await database.Folders.SingleAsync(
            row => row.Id == folderImportId,
            cancellationToken
        );
        folder.Failure = failure;
        folder.Version++;
        await database.SaveChangesAsync(cancellationToken);
    }
}

/// <summary>The server and sign-in of a connection, here from configuration.</summary>
public sealed class ImportImapSettings(IConfiguration configuration)
    : IImapConnectionSettingsSource
{
    public Task<ImapConnectionSettings> ResolveAsync(
        MailConnection connection,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(connection);
        // With tenant databases, add connection.DatabaseIndex to the path.
        IConfigurationSection server = configuration.GetSection(
            "Mailboxes:" + connection.Id
        );
        return Task.FromResult(
            new ImapConnectionSettings(server["Host"]!)
            {
                UserName = server["UserName"],
                Password = server["Password"],
            }
        );
    }
}

public static class MailboxImportRegistration
{
    // The host also registers IMailConnectionAuthority and the context factory.
    public static IServiceCollection AddMailboxImport(
        this IServiceCollection services
    )
    {
        services.AddTasselliImapMailboxReader<ImportImapSettings>();
        services.AddScoped<MailboxImportJob>();
        return services;
    }
}
```

Run it in a service scope, because the settings source is scoped. Create one
`ImportedFolder` for each folder to import, with the `ReceivedSince` your user
chose. `RunAsync` returns the wait before the next run, or null for your usual
schedule. The sample reads the password from configuration; keep the passwords
of your customers protected and
[tied to their server](/tasselli-dotnet/0.41.0/en/mail-setup#store-the-password-of-a-connection).

### Why it is written this way

- **One transaction.** `SaveChangesAsync` stores the messages of a page and the
  cursor together. If the process stops before it, the next run reads the same
  page again.
- **Repeats.** A later page can repeat a message. `MailboxItemKey.Identity` with
  the unique index keeps one row. Never use `InternetMessageId` for this: the
  sender writes it, and could copy a known one to have a message ignored.
- **Empty pages.** A page can be empty and still have `HasMore`. Save `Next`
  anyway and ask again.
- **Rounds.** A round ends with a page whose `HasMore` is false.
  `ReceivedSince` belongs to the first round and goes with a call without a
  cursor only; with a cursor it is refused.
- **One run at a time.** Do not let your scheduler start a run of a folder while
  another one is running. The `Version` token and the unique index make a
  mistake harmless: the second run fails to save and stores nothing of its page.
  A `DbUpdateException` that keeps coming back is not such a race.
- **Small pages.** A page is saved whole, and each new message is one more
  sign-in. With ten, a failure repeats little work and memory stays small.
- **The whole cursor and key.** The cursor is checked against the connection,
  database, mailbox and folder of the request. The key opens the message later;
  `Identity` is a hash and cannot.

### Start again after a Restart

A page with `Restart` read nothing and has no `Next`.

| `Restart` | Meaning | What the job does |
| --- | --- | --- |
| `FolderReplaced` | The server numbered the folder again; every identity is new | Reads from one day before the start of the last completed round, or from the first bound |
| `AccountChanged` | Host, port or user name changed | Stops until a person chooses `ReceivedSince` again and clears `Stopped` |
| `CursorExpired` | The server forgot the position; identities stay | Reads everything again. Only Microsoft 365 returns it |

After `FolderReplaced`, messages you already have come back with new identities.
A message with an old date that was moved into the folder since that round
started is not found; only a read without a bound finds it. To recognise the
copies, compare `InternetMessageId`, the time received and a hash of
`OpenOriginalAsync` together, never the first alone.

Moving from port 143 to 993, or renaming the host, is `AccountChanged` too. The
same messages then come back with new identities.

### Come back to Unreadable and Incomplete

Both are results, not errors, and the job stores such a message like any other.

- `Incomplete`: a part could not be read, did not come in time or was too large.
  The content can be empty. The job reads it again up to three times, then
  leaves it. Show it as incomplete, or set `AttemptsLeft` again to retry.
- `Unreadable`: the server could not describe the message in the list. Only its
  key is set, and the time received when the server gave it. Reading the content
  again never fills in subject or sender, because `MailboxContent` does not hold
  them. To recover them, take `OpenOriginalAsync` and parse it with a MIME
  library.

`GetContentAsync` returns null for a message that was deleted, or that is now in
a folder the connection may not read. The job skips it.

### Failures

A `MailboxReadException` leaves the saved cursor valid. The job waits and tries
again after `Unavailable` and `Throttled`, for `RetryAfter` when there is one.
An IMAP server names no wait, so the job picks five minutes. Every other failure
needs a person: the job stores it in `Failure` and does nothing until you clear
it. Repeating a refused password can lock the account. Clear `Failure` also when
someone saves the connection, since a change during a run can end as a failure.

## Read content and attachments

Everything comes from the sender or the server, so treat it as untrusted.
`From` proves nothing about who wrote the message.

- **HTML.** Never render it as it is. Sanitize it, show it in a frame without
  scripts and load no remote images, which tell the sender that the message was
  opened.
- **Names and types.** A name has no path, control or direction characters, and
  can be null. Store the file under a name of your own, scan it, and never decide
  from its name or type that it is safe. Names in old Windows code pages can come
  out wrong.
- **Sizes** are what the server states. For base64 they are estimates, for
  quoted-printable they are null.
- **Replies.** Answer by yourself only when `Headers.IsAutomatic` is false, and
  limit the answers to one address.

```csharp
await using MailboxDownload? file = await reader.OpenAttachmentAsync(
    connectionId, databaseIndex, key, attachment.Id,
    maximumBytes: 25_000_000, cancellationToken);
if (file is not null)
{
    await file.Content.CopyToAsync(destination, cancellationToken);
}
```

`key` and `attachment` come from the stored `Key` and `Content` of a message. With IMAP,
`OpenOriginalAsync` gives the bytes the server stores, which you need for signed mail.
Tasselli verifies no signature.

**Always dispose a download.** With IMAP, a node opens two connections for a mailbox
connection, and only one of them for a download, so that listing and reading go on
meanwhile. Open one download at a time: with one left open, the next one waits and fails
as `Unavailable`, also when your import opens it. A forgotten download ends by itself
only after 10 minutes.

**Copy the file to your own storage first**, then send it to the browser from
there. A person with a slow line would otherwise hold back the other downloads of
that mailbox.

## Limits

| What | Limit |
| --- | --- |
| Messages asked for in a page | 1 to 200, 50 by default |
| Cursor state | 64 KB |
| Text body, HTML body | 1,000,000 characters each, then `Truncated` |
| Listed attachments | 200, then `AttachmentsTruncated` |
| Attachment name | 255 characters |
| Subject and other single header lines | 998 characters |
| Address | 320 characters; a longer one is empty |
| Folder, item and attachment id | 2,048 characters |
| `References` and `InReplyTo` ids | The last 100 of each |
| Headers of a message | 256 KB, then `Incomplete` |
| Nested parts of a message | 30 levels and 1,000 parts, then `Incomplete` |
| `maximumBytes` of a download | 1 to 150,000,000 |
| One call | 30 seconds; the IMAP reader stops at 27, and after 22 only starts new work when it has nothing to return yet; Microsoft 365 leaves out the body after 15 and the files after 25 |
| Message of Microsoft 365, without its files | 8 MB, then without body and headers, as `Incomplete` |
| Resolving the name and connecting, IMAP | 10 seconds |
| Download | 30 seconds without a byte, 10 minutes in all; then its connection is closed |
| Connections for one connection id and database, IMAP | 2 on each node, 1 of them for downloads |

## What an IMAP server can do to you

A server, or someone who controls it, can:

- send any content, name, size and time, or none;
- hide messages, or give the same one again;
- be slow until a call reaches its time limit;
- number a folder again at any time, so that you import it once more.

A server restored from a backup has to change its `UIDVALIDITY`. Otherwise new
messages that reuse a number the reader has already passed are not read.

A text body is read in pieces of 256 KB. When the server gives less than about
10 KB a second, the first piece of a long text does not arrive in time: the
call fails with cause `Timeout`, and the job stays on that page until the server
is faster.

It cannot make the reader change the mailbox, read a folder the connection does
not allow, or load answers without a limit. The reader connects only to an
address your rule allows. The server does see the password or token you send it.

Each call opens its own connection and signs in: one for each page and one for
each new message. A server that limits sign-ins can refuse some of them. That arrives
as `AuthenticationRequired`, like a wrong password, so the job stops until you
clear `Failure`. A server that throttles by refusing commands shows up as
`Unavailable`.

## What operators see

The meter `Tasselli.Mailing` has four counters for reading:
`tasselli.mail.mailbox.calls`, `messages`, `bytes` and `failures`, tagged by
provider and, for failures, by `MailFailure`. See the
[mail meter](/tasselli-dotnet/0.41.0/en/background-work#mail-meter). No tag names a mailbox or a folder,
and `MailboxReadException` carries no words of the message or the server.

MailKit has its own activity source, `MailKit.Net.ImapClient`, whose spans carry
the host and port of the server. `AddTasselliObservability` does not subscribe
it. If you subscribe it, or every source, those names reach your tracing backend.

## When something goes wrong

`Diagnostics.Cause` on the exception narrows the search.

| Symptom | Cause | What to do |
| --- | --- | --- |
| `AccessDenied` | The folder is not in `ReadableFolders`, the capability is missing, or your authority refused | Check the connection and the authority |
| `InvalidConfiguration`, cause `Configuration` | Settings are incomplete, the port or address is not allowed, the server has no `STARTTLS`, or the folder does not exist | Check the settings and the folder id |
| `InvalidConfiguration` on the first page of Microsoft 365 | The folder is a name such as `inbox`, or it does not exist | Use an id of `ListFoldersAsync` |
| `AccessDenied` with status 403 | Microsoft refuses the application this mailbox | Check the role and its scope in Exchange; a change can take up to 2 hours |
| `Rejected`, code `ErrorInvalidUser` | Microsoft does not know the mailbox | Check `MailboxId` |
| `InvalidConfiguration`, no cause | The saved cursor or key belongs to another connection, database, mailbox, folder or account, or your authority answered from another database | Check what changed; clear the cursor to read again |
| `AuthenticationRequired` | The server refused the sign-in, for a limit on sign-ins too, or there is no valid OAuth token | Look for a sign-in limit, then ask for the password or consent again |
| `AuthenticationRequired` for a mailbox connected by consent | The consent ended, or it covers only sending | Look at `EndedAt` and `Capabilities` of the grant, then ask the person to [connect it again](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#read-the-mailbox) |
| `Unavailable`, cause `Tls` | The certificate is not valid for the name, or the chain is incomplete | Fix the certificate on the server |
| `Unavailable`, cause `Timeout` | A slow server, or another download still open | Retry; dispose your downloads |
| `Unavailable`, cause `Socket` or `Io` | Network failure | Retry |
| `Unavailable`, cause `Protocol` | The server broke the protocol or a limit, or refused a command | Retry later; if it persists, check the server |
| `Unavailable`, no cause | The authority knows no such connection, or no reader is registered for its provider | Check the id and the registration |
| `MessageTooLarge` | A download passed `maximumBytes` | Raise it, up to the limit, or leave the file |
| `ArgumentException` | A page size out of range, or `ReceivedSince` together with a cursor | Fix the call |

Related: [connected mail](/tasselli-dotnet/0.41.0/en/connected-mail#read-a-mailbox) and
[background work](/tasselli-dotnet/0.41.0/en/background-work).
