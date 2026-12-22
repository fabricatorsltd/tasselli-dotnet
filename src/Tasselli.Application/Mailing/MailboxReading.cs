using System.Collections.Immutable;

namespace Tasselli.Application.Mailing;

/// <summary>Graph immutable item ID, or IMAP UID with UIDVALIDITY in Epoch. Never use Message-ID alone.</summary>
public sealed record MailboxItemKey(
    string MailboxId,
    string FolderId,
    string ProviderItemId,
    string? Epoch = null
);

public sealed record MailboxFolder(string Id, string Name);

/// <summary>Opaque provider state scoped to one database, connection revision and folder. Treat it as sensitive.</summary>
public sealed record MailboxReadCursor(
    string ConnectionId,
    short? DatabaseIndex,
    long ConnectionRevision,
    MailProvider Provider,
    string FolderId,
    string State
)
{
    public override string ToString() => "[mailbox cursor]";
}

/// <summary>
/// DatabaseIndex names the database the connection lives in, null on a host
/// without tenant databases; it is never taken from the running request. A
/// cursor of another connection or database must be refused.
/// </summary>
public sealed record MailboxReadRequest(
    string ConnectionId,
    short? DatabaseIndex,
    string FolderId,
    MailboxReadCursor? Cursor = null,
    int PageSize = 100
);

/// <summary>Untrusted bounded message data; HTML is not sanitized and attachments are not fetched.</summary>
public sealed record IncomingMail(
    MailboxItemKey Key,
    string? InternetMessageId,
    string? Subject,
    string? From,
    ImmutableArray<string> To,
    DateTimeOffset? ReceivedAt,
    string? TextBody,
    string? HtmlBody,
    bool HasAttachments
)
{
    public override string ToString() => "[incoming mail]";
}

/// <summary>NextPage continues a round; Checkpoint ends it. Commit imports before saving either cursor.</summary>
public sealed record MailboxReadPage(
    ImmutableArray<IncomingMail> Messages,
    ImmutableArray<MailboxItemKey> Removed,
    MailboxReadCursor? NextPage,
    MailboxReadCursor? Checkpoint
);

/// <summary>Future reader contract. Reauthorize Read/folder access, bound pages and never mutate remote state.</summary>
public interface IMailboxReader
{
    Task<ImmutableArray<MailboxFolder>> ListFoldersAsync(
        string connectionId,
        short? databaseIndex,
        CancellationToken cancellationToken = default
    );

    Task<MailboxReadPage> ReadAsync(
        MailboxReadRequest request,
        CancellationToken cancellationToken = default
    );
}
