using System.Collections.Immutable;

namespace Tasselli.Application.Mailing;

/// <summary>
/// Reads the mailboxes of one provider for IMailboxReader, which has already
/// resolved the connection and checked its capability, the folder, the cursor
/// and the key. A reader asks IMailConnectionAuthority.EnsureCurrentAsync
/// before it fetches a token or password and again before its first request,
/// never changes the mailbox, and throws MailboxReadException or
/// MailSubmissionException without a text of the server, also from the stream
/// of a download. The token of a call ends with its deadline; for a download
/// it covers the opening only. A read of its stream has to return some bytes
/// within 30 seconds, also when the reader loads large blocks: the caller ends
/// the download otherwise.
/// </summary>
public interface IMailboxProviderReader
{
    MailProvider Provider { get; }

    /// <summary>Needs MailCapability.ListFolders; every other call needs Read.</summary>
    Task<ImmutableArray<MailboxFolder>> ListFoldersAsync(
        MailConnection connection,
        CancellationToken cancellationToken
    );

    Task<MailboxProviderPage> ReadAsync(
        MailConnection connection,
        MailboxProviderRequest request,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Null when the message is gone, or when the key belongs to another
    /// epoch. A key of another account fails with InvalidConfiguration.
    /// </summary>
    Task<MailboxProviderItem<MailboxContent>?> GetContentAsync(
        MailConnection connection,
        MailboxItemKey key,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Null as for GetContentAsync and for an unknown attachment. Check
    /// attachmentId before it goes into a request. maximumBytes lets a reader
    /// stop early; the caller of this method counts the bytes in any case.
    /// </summary>
    Task<MailboxProviderItem<MailboxDownload>?> OpenAttachmentAsync(
        MailConnection connection,
        MailboxItemKey key,
        string attachmentId,
        long maximumBytes,
        CancellationToken cancellationToken
    );

    /// <summary>As OpenAttachmentAsync, for the MIME form of the message.</summary>
    Task<MailboxProviderItem<MailboxDownload>?> OpenOriginalAsync(
        MailConnection connection,
        MailboxItemKey key,
        long maximumBytes,
        CancellationToken cancellationToken
    );
}

/// <summary>
/// One page to read. State is what the reader returned last, null at the
/// first page. ReceivedSince is set on every page of the first round when the
/// caller gave a bound: a reader may use it to ask for less, since older
/// messages are left out afterwards.
/// </summary>
public sealed record MailboxProviderRequest(
    string FolderId,
    string? State,
    DateTimeOffset? ReceivedSince,
    int PageSize
)
{
    public override string ToString() => "[mailbox provider request]";
}

/// <summary>
/// What a reader found. State is the position after these messages, required
/// unless Restart is set. A message may be repeated.
/// </summary>
public sealed record MailboxProviderPage(
    ImmutableArray<MailboxMessage> Messages,
    string? State,
    bool HasMore
)
{
    /// <summary>The State of the request is no longer valid.</summary>
    public MailboxRestart? Restart { get; init; }

    public override string ToString() => "[mailbox provider page]";
}

/// <summary>
/// A result with the folder the message is in now, as the server states it.
/// The caller gets null when that folder may not be read.
/// </summary>
public sealed record MailboxProviderItem<T>(T Value, string FolderId)
{
    public override string ToString() => "[mailbox provider item]";
}
