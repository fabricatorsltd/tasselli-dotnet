using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;

namespace Tasselli.Application.Mailing;

/// <summary>
/// Reads the mailboxes a host connects and never changes them. Everything it
/// returns comes from outside and is untrusted. Failures are
/// MailboxReadException; an argument outside its bounds is ArgumentException.
/// databaseIndex names the database the connection lives in, null on a host
/// without tenant databases; it is never taken from the running request.
/// </summary>
public interface IMailboxReader
{
    /// <summary>Every folder of the mailbox, for the person who chooses ReadableFolders. Needs MailCapability.ListFolders.</summary>
    Task<ImmutableArray<MailboxFolder>> ListFoldersAsync(
        string connectionId,
        short? databaseIndex,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// The next messages of one folder after the cursor. Save the messages
    /// and Next in one transaction, only if the saved cursor is still the one
    /// that was read. After a Restart call again without a cursor.
    /// </summary>
    Task<MailboxReadPage> ReadAsync(
        MailboxReadRequest request,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// The recipients, bodies, attachment list and headers of one message.
    /// Null when the message is gone or now in a folder that may not be read,
    /// never because of the configuration.
    /// </summary>
    Task<MailboxContent?> GetContentAsync(
        string connectionId,
        short? databaseIndex,
        MailboxItemKey key,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// The bytes of one attachment, at most maximumBytes, which is 1 to
    /// MailboxDownload.MaximumBytes. Null as for GetContentAsync, for a Link
    /// and for an attachment the message does not have. Dispose the result.
    /// </summary>
    Task<MailboxDownload?> OpenAttachmentAsync(
        string connectionId,
        short? databaseIndex,
        MailboxItemKey key,
        string attachmentId,
        long maximumBytes,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// The MIME form of one message. IMAP gives the stored bytes; Graph
    /// generates the form, so a signature in it may not verify. Null and
    /// maximumBytes as for OpenAttachmentAsync.
    /// </summary>
    Task<MailboxDownload?> OpenOriginalAsync(
        string connectionId,
        short? databaseIndex,
        MailboxItemKey key,
        long maximumBytes,
        CancellationToken cancellationToken = default
    );
}

/// <summary>A folder as MailConnection.ReadableFolders names it. The name is for display only.</summary>
public sealed record MailboxFolder(string Id, string Name)
{
    public override string ToString() => "[mailbox folder]";
}

/// <summary>
/// One page to read. PageSize is 1 to MaximumPageSize and a wish: a provider
/// may give more or fewer messages.
/// </summary>
public sealed record MailboxReadRequest(
    string ConnectionId,
    short? DatabaseIndex,
    string FolderId,
    MailboxReadCursor? Cursor = null,
    int PageSize = 50
)
{
    public const int MaximumPageSize = 200;

    /// <summary>
    /// Leaves out older messages of the first round. Refused together with a
    /// cursor, which already holds it.
    /// </summary>
    public DateTimeOffset? ReceivedSince { get; init; }

    public override string ToString() => "[mailbox read request]";
}

/// <summary>
/// A saved position in one folder of one connection. State is opaque and
/// sensitive: keep it on the server. A cursor of another connection,
/// database, provider, mailbox or folder fails with InvalidConfiguration.
/// </summary>
public sealed record MailboxReadCursor(
    string ConnectionId,
    short? DatabaseIndex,
    MailProvider Provider,
    string MailboxId,
    string FolderId,
    string State
)
{
    /// <summary>The longest State, in UTF-8 bytes.</summary>
    public const int MaximumStateBytes = 64 * 1024;

    public override string ToString() => "[mailbox cursor]";
}

/// <summary>
/// Messages in no particular order, each once in a page; a later page can
/// repeat one. Next is null only together with Restart, and must then never
/// replace the saved cursor. HasMore asks for the next page now, also when
/// this one is empty; false ends the round.
/// </summary>
public sealed record MailboxReadPage(
    ImmutableArray<MailboxMessage> Messages,
    MailboxReadCursor? Next,
    bool HasMore
)
{
    /// <summary>Why the saved position is no longer valid; nothing was read then.</summary>
    public MailboxRestart? Restart { get; init; }

    public override string ToString() => "[mailbox page]";
}

/// <summary>Why a folder has to be read again from its start.</summary>
public enum MailboxRestart
{
    /// <summary>The server no longer knows the position. Message identities stay the same.</summary>
    CursorExpired,

    /// <summary>The server numbered the folder again. Every identity is new.</summary>
    FolderReplaced,

    /// <summary>The connection now points to another account. Treat it as a first import.</summary>
    AccountChanged,
}

/// <summary>
/// One entry of the list, without its bodies. HasAttachments is a hint; the
/// content has the real list. Unreadable marks a message the server could not
/// describe: only its key is set, and ReceivedAt when it is known.
/// InternetMessageId has no angle brackets, is written by the sender and is
/// not an identity. A subject is cut at 998 characters.
/// </summary>
public sealed record MailboxMessage(
    MailboxItemKey Key,
    string? InternetMessageId,
    string? Subject,
    MailboxAddressLine? From,
    DateTimeOffset? ReceivedAt,
    bool? HasAttachments,
    bool Unreadable
)
{
    public override string ToString() => "[mailbox message]";
}

/// <summary>
/// Where a message is: a Graph immutable id, or an IMAP UID with its
/// UIDVALIDITY in Epoch and the hash of the account in Account.
/// </summary>
public sealed record MailboxItemKey(
    MailProvider Provider,
    string MailboxId,
    string FolderId,
    string ItemId,
    string? Epoch,
    string? Account
)
{
    /// <summary>
    /// 64 lowercase hexadecimal characters to store with a unique index, next
    /// to the connection. For Graph it survives a move to another folder; for
    /// IMAP it does not.
    /// </summary>
    // Computed on every read: a stored value would survive a with expression.
    public string Identity =>
        Provider == MailProvider.MicrosoftGraph
            ? Hash(MailboxId, ItemId)
            : Hash(MailboxId, Account, FolderId, Epoch, ItemId);

    public override string ToString() => "[mailbox item key]";

    // Each part follows its length in UTF-8 bytes, big-endian, so two
    // different lists of parts never give the same input. Null has length -1.
    private static string Hash(params ReadOnlySpan<string?> parts)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Span<byte> length = stackalloc byte[sizeof(int)];
        foreach (string? part in parts)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(part ?? string.Empty);
            BinaryPrimitives.WriteInt32BigEndian(
                length,
                part is null ? -1 : bytes.Length
            );
            hash.AppendData(length);
            hash.AppendData(bytes);
        }
        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }
}

/// <summary>
/// Safe context of a failed read, without a subject, an address, a name, a
/// folder or a server text. The saved cursor stays valid, and the failure is
/// never about one broken message: those are returned as Unreadable or
/// Incomplete.
/// </summary>
public sealed class MailboxReadException(
    MailFailure failure,
    TimeSpan? retryAfter = null
) : Exception("Mailbox reading failed: " + failure)
{
    public MailFailure Failure { get; } = failure;

    /// <summary>The wait the server asked for.</summary>
    public TimeSpan? RetryAfter { get; } = retryAfter;

    public int? StatusCode { get; init; }
    public MailFailureDiagnostics? Diagnostics { get; init; }

    /// <summary>A bounded provider error code such as a Graph error.code; never a response body.</summary>
    public string? ProviderErrorCode { get; init; }
}
