namespace Tasselli.Application.Mailing;

/// <summary>
/// The stored consent of one mailbox. Only the token source and the flow of
/// Tasselli read ProtectedPayload.
/// </summary>
/// <param name="ConnectionId">The mailbox, unique within its database.</param>
/// <param name="DatabaseIndex">The database the grant was read in; null on a host without tenant databases.</param>
/// <param name="Version">Store it as the consent brings it and raise it by one at every later write. A new consent starts above every version this connection ever had, also after a disconnect, so a renewal in progress never writes over it.</param>
/// <param name="ProviderId">The id of the provider the person agreed at.</param>
/// <param name="SubjectKey">The account key of the person who agreed, as in MailOutboxRecord.SubjectKey; the subject erasure finds the grant by it. Null once that person was erased.</param>
/// <param name="Capabilities">What the person agreed to.</param>
/// <param name="LargeMessages">What the flow asked for, also once the consent has ended; a page that connects the mailbox again asks for the same. False without MailCapability.Send.</param>
/// <param name="RenewedAt">When the refresh token was last renewed or received.</param>
/// <param name="EndedAt">When the consent ended; null while it holds.</param>
/// <param name="ProtectedPayload">The sealed refresh token and its account. It opens only for this connection and database. An ended grant keeps it, so that only the same account connects again; null once the person was erased.</param>
public sealed record MailboxGrant(
    string ConnectionId,
    short? DatabaseIndex,
    long Version,
    string ProviderId,
    string? SubjectKey,
    MailCapability Capabilities,
    bool LargeMessages,
    DateTimeOffset RenewedAt,
    DateTimeOffset? EndedAt,
    string? ProtectedPayload
)
{
    /// <summary>The longest ProtectedPayload, in characters.</summary>
    public const int MaximumPayloadLength = 256 * 1024;

    internal const int MaximumConnectionIdLength = 200;

    public override string ToString() => "[mailbox grant]";

    // A grant without its payload or person can only be an ended one.
    internal bool IsValid() =>
        IsConnectionId(ConnectionId)
        && DatabaseIndex is null or >= 0
        && Version > 0
        && IsProviderId(ProviderId)
        && (
            SubjectKey is null
                ? EndedAt is not null
                : SubjectKey.Length == 64
                    && SubjectKey.All(char.IsAsciiHexDigitLower)
        )
        && MailboxCapabilities.AreSupported(Capabilities)
        && (
            ProtectedPayload is null
                ? EndedAt is not null
                : ProtectedPayload.Length is > 0 and <= MaximumPayloadLength
        );

    // The seal opens with the ids of the grant, so a store that answers with
    // the row of another mailbox is noticed only here.
    internal bool IsFor(string connectionId, short? databaseIndex) =>
        string.Equals(ConnectionId, connectionId, StringComparison.Ordinal)
        && DatabaseIndex == databaseIndex;

    // The bounds of MailConnection.Id and of MailOutboxItem.Sender.
    internal static bool IsConnectionId(string? value) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= MaximumConnectionIdLength
        && !value.Any(char.IsControl);

    // The ids OidcProvider accepts.
    internal static bool IsProviderId(string? value) =>
        value is { Length: > 0 and <= 64 }
        && value.All(character =>
            char.IsAsciiLetterLower(character)
            || char.IsAsciiDigit(character)
            || character == '-'
        );
}

/// <summary>
/// Reads and renews the consents of connected mailboxes. AddTasselliMailboxGrants
/// registers one over EF Core; a host with a vault of its own implements it,
/// and then also renews idle consents, revokes and erases with MailboxGrants.
/// Every write is conditional on the version of the grant that was read and
/// raises it by one, in one statement. Ids compare with their case.
/// </summary>
public interface IMailboxGrantStore
{
    /// <summary>The consent of the mailbox in that database, also an ended one; null when there is none.</summary>
    Task<MailboxGrant?> FindAsync(
        string connectionId,
        short? databaseIndex,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Stores the payload and the time of a renewal; the payload can be the
    /// one it has. False when the stored version is no longer that of the
    /// grant, or the consent has ended.
    /// </summary>
    Task<bool> TryRenewAsync(
        MailboxGrant grant,
        string protectedPayload,
        DateTimeOffset renewedAt,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Marks the consent as ended and keeps the rest. False when the stored
    /// version is no longer that of the grant, or the consent has ended.
    /// </summary>
    Task<bool> TryEndAsync(
        MailboxGrant grant,
        DateTimeOffset endedAt,
        CancellationToken cancellationToken
    );
}
