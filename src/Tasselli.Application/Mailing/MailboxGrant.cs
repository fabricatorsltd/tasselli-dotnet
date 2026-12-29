using Tasselli.Application.Security.OpenIdConnect;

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
) : IConsentGrant
{
    /// <summary>The longest ProtectedPayload, in characters.</summary>
    public const int MaximumPayloadLength = ConsentGrants.MaximumPayloadLength;

    // Explicit, so that the public members stay as they are.
    string IConsentGrant.ConnectionId => ConnectionId;
    short? IConsentGrant.DatabaseIndex => DatabaseIndex;
    long IConsentGrant.Version => Version;
    string IConsentGrant.ProviderId => ProviderId;
    string? IConsentGrant.SubjectKey => SubjectKey;
    DateTimeOffset IConsentGrant.RenewedAt => RenewedAt;
    DateTimeOffset? IConsentGrant.EndedAt => EndedAt;
    string? IConsentGrant.ProtectedPayload => ProtectedPayload;

    public override string ToString() => "[mailbox grant]";

    internal bool IsValid() =>
        this.IsWhole() && MailboxCapabilities.AreSupported(Capabilities);

    bool IConsentGrant.IsValid() => IsValid();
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
