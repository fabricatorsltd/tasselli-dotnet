using Tasselli.Application.Notifications;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Mailing;

/// <summary>
/// The mailbox a signed-in person is about to connect. Build it on the server,
/// after the host has checked that the person may connect this mailbox.
/// ReturnPath is a path of this site without a query. Capabilities is
/// MailCapability.Send, the only one supported.
/// </summary>
/// <param name="ProviderId">The id of a provider of AddTasselliMailboxProviders.</param>
/// <param name="ConnectionId">The id of the host's mailbox, the one of MailConnection.Id; at most 200 characters.</param>
/// <param name="DatabaseIndex">The database of the mailbox; null on a host without tenant databases.</param>
/// <param name="ConnectionRevision">The revision of the mailbox now. The completion compares it, so a second flow for the same mailbox saves nothing.</param>
/// <param name="Capabilities">What the host will do with the mailbox.</param>
/// <param name="ReturnPath">The local page the person comes back to.</param>
public sealed record MailboxConsentRequest(
    string ProviderId,
    string ConnectionId,
    short? DatabaseIndex,
    long ConnectionRevision,
    MailCapability Capabilities,
    string ReturnPath
)
{
    /// <summary>
    /// The address Google fills in for the person. Microsoft gets none, because it accepts
    /// no hint beside the account chooser. It proves nothing: the person can choose another
    /// account.
    /// </summary>
    public string? LoginHint { get; init; }

    /// <summary>
    /// Asks Microsoft for Mail.ReadWrite too, which a mail over about 2 MB
    /// needs. False asks for Mail.Send alone. Changes nothing at Google.
    /// </summary>
    public bool LargeMessages { get; init; } = true;

    public override string ToString() => "[mailbox consent request]";

    internal bool IsValid() =>
        MailboxGrant.IsProviderId(ProviderId)
        && MailboxGrant.IsConnectionId(ConnectionId)
        && DatabaseIndex is null or >= 0
        && ConnectionRevision >= 0
        && Capabilities == MailCapability.Send
        && OidcReturnPaths.IsLocal(ReturnPath, allowQuery: false)
        && (
            LoginHint is null
            || !string.IsNullOrWhiteSpace(LoginHint)
                && LoginHint.Length <= 320
                && !LoginHint.Any(char.IsControl)
        );
}

/// <summary>
/// A consent the provider confirmed, for IMailboxConsentCompletion. Address is
/// a label the provider gave, not proof: never use it to find an account, to
/// admit someone to a company or to confirm a domain.
/// </summary>
/// <param name="ConnectionId">The mailbox of the request.</param>
/// <param name="DatabaseIndex">The database of the request.</param>
/// <param name="ConnectionRevision">The revision of the request; save only while the mailbox still has it.</param>
/// <param name="Subject">The signed-in person, the same at the begin and at the finish.</param>
/// <param name="Account">The account at the provider. For Microsoft the issuer names the directory and the subject is the oid of the person, not the sub.</param>
/// <param name="Provider">The provider for MailConnection.Provider.</param>
/// <param name="MailboxId">The value for MailConnection.MailboxId.</param>
/// <param name="Address">The address the mailbox sends from, for MailConnection.AllowedSenders.</param>
/// <param name="Capabilities">What the person agreed to.</param>
/// <param name="StartedAt">When the flow began.</param>
/// <param name="Grant">The consent to store as it is.</param>
public sealed record MailboxConsent(
    string ConnectionId,
    short? DatabaseIndex,
    long ConnectionRevision,
    AuthenticationSubject Subject,
    ProviderAccountKey Account,
    MailProvider Provider,
    string MailboxId,
    string Address,
    MailCapability Capabilities,
    DateTimeOffset StartedAt,
    MailboxGrant Grant
)
{
    public override string ToString() => "[mailbox consent]";

    // What a store relies on before it writes: the consent and its grant
    // speak of one connection.
    internal bool IsValid() =>
        Grant is not null
        && Grant.IsValid()
        && Grant.EndedAt is null
        && string.Equals(
            Grant.ConnectionId,
            ConnectionId,
            StringComparison.Ordinal
        )
        && Grant.DatabaseIndex == DatabaseIndex
        && Grant.Capabilities == Capabilities
        && ConnectionRevision >= 0
        && NotificationKeys.IsSubject(Subject)
        && MailboxGrantSecret.IsAccount(Account)
        && string.Equals(
            Grant.ProviderId,
            Account.ProviderId,
            StringComparison.Ordinal
        )
        && Enum.IsDefined(Provider)
        && Text(MailboxId)
        && Text(Address);

    private static bool Text(string? value) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= 320
        && !value.Any(char.IsControl);
}

/// <summary>Saves a mailbox that a person connected. The host implements it; it runs in the request that finishes the flow, in a scope of that request.</summary>
public interface IMailboxConsentCompletion
{
    /// <summary>
    /// Check again that the subject may connect this mailbox and that the
    /// revision is unchanged, then save the connection and the grant together.
    /// A throw ends the flow with nothing saved.
    /// </summary>
    Task CompleteAsync(
        MailboxConsent consent,
        CancellationToken cancellationToken
    );
}

/// <summary>
/// The consent cannot be saved now, because access to the same account is
/// being ended at the provider and would take the new consent with it. A
/// completion lets it pass: the finish then answers try-again, and a flow
/// begun two minutes later works. A host with a store of its own throws it for
/// the same reason.
/// </summary>
public sealed class MailboxConsentConflictException()
    : Exception("The account of the mailbox is being disconnected.");
