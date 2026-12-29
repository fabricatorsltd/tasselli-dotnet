using Tasselli.Application.Notifications;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Calendars;

/// <summary>
/// The calendars a signed-in person is about to connect: those of their own
/// account. Build it on the server, after the host has checked that the person
/// may connect this connection. ReturnPath is a path of this site without a
/// query. Capabilities is CalendarCapability.Read and ListCalendars together,
/// Publish, or all three; nothing else is accepted. A later consent of the
/// connection replaces what this one covers.
/// </summary>
/// <param name="ProviderId">The id of a provider of AddTasselliCalendarProviders.</param>
/// <param name="ConnectionId">The id of the host's connection, the one of CalendarConnection.Id; at most 200 characters.</param>
/// <param name="DatabaseIndex">The database of the connection; null on a host without tenant databases.</param>
/// <param name="Revision">The revision of the connection now. The completion compares it, so a second flow for the same connection saves nothing.</param>
/// <param name="Capabilities">What the host will do with the calendars.</param>
/// <param name="ReturnPath">The local page the person comes back to.</param>
public sealed record CalendarConsentRequest(
    string ProviderId,
    string ConnectionId,
    short? DatabaseIndex,
    long Revision,
    CalendarCapability Capabilities,
    string ReturnPath
)
{
    /// <summary>
    /// The address Google fills in for the person. Microsoft gets none, because it accepts
    /// no hint beside the account chooser. It proves nothing: the person can choose another
    /// account.
    /// </summary>
    public string? LoginHint { get; init; }

    public override string ToString() => "[calendar consent request]";

    internal bool IsValid() =>
        ConsentGrants.IsProviderId(ProviderId)
        && ConsentGrants.IsConnectionId(ConnectionId)
        && DatabaseIndex is null or >= 0
        && Revision >= 0
        && CalendarCapabilities.AreSupported(Capabilities)
        && OidcReturnPaths.IsLocal(ReturnPath, allowQuery: false)
        && (
            LoginHint is null
            || !string.IsNullOrWhiteSpace(LoginHint)
                && LoginHint.Length <= 320
                && !LoginHint.Any(char.IsControl)
        );
}

/// <summary>
/// A consent the provider confirmed, for ICalendarConsentCompletion. Address is
/// a label the provider gave, not proof: never use it to find an account, to
/// admit someone to a company or to confirm a domain.
/// </summary>
/// <param name="ConnectionId">The connection of the request.</param>
/// <param name="DatabaseIndex">The database of the request.</param>
/// <param name="Revision">The revision of the request; save only while the connection still has it.</param>
/// <param name="Subject">The signed-in person, the same at the begin and at the finish.</param>
/// <param name="Account">The account at the provider; its Subject is the value for CalendarConnection.AccountId. For Microsoft the issuer names the directory and the subject is the oid of the person, not the sub.</param>
/// <param name="Provider">The provider for CalendarConnection.Provider.</param>
/// <param name="Address">The address of the account, to show to the person.</param>
/// <param name="Capabilities">What the person agreed to.</param>
/// <param name="StartedAt">When the flow began.</param>
/// <param name="Grant">The consent to store as it is.</param>
public sealed record CalendarConsent(
    string ConnectionId,
    short? DatabaseIndex,
    long Revision,
    AuthenticationSubject Subject,
    ProviderAccountKey Account,
    CalendarProvider Provider,
    string Address,
    CalendarCapability Capabilities,
    DateTimeOffset StartedAt,
    CalendarGrant Grant
)
{
    public override string ToString() => "[calendar consent]";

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
        && Revision >= 0
        && NotificationKeys.IsSubject(Subject)
        && ConsentSecret.IsAccount(Account)
        && string.Equals(
            Grant.ProviderId,
            Account.ProviderId,
            StringComparison.Ordinal
        )
        && Enum.IsDefined(Provider)
        && !string.IsNullOrWhiteSpace(Address)
        && Address.Length <= 320
        && !Address.Any(char.IsControl);
}

/// <summary>Saves the calendars that a person connected. The host implements it; it runs in the request that finishes the flow, in a scope of that request.</summary>
public interface ICalendarConsentCompletion
{
    /// <summary>
    /// Check again that the subject may connect this connection and that the
    /// revision is unchanged, then save the connection and the grant together.
    /// A throw ends the flow with nothing saved.
    /// </summary>
    Task CompleteAsync(
        CalendarConsent consent,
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
public sealed class CalendarConsentConflictException()
    : Exception("The account of the calendar is being disconnected.");
