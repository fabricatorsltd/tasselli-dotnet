using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Application.Calendars;

/// <summary>
/// Renews and revokes stored consents, for a host with an ICalendarGrantStore of
/// its own: it renews the idle ones before the provider ends them, and revokes
/// after a disconnect or an erasure. AddTasselliCalendarProviders registers it,
/// one per scope. The store of AddTasselliCalendarGrants does both by itself.
/// </summary>
public sealed class CalendarGrants
{
    private readonly ICalendarGrantRenewal _renewal;
    private readonly ICalendarGrantStore _store;
    private readonly ISecretProtector _protector;
    private readonly IProviderTokenRevocation _revocation;

    internal CalendarGrants(
        ICalendarGrantRenewal renewal,
        ICalendarGrantStore store,
        ISecretProtector protector,
        IProviderTokenRevocation revocation
    )
    {
        _renewal = renewal;
        _store = store;
        _protector = protector;
        _revocation = revocation;
    }

    /// <summary>
    /// Renews the consent at its provider, stores what changed and returns the
    /// grant as it is afterwards: with EndedAt when the provider ended it, null
    /// when it is no longer stored. A grant that already ended is not renewed.
    /// Throws CalendarException when nothing is known about the consent, such
    /// as a provider that does not answer: try again later.
    /// </summary>
    public async Task<CalendarGrant?> RenewAsync(
        CalendarGrant grant,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(grant);
        try
        {
            await _renewal.RenewAsync(grant, cancellationToken);
        }
        catch (CalendarException error)
            when (error.Failure == CalendarFailure.AuthenticationRequired)
        {
            // Ended or gone: the store knows which.
        }
        return await _store.FindAsync(
            grant.ConnectionId,
            grant.DatabaseIndex,
            cancellationToken
        );
    }

    /// <summary>
    /// Revokes the refresh token of the grant at its provider and writes
    /// nothing. Google ends every consent of the account for the whole project,
    /// so call it only when no other connection of that account is left.
    /// Unsupported, always the answer for Microsoft, also means that the grant
    /// has no token or can never be read: do not try again. Unavailable means
    /// later, also when the secret protector does not answer.
    /// </summary>
    public async Task<ProviderTokenRevocationResult> RevokeAsync(
        CalendarGrant grant,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(grant);
        cancellationToken.ThrowIfCancellationRequested();
        ConsentSecret? consent = null;
        if (grant.ProtectedPayload is { } payload)
        {
            try
            {
                consent = CalendarGrantSeal.Consents.Open(
                    _protector,
                    CalendarGrantSeal.Consents.Grant(
                        grant.ConnectionId,
                        grant.DatabaseIndex
                    ),
                    payload
                );
            }
            catch (Exception)
            {
                return new(ProviderTokenRevocationOutcome.Unavailable);
            }
        }
        return consent is null
            ? new(ProviderTokenRevocationOutcome.Unsupported)
            : await _revocation.RevokeAsync(
                new(
                    consent.Account,
                    consent.ClientId,
                    consent.RevealRefreshToken(),
                    ProviderTokenType.RefreshToken
                ),
                cancellationToken
            );
    }

    public override string ToString() => "[calendar grants]";
}
