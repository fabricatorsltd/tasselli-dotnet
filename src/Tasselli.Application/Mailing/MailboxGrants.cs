using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Application.Mailing;

/// <summary>
/// Renews and revokes stored consents, for a host with an IMailboxGrantStore of
/// its own: it renews the idle ones before the provider ends them, and revokes
/// after a disconnect or an erasure. AddTasselliMailboxProviders registers it,
/// one per scope. The store of AddTasselliMailboxGrants does both by itself.
/// </summary>
public sealed class MailboxGrants
{
    private readonly IMailboxGrantRenewal _renewal;
    private readonly IMailboxGrantStore _store;
    private readonly ISecretProtector _protector;
    private readonly IProviderTokenRevocation _revocation;

    internal MailboxGrants(
        IMailboxGrantRenewal renewal,
        IMailboxGrantStore store,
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
    /// Throws MailSubmissionException when nothing is known about the consent,
    /// such as a provider that does not answer: try again later.
    /// </summary>
    public async Task<MailboxGrant?> RenewAsync(
        MailboxGrant grant,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(grant);
        try
        {
            await _renewal.RenewAsync(grant, cancellationToken);
        }
        catch (MailSubmissionException error)
            when (error.Failure == MailFailure.AuthenticationRequired)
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
    /// so call it only when no other mailbox of that account is connected.
    /// Unsupported, always the answer for Microsoft, also means that the grant
    /// has no token or can never be read: do not try again. Unavailable means
    /// later, also when the secret protector does not answer.
    /// </summary>
    public async Task<ProviderTokenRevocationResult> RevokeAsync(
        MailboxGrant grant,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(grant);
        cancellationToken.ThrowIfCancellationRequested();
        MailboxGrantSecret? consent = null;
        if (grant.ProtectedPayload is { } payload)
        {
            try
            {
                consent = MailboxGrantSeal.Open(
                    _protector,
                    MailboxGrantSeal.Grant(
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

    public override string ToString() => "[mailbox grants]";
}
