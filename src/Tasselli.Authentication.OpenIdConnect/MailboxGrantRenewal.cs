using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Authentication.OpenIdConnect;

// Renews the grant of a mailbox, with the failures of the mail.
internal sealed class MailboxGrantRenewal(
    MailboxProviders providers,
    MailboxTokenEndpoint endpoint,
    IMailboxGrantStore store,
    ISecretProtector protector,
    IServiceProvider services
) : IMailboxGrantRenewal
{
    private readonly ConsentRenewal<MailboxGrant> _renewal = new(
        MailboxConsentFeature.Instance,
        providers,
        endpoint,
        new MailboxConsentGrants(store),
        protector,
        services
            .GetService<ILoggerFactory>()
            ?.CreateLogger<MailboxGrantRenewal>()
            ?? (ILogger)NullLogger.Instance,
        services
    );

    public async Task<MailboxRenewal> RenewAsync(
        MailboxGrant grant,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(grant);
        ConsentRenewed<MailboxGrant> renewed;
        try
        {
            renewed = await _renewal.RenewAsync(grant, cancellationToken);
        }
        catch (ConsentRenewalException error)
        {
            throw Failed(error);
        }
        bool google = renewed.Provider.Profile == OidcProviderProfile.Google;
        var consent = (MailboxGrantSecret)renewed.Consent;
        return new(
            google ? MailTokenAudience.Gmail : MailTokenAudience.MicrosoftGraph,
            renewed.RevealAccessToken(),
            renewed.ExpiresAt
        )
        {
            Capabilities = renewed.Grant.Capabilities,
            MailboxId = google
                ? null
                : consent.SharedMailbox ?? consent.Account.Subject,
        };
    }

    private static MailSubmissionException Failed(
        ConsentRenewalException error
    ) =>
        new(
            error.Failure switch
            {
                ConsentRenewalFailure.Ended =>
                    MailFailure.AuthenticationRequired,
                ConsentRenewalFailure.Misconfigured =>
                    MailFailure.InvalidConfiguration,
                ConsentRenewalFailure.Throttled => MailFailure.Throttled,
                _ => MailFailure.Unavailable,
            },
            error.RetryAfter,
            error.StatusCode
        )
        {
            ProviderErrorCode = error.Error,
            Diagnostics = error.Cause switch
            {
                ConsentRenewalCause.Configuration => new(
                    MailTransportCause.Configuration
                ),
                ConsentRenewalCause.Protocol => new(
                    MailTransportCause.Protocol
                ),
                _ => null,
            },
        };
}
