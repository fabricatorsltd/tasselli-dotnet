using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Calendars;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Authentication.OpenIdConnect;

// Renews the grant of a calendar connection, with the failures of the calendars.
internal sealed class CalendarGrantRenewal(
    CalendarProviders providers,
    MailboxTokenEndpoint endpoint,
    ICalendarGrantStore store,
    ISecretProtector protector,
    IServiceProvider services
) : ICalendarGrantRenewal
{
    private readonly ConsentRenewal<CalendarGrant> _renewal = new(
        CalendarConsentFeature.Instance,
        providers,
        endpoint,
        new CalendarConsentGrants(store),
        protector,
        services
            .GetService<ILoggerFactory>()
            ?.CreateLogger<CalendarGrantRenewal>()
            ?? (ILogger)NullLogger.Instance,
        services
    );

    public async Task<CalendarRenewal> RenewAsync(
        CalendarGrant grant,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(grant);
        ConsentRenewed<CalendarGrant> renewed;
        try
        {
            renewed = await _renewal.RenewAsync(grant, cancellationToken);
        }
        catch (ConsentRenewalException error)
        {
            throw new CalendarException(
                error.Failure switch
                {
                    ConsentRenewalFailure.Ended =>
                        CalendarFailure.AuthenticationRequired,
                    ConsentRenewalFailure.Misconfigured =>
                        CalendarFailure.InvalidConfiguration,
                    ConsentRenewalFailure.Throttled =>
                        CalendarFailure.Throttled,
                    _ => CalendarFailure.Unavailable,
                },
                error.RetryAfter,
                error.StatusCode
            );
        }
        return new(
            CalendarConsentFeature.Provider(renewed.Provider),
            renewed.Consent.Account.Subject,
            renewed.Grant.Capabilities,
            renewed.RevealAccessToken(),
            renewed.ExpiresAt
        );
    }
}
