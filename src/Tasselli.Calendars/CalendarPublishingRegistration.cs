using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Calendars;

namespace Tasselli.Calendars;

public static class CalendarPublishingRegistration
{
    /// <summary>
    /// Registers ICalendarPublisher for the providers that are registered, with
    /// AddTasselliGoogleCalendars or AddTasselliGraphCalendars. Start fails
    /// without AddTasselliCalendarTokens, an ICalendarConnectionAuthority and an
    /// ICalendarPublicationStore, which AddTasselliCalendarGrants registers.
    /// </summary>
    public static IServiceCollection AddTasselliCalendarPublishing(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<Requirements>()
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(ICalendarTokenSource))
                    && registered.IsService(
                        typeof(ICalendarConnectionAuthority)
                    )
                    && registered.IsService(typeof(ICalendarPublicationStore)),
                "AddTasselliCalendarPublishing needs AddTasselliCalendarTokens, an ICalendarConnectionAuthority and an ICalendarPublicationStore."
            )
            .ValidateOnStart();
        services.TryAddTransient<
            ICalendarPublisher,
            ConnectedCalendarPublisher
        >();
        services.TryAddSingleton(TimeProvider.System);
        return services;
    }

    // Carries the check at start, and has no setting.
    private sealed class Requirements;
}
