using Microsoft.Extensions.DependencyInjection;

namespace Tasselli.Calendars.Google;

public static class GoogleCalendarRegistration
{
    /// <summary>
    /// Registers ICalendarReader for the connections of
    /// CalendarProvider.Google. The host registers the
    /// ICalendarConnectionAuthority. No calendar is ever changed, unless the
    /// host also calls AddTasselliCalendarPublishing.
    /// </summary>
    public static IServiceCollection AddTasselliGoogleCalendars(
        this IServiceCollection services
    ) =>
        services.AddCalendarProvider<
            GoogleCalendarReader,
            GoogleCalendarWriter
        >();
}
