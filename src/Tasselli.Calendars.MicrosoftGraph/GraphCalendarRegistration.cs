using Microsoft.Extensions.DependencyInjection;

namespace Tasselli.Calendars.MicrosoftGraph;

public static class GraphCalendarRegistration
{
    /// <summary>
    /// Registers ICalendarReader for the connections of
    /// CalendarProvider.MicrosoftGraph. The host registers the
    /// ICalendarConnectionAuthority. No calendar is ever changed, unless the
    /// host also calls AddTasselliCalendarPublishing.
    /// </summary>
    public static IServiceCollection AddTasselliGraphCalendars(
        this IServiceCollection services
    ) =>
        services.AddCalendarProvider<
            GraphCalendarReader,
            GraphCalendarWriter
        >();
}
