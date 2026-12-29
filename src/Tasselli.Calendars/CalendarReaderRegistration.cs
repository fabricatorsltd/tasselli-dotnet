using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Calendars;

namespace Tasselli.Calendars;

/// <summary>What the registration of every provider needs.</summary>
internal static class CalendarReaderRegistration
{
    public static IServiceCollection AddCalendarProvider<TReader, TWriter>(
        this IServiceCollection services
    )
        where TReader : class, ICalendarProviderReader
        where TWriter : class, ICalendarProviderWriter
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddTransient<ICalendarReader, ConnectedCalendarReader>();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<CalendarHttp>();
        services.TryAddEnumerable(
            ServiceDescriptor.Transient<ICalendarProviderReader, TReader>()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Transient<ICalendarProviderWriter, TWriter>()
        );
        return services;
    }
}
