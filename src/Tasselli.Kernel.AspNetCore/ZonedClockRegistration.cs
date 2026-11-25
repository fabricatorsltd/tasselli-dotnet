using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Kernel.Common;

namespace Tasselli.Kernel.AspNetCore;

public static class ZonedClockRegistration
{
    /// <summary>
    /// Registers a singleton IZonedClock in one business IANA zone, resolved
    /// now. Request preferences never move it. Register it once.
    /// </summary>
    public static IServiceCollection AddTasselliZonedClock(
        this IServiceCollection services,
        string ianaZoneId
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentException.ThrowIfNullOrWhiteSpace(ianaZoneId);
        if (
            services.Any(service =>
                service.ServiceType == typeof(IZonedClock)
                && !service.IsKeyedService
            )
        )
        {
            throw new InvalidOperationException(
                "An IZonedClock is already registered. Call AddTasselliZonedClock once."
            );
        }
        var zone = TimeZoneInfo.FindSystemTimeZoneById(ianaZoneId);
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton<IZonedClock>(provider => new ZonedClock(
            provider.GetRequiredService<TimeProvider>(),
            zone
        ));
        return services;
    }
}
