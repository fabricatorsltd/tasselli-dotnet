using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;

namespace Tasselli.Detection.EntityFrameworkCore;

// The alert dispatcher's services, added by AddTasselliSecurityAlerts.
internal static class DispatcherRegistration
{
    public static void Add(
        IServiceCollection services,
        DetectionRegistrationState state
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(state);
        Type context = state.DetectionContext
            ?? throw new InvalidOperationException(
                "The detection context must be recorded before the dispatcher is added."
            );
        Type dispatcher = typeof(SecurityAlertDispatcher<>).MakeGenericType(
            context
        );
        if (services.Any(descriptor => descriptor.ServiceType == dispatcher))
        {
            return;
        }
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<AlertDispatchWake>();
        services.TryAddSingleton(dispatcher);
        services.AddSingleton<IHostedService>(provider =>
            (IHostedService)provider.GetRequiredService(dispatcher)
        );
    }
}
