using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Detection.EntityFrameworkCore;

// The alert dispatcher's services, added by AddFoundationSecurityAlerts.
internal static class DispatcherRegistration
{
    public static void Add(
        IServiceCollection services,
        DetectionRegistrationState state
    ) { }
}
