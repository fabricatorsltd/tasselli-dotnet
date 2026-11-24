using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Detection.EntityFrameworkCore;

// The decoy sweep's services, added by AddFoundationDecoys.
internal static class SweepRegistration
{
    public static void Add(
        IServiceCollection services,
        DetectionRegistrationState state
    ) { }
}
