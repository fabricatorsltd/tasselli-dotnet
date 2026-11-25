using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Detection;

// What the detection registrations of one service collection agreed on:
// the context that maps the detection tables and the one that maps
// authentication_audit.
internal sealed class DetectionRegistrationState
{
    public Type? DetectionContext { get; set; }

    public Type? IdentityContext { get; set; }

    // Alert sink names, unique per collection.
    public HashSet<string> SinkNames { get; } = new(StringComparer.Ordinal);

    // The collection's single instance, added on first use.
    public static DetectionRegistrationState For(IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        foreach (ServiceDescriptor descriptor in services)
        {
            if (
                descriptor.ServiceType == typeof(DetectionRegistrationState)
                && descriptor.ImplementationInstance
                    is DetectionRegistrationState existing
            )
            {
                return existing;
            }
        }
        var state = new DetectionRegistrationState();
        services.AddSingleton(state);
        return state;
    }
}
