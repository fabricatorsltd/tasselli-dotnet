using Fabricators.Application.Security.Detection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace Fabricators.Detection.Drill;

// The environment gate of the drill (design 9), with the semantics of
// SecretProtectionRegistration: the drill runs only when it is enabled and
// the environment is Development or listed in AllowedEnvironments.
// Production is refused whatever the list says, an unknown or empty
// environment name is refused, and validation rejects Production in the
// list so a host cannot even configure it. Names compare ignoring case.
internal static class DrillGate
{
    internal const int MaximumEnvironmentName = 64;

    public static bool IsOpen(DrillOptions options, string? environmentName)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!options.Enabled || string.IsNullOrWhiteSpace(environmentName))
        {
            return false;
        }
        string name = environmentName.Trim();
        if (IsProduction(name))
        {
            return false;
        }
        if (
            string.Equals(
                name,
                Environments.Development,
                StringComparison.OrdinalIgnoreCase
            )
        )
        {
            return true;
        }
        if (options.AllowedEnvironments.IsDefault)
        {
            return false;
        }
        foreach (string allowed in options.AllowedEnvironments)
        {
            if (
                allowed is not null
                && string.Equals(
                    allowed.Trim(),
                    name,
                    StringComparison.OrdinalIgnoreCase
                )
            )
            {
                return true;
            }
        }
        return false;
    }

    // The problem with the options, or null. The key is only required while
    // the drill is enabled; Production in the list is refused always.
    public static string? Check(DrillOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!options.AllowedEnvironments.IsDefault)
        {
            foreach (string allowed in options.AllowedEnvironments)
            {
                if (
                    string.IsNullOrWhiteSpace(allowed)
                    || allowed.Trim().Length > MaximumEnvironmentName
                    || allowed.Any(char.IsControl)
                )
                {
                    return "AllowedEnvironments holds an invalid name.";
                }
                if (IsProduction(allowed.Trim()))
                {
                    return "Production can never be an allowed drill environment.";
                }
            }
        }
        if (
            options.DeliveryTimeout < TimeSpan.FromSeconds(1)
            || options.DeliveryTimeout > TimeSpan.FromMinutes(10)
        )
        {
            return "DeliveryTimeout must be between 1 second and 10 minutes.";
        }
        if (
            options.Enabled
            && (
                options.Key.IsDefault
                || options.Key.Length < DetectionOptions.MinimumKeyBytes
            )
        )
        {
            return DetectionErrors.KeyMissing;
        }
        return null;
    }

    public static InvalidOperationException Refused() =>
        new(DetectionErrors.DrillRefused);

    // The environment name already in the collection, or null when the host
    // registers it in a way a collection scan cannot read; the runtime checks
    // then decide.
    public static string? EnvironmentName(IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        for (int index = services.Count - 1; index >= 0; index--)
        {
            ServiceDescriptor descriptor = services[index];
            if (
                descriptor.ServiceType == typeof(IHostEnvironment)
                && descriptor.ImplementationInstance
                    is IHostEnvironment environment
            )
            {
                return environment.EnvironmentName;
            }
        }
        return null;
    }

    private static bool IsProduction(string name) =>
        string.Equals(
            name,
            Environments.Production,
            StringComparison.OrdinalIgnoreCase
        );
}

// Whether a drill is registered on this host and its gate open: the decoy
// sweep leaves the drill's own entries to the run and its cleanup then, and
// sweeps them like any decoy everywhere else.
internal sealed class DrillPresence(DrillGateState gate)
{
    public bool IsOpen => gate.IsOpen;

    public override string ToString() => "[drill presence]";
}

// The gate as the registered services see it: the options and the host
// environment, read on every call so a refusal never depends on a value
// captured at registration.
internal sealed class DrillGateState(
    IOptions<DrillOptions> options,
    IHostEnvironment environment
)
{
    public bool IsOpen =>
        DrillGate.IsOpen(options.Value, environment.EnvironmentName);

    public DrillOptions Options => options.Value;

    public override string ToString() => "[drill gate]";
}
