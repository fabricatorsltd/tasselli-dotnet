using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>Registers the wake-up of the app when a device key approval waits for it.</summary>
public static class ApprovalPushRegistration
{
    /// <summary>
    /// Wakes the phone of a person when a browser begins a device key approval
    /// for them, so that they need no QR code. The app stores a handle on its
    /// device key with POST /device-key-approvals/push, and the host sends it
    /// to the relay of ApprovalPushOptions.Relay, or to the IApprovalWaker the
    /// host registers in its place. Start fails without one of the two, or
    /// without AddTasselliDeviceKeyApprovals. No official relay runs yet.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Sets the relay and the limits.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddTasselliApprovalPush(
        this IServiceCollection services,
        Action<ApprovalPushOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services
            .AddOptions<ApprovalPushOptions>()
            .Configure(configure)
            .Validate(
                options => options.IsValid(),
                "Invalid approval push configuration: Relay is an https origin such as https://relay.example.com, WakeLimit a valid limit and PauseAfterReport 0 to 24 hours."
            )
            .Validate<IServiceProviderIsService>(
                (options, registered) =>
                    options.Relay is not null
                    || registered.IsService(typeof(IApprovalWaker)),
                "AddTasselliApprovalPush needs ApprovalPushOptions.Relay, the https origin of a relay, or an IApprovalWaker of the host. There is no official relay to use as a default yet."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(DeviceKeyApprovalsRegistered)),
                "AddTasselliApprovalPush needs AddTasselliDeviceKeyApprovals."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<ApprovalWakeQueue>();
        services.TryAddSingleton<RelayApprovalWaker>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, ApprovalWakeService>()
        );
        return services;
    }
}
