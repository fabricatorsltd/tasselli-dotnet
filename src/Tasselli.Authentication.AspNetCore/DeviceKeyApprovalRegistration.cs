using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.AspNetCore;

public static class DeviceKeyApprovalRegistration
{
    /// <summary>
    /// Registers the approval of browser requests from the native app with
    /// its device key. Start fails unless AddTasselliDeviceKeys is
    /// registered, StrongAuthenticationMethods.DeviceKeyApproval is in the
    /// strong authentication methods (and the reverse),
    /// TasselliIdentityOptions.AccountChange.Mode is FreshFactor, Link is an
    /// absolute https URL without user info, query or fragment, and Origin,
    /// when set, is one of the BrowserOrigins of AddTasselliSessionHttp,
    /// which must have at least one. The order of the two registrations does
    /// not matter.
    /// </summary>
    public static IServiceCollection AddTasselliDeviceKeyApprovals(
        this IServiceCollection services,
        Action<DeviceKeyApprovalOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services
            .AddOptions<DeviceKeyApprovalOptions>()
            .Configure(configure)
            .PostConfigure<IOptions<SessionHttpOptions>>(
                (options, http) =>
                    options.Origin ??=
                        http.Value.BrowserOrigins.FirstOrDefault()
            )
            .Validate(
                options => options.IsValid(),
                "Invalid device key approval configuration."
            )
            .Validate<IOptions<SessionHttpOptions>>(
                (options, http) =>
                    options.Origin is { } origin
                    && http.Value.BrowserOrigins.Contains(
                        origin,
                        StringComparer.Ordinal
                    ),
                "The device key approval Origin must be one of the BrowserOrigins of AddTasselliSessionHttp."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(DeviceKeyRegistered)),
                "AddTasselliDeviceKeyApprovals needs AddTasselliDeviceKeys."
            )
            .Validate<IOptions<StrongAuthenticationOptions>>(
                (_, strong) =>
                    (
                        strong.Value.Methods
                        & StrongAuthenticationMethods.DeviceKeyApproval
                    ) != 0,
                "AddTasselliDeviceKeyApprovals needs StrongAuthenticationMethods.DeviceKeyApproval in AddStrongAuthentication."
            )
            .Validate<IOptions<TasselliIdentityOptions>>(
                (_, identity) =>
                    identity.Value.AccountChange.Mode
                    == AccountChangeMode.FreshFactor,
                "AddTasselliDeviceKeyApprovals needs TasselliIdentityOptions.AccountChange.Mode FreshFactor."
            )
            .ValidateOnStart();
        services.TryAddSingleton<DeviceKeyApprovalsRegistered>();
        return services;
    }
}
