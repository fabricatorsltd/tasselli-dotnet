using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication;

public sealed class StrongAuthenticationOptions
{
    public string Authority { get; set; } = "";
    public string Issuer { get; set; } = "";
    public StrongAuthenticationMethods Methods { get; set; }
    public TimeSpan EnrollmentLifetime { get; set; } = TimeSpan.FromMinutes(5);
    public TimeSpan VerificationLifetime { get; set; } =
        TimeSpan.FromMinutes(3);
    public TimeSpan CompletionLifetime { get; set; } = TimeSpan.FromMinutes(1);
    public int MaximumAttempts { get; set; } = 5;
    public int MaximumPasskeys { get; set; } = 10;
    public int RecoveryCodeCount { get; set; } = 10;

    public bool IsValid() =>
        ValidText(Authority, 128)
        && ValidText(Issuer, 100)
        && (
            Methods
            & ~(
                StrongAuthenticationMethods.Passkey
                | StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Recovery
                | StrongAuthenticationMethods.Primary
                | StrongAuthenticationMethods.DeviceKey
                | StrongAuthenticationMethods.DeviceKeyApproval
            )
        ) == 0
        && EnrollmentLifetime >= TimeSpan.FromSeconds(30)
        && EnrollmentLifetime <= TimeSpan.FromMinutes(10)
        && VerificationLifetime >= TimeSpan.FromSeconds(30)
        && VerificationLifetime <= TimeSpan.FromMinutes(10)
        && CompletionLifetime >= TimeSpan.FromSeconds(10)
        && CompletionLifetime <= TimeSpan.FromMinutes(5)
        && MaximumAttempts is >= 1 and <= 10
        && MaximumPasskeys is >= 1 and <= 20
        && RecoveryCodeCount is >= 5 and <= 20;

    private static bool ValidText(string value, int maximum) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= maximum
        && !value.Any(char.IsControl);
}

public static class StrongAuthenticationRegistration
{
    public static IServiceCollection AddStrongAuthentication(
        this IServiceCollection services,
        Action<StrongAuthenticationOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services
            .AddOptions<StrongAuthenticationOptions>()
            .Configure(configure)
            .Validate(
                options => options.IsValid(),
                "Invalid strong authentication configuration."
            )
            .Validate<IServiceProviderIsService>(
                (options, registered) =>
                    (options.Methods & StrongAuthenticationMethods.DeviceKey)
                        == 0
                    || registered.IsService(typeof(DeviceKeyRegistered)),
                "StrongAuthenticationMethods.DeviceKey needs AddTasselliDeviceKeys."
            )
            .Validate<IServiceProviderIsService>(
                (options, registered) =>
                    (
                        options.Methods
                        & StrongAuthenticationMethods.DeviceKeyApproval
                    ) == 0
                    || registered.IsService(
                        typeof(DeviceKeyApprovalsRegistered)
                    ),
                "StrongAuthenticationMethods.DeviceKeyApproval needs AddTasselliDeviceKeyApprovals."
            )
            .Validate<IServiceProvider>(StepUpLimitNotice.Report)
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton(TasselliUserIds.Random);
        services.TryAddSingleton<StepUpLimitNotice>();
        // The hour each subject last raised a signal of the step-up codes.
        services.TryAddSingleton<DeviceKeySignalState>();
        services.TryAddScoped(AccountChangeRegistration.Scope);
        services.TryAddScoped<StrongAuthenticationService>();
        // Store, authority and optional passkey verifier are host registrations.
        return services;
    }
}
