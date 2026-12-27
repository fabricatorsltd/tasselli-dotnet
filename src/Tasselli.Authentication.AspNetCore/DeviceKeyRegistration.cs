using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>
/// The host's verdict on the attestation evidence of a device key enrollment.
/// Tasselli parses none of the evidence; it must commit to the enroll message,
/// and the verifier also checks that it is about PublicKey, which the message
/// does not contain. An exception or a timeout (10 seconds) refuses the
/// enrollment with Authentication.AttestationUnavailable.
/// </summary>
public interface IDeviceKeyAttestationVerifier
{
    ValueTask<DeviceKeyAttestationOutcome> VerifyAsync(
        DeviceKeyAttestationRequest request,
        CancellationToken cancellationToken
    );
}

/// <summary>What the verifier is asked to check: the key, the enroll message it signed and the evidence the client sent for them.</summary>
/// <param name="Subject">The signed-in subject that enrolls the key.</param>
/// <param name="ClientId">The native client of the session.</param>
/// <param name="Platform">The platform of that client.</param>
/// <param name="ApplicationId">The app id of that client: the App ID on iOS, the package name on Android.</param>
/// <param name="PublicKey">The SubjectPublicKeyInfo DER of the key.</param>
/// <param name="Message">The enroll message.</param>
/// <param name="Format">The format name the client sent: android-key, apple-app-attest, apple-app-assert, play-integrity or a host name.</param>
/// <param name="Evidence">The evidence the client sent, decoded and not yet checked.</param>
public sealed record DeviceKeyAttestationRequest(
    AuthenticationSubject Subject,
    string ClientId,
    NativePlatform Platform,
    string ApplicationId,
    ReadOnlyMemory<byte> PublicKey,
    ReadOnlyMemory<byte> Message,
    string Format,
    ReadOnlyMemory<byte> Evidence
)
{
    public override string ToString() => "[device key attestation request]";
}

/// <summary>Accepted, with a verdict of 1 to 64 characters of [a-z0-9.-] that is stored on the key; or rejected.</summary>
public sealed record DeviceKeyAttestationOutcome(bool Accepted, string Verdict);

public static class DeviceKeyRegistration
{
    /// <summary>
    /// Registers the device key factor of native clients. Start fails unless
    /// StrongAuthenticationMethods.DeviceKey is in the strong authentication
    /// methods (and the reverse), every client is a native client of
    /// AddTasselliSessionHttp, an IAuthenticationAttemptLimiter is registered
    /// and, with an attestation mode other than None, so is an
    /// IDeviceKeyAttestationVerifier.
    /// </summary>
    public static IServiceCollection AddTasselliDeviceKeys(
        this IServiceCollection services,
        Action<DeviceKeyOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services
            .AddOptions<DeviceKeyOptions>()
            .Configure(configure)
            .Validate(
                options => options.IsValid(),
                "Invalid device key configuration."
            )
            .Validate<IOptions<SessionHttpOptions>>(
                (options, http) =>
                    options.Clients.All(client =>
                        http.Value.NativeClients.Any(native =>
                            native.Id == client
                        )
                    ),
                "Every device key client must be a native client of AddTasselliSessionHttp."
            )
            .Validate<IOptions<StrongAuthenticationOptions>>(
                (_, strong) =>
                    (
                        strong.Value.Methods
                        & StrongAuthenticationMethods.DeviceKey
                    ) != 0,
                "AddTasselliDeviceKeys needs StrongAuthenticationMethods.DeviceKey in AddStrongAuthentication."
            )
            .Validate<IServiceProviderIsService>(
                (options, registered) =>
                    options.Attestation == DeviceKeyAttestationMode.None
                    || registered.IsService(
                        typeof(IDeviceKeyAttestationVerifier)
                    ),
                "A device key attestation mode other than None needs an IDeviceKeyAttestationVerifier."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(IAuthenticationAttemptLimiter)),
                "Device keys need an IAuthenticationAttemptLimiter, for example AddTasselliPasswordStore."
            )
            .ValidateOnStart();
        services.TryAddSingleton<DeviceKeyRegistered>();
        services.TryAddSingleton<DeviceKeySignalState>();
        services.TryAddScoped<
            IDeviceKeyAttestationRunner,
            DeviceKeyAttestationRunner
        >();
        // The service a host resolves carries the registration, as the one
        // the routes build does.
        services.Replace(
            ServiceDescriptor.Scoped(
                provider => new StrongAuthenticationService(
                    provider.GetRequiredService<IStrongAuthenticationStore>(),
                    provider.GetRequiredService<IStrongAuthenticationAuthority>(),
                    provider.GetRequiredService<
                        IOptions<StrongAuthenticationOptions>
                    >(),
                    provider.GetRequiredService<TimeProvider>(),
                    provider.GetRequiredService<AuthenticationActorScope>(),
                    provider.GetServices<ISecurityEventObserver>(),
                    provider.GetService<IAccountDisplayNameSource>(),
                    provider.GetServices<ISessionEndChannel>(),
                    provider.GetService<IPasskeyVerifier>()
                )
                {
                    DeviceKeys = DeviceKeySupport.From(provider),
                    AccountChanges = AccountChangeSupport.From(provider),
                    StepUpLimit = new(() => StepUpLimit.From(provider)),
                }
            )
        );
        return services;
    }
}

// Hands the host's verifier the native client the enrollment came from.
internal sealed class DeviceKeyAttestationRunner(
    IOptions<SessionHttpOptions> http,
    IDeviceKeyAttestationVerifier? verifier = null
) : IDeviceKeyAttestationRunner
{
    public async ValueTask<DeviceKeyVerdict> VerifyAsync(
        AuthenticationSubject subject,
        string clientId,
        ReadOnlyMemory<byte> publicKey,
        ReadOnlyMemory<byte> message,
        string format,
        ReadOnlyMemory<byte> evidence,
        CancellationToken cancellationToken
    )
    {
        NativeSessionClient native = http.Value.NativeClients.FirstOrDefault(
            client => client.Id == clientId
        )
            ?? throw new InvalidOperationException(
                "The device key client is not a native client."
            );
        DeviceKeyAttestationOutcome outcome = await (
            verifier
            ?? throw new InvalidOperationException(
                "Device key attestation needs an IDeviceKeyAttestationVerifier."
            )
        ).VerifyAsync(
            new(
                subject,
                clientId,
                native.Platform,
                native.ApplicationId,
                publicKey,
                message,
                format,
                evidence
            ),
            cancellationToken
        );
        return new(outcome.Accepted, outcome.Verdict);
    }
}
