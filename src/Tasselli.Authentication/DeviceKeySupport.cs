using System.Collections.Immutable;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.ActionConfirmation;

namespace Tasselli.Authentication;

/// <summary>The attestation evidence a client sent with an enrollment completion: the format name it chose and the decoded data.</summary>
public sealed record DeviceKeyAttestationEvidence(
    string Format,
    ReadOnlyMemory<byte> Data
)
{
    public override string ToString() => "[device key attestation evidence]";
}

/// <summary>A device key challenge: the message to sign (base64url of the ASCII bytes) and when the challenge expires.</summary>
public sealed record DeviceKeyChallenge(
    string ChallengeId,
    string Message,
    DateTimeOffset ExpiresAt
)
{
    public override string ToString() => "[device key challenge]";
}

/// <summary>An enrolled device key: its id and the recovery codes issued in the same commit, empty when none were.</summary>
public sealed record DeviceKeyEnrolled(
    string KeyId,
    ImmutableArray<string> RecoveryCodes
)
{
    public override string ToString() => "[device key enrollment]";
}

// The host verifier's answer, without the HTTP types of its request; the
// routes package adapts the port to this.
internal sealed record DeviceKeyVerdict(bool Accepted, string Verdict);

// What the attestation port of the host sees, without the native client
// record the routes package holds.
internal interface IDeviceKeyAttestationRunner
{
    ValueTask<DeviceKeyVerdict> VerifyAsync(
        AuthenticationSubject subject,
        string clientId,
        ReadOnlyMemory<byte> publicKey,
        ReadOnlyMemory<byte> message,
        string format,
        ReadOnlyMemory<byte> evidence,
        CancellationToken cancellationToken
    );
}

// What the service reads of the device key registration, per request scope.
internal sealed record DeviceKeySupport(
    DeviceKeyOptions Options,
    IDeviceKeyAttestationRunner? Attestation,
    IActionConfirmationStore? Actions,
    IAuthenticationAttemptLimiter? Limiter,
    AuthenticationPolicyEvaluator? Policies
)
{
    // The budget of the host verifier.
    internal TimeSpan AttestationTimeout { get; init; } =
        TimeSpan.FromSeconds(10);

    // The native clients a device key counts on: those the option lists,
    // none without the registration. A key of a client the option no longer
    // lists counts nowhere, as nothing can sign with it there.
    internal static ImmutableArray<string> ListedClients(
        IServiceProvider services
    ) =>
        services.GetService<DeviceKeyRegistered>() is null
            ? []
            : services
                .GetRequiredService<IOptions<DeviceKeyOptions>>()
                .Value.Clients;

    // A device key of the account on the native client clientId, which
    // listed (ListedClients) holds.
    internal static bool HasKeyOn(
        AuthenticationAccount account,
        string? clientId,
        ImmutableArray<string> listed
    ) =>
        clientId is not null
        && !listed.IsDefault
        && listed.Contains(clientId, StringComparer.Ordinal)
        && account.DeviceKeys.Any(key => key.ClientId == clientId);

    internal static DeviceKeySupport? From(IServiceProvider services) =>
        services.GetService<DeviceKeyRegistered>() is null
            ? null
            : new(
                services.GetRequiredService<IOptions<DeviceKeyOptions>>().Value,
                services.GetService<IDeviceKeyAttestationRunner>(),
                services.GetService<IActionConfirmationStore>(),
                services.GetService<IAuthenticationAttemptLimiter>(),
                services.GetService<AuthenticationPolicyEvaluator>()
            );
}
