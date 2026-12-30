using System.Collections.Immutable;
using Tasselli.Application.Security.Passwords;

namespace Tasselli.Authentication;

/// <summary>How enrollment treats attestation evidence.</summary>
public enum DeviceKeyAttestationMode
{
    /// <summary>No attestation: an attestation member is refused, so a client never believes it was checked.</summary>
    None = 0,

    /// <summary>Evidence is verified when present; a key without evidence enrolls without a verdict.</summary>
    Optional = 1,

    /// <summary>Evidence is required and verified.</summary>
    Required = 2,
}

/// <summary>The device key factor of native clients, registered with AddTasselliDeviceKeys.</summary>
public sealed class DeviceKeyOptions
{
    internal const string EnrollmentKey = "device-key.enroll.subject";

    /// <summary>The native client ids whose sessions may enroll and use a device key, 1 to 20; each must be listed in the session HTTP native clients.</summary>
    public ImmutableArray<string> Clients { get; set; } = [];

    /// <summary>Device keys per subject, 1 to 20.</summary>
    public int MaximumPerSubject { get; set; } = 5;

    /// <summary>A password login on the owning client may name its key and take it as a second factor. Off by default.</summary>
    public bool AllowLoginSecondFactor { get; set; }

    public DeviceKeyAttestationMode Attestation { get; set; }

    /// <summary>The largest attestation evidence in bytes, 1 KB to 64 KB.</summary>
    public int MaximumAttestationBytes { get; set; } = 16 * 1024;

    /// <summary>Enrollments per subject (key device-key.enroll.subject); each admitted begin counts.</summary>
    public AttemptLimit EnrollmentLimit { get; set; } =
        new(TimeSpan.FromHours(1), 10);

    public bool IsValid() =>
        !Clients.IsDefault
        && Clients.Length is >= 1 and <= 20
        && Clients.All(DeviceKeyMessage.ValidClient)
        && Clients.Distinct(StringComparer.Ordinal).Count() == Clients.Length
        && MaximumPerSubject is >= 1 and <= 20
        && Enum.IsDefined(Attestation)
        && MaximumAttestationBytes is >= 1024 and <= 64 * 1024
        && PasswordCredentialOptions.ValidLimit(EnrollmentLimit);
}

// Registered by AddTasselliDeviceKeys; StrongAuthenticationMethods.DeviceKey
// without it fails start.
internal sealed class DeviceKeyRegistered;
