using System.Diagnostics.Metrics;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication;

// Counters of the device key factor on the Authentication meter. Tags are
// fixed names; never a key id, a subject or a client.
internal static class DeviceKeyTelemetry
{
    private static readonly Meter Telemetry = new("Tasselli.Authentication");

    private static readonly Counter<long> Enrollments =
        Telemetry.CreateCounter<long>(
            "tasselli.device_key.enrollments",
            description: "Device key enrollment completions by outcome: enrolled, invalid, attestation_rejected or unavailable."
        );

    private static readonly Counter<long> Verifications =
        Telemetry.CreateCounter<long>(
            "tasselli.device_key.verifications",
            description: "Device key signature checks by purpose (step-up, action, login) and outcome: verified, invalid or unavailable."
        );

    internal static void Enrolled(string outcome) =>
        Enrollments.Add(
            1,
            new KeyValuePair<string, object?>("outcome", outcome)
        );

    internal static void Verified(string purpose, string outcome) =>
        Verifications.Add(
            1,
            new KeyValuePair<string, object?>("purpose", purpose),
            new KeyValuePair<string, object?>("outcome", outcome)
        );

    // A refused enrollment completion: an attestation verdict and a verifier
    // outage have their own outcomes, anything else is invalid.
    internal static string EnrollmentOutcome(
        StrongAuthenticationException error
    ) =>
        error.Code switch
        {
            "Authentication.AttestationRejected" => "attestation_rejected",
            "Authentication.AttestationUnavailable" => "unavailable",
            _ => "invalid",
        };

    // A refused signature check: an unavailable method is its own outcome,
    // anything else is invalid.
    internal static string VerificationOutcome(
        StrongAuthenticationException error
    ) =>
        error.Code == "Authentication.MethodUnavailable"
            ? "unavailable"
            : "invalid";
}
