using System.Diagnostics.Metrics;

namespace Tasselli.Authentication;

// Counters of the approvals on the Authentication meter. Tags are fixed names;
// never an approval id, a number, a key id or a subject.
internal static class DeviceKeyApprovalTelemetry
{
    internal const string Approved = "approved";
    internal const string Redeemed = "redeemed";
    internal const string Refused = "refused";
    internal const string Reported = "reported";
    internal const string Mismatch = "mismatch";
    internal const string Expired = "expired";

    private static readonly Meter Telemetry = new("Tasselli.Authentication");

    private static readonly Counter<long> Requests =
        Telemetry.CreateCounter<long>(
            "tasselli.device_key_approval.requests",
            description: "Device key approvals a browser began, by purpose: sign-in, step-up, action or account-change."
        );

    private static readonly Counter<long> Outcomes =
        Telemetry.CreateCounter<long>(
            "tasselli.device_key_approval.outcomes",
            description: "Device key approvals by purpose and outcome: approved, redeemed, refused, reported, mismatch or expired. An approval that is approved is counted again when it is redeemed or expires; one replaced by a newer code, or never polled after it expired, has no outcome."
        );

    internal static void Requested(DeviceKeyApprovalPurpose purpose) =>
        Requests.Add(1, Purpose(purpose));

    internal static void Ended(
        DeviceKeyApprovalPurpose purpose,
        string outcome
    ) =>
        Outcomes.Add(
            1,
            Purpose(purpose),
            new KeyValuePair<string, object?>("outcome", outcome)
        );

    private static KeyValuePair<string, object?> Purpose(
        DeviceKeyApprovalPurpose purpose
    ) => new("purpose", DeviceKeyApprovalMessage.Name(purpose));
}
