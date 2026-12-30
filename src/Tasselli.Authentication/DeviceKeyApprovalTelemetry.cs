using System.Diagnostics.Metrics;

namespace Tasselli.Authentication;

// Counters of the approvals on the Authentication meter. Tags are fixed names;
// never an approval id, a number, a key id, a subject or a location.
internal static class DeviceKeyApprovalTelemetry
{
    internal const string Approved = "approved";
    internal const string Redeemed = "redeemed";
    internal const string Refused = "refused";
    internal const string Reported = "reported";
    internal const string Mismatch = "mismatch";
    internal const string Expired = "expired";

    internal const string Resolved = "resolved";
    internal const string None = "none";
    internal const string Failed = "failed";

    internal const string Sent = "sent";
    internal const string Forgotten = "forgotten";
    internal const string Asleep = "asleep";
    internal const string Limited = "limited";
    internal const string Withdrawn = "withdrawn";
    internal const string Dropped = "dropped";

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

    private static readonly Counter<long> Locations =
        Telemetry.CreateCounter<long>(
            "tasselli.device_key_approval.location",
            description: "Location lookups of device key approvals on a host with an IApproximateLocationResolver, by outcome: resolved, none (no public address of the browser, or no location for it) or failed (an exception, a timeout or an invalid value)."
        );

    private static readonly Counter<long> Wakes = Telemetry.CreateCounter<long>(
        "tasselli.device_key_approval.wakes",
        description: "Wake-ups of phones for device key approvals on a host with AddTasselliApprovalPush, one per phone, by outcome: sent, forgotten (the handle was no longer valid), asleep (the phone cannot be reached), limited, failed (twice), expired (too little time left), withdrawn (the handle was taken away or the person paused the wake-ups while it waited) or dropped (the queue was full)."
    );

    internal static void Woken(string outcome) =>
        Wakes.Add(1, new KeyValuePair<string, object?>("outcome", outcome));

    internal static void Located(string outcome) =>
        Locations.Add(1, new KeyValuePair<string, object?>("outcome", outcome));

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
