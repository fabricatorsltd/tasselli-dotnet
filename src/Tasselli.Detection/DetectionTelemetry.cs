using System.Diagnostics.Metrics;

namespace Fabricators.Detection;

// Every instrument of the "Fabricators.Detection" meter. Tags never carry a
// source, a login, a subject or a decoy rule name: decoy rules report the
// rule tag "deception", so a metrics backend is not a decoy oracle.
internal static class DetectionTelemetry
{
    public const string DeceptionRule = "deception";

    public static readonly Meter Meter = new("Fabricators.Detection");

    public static readonly Counter<long> Signals = Meter.CreateCounter<long>(
        "fabricators.detection.signals",
        description: "Signals taken from the queue to be written, by severity and rule class."
    );

    public static readonly Counter<long> SignalsDropped =
        Meter.CreateCounter<long>(
            "fabricators.detection.signals_dropped",
            description: "Signals refused because their queue was full or they were invalid."
        );

    public static readonly Counter<long> AlertsSuppressed =
        Meter.CreateCounter<long>(
            "fabricators.detection.alerts_suppressed",
            description: "Alerts suppressed by a cap."
        );

    public static readonly Counter<long> Deliveries = Meter.CreateCounter<long>(
        "fabricators.detection.deliveries",
        description: "Alert delivery attempts, by sink and outcome."
    );

    public static readonly Histogram<double> DeliveryLag =
        Meter.CreateHistogram<double>(
            "fabricators.detection.delivery_lag",
            "s",
            "Time from an alert's creation to its delivery."
        );

    public static readonly Counter<long> HoneypotHits =
        Meter.CreateCounter<long>(
            "fabricators.detection.honeypot_hits",
            description: "Requests to honeypot paths."
        );

    public static readonly Counter<long> RegistryReloads =
        Meter.CreateCounter<long>(
            "fabricators.detection.registry_reloads",
            description: "Decoy registry shard reloads, by outcome."
        );

    public static readonly Counter<long> SweepRecovered =
        Meter.CreateCounter<long>(
            "fabricators.detection.sweep_recovered",
            description: "Decoy login attempts recovered from authentication_audit after a lost signal."
        );

    public static readonly Counter<long> RetireRevocationUnsupported =
        Meter.CreateCounter<long>(
            "fabricators.detection.retire_revocation_unsupported",
            description: "Decoy retirements whose intent store cannot revoke by subject; retirement continued."
        );
}
