using System.Diagnostics.Metrics;
using Microsoft.Extensions.Logging;

namespace Tasselli.Infrastructure.Usage;

// No tag, log line or metric carries an item id, a subject, a scope or a
// tenant: only part names, outcomes and exception types. Usage has no spans.
internal static partial class UsageTelemetry
{
    public const string MeterName = "Tasselli.Usage";

    public static readonly Meter Meter = new(MeterName);

    public static readonly Counter<long> Events = Meter.CreateCounter<long>(
        "tasselli.usage.events",
        description: "Recorded uses by result: counted, coalesced or ignored."
    );

    public static readonly Counter<long> Reads = Meter.CreateCounter<long>(
        "tasselli.usage.reads",
        description: "Reads by kind of list and outcome: success, resolver_failed, opted_out or impersonated."
    );

    public static readonly Counter<long> Evictions = Meter.CreateCounter<long>(
        "tasselli.usage.evictions",
        description: "Rows evicted at the per-scope cap."
    );

    public static readonly Counter<long> Expiries = Meter.CreateCounter<long>(
        "tasselli.usage.expiries",
        description: "Rows the sweep deleted, expired or of an opted-out subject."
    );

    public static readonly Counter<long> Refusals = Meter.CreateCounter<long>(
        "tasselli.usage.refusals",
        description: "Refused requests by reason: invalid, forbidden, impersonated or unavailable."
    );

    public static readonly Counter<long> SweepFailures =
        Meter.CreateCounter<long>(
            "tasselli.usage.sweep_failures",
            description: "Sweeps that failed and run again at the next interval."
        );

    public static void Event(string result, int count = 1) =>
        Events.Add(
            count,
            new KeyValuePair<string, object?>("tasselli.usage.result", result)
        );

    public static void Read(string read, string outcome) =>
        Reads.Add(
            1,
            new KeyValuePair<string, object?>("tasselli.usage.read", read),
            new KeyValuePair<string, object?>("tasselli.usage.outcome", outcome)
        );

    public static void Refused(string reason) =>
        Refusals.Add(
            1,
            new KeyValuePair<string, object?>("tasselli.usage.reason", reason)
        );

    [LoggerMessage(
        EventId = 1,
        Level = LogLevel.Warning,
        Message = "The usage {Part} failed with {ErrorType}."
    )]
    public static partial void PartFailed(
        ILogger logger,
        string part,
        string errorType
    );

    [LoggerMessage(
        EventId = 2,
        Level = LogLevel.Warning,
        Message = "The usage {Part} timed out."
    )]
    public static partial void PartTimedOut(ILogger logger, string part);
}
