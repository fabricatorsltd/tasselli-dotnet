using System.Diagnostics.Metrics;
using Microsoft.Extensions.Logging;

namespace Tasselli.Infrastructure.Presence;

// No tag, log line or notice carries a resource, subject, session or client
// id: only part names, outcomes and exception types.
internal static partial class PresenceTelemetry
{
    public const string MeterName = "Tasselli.Presence";

    public static readonly Meter Meter = new(MeterName);

    public static readonly Counter<long> Beats = Meter.CreateCounter<long>(
        "tasselli.presence.beats",
        description: "Beats by result: refreshed, changed, joined or coalesced."
    );

    public static readonly Counter<long> Joins = Meter.CreateCounter<long>(
        "tasselli.presence.joins",
        description: "Entries inserted."
    );

    public static readonly Counter<long> Leaves = Meter.CreateCounter<long>(
        "tasselli.presence.leaves",
        description: "Entries removed by a leave."
    );

    public static readonly Counter<long> Expiries = Meter.CreateCounter<long>(
        "tasselli.presence.expiries",
        description: "Resource and group pairs whose expired entries the sweep deleted."
    );

    public static readonly Counter<long> SessionRemovals =
        Meter.CreateCounter<long>(
            "tasselli.presence.session_removals",
            description: "Resource and group pairs whose entries a session end deleted."
        );

    public static readonly Counter<long> Refusals = Meter.CreateCounter<long>(
        "tasselli.presence.refusals",
        description: "Refused requests by reason: forbidden, limit, invalid or unavailable."
    );

    public static readonly Counter<long> NoticeFailures =
        Meter.CreateCounter<long>(
            "tasselli.presence.notice_failures",
            description: "Change notices that failed or timed out."
        );

    public static readonly Counter<long> SweepFailures =
        Meter.CreateCounter<long>(
            "tasselli.presence.sweep_failures",
            description: "Sweeps that failed and run again at the next interval."
        );

    public static void Beat(string result) =>
        Beats.Add(1, new KeyValuePair<string, object?>("result", result));

    public static void Refused(string reason) =>
        Refusals.Add(1, new KeyValuePair<string, object?>("reason", reason));

    [LoggerMessage(
        EventId = 1,
        Level = LogLevel.Warning,
        Message = "The presence {Part} failed with {ErrorType}."
    )]
    public static partial void PartFailed(
        ILogger logger,
        string part,
        string errorType
    );

    [LoggerMessage(
        EventId = 2,
        Level = LogLevel.Warning,
        Message = "The presence {Part} timed out."
    )]
    public static partial void PartTimedOut(ILogger logger, string part);

    [LoggerMessage(
        EventId = 3,
        Level = LogLevel.Warning,
        Message = "The presence authorizer answered an invalid access."
    )]
    public static partial void InvalidAccess(ILogger logger);
}
