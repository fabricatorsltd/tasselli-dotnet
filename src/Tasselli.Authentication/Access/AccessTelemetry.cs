using System.Diagnostics.Metrics;

namespace Tasselli.Authentication.Access;

// Operators read access decisions through the Tasselli.Authentication meter;
// no subject, address, network or rule text goes into a tag. A point records
// a decision when it asks for one; only the check of each request records one
// for every request.
internal static class AccessTelemetry
{
    // The point tag of the check of each request (EvaluateEveryRequest),
    // which applies the Refresh rules and is no point of its own.
    internal const string RequestPoint = "request";

    private static readonly Meter Telemetry = new("Tasselli.Authentication");

    private static readonly Counter<long> Decisions =
        Telemetry.CreateCounter<long>(
            "tasselli.access.decisions",
            description: "Access decisions, by point, outcome (allow, require_multi_factor, require_fresh_step_up, deny, unavailable) and reason."
        );

    private static readonly Counter<long> UnknownAddresses =
        Telemetry.CreateCounter<long>(
            "tasselli.access.unknown_address",
            description: "Requests the gate left without an access address, by whether the socket peer is a BFF peer."
        );

    private static readonly Counter<long> ZoneStoreErrors =
        Telemetry.CreateCounter<long>(
            "tasselli.access.zone_store.errors",
            description: "Failed reads of the zone store or the zone source."
        );

    private static readonly Counter<long> BlockHits =
        Telemetry.CreateCounter<long>(
            "tasselli.access.block.hits",
            description: "Decisions refused by a block, by block id ('standing' for every standing block)."
        );

    private static readonly Counter<long> CountryDenials =
        Telemetry.CreateCounter<long>(
            "tasselli.access.country.denials",
            description: "Decisions refused by a country condition, by country code, 'unknown' or 'unresolved'."
        );

    private static readonly Counter<long> CountryUnknown =
        Telemetry.CreateCounter<long>(
            "tasselli.access.country.unknown",
            description: "Country decisions without a known country, by result (unknown or unresolved), so a failing resolver is visible."
        );

    private static readonly Counter<long> AuditErrors =
        Telemetry.CreateCounter<long>(
            "tasselli.access.audit.errors",
            description: "Failed access audit operations, by operation (refused_hours, sources, standing_snapshot, references, purge, prune and permanent of the access hosted work; access_evaluated of the refresh and elevate points)."
        );

    private static readonly Counter<long> RefusalsDropped =
        Telemetry.CreateCounter<long>(
            "tasselli.access.refusals.dropped",
            description: "Hourly refusal counts that were not kept, by reason (keys, pending, attempts)."
        );

    private static readonly Counter<long> RefusalObserverErrors =
        Telemetry.CreateCounter<long>(
            "tasselli.access.refusal_observer.errors",
            description: "Refused requests that an observer was not told about or did not take, by reason (failed, timeout, keys, busy)."
        );

    private static readonly Counter<long> Relaxations =
        Telemetry.CreateCounter<long>(
            "tasselli.access.relaxations",
            description: "Relaxations of the access policy, by relaxation (remembered_factor, zone_step_up) and result (issued, used, rejected, revoked)."
        );

    internal static void Relaxation(
        AccessRelaxation relaxation,
        RelaxationResult result
    ) =>
        Relaxations.Add(
            1,
            new KeyValuePair<string, object?>(
                "relaxation",
                relaxation switch
                {
                    AccessRelaxation.RememberedFactor => "remembered_factor",
                    AccessRelaxation.ZoneStepUp => "zone_step_up",
                    _ => "unknown",
                }
            ),
            new KeyValuePair<string, object?>(
                "result",
                result switch
                {
                    RelaxationResult.Issued => "issued",
                    RelaxationResult.Used => "used",
                    RelaxationResult.Rejected => "rejected",
                    RelaxationResult.Revoked => "revoked",
                    _ => "unknown",
                }
            )
        );

    internal static void Decision(AccessPoint point, AccessDecision decision) =>
        Decision(PointName(point), decision);

    internal static void Decision(string point, AccessDecision decision)
    {
        ArgumentNullException.ThrowIfNull(decision);
        Decisions.Add(
            1,
            new KeyValuePair<string, object?>("point", point),
            new KeyValuePair<string, object?>(
                "outcome",
                decision.Unavailable ? "unavailable" : OutcomeName(decision)
            ),
            new KeyValuePair<string, object?>(
                "reason",
                ReasonName(decision.Reason)
            )
        );
        if (decision.Reason == AccessReason.Block && !decision.Unavailable)
        {
            string id =
                decision.ZoneId is { } reference
                && reference.StartsWith("b:", StringComparison.Ordinal)
                    ? reference[2..]
                    : "unknown";
            BlockHits.Add(1, new KeyValuePair<string, object?>("block", id));
        }
        if (decision.Reason == AccessReason.Country)
        {
            string label = decision.Country ?? "unknown";
            if (label is "unknown" or "unresolved")
            {
                CountryUnknown.Add(
                    1,
                    new KeyValuePair<string, object?>("result", label)
                );
            }
            if (!decision.Unavailable)
            {
                CountryDenials.Add(
                    1,
                    new KeyValuePair<string, object?>("country", label)
                );
            }
        }
    }

    internal static void UnknownAddress(bool bffPeer) =>
        UnknownAddresses.Add(
            1,
            new KeyValuePair<string, object?>("bff_peer", bffPeer)
        );

    internal static void ZoneStoreError() => ZoneStoreErrors.Add(1);

    internal static void AuditError(string operation) =>
        AuditErrors.Add(
            1,
            new KeyValuePair<string, object?>("operation", operation)
        );

    internal static void RefusalDropped(string reason, long count) =>
        RefusalsDropped.Add(
            count,
            new KeyValuePair<string, object?>("reason", reason)
        );

    internal static void RefusalObserverError(string reason) =>
        RefusalObserverErrors.Add(
            1,
            new KeyValuePair<string, object?>("reason", reason)
        );

    internal static string OutcomeName(AccessDecision decision) =>
        decision.Outcome switch
        {
            AccessOutcome.Allow => "allow",
            AccessOutcome.RequireMultiFactor => "require_multi_factor",
            AccessOutcome.RequireFreshStepUp => "require_fresh_step_up",
            _ => "deny",
        };

    internal static string ReasonName(AccessReason reason) =>
        reason switch
        {
            AccessReason.OutsideZone => "outside_zone",
            AccessReason.UnknownAddress => "unknown_address",
            AccessReason.Rule => "rule",
            AccessReason.Block => "block",
            AccessReason.Country => "country",
            _ => "none",
        };

    internal static string PointName(AccessPoint point) =>
        point switch
        {
            AccessPoint.Login => "login",
            AccessPoint.Refresh => "refresh",
            AccessPoint.TenantEntry => "tenant_entry",
            AccessPoint.StepUp => "step_up",
            AccessPoint.Anonymous => "anonymous",
            _ => "other",
        };
}

// The relaxations of RFC 0002: what a counter of tasselli.access.relaxations
// counts.
internal enum AccessRelaxation
{
    RememberedFactor,
    ZoneStepUp,
}

internal enum RelaxationResult
{
    Issued,
    Used,
    Rejected,
    Revoked,
}
