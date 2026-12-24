using Tasselli.Authentication.Access;

namespace Tasselli.Integrations.Tests;

// The instruments of the access decisions and the tags each decision writes.
public sealed class AccessTelemetryTests
{
    private const string Decisions = "tasselli.access.decisions";

    [Fact]
    public void TheInstrumentsCarryTheirNamesAndDescriptions()
    {
        using var metrics = new AccessMetrics();
        AccessTelemetry.ZoneStoreError();

        Assert.Equal(
            "Access decisions, by point, outcome (allow, require_multi_factor, require_fresh_step_up, deny, unavailable) and reason.",
            metrics.Description(Decisions)
        );
        Assert.Equal(
            "Requests the gate left without an access address, by whether the socket peer is a BFF peer.",
            metrics.Description("tasselli.access.unknown_address")
        );
        Assert.Equal(
            "Failed reads of the zone store or the zone source.",
            metrics.Description("tasselli.access.zone_store.errors")
        );
        Assert.Equal(
            "Decisions refused by a block, by block id ('standing' for every standing block).",
            metrics.Description("tasselli.access.block.hits")
        );
        Assert.Equal(
            "Decisions refused by a country condition, by country code, 'unknown' or 'unresolved'.",
            metrics.Description("tasselli.access.country.denials")
        );
        Assert.Equal(
            "Country decisions without a known country, by result (unknown or unresolved), so a failing resolver is visible.",
            metrics.Description("tasselli.access.country.unknown")
        );
        Assert.Equal(
            "Failed access audit operations, by operation (refused_hours, sources, standing_snapshot, references, purge, prune and permanent of the access hosted work; access_evaluated of the refresh and elevate points).",
            metrics.Description("tasselli.access.audit.errors")
        );
        Assert.Equal(
            "Hourly refusal counts that were not kept, by reason (keys, pending, attempts).",
            metrics.Description("tasselli.access.refusals.dropped")
        );
        Assert.Equal(
            "Refused requests that an observer was not told about or did not take, by reason (failed, timeout, keys, busy).",
            metrics.Description("tasselli.access.refusal_observer.errors")
        );
    }

    [Fact]
    public void ADecisionIsCountedByPointOutcomeAndReasonOnly()
    {
        using var metrics = new AccessMetrics();

        AccessTelemetry.Decision(AccessPoint.Login, AccessDecision.Allowed);
        AccessTelemetry.Decision(
            AccessPoint.Refresh,
            Decision(AccessOutcome.RequireMultiFactor, AccessReason.Rule)
        );
        AccessTelemetry.Decision(
            AccessPoint.TenantEntry,
            Decision(AccessOutcome.RequireFreshStepUp, AccessReason.OutsideZone)
        );
        AccessTelemetry.Decision(
            AccessPoint.StepUp,
            Decision(AccessOutcome.Deny, AccessReason.UnknownAddress)
        );
        AccessTelemetry.Decision(
            AccessPoint.Login | AccessPoint.Refresh,
            Decision(AccessOutcome.Deny, AccessReason.None)
        );

        Assert.Equal(
            [
                (Decisions, "point=login,outcome=allow,reason=none"),
                (
                    Decisions,
                    "point=refresh,outcome=require_multi_factor,reason=rule"
                ),
                (
                    Decisions,
                    "point=tenant_entry,outcome=require_fresh_step_up,reason=outside_zone"
                ),
                (
                    Decisions,
                    "point=step_up,outcome=deny,reason=unknown_address"
                ),
                (Decisions, "point=other,outcome=deny,reason=none"),
            ],
            metrics.Seen
        );
    }

    [Fact]
    public void ABlockDecisionCountsItsBlockIdUnlessItIsUnavailable()
    {
        using var metrics = new AccessMetrics();

        AccessTelemetry.Decision(
            AccessPoint.Anonymous,
            Decision(AccessOutcome.Deny, AccessReason.Block, "b:scanner")
        );
        // A reference that is not a block reference, or none, is unknown.
        AccessTelemetry.Decision(
            AccessPoint.Anonymous,
            Decision(AccessOutcome.Deny, AccessReason.Block, "zz-scanner")
        );
        AccessTelemetry.Decision(
            AccessPoint.Anonymous,
            Decision(AccessOutcome.Deny, AccessReason.Block)
        );
        AccessTelemetry.Decision(
            AccessPoint.Refresh,
            Decision(AccessOutcome.Deny, AccessReason.Block, "b:scanner") with
            {
                Unavailable = true,
            }
        );

        Assert.Equal(
            [
                (Decisions, "point=anonymous,outcome=deny,reason=block"),
                ("tasselli.access.block.hits", "block=scanner"),
                (Decisions, "point=anonymous,outcome=deny,reason=block"),
                ("tasselli.access.block.hits", "block=unknown"),
                (Decisions, "point=anonymous,outcome=deny,reason=block"),
                ("tasselli.access.block.hits", "block=unknown"),
                (Decisions, "point=refresh,outcome=unavailable,reason=block"),
            ],
            metrics.Seen
        );
    }

    [Fact]
    public void ACountryDecisionCountsTheCountryAndTheUnknownResults()
    {
        using var metrics = new AccessMetrics();

        AccessTelemetry.Decision(AccessPoint.Login, Country("RU"));
        AccessTelemetry.Decision(AccessPoint.Login, Country(null));
        AccessTelemetry.Decision(AccessPoint.Login, Country("unknown"));
        AccessTelemetry.Decision(
            AccessPoint.Login,
            Country("unresolved") with
            {
                Unavailable = true,
            }
        );

        Assert.Equal(
            [
                (Decisions, "point=login,outcome=deny,reason=country"),
                ("tasselli.access.country.denials", "country=RU"),
                (Decisions, "point=login,outcome=deny,reason=country"),
                ("tasselli.access.country.unknown", "result=unknown"),
                ("tasselli.access.country.denials", "country=unknown"),
                (Decisions, "point=login,outcome=deny,reason=country"),
                ("tasselli.access.country.unknown", "result=unknown"),
                ("tasselli.access.country.denials", "country=unknown"),
                (Decisions, "point=login,outcome=unavailable,reason=country"),
                ("tasselli.access.country.unknown", "result=unresolved"),
            ],
            metrics.Seen
        );
    }

    private static AccessDecision Decision(
        AccessOutcome outcome,
        AccessReason reason,
        string? zoneId = null
    ) => new(outcome, null, zoneId, reason, null);

    private static AccessDecision Country(string? country) =>
        Decision(AccessOutcome.Deny, AccessReason.Country) with
        {
            Country = country,
        };
}
