using Tasselli.Authentication.Access;

namespace Tasselli.Integrations.Tests;

// RFC 0002, Session behavior when the address changes: a refresh treats the
// host's decision and the tenant's differently, so the evaluator can fold
// them apart. The combined fold stays what EvaluateAsync answers.
public sealed class AccessPolicySplitTests
{
    private const string Address = "203.0.113.50";

    [Fact]
    public async Task TheSplitKeepsTheHostAndTheTenantApart()
    {
        AccessPolicySnapshot host = AccessPolicyTestSupport.Snapshot(
            rules:
            [
                AccessPolicyTestSupport.Rule(
                    "host-mfa",
                    AccessOutcome.RequireMultiFactor,
                    AccessPoint.Refresh
                ),
            ]
        );
        AccessPolicyEvaluator evaluator = Evaluator(
            host,
            Tenant(host, AccessOutcome.Deny)
        );
        AccessRequest request = Request();

        (AccessDecision hostDecision, AccessDecision? tenantDecision) =
            await evaluator.EvaluateSplitAsync(request, default);
        AccessDecision combined = await evaluator.EvaluateAsync(
            request,
            default
        );

        Assert.Equal(AccessOutcome.RequireMultiFactor, hostDecision.Outcome);
        Assert.Equal("host-mfa", hostDecision.RuleId);
        Assert.Equal(AccessOutcome.Deny, tenantDecision!.Outcome);
        Assert.Equal("tenant-deny", tenantDecision.RuleId);
        Assert.Equal(AccessOutcome.Deny, combined.Outcome);
    }

    [Fact]
    public async Task ATenantWithoutAMatchingRuleHasNoDecision()
    {
        AccessPolicySnapshot host = AccessPolicyTestSupport.Snapshot();
        AccessPolicyEvaluator evaluator = Evaluator(host, Tenant(host, null));

        (AccessDecision hostDecision, AccessDecision? tenantDecision) =
            await evaluator.EvaluateSplitAsync(Request(), default);

        Assert.Equal(AccessOutcome.Allow, hostDecision.Outcome);
        Assert.Null(tenantDecision);
    }

    [Fact]
    public async Task AnUnreadableTenantIsUnavailableAndTheHostIsNot()
    {
        AccessPolicySnapshot host = AccessPolicyTestSupport.Snapshot();
        AccessPolicyEvaluator evaluator = Evaluator(host, null);

        (AccessDecision hostDecision, AccessDecision? tenantDecision) =
            await evaluator.EvaluateSplitAsync(Request(), default);

        Assert.False(hostDecision.Unavailable);
        Assert.True(tenantDecision!.Unavailable);
    }

    [Fact]
    public async Task ARequestWithoutATenantHasNoTenantDecision()
    {
        AccessPolicySnapshot host = AccessPolicyTestSupport.Snapshot();
        AccessPolicyEvaluator evaluator = Evaluator(
            host,
            Tenant(host, AccessOutcome.Deny)
        );

        (_, AccessDecision? tenantDecision) =
            await evaluator.EvaluateSplitAsync(
                AccessPolicyTestSupport.Request(AccessPoint.Refresh, Address),
                default
            );

        Assert.Null(tenantDecision);
    }

    private static AccessRequest Request() =>
        AccessPolicyTestSupport.Request(AccessPoint.Refresh, Address) with
        {
            TenantId = "team-a",
        };

    private static AccessPolicyEvaluator Evaluator(
        AccessPolicySnapshot host,
        AccessTenantSnapshot? tenant
    ) =>
        new(
            host,
            new AccessPolicyTestSupport.FakeTenants(
                new() { ["team-a"] = tenant }
            )
        );

    private static AccessTenantSnapshot Tenant(
        AccessPolicySnapshot host,
        AccessOutcome? outcome
    ) =>
        AccessTenantSnapshot.Create(
            "team-a",
            new AccessTenantPolicy(
                [],
                outcome is { } value
                    ?
                    [
                        AccessPolicyTestSupport.Rule(
                            "tenant-deny",
                            value,
                            AccessPoint.Refresh
                        ),
                    ]
                    : [],
                null
            ),
            host
        );
}
