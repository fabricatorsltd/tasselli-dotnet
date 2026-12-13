using System.Collections.Immutable;
using System.Net;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
using static Tasselli.Integrations.Tests.AccessPolicyTestSupport;

namespace Tasselli.Integrations.Tests;

public sealed class AccessPolicyFoldTests
{
    private const string Office = "203.0.113.10";
    private const string Elsewhere = "198.51.100.10";

    private static readonly NetworkZone[] OfficeZone =
    [
        Zone("office", "203.0.113.0/24"),
    ];

    [Fact]
    public async Task NoMatchingRuleIsAllow()
    {
        AccessDecision decision = await Evaluate(
            Snapshot(
                OfficeZone,
                [
                    Rule(
                        "r",
                        AccessOutcome.Deny,
                        AccessPoint.Login,
                        ZoneCondition.OutsideAll
                    ),
                ]
            ),
            Request(AccessPoint.Login, Office)
        );

        Assert.Equal(AccessOutcome.Allow, decision.Outcome);
        Assert.Null(decision.RuleId);
        Assert.Equal(AccessReason.None, decision.Reason);
        Assert.False(decision.Unavailable);
    }

    [Fact]
    public async Task DenyBeatsEveryOtherOutcome()
    {
        AccessDecision decision = await Evaluate(
            Snapshot(
                OfficeZone,
                [
                    Rule(
                        "a-mfa",
                        AccessOutcome.RequireMultiFactor,
                        zone: ZoneCondition.OutsideAll
                    ),
                    Rule(
                        "b-step",
                        AccessOutcome.RequireFreshStepUp,
                        AccessPoint.Login,
                        ZoneCondition.OutsideAll,
                        age: TimeSpan.FromMinutes(1)
                    ),
                    Rule(
                        "c-deny",
                        AccessOutcome.Deny,
                        zone: ZoneCondition.OutsideAll
                    ),
                    Rule("d-allow", AccessOutcome.Allow),
                ]
            ),
            Request(AccessPoint.Login, Elsewhere)
        );

        Assert.Equal(AccessOutcome.Deny, decision.Outcome);
        Assert.Equal("c-deny", decision.RuleId);
        Assert.Equal(AccessReason.OutsideZone, decision.Reason);
        Assert.Null(decision.StepUpMaximumAge);
    }

    [Fact]
    public async Task TheShortestStepUpAgeWinsAndOnlyAFreshDecisionCarriesAnAge()
    {
        AccessPolicySnapshot snapshot = Snapshot(
            OfficeZone,
            [
                Rule(
                    "long",
                    AccessOutcome.RequireFreshStepUp,
                    AccessPoint.StepUp,
                    age: TimeSpan.FromMinutes(5)
                ),
                Rule(
                    "short",
                    AccessOutcome.RequireFreshStepUp,
                    AccessPoint.StepUp,
                    age: TimeSpan.FromMinutes(1)
                ),
                Rule(
                    "mfa",
                    AccessOutcome.RequireMultiFactor,
                    AccessPoint.StepUp
                ),
            ]
        );

        AccessDecision fresh = await Evaluate(
            snapshot,
            Request(AccessPoint.StepUp, Office)
        );

        Assert.Equal(AccessOutcome.RequireFreshStepUp, fresh.Outcome);
        Assert.Equal(TimeSpan.FromMinutes(1), fresh.StepUpMaximumAge);
        Assert.Equal("short", fresh.RuleId);

        AccessDecision mfa = await Evaluate(
            Snapshot(
                OfficeZone,
                [
                    Rule(
                        "mfa",
                        AccessOutcome.RequireMultiFactor,
                        AccessPoint.StepUp
                    ),
                ]
            ),
            Request(AccessPoint.StepUp, Office)
        );
        Assert.Null(mfa.StepUpMaximumAge);
    }

    [Fact]
    public async Task TheRuleIdIsTheLowestOrdinalAmongTheWinners()
    {
        AccessDecision decision = await Evaluate(
            Snapshot(
                null,
                [
                    Rule("b", AccessOutcome.Deny),
                    Rule("a2", AccessOutcome.Deny),
                    Rule("a10", AccessOutcome.Deny),
                    Rule("0", AccessOutcome.RequireMultiFactor),
                ]
            ),
            Request(AccessPoint.Login, Office)
        );

        // Ordinal, not numeric: "a10" < "a2" < "b".
        Assert.Equal("a10", decision.RuleId);
    }

    [Fact]
    public async Task TheDecisionDoesNotDependOnRuleOrder()
    {
        AccessRule[] rules =
        [
            Rule(
                "r1",
                AccessOutcome.RequireFreshStepUp,
                AccessPoint.Login,
                ZoneCondition.OutsideAll,
                age: TimeSpan.FromMinutes(3)
            ),
            Rule(
                "r2",
                AccessOutcome.RequireFreshStepUp,
                AccessPoint.Login,
                ZoneCondition.OutsideAll,
                age: TimeSpan.FromMinutes(2)
            ),
            Rule(
                "r3",
                AccessOutcome.RequireFreshStepUp,
                AccessPoint.Login,
                ZoneCondition.OutsideAll,
                age: TimeSpan.FromMinutes(2)
            ),
            Rule("r4", AccessOutcome.RequireMultiFactor, AccessPoint.Login),
            Rule("r5", AccessOutcome.Deny, AccessPoint.Refresh),
        ];
        AccessDecision? expected = null;

        foreach (AccessRule[] order in Permutations(rules))
        {
            AccessDecision decision = await Evaluate(
                Snapshot(OfficeZone, order),
                Request(AccessPoint.Login, Elsewhere)
            );
            expected ??= decision;
            Assert.Equal(expected, decision);
        }
        Assert.Equal("r2", expected!.RuleId);
        Assert.Equal(TimeSpan.FromMinutes(2), expected.StepUpMaximumAge);
    }

    [Fact]
    public async Task HostAndTenantRulesFoldTogetherAndATenantCannotOverrideAHostDeny()
    {
        AccessPolicySnapshot host = Snapshot(
            OfficeZone,
            [
                Rule(
                    "host-deny",
                    AccessOutcome.Deny,
                    AccessPoint.TenantEntry,
                    ZoneCondition.OutsideAll
                ),
                Rule(
                    "host-fresh",
                    AccessOutcome.RequireFreshStepUp,
                    AccessPoint.StepUp,
                    age: TimeSpan.FromMinutes(5)
                ),
            ]
        );
        var tenant = AccessTenantSnapshot.Create(
            "t1",
            new AccessTenantPolicy(
                [],
                [
                    Rule(
                        "tenant-allow",
                        AccessOutcome.Allow,
                        AccessPoint.TenantEntry
                    ),
                    Rule(
                        "tenant-fresh",
                        AccessOutcome.RequireFreshStepUp,
                        AccessPoint.StepUp,
                        age: TimeSpan.FromMinutes(1)
                    ),
                ],
                null
            ),
            host
        );
        AccessPolicyEvaluator evaluator = new(
            host,
            new FakeTenants(new() { ["t1"] = tenant })
        );

        AccessDecision entry = await evaluator.EvaluateAsync(
            Request(AccessPoint.TenantEntry, Elsewhere) with
            {
                TenantId = "t1",
            },
            default
        );
        AccessDecision step = await evaluator.EvaluateAsync(
            Request(AccessPoint.StepUp, Elsewhere) with
            {
                TenantId = "t1",
            },
            default
        );

        Assert.Equal("host-deny", entry.RuleId);
        Assert.Equal(AccessOutcome.Deny, entry.Outcome);
        Assert.Equal("tenant-fresh", step.RuleId);
        Assert.Equal(TimeSpan.FromMinutes(1), step.StepUpMaximumAge);
    }

    [Fact]
    public async Task ATenantDenyZoneRefusesFromInsideAtTenantPointsOnly()
    {
        AccessPolicySnapshot host = Snapshot();
        var tenant = AccessTenantSnapshot.Create(
            "t1",
            new AccessTenantPolicy(
                [TenantZone("bad", "198.51.100.0/24", deny: true)],
                [],
                null
            ),
            host
        );
        var other = AccessTenantSnapshot.Create(
            "t2",
            new AccessTenantPolicy([], [], null),
            host
        );
        AccessPolicyEvaluator evaluator = new(
            host,
            new FakeTenants(new() { ["t1"] = tenant, ["t2"] = other })
        );

        foreach (
            AccessPoint point in new[]
            {
                AccessPoint.TenantEntry,
                AccessPoint.StepUp,
                AccessPoint.Refresh,
            }
        )
        {
            AccessDecision inside = await evaluator.EvaluateAsync(
                Request(point, Elsewhere) with
                {
                    TenantId = "t1",
                },
                default
            );
            AccessDecision outside = await evaluator.EvaluateAsync(
                Request(point, Office) with
                {
                    TenantId = "t1",
                },
                default
            );

            Assert.Equal(AccessOutcome.Deny, inside.Outcome);
            Assert.Equal("t:t1:bad", inside.ZoneId);
            Assert.Equal(AccessOutcome.Allow, outside.Outcome);
        }
        foreach (
            AccessPoint point in new[]
            {
                AccessPoint.Login,
                AccessPoint.Anonymous,
            }
        )
        {
            Assert.Equal(
                AccessOutcome.Allow,
                (
                    await evaluator.EvaluateAsync(
                        Request(point, Elsewhere) with
                        {
                            TenantId = "t1",
                        },
                        default
                    )
                ).Outcome
            );
        }
        // Another tenant's request never reads this tenant's zones.
        Assert.Equal(
            AccessOutcome.Allow,
            (
                await evaluator.EvaluateAsync(
                    Request(AccessPoint.TenantEntry, Elsewhere) with
                    {
                        TenantId = "t2",
                    },
                    default
                )
            ).Outcome
        );
    }

    [Fact]
    public async Task AMissingTenantSnapshotFailsTheTenantClosedAsUnavailable()
    {
        AccessPolicyEvaluator evaluator = new(Snapshot(), new FakeTenants([]));

        AccessDecision decision = await evaluator.EvaluateAsync(
            Request(AccessPoint.TenantEntry, Office) with
            {
                TenantId = "t1",
            },
            default
        );

        Assert.True(decision.Unavailable);
        Assert.Equal(AccessOutcome.Deny, decision.Outcome);
        // Login never reads a tenant.
        Assert.False(
            (
                await evaluator.EvaluateAsync(
                    Request(AccessPoint.Login, Office) with
                    {
                        TenantId = "t1",
                    },
                    default
                )
            ).Unavailable
        );
    }

    [Fact]
    public async Task TenantRulesUseTheirOwnAndReferableHostZones()
    {
        AccessPolicySnapshot host = Snapshot([
            Zone("shared", "203.0.113.0/24", referable: true),
            Zone("private", "198.51.100.0/24"),
        ]);
        var tenant = AccessTenantSnapshot.Create(
            "t1",
            new AccessTenantPolicy(
                [TenantZone("desk", "192.0.2.0/24")],
                [
                    Rule(
                        "outside",
                        AccessOutcome.RequireMultiFactor,
                        AccessPoint.TenantEntry,
                        ZoneCondition.OutsideAll
                    ),
                ],
                null
            ),
            host
        );
        AccessPolicyEvaluator evaluator = new(
            host,
            new FakeTenants(new() { ["t1"] = tenant })
        );

        Assert.Equal(
            AccessOutcome.Allow,
            (
                await evaluator.EvaluateAsync(
                    Request(AccessPoint.TenantEntry, "203.0.113.5") with
                    {
                        TenantId = "t1",
                    },
                    default
                )
            ).Outcome
        );
        Assert.Equal(
            AccessOutcome.Allow,
            (
                await evaluator.EvaluateAsync(
                    Request(AccessPoint.TenantEntry, "192.0.2.5") with
                    {
                        TenantId = "t1",
                    },
                    default
                )
            ).Outcome
        );
        // The unmarked host zone is invisible to the tenant: inside it is outside every tenant zone.
        Assert.Equal(
            AccessOutcome.RequireMultiFactor,
            (
                await evaluator.EvaluateAsync(
                    Request(AccessPoint.TenantEntry, "198.51.100.5") with
                    {
                        TenantId = "t1",
                    },
                    default
                )
            ).Outcome
        );
    }

    [Fact]
    public async Task ARoleRuleNeverMatchesWithoutASubject()
    {
        AccessPolicySnapshot snapshot = Snapshot(
            null,
            [
                Rule(
                    "admins",
                    AccessOutcome.Deny,
                    AccessPoint.Anonymous | AccessPoint.Login,
                    subjectRoles: ["admin"]
                ),
                Rule(
                    "everyone",
                    AccessOutcome.Deny,
                    AccessPoint.Anonymous | AccessPoint.Login
                ),
            ]
        );
        AccessRequest request = Request(
            AccessPoint.Login,
            Office,
            ["admin"],
            subject: false
        );

        AccessDecision withoutSubject = await Evaluate(snapshot, request);
        AccessDecision withSubject = await Evaluate(
            snapshot,
            request with
            {
                Subject = Subject,
            }
        );
        AccessDecision otherRole = await Evaluate(
            snapshot,
            Request(AccessPoint.Login, Office, ["user"])
        );
        AccessDecision noRoles = await Evaluate(
            snapshot,
            Request(AccessPoint.Login, Office, null)
        );

        Assert.Equal("everyone", withoutSubject.RuleId);
        Assert.Equal(AccessOutcome.Deny, withSubject.Outcome);
        Assert.Equal("everyone", otherRole.RuleId);
        Assert.Equal("everyone", noRoles.RuleId);
    }

    [Fact]
    public async Task AnAnonymousRequestOnlyMatchesRulesWithoutRoles()
    {
        AccessPolicySnapshot snapshot = Snapshot(
            OfficeZone,
            [
                Rule(
                    "with-roles",
                    AccessOutcome.Deny,
                    AccessPoint.Anonymous,
                    ZoneCondition.OutsideAll,
                    subjectRoles: ["admin"]
                ),
                Rule(
                    "plain",
                    AccessOutcome.Deny,
                    AccessPoint.Anonymous,
                    ZoneCondition.OutsideAll
                ),
            ]
        );

        AccessDecision decision = await Evaluate(
            snapshot,
            Request(AccessPoint.Anonymous, Elsewhere, ["admin"], subject: false)
        );

        Assert.Equal("plain", decision.RuleId);
    }

    [Fact]
    public async Task ImpersonationMatchesAHostRuleAgainstTheTargetAndTheStaffRoles()
    {
        AccessPolicySnapshot snapshot = Snapshot(
            null,
            [
                Rule(
                    "staff",
                    AccessOutcome.Deny,
                    AccessPoint.StepUp,
                    subjectRoles: ["support"]
                ),
            ]
        );
        AccessRequest target = Request(
            AccessPoint.StepUp,
            Office,
            ["customer"]
        );

        Assert.Equal(
            AccessOutcome.Allow,
            (await Evaluate(snapshot, target)).Outcome
        );
        Assert.Equal(
            AccessOutcome.Deny,
            (
                await Evaluate(
                    snapshot,
                    target with
                    {
                        Actor = Staff,
                        ActorRoles = ["support"],
                    }
                )
            ).Outcome
        );
        Assert.Equal(
            AccessOutcome.Allow,
            (
                await Evaluate(
                    snapshot,
                    target with
                    {
                        Actor = Staff,
                        ActorRoles = ["billing"],
                    }
                )
            ).Outcome
        );
    }

    [Fact]
    public async Task LoginMethodsAndTenantRolesNarrowARule()
    {
        AccessPolicySnapshot snapshot = Snapshot(
            null,
            [
                Rule(
                    "password-only",
                    AccessOutcome.RequireMultiFactor,
                    AccessPoint.Login,
                    methods: LoginMethods.Password | LoginMethods.EmailLink
                ),
                Rule(
                    "owners",
                    AccessOutcome.Deny,
                    AccessPoint.TenantEntry,
                    tenantRoles: ["owner"]
                ),
            ]
        );
        AccessPolicyEvaluator evaluator = new(
            snapshot,
            new FakeTenants(
                new()
                {
                    ["t1"] = AccessTenantSnapshot.Create(
                        "t1",
                        new AccessTenantPolicy([], [], null),
                        snapshot
                    ),
                }
            )
        );

        Assert.Equal(
            AccessOutcome.RequireMultiFactor,
            (
                await evaluator.EvaluateAsync(
                    Request(
                        AccessPoint.Login,
                        Office,
                        method: LoginMethods.Password
                    ),
                    default
                )
            ).Outcome
        );
        Assert.Equal(
            AccessOutcome.RequireMultiFactor,
            (
                await evaluator.EvaluateAsync(
                    Request(
                        AccessPoint.Login,
                        Office,
                        method: LoginMethods.EmailLink
                    ),
                    default
                )
            ).Outcome
        );
        Assert.Equal(
            AccessOutcome.Allow,
            (
                await evaluator.EvaluateAsync(
                    Request(
                        AccessPoint.Login,
                        Office,
                        method: LoginMethods.Passkey
                    ),
                    default
                )
            ).Outcome
        );
        Assert.Equal(
            AccessOutcome.Allow,
            (
                await evaluator.EvaluateAsync(
                    Request(AccessPoint.Login, Office),
                    default
                )
            ).Outcome
        );

        AccessRequest entry = Request(AccessPoint.TenantEntry, Office) with
        {
            TenantId = "t1",
        };
        Assert.Equal(
            AccessOutcome.Deny,
            (
                await evaluator.EvaluateAsync(
                    entry with
                    {
                        TenantRoles = ["owner"],
                    },
                    default
                )
            ).Outcome
        );
        Assert.Equal(
            AccessOutcome.Allow,
            (
                await evaluator.EvaluateAsync(
                    entry with
                    {
                        TenantRoles = ["member"],
                    },
                    default
                )
            ).Outcome
        );
        Assert.Equal(
            AccessOutcome.Allow,
            (await evaluator.EvaluateAsync(entry, default)).Outcome
        );
    }

    [Fact]
    public async Task ZoneConditionsTreatAMissingAddressAsOutsideEveryZone()
    {
        NetworkZone[] zones =
        [
            Zone("office", "203.0.113.0/24"),
            Zone("vpn", "198.51.100.0/24"),
        ];

        async Task<AccessDecision> Run(
            ZoneCondition condition,
            string? zoneId,
            string? address,
            bool subject = true
        ) =>
            await Evaluate(
                Snapshot(
                    zones,
                    [
                        Rule(
                            "r",
                            AccessOutcome.Deny,
                            AccessPoint.Login,
                            condition,
                            zoneId
                        ),
                    ]
                ),
                Request(AccessPoint.Login, address, subject: subject)
            );

        Assert.Equal(
            AccessOutcome.Deny,
            (await Run(ZoneCondition.Any, null, null)).Outcome
        );
        AccessDecision outsideNull = await Run(
            ZoneCondition.OutsideAll,
            null,
            null
        );
        Assert.Equal(AccessOutcome.Deny, outsideNull.Outcome);
        Assert.Equal(AccessReason.UnknownAddress, outsideNull.Reason);
        Assert.Equal(
            AccessReason.OutsideZone,
            (await Run(ZoneCondition.OutsideAll, null, "192.0.2.1")).Reason
        );
        Assert.Equal(
            AccessOutcome.Allow,
            (await Run(ZoneCondition.OutsideAll, null, Office)).Outcome
        );
        Assert.Equal(
            AccessOutcome.Allow,
            (await Run(ZoneCondition.InsideAny, null, null)).Outcome
        );
        AccessDecision insideAny = await Run(
            ZoneCondition.InsideAny,
            null,
            "198.51.100.1"
        );
        Assert.Equal(AccessOutcome.Deny, insideAny.Outcome);
        Assert.Equal("vpn", insideAny.ZoneId);
        Assert.Equal(AccessReason.Rule, insideAny.Reason);
        Assert.Equal(
            "office",
            (await Run(ZoneCondition.InsideZone, "office", Office)).ZoneId
        );
        Assert.Equal(
            AccessOutcome.Allow,
            (
                await Run(ZoneCondition.InsideZone, "office", "198.51.100.1")
            ).Outcome
        );
        Assert.Equal(
            AccessOutcome.Allow,
            (await Run(ZoneCondition.InsideZone, "office", null)).Outcome
        );
        Assert.Equal(
            AccessOutcome.Deny,
            (await Run(ZoneCondition.OutsideZone, "office", null)).Outcome
        );
        Assert.Equal(
            AccessReason.UnknownAddress,
            (await Run(ZoneCondition.OutsideZone, "office", null)).Reason
        );
        Assert.Equal(
            AccessOutcome.Deny,
            (
                await Run(ZoneCondition.OutsideZone, "office", "198.51.100.1")
            ).Outcome
        );
        Assert.Equal(
            AccessOutcome.Allow,
            (await Run(ZoneCondition.OutsideZone, "office", Office)).Outcome
        );
    }

    [Fact]
    public async Task AMappedIpv4AddressMatchesAndAScopedIpv6AddressIsOutside()
    {
        AccessPolicySnapshot snapshot = Snapshot(
            [
                Zone("office", "203.0.113.0/24"),
                Zone("six", "2001:db8:1200::/48"),
            ],
            [
                Rule(
                    "r",
                    AccessOutcome.Deny,
                    AccessPoint.Login,
                    ZoneCondition.OutsideAll
                ),
            ]
        );

        Assert.Equal(
            AccessOutcome.Allow,
            (
                await Evaluate(
                    snapshot,
                    Request(AccessPoint.Login, "::ffff:203.0.113.9")
                )
            ).Outcome
        );
        Assert.Equal(
            AccessOutcome.Allow,
            (
                await Evaluate(
                    snapshot,
                    Request(AccessPoint.Login, "2001:db8:1200:5::1")
                )
            ).Outcome
        );
        AccessDecision scoped = await Evaluate(
            snapshot,
            Request(AccessPoint.Login, null) with
            {
                Address = IPAddress.Parse("2001:db8:1200:5::1%3"),
            }
        );
        Assert.Equal(AccessOutcome.Deny, scoped.Outcome);
        Assert.Equal(AccessReason.UnknownAddress, scoped.Reason);
        Assert.Equal(
            AccessOutcome.Deny,
            (
                await Evaluate(
                    snapshot,
                    Request(AccessPoint.Login, "2001:db9::1")
                )
            ).Outcome
        );
    }

    [Fact]
    public async Task ABlockDeniesAtAnonymousLoginAndRefreshOnly()
    {
        AccessPolicySnapshot snapshot = Snapshot(
            OfficeZone,
            null,
            [
                new StandingBlock(
                    "stuffing",
                    "Credential stuffing",
                    ["198.51.100.0/24"]
                ),
            ]
        );

        foreach (
            AccessPoint point in new[]
            {
                AccessPoint.Anonymous,
                AccessPoint.Login,
                AccessPoint.Refresh,
            }
        )
        {
            AccessDecision blocked = await Evaluate(
                snapshot,
                Request(point, Elsewhere)
            );
            Assert.Equal(AccessOutcome.Deny, blocked.Outcome);
            Assert.Equal(AccessReason.Block, blocked.Reason);
            Assert.Equal("b:standing", blocked.ZoneId);
            Assert.Null(blocked.RuleId);
        }
        foreach (
            AccessPoint point in new[]
            {
                AccessPoint.StepUp,
                AccessPoint.TenantEntry,
            }
        )
        {
            Assert.Equal(
                AccessOutcome.Allow,
                (await Evaluate(snapshot, Request(point, Elsewhere))).Outcome
            );
        }
        Assert.Equal(
            AccessOutcome.Allow,
            (
                await Evaluate(snapshot, Request(AccessPoint.Login, Office))
            ).Outcome
        );
        Assert.Equal(
            AccessOutcome.Allow,
            (await Evaluate(snapshot, Request(AccessPoint.Login, null))).Outcome
        );
    }

    [Fact]
    public async Task ABlockWinsTheTieAgainstARuleDenyWhateverTheRuleId()
    {
        AccessPolicySnapshot snapshot = Snapshot(
            null,
            [Rule("a", AccessOutcome.Deny, AccessPoint.Login)],
            [
                new StandingBlock(
                    "stuffing",
                    "Credential stuffing",
                    ["198.51.100.0/24"]
                ),
            ]
        );

        AccessDecision decision = await Evaluate(
            snapshot,
            Request(AccessPoint.Login, Elsewhere)
        );

        Assert.Equal(AccessReason.Block, decision.Reason);
    }

    [Fact]
    public async Task RuntimeBlocksExpireAtTheirInstantAndPermanentOnesNever()
    {
        FixedClock clock = new(Now);
        AccessPolicySnapshot snapshot = Snapshot();
        AccessPolicyEvaluator evaluator = new(snapshot, time: clock);
        ImmutableArray<SourceBlock> blocks =
        [
            new SourceBlock("temp", ["198.51.100.0/24"], "r", Now.AddHours(1)),
            new SourceBlock("forever", ["192.0.2.0/24"], "r", null)
            {
                Permanent = true,
            },
        ];

        async Task<AccessDecision> At(DateTimeOffset instant, string address)
        {
            clock.Current = instant;
            snapshot.ReplaceRuntimeBlocks(blocks, instant);
            return await evaluator.EvaluateAsync(
                Request(AccessPoint.Anonymous, address),
                default
            );
        }

        AccessDecision before = await At(Now, Elsewhere);
        AccessDecision justBefore = await At(
            Now.AddHours(1).AddTicks(-1),
            Elsewhere
        );
        AccessDecision atExpiry = await At(Now.AddHours(1), Elsewhere);
        AccessDecision permanent = await At(Now.AddDays(300), "192.0.2.9");

        Assert.Equal("b:temp", before.ZoneId);
        Assert.Equal("b:temp", justBefore.ZoneId);
        Assert.Equal(AccessOutcome.Allow, atExpiry.Outcome);
        Assert.Equal("b:forever", permanent.ZoneId);
    }

    [Fact]
    public async Task AStaleRuntimeBlockSnapshotIsUnavailable()
    {
        FixedClock clock = new(Now);
        AccessPolicySnapshot snapshot = Snapshot();
        snapshot.ReplaceRuntimeBlocks([], Now);
        AccessPolicyEvaluator evaluator = new(snapshot, time: clock);

        clock.Current = Now.AddMinutes(5);
        Assert.False(
            (
                await evaluator.EvaluateAsync(
                    Request(AccessPoint.Anonymous, Office),
                    default
                )
            ).Unavailable
        );
        clock.Current = Now.AddMinutes(5).AddTicks(1);
        AccessDecision stale = await evaluator.EvaluateAsync(
            Request(AccessPoint.Anonymous, Office),
            default
        );
        Assert.True(stale.Unavailable);
        Assert.Equal(AccessOutcome.Deny, stale.Outcome);
        Assert.False(
            (
                await evaluator.EvaluateAsync(
                    Request(AccessPoint.StepUp, Office),
                    default
                )
            ).Unavailable
        );
        snapshot.ReplaceRuntimeBlocks([], clock.Current);
        Assert.False(
            (
                await evaluator.EvaluateAsync(
                    Request(AccessPoint.Anonymous, Office),
                    default
                )
            ).Unavailable
        );
    }

    [Fact]
    public void AnInvalidRuntimeBlockListLeavesThePreviousSetInForce()
    {
        AccessPolicySnapshot snapshot = Snapshot([
            Zone("office", "203.0.113.0/24"),
        ]);
        snapshot.ReplaceRuntimeBlocks(
            [new SourceBlock("b", ["198.51.100.0/24"], "r", Now.AddDays(1))],
            Now
        );

        Fails(() =>
            snapshot.ReplaceRuntimeBlocks(
                [new SourceBlock("b", ["203.0.113.0/24"], "r", Now.AddDays(1))],
                Now
            )
        );

        Assert.Equal(1, snapshot.Blocks.RuntimeCount);
        Assert.Equal(
            "b",
            snapshot.Blocks.Match(IPAddress.Parse(Elsewhere), Now).BlockId
        );
    }

    [Theory]
    [InlineData(0, "IT", 1)]
    [InlineData(0, "DE", 0)]
    [InlineData(1, null, 0)]
    [InlineData(2, null, 0)]
    public void ADenyListOnlyMatchesAKnownCountryInTheList(
        int status,
        string? code,
        int expected
    )
    {
        Assert.Equal(
            (CountryVerdict)expected,
            AccessCountries.Judge(
                Countries(["IT"]),
                new CountryResolution((CountryStatus)status, code)
            )
        );
    }

    [Theory]
    [InlineData(0, "IT", 0)]
    [InlineData(0, "DE", 1)]
    [InlineData(1, null, 1)]
    [InlineData(2, null, 2)]
    public void AnAllowOnlyListDeniesEveryOtherCountryAndNoCountryAndFailsClosedWhenUnresolved(
        int status,
        string? code,
        int expected
    )
    {
        Assert.Equal(
            (CountryVerdict)expected,
            AccessCountries.Judge(
                Countries(null, ["IT"]),
                new CountryResolution((CountryStatus)status, code)
            )
        );
        Assert.Equal(
            CountryVerdict.Continue,
            AccessCountries.Judge(
                null,
                new CountryResolution((CountryStatus)status, code)
            )
        );
    }

    [Fact]
    public async Task AnEvaluationResolvesTheCountryOnceAndDeniesWithoutAnyOtherEffect()
    {
        FakeResolver resolver = new(_ => ValueTask.FromResult<string?>("it"));
        AccessPolicySnapshot snapshot = Snapshot(
            null,
            null,
            null,
            Countries(["IT"])
        );
        AccessPolicyEvaluator evaluator = new(snapshot, resolver: resolver);

        AccessDecision denied = await evaluator.EvaluateAsync(
            Request(AccessPoint.Login, Office),
            default
        );

        Assert.Equal(1, resolver.Calls);
        Assert.Equal(AccessOutcome.Deny, denied.Outcome);
        Assert.Equal(AccessReason.Country, denied.Reason);
        Assert.Equal("IT", denied.Country);
        Assert.Null(denied.RuleId);
        Assert.False(denied.Unavailable);
    }

    [Fact]
    public async Task ADenyListLetsUnknownAndUnresolvedAddressesThrough()
    {
        AccessPolicySnapshot snapshot = Snapshot(
            null,
            null,
            null,
            Countries(["IT"])
        );

        Assert.Equal(
            AccessOutcome.Allow,
            (
                await new AccessPolicyEvaluator(
                    snapshot,
                    resolver: new FakeResolver(_ =>
                        ValueTask.FromResult<string?>(null)
                    )
                ).EvaluateAsync(Request(AccessPoint.Login, Office), default)
            ).Outcome
        );
        Assert.Equal(
            AccessOutcome.Allow,
            (
                await new AccessPolicyEvaluator(
                    snapshot,
                    resolver: new FakeResolver(_ =>
                        throw new InvalidOperationException("down")
                    )
                ).EvaluateAsync(Request(AccessPoint.Login, Office), default)
            ).Outcome
        );
        Assert.Equal(
            AccessOutcome.Allow,
            (
                await new AccessPolicyEvaluator(
                    snapshot,
                    resolver: new FakeResolver(_ =>
                        ValueTask.FromResult<string?>(null)
                    )
                ).EvaluateAsync(Request(AccessPoint.Login, null), default)
            ).Outcome
        );
        Assert.Equal(
            AccessOutcome.Allow,
            (
                await new AccessPolicyEvaluator(
                    snapshot,
                    resolver: new FakeResolver(_ =>
                        ValueTask.FromResult<string?>("garbage")
                    )
                ).EvaluateAsync(Request(AccessPoint.Login, Office), default)
            ).Outcome
        );
    }

    [Fact]
    public async Task AnAllowOnlyListDeniesNoCountryAndAMissingAddressAndIsUnavailableOnFailure()
    {
        AccessPolicySnapshot snapshot = Snapshot(
            null,
            null,
            null,
            Countries(null, ["IT"])
        );
        FakeResolver none = new(_ => ValueTask.FromResult<string?>(null));
        FakeResolver ok = new(_ => ValueTask.FromResult<string?>("IT"));
        FakeResolver broken = new(_ =>
            throw new InvalidOperationException("down")
        );

        AccessDecision unknown = await new AccessPolicyEvaluator(
            snapshot,
            resolver: none
        ).EvaluateAsync(
            Request(AccessPoint.Anonymous, Office, subject: false),
            default
        );
        AccessDecision missing = await new AccessPolicyEvaluator(
            snapshot,
            resolver: ok
        ).EvaluateAsync(Request(AccessPoint.Login, null), default);
        AccessDecision allowed = await new AccessPolicyEvaluator(
            snapshot,
            resolver: ok
        ).EvaluateAsync(Request(AccessPoint.Login, Office), default);
        AccessDecision failed = await new AccessPolicyEvaluator(
            snapshot,
            resolver: broken
        ).EvaluateAsync(Request(AccessPoint.Refresh, Office), default);

        Assert.Equal(
            (AccessOutcome.Deny, "unknown", false),
            (unknown.Outcome, unknown.Country, unknown.Unavailable)
        );
        Assert.Equal(
            (AccessOutcome.Deny, "unknown", false),
            (missing.Outcome, missing.Country, missing.Unavailable)
        );
        Assert.Equal(AccessOutcome.Allow, allowed.Outcome);
        Assert.Equal(
            (AccessOutcome.Deny, "unresolved", true),
            (failed.Outcome, failed.Country, failed.Unavailable)
        );
        Assert.Equal(AccessReason.Country, failed.Reason);
    }

    [Fact]
    public async Task AResolverThatHangsPastTheBudgetIsAFailedResolution()
    {
        AccessPolicySnapshot snapshot = Snapshot(
            null,
            null,
            null,
            Countries(null, ["IT"])
        );
        FakeResolver hanging = new(async _ =>
        {
            await Task.Delay(TimeSpan.FromSeconds(5));
            return "IT";
        });

        AccessDecision decision = await new AccessPolicyEvaluator(
            snapshot,
            resolver: hanging
        ).EvaluateAsync(Request(AccessPoint.Login, Office), default);

        Assert.True(decision.Unavailable);
    }

    [Fact]
    public async Task CallerCancellationIsNotAFailedResolution()
    {
        AccessPolicySnapshot snapshot = Snapshot(
            null,
            null,
            null,
            Countries(null, ["IT"])
        );
        using CancellationTokenSource cancel = new();
        await cancel.CancelAsync();
        FakeResolver resolver = new(_ =>
            throw new OperationCanceledException(cancel.Token)
        );

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await new AccessPolicyEvaluator(
                snapshot,
                resolver: resolver
            ).EvaluateAsync(Request(AccessPoint.Login, Office), cancel.Token)
        );
    }

    [Fact]
    public async Task TenantCountryListsApplyOnlyAtTenantPoints()
    {
        AccessPolicySnapshot host = Snapshot();
        var tenant = AccessTenantSnapshot.Create(
            "t1",
            new AccessTenantPolicy([], [], Countries(["IT"])),
            host
        );
        FakeResolver resolver = new(_ => ValueTask.FromResult<string?>("IT"));
        AccessPolicyEvaluator evaluator = new(
            host,
            new FakeTenants(new() { ["t1"] = tenant }),
            resolver
        );

        AccessDecision login = await evaluator.EvaluateAsync(
            Request(AccessPoint.Login, Office) with
            {
                TenantId = "t1",
            },
            default
        );
        AccessDecision entry = await evaluator.EvaluateAsync(
            Request(AccessPoint.TenantEntry, Office) with
            {
                TenantId = "t1",
            },
            default
        );

        Assert.Equal(AccessOutcome.Allow, login.Outcome);
        Assert.Equal(AccessReason.Country, entry.Reason);
        Assert.Equal(1, resolver.Calls);
    }

    [Fact]
    public void ACountryListNeedsAResolver()
    {
        Assert.Throws<ArgumentException>(() =>
            new AccessPolicyEvaluator(
                Snapshot(null, null, null, Countries(["IT"]))
            )
        );
        _ = new AccessPolicyEvaluator(Snapshot(null, null, null, Countries()));
    }

    [Fact]
    public async Task UnavailableWinsOverEveryOtherMatch()
    {
        AccessPolicySnapshot snapshot = Snapshot(
            null,
            [Rule("r", AccessOutcome.Deny, AccessPoint.Login)],
            null,
            Countries(null, ["IT"])
        );

        AccessDecision decision = await new AccessPolicyEvaluator(
            snapshot,
            resolver: new FakeResolver(_ =>
                throw new InvalidOperationException("down")
            )
        ).EvaluateAsync(Request(AccessPoint.Login, Office), default);

        Assert.True(decision.Unavailable);
        Assert.Null(decision.RuleId);
    }

    [Fact]
    public void ACoveringRuleKeepsPersonalTokensInsideTheAdmittedZones()
    {
        NetworkZone[] zones =
        [
            Zone("office", "203.0.113.0/24"),
            Zone("vpn", "198.51.100.0/24"),
        ];
        AccessPolicyEvaluator none = new(
            Snapshot(
                zones,
                [
                    Rule(
                        "r",
                        AccessOutcome.Deny,
                        AccessPoint.Login,
                        ZoneCondition.InsideAny
                    ),
                ]
            )
        );
        AccessPolicyEvaluator all = new(
            Snapshot(
                zones,
                [
                    Rule(
                        "r",
                        AccessOutcome.Deny,
                        AccessPoint.Login,
                        ZoneCondition.OutsideAll
                    ),
                ]
            )
        );
        AccessPolicyEvaluator one = new(
            Snapshot(
                zones,
                [
                    Rule(
                        "r1",
                        AccessOutcome.Deny,
                        AccessPoint.Refresh,
                        ZoneCondition.OutsideAll
                    ),
                    Rule(
                        "r2",
                        AccessOutcome.Deny,
                        AccessPoint.StepUp,
                        ZoneCondition.OutsideZone,
                        "vpn",
                        subjectRoles: ["staff"]
                    ),
                ]
            )
        );
        AccessPolicyEvaluator disjoint = new(
            Snapshot(
                zones,
                [
                    Rule(
                        "r1",
                        AccessOutcome.Deny,
                        AccessPoint.Login,
                        ZoneCondition.OutsideZone,
                        "office"
                    ),
                    Rule(
                        "r2",
                        AccessOutcome.Deny,
                        AccessPoint.Login,
                        ZoneCondition.OutsideZone,
                        "vpn"
                    ),
                ]
            )
        );

        Assert.False(none.AnyCoverage);
        Assert.Null(none.CoveringZones([]));
        Assert.True(all.AnyCoverage);
        Assert.Equal(
            ["office", "vpn"],
            [.. all.CoveringZones(["x"])!.Value.Select(zone => zone.Id).Order()]
        );
        Assert.True(one.AnyCoverage);
        Assert.Equal(
            ["vpn"],
            [.. one.CoveringZones(["staff"])!.Value.Select(zone => zone.Id)]
        );
        Assert.Equal(
            ["office", "vpn"],
            [
                .. one.CoveringZones(["other"])!
                    .Value.Select(zone => zone.Id)
                    .Order(),
            ]
        );
        Assert.Empty(disjoint.CoveringZones([])!.Value);
        Assert.False(
            new AccessPolicyEvaluator(
                Snapshot(
                    zones,
                    [
                        Rule(
                            "r",
                            AccessOutcome.RequireMultiFactor,
                            AccessPoint.Login,
                            ZoneCondition.OutsideAll
                        ),
                    ]
                )
            ).AnyCoverage
        );
        Assert.False(
            new AccessPolicyEvaluator(
                Snapshot(
                    zones,
                    [
                        Rule(
                            "r",
                            AccessOutcome.Deny,
                            AccessPoint.TenantEntry,
                            ZoneCondition.OutsideAll
                        ),
                    ]
                )
            ).AnyCoverage
        );
    }

    [Fact]
    public void TheFoldOfNothingOrOfAllowsIsPlainAllow()
    {
        Assert.Equal(AccessDecision.Allowed, AccessFold.Fold([]));
        Assert.Equal(
            AccessDecision.Allowed,
            AccessFold.Fold([
                new AccessDecision(
                    AccessOutcome.Allow,
                    "x",
                    "z",
                    AccessReason.Rule,
                    null
                ),
            ])
        );
    }

    [Fact]
    public void AnUnavailablePolicyBeatsADenyWhateverTheRuleId()
    {
        AccessDecision rule = new(
            AccessOutcome.Deny,
            "a",
            null,
            AccessReason.Rule,
            null
        );
        AccessDecision unavailable = new(
            AccessOutcome.Deny,
            "z",
            null,
            AccessReason.Rule,
            null
        )
        {
            Unavailable = true,
        };

        Assert.True(AccessFold.Fold([rule, unavailable]).Unavailable);
        Assert.True(AccessFold.Fold([unavailable, rule]).Unavailable);
    }

    [Fact]
    public void ADefiniteBlockBeatsAnUnavailableCountryButAStaleBlockSnapshotDoesNot()
    {
        AccessDecision block = new(
            AccessOutcome.Deny,
            null,
            "b:x",
            AccessReason.Block,
            null
        );
        AccessDecision country = new(
            AccessOutcome.Deny,
            null,
            null,
            AccessReason.Country,
            null
        )
        {
            Unavailable = true,
            Country = "unresolved",
        };
        AccessDecision stale = new(
            AccessOutcome.Deny,
            null,
            null,
            AccessReason.Block,
            null
        )
        {
            Unavailable = true,
        };

        Assert.Equal(block, AccessFold.Fold([country, block]));
        Assert.Equal(block, AccessFold.Fold([block, country]));
        Assert.True(
            AccessFold
                .Fold([
                    stale,
                    new AccessDecision(
                        AccessOutcome.Deny,
                        "a",
                        null,
                        AccessReason.Rule,
                        null
                    ),
                ])
                .Unavailable
        );
    }

    [Fact]
    public void AFreshStepUpWithoutRivalsKeepsItsAgeAndTheLowestIdOfTheShortestAge()
    {
        static AccessDecision Fresh(string id, int seconds) =>
            new(
                AccessOutcome.RequireFreshStepUp,
                id,
                null,
                AccessReason.Rule,
                TimeSpan.FromSeconds(seconds)
            );

        AccessDecision folded = AccessFold.Fold([
            Fresh("b", 60),
            Fresh("a", 120),
            Fresh("c", 60),
        ]);

        Assert.Equal("b", folded.RuleId);
        Assert.Equal(TimeSpan.FromSeconds(60), folded.StepUpMaximumAge);
    }

    [Fact]
    public async Task ARuntimeSourceThatNeverLoadsTurnsUnavailableAfterTheWindow()
    {
        FixedClock clock = new(Now);
        var snapshot = AccessPolicySnapshot.Create(
            [],
            [],
            [],
            null,
            Options(),
            runtimeSourceSince: Now
        );
        AccessPolicyEvaluator evaluator = new(snapshot, time: clock);

        clock.Current = Now.AddMinutes(5);
        Assert.False(
            (
                await evaluator.EvaluateAsync(
                    Request(AccessPoint.Anonymous, Office),
                    default
                )
            ).Unavailable
        );
        clock.Current = Now.AddMinutes(5).AddTicks(1);
        Assert.Null(snapshot.Blocks.RefreshedAt);
        Assert.True(
            (
                await evaluator.EvaluateAsync(
                    Request(AccessPoint.Anonymous, Office),
                    default
                )
            ).Unavailable
        );

        snapshot.ReplaceRuntimeBlocks([], clock.Current);
        Assert.False(
            (
                await evaluator.EvaluateAsync(
                    Request(AccessPoint.Anonymous, Office),
                    default
                )
            ).Unavailable
        );
        // Without a runtime source nothing ever goes stale.
        Assert.False(
            (
                await new AccessPolicyEvaluator(
                    Snapshot(),
                    time: clock
                ).EvaluateAsync(Request(AccessPoint.Anonymous, Office), default)
            ).Unavailable
        );
    }

    [Fact]
    public void AnOlderRuntimeBlockListNeverReplacesANewerOne()
    {
        AccessPolicySnapshot snapshot = Snapshot();
        snapshot.ReplaceRuntimeBlocks(
            [
                new SourceBlock("new", ["198.51.100.0/24"], "r", null)
                {
                    Permanent = true,
                },
            ],
            Now.AddMinutes(1)
        );

        snapshot.ReplaceRuntimeBlocks(
            [
                new SourceBlock("old", ["192.0.2.0/24"], "r", null)
                {
                    Permanent = true,
                },
            ],
            Now
        );

        Assert.Equal(Now.AddMinutes(1), snapshot.Blocks.RefreshedAt);
        Assert.Equal(
            "new",
            snapshot.Blocks.Match(IPAddress.Parse(Elsewhere), Now).BlockId
        );
        Assert.Equal(
            AccessBlockStatus.None,
            snapshot.Blocks.Match(IPAddress.Parse("192.0.2.1"), Now).Status
        );
        // The same instant replaces: a reread of the same moment wins.
        snapshot.ReplaceRuntimeBlocks([], Now.AddMinutes(1));
        Assert.Equal(0, snapshot.Blocks.RuntimeCount);
    }

    [Fact]
    public async Task ACountryDecisionCarriesItsLevelAndTheHostWinsATie()
    {
        AccessPolicySnapshot host = Snapshot(
            null,
            null,
            null,
            Countries(["IT"])
        );
        var tenant = AccessTenantSnapshot.Create(
            "t1",
            new AccessTenantPolicy([], [], Countries(["IT", "FR"])),
            host
        );
        AccessPolicyEvaluator Evaluator(string code) =>
            new(
                host,
                new FakeTenants(new() { ["t1"] = tenant }),
                new FakeResolver(_ => ValueTask.FromResult<string?>(code))
            );
        AccessRequest entry = Request(AccessPoint.TenantEntry, Office) with
        {
            TenantId = "t1",
        };

        AccessDecision both = await Evaluator("IT")
            .EvaluateAsync(entry, default);
        AccessDecision tenantOnly = await Evaluator("FR")
            .EvaluateAsync(entry, default);

        Assert.Equal(AccessReason.Country, both.Reason);
        Assert.Null(both.CountryTenantId);
        Assert.Equal(AccessReason.Country, tenantOnly.Reason);
        Assert.Equal("FR", tenantOnly.Country);
        Assert.Equal("t1", tenantOnly.CountryTenantId);

        AccessDecision atHost = new(
            AccessOutcome.Deny,
            null,
            null,
            AccessReason.Country,
            null
        )
        {
            Country = "IT",
        };
        AccessDecision atTenant = atHost with { CountryTenantId = "t1" };
        Assert.Null(AccessFold.Fold([atTenant, atHost]).CountryTenantId);
        Assert.Null(AccessFold.Fold([atHost, atTenant]).CountryTenantId);
        AccessDecision tenantUnavailable = atTenant with
        {
            Unavailable = true,
            Country = "unresolved",
        };
        Assert.Equal(
            "t1",
            AccessFold.Fold([tenantUnavailable]).CountryTenantId
        );
    }

    [Fact]
    public async Task TheResolverReadsAMappedAddressAsIpv4()
    {
        IPAddress? seen = null;
        FakeResolver resolver = new(address =>
        {
            seen = address;
            return ValueTask.FromResult<string?>("IT");
        });
        AccessDecision decision = await new AccessPolicyEvaluator(
            Snapshot(null, null, null, Countries(["IT"])),
            resolver: resolver
        ).EvaluateAsync(
            Request(AccessPoint.Login, "::ffff:203.0.113.9"),
            default
        );

        Assert.Equal(IPAddress.Parse("203.0.113.9"), seen);
        Assert.Equal(AccessReason.Country, decision.Reason);
    }

    [Fact]
    public async Task AScopedAddressHasNoCountryAndIsNotResolved()
    {
        FakeResolver resolver = new(_ => ValueTask.FromResult<string?>("IT"));
        AccessDecision decision = await new AccessPolicyEvaluator(
            Snapshot(null, null, null, Countries(null, ["IT"])),
            resolver: resolver
        ).EvaluateAsync(
            Request(AccessPoint.Login, null) with
            {
                Address = IPAddress.Parse("fe80::1%2"),
            },
            default
        );

        Assert.Equal(0, resolver.Calls);
        Assert.Equal(AccessOutcome.Deny, decision.Outcome);
        Assert.Equal(AccessReason.Country, decision.Reason);
        Assert.Equal("unknown", decision.Country);
        Assert.False(decision.Unavailable);
    }

    [Fact]
    public async Task ABlockedAddressIsNotResolved()
    {
        FakeResolver resolver = new(_ => ValueTask.FromResult<string?>("IT"));
        AccessPolicySnapshot snapshot = Snapshot(
            null,
            null,
            [new StandingBlock("s", "reason", ["198.51.100.0/24"])],
            Countries(["IT"])
        );

        AccessDecision decision = await new AccessPolicyEvaluator(
            snapshot,
            resolver: resolver
        ).EvaluateAsync(Request(AccessPoint.Login, Elsewhere), default);

        Assert.Equal(AccessReason.Block, decision.Reason);
        Assert.Equal(0, resolver.Calls);
    }

    private static async Task<AccessDecision> Evaluate(
        AccessPolicySnapshot snapshot,
        AccessRequest request
    ) =>
        await new AccessPolicyEvaluator(snapshot).EvaluateAsync(
            request,
            default
        );

    private static IEnumerable<T[]> Permutations<T>(T[] items)
    {
        if (items.Length <= 1)
        {
            yield return items;
            yield break;
        }
        for (int i = 0; i < items.Length; i++)
        {
            T[] rest = [.. items.Where((_, index) => index != i)];
            foreach (T[] tail in Permutations(rest))
            {
                yield return [items[i], .. tail];
            }
        }
    }
}
