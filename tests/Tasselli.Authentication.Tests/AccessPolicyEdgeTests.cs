using System.Collections.Immutable;
using System.Net;
using Tasselli.Authentication.Access;
using static Tasselli.Integrations.Tests.AccessPolicyTestSupport;

namespace Tasselli.Integrations.Tests;

public sealed class AccessPolicyEdgeTests
{
    private const string ZoneCode = "Authentication.InvalidNetworkZone";
    private const string RuleCode = "Authentication.InvalidAccessRule";
    private const string Office = "203.0.113.10";
    private const string Elsewhere = "198.51.100.10";

    [Fact]
    public void TheFoldBreaksEveryTieByRankThenRuleZoneCountryAndLevel()
    {
        static AccessDecision Deny(
            string? rule,
            string? zone,
            AccessReason reason,
            string? country = null,
            string? level = null,
            bool unavailable = false
        ) =>
            new(AccessOutcome.Deny, rule, zone, reason, null)
            {
                Country = country,
                CountryTenantId = level,
                Unavailable = unavailable,
            };

        static void Wins(AccessDecision winner, AccessDecision loser)
        {
            Assert.Equal(winner, AccessFold.Fold([winner, loser]));
            Assert.Equal(winner, AccessFold.Fold([loser, winner]));
        }

        Wins(
            Deny(null, null, AccessReason.Country, "FR"),
            Deny("a", null, AccessReason.Rule)
        );
        Wins(
            Deny(null, null, AccessReason.Block, unavailable: true),
            Deny(null, null, AccessReason.Country, "unresolved", null, true)
        );
        Wins(
            Deny(null, null, AccessReason.Country, "unresolved", null, true),
            Deny(null, null, AccessReason.None, unavailable: true)
        );
        Wins(
            Deny("a", null, AccessReason.Rule),
            Deny("b", null, AccessReason.Rule)
        );
        Wins(
            Deny("r", "a", AccessReason.Rule),
            Deny("r", "b", AccessReason.Rule)
        );
        Wins(
            Deny(null, null, AccessReason.Country, "DE"),
            Deny(null, null, AccessReason.Country, "FR")
        );
        Wins(
            Deny(null, null, AccessReason.Country, "FR"),
            Deny(null, null, AccessReason.Country, "FR", "t1")
        );
    }

    [Fact]
    public void AReferenceThatIsNotATenantOneLeavesBothPartsEmpty()
    {
        Assert.False(
            AccessZoneReferences.TryParseTenant(
                null,
                out string tenant,
                out string zone
            )
        );
        Assert.Equal("", tenant);
        Assert.Equal("", zone);
        Assert.False(
            AccessZoneReferences.TryParseTenant("x:ab:c", out tenant, out zone)
        );
        Assert.Equal("", tenant);
        Assert.Equal("", zone);
    }

    [Fact]
    public void ANetworkSetIncludesBothEdgesAndASlashZeroCoversItsFamily()
    {
        var set = AccessNetworkSet.Create(["198.51.100.0/24", "192.0.2.7"]);

        Assert.True(set.Contains(IPAddress.Parse("198.51.100.0")));
        Assert.True(set.Contains(IPAddress.Parse("198.51.100.255")));
        Assert.False(set.Contains(IPAddress.Parse("198.51.99.255")));
        Assert.False(set.Contains(IPAddress.Parse("198.51.101.0")));
        Assert.True(set.Contains(IPAddress.Parse("192.0.2.7")));
        Assert.False(set.Contains(IPAddress.Parse("192.0.2.6")));
        Assert.False(set.Contains(IPAddress.Parse("192.0.2.8")));

        var everything = AccessNetworkSet.Create(["::/0"]);

        Assert.True(everything.Contains(IPAddress.Parse("2001:db8::1")));
        Assert.True(
            everything.Contains(
                IPAddress.Parse("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
            )
        );
        Assert.False(everything.Contains(IPAddress.Parse("198.51.100.1")));
    }

    [Fact]
    public void ANetworkSetWithoutEntriesIsTheEmptySetAndABadEntryThrows()
    {
        Assert.Same(AccessNetworkSet.Empty, AccessNetworkSet.Create(null));
        Assert.Same(AccessNetworkSet.Empty, AccessNetworkSet.Create([]));

        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            AccessNetworkSet.Create(["198.51.100.1/24"])
        );

        Assert.Equal("networks", error.ParamName);
        Assert.StartsWith("A network entry is not valid.", error.Message);
    }

    [Fact]
    public void AMissingAddressHasNoValueAndNoFamily()
    {
        Assert.False(
            AccessRange.TryValue(null, out bool v6, out UInt128 value)
        );
        Assert.False(v6);
        Assert.Equal(UInt128.Zero, value);
    }

    [Fact]
    public void ADefaultNetworkListInTheOptionsIsAnArgumentError()
    {
        static void Refused(AccessValidationOptions options)
        {
            ArgumentException error = Assert.Throws<ArgumentException>(() =>
                AccessPolicyValidator.ValidateHostZones([], options)
            );
            Assert.Equal("options", error.ParamName);
            Assert.StartsWith(
                "The network lists cannot be default.",
                error.Message
            );
        }

        Refused(Options() with { InfrastructureNetworks = default });
        Refused(Options() with { BffPeers = default });
    }

    [Fact]
    public void AnyCoverageNeedsOneCoveringRuleNotEveryRule()
    {
        Assert.False(new AccessPolicyEvaluator(Snapshot()).AnyCoverage);

        AccessPolicyEvaluator evaluator = new(
            Snapshot(
                null,
                [
                    Rule("allow", AccessOutcome.Allow),
                    Rule(
                        "outside",
                        AccessOutcome.Deny,
                        zone: ZoneCondition.OutsideAll
                    ),
                ]
            )
        );

        Assert.True(evaluator.AnyCoverage);
        Assert.Equal(
            evaluator.CoveringZones([]),
            evaluator.CoveringZones(default)
        );
    }

    [Fact]
    public void TheMissingResolverErrorNamesTheResolver()
    {
        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            new AccessPolicyEvaluator(
                Snapshot(countries: Countries(deny: ["IT"]))
            )
        );

        Assert.Equal("resolver", error.ParamName);
        Assert.StartsWith(
            "A country list needs an ICountryResolver.",
            error.Message
        );
    }

    [Fact]
    public async Task ATenantRequestWithoutTenantPolicyIsAllowed()
    {
        AccessDecision decision = await new AccessPolicyEvaluator(
            Snapshot()
        ).EvaluateAsync(
            Request(AccessPoint.TenantEntry, Office) with
            {
                TenantId = "t1",
            },
            default
        );

        Assert.Equal(AccessDecision.Allowed, decision);
    }

    [Fact]
    public async Task ATenantRoleRuleNeverMatchesTheStaffActorRoles()
    {
        AccessPolicySnapshot host = Snapshot();
        var tenant = AccessTenantSnapshot.Create(
            "t1",
            new AccessTenantPolicy(
                [],
                [
                    Rule(
                        "support",
                        AccessOutcome.Deny,
                        AccessPoint.TenantEntry,
                        subjectRoles: ["support"]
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
        AccessRequest request = Request(
            AccessPoint.TenantEntry,
            Office,
            ["customer"]
        ) with
        {
            TenantId = "t1",
        };

        Assert.Equal(
            AccessDecision.Allowed,
            await evaluator.EvaluateAsync(
                request with
                {
                    Actor = Staff,
                    ActorRoles = ["support"],
                },
                default
            )
        );
        Assert.Equal(
            AccessOutcome.Deny,
            (
                await evaluator.EvaluateAsync(
                    request with
                    {
                        SubjectRoles = ["support"],
                    },
                    default
                )
            ).Outcome
        );
    }

    [Fact]
    public async Task ARuleWithSeveralRolesMatchesASubjectWithOneOfThem()
    {
        AccessDecision decision = await new AccessPolicyEvaluator(
            Snapshot(
                null,
                [Rule("roles", AccessOutcome.Deny, subjectRoles: ["a", "b"])]
            )
        ).EvaluateAsync(Request(AccessPoint.Login, Office, ["a"]), default);

        Assert.Equal(AccessOutcome.Deny, decision.Outcome);
        Assert.Equal("roles", decision.RuleId);
    }

    [Fact]
    public async Task ADenyZoneDecisionNamesTheZoneAsItsRule()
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

        AccessDecision decision = await new AccessPolicyEvaluator(
            host,
            new FakeTenants(new() { ["t1"] = tenant })
        ).EvaluateAsync(
            Request(AccessPoint.TenantEntry, Elsewhere) with
            {
                TenantId = "t1",
            },
            default
        );

        Assert.Equal(
            new AccessDecision(
                AccessOutcome.Deny,
                "deny:bad",
                "t:t1:bad",
                AccessReason.Rule,
                null
            ),
            decision
        );
    }

    [Theory]
    [InlineData(ZoneCondition.OutsideAll, null)]
    [InlineData(ZoneCondition.OutsideZone, "office")]
    public async Task AnOutsideRuleTellsAKnownAddressFromAMissingOne(
        ZoneCondition condition,
        string? zoneId
    )
    {
        AccessPolicyEvaluator evaluator = new(
            Snapshot(
                [Zone("office", "203.0.113.0/24")],
                [
                    Rule(
                        "out",
                        AccessOutcome.Deny,
                        zone: condition,
                        zoneId: zoneId
                    ),
                ]
            )
        );

        Assert.Equal(
            AccessReason.OutsideZone,
            (
                await evaluator.EvaluateAsync(
                    Request(AccessPoint.Login, Elsewhere),
                    default
                )
            ).Reason
        );
        Assert.Equal(
            AccessReason.UnknownAddress,
            (
                await evaluator.EvaluateAsync(
                    Request(AccessPoint.Login, null),
                    default
                )
            ).Reason
        );
    }

    [Fact]
    public async Task OverlappingZonesReportTheLowestReference()
    {
        foreach (
            NetworkZone[] zones in new NetworkZone[][]
            {
                [Zone("b", "203.0.113.0/24"), Zone("a", "203.0.113.0/25")],
                [Zone("a", "203.0.113.0/25"), Zone("b", "203.0.113.0/24")],
            }
        )
        {
            AccessDecision decision = await new AccessPolicyEvaluator(
                Snapshot(
                    zones,
                    [
                        Rule(
                            "inside",
                            AccessOutcome.Deny,
                            zone: ZoneCondition.InsideAny
                        ),
                    ]
                )
            ).EvaluateAsync(Request(AccessPoint.Login, Office), default);

            Assert.Equal("a", decision.ZoneId);
        }
    }

    [Fact]
    public void ADefaultDenyListIsReadAsEmpty()
    {
        CountryResolution france = new(CountryStatus.Resolved, "FR");

        Assert.Equal(
            CountryVerdict.Continue,
            AccessCountries.Judge(
                new CountryConditions(default, ["FR"]),
                france
            )
        );
        Assert.Equal(
            CountryVerdict.Continue,
            AccessCountries.Judge(
                new CountryConditions(default, default),
                france
            )
        );
    }

    [Fact]
    public async Task TheResolverTokenIsCancelledAtTheBudget()
    {
        bool cancelled = false;
        // Blocks before the call returns, so only the budget token can end
        // the wait early.
        ICountryResolver waiting = new TokenResolver(token =>
            cancelled = token.WaitHandle.WaitOne(TimeSpan.FromSeconds(5))
        );

        CountryResolution resolution = await AccessCountries.ResolveAsync(
            waiting,
            IPAddress.Parse(Elsewhere),
            default
        );

        Assert.True(cancelled);
        Assert.Equal(CountryStatus.NoCountry, resolution.Status);
    }

    [Fact]
    public async Task ATenantCountryListWithoutAResolverIsUnavailable()
    {
        AccessPolicySnapshot host = Snapshot();
        var tenant = AccessTenantSnapshot.Create(
            "t1",
            new AccessTenantPolicy([], [], Countries(allowOnly: ["IT"])),
            host
        );

        AccessDecision decision = await new AccessPolicyEvaluator(
            host,
            new FakeTenants(new() { ["t1"] = tenant })
        ).EvaluateAsync(
            Request(AccessPoint.TenantEntry, Elsewhere) with
            {
                TenantId = "t1",
            },
            default
        );

        Assert.True(decision.Unavailable);
        Assert.Equal(AccessReason.Country, decision.Reason);
        Assert.Equal("unresolved", decision.Country);
        Assert.Equal("t1", decision.CountryTenantId);
    }

    [Fact]
    public void TheHostSnapshotValidatesItsZonesRulesAndCountries()
    {
        Assert.Equal(
            ZoneCode,
            Fails(() => Snapshot([Zone("Office", "203.0.113.0/24")])).Code
        );
        Assert.Equal(
            RuleCode,
            Fails(() => Snapshot(null, [Rule("Bad", AccessOutcome.Deny)])).Code
        );
        Assert.Equal(
            RuleCode,
            Fails(() => Snapshot(countries: Countries(deny: ["fr"]))).Code
        );
    }

    [Fact]
    public void TheTenantSnapshotValidatesItsIdFirstThenZonesAndCountries()
    {
        AccessPolicySnapshot host = Snapshot();
        ImmutableArray<TenantNetworkZone> badZone =
        [
            TenantZone("Bad", "192.0.2.0/24"),
        ];

        Assert.Equal(
            RuleCode,
            Fails(() =>
                AccessTenantSnapshot.Create(
                    "",
                    new AccessTenantPolicy(badZone, [], null),
                    host
                )
            ).Code
        );
        Assert.Equal(
            ZoneCode,
            Fails(() =>
                AccessTenantSnapshot.Create(
                    "t1",
                    new AccessTenantPolicy(badZone, [], null),
                    host
                )
            ).Code
        );
        Assert.Equal(
            RuleCode,
            Fails(() =>
                AccessTenantSnapshot.Create(
                    "t1",
                    new AccessTenantPolicy(
                        [],
                        [],
                        Countries(allowOnly: ["fr"])
                    ),
                    host
                )
            ).Code
        );
    }

    [Fact]
    public void OverlappingRuntimeBlocksReportTheLowestId()
    {
        static SourceBlock Block(string id, string network) =>
            new(id, [network], "reason", Now.AddDays(1));

        AccessPolicySnapshot snapshot = Snapshot();
        var inside = IPAddress.Parse("198.51.100.1");

        snapshot.ReplaceRuntimeBlocks(
            [Block("b", "198.51.100.0/24"), Block("a", "198.51.100.0/25")],
            Now
        );
        Assert.Equal("a", snapshot.Blocks.Match(inside, Now).BlockId);

        snapshot.ReplaceRuntimeBlocks(
            [Block("a", "198.51.100.0/25"), Block("b", "198.51.100.0/24")],
            Now.AddSeconds(1)
        );
        Assert.Equal("a", snapshot.Blocks.Match(inside, Now).BlockId);
    }

    // A block expired at the refresh never matches again: the set does not
    // hold it, though the list that carries it is valid.
    [Fact]
    public void ARuntimeSetHoldsOnlyTheBlocksInForceAtItsRefresh()
    {
        AccessPolicySnapshot snapshot = Snapshot();

        snapshot.ReplaceRuntimeBlocks(
            [
                new SourceBlock("at", ["198.51.100.0/26"], "r", Now),
                new SourceBlock(
                    "before",
                    ["198.51.100.64/26"],
                    "r",
                    Now.AddDays(-1)
                ),
                new SourceBlock(
                    "tick",
                    ["198.51.100.128/26"],
                    "r",
                    Now.AddTicks(1)
                ),
                new SourceBlock("forever", ["198.51.100.192/26"], "r", null)
                {
                    Permanent = true,
                },
            ],
            Now
        );

        Assert.Equal(2, snapshot.Blocks.RuntimeCount);
        Assert.Equal(Now, snapshot.Blocks.RefreshedAt);
        Assert.Equal(
            "tick",
            snapshot
                .Blocks.Match(IPAddress.Parse("198.51.100.129"), Now)
                .BlockId
        );
        Assert.Equal(
            "forever",
            snapshot
                .Blocks.Match(IPAddress.Parse("198.51.100.193"), Now)
                .BlockId
        );
        Assert.Equal(
            AccessBlockStatus.None,
            snapshot.Blocks.Match(IPAddress.Parse("198.51.100.1"), Now).Status
        );
    }

    [Fact]
    public void TenantIdsAreOneToOneHundredTwentyEightCharacters()
    {
        AccessPolicyValidator.ValidateTenantId(new string('a', 128));
        AccessPolicyValidator.ValidateTenantId(" ");
        Assert.Equal(
            RuleCode,
            Fails(() => AccessPolicyValidator.ValidateTenantId(null)).Code
        );
        Assert.Equal(
            RuleCode,
            Fails(() => AccessPolicyValidator.ValidateTenantId("")).Code
        );
        Assert.Equal(
            RuleCode,
            Fails(() =>
                AccessPolicyValidator.ValidateTenantId(new string('a', 129))
            ).Code
        );
        Assert.Equal(
            RuleCode,
            Fails(() =>
                AccessPolicyValidator.ValidateTenantId("tenant-1\nx")
            ).Code
        );
        Assert.Equal(
            RuleCode,
            Fails(() =>
                AccessPolicyValidator.ValidateTenantId("tenant\u0000")
            ).Code
        );
        // Line and paragraph separators, bidirectional marks and controls,
        // zero-width characters and an astral tag character.
        foreach (
            string character in new[]
            {
                "\u2028",
                "\u2029",
                "\u200E",
                "\u202E",
                "\u2066",
                "\u200B",
                "\uFEFF",
                "\U000E0041",
            }
        )
        {
            Assert.Equal(
                RuleCode,
                Fails(() =>
                    AccessPolicyValidator.ValidateTenantId(
                        "tenant" + character + "1"
                    )
                ).Code
            );
        }
        AccessPolicyValidator.ValidateTenantId("t\u00E9nant-\U0001F600");
        Assert.Equal(
            RuleCode,
            Fails(() =>
                AccessPolicyValidator.ValidateTenantRules(
                    "",
                    [],
                    [],
                    [],
                    Options()
                )
            ).Code
        );
    }

    [Fact]
    public void TenantZonesAreEachValidatedAndUnique()
    {
        static string Refused(params TenantNetworkZone[] zones) =>
            Fails(() =>
                AccessPolicyValidator.ValidateTenantZones([.. zones], Options())
            ).Code;

        Assert.Equal(ZoneCode, Refused(TenantZone("Bad", "192.0.2.0/24")));
        Assert.Equal(ZoneCode, Refused(TenantZone("a", "192.0.2.1/24")));
        Assert.Equal(
            ZoneCode,
            Refused(
                TenantZone("a", "192.0.2.0/24"),
                TenantZone("a", "198.51.100.0/24")
            )
        );
    }

    [Fact]
    public void TenantRuleIdsAreUniqueAndReferencesNeedAZoneId()
    {
        Assert.Equal(
            RuleCode,
            Fails(() =>
                AccessPolicyValidator.ValidateTenantRules(
                    "t1",
                    [
                        Rule("r", AccessOutcome.Deny, AccessPoint.TenantEntry),
                        Rule("r", AccessOutcome.Deny, AccessPoint.StepUp),
                    ],
                    [],
                    [],
                    Options()
                )
            ).Code
        );
        Assert.Equal(
            RuleCode,
            Fails(() =>
                AccessPolicyValidator.ValidateTenantRules(
                    "t1",
                    [
                        Rule(
                            "r",
                            AccessOutcome.Deny,
                            AccessPoint.TenantEntry,
                            ZoneCondition.InsideZone
                        ),
                    ],
                    [],
                    [],
                    Options()
                )
            ).Code
        );
    }

    [Fact]
    public void ANamedRuleAgainstDefaultHostZonesIsARuleError()
    {
        Assert.Equal(
            RuleCode,
            Fails(() =>
                AccessPolicyValidator.ValidateHostRules(
                    [
                        Rule(
                            "r",
                            AccessOutcome.Deny,
                            zone: ZoneCondition.InsideZone,
                            zoneId: "office"
                        ),
                    ],
                    default,
                    Options()
                )
            ).Code
        );
    }

    [Fact]
    public void ATenantRuleMayNameAnyOfItsOwnZones()
    {
        AccessPolicyValidator.ValidateTenantRules(
            "t1",
            [
                Rule(
                    "r",
                    AccessOutcome.Deny,
                    AccessPoint.TenantEntry,
                    ZoneCondition.InsideZone,
                    "t:t1:a"
                ),
            ],
            [
                TenantZone("a", "192.0.2.0/24"),
                TenantZone("b", "198.51.100.0/24"),
            ],
            [],
            Options()
        );
    }

    [Fact]
    public void BlocksReadDefaultHostZonesAsNone()
    {
        AccessPolicyValidator.ValidateBlocks([], default, Options(), Now);
        AccessPolicyValidator.ValidateBlock(
            new SourceBlock("a", ["198.51.100.0/24"], "reason", Now.AddDays(1)),
            Now,
            default,
            Options()
        );
        Assert.Equal(
            0,
            StandingBlockSet.Create([], default, Options()).RangeCount
        );
    }

    private sealed class TokenResolver(Action<CancellationToken> wait)
        : ICountryResolver
    {
        public ValueTask<string?> ResolveAsync(
            IPAddress address,
            CancellationToken cancellationToken
        )
        {
            wait(cancellationToken);
            return ValueTask.FromResult<string?>(null);
        }
    }
}
