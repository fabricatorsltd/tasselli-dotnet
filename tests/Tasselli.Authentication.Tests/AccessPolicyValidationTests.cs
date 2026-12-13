using System.Collections.Immutable;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
using static Tasselli.Integrations.Tests.AccessPolicyTestSupport;

namespace Tasselli.Integrations.Tests;

public sealed class AccessPolicyValidationTests
{
    private const string ZoneCode = "Authentication.InvalidNetworkZone";
    private const string RuleCode = "Authentication.InvalidAccessRule";

    [Theory]
    [InlineData("203.0.113.0/24")]
    [InlineData("203.0.0.0/16")]
    [InlineData("203.0.113.7")]
    [InlineData("2001:db8:1200::/48")]
    [InlineData("2001:db8:1200:1::/64")]
    [InlineData("2001:db8:1200::1")]
    public void AValidNetworkIsAccepted(string network)
    {
        AccessPolicyValidator.ValidateHostZones(
            [Zone("office", network)],
            Options()
        );
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("::/0")]
    [InlineData("203.0.0.0/15")]
    [InlineData("2001:db8::/47")]
    [InlineData("203.0.113.1/24")]
    [InlineData("203.0.113.0/33")]
    [InlineData("::ffff:203.0.113.0/120")]
    [InlineData("fe80::1%1")]
    [InlineData("not-a-network")]
    [InlineData("")]
    public void AnInvalidOrTooWideNetworkIsRefused(string network)
    {
        StrongAuthenticationException error = Fails(() =>
            AccessPolicyValidator.ValidateHostZones(
                [Zone("office", network)],
                Options()
            )
        );

        Assert.Equal(ZoneCode, error.Code);
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("::/0")]
    [InlineData("203.0.0.0/7")]
    [InlineData("2001::/31")]
    public void AllowWideZonesStillRefusesTheWholeInternetAndAnythingWiderThanItsFloor(
        string network
    )
    {
        Assert.Equal(
            ZoneCode,
            Fails(() =>
                AccessPolicyValidator.ValidateHostZones(
                    [Zone("office", network)],
                    new AccessValidationOptions { AllowWideZones = true }
                )
            ).Code
        );
    }

    [Theory]
    [InlineData("203.0.0.0/8")]
    [InlineData("2001::/32")]
    public void AllowWideZonesAdmitsTheWiderFloor(string network)
    {
        AccessValidationOptions wide = new() { AllowWideZones = true };

        AccessPolicyValidator.ValidateHostZones(
            [Zone("office", network)],
            wide
        );
        Assert.Equal(
            ZoneCode,
            Fails(() =>
                AccessPolicyValidator.ValidateHostZones(
                    [Zone("office", network)],
                    Options()
                )
            ).Code
        );
    }

    [Theory]
    [InlineData("10.1.0.0/16")]
    [InlineData("172.16.0.0/16")]
    [InlineData("172.31.0.0/16")]
    [InlineData("192.168.1.0/24")]
    [InlineData("100.64.0.0/16")]
    [InlineData("127.0.0.0/16")]
    [InlineData("169.254.0.0/16")]
    [InlineData("::1")]
    [InlineData("fe80::/64")]
    [InlineData("fd00:1234::/48")]
    [InlineData("64:ff9b::/96")]
    [InlineData("64:ff9b::c000:200")]
    [InlineData("2002:c000:200::/48")]
    public void PrivateCgnatUlaNat64And6to4RangesNeedAllowPrivateRanges(
        string network
    )
    {
        Assert.Equal(
            ZoneCode,
            Fails(() =>
                AccessPolicyValidator.ValidateHostZones(
                    [Zone("office", network)],
                    Options()
                )
            ).Code
        );

        AccessPolicyValidator.ValidateHostZones(
            [Zone("office", network)],
            new AccessValidationOptions { AllowPrivateRanges = true }
        );
    }

    [Fact]
    public void AWideZoneThatContainsAPrivateRangeIsRefusedByOverlapNotOnlyByEquality()
    {
        AccessValidationOptions wide = new() { AllowWideZones = true };

        Assert.Equal(
            ZoneCode,
            Fails(() =>
                AccessPolicyValidator.ValidateHostZones(
                    [Zone("office", "172.0.0.0/8")],
                    wide
                )
            ).Code
        );
        Assert.Equal(
            ZoneCode,
            Fails(() =>
                AccessPolicyValidator.ValidateHostZones(
                    [Zone("office", "64:ff9b::/48")],
                    new AccessValidationOptions { AllowWideZones = false }
                )
            ).Code
        );
    }

    [Fact]
    public void AZoneOverlappingAnInfrastructureNetworkIsRefusedInBothDirections()
    {
        AccessValidationOptions options = new()
        {
            InfrastructureNetworks = ["203.0.113.0/24"],
        };

        foreach (string network in new[] { "203.0.113.0/24", "203.0.0.0/16" })
        {
            Assert.Equal(
                ZoneCode,
                Fails(() =>
                    AccessPolicyValidator.ValidateHostZones(
                        [Zone("office", network)],
                        options
                    )
                ).Code
            );
        }
        AccessPolicyValidator.ValidateHostZones(
            [Zone("office", "198.51.100.0/24")],
            options
        );
    }

    [Fact]
    public void ZoneIdsAndNamesFollowTheLimits()
    {
        foreach (
            string id in new[]
            {
                "",
                "Office",
                "main:office",
                "office_1",
                new string('a', 65),
            }
        )
        {
            Assert.Equal(
                ZoneCode,
                Fails(() =>
                    AccessPolicyValidator.ValidateHostZones(
                        [new NetworkZone(id, "Office", ["203.0.113.0/24"])],
                        Options()
                    )
                ).Code
            );
        }
        AccessPolicyValidator.ValidateHostZones(
            [
                new NetworkZone(
                    new string('a', 64),
                    new string('n', 80),
                    ["203.0.113.0/24"]
                ),
            ],
            Options()
        );
        foreach (
            string name in new[] { "", " ", "bad\nname", new string('n', 81) }
        )
        {
            Assert.Equal(
                ZoneCode,
                Fails(() =>
                    AccessPolicyValidator.ValidateHostZones(
                        [new NetworkZone("office", name, ["203.0.113.0/24"])],
                        Options()
                    )
                ).Code
            );
        }
    }

    [Fact]
    public void ZoneCountsAreLimited()
    {
        ImmutableArray<NetworkZone> many =
        [
            .. Enumerable
                .Range(0, 33)
                .Select(i => Zone("z" + i, "203.0.113.0/24")),
        ];
        AccessPolicyValidator.ValidateHostZones([.. many.Take(32)], Options());
        Assert.Equal(
            ZoneCode,
            Fails(() =>
                AccessPolicyValidator.ValidateHostZones(many, Options())
            ).Code
        );

        ImmutableArray<string> networks =
        [
            .. Enumerable.Range(0, 65).Select(i => "203.0." + i + ".0/24"),
        ];
        AccessPolicyValidator.ValidateHostZones(
            [new NetworkZone("office", "Office", [.. networks.Take(64)])],
            Options()
        );
        Assert.Equal(
            ZoneCode,
            Fails(() =>
                AccessPolicyValidator.ValidateHostZones(
                    [new NetworkZone("office", "Office", networks)],
                    Options()
                )
            ).Code
        );
        Assert.Equal(
            ZoneCode,
            Fails(() =>
                AccessPolicyValidator.ValidateHostZones(
                    [new NetworkZone("office", "Office", [])],
                    Options()
                )
            ).Code
        );
        Assert.Equal(
            ZoneCode,
            Fails(() =>
                AccessPolicyValidator.ValidateHostZones(
                    [
                        Zone("office", "203.0.113.0/24"),
                        Zone("office", "198.51.100.0/24"),
                    ],
                    Options()
                )
            ).Code
        );
    }

    [Fact]
    public void TenantZonesAreLimitedToSixteenAndNeverReferable()
    {
        ImmutableArray<TenantNetworkZone> many =
        [
            .. Enumerable
                .Range(0, 17)
                .Select(i => TenantZone("z" + i, "203.0.113.0/24")),
        ];
        AccessPolicyValidator.ValidateTenantZones(
            [.. many.Take(16)],
            Options()
        );
        Assert.Equal(
            ZoneCode,
            Fails(() =>
                AccessPolicyValidator.ValidateTenantZones(many, Options())
            ).Code
        );
        Assert.Equal(
            ZoneCode,
            Fails(() =>
                AccessPolicyValidator.ValidateTenantZones(
                    [
                        new TenantNetworkZone(
                            Zone("t", "203.0.113.0/24", referable: true),
                            false
                        ),
                    ],
                    Options()
                )
            ).Code
        );
    }

    [Fact]
    public void ADefaultArrayIsRefusedEverywhere()
    {
        Assert.Equal(
            ZoneCode,
            Fails(() =>
                AccessPolicyValidator.ValidateHostZones(default, Options())
            ).Code
        );
        Assert.Equal(
            RuleCode,
            Fails(() =>
                AccessPolicyValidator.ValidateHostRules(default, [], Options())
            ).Code
        );
        Assert.Equal(
            RuleCode,
            Fails(() =>
                AccessPolicyValidator.ValidateHostRules(
                    [
                        Rule("r", AccessOutcome.Deny) with
                        {
                            SubjectRoles = default,
                        },
                    ],
                    [],
                    Options()
                )
            ).Code
        );
    }

    [Fact]
    public void RuleShapeIsValidated()
    {
        NetworkZone[] zones = [Zone("office", "203.0.113.0/24")];

        void Refused(AccessRule rule) =>
            Assert.Equal(
                RuleCode,
                Fails(() =>
                    AccessPolicyValidator.ValidateHostRules(
                        [rule],
                        [.. zones],
                        Options()
                    )
                ).Code
            );

        Refused(Rule("", AccessOutcome.Deny));
        Refused(Rule("Rule", AccessOutcome.Deny));
        Refused(Rule("a:b", AccessOutcome.Deny));
        Refused(Rule("r", AccessOutcome.Deny, AccessPoint.None));
        Refused(Rule("r", AccessOutcome.Deny, (AccessPoint)64));
        Refused(Rule("r", (AccessOutcome)9, AccessPoint.Login));
        Refused(Rule("r", AccessOutcome.Deny, zone: (ZoneCondition)9));
        Refused(Rule("r", AccessOutcome.Deny, zone: ZoneCondition.InsideZone));
        Refused(
            Rule(
                "r",
                AccessOutcome.Deny,
                zone: ZoneCondition.InsideZone,
                zoneId: "ghost"
            )
        );
        Refused(
            Rule(
                "r",
                AccessOutcome.Deny,
                zone: ZoneCondition.OutsideAll,
                zoneId: "office"
            )
        );
        Refused(
            Rule(
                "r",
                AccessOutcome.Deny,
                zone: ZoneCondition.InsideZone,
                zoneId: "t:x:office"
            )
        );
        Refused(
            Rule("r", AccessOutcome.Deny) with
            {
                Methods = (LoginMethods)64,
            }
        );

        AccessPolicyValidator.ValidateHostRules(
            [
                Rule(
                    "r1",
                    AccessOutcome.Deny,
                    zone: ZoneCondition.OutsideZone,
                    zoneId: "office"
                ),
                Rule(
                    "r2",
                    AccessOutcome.RequireMultiFactor,
                    AccessPoint.Login | AccessPoint.Refresh
                ),
            ],
            [.. zones],
            Options()
        );
    }

    [Fact]
    public void AnonymousRulesMayOnlyDeny()
    {
        AccessPolicyValidator.ValidateHostRules(
            [
                Rule(
                    "r",
                    AccessOutcome.Deny,
                    AccessPoint.Anonymous | AccessPoint.Login
                ),
            ],
            [],
            Options()
        );
        foreach (
            AccessOutcome outcome in new[]
            {
                AccessOutcome.Allow,
                AccessOutcome.RequireMultiFactor,
            }
        )
        {
            Assert.Equal(
                RuleCode,
                Fails(() =>
                    AccessPolicyValidator.ValidateHostRules(
                        [Rule("r", outcome, AccessPoint.Anonymous)],
                        [],
                        Options()
                    )
                ).Code
            );
        }
        Assert.Equal(
            RuleCode,
            Fails(() =>
                AccessPolicyValidator.ValidateHostRules(
                    [
                        Rule(
                            "r",
                            AccessOutcome.RequireFreshStepUp,
                            AccessPoint.Anonymous | AccessPoint.StepUp,
                            age: TimeSpan.FromMinutes(1)
                        ),
                    ],
                    [],
                    Options()
                )
            ).Code
        );
    }

    [Fact]
    public void MethodsAreRefusedOutsideLogin()
    {
        AccessPolicyValidator.ValidateHostRules(
            [
                Rule(
                    "r",
                    AccessOutcome.RequireMultiFactor,
                    AccessPoint.Login,
                    methods: LoginMethods.Password | LoginMethods.EmailLink
                ),
            ],
            [],
            Options()
        );
        foreach (
            AccessPoint points in new[]
            {
                AccessPoint.Refresh,
                AccessPoint.Login | AccessPoint.Refresh,
                AccessPoint.StepUp,
                AccessPoint.TenantEntry,
            }
        )
        {
            Assert.Equal(
                RuleCode,
                Fails(() =>
                    AccessPolicyValidator.ValidateHostRules(
                        [
                            Rule(
                                "r",
                                AccessOutcome.Deny,
                                points,
                                methods: LoginMethods.Password
                            ),
                        ],
                        [],
                        Options()
                    )
                ).Code
            );
        }
    }

    [Fact]
    public void StepUpAgeBelongsToRequireFreshStepUpAndStaysInBounds()
    {
        AccessValidationOptions options = new()
        {
            MaximumStepUpAge = TimeSpan.FromMinutes(10),
        };

        static AccessRule Fresh(TimeSpan? age) =>
            Rule(
                "r",
                AccessOutcome.RequireFreshStepUp,
                AccessPoint.StepUp,
                age: age
            );

        AccessPolicyValidator.ValidateHostRules(
            [Fresh(TimeSpan.FromSeconds(30))],
            [],
            options
        );
        AccessPolicyValidator.ValidateHostRules(
            [Fresh(TimeSpan.FromMinutes(10))],
            [],
            options
        );
        foreach (
            TimeSpan? age in new TimeSpan?[]
            {
                null,
                TimeSpan.FromSeconds(29),
                TimeSpan.FromMinutes(10) + TimeSpan.FromTicks(1),
            }
        )
        {
            Assert.Equal(
                RuleCode,
                Fails(() =>
                    AccessPolicyValidator.ValidateHostRules(
                        [Fresh(age)],
                        [],
                        options
                    )
                ).Code
            );
        }
        Assert.Equal(
            RuleCode,
            Fails(() =>
                AccessPolicyValidator.ValidateHostRules(
                    [
                        Rule(
                            "r",
                            AccessOutcome.Deny,
                            AccessPoint.StepUp,
                            age: TimeSpan.FromMinutes(1)
                        ),
                    ],
                    [],
                    options
                )
            ).Code
        );
    }

    [Fact]
    public void RoleListsFollowTheMfaRoleLimits()
    {
        string[] fifty = [.. Enumerable.Range(0, 50).Select(i => "role" + i)];
        AccessPolicyValidator.ValidateHostRules(
            [Rule("r", AccessOutcome.Deny, subjectRoles: fifty)],
            [],
            Options()
        );
        foreach (
            string[] roles in new string[][]
            {
                [.. fifty, "extra"],
                [""],
                ["bad\trole"],
                [new string('x', 129)],
            }
        )
        {
            Assert.Equal(
                RuleCode,
                Fails(() =>
                    AccessPolicyValidator.ValidateHostRules(
                        [Rule("r", AccessOutcome.Deny, subjectRoles: roles)],
                        [],
                        Options()
                    )
                ).Code
            );
        }
    }

    [Fact]
    public void RuleCountsAndDuplicateIdsAreRefused()
    {
        ImmutableArray<AccessRule> sixtyFive =
        [
            .. Enumerable
                .Range(0, 65)
                .Select(i => Rule("r" + i, AccessOutcome.Deny)),
        ];
        AccessPolicyValidator.ValidateHostRules(
            [.. sixtyFive.Take(64)],
            [],
            Options()
        );
        Assert.Equal(
            RuleCode,
            Fails(() =>
                AccessPolicyValidator.ValidateHostRules(
                    sixtyFive,
                    [],
                    Options()
                )
            ).Code
        );
        Assert.Equal(
            RuleCode,
            Fails(() =>
                AccessPolicyValidator.ValidateHostRules(
                    [
                        Rule("r", AccessOutcome.Deny),
                        Rule("r", AccessOutcome.RequireMultiFactor),
                    ],
                    [],
                    Options()
                )
            ).Code
        );

        ImmutableArray<AccessRule> thirtyThree =
        [
            .. Enumerable
                .Range(0, 33)
                .Select(i =>
                    Rule("r" + i, AccessOutcome.Deny, AccessPoint.TenantEntry)
                ),
        ];
        AccessPolicyValidator.ValidateTenantRules(
            "t1",
            [.. thirtyThree.Take(32)],
            [],
            [],
            Options()
        );
        Assert.Equal(
            RuleCode,
            Fails(() =>
                AccessPolicyValidator.ValidateTenantRules(
                    "t1",
                    thirtyThree,
                    [],
                    [],
                    Options()
                )
            ).Code
        );
    }

    [Fact]
    public void ATenantRuleAtLoginOrAnonymousIsRefused()
    {
        foreach (
            AccessPoint points in new[]
            {
                AccessPoint.Login,
                AccessPoint.Anonymous,
                AccessPoint.Login | AccessPoint.TenantEntry,
                AccessPoint.Anonymous | AccessPoint.StepUp,
            }
        )
        {
            Assert.Equal(
                RuleCode,
                Fails(() =>
                    AccessPolicyValidator.ValidateTenantRules(
                        "t1",
                        [Rule("r", AccessOutcome.Deny, points)],
                        [],
                        [],
                        Options()
                    )
                ).Code
            );
        }
        AccessPolicyValidator.ValidateTenantRules(
            "t1",
            [
                Rule(
                    "r",
                    AccessOutcome.RequireMultiFactor,
                    AccessPoint.TenantEntry
                        | AccessPoint.StepUp
                        | AccessPoint.Refresh
                ),
            ],
            [],
            [],
            Options()
        );
    }

    [Fact]
    public void TenantRolesNeedATenantPoint()
    {
        Assert.Equal(
            RuleCode,
            Fails(() =>
                AccessPolicyValidator.ValidateHostRules(
                    [
                        Rule(
                            "r",
                            AccessOutcome.Deny,
                            AccessPoint.Login,
                            tenantRoles: ["owner"]
                        ),
                    ],
                    [],
                    Options()
                )
            ).Code
        );
        AccessPolicyValidator.ValidateHostRules(
            [
                Rule(
                    "r",
                    AccessOutcome.Deny,
                    AccessPoint.TenantEntry,
                    tenantRoles: ["owner"]
                ),
            ],
            [],
            Options()
        );
    }

    [Fact]
    public void TenantRulesReferenceOwnZonesAndReferableHostZonesOnly()
    {
        NetworkZone[] host =
        [
            Zone("shared", "203.0.113.0/24", referable: true),
            Zone("private", "198.51.100.0/24"),
        ];
        ImmutableArray<TenantNetworkZone> own =
        [
            TenantZone("desk", "192.0.2.0/24"),
        ];

        void Valid(string reference) =>
            AccessPolicyValidator.ValidateTenantRules(
                "t1",
                [
                    Rule(
                        "r",
                        AccessOutcome.Deny,
                        AccessPoint.TenantEntry,
                        ZoneCondition.OutsideZone,
                        reference
                    ),
                ],
                own,
                [.. host],
                Options()
            );

        StrongAuthenticationException Invalid(string reference) =>
            Fails(() => Valid(reference));

        Valid("shared");
        Valid("t:t1:desk");
        Assert.Equal(RuleCode, Invalid("t:t2:desk").Code);
        Assert.Equal(RuleCode, Invalid("t:t1:ghost").Code);
        Assert.Equal(RuleCode, Invalid("b:shared").Code);
        Assert.Equal(RuleCode, Invalid("desk").Code);
    }

    [Fact]
    public void AnUnknownHostZoneAndAnUnmarkedOneGiveTheSameError()
    {
        NetworkZone[] host = [Zone("private", "198.51.100.0/24")];

        StrongAuthenticationException Refuse(string reference) =>
            Fails(() =>
                AccessPolicyValidator.ValidateTenantRules(
                    "t1",
                    [
                        Rule(
                            "r",
                            AccessOutcome.Deny,
                            AccessPoint.TenantEntry,
                            ZoneCondition.InsideZone,
                            reference
                        ),
                    ],
                    [],
                    [.. host],
                    Options()
                )
            );

        StrongAuthenticationException unmarked = Refuse("private");
        StrongAuthenticationException unknown = Refuse("does-not-exist");

        Assert.Equal(unknown.Code, unmarked.Code);
        Assert.Equal(unknown.Message, unmarked.Message);
        Assert.Equal(unknown.GetType(), unmarked.GetType());
        Assert.Equal(unknown.RetryAfterSeconds, unmarked.RetryAfterSeconds);
    }

    [Fact]
    public void ATenantIdWithColonsIsSplitAtTheLastColon()
    {
        Assert.True(
            AccessZoneReferences.TryParseTenant(
                "t:a:b:zone",
                out string tenant,
                out string zone
            )
        );
        Assert.Equal("a:b", tenant);
        Assert.Equal("zone", zone);
        Assert.Equal("t:a:b:zone", AccessZoneReferences.Tenant("a:b", "zone"));
        Assert.False(AccessZoneReferences.TryParseTenant("zone", out _, out _));
        Assert.False(
            AccessZoneReferences.TryParseTenant("t:zone", out _, out _)
        );
        Assert.False(AccessZoneReferences.TryParseTenant("t:a:", out _, out _));
        Assert.False(AccessZoneReferences.TryParseTenant("t::z", out _, out _));

        ImmutableArray<TenantNetworkZone> own =
        [
            TenantZone("zone", "192.0.2.0/24"),
        ];
        AccessRule rule = Rule(
            "r",
            AccessOutcome.Deny,
            AccessPoint.TenantEntry,
            ZoneCondition.InsideZone,
            "t:a:b:zone"
        );

        AccessPolicyValidator.ValidateTenantRules(
            "a:b",
            [rule],
            own,
            [],
            Options()
        );
        // Tenant "a" does not own a zone named "b:zone", and "a:b" is not "a".
        Assert.Equal(
            RuleCode,
            Fails(() =>
                AccessPolicyValidator.ValidateTenantRules(
                    "a",
                    [rule],
                    own,
                    [],
                    Options()
                )
            ).Code
        );
    }

    [Fact]
    public void ATenantSnapshotWhoseHostZoneLostItsMarkerIsInvalid()
    {
        AccessRule rule = Rule(
            "r",
            AccessOutcome.Deny,
            AccessPoint.TenantEntry,
            ZoneCondition.InsideZone,
            "shared"
        );
        AccessTenantPolicy policy = new([], [rule], null);
        AccessPolicySnapshot marked = Snapshot([
            Zone("shared", "203.0.113.0/24", referable: true),
        ]);
        AccessPolicySnapshot unmarked = Snapshot([
            Zone("shared", "203.0.113.0/24"),
        ]);

        Assert.NotNull(AccessTenantSnapshot.Create("t1", policy, marked));
        Assert.Equal(
            RuleCode,
            Fails(() =>
                AccessTenantSnapshot.Create("t1", policy, unmarked)
            ).Code
        );
    }

    [Fact]
    public void ABlockAcceptsAnIpv4AddressAndAnIpv6SixtyFourOrWider()
    {
        foreach (
            string network in new[]
            {
                "198.51.100.7",
                "198.51.100.0/24",
                "2001:db8:1200::/48",
                "2001:db8:1200:1::/64",
            }
        )
        {
            AccessPolicyValidator.ValidateBlock(
                Block("b", network),
                Now,
                [],
                Options()
            );
        }
    }

    [Theory]
    [InlineData("2001:db8:1200:1::/65")]
    [InlineData("2001:db8:1200:1::1")]
    [InlineData("2001:db8:1200:1:2:3:4:5/128")]
    [InlineData("198.51.0.0/15")]
    [InlineData("2001:db8::/47")]
    [InlineData("0.0.0.0/0")]
    public void ABlockRefusesAnIpv6NarrowerThanSixtyFourAndTooWideNetworks(
        string network
    )
    {
        Assert.Equal(
            ZoneCode,
            Fails(() =>
                AccessPolicyValidator.ValidateBlock(
                    Block("b", network),
                    Now,
                    [],
                    Options()
                )
            ).Code
        );
    }

    [Fact]
    public void ABlockRefusesOverlapWithHostZonesBffPeersAndInfrastructure()
    {
        AccessValidationOptions options = new()
        {
            BffPeers = ["192.0.2.0/24"],
            InfrastructureNetworks = ["203.0.113.0/24"],
        };
        NetworkZone[] zones = [Zone("office", "198.51.100.0/24")];

        foreach (
            string network in new[]
            {
                "198.51.100.9",
                "198.51.0.0/16",
                "192.0.2.5",
                "203.0.113.0/24",
                "203.0.0.0/16",
            }
        )
        {
            Assert.Equal(
                ZoneCode,
                Fails(() =>
                    AccessPolicyValidator.ValidateBlock(
                        Block("b", network),
                        Now,
                        [.. zones],
                        options
                    )
                ).Code
            );
        }
        AccessPolicyValidator.ValidateBlock(
            Block("b", "192.0.3.0/24"),
            Now,
            [.. zones],
            options
        );
    }

    [Fact]
    public void ABlockExpiryIsRequiredFutureAndAtMostNinetyDays()
    {
        void Valid(SourceBlock block) =>
            AccessPolicyValidator.ValidateBlock(block, Now, [], Options());

        void Invalid(SourceBlock block) =>
            Assert.Equal(ZoneCode, Fails(() => Valid(block)).Code);

        Valid(
            Block("b", "198.51.100.0/24") with
            {
                ExpiresAt = Now.AddDays(90),
            }
        );
        Valid(
            Block("b", "198.51.100.0/24") with
            {
                ExpiresAt = Now.AddSeconds(1),
            }
        );
        Invalid(
            Block("b", "198.51.100.0/24") with
            {
                ExpiresAt = Now.AddDays(90).AddTicks(1),
            }
        );
        Invalid(Block("b", "198.51.100.0/24") with { ExpiresAt = Now });
        Invalid(
            Block("b", "198.51.100.0/24") with
            {
                ExpiresAt = Now.AddSeconds(-1),
            }
        );
        Invalid(Block("b", "198.51.100.0/24") with { ExpiresAt = null });
        Valid(
            Block("b", "198.51.100.0/24") with
            {
                ExpiresAt = null,
                Permanent = true,
            }
        );
        Invalid(Block("b", "198.51.100.0/24") with { Permanent = true });
    }

    [Fact]
    public void ABlockIdReasonAndCountsAreValidated()
    {
        void Invalid(SourceBlock block) =>
            Assert.Equal(
                ZoneCode,
                Fails(() =>
                    AccessPolicyValidator.ValidateBlock(
                        block,
                        Now,
                        [],
                        Options()
                    )
                ).Code
            );

        Invalid(Block("B", "198.51.100.0/24"));
        Invalid(Block("a:b", "198.51.100.0/24"));
        Invalid(Block("b", "198.51.100.0/24") with { Reason = "" });
        Invalid(
            Block("b", "198.51.100.0/24") with
            {
                Reason = new string('r', 201),
            }
        );
        Invalid(Block("b", "198.51.100.0/24") with { Reason = "line\nbreak" });
        Invalid(Block("b", "198.51.100.0/24") with { Networks = [] });
        Invalid(
            Block("b", "198.51.100.0/24") with
            {
                Networks =
                [
                    .. Enumerable
                        .Range(0, 65)
                        .Select(i => "203.0." + i + ".0/24"),
                ],
            }
        );
        AccessPolicyValidator.ValidateBlock(
            Block("b", "198.51.100.0/24") with
            {
                Reason = new string('r', 200),
                Networks =
                [
                    .. Enumerable
                        .Range(0, 64)
                        .Select(i => "203.0." + i + ".0/24"),
                ],
            },
            Now,
            [],
            Options()
        );
    }

    [Fact]
    public void AtMostTwoHundredFiftySixRuntimeBlocksWithUniqueIds()
    {
        ImmutableArray<SourceBlock> many =
        [
            .. Enumerable
                .Range(0, 257)
                .Select(i => Block("b" + i, "198.51.100.0/24")),
        ];
        AccessPolicyValidator.ValidateBlocks(
            [.. many.Take(256)],
            [],
            Options(),
            Now
        );
        Assert.Equal(
            ZoneCode,
            Fails(() =>
                AccessPolicyValidator.ValidateBlocks(many, [], Options(), Now)
            ).Code
        );
        // A block whose expiry has passed no longer matches, so it leaves
        // room for a new one until it is purged.
        AccessPolicyValidator.ValidateBlocks(
            [
                .. many.Take(256),
                .. Enumerable
                    .Range(0, 256)
                    .Select(i =>
                        Block("old" + i, "198.51.100.0/24") with
                        {
                            ExpiresAt = Now.AddDays(-1),
                        }
                    ),
            ],
            [],
            Options(),
            Now
        );
        Assert.Equal(
            ZoneCode,
            Fails(() =>
                AccessPolicyValidator.ValidateBlocks(
                    [
                        Block("b", "198.51.100.0/24"),
                        Block("b", "203.0.113.0/24"),
                    ],
                    [],
                    Options(),
                    Now
                )
            ).Code
        );
        // A snapshot keeps a block whose expiry just passed until it is deleted.
        AccessPolicyValidator.ValidateBlocks(
            [
                Block("b", "198.51.100.0/24") with
                {
                    ExpiresAt = Now.AddDays(-1),
                },
            ],
            [],
            Options(),
            Now
        );
    }

    [Fact]
    public void CountryListsAreUppercaseTwoLetterCodesUpToTwoHundredFifty()
    {
        AccessPolicyValidator.ValidateCountries(
            Countries(["IT", "DE"], ["FR"])
        );
        string[] codes =
        [
            .. Enumerable
                .Range(0, 250)
                .Select(i =>
                    $"{(char)('A' + i / 26 % 10)}{(char)('A' + i % 26)}"
                ),
        ];
        AccessPolicyValidator.ValidateCountries(Countries(codes));
        Assert.Equal(
            RuleCode,
            Fails(() =>
                AccessPolicyValidator.ValidateCountries(
                    Countries([.. codes, "ZZ"])
                )
            ).Code
        );
        foreach (string code in new[] { "it", "ITA", "I", "1A", "", "I " })
        {
            Assert.Equal(
                RuleCode,
                Fails(() =>
                    AccessPolicyValidator.ValidateCountries(Countries([code]))
                ).Code
            );
            Assert.Equal(
                RuleCode,
                Fails(() =>
                    AccessPolicyValidator.ValidateCountries(
                        Countries(null, [code])
                    )
                ).Code
            );
        }
        Assert.Equal(
            RuleCode,
            Fails(() =>
                AccessPolicyValidator.ValidateCountries(
                    new CountryConditions(default, [])
                )
            ).Code
        );
    }

    [Fact]
    public void TheOverlappingBlocksAreTheValidOnesWithANetworkInsideAZone()
    {
        List<string> ids = AccessPolicyValidator.OverlappingBlockIds(
            [
                null!,
                new SourceBlock("no-networks", default, "reason", Now),
                Block("Not An Id", "198.51.100.0/25"),
                new SourceBlock(
                    "one-of-two",
                    ["203.0.113.0/24", "198.51.100.128/25"],
                    "reason",
                    Now.AddDays(1)
                ),
                Block("outside", "203.0.114.0/24"),
                // Narrower than a /64, so not a block network at all.
                Block("narrow", "2001:db8:1200::1/128"),
                Block("wide-v6", "2001:db8:1200::/64"),
            ],
            [
                Zone("office", "198.51.100.0/24"),
                Zone("v6", "2001:db8:1200::/48"),
            ],
            Options()
        );

        Assert.Equal(["one-of-two", "wide-v6"], ids);
    }

    [Fact]
    public void ADanglingReferenceIsANamedZoneThatNoLongerResolves()
    {
        AccessRule gone = Rule(
            "gone",
            AccessOutcome.Deny,
            zone: ZoneCondition.InsideZone,
            zoneId: "gone"
        );
        ImmutableArray<NetworkZone> host =
        [
            Zone("hq", "203.0.113.0/24", referable: true),
        ];
        ImmutableArray<TenantNetworkZone> tenant =
        [
            TenantZone("lab", "198.51.100.0/24"),
        ];

        Assert.True(
            AccessPolicyValidator.HasDanglingReference(
                "t1",
                [gone],
                tenant,
                host
            )
        );
        // A list that is missing says nothing.
        Assert.False(
            AccessPolicyValidator.HasDanglingReference(
                "t1",
                default,
                tenant,
                host
            )
        );
        Assert.False(
            AccessPolicyValidator.HasDanglingReference(
                "t1",
                [gone],
                default,
                host
            )
        );
        Assert.False(
            AccessPolicyValidator.HasDanglingReference(
                "t1",
                [gone],
                tenant,
                default
            )
        );
        // A rule that names no zone is not a dangling reference, whatever
        // else is wrong with it.
        Assert.False(
            AccessPolicyValidator.HasDanglingReference(
                "t1",
                [
                    null!,
                    Rule("any", AccessOutcome.Deny, zoneId: "gone"),
                    Rule(
                        "unnamed",
                        AccessOutcome.Deny,
                        zone: ZoneCondition.InsideZone
                    ),
                ],
                tenant,
                host
            )
        );
    }

    private static SourceBlock Block(string id, string network) =>
        new(id, [network], "reason", Now.AddDays(1));
}
