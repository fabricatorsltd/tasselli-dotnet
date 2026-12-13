using System.Collections.Immutable;
using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using static Tasselli.Integrations.Tests.AccessPolicyTestSupport;

namespace Tasselli.Integrations.Tests;

// The options of the remembered factor and the relaxation settings of
// RFC 0002: every bound and start failure, and the zone set and fingerprints
// the snapshot carries.
public sealed class RememberedFactorOptionsTests
{
    private const string ZoneFailure =
        "The access policy is invalid (Authentication.InvalidNetworkZone)";

    private const string StoreFailure =
        "Register an IRememberedFactorStore, for example with AddTasselliAccessStore: RememberedFactor needs one.";

    private const string LifetimeFailure =
        "RememberedFactor.Lifetime must be between 1 hour and 30 days.";

    private static readonly NetworkZone Office = new(
        "office",
        "Office",
        ["198.51.100.0/24"]
    );

    private static readonly NetworkZone Branch = new(
        "branch",
        "Branch",
        ["203.0.113.0/24"]
    );

    [Theory]
    [InlineData("ack", "RememberedFactor needs AcknowledgeWeakerLogin = true")]
    [InlineData(
        "no-zones",
        "RememberedFactor.Zones needs at least one host zone id, or AnyNetwork."
    )]
    [InlineData(
        "default-zones",
        "RememberedFactor.Zones needs at least one host zone id, or AnyNetwork."
    )]
    [InlineData("lifetime-zero", LifetimeFailure)]
    [InlineData("lifetime-negative", LifetimeFailure)]
    [InlineData("lifetime-59-minutes", LifetimeFailure)]
    [InlineData("lifetime-one-tick-short", LifetimeFailure)]
    [InlineData("lifetime-one-tick-over", LifetimeFailure)]
    [InlineData("lifetime-year", LifetimeFailure)]
    [InlineData(
        "maximum-zero",
        "RememberedFactor.MaximumPerSubject must be between 1 and 20."
    )]
    [InlineData(
        "maximum-negative",
        "RememberedFactor.MaximumPerSubject must be between 1 and 20."
    )]
    [InlineData(
        "maximum-21",
        "RememberedFactor.MaximumPerSubject must be between 1 and 20."
    )]
    [InlineData(
        "roles-51",
        "RememberedFactor.ExcludedRoles holds at most 50 roles"
    )]
    [InlineData(
        "roles-blank",
        "RememberedFactor.ExcludedRoles holds at most 50 roles"
    )]
    [InlineData(
        "roles-long",
        "RememberedFactor.ExcludedRoles holds at most 50 roles"
    )]
    [InlineData(
        "roles-control",
        "RememberedFactor.ExcludedRoles holds at most 50 roles"
    )]
    [InlineData(
        "roles-default",
        "RememberedFactor.ExcludedRoles holds at most 50 roles"
    )]
    public async Task AnInvalidOptionFailsAtStartWithItsOwnMessage(
        string change,
        string message
    )
    {
        OptionsValidationException failure = await FailureAsync(
            Configure(options => Apply(change, options))
        );

        // One option, one failure: the others do not pile on.
        string only = Assert.Single(failure.Failures);
        Assert.Contains(message, only, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AnyNetworkWithoutItsAcknowledgementFailsAtStart()
    {
        OptionsValidationException failure = await FailureAsync(
            Configure(options =>
            {
                options.AnyNetwork = true;
                options.AcknowledgeAnyNetworkLogin = false;
            })
        );

        Assert.Contains(
            "RememberedFactor.AnyNetwork needs AcknowledgeAnyNetworkLogin = true",
            Assert.Single(failure.Failures),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AnyNetworkMayListNoZoneButNeverWithoutItsAcknowledgement()
    {
        // Empty zones are refused without AnyNetwork: that is the
        // "no-zones" case above. With it, and the acknowledgement, they start.
        await using var host = new AccessGateHost();
        await host.StartAsync(
            Configure(options =>
            {
                options.AnyNetwork = true;
                options.AcknowledgeAnyNetworkLogin = true;
                options.Zones = [];
            }),
            WithStore,
            validateScopes: true
        );
    }

    [Theory]
    [InlineData(1, 1, 0)]
    [InlineData(1, 20, 1)]
    [InlineData(24 * 30, 10, 50)]
    [InlineData(24 * 7, 10, 3)]
    public async Task TheBoundsThemselvesStart(
        int hours,
        int maximum,
        int roles
    )
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            Configure(options =>
            {
                options.Lifetime = TimeSpan.FromHours(hours);
                options.MaximumPerSubject = maximum;
                options.ExcludedRoles =
                [
                    .. Enumerable.Range(0, roles).Select(i => "role-" + i),
                ];
            }),
            WithStore,
            validateScopes: true
        );

        RememberedFactorOptions stored = host
            .Services.GetRequiredService<IOptions<TasselliAccessOptions>>()
            .Value.RememberedFactor!;
        Assert.Equal(TimeSpan.FromHours(hours), stored.Lifetime);
        Assert.Equal(maximum, stored.MaximumPerSubject);
        Assert.Equal(roles, stored.ExcludedRoles.Length);
    }

    [Fact]
    public async Task TheDefaultsAreSevenDaysAndTenDevices()
    {
        var options = new RememberedFactorOptions();

        Assert.False(options.AcknowledgeWeakerLogin);
        Assert.Equal(TimeSpan.FromDays(7), options.Lifetime);
        Assert.Equal(10, options.MaximumPerSubject);
        Assert.True(options.Zones.IsEmpty);
        Assert.True(options.ExcludedRoles.IsEmpty);
        Assert.Null(new TasselliAccessOptions().RememberedFactor);
        Assert.False(new TasselliAccessOptions().AllowTenantRelaxation);

        await using var host = new AccessGateHost();
        await host.StartAsync(Configure(), WithStore, validateScopes: true);
    }

    [Theory]
    [InlineData("elsewhere")]
    [InlineData("t:acme:office")]
    [InlineData("b:office")]
    [InlineData("Office")]
    [InlineData("")]
    public async Task AnUnknownOrTenantZoneFailsAtStart(string zone)
    {
        OptionsValidationException failure = await FailureAsync(
            Configure(options => options.Zones = [zone])
        );

        Assert.Contains(
            ZoneFailure,
            Assert.Single(failure.Failures),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task OneUnknownZoneAmongListedOnesAndARepeatedZoneFailAtStart()
    {
        OptionsValidationException unknown = await FailureAsync(
            Configure(options => options.Zones = ["office", "elsewhere"])
        );
        OptionsValidationException repeated = await FailureAsync(
            Configure(options => options.Zones = ["office", "office"])
        );

        Assert.Contains(ZoneFailure, unknown.Message, StringComparison.Ordinal);
        Assert.Contains(
            ZoneFailure,
            repeated.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AZoneMissingFromTheHostZonesFailsAtStart()
    {
        OptionsValidationException failure = await FailureAsync(
            Configure(
                options => options.Zones = ["branch"],
                options => options.HostZones = [Office]
            )
        );

        Assert.Contains(ZoneFailure, failure.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ARememberedFactorWithoutAStoreFailsAtStart()
    {
        OptionsValidationException failure = await FailureAsync(
            Configure(),
            services => { }
        );

        Assert.Equal(StoreFailure, Assert.Single(failure.Failures));
    }

    [Fact]
    public async Task EveryFailureIsReportedTogether()
    {
        OptionsValidationException failure = await FailureAsync(
            Configure(options =>
            {
                options.AcknowledgeWeakerLogin = false;
                options.MaximumPerSubject = 0;
                options.Lifetime = TimeSpan.Zero;
            }),
            services => { }
        );

        Assert.Equal(4, failure.Failures.Count());
        Assert.Contains(
            "AcknowledgeWeakerLogin",
            failure.Message,
            StringComparison.Ordinal
        );
        Assert.Contains(
            LifetimeFailure,
            failure.Message,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "MaximumPerSubject",
            failure.Message,
            StringComparison.Ordinal
        );
        Assert.Contains(
            StoreFailure,
            failure.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ALifetimeLongerThanTheSessionAuthenticationAgeFailsAtStart()
    {
        static void SessionAge(IServiceCollection services)
        {
            WithStore(services);
            services.Configure<TasselliIdentityOptions>(options =>
                options.SessionMaximumAuthenticationAge = TimeSpan.FromDays(3)
            );
        }

        OptionsValidationException failure = await FailureAsync(
            Configure(options => options.Lifetime = TimeSpan.FromDays(4)),
            SessionAge
        );
        Assert.Contains(
            "RememberedFactor.Lifetime cannot exceed SessionMaximumAuthenticationAge",
            Assert.Single(failure.Failures),
            StringComparison.Ordinal
        );

        // The default of seven days against the default of thirty is fine,
        // and so is a lifetime equal to the age.
        await using var equal = new AccessGateHost();
        await equal.StartAsync(
            Configure(options => options.Lifetime = TimeSpan.FromDays(3)),
            SessionAge,
            validateScopes: true
        );
        await using var defaults = new AccessGateHost();
        await defaults.StartAsync(Configure(), WithStore, validateScopes: true);
    }

    [Fact]
    public async Task ALifetimeAboveTheBoundIsNotAlsoComparedWithTheSessionAge()
    {
        OptionsValidationException failure = await FailureAsync(
            Configure(options =>
                options.Lifetime = TimeSpan.FromDays(30) + TimeSpan.FromTicks(1)
            )
        );

        Assert.Equal(LifetimeFailure, Assert.Single(failure.Failures));
    }

    [Fact]
    public async Task TenantRelaxationNeedsTenantZonesAtStart()
    {
        OptionsValidationException failure = await FailureAsync(
            AccessGateHost.Socket(options =>
                options.AllowTenantRelaxation = true
            ),
            services => { }
        );

        Assert.Contains(
            "AllowTenantRelaxation needs AllowTenantZones",
            Assert.Single(failure.Failures),
            StringComparison.Ordinal
        );

        // With the tenant zones it starts, and the snapshot says so.
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(options =>
            {
                options.AllowTenantZones = true;
                options.AllowTenantRelaxation = true;
            }),
            services => services.AddScoped<IAccessTenantSnapshots, NoTenants>(),
            validateScopes: true
        );
        Assert.True(
            host.Services.GetRequiredService<AccessPolicySnapshot>().AllowTenantRelaxation
        );
    }

    [Fact]
    public async Task TenantRelaxationWithNoRelaxationConfiguredStarts()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(options =>
            {
                options.AllowTenantZones = true;
                options.AllowTenantRelaxation = true;
            }),
            services => services.AddScoped<IAccessTenantSnapshots, NoTenants>(),
            validateScopes: true
        );

        AccessPolicySnapshot snapshot =
            host.Services.GetRequiredService<AccessPolicySnapshot>();
        Assert.True(snapshot.RelaxationZones.IsEmpty);
    }

    [Fact]
    public async Task WithNoRelaxationConfiguredNothingChanges()
    {
        // No store is needed, no option is set, and the snapshot carries
        // no zone, no fingerprint and no tenant opt-in.
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(options => options.HostZones = [Office]),
            validateScopes: true
        );

        AccessPolicySnapshot snapshot =
            host.Services.GetRequiredService<AccessPolicySnapshot>();
        Assert.True(snapshot.RelaxationZones.IsEmpty);
        Assert.False(snapshot.AllowTenantRelaxation);
        Assert.Null(snapshot.RelaxationZoneFingerprint("office"));
        Assert.Null(snapshot.RelaxationZoneOf(IPAddress.Parse("198.51.100.9")));
        Assert.False(
            snapshot.RelaxationZoneContains(
                "office",
                IPAddress.Parse("198.51.100.9")
            )
        );
        Assert.Equal(
            "Allow",
            (await host.ProbeAsync("198.51.100.9")).Text("anonymous")
        );
    }

    [Fact]
    public async Task TheSnapshotCarriesTheZonesInTheConfiguredOrderWithFingerprints()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            Configure(options => options.Zones = ["branch", "office"]),
            WithStore,
            validateScopes: true
        );

        AccessPolicySnapshot snapshot =
            host.Services.GetRequiredService<AccessPolicySnapshot>();
        Assert.Equal(
            "branch,office",
            string.Join(',', snapshot.RelaxationZones)
        );
        string office = snapshot.RelaxationZoneFingerprint("office")!;
        string branch = snapshot.RelaxationZoneFingerprint("branch")!;
        Assert.Matches("^[0-9a-f]{64}$", office);
        Assert.Matches("^[0-9a-f]{64}$", branch);
        Assert.NotEqual(office, branch);
        Assert.Equal(
            "branch",
            snapshot.RelaxationZoneOf(IPAddress.Parse("203.0.113.9"))
        );
        Assert.Null(snapshot.RelaxationZoneOf(IPAddress.Parse("192.0.2.9")));
        Assert.Null(snapshot.RelaxationZoneOf(null));
    }

    [Fact]
    public void AZoneOutsideTheListHasNoFingerprintAndContainsNothing()
    {
        AccessPolicySnapshot snapshot = RelaxedSnapshot(
            [Office, Branch],
            ["office"]
        );

        Assert.Null(snapshot.RelaxationZoneFingerprint("branch"));
        Assert.Null(snapshot.RelaxationZoneFingerprint("unknown"));
        Assert.False(
            snapshot.RelaxationZoneContains(
                "branch",
                IPAddress.Parse("203.0.113.9")
            )
        );
        Assert.True(
            snapshot.RelaxationZoneContains(
                "office",
                IPAddress.Parse("198.51.100.9")
            )
        );
        Assert.False(
            snapshot.RelaxationZoneContains(
                "office",
                IPAddress.Parse("203.0.113.9")
            )
        );
        Assert.False(snapshot.RelaxationZoneContains("office", null));
    }

    [Fact]
    public void TheFingerprintFollowsTheCoveredRangesAndNothingElse()
    {
        static string Fingerprint(params string[] networks) =>
            RelaxedSnapshot(
                    [new NetworkZone("office", "Name", [.. networks])],
                    ["office"]
                )
                .RelaxationZoneFingerprint("office")!;

        string baseline = Fingerprint("198.51.100.0/24", "203.0.113.7");

        // Order, a bare address against its /32, a repeated entry and the
        // display name do not matter.
        Assert.Equal(
            baseline,
            Fingerprint("203.0.113.7/32", "198.51.100.0/24")
        );
        Assert.Equal(
            baseline,
            Fingerprint("198.51.100.0/24", "203.0.113.7", "198.51.100.0/24")
        );
        Assert.Equal(
            baseline,
            RelaxedSnapshot(
                    [
                        new NetworkZone(
                            "office",
                            "Another name",
                            ["198.51.100.0/24", "203.0.113.7"]
                        ),
                    ],
                    ["office"]
                )
                .RelaxationZoneFingerprint("office")
        );
        // Any change of the covered ranges does.
        Assert.NotEqual(baseline, Fingerprint("198.51.100.0/24"));
        Assert.NotEqual(
            baseline,
            Fingerprint("198.51.100.0/25", "203.0.113.7")
        );
        Assert.NotEqual(
            baseline,
            Fingerprint("198.51.100.0/24", "203.0.113.8")
        );
        Assert.NotEqual(
            baseline,
            Fingerprint("198.51.100.0/24", "203.0.113.7", "2606:4700::/48")
        );
        // An IPv4 range and an IPv6 range of the same numbers differ.
        Assert.NotEqual(
            AccessNetworkSet.Create(["0.0.0.8/32"]).Fingerprint(),
            AccessNetworkSet.Create(["::8/128"]).Fingerprint()
        );
    }

    [Fact]
    public void TheRelaxationZoneIsFoundAmongTheListedOnesNotByFirstHostMatch()
    {
        // Host zones may overlap: the unlisted wide zone sorts before the
        // listed narrow one and would win a first-match lookup.
        AccessPolicySnapshot snapshot = RelaxedSnapshot(
            [
                new NetworkZone("a-wide", "Wide", ["198.51.100.0/24"]),
                new NetworkZone("b-narrow", "Narrow", ["198.51.100.0/28"]),
            ],
            ["b-narrow"]
        );

        Assert.Equal(
            "b-narrow",
            snapshot.RelaxationZoneOf(IPAddress.Parse("198.51.100.3"))
        );
        // Inside the wide zone only, no listed zone holds it.
        Assert.Null(
            snapshot.RelaxationZoneOf(IPAddress.Parse("198.51.100.99"))
        );
    }

    [Fact]
    public void WhenTwoListedZonesHoldTheAddressTheFirstListedWins()
    {
        NetworkZone[] zones =
        [
            new("a-wide", "Wide", ["198.51.100.0/24"]),
            new("b-narrow", "Narrow", ["198.51.100.0/28"]),
        ];

        Assert.Equal(
            "b-narrow",
            RelaxedSnapshot(zones, ["b-narrow", "a-wide"])
                .RelaxationZoneOf(IPAddress.Parse("198.51.100.3"))
        );
        Assert.Equal(
            "a-wide",
            RelaxedSnapshot(zones, ["a-wide", "b-narrow"])
                .RelaxationZoneOf(IPAddress.Parse("198.51.100.3"))
        );
    }

    [Fact]
    public void TheValidatorAcceptsNoListAndAnEmptyListAndRefusesEveryOtherZone()
    {
        ImmutableArray<NetworkZone> hosts = [Office, Branch];

        AccessPolicyValidator.ValidateRelaxationZones(default, hosts);
        AccessPolicyValidator.ValidateRelaxationZones([], hosts);
        AccessPolicyValidator.ValidateRelaxationZones(
            ["branch", "office"],
            hosts
        );
        string[][] refused =
        [
            ["elsewhere"],
            ["t:acme:office"],
            ["office", "office"],
            [""],
            ["Office"],
        ];
        foreach (string[] bad in refused)
        {
            Assert.Equal(
                "Authentication.InvalidNetworkZone",
                Fails(() =>
                    AccessPolicyValidator.ValidateRelaxationZones(
                        [.. bad],
                        hosts
                    )
                ).Code
            );
        }
        Assert.Equal(
            "Authentication.InvalidNetworkZone",
            Fails(() =>
                AccessPolicyValidator.ValidateRelaxationZones(
                    ["office"],
                    default
                )
            ).Code
        );
    }

    [Fact]
    public void ASnapshotRefusesAnUnknownRelaxationZone()
    {
        Assert.Equal(
            "Authentication.InvalidNetworkZone",
            Fails(() => RelaxedSnapshot([Office], ["branch"])).Code
        );
    }

    [Fact]
    public void TheRelaxationCounterCarriesOnlyTheRelaxationAndTheResult()
    {
        using var metrics = new AccessMetrics();

        AccessTelemetry.Relaxation(
            AccessRelaxation.RememberedFactor,
            RelaxationResult.Issued
        );
        AccessTelemetry.Relaxation(
            AccessRelaxation.RememberedFactor,
            RelaxationResult.Used
        );
        AccessTelemetry.Relaxation(
            AccessRelaxation.ZoneStepUp,
            RelaxationResult.Rejected
        );
        AccessTelemetry.Relaxation(
            AccessRelaxation.ZoneStepUp,
            RelaxationResult.Revoked
        );

        const string Name = "tasselli.access.relaxations";
        Assert.Equal(
            [
                (Name, "relaxation=remembered_factor,result=issued"),
                (Name, "relaxation=remembered_factor,result=used"),
                (Name, "relaxation=zone_step_up,result=rejected"),
                (Name, "relaxation=zone_step_up,result=revoked"),
            ],
            metrics.Seen
        );
        Assert.Equal(
            "Relaxations of the access policy, by relaxation (remembered_factor, zone_step_up) and result (issued, used, rejected, revoked).",
            metrics.Description(Name)
        );
    }

    [Fact]
    public void AnIssueRequestNeverPrintsTheSecretHash()
    {
        var issue = new RememberedFactorIssue(
            Subject,
            new string('a', 64),
            "office",
            new string('b', 64),
            StrongAuthenticationMethods.Totp,
            Now,
            Now.AddDays(7),
            3,
            4,
            10
        );

        string text = issue.ToString();

        Assert.DoesNotContain(
            new string('a', 64),
            text,
            StringComparison.Ordinal
        );
        Assert.Contains("office", text, StringComparison.Ordinal);
        Assert.Equal(issue, issue with { });
    }

    private static Action<TasselliAccessOptions> Configure(
        Action<RememberedFactorOptions>? remembered = null,
        Action<TasselliAccessOptions>? more = null
    ) =>
        AccessGateHost.Socket(options =>
        {
            options.HostZones = [Office, Branch];
            options.RememberedFactor = new RememberedFactorOptions
            {
                AcknowledgeWeakerLogin = true,
                Zones = ["office"],
            };
            remembered?.Invoke(options.RememberedFactor);
            more?.Invoke(options);
        });

    private static void WithStore(IServiceCollection services) =>
        services.AddScoped<IRememberedFactorStore, NoStore>();

    private static async Task<OptionsValidationException> FailureAsync(
        Action<TasselliAccessOptions> configure,
        Action<IServiceCollection>? services = null
    )
    {
        await using var host = new AccessGateHost();
        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                host.StartAsync(
                    configure,
                    services ?? WithStore,
                    validateScopes: true
                )
            );
        return error;
    }

    private static void Apply(string change, RememberedFactorOptions options)
    {
        switch (change)
        {
            case "ack":
                options.AcknowledgeWeakerLogin = false;
                break;
            case "no-zones":
                options.Zones = [];
                break;
            case "default-zones":
                options.Zones = default;
                break;
            case "lifetime-zero":
                options.Lifetime = TimeSpan.Zero;
                break;
            case "lifetime-negative":
                options.Lifetime = TimeSpan.FromHours(-2);
                break;
            case "lifetime-59-minutes":
                options.Lifetime = TimeSpan.FromMinutes(59);
                break;
            case "lifetime-one-tick-short":
                options.Lifetime =
                    TimeSpan.FromHours(1) - TimeSpan.FromTicks(1);
                break;
            case "lifetime-one-tick-over":
                options.Lifetime =
                    TimeSpan.FromDays(30) + TimeSpan.FromTicks(1);
                break;
            case "lifetime-year":
                options.Lifetime = TimeSpan.FromDays(365);
                break;
            case "maximum-zero":
                options.MaximumPerSubject = 0;
                break;
            case "maximum-negative":
                options.MaximumPerSubject = -1;
                break;
            case "maximum-21":
                options.MaximumPerSubject = 21;
                break;
            case "roles-51":
                options.ExcludedRoles =
                [
                    .. Enumerable.Range(0, 51).Select(i => "role-" + i),
                ];
                break;
            case "roles-blank":
                options.ExcludedRoles = ["staff", " "];
                break;
            case "roles-long":
                options.ExcludedRoles = [new string('r', 129)];
                break;
            case "roles-control":
                options.ExcludedRoles = ["sta\nff"];
                break;
            case "roles-default":
                options.ExcludedRoles = default;
                break;
            default:
                throw new ArgumentOutOfRangeException(
                    nameof(change),
                    change,
                    null
                );
        }
    }

    private static AccessPolicySnapshot RelaxedSnapshot(
        NetworkZone[] zones,
        string[] relaxation
    ) =>
        AccessPolicySnapshot.Create(
            [.. zones],
            [],
            [],
            null,
            Options(),
            relaxationZones: [.. relaxation]
        );

    private sealed class NoTenants : IAccessTenantSnapshots
    {
        public ValueTask<AccessTenantSnapshot?> GetAsync(
            string tenantId,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult<AccessTenantSnapshot?>(null);
    }

    private sealed class NoStore : IRememberedFactorStore
    {
        public Task<RememberedFactorGrant> IssueAsync(
            RememberedFactorIssue issue,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<RememberedFactorGrant?> FindAsync(
            string secretHash,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<RememberedFactorGrant?> FindByIdAsync(
            Guid id,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<bool> RecordUsedAsync(
            RememberedFactorGrant grant,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task RecordRejectedAsync(
            RememberedFactorGrant grant,
            RememberedFactorRejection reason,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<bool> RevokeAsync(
            RememberedFactorGrant grant,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<int> RevokeAllAsync(
            AuthenticationSubject subject,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<int> PurgeAsync(
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();
    }
}
