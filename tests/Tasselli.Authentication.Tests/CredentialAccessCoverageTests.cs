using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Credentials;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using static Tasselli.Integrations.Tests.AccessPolicyTestSupport;

namespace Tasselli.Integrations.Tests;

// Personal access tokens under a zone-based host Deny rule (RFC 0002): the
// check runs at issue only, for user owners, after the request is validated
// and before the product authority is asked.
public sealed class CredentialAccessCoverageTests
{
    private static readonly NetworkZone Office = Zone(
        "office",
        "198.18.0.0/16"
    );
    private static readonly NetworkZone Branch = Zone(
        "branch",
        "198.19.0.0/16"
    );
    private static readonly NetworkZone Home6 = Zone(
        "home6",
        "2001:db8:1::/48"
    );

    [Fact]
    public async Task AnUnrestrictedTokenIsRefusedForACoveredOwnerBeforeTheAuthorityIsAsked()
    {
        var f = new Fixture(zones: [Office], rules: [Outside()]);
        CredentialException refused =
            await Assert.ThrowsAsync<CredentialException>(() =>
                f.IssueAsync(new(CredentialNetworkMode.Unrestricted, []))
            );
        Assert.Equal("Credentials.InvalidNetworkPolicy", refused.Code);
        Assert.Equal(0, f.CreationRequests);
        Assert.Empty(f.Records);
    }

    [Theory]
    [InlineData("198.18.0.0/16")]
    [InlineData("198.18.4.0/24")]
    [InlineData("198.18.4.9")]
    public async Task AnAllowListInsideAnAdmittedZoneIsIssuedForACoveredOwner(
        string network
    )
    {
        var f = new Fixture(zones: [Office], rules: [Outside()]);
        IssuedCredential issued = await f.IssueAsync(
            new(CredentialNetworkMode.AllowList, [network])
        );
        Assert.Single(f.Records);
        Assert.Equal(issued.Id, f.Records.Keys.Single());
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("::/0")]
    [InlineData("198.0.0.0/8")]
    [InlineData("198.18.0.0/15")]
    [InlineData("198.20.0.0/24")]
    [InlineData("203.0.113.7")]
    [InlineData("2001:db8:1::/64")]
    public async Task AnAllowListNetworkOutsideEveryAdmittedZoneIsRefused(
        string network
    )
    {
        var f = new Fixture(zones: [Office], rules: [Outside()]);
        CredentialException refused =
            await Assert.ThrowsAsync<CredentialException>(() =>
                f.IssueAsync(new(CredentialNetworkMode.AllowList, [network]))
            );
        Assert.Equal("Credentials.InvalidNetworkPolicy", refused.Code);
        Assert.Equal(0, f.CreationRequests);
    }

    [Fact]
    public async Task OneNetworkOutsideTheZonesRefusesTheWholeList()
    {
        var f = new Fixture(zones: [Office], rules: [Outside()]);
        await Assert.ThrowsAsync<CredentialException>(() =>
            f.IssueAsync(
                new(
                    CredentialNetworkMode.AllowList,
                    ["198.18.2.0/24", "203.0.113.0/24"]
                )
            )
        );
        Assert.Empty(f.Records);
    }

    [Fact]
    public async Task AnIpv6ZoneAdmitsOnlyIpv6Networks()
    {
        var f = new Fixture(zones: [Office, Home6], rules: [Outside()]);
        await f.IssueAsync(
            new(CredentialNetworkMode.AllowList, ["2001:db8:1:5::/64"])
        );
        await f.IssueAsync(
            new(CredentialNetworkMode.AllowList, ["198.18.2.0/24"])
        );
        Assert.Equal(2, f.Records.Count);
    }

    [Fact]
    public async Task OutsideZoneAdmitsOnlyThatZoneAndSeveralRulesIntersect()
    {
        var f = new Fixture(
            zones: [Office, Branch],
            rules: [Outside(zone: ZoneCondition.OutsideZone, zoneId: "office")]
        );
        await f.IssueAsync(
            new(CredentialNetworkMode.AllowList, ["198.18.1.0/24"])
        );
        await Assert.ThrowsAsync<CredentialException>(() =>
            f.IssueAsync(
                new(CredentialNetworkMode.AllowList, ["198.19.1.0/24"])
            )
        );
        var both = new Fixture(
            zones: [Office, Branch],
            rules:
            [
                Outside("a"),
                Outside("b", ZoneCondition.OutsideZone, "branch"),
            ]
        );
        await both.IssueAsync(
            new(CredentialNetworkMode.AllowList, ["198.19.1.0/24"])
        );
        await Assert.ThrowsAsync<CredentialException>(() =>
            both.IssueAsync(
                new(CredentialNetworkMode.AllowList, ["198.18.1.0/24"])
            )
        );
    }

    [Fact]
    public async Task ARuleForOtherRolesDoesNotCoverTheOwner()
    {
        var f = new Fixture(
            zones: [Office],
            rules: [Outside(roles: ["staff"])],
            roles: ["member"]
        );
        await f.IssueAsync(new(CredentialNetworkMode.Unrestricted, []));
        var staff = new Fixture(
            zones: [Office],
            rules: [Outside(roles: ["staff"])],
            roles: ["member", "staff"]
        );
        await Assert.ThrowsAsync<CredentialException>(() =>
            staff.IssueAsync(new(CredentialNetworkMode.Unrestricted, []))
        );
    }

    [Theory]
    [InlineData(
        AccessOutcome.RequireMultiFactor,
        AccessPoint.Login,
        ZoneCondition.OutsideAll
    )]
    [InlineData(
        AccessOutcome.Deny,
        AccessPoint.Login,
        ZoneCondition.InsideZone
    )]
    [InlineData(AccessOutcome.Deny, AccessPoint.Login, ZoneCondition.Any)]
    [InlineData(
        AccessOutcome.Deny,
        AccessPoint.Anonymous,
        ZoneCondition.OutsideAll
    )]
    public async Task ARuleThatKeepsNobodyInTheOfficeDoesNotCover(
        AccessOutcome outcome,
        AccessPoint points,
        ZoneCondition zone
    )
    {
        var f = new Fixture(
            zones: [Office],
            rules:
            [
                Outside(
                    zone: zone,
                    zoneId: zone == ZoneCondition.InsideZone ? "office" : null,
                    points: points,
                    outcome: outcome
                ),
            ]
        );
        await f.IssueAsync(new(CredentialNetworkMode.Unrestricted, []));
        Assert.Single(f.Records);
    }

    [Fact]
    public async Task StepUpAndRefreshRulesCoverToo()
    {
        foreach (
            AccessPoint point in new[]
            {
                AccessPoint.StepUp,
                AccessPoint.Refresh,
            }
        )
        {
            var f = new Fixture(
                zones: [Office],
                rules: [Outside(points: point)]
            );
            await Assert.ThrowsAsync<CredentialException>(() =>
                f.IssueAsync(new(CredentialNetworkMode.Unrestricted, []))
            );
        }
    }

    [Theory]
    [InlineData("other-authority", "11111111-1111-1111-1111-111111111111")]
    [InlineData("authority", "not-a-guid")]
    [InlineData("authority", "")]
    public async Task AnOwnerTheCheckCannotIdentifyIsRefusedWhileARuleCovers(
        string authority,
        string subjectId
    )
    {
        var f = new Fixture(zones: [Office], rules: [Outside()]);
        await Assert.ThrowsAsync<CredentialException>(() =>
            f.IssueAsync(
                new(CredentialNetworkMode.AllowList, ["198.18.1.0/24"]),
                new(CredentialOwnerKind.User, authority, subjectId)
            )
        );
        Assert.Equal(0, f.CreationRequests);
    }

    [Fact]
    public async Task AForeignAuthorityIsRefusedEvenWhenTheFactsSourceKnowsTheSubject()
    {
        var f = new Fixture(
            zones: [Office],
            rules: [Outside(roles: ["staff"])]
        );
        f.Facts.Principals[new("other-authority", Subject.UserId)] = new(
            new("other-authority", Subject.UserId),
            ["member"]
        );
        // The roles are not covered, so only the authority check can refuse.
        CredentialException refused =
            await Assert.ThrowsAsync<CredentialException>(() =>
                f.IssueAsync(
                    new(CredentialNetworkMode.Unrestricted, []),
                    new(
                        CredentialOwnerKind.User,
                        "other-authority",
                        Subject.UserId.ToString("D")
                    )
                )
            );
        Assert.Equal("Credentials.InvalidNetworkPolicy", refused.Code);
        Assert.Equal(0, f.Facts.PrincipalCalls);
    }

    [Fact]
    public async Task AnOwnerWithoutPrincipalFactsIsRefusedWhileARuleCovers()
    {
        var f = new Fixture(zones: [Office], rules: [Outside()])
        {
            NoFacts = true,
        };
        CredentialException refused =
            await Assert.ThrowsAsync<CredentialException>(() =>
                f.IssueAsync(
                    new(CredentialNetworkMode.AllowList, ["198.18.1.0/24"])
                )
            );
        Assert.Equal("Credentials.InvalidNetworkPolicy", refused.Code);
    }

    [Fact]
    public async Task WithoutAFactsSourceACoveringRuleFailsClosed()
    {
        var f = new Fixture(zones: [Office], rules: [Outside()])
        {
            NoSource = true,
        };
        await Assert.ThrowsAsync<CredentialException>(() =>
            f.IssueAsync(
                new(CredentialNetworkMode.AllowList, ["198.18.1.0/24"])
            )
        );
    }

    [Fact]
    public async Task WithNoCoveringRuleAnyOwnerIsIssuedAndTheFactsAreNotRead()
    {
        var f = new Fixture(
            zones: [Office],
            rules: [Outside(outcome: AccessOutcome.RequireMultiFactor)]
        );
        await f.IssueAsync(
            new(CredentialNetworkMode.Unrestricted, []),
            new(CredentialOwnerKind.User, "other-authority", "not-a-guid")
        );
        Assert.Equal(0, f.Facts.PrincipalCalls);
        Assert.Single(f.Records);
    }

    [Fact]
    public async Task AWorkloadOwnerIsNotChecked()
    {
        var f = new Fixture(zones: [Office], rules: [Outside()]);
        await f.IssueAsync(
            new(CredentialNetworkMode.Unrestricted, []),
            new(CredentialOwnerKind.Workload, "authority", "worker"),
            CredentialKind.MachineClientSecret
        );
        Assert.Single(f.Records);
        Assert.Equal(0, f.Facts.PrincipalCalls);
    }

    [Fact]
    public async Task AServiceBuiltWithoutCoverageIssuesAsBefore()
    {
        var f = new Fixture(zones: [Office], rules: [Outside()])
        {
            Covered = false,
        };
        await f.IssueAsync(new(CredentialNetworkMode.Unrestricted, []));
        Assert.Single(f.Records);
        Assert.False(f.Service.HasAccessCoverage);
        Assert.Equal(0, f.Facts.PrincipalCalls);
    }

    [Fact]
    public async Task AnInvalidRequestIsRefusedBeforeTheCoverageIsRead()
    {
        var f = new Fixture(zones: [Office], rules: [Outside()]);
        CredentialException refused =
            await Assert.ThrowsAsync<CredentialException>(() =>
                f.IssueAsync(new(CredentialNetworkMode.AllowList, ["*"]))
            );
        Assert.Equal("Credentials.InvalidNetworkPolicy", refused.Code);
        Assert.Equal(0, f.Facts.PrincipalCalls);
    }

    [Fact]
    public async Task ATokenIssuedBeforeTheRuleKeepsWorkingFromAnyAddress()
    {
        var f = new Fixture(zones: [Office], rules: [Outside()])
        {
            Covered = false,
        };
        IssuedCredential issued = await f.IssueAsync(
            new(CredentialNetworkMode.Unrestricted, [])
        );
        f.Covered = true;
        CredentialIdentity identity = await f.Service.AuthenticateAsync(
            issued.Secret,
            "api",
            IPAddress.Parse("203.0.113.9")
        );
        Assert.Equal(CredentialOwnerKind.User, identity.Owner.Kind);
        Assert.Equal(0, f.Facts.PrincipalCalls);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AddTasselliAccessGivesTheRegisteredServiceTheCoverage(
        bool decoys
    )
    {
        var f = new Fixture(zones: [Office], rules: [Outside()]);
        await using ServiceProvider provider = f.Container(
            credentialsFirst: true,
            decoys: decoys
        );
        using IServiceScope scope = provider.CreateScope();
        CredentialService service =
            scope.ServiceProvider.GetRequiredService<CredentialService>();
        Assert.True(service.HasAccessCoverage);
        Assert.Equal(decoys, service.Decoys.Enabled);
        await Assert.ThrowsAsync<CredentialException>(() =>
            service.IssueAsync(
                f.Actor,
                f.Request(new(CredentialNetworkMode.Unrestricted, []))
            )
        );
    }

    [Fact]
    public async Task AHostWithoutAddTasselliAccessKeepsTheServiceWithoutCoverage()
    {
        var f = new Fixture(zones: [Office], rules: [Outside()]);
        await using ServiceProvider provider = f.Container(access: false);
        using IServiceScope scope = provider.CreateScope();
        Assert.False(
            scope
                .ServiceProvider.GetRequiredService<CredentialService>()
                .HasAccessCoverage
        );
    }

    [Fact]
    public async Task AddTasselliAccessKeepsTheHostsOwnServiceRegistration()
    {
        var f = new Fixture(zones: [Office], rules: [Outside()]);
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(f);
        services.AddSingleton<ICredentialAuthority>(f);
        services.AddSingleton<ICredentialStore>(f);
        services.AddSingleton<IAuthenticationFactsSource>(f.Facts);
        services.AddScoped<IAccessPolicyStore, NoStore>();
        services.AddTasselliCredentials();
        // The host's own registration, a factory: it is not Tasselli's to
        // replace.
        services.AddScoped(provider => new CredentialService(
            provider.GetRequiredService<ICredentialAuthority>(),
            provider.GetRequiredService<ICredentialStore>(),
            provider.GetRequiredService<TimeProvider>(),
            provider.GetRequiredService<IOptions<CredentialOptions>>(),
            null,
            null
        ));
        services.AddTasselliAccess(options =>
            options.AddressSource = ClientAddressSource.SocketPeer
        );
        await using ServiceProvider provider = services.BuildServiceProvider();
        using IServiceScope scope = provider.CreateScope();

        Assert.False(
            scope
                .ServiceProvider.GetRequiredService<CredentialService>()
                .HasAccessCoverage
        );
    }

    [Fact]
    public async Task ACredentialServiceRegisteredAfterAddTasselliAccessFailsAtStart()
    {
        var f = new Fixture(zones: [Office], rules: [Outside()]);
        var probe = new StartProbe();
        using IHost host = f.Host(credentialsFirst: false, probe: probe);
        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                host.StartAsync()
            );
        Assert.Contains(
            "holds no access coverage",
            error.Message,
            StringComparison.Ordinal
        );
        // The check runs before any hosted service, the server included.
        Assert.False(probe.Started);
    }

    [Fact]
    public async Task AHostWithTheRightOrderAndOneWithoutACredentialServiceStart()
    {
        var f = new Fixture(zones: [Office], rules: [Outside()]);
        using IHost right = f.Host(credentialsFirst: true);
        await right.StartAsync();
        using IHost none = f.Host(credentials: false);
        await none.StartAsync();
    }

    private static AccessRule Outside(
        string id = "outside",
        ZoneCondition zone = ZoneCondition.OutsideAll,
        string? zoneId = null,
        string[]? roles = null,
        AccessPoint points = AccessPoint.Login,
        AccessOutcome outcome = AccessOutcome.Deny
    ) => Rule(id, outcome, points, zone, zoneId, subjectRoles: roles);

    private sealed class Fixture
        : TimeProvider,
            ICredentialAuthority,
            ICredentialStore
    {
        private static readonly Guid UserId = Subject.UserId;

        public AccessPolicySnapshot Snapshot { get; }
        public IdentityFactsSource Facts { get; } = new();
        public ConcurrentDictionary<string, CredentialRecord> Records { get; } =
            new(StringComparer.Ordinal);
        public DateTimeOffset Now { get; } = DateTimeOffset.UtcNow;
        public CredentialActor Actor { get; } =
            new("authority", "admin", Guid.NewGuid());
        public int CreationRequests { get; private set; }
        public bool Covered { get; set; } = true;
        public bool NoFacts { get; set; }
        public bool NoSource { get; set; }

        public CredentialService Service =>
            new(
                this,
                this,
                this,
                Microsoft.Extensions.Options.Options.Create(
                    new CredentialOptions()
                ),
                null,
                null,
                Covered ? new AccessPolicyEvaluator(Snapshot) : null,
                NoSource ? null : new FactsView(this),
                Microsoft.Extensions.Options.Options.Create(
                    new InteractiveSessionOptions
                    {
                        Authority = "authority",
                        ApplicationId = "test-product",
                    }
                )
            );

        public Fixture(
            NetworkZone[] zones,
            AccessRule[] rules,
            string[]? roles = null
        )
        {
            Snapshot = AccessPolicyTestSupport.Snapshot(zones, rules);
            Facts.Principals[Subject] = new(
                Subject,
                roles is null ? ["member"] : [.. roles]
            );
        }

        public override DateTimeOffset GetUtcNow() => Now;

        public CredentialIssueRequest Request(
            CredentialNetworkPolicy network,
            CredentialOwner? owner = null,
            CredentialKind kind = CredentialKind.PersonalAccessToken
        ) =>
            new(
                kind,
                owner
                    ?? new(
                        CredentialOwnerKind.User,
                        "authority",
                        UserId.ToString("D")
                    ),
                "integration",
                "api",
                ["read"],
                Now.AddDays(1),
                network
            );

        public Task<IssuedCredential> IssueAsync(
            CredentialNetworkPolicy network,
            CredentialOwner? owner = null,
            CredentialKind kind = CredentialKind.PersonalAccessToken
        ) => Service.IssueAsync(Actor, Request(network, owner, kind));

        public IHost Host(
            bool credentialsFirst = true,
            bool credentials = true,
            StartProbe? probe = null
        ) =>
            new HostBuilder()
                .ConfigureServices(services =>
                {
                    if (probe is not null)
                    {
                        services.AddSingleton<IHostedService>(probe);
                    }
                    Register(services, credentialsFirst, true, credentials);
                })
                .Build();

        public ServiceProvider Container(
            bool credentialsFirst = true,
            bool access = true,
            bool credentials = true,
            bool decoys = false
        )
        {
            var services = new ServiceCollection();
            if (decoys)
            {
                services.AddSingleton<IDecoyCatalog>(new FakeDecoyCatalog());
            }
            Register(services, credentialsFirst, access, credentials);
            return services.BuildServiceProvider();
        }

        public Task<CredentialAdmission?> AuthorizeCreationAsync(
            CredentialActor actor,
            CredentialIssueRequest request,
            CancellationToken cancellationToken
        )
        {
            CreationRequests++;
            return Task.FromResult<CredentialAdmission?>(new(1, ["read"]));
        }

        public Task<CredentialAdmission?> ResolveAsync(
            CredentialOwner owner,
            string audience,
            CancellationToken cancellationToken
        ) => Task.FromResult<CredentialAdmission?>(new(1, ["read"]));

        public Task<bool> TryCreateAsync(
            CredentialActor actor,
            CredentialRecord record,
            int maximumActive,
            CancellationToken cancellationToken
        ) => Task.FromResult(Records.TryAdd(record.Id, record));

        public Task<CredentialRecord?> FindAsync(
            string id,
            CancellationToken cancellationToken
        ) => Task.FromResult(Records.GetValueOrDefault(id));

        public Task<bool> TryAddAccessAsync(
            MachineAccessRecord access,
            long ownerVersion,
            CancellationToken cancellationToken
        ) => Task.FromResult(false);

        public Task<MachineAccessRecord?> FindAccessAsync(
            string hash,
            CancellationToken cancellationToken
        ) => Task.FromResult<MachineAccessRecord?>(null);

        public Task<bool> RevokeAsync(
            CredentialActor actor,
            string id,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => Task.FromResult(false);

        private void Register(
            IServiceCollection services,
            bool credentialsFirst,
            bool access,
            bool credentials
        )
        {
            services.AddSingleton<TimeProvider>(this);
            services.AddSingleton<ICredentialAuthority>(this);
            services.AddSingleton<ICredentialStore>(this);
            services.AddSingleton<IAuthenticationFactsSource>(Facts);
            services.AddScoped<IAccessPolicyStore, NoStore>();
            services.Configure<InteractiveSessionOptions>(options =>
            {
                options.Authority = "authority";
                options.ApplicationId = "test-product";
            });
            void Access() =>
                services.AddTasselliAccess(options =>
                {
                    options.AddressSource = ClientAddressSource.SocketPeer;
                    options.HostZones = [.. Snapshot.HostZones];
                    options.HostRules = [.. Snapshot.HostRules];
                });
            if (credentials && credentialsFirst)
            {
                services.AddTasselliCredentials();
            }
            if (access)
            {
                Access();
            }
            if (credentials && !credentialsFirst)
            {
                services.AddTasselliCredentials();
            }
        }

        // Reads the fixture's flags at call time.
        private sealed class FactsView(Fixture owner)
            : IAuthenticationFactsSource
        {
            public Task<AuthenticationPrincipalFacts?> GetPrincipalAsync(
                AuthenticationSubject subject,
                string applicationId,
                CancellationToken cancellationToken
            ) =>
                owner.NoFacts
                    ? Task.FromResult<AuthenticationPrincipalFacts?>(null)
                    : owner.Facts.GetPrincipalAsync(
                        subject,
                        applicationId,
                        cancellationToken
                    );

            public Task<AuthenticationFacts?> GetAsync(
                AuthenticationSubject subject,
                string applicationId,
                CancellationToken cancellationToken
            ) => throw new NotSupportedException();

            public Task<AuthenticationTenantFacts?> GetTenantAsync(
                AuthenticationSubject subject,
                string applicationId,
                string tenantId,
                CancellationToken cancellationToken
            ) => throw new NotSupportedException();
        }
    }

    // A hosted service registered before everything else.
    private sealed class StartProbe : IHostedService
    {
        public bool Started { get; private set; }

        public Task StartAsync(CancellationToken cancellationToken)
        {
            Started = true;
            return Task.CompletedTask;
        }

        public Task StopAsync(CancellationToken cancellationToken) =>
            Task.CompletedTask;
    }

    private sealed class NoStore : IAccessPolicyStore
    {
        public Task<ImmutableArray<SourceBlock>> ListBlocksAsync(
            CancellationToken cancellationToken
        ) => Task.FromResult<ImmutableArray<SourceBlock>>([]);

        public Task<AccessTenantPolicy> GetTenantPolicyAsync(
            string tenantId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<AccessTenantSettings> GetTenantSettingsAsync(
            string tenantId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task PutTenantSettingsAsync(
            string tenantId,
            AccessTenantSettings settings,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task PutZoneAsync(
            string tenantId,
            TenantNetworkZone zone,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> DeleteZoneAsync(
            string tenantId,
            string zoneId,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task PutRuleAsync(
            string tenantId,
            AccessRule rule,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> DeleteRuleAsync(
            string tenantId,
            string ruleId,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task PutCountriesAsync(
            string tenantId,
            CountryConditions countries,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task PutBlockAsync(
            SourceBlock block,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> DeleteBlockAsync(
            string blockId,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }
}
