using System.Diagnostics.Metrics;
using System.Net;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// The access gate of RFC 0002: the address source, the pipeline rules, the
// fail-closed paths and the feature the evaluation points read.
public sealed class AccessGateTests
{
    private const string Visitor = "198.51.100.7";

    private const string Decisions = "tasselli.access.decisions";

    private static readonly (string, string) Proof = (
        "X-Bff-Secret",
        AccessGateHost.Secret
    );

    public static TheoryData<string> Invalid =>
        [
            "undeclared",
            "peers",
            "forwarding",
            "socket",
            "zone",
            "limit",
            "countries",
        ];

    public static TheoryData<string, string> Reasons =>
        new()
        {
            {
                "undeclared",
                "Declare AddressSource: SocketPeer or BffAuthenticated. Without it the address of a request could be the proxy's."
            },
            {
                "peers",
                "AddressSource BffAuthenticated needs BffPeers, the socket peers of the BFF."
            },
            {
                "forwarding",
                "AddressSource BffAuthenticated needs BFF client IP forwarding enabled: set BffClientIp or Network:TrustBffClientIpHeader."
            },
            // The header names are checked only with forwarding on.
            {
                "headers-off",
                "AddressSource BffAuthenticated needs BFF client IP forwarding enabled: set BffClientIp or Network:TrustBffClientIpHeader."
            },
            {
                "headers",
                "The BFF client IP options are not valid: BFF IP and secret header names must be distinct HTTP tokens. (Parameter 'options')"
            },
            {
                "secret",
                "The BFF client IP options are not valid: BFF IP forwarding requires a runtime secret between 32 and 4096 characters."
            },
            {
                "socket",
                "AddressSource SocketPeer cannot run with BFF client IP forwarding enabled (the Network options or BffClientIp): the BFF middleware would replace the socket peer after the gate."
            },
            {
                "zone",
                "The access policy is invalid (Authentication.InvalidNetworkZone): check the host zones, rules, standing blocks and country lists."
            },
            {
                "infrastructure",
                "The access policy is invalid: A network entry is not valid. (Parameter 'networks')"
            },
            { "limit", "ZoneTestLimit needs a positive window and maximum." },
            {
                "limit-max",
                "ZoneTestLimit needs a positive window and maximum."
            },
            {
                "countries",
                "Register an ICountryResolver: a country list needs one."
            },
            {
                "allow-only",
                "Register an ICountryResolver: a country list needs one."
            },
            {
                "tenant",
                "Register an IAccessTenantSnapshots, for example with AddTasselliAccessStore: AllowTenantZones needs one."
            },
        };

    // --- address source ---------------------------------------------------

    [Fact]
    public async Task TheSocketPeerIsTheAccessAddress()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(AccessGateHost.Socket());

        AccessGateHost.ProbeResult result = await host.ProbeAsync(
            "203.0.113.9"
        );

        Assert.Equal("Present", result.Text("gate"));
        Assert.Equal("203.0.113.9", result.Text("address"));
        Assert.Equal("Anonymous", result.Text("point"));
        Assert.Equal("True", result.Text("available"));
    }

    [Theory]
    [InlineData("::ffff:203.0.113.9", "203.0.113.9")]
    [InlineData("192.0.2.77", null)]
    [InlineData("2001:db8:77::1", null)]
    [InlineData("fe80::1%3", null)]
    public async Task AnAddressInsideTheInfrastructureOrWithAScopeIsNoAddress(
        string peer,
        string? expected
    )
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(options =>
                options.InfrastructureNetworks = [
                    "192.0.2.0/24",
                    "2001:db8:77::/48",
                ]
            )
        );

        AccessGateHost.ProbeResult result = await host.ProbeAsync(peer);

        Assert.Equal(expected, result.Text("address"));
    }

    [Fact]
    public async Task TheBffAddressIsAcceptedOnlyFromABffPeerAndNeverIsThePeer()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(AccessGateHost.Bff());

        AccessGateHost.ProbeResult fromBff = await host.ProbeAsync(
            "10.1.2.3",
            Proof,
            ("X-Bff-Client-IP", Visitor)
        );
        AccessGateHost.ProbeResult withoutProof = await host.ProbeAsync(
            "10.1.2.3"
        );
        AccessGateHost.ProbeResult elsewhere = await host.ProbeAsync(
            "203.0.113.9",
            Proof,
            ("X-Bff-Client-IP", Visitor)
        );

        Assert.Equal(Visitor, fromBff.Text("address"));
        Assert.Null(withoutProof.Text("address"));
        Assert.Null(elsewhere.Text("address"));
        Assert.Equal("Allow", elsewhere.Text("anonymous"));
    }

    [Fact]
    public async Task AForwardedValueIsNeverTrustedAsTheBffPeer()
    {
        // The forwarded-headers middleware runs before the gate, so the
        // peer the BFF middleware records is the header value: 10.1.2.3 is
        // inside BffPeers although the socket peer is not.
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Bff(options => options.AutoInstallGate = false),
            pipeline: app =>
            {
                app.UseForwardedHeaders(
                    new ForwardedHeadersOptions
                    {
                        ForwardedHeaders = ForwardedHeaders.XForwardedFor,
                        KnownProxies = { IPAddress.Parse("203.0.113.9") },
                    }
                );
                app.UseTasselliAccessGate();
            }
        );

        AccessGateHost.ProbeResult spoofed = await host.ProbeAsync(
            "203.0.113.9",
            ("X-Forwarded-For", "10.1.2.3"),
            Proof,
            ("X-Bff-Client-IP", Visitor)
        );
        AccessGateHost.ProbeResult direct = await host.ProbeAsync(
            "10.1.2.3",
            Proof,
            ("X-Bff-Client-IP", Visitor)
        );

        Assert.Null(spoofed.Text("address"));
        Assert.Equal("False", spoofed.Text("available"));
        Assert.Equal("Unavailable", spoofed.Text("anonymous"));
        Assert.Equal("Unavailable", spoofed.Text("blocks"));
        Assert.Contains(SecurityRules.AccessGateLate, host.SignalRules());
        Assert.Single(host.Errors);
        // The same forwarding that leaves no mark is no spoof.
        Assert.Equal(Visitor, direct.Text("address"));
        Assert.Equal("Allow", direct.Text("anonymous"));
    }

    [Fact]
    public async Task TheAutoInstalledGateRecordsThePeerBeforeAnyForwardedHeaders()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(AccessGateHost.Bff(), pipeline: app =>
            app.UseForwardedHeaders(
                new ForwardedHeadersOptions
                {
                    ForwardedHeaders = ForwardedHeaders.XForwardedFor,
                    KnownProxies = { IPAddress.Parse("203.0.113.9") },
                }
            )
        );

        AccessGateHost.ProbeResult result = await host.ProbeAsync(
            "203.0.113.9",
            ("X-Forwarded-For", "10.1.2.3"),
            Proof,
            ("X-Bff-Client-IP", Visitor)
        );

        Assert.Null(result.Text("address"));
        Assert.Equal("Allow", result.Text("anonymous"));
        Assert.Empty(host.Signals);
    }

    [Fact]
    public async Task AForwardingFeatureAfterTheGateUnderSocketPeerIsNoAddress()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(AccessGateHost.Socket(), pipeline: app =>
            app.UseBffClientIp(
                new BffClientIpOptions
                {
                    TrustBffClientIpHeader = true,
                    BffClientIpSecret = AccessGateHost.Secret,
                }
            )
        );

        AccessGateHost.ProbeResult first = await host.ProbeAsync("203.0.113.9");
        AccessGateHost.ProbeResult second = await host.ProbeAsync(
            "203.0.113.9"
        );

        Assert.Null(first.Text("address"));
        Assert.Null(second.Text("address"));
        Assert.Single(host.Errors);
        Assert.Single(host.SignalRules(), rule =>
            rule == SecurityRules.AccessGateLate
        );
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task HostForwardedHeadersFailEitherSourceAtStart(
        bool webDefaults
    )
    {
        // The web host defaults then install the forwarded-headers
        // middleware with no known proxy outside every startup filter, so a
        // direct client would choose its address with X-Forwarded-For.
        await using var socket = new AccessGateHost();
        await Assert.ThrowsAsync<OptionsValidationException>(() =>
            socket.StartAsync(
                AccessGateHost.Socket(),
                configuration: new() { ["FORWARDEDHEADERS_ENABLED"] = "true" },
                webDefaults: webDefaults
            )
        );

        await using var bff = new AccessGateHost();
        await Assert.ThrowsAnyAsync<Exception>(() =>
            bff.StartAsync(
                AccessGateHost.Bff(),
                configuration: new() { ["FORWARDEDHEADERS_ENABLED"] = "true" },
                webDefaults: webDefaults
            )
        );
    }

    [Fact]
    public async Task ForwardedHeadersBeforeAManualGateUnderSocketPeerAreUnavailable()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(options => options.AutoInstallGate = false),
            pipeline: app =>
            {
                app.UseForwardedHeaders(
                    new ForwardedHeadersOptions
                    {
                        ForwardedHeaders = ForwardedHeaders.XForwardedFor,
                        KnownProxies = { IPAddress.Parse("203.0.113.9") },
                    }
                );
                app.UseTasselliAccessGate();
            }
        );

        AccessGateHost.ProbeResult spoofed = await host.ProbeAsync(
            "203.0.113.9",
            ("X-Forwarded-For", "198.51.100.1")
        );
        AccessGateHost.ProbeResult direct = await host.ProbeAsync(
            "203.0.113.9"
        );

        Assert.Null(spoofed.Text("address"));
        Assert.Equal("False", spoofed.Text("available"));
        Assert.Equal("Unavailable", spoofed.Text("blocks"));
        Assert.Equal("Unavailable", spoofed.Text("anonymous"));
        Assert.Contains(SecurityRules.AccessGateLate, host.SignalRules());
        Assert.Equal("203.0.113.9", direct.Text("address"));
        Assert.Equal("Allow", direct.Text("anonymous"));
    }

    [Fact]
    public async Task AClientOriginalForHeaderFromABffPeerIsUnavailable()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(AccessGateHost.Bff());

        AccessGateHost.ProbeResult result = await host.ProbeAsync(
            "10.1.2.3",
            ("X-Original-For", "10.1.2.3"),
            Proof,
            ("X-Bff-Client-IP", Visitor)
        );

        Assert.Null(result.Text("address"));
        Assert.Equal("Unavailable", result.Text("anonymous"));
    }

    [Theory]
    [InlineData("X-Original-For")]
    [InlineData("X-Custom-Original")]
    public async Task ACustomOriginalForHeaderAndTheDefaultOneAreBothChecked(
        string header
    )
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(AccessGateHost.Socket(), services =>
            services.Configure<ForwardedHeadersOptions>(options =>
                options.OriginalForHeaderName = "X-Custom-Original"
            )
        );

        AccessGateHost.ProbeResult result = await host.ProbeAsync(
            "203.0.113.9",
            (header, "198.51.100.1")
        );

        Assert.Null(result.Text("address"));
        Assert.Equal("Unavailable", result.Text("anonymous"));
    }

    [Fact]
    public async Task AnIpv4MappedBffPeerIsInsideItsIpv4Network()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(AccessGateHost.Bff());

        AccessGateHost.ProbeResult result = await host.ProbeAsync(
            "::ffff:10.1.2.3",
            Proof,
            ("X-Bff-Client-IP", Visitor)
        );

        Assert.Equal(Visitor, result.Text("address"));
    }

    [Fact]
    public async Task ABffAddressInsideTheInfrastructureIsNoAddress()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Bff(options =>
                options.InfrastructureNetworks = ["198.51.100.0/24"]
            )
        );

        AccessGateHost.ProbeResult result = await host.ProbeAsync(
            "10.1.2.3",
            Proof,
            ("X-Bff-Client-IP", Visitor)
        );

        Assert.Null(result.Text("address"));
        Assert.Equal("True", result.Text("available"));
    }

    [Theory]
    [InlineData("InfrastructureNetworks", "0.0.0.0/7")]
    [InlineData("InfrastructureNetworks", "0.0.0.0/0")]
    [InlineData("BffPeers", "2000::/31")]
    [InlineData("BffPeers", "::/0")]
    public async Task ANetworkWiderThanTheLimitFailsAtStart(
        string list,
        string network
    )
    {
        await using var host = new AccessGateHost();

        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                host.StartAsync(
                    AccessGateHost.Bff(options =>
                    {
                        if (list == "BffPeers")
                        {
                            options.BffPeers = ["10.1.0.0/16", network];
                        }
                        else
                        {
                            options.InfrastructureNetworks = [network];
                        }
                    })
                )
            );

        Assert.Contains(
            list + " cannot hold a network wider than",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task NetworksAsWideAsTheLimitStart()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Bff(options =>
            {
                options.BffPeers = ["10.0.0.0/8", "2001:db8::/32"];
                options.InfrastructureNetworks = ["172.0.0.0/8", "2002::/32"];
            })
        );

        Assert.Equal(
            Visitor,
            (
                await host.ProbeAsync(
                    "10.1.2.3",
                    Proof,
                    ("X-Bff-Client-IP", Visitor)
                )
            ).Text("address")
        );
    }

    // --- blocks without an access address ----------------------------------

    [Fact]
    public async Task ABlockMatchesTheSocketPeerOfARequestWithoutAnAddress()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Bff(options =>
                options.StandingBlocks = [
                    new StandingBlock("abuse", "Abuse", ["203.0.113.0/24"]),
                ]
            )
        );

        AccessGateHost.ProbeResult outside = await host.ProbeAsync(
            "203.0.113.9",
            Proof,
            ("X-Bff-Client-IP", Visitor)
        );
        AccessGateHost.ProbeResult elsewhere = await host.ProbeAsync(
            "198.51.100.9"
        );

        Assert.Null(outside.Text("address"));
        Assert.Equal("Deny", outside.Text("blocks"));
        Assert.Equal("Deny", outside.Text("anonymous"));
        Assert.Equal("Allow", elsewhere.Text("blocks"));
        Assert.Equal("Allow", elsewhere.Text("anonymous"));
    }

    [Fact]
    public async Task AnOriginalForHeaderNeverHidesABlockedNonBffPeer()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Bff(options =>
                options.StandingBlocks = [
                    new StandingBlock("abuse", "Abuse", ["203.0.113.0/24"]),
                ]
            )
        );

        AccessGateHost.ProbeResult result = await host.ProbeAsync(
            "203.0.113.9",
            ("X-Original-For", "198.51.100.1")
        );

        Assert.Null(result.Text("address"));
        Assert.Equal("Unavailable", result.Text("blocks"));
        Assert.Equal("Unavailable", result.Text("anonymous"));
    }

    [Fact]
    public async Task ABlockMatchesTheSocketPeerWhenLateForwardingHidesTheAddress()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(options =>
                options.StandingBlocks = [
                    new StandingBlock("abuse", "Abuse", ["203.0.113.0/24"]),
                ]
            ),
            pipeline: app =>
                app.UseBffClientIp(
                    new BffClientIpOptions
                    {
                        TrustBffClientIpHeader = true,
                        BffClientIpSecret = AccessGateHost.Secret,
                    }
                )
        );

        AccessGateHost.ProbeResult result = await host.ProbeAsync(
            "203.0.113.9",
            Proof,
            ("X-Bff-Client-IP", Visitor)
        );

        Assert.Null(result.Text("address"));
        Assert.Equal("Deny", result.Text("blocks"));
        Assert.Equal("Deny", result.Text("anonymous"));
    }

    [Fact]
    public async Task AZoneRuleStillSeesNoAddressForANonBffPeer()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Bff(options =>
            {
                options.HostZones =
                [
                    new NetworkZone("office", "Office", ["198.51.100.0/24"]),
                ];
                options.HostRules =
                [
                    new AccessRule(
                        "inside",
                        AccessPoint.Anonymous,
                        AccessOutcome.Deny
                    )
                    {
                        Zone = ZoneCondition.InsideAny,
                    },
                ];
            })
        );

        AccessGateHost.ProbeResult result = await host.ProbeAsync(
            "198.51.100.9"
        );

        Assert.Null(result.Text("address"));
        Assert.Equal("Allow", result.Text("anonymous"));
    }

    // --- start checks -----------------------------------------------------

    [Theory]
    [MemberData(nameof(Invalid))]
    public async Task AnInvalidConfigurationFailsAtStart(string name)
    {
        await using var host = new AccessGateHost();

        await Assert.ThrowsAsync<OptionsValidationException>(() =>
            host.StartAsync(Configuration(name), services =>
            {
                if (name == "countries")
                {
                    services.RemoveAll<ICountryResolver>();
                }
            })
        );
    }

    [Fact]
    public async Task TheNetworkSectionThatEnablesForwardingFailsSocketPeerAtStart()
    {
        await using var host = new AccessGateHost();

        await Assert.ThrowsAsync<OptionsValidationException>(() =>
            host.StartAsync(
                AccessGateHost.Socket(),
                configuration: new()
                {
                    ["Network:TrustBffClientIpHeader"] = "true",
                    ["Network:BffClientIpSecret"] = AccessGateHost.Secret,
                }
            )
        );
    }

    [Fact]
    public async Task TheNetworkSectionIsTheBffOptionsWhenNoneAreSet()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Bff(options => options.BffClientIp = null),
            configuration: new()
            {
                ["Network:TrustBffClientIpHeader"] = "true",
                ["Network:BffClientIpSecret"] = AccessGateHost.Secret,
            }
        );

        AccessGateHost.ProbeResult result = await host.ProbeAsync(
            "10.1.2.3",
            Proof,
            ("X-Bff-Client-IP", Visitor)
        );

        Assert.Equal(Visitor, result.Text("address"));
    }

    [Fact]
    public async Task AMissingStoreFailsAtStartNotAtTheFirstRequest()
    {
        await using var host = new AccessGateHost();

        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                host.StartAsync(AccessGateHost.Socket(), store: false)
            );

        Assert.Contains(
            "IAccessPolicyStore",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task TenantZonesNeedTheTenantSnapshotsAtStart()
    {
        await using var without = new AccessGateHost();
        await Assert.ThrowsAsync<OptionsValidationException>(() =>
            without.StartAsync(
                AccessGateHost.Socket(options =>
                    options.AllowTenantZones = true
                )
            )
        );

        // A scoped provider of snapshots resolves under scope validation.
        await using var with = new AccessGateHost();
        await with.StartAsync(
            AccessGateHost.Socket(options => options.AllowTenantZones = true),
            services => services.AddScoped<IAccessTenantSnapshots, NoTenants>(),
            validateScopes: true
        );
        AccessGateHost.ProbeResult result = await with.ProbeAsync(
            "203.0.113.9"
        );
        Assert.Equal("Allow", result.Text("anonymous"));
    }

    [Fact]
    public async Task ACorrelationFilterAfterAccessFailsAtStart()
    {
        await using var late = new AccessGateHost();
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                late.StartAsync(AccessGateHost.Socket(), services =>
                    services.AddSingleton<IStartupFilter, FakeCorrelation>()
                )
            );
        Assert.Contains(
            "correlation",
            error.Message,
            StringComparison.OrdinalIgnoreCase
        );

        // Registered first it wraps the gate, which is the order the RFC wants.
        await using var first = new AccessGateHost();
        await first.StartAsync(AccessGateHost.Socket(), services =>
            services.Insert(
                0,
                ServiceDescriptor.Singleton<IStartupFilter, FakeCorrelation>()
            )
        );
        Assert.Equal(
            "Present",
            (await first.ProbeAsync("203.0.113.9")).Text("gate")
        );
    }

    [Fact]
    public async Task TheLimitsOfTheErasureFollowTheOptions()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(options =>
                options.ZoneTestLimit = new AttemptLimit(
                    TimeSpan.FromMinutes(5),
                    7
                )
            )
        );

        AttemptLimit limit = host
            .Services.GetRequiredService<IOptions<AccessLimitOptions>>()
            .Value.ZoneTestLimit;

        Assert.Equal(new AttemptLimit(TimeSpan.FromMinutes(5), 7), limit);
    }

    // --- the gate ---------------------------------------------------------

    [Fact]
    public async Task TheGateIsThereWithoutAnyZoneBlockOrCountry()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(AccessGateHost.Socket());

        AccessGateHost.ProbeResult result = await host.ProbeAsync(
            "203.0.113.9"
        );

        Assert.Equal("Present", result.Text("gate"));
        Assert.Equal("Allow", result.Text("blocks"));
        Assert.Equal("Allow", result.Text("anonymous"));
    }

    [Fact]
    public async Task TheGateRefusesNothingAndAStandingBlockIsADenyForTheRoute()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(options =>
                options.StandingBlocks = [
                    new StandingBlock("abuse", "Abuse", ["203.0.113.0/24"]),
                ]
            )
        );

        AccessGateHost.ProbeResult result = await host.ProbeAsync(
            "203.0.113.9"
        );

        // The probe route ran: the gate did not answer for it.
        Assert.Equal(200, result.Status);
        Assert.Equal("Deny", result.Text("blocks"));
        Assert.Equal("Deny", result.Text("anonymous"));
    }

    [Fact]
    public async Task ARuntimeBlockCreatedLaterRefusesAtOnce()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(AccessGateHost.Socket());
        Assert.Equal(
            "Allow",
            (await host.ProbeAsync("203.0.113.9")).Text("blocks")
        );

        host.Services.GetRequiredService<AccessPolicySnapshot>()
            .ReplaceRuntimeBlocks(
                [
                    new SourceBlock(
                        "later",
                        ["203.0.113.0/24"],
                        "Later",
                        host.Clock.GetUtcNow().AddHours(1)
                    ),
                ],
                host.Clock.GetUtcNow()
            );

        Assert.Equal(
            "Deny",
            (await host.ProbeAsync("203.0.113.9")).Text("blocks")
        );
    }

    [Fact]
    public async Task ARuntimeBlockSnapshotThatNeverLoadsTurnsUnavailable()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(AccessGateHost.Socket(), services =>
            services.AddScoped<IAccessPolicyStore>(_ =>
                throw new NotSupportedException()
            )
        );
        Assert.Contains(
            "(NotSupportedException)",
            Assert.Single(host.Errors),
            StringComparison.Ordinal
        );
        Assert.Equal(
            "Allow",
            (await host.ProbeAsync("203.0.113.9")).Text("blocks")
        );

        host.Clock.Advance(TimeSpan.FromMinutes(6));

        AccessGateHost.ProbeResult result = await host.ProbeAsync(
            "203.0.113.9"
        );
        Assert.Equal("Unavailable", result.Text("blocks"));
        Assert.Equal("Unavailable", result.Text("anonymous"));
    }

    [Fact]
    public async Task ARefusedBlockInsideAHostZoneOrTheInfrastructureIsNamedOnce()
    {
        // Ids unique to this test: each id is named once per process.
        string inZone = "zone-" + Guid.NewGuid().ToString("N");
        string inInfrastructure = "infra-" + Guid.NewGuid().ToString("N");
        await using var host = new AccessGateHost();
        DateTimeOffset expires = host.Clock.GetUtcNow().AddHours(1);
        host.StoredBlocks =
        [
            new SourceBlock("loaded", ["203.0.113.0/24"], "Loaded", expires),
        ];
        await host.StartAsync(
            AccessGateHost.Socket(options =>
            {
                options.HostZones =
                [
                    new NetworkZone("office", "Office", ["198.51.100.0/24"]),
                ];
                options.InfrastructureNetworks = ["192.0.2.0/24"];
            })
        );
        Assert.Equal(
            "Deny",
            (await host.ProbeAsync("203.0.113.9")).Text("blocks")
        );
        Assert.Empty(host.Errors);
        IHostedService refresh = Assert.Single(
            host.Services.GetServices<IHostedService>(),
            service => service.GetType().Name == "AccessBlockRefreshService"
        );

        host.StoredBlocks =
        [
            new SourceBlock(inZone, ["198.51.100.7"], "Zone", expires),
            new SourceBlock(
                inInfrastructure,
                ["192.0.2.0/25"],
                "Infra",
                expires
            ),
            new SourceBlock("other", ["203.0.114.0/24"], "Other", expires),
        ];
        await refresh.StopAsync(default);
        await refresh.StartAsync(default);
        await refresh.StopAsync(default);
        await refresh.StartAsync(default);

        // The previous list stays in force.
        Assert.Equal(
            "Deny",
            (await host.ProbeAsync("203.0.113.9")).Text("blocks")
        );
        Assert.Equal(
            2,
            host.Errors.Count(error =>
                error.Contains(
                    "(StrongAuthenticationException)",
                    StringComparison.Ordinal
                )
            )
        );
        Assert.Contains(
            "overlaps a host zone",
            Assert.Single(host.Errors, error =>
                error.Contains(inZone, StringComparison.Ordinal)
            ),
            StringComparison.Ordinal
        );
        Assert.Single(host.Errors, error =>
            error.Contains(inInfrastructure, StringComparison.Ordinal)
        );
        Assert.DoesNotContain(host.Errors, error =>
            error.Contains("other", StringComparison.Ordinal)
        );
        Assert.Equal(4, host.Errors.Count);
    }

    [Fact]
    public async Task AHostRuleAtAnonymousDeniesOutsideItsZoneAndSubjectRulesAreSkipped()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(options =>
            {
                options.HostZones =
                [
                    new NetworkZone("office", "Office", ["203.0.113.0/24"]),
                ];
                options.HostRules =
                [
                    new AccessRule(
                        "outside",
                        AccessPoint.Anonymous,
                        AccessOutcome.Deny
                    )
                    {
                        Zone = ZoneCondition.OutsideZone,
                        ZoneId = "office",
                    },
                    new AccessRule(
                        "staff",
                        AccessPoint.Anonymous,
                        AccessOutcome.Deny
                    )
                    {
                        SubjectRoles = ["staff"],
                    },
                ];
            })
        );

        Assert.Equal(
            "Allow",
            (await host.ProbeAsync("203.0.113.9")).Text("anonymous")
        );
        Assert.Equal(
            "Deny",
            (await host.ProbeAsync("198.51.100.1")).Text("anonymous")
        );
    }

    [Fact]
    public async Task AProductRequestResolvesNoCountryAndAPointResolvesOnce()
    {
        await using var host = new AccessGateHost();
        host.Resolver.Country = "IT";
        await host.StartAsync(
            AccessGateHost.Socket(options =>
                options.Countries = new CountryConditions(["RU"], [])
            )
        );

        await host.ProbeAsync("203.0.113.9");
        int afterProbe = host.Resolver.Calls;

        // The probe asks Anonymous once and a second time for the same
        // point: one lookup. A request that asks nothing makes none.
        Assert.Equal(1, afterProbe);
        using HttpResponseMessage plain = await host.Client.GetAsync(
            "/nothing"
        );
        Assert.Equal(1, host.Resolver.Calls);
    }

    [Fact]
    public async Task ADeniedCountryIsADenyAndAFailedResolutionUnderAnAllowListIsUnavailable()
    {
        await using var denied = new AccessGateHost();
        denied.Resolver.Country = "RU";
        await denied.StartAsync(
            AccessGateHost.Socket(options =>
                options.Countries = new CountryConditions(["RU"], [])
            )
        );
        Assert.Equal(
            "Deny",
            (await denied.ProbeAsync("203.0.113.9")).Text("anonymous")
        );

        await using var failing = new AccessGateHost();
        await failing.StartAsync(
            AccessGateHost.Socket(options =>
                options.Countries = new CountryConditions([], ["IT"])
            ),
            services =>
                services.AddSingleton<ICountryResolver>(new ThrowingResolver())
        );
        Assert.Equal(
            "Unavailable",
            (await failing.ProbeAsync("203.0.113.9")).Text("anonymous")
        );
    }

    [Fact]
    public async Task TheRequestContextEvaluatesTheRoutePoint()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(options =>
                options.HostRules = [
                    new AccessRule(
                        "login",
                        AccessPoint.Login,
                        AccessOutcome.Deny
                    ),
                ]
            )
        );

        await using AsyncServiceScope scope = host.Services.CreateAsyncScope();
        IAccessRequestContext unbound =
            scope.ServiceProvider.GetRequiredService<IAccessRequestContext>();
        Assert.False(unbound.IsAvailable);
        Assert.Equal(
            PreSessionStatus.Unavailable,
            (await unbound.PreSessionAsync(default)).Status
        );

        using HttpResponseMessage response = await host.Client.GetAsync(
            "/login-point"
        );
        Assert.Equal("Deny", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public void ARefusalIsTheMappedErrorOfItsStatus()
    {
        Assert.Null(
            new PreSessionResult(PreSessionStatus.Allow, null).AsRefusal()
        );
        StrongAuthenticationException denied =
            Assert.IsType<StrongAuthenticationException>(
                new PreSessionResult(PreSessionStatus.Deny, null).AsRefusal()
            );
        Assert.Equal("Authentication.AccessDenied", denied.Code);
        Assert.Equal(403, ErrorHttpStatus.Resolve(denied.ClientError!));
        StrongAuthenticationException unavailable =
            Assert.IsType<StrongAuthenticationException>(
                new PreSessionResult(
                    PreSessionStatus.Unavailable,
                    null
                ).AsRefusal()
            );
        Assert.IsType<AccessPolicyUnavailableError>(unavailable.ClientError);
        Assert.Equal(503, ErrorHttpStatus.Resolve(unavailable.ClientError!));
    }

    // --- fail closed ------------------------------------------------------

    [Fact]
    public async Task WithoutTheGateEveryPointAnswers503AndSignalsOnce()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(options => options.AutoInstallGate = false)
        );

        AccessGateHost.ProbeResult first = await host.ProbeAsync("203.0.113.9");
        AccessGateHost.ProbeResult second = await host.ProbeAsync(
            "203.0.113.9"
        );

        Assert.Equal(503, first.Status);
        Assert.Equal("Missing", first.Text("gate"));
        Assert.Equal(
            "Authentication.AccessPolicyUnavailable",
            first.Text("required")
        );
        Assert.Equal("503", first.Text("clientStatus"));
        Assert.Equal(503, second.Status);
        Assert.Equal([SecurityRules.AccessGateMissing], host.SignalRules());
        Assert.Equal(
            SecuritySeverity.High,
            Assert.Single(host.Signals).Severity
        );
        Assert.Single(host.Errors);
    }

    [Fact]
    public async Task AnEvaluatorThatThrowsIsUnavailable()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(AccessGateHost.Socket(), services =>
            services.AddScoped<IAccessPolicyEvaluator, ThrowingEvaluator>()
        );

        AccessGateHost.ProbeResult result = await host.ProbeAsync(
            "203.0.113.9"
        );

        Assert.Equal(200, result.Status);
        Assert.Equal("Unavailable", result.Text("anonymous"));
    }

    [Fact]
    public async Task ABlockLookupThatThrowsIsUnavailableNotAnError()
    {
        var clock = new FailingClock(
            new DateTimeOffset(2026, 12, 12, 10, 0, 0, TimeSpan.Zero)
        );
        await using var host = new AccessGateHost();
        await host.StartAsync(AccessGateHost.Socket(), services =>
            services.AddSingleton<TimeProvider>(clock)
        );
        clock.Failing = true;

        AccessGateHost.ProbeResult result = await host.ProbeAsync(
            "203.0.113.9"
        );

        Assert.Equal(200, result.Status);
        Assert.Equal("Unavailable", result.Text("blocks"));
    }

    [Fact]
    public async Task APointThatAsksForAFactorIsUnavailableBeforeASession()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(options =>
                options.HostRules = [
                    new AccessRule(
                        "factor",
                        AccessPoint.Login,
                        AccessOutcome.RequireMultiFactor
                    ),
                ]
            )
        );

        using HttpResponseMessage response = await host.Client.GetAsync(
            "/login-point"
        );

        Assert.Equal("Unavailable", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task AHostThatNeverRegisteredAccessKeepsItsBehaviour()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(configure: null);

        AccessGateHost.ProbeResult result = await host.ProbeAsync(
            "203.0.113.9"
        );

        Assert.Equal(200, result.Status);
        Assert.Equal("NotRegistered", result.Text("gate"));
        Assert.Empty(host.Signals);
        Assert.Empty(host.Errors);
    }

    [Fact]
    public async Task AGatePlacedAfterRoutingAnswers503Once()
    {
        await using var host = new AccessGateHost();
        bool routed = false;
        await host.StartAsync(
            AccessGateHost.Socket(options => options.AutoInstallGate = false),
            pipeline: app =>
            {
                app.UseRouting();
                app.Use(
                    (http, call) =>
                    {
                        routed = http.GetEndpoint() is not null;
                        return call(http);
                    }
                );
                app.UseTasselliAccessGate();
            },
            routing: false
        );

        AccessGateHost.ProbeResult first = await host.ProbeAsync("203.0.113.9");
        AccessGateHost.ProbeResult second = await host.ProbeAsync(
            "203.0.113.9"
        );

        Assert.True(routed);
        Assert.Null(first.Text("address"));
        Assert.Equal("False", first.Text("available"));
        Assert.Equal("Unavailable", first.Text("anonymous"));
        Assert.Equal("Unavailable", first.Text("blocks"));
        Assert.Equal("Unavailable", second.Text("anonymous"));
        Assert.Equal([SecurityRules.AccessGateLate], host.SignalRules());
        Assert.Equal(
            SecuritySeverity.Medium,
            Assert.Single(host.Signals).Severity
        );
        Assert.Single(host.Errors);
    }

    [Fact]
    public async Task AGatePlacedAfterAuthenticationOrAStartedResponseIsLate()
    {
        await using var authenticated = new AccessGateHost();
        await authenticated.StartAsync(
            AccessGateHost.Socket(options => options.AutoInstallGate = false),
            pipeline: app =>
            {
                app.Use(
                    (http, call) =>
                    {
                        http.Features.Set<IAuthenticateResultFeature>(
                            new FakeAuthenticated()
                        );
                        return call(http);
                    }
                );
                app.UseTasselliAccessGate();
            }
        );
        Assert.Equal(
            "Unavailable",
            (await authenticated.ProbeAsync("203.0.113.9")).Text("anonymous")
        );

        await using var started = new AccessGateHost();
        await started.StartAsync(
            AccessGateHost.Socket(options => options.AutoInstallGate = false),
            pipeline: app =>
            {
                app.Use(
                    async (http, call) =>
                    {
                        await http.Response.StartAsync();
                        await call(http);
                    }
                );
                app.UseTasselliAccessGate();
            }
        );
        AccessGateHost.ProbeResult afterStart = await started.ProbeAsync(
            "203.0.113.9"
        );
        Assert.Contains(SecurityRules.AccessGateLate, started.SignalRules());
        Assert.Equal("Unavailable", afterStart.Text("anonymous"));
        Assert.Equal("Unavailable", afterStart.Text("blocks"));
    }

    [Fact]
    public async Task ALateGateThrowsInDevelopment()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(options => options.AutoInstallGate = false),
            pipeline: app =>
            {
                app.UseRouting();
                app.UseTasselliAccessGate();
            },
            environment: Environments.Development,
            routing: false
        );

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.SendAsync("203.0.113.9")
            );
        Assert.Contains(
            "UseTasselliAccessGate",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AManualGateAndTheAutoInstalledOneDoNotDouble()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(AccessGateHost.Socket(), pipeline: app =>
            app.UseTasselliAccessGate()
        );

        AccessGateHost.ProbeResult result = await host.ProbeAsync(
            "203.0.113.9"
        );

        Assert.Equal("Allow", result.Text("anonymous"));
        Assert.Empty(host.Signals);
    }

    // --- metrics ----------------------------------------------------------

    [Fact]
    public async Task TheGateCountsTheDecisionsOfThePointsAndTheUnknownAddresses()
    {
        var seen = new List<(string Name, string Tags)>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meter) =>
        {
            if (
                instrument.Meter.Name == "Tasselli.Authentication"
                && instrument.Name.StartsWith(
                    "tasselli.access.",
                    StringComparison.Ordinal
                )
            )
            {
                meter.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (instrument, value, tags, _) =>
            {
                lock (seen)
                {
                    seen.Add(
                        (
                            instrument.Name,
                            string.Join(
                                ",",
                                tags.ToArray()
                                    .Select(tag => tag.Key + "=" + tag.Value)
                            )
                        )
                    );
                }
            }
        );
        listener.Start();
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Bff(options =>
                options.StandingBlocks = [
                    new StandingBlock("abuse", "Abuse", ["198.51.100.0/24"]),
                ]
            )
        );

        await host.ProbeAsync("10.1.2.3", Proof, ("X-Bff-Client-IP", Visitor));
        await host.ProbeAsync("10.1.2.3");
        await host.ProbeAsync("203.0.113.9");

        (string, string)[] snapshot;
        lock (seen)
        {
            snapshot = [.. seen];
        }
        Assert.Contains(
            (
                "tasselli.access.decisions",
                "point=anonymous,outcome=deny,reason=block"
            ),
            snapshot
        );
        Assert.Contains(
            ("tasselli.access.block.hits", "block=standing"),
            snapshot
        );
        Assert.Contains(
            (
                "tasselli.access.decisions",
                "point=anonymous,outcome=allow,reason=none"
            ),
            snapshot
        );
        Assert.Contains(
            ("tasselli.access.unknown_address", "bff_peer=True"),
            snapshot
        );
        Assert.Contains(
            ("tasselli.access.unknown_address", "bff_peer=False"),
            snapshot
        );
    }

    [Fact]
    public async Task TheBlockLookupCountsARefreshDecisionAndItsBlockHit()
    {
        List<(string Name, string Tags)> seen = Listen(
            out MeterListener listener
        );
        using (listener)
        {
            await using var host = new AccessGateHost();
            await host.StartAsync(AccessGateHost.Socket());
            host.Services.GetRequiredService<AccessPolicySnapshot>()
                .ReplaceRuntimeBlocks(
                    [
                        new SourceBlock(
                            "gate-refresh-metric",
                            ["203.0.113.0/24"],
                            "Metric",
                            host.Clock.GetUtcNow().AddHours(1)
                        ),
                    ],
                    host.Clock.GetUtcNow()
                );

            // The probe reads the blocks and the Anonymous point: one hit
            // each.
            await host.ProbeAsync("203.0.113.9");

            Assert.Equal(
                2,
                Snapshot(seen)
                    .Count(entry =>
                        entry
                        == (
                            "tasselli.access.block.hits",
                            "block=gate-refresh-metric"
                        )
                    )
            );
        }
    }

    [Fact]
    public async Task AnUnknownAddressUnderSocketPeerIsNeverCountedAsABffPeer()
    {
        List<(string Name, string Tags)> seen = Listen(
            out MeterListener listener
        );
        using (listener)
        {
            await using var host = new AccessGateHost();
            await host.StartAsync(
                AccessGateHost.Socket(options =>
                    options.InfrastructureNetworks = ["192.0.2.0/24"]
                )
            );

            await host.ProbeAsync("192.0.2.7");

            (string, string)[] snapshot = Snapshot(seen);
            Assert.Contains(
                ("tasselli.access.unknown_address", "bff_peer=False"),
                snapshot
            );
            Assert.DoesNotContain(
                ("tasselli.access.unknown_address", "bff_peer=True"),
                snapshot
            );
        }
    }

    // --- mutation follow-ups ----------------------------------------------

    [Theory]
    [MemberData(nameof(Reasons))]
    public async Task AnInvalidConfigurationFailsAtStartWithItsReason(
        string name,
        string reason
    )
    {
        await using var host = new AccessGateHost();

        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                host.StartAsync(Configuration(name), services =>
                {
                    if (name is "countries" or "allow-only")
                    {
                        services.RemoveAll<ICountryResolver>();
                    }
                })
            );

        Assert.Equal([reason], error.Failures);
    }

    [Fact]
    public async Task HostForwardedHeadersFailWithTheirReason()
    {
        await using var host = new AccessGateHost();

        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                host.StartAsync(
                    AccessGateHost.Socket(),
                    configuration: new()
                    {
                        ["FORWARDEDHEADERS_ENABLED"] = "true",
                    }
                )
            );

        Assert.Equal(
            [
                "The access gate cannot run with ASPNETCORE_FORWARDEDHEADERS_ENABLED (FORWARDEDHEADERS_ENABLED) on: the host would trust any X-Forwarded-For before the gate.",
            ],
            error.Failures
        );
    }

    [Fact]
    public async Task EmptyCountryListsNeedNoResolver()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(options =>
                options.Countries = new CountryConditions([], [])
            ),
            services => services.RemoveAll<ICountryResolver>()
        );

        Assert.Equal(
            "Allow",
            (await host.ProbeAsync("203.0.113.9")).Text("anonymous")
        );
    }

    [Fact]
    public async Task DefaultNetworkAndPolicyListsAreEmpty()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(options =>
            {
                options.InfrastructureNetworks = default;
                options.BffPeers = default;
                options.HostZones = default;
                options.HostRules = default;
                options.StandingBlocks = default;
            })
        );

        AccessGateHost.ProbeResult result = await host.ProbeAsync(
            "203.0.113.9"
        );

        Assert.Equal("203.0.113.9", result.Text("address"));
        Assert.Equal("Allow", result.Text("anonymous"));
    }

    [Fact]
    public async Task TheGateNeedsTheAccessRegistration()
    {
        await using var host = new AccessGateHost();

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.StartAsync(configure: null, pipeline: app =>
                    app.UseTasselliAccessGate()
                )
            );

        Assert.Equal(
            "Call AddTasselliAccess before UseTasselliAccessGate.",
            error.Message
        );
    }

    [Fact]
    public async Task AFreshStepUpRuleIsBoundedByTheIdentityStepUpAge()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(options =>
                options.HostRules = [
                    new AccessRule(
                        "fresh",
                        AccessPoint.StepUp,
                        AccessOutcome.RequireFreshStepUp
                    )
                    {
                        StepUpMaximumAge = TimeSpan.FromMinutes(30),
                    },
                ]
            ),
            services =>
                services.Configure<TasselliIdentityOptions>(options =>
                    options.StepUpMaximumAge = TimeSpan.FromHours(1)
                )
        );

        Assert.Equal(
            "Present",
            (await host.ProbeAsync("203.0.113.9")).Text("gate")
        );
    }

    [Fact]
    public async Task TenantZonesReachTheEvaluatorWhichIsAlsoTheCoverage()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(options => options.AllowTenantZones = true),
            services => services.AddScoped<IAccessTenantSnapshots, NoTenants>()
        );
        await using AsyncServiceScope scope = host.Services.CreateAsyncScope();
        IAccessPolicyEvaluator evaluator =
            scope.ServiceProvider.GetRequiredService<IAccessPolicyEvaluator>();

        AccessDecision decision = await evaluator.EvaluateAsync(
            new AccessRequest(
                AccessPoint.TenantEntry,
                AccessPolicyTestSupport.Subject,
                IPAddress.Parse("203.0.113.9"),
                LoginMethods.None,
                []
            )
            {
                TenantId = "tenant-1",
            },
            default
        );

        // The tenant snapshots were asked and had none for the tenant.
        Assert.True(decision.Unavailable);
        Assert.Same(
            evaluator,
            scope.ServiceProvider.GetRequiredService<IAccessCoverage>()
        );
    }

    [Fact]
    public async Task TheCorrelationCheckReadsOnlyTheFiltersAfterAccess()
    {
        // Access is the first filter and correlation comes after it.
        await using var first = new AccessGateHost();
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            first.StartAsync(AccessGateHost.Socket(), services =>
            {
                ServiceDescriptor access = AccessFilter(services);
                services.Remove(access);
                services.Insert(0, access);
                services.AddSingleton<IStartupFilter, FakeCorrelation>();
            })
        );

        // Correlation right before access wraps the gate.
        await using var before = new AccessGateHost();
        await before.StartAsync(AccessGateHost.Socket(), services =>
            services.Insert(
                services.IndexOf(AccessFilter(services)),
                ServiceDescriptor.Singleton<IStartupFilter, FakeCorrelation>()
            )
        );
        Assert.Equal(
            "Present",
            (await before.ProbeAsync("203.0.113.9")).Text("gate")
        );
    }

    [Fact]
    public async Task AManualGateAfterRoutingUnderTheAutoInstalledOneIsNotLate()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(),
            pipeline: app =>
            {
                app.UseRouting();
                app.UseTasselliAccessGate();
            },
            routing: false
        );

        AccessGateHost.ProbeResult result = await host.ProbeAsync(
            "203.0.113.9"
        );

        Assert.Equal("Allow", result.Text("anonymous"));
        Assert.Empty(host.Signals);
        Assert.Empty(host.Errors);
    }

    [Fact]
    public async Task APointIsOneAccessPointMember()
    {
        var context = new AccessRequestContext();
        Assert.False(context.IsAvailable);
        Assert.Null(context.Address);
        foreach (
            AccessPoint point in (AccessPoint[])
                [AccessPoint.None, AccessPoint.Login | AccessPoint.Refresh]
        )
        {
            ArgumentOutOfRangeException error =
                Assert.Throws<ArgumentOutOfRangeException>(() =>
                    context.UsePoint(point)
                );
            Assert.StartsWith(
                "Name one access point.",
                error.Message,
                StringComparison.Ordinal
            );
        }

        List<string> refused = [];
        bool found = false;
        AccessPoint bound = AccessPoint.None;
        IPAddress? address = null;
        await using var host = new AccessGateHost();
        await host.StartAsync(AccessGateHost.Socket(), pipeline: app =>
            app.Map("/edge", edge => edge.Run(async http =>
                {
                    found = http.GetAccessGate() is not null;
                    AccessGateFeature gate =
                        http.Features.Get<AccessGateFeature>()!;
                    AccessRequestContext request =
                        http.RequestServices.GetRequiredService<AccessRequestContext>();
                    foreach (
                        AccessPoint point in (AccessPoint[])
                            [
                                AccessPoint.None,
                                AccessPoint.Login | AccessPoint.Refresh,
                            ]
                    )
                    {
                        try
                        {
                            await gate.PreSessionAsync(point, default);
                        }
                        catch (ArgumentOutOfRangeException error)
                        {
                            refused.Add(error.Message);
                        }
                        try
                        {
                            request.Bind(gate, point);
                        }
                        catch (ArgumentOutOfRangeException error)
                        {
                            refused.Add(error.Message);
                        }
                    }
                    request.Bind(gate, AccessPoint.Login);
                    bound = request.Point;
                    address = request.Address;
                }))
        );

        using HttpResponseMessage response = await host.SendToAsync(
            "/edge",
            "203.0.113.9"
        );

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(found);
        Assert.Equal(4, refused.Count);
        Assert.All(refused, message =>
            Assert.StartsWith(
                "Name one access point.",
                message,
                StringComparison.Ordinal
            )
        );
        Assert.Equal(AccessPoint.Login, bound);
        Assert.Equal(IPAddress.Parse("203.0.113.9"), address);
    }

    [Fact]
    public async Task ACancelledEvaluationIsNotMemoized()
    {
        bool cancelled = false;
        PreSessionStatus? second = null;
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(),
            services =>
                services.AddScoped<
                    IAccessPolicyEvaluator,
                    CancellableEvaluator
                >(),
            pipeline: app => app.Map("/edge", edge => edge.Run(async http =>
                    {
                        AccessGateFeature gate = http.GetAccessGate()!;
                        using var stop = new CancellationTokenSource();
                        await stop.CancelAsync();
                        try
                        {
                            await gate.PreSessionAsync(
                                AccessPoint.Login,
                                stop.Token
                            );
                        }
                        catch (OperationCanceledException)
                        {
                            cancelled = true;
                        }
                        try
                        {
                            second = (
                                await gate.PreSessionAsync(
                                    AccessPoint.Login,
                                    default
                                )
                            ).Status;
                        }
                        catch (OperationCanceledException) { }
                    }))
        );

        using HttpResponseMessage response = await host.SendToAsync(
            "/edge",
            "203.0.113.9"
        );

        Assert.True(cancelled);
        Assert.Equal(PreSessionStatus.Allow, second);
    }

    [Fact]
    public async Task AnUnavailableAnswerCarriesAnUnavailableDecisionAndIsCounted()
    {
        AccessDecision? blocks = null;
        AccessDecision? anonymous = null;
        using var metrics = new AccessMetrics();
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(),
            services =>
                services.AddScoped<IAccessPolicyEvaluator, ThrowingEvaluator>(),
            pipeline: app => app.Map("/edge", edge => edge.Run(async http =>
                    {
                        AccessGateFeature gate = http.GetAccessGate()!;
                        if (http.Request.Headers.ContainsKey("X-Original-For"))
                        {
                            blocks = gate.Blocks.Decision;
                            return;
                        }
                        anonymous = (
                            await gate.PreSessionAsync(
                                AccessPoint.Anonymous,
                                default
                            )
                        ).Decision;
                    })),
            preserveContext: true
        );

        // An original-for header faults the gate: the block lookup is
        // Unavailable. The throwing evaluator makes the point Unavailable.
        using HttpResponseMessage faulted = await host.SendToAsync(
            "/edge",
            "203.0.113.9",
            ("X-Original-For", "198.51.100.1")
        );
        using HttpResponseMessage failing = await host.SendToAsync(
            "/edge",
            "203.0.113.9"
        );

        Assert.True(blocks?.Unavailable);
        Assert.True(anonymous?.Unavailable);
        Assert.Contains(
            (Decisions, "point=refresh,outcome=unavailable,reason=none"),
            metrics.Seen
        );
        Assert.Contains(
            (Decisions, "point=anonymous,outcome=unavailable,reason=none"),
            metrics.Seen
        );
    }

    [Fact]
    public async Task OnlyARequestWithoutAnAddressIsCountedAsUnknown()
    {
        using var metrics = new AccessMetrics();
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(options =>
                options.InfrastructureNetworks = ["192.0.2.0/24"]
            ),
            preserveContext: true
        );

        await host.ProbeAsync("203.0.113.9");
        await host.ProbeAsync(
            "203.0.113.9",
            ("X-Original-For", "198.51.100.1")
        );
        Assert.DoesNotContain(metrics.Seen, entry =>
            entry.Name == "tasselli.access.unknown_address"
        );

        await host.ProbeAsync("192.0.2.7");
        Assert.Equal(
            [("tasselli.access.unknown_address", "bff_peer=False")],
            metrics.Seen.Where(entry =>
                entry.Name == "tasselli.access.unknown_address"
            )
        );
    }

    [Fact]
    public async Task ABlockMatchesTheBffAddress()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Bff(options =>
                options.StandingBlocks = [
                    new StandingBlock("abuse", "Abuse", ["198.51.100.0/24"]),
                ]
            )
        );

        AccessGateHost.ProbeResult result = await host.ProbeAsync(
            "10.1.2.3",
            Proof,
            ("X-Bff-Client-IP", Visitor)
        );

        Assert.Equal(Visitor, result.Text("address"));
        Assert.Equal("Deny", result.Text("blocks"));
        Assert.Equal("Deny", result.Text("anonymous"));
    }

    [Fact]
    public async Task WithAnAddressTheEvaluatorDecidesNotThePeerLookup()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(options =>
                options.StandingBlocks = [
                    new StandingBlock("abuse", "Abuse", ["203.0.113.0/24"]),
                ]
            ),
            services =>
                services.AddScoped<IAccessPolicyEvaluator, AllowingEvaluator>()
        );

        AccessGateHost.ProbeResult result = await host.ProbeAsync(
            "203.0.113.9"
        );

        Assert.Equal("Deny", result.Text("blocks"));
        Assert.Equal("Allow", result.Text("anonymous"));
    }

    [Fact]
    public async Task APeerBlockOfAPointIsCountedAsItsDecision()
    {
        string id = "peer-" + Guid.NewGuid().ToString("N");
        List<(string Name, string Tags)> seen = Listen(
            out MeterListener listener
        );
        using (listener)
        {
            await using var host = new AccessGateHost();
            await host.StartAsync(AccessGateHost.Bff());
            host.Services.GetRequiredService<AccessPolicySnapshot>()
                .ReplaceRuntimeBlocks(
                    [
                        new SourceBlock(
                            id,
                            ["203.0.113.0/24"],
                            "Peer",
                            host.Clock.GetUtcNow().AddHours(1)
                        ),
                    ],
                    host.Clock.GetUtcNow()
                );

            // A non-BFF peer: no address, the peer is matched. The probe
            // reads the blocks and the Anonymous point: one hit each.
            AccessGateHost.ProbeResult result = await host.ProbeAsync(
                "203.0.113.9"
            );

            Assert.Equal("Deny", result.Text("anonymous"));
            Assert.Equal(
                2,
                Snapshot(seen)
                    .Count(entry =>
                        entry == ("tasselli.access.block.hits", "block=" + id)
                    )
            );
        }
    }

    [Fact]
    public async Task ABffPeerWithoutForwardingIsNeverMatchedAgainstTheBlocks()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Bff(options => options.AutoInstallGate = false),
            // Built without BffPeers, so a block over the BFF network is
            // accepted: only the gate keeps the BFF peer out of the lookup.
            services =>
                services.AddSingleton(
                    AccessPolicySnapshot.Create(
                        [],
                        [],
                        [new StandingBlock("bff", "Bff", ["10.1.0.0/16"])],
                        null,
                        new AccessValidationOptions
                        {
                            AllowPrivateRanges = true,
                        }
                    )
                ),
            // A BFF middleware of the host runs first with forwarding off,
            // so its feature stands and the BFF peer is a plain peer.
            pipeline: app =>
            {
                app.UseBffClientIp(new BffClientIpOptions());
                app.UseTasselliAccessGate();
            }
        );

        AccessGateHost.ProbeResult bff = await host.ProbeAsync(
            "10.1.2.3",
            Proof,
            ("X-Bff-Client-IP", Visitor)
        );

        Assert.Null(bff.Text("address"));
        Assert.Equal("Allow", bff.Text("blocks"));
        Assert.Equal("Allow", bff.Text("anonymous"));
    }

    [Fact]
    public async Task ARefusedBlockIsNamedAtTheFirstRefusedRead()
    {
        // An id unique to this test: each id is named once per process.
        string id = "first-" + Guid.NewGuid().ToString("N");
        await using var host = new AccessGateHost();
        host.StoredBlocks =
        [
            new SourceBlock(
                id,
                ["198.51.100.7"],
                "Zone",
                host.Clock.GetUtcNow().AddHours(1)
            ),
        ];

        await host.StartAsync(
            AccessGateHost.Socket(options =>
                options.HostZones = [
                    new NetworkZone("office", "Office", ["198.51.100.0/24"]),
                ]
            )
        );

        Assert.Single(host.Errors, error =>
            error.Contains(id, StringComparison.Ordinal)
        );
    }

    [Fact]
    public void TheRefreshReevaluationIsOnByDefault()
    {
        Assert.True(new TasselliAccessOptions().ReevaluateOnRefresh);
    }

    private static List<(string Name, string Tags)> Listen(
        out MeterListener listener
    )
    {
        var seen = new List<(string Name, string Tags)>();
        listener = new MeterListener
        {
            InstrumentPublished = (instrument, meter) =>
            {
                if (
                    instrument.Meter.Name == "Tasselli.Authentication"
                    && instrument.Name.StartsWith(
                        "tasselli.access.",
                        StringComparison.Ordinal
                    )
                )
                {
                    meter.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<long>(
            (instrument, value, tags, _) =>
            {
                lock (seen)
                {
                    seen.Add(
                        (
                            instrument.Name,
                            string.Join(
                                ",",
                                tags.ToArray()
                                    .Select(tag => tag.Key + "=" + tag.Value)
                            )
                        )
                    );
                }
            }
        );
        listener.Start();
        return seen;
    }

    private static (string, string)[] Snapshot(
        List<(string Name, string Tags)> seen
    )
    {
        lock (seen)
        {
            return [.. seen];
        }
    }

    private static ServiceDescriptor AccessFilter(
        IServiceCollection services
    ) =>
        services.Single(descriptor =>
            descriptor.ServiceType == typeof(IStartupFilter)
            && descriptor.ImplementationType?.Name == "AccessStartupFilter"
        );

    // An action is not serializable, so the theory names its configuration.
    private static Action<TasselliAccessOptions> Configuration(string name) =>
        name switch
        {
            "undeclared" => options => { },
            "peers" => AccessGateHost.Bff(options => options.BffPeers = []),
            "forwarding" => AccessGateHost.Bff(options =>
                options.BffClientIp = new BffClientIpOptions()
            ),
            "socket" => AccessGateHost.Socket(options =>
                options.BffClientIp = new BffClientIpOptions
                {
                    TrustBffClientIpHeader = true,
                    BffClientIpSecret = AccessGateHost.Secret,
                }
            ),
            "zone" => AccessGateHost.Socket(options =>
                options.HostZones = [
                    new NetworkZone("wide", "Wide", ["8.0.0.0/8"]),
                ]
            ),
            "limit" => AccessGateHost.Socket(options =>
                options.ZoneTestLimit = new AttemptLimit(TimeSpan.Zero, 30)
            ),
            "limit-max" => AccessGateHost.Socket(options =>
                options.ZoneTestLimit = new AttemptLimit(
                    TimeSpan.FromMinutes(1),
                    0
                )
            ),
            "allow-only" => AccessGateHost.Socket(options =>
                options.Countries = new CountryConditions([], ["IT"])
            ),
            "tenant" => AccessGateHost.Socket(options =>
                options.AllowTenantZones = true
            ),
            "headers-off" => AccessGateHost.Bff(options =>
                options.BffClientIp = new BffClientIpOptions
                {
                    ClientIpHeaderName = "X-Bff-Secret",
                }
            ),
            "headers" => AccessGateHost.Bff(options =>
                options.BffClientIp!.ClientIpHeaderName = "X-Bff-Secret"
            ),
            "secret" => AccessGateHost.Bff(options =>
                options.BffClientIp!.BffClientIpSecret = "short"
            ),
            "infrastructure" => AccessGateHost.Socket(options =>
                options.InfrastructureNetworks = ["not-a-network"]
            ),

            _ => AccessGateHost.Socket(options =>
                options.Countries = new CountryConditions(["XX"], [])
            ),
        };

    private sealed class FakeAuthenticated : IAuthenticateResultFeature
    {
        public AuthenticateResult? AuthenticateResult { get; set; }
    }

    private sealed class NoTenants : IAccessTenantSnapshots
    {
        public ValueTask<AccessTenantSnapshot?> GetAsync(
            string tenantId,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult<AccessTenantSnapshot?>(null);
    }

    private sealed class AllowingEvaluator : IAccessPolicyEvaluator
    {
        public ValueTask<AccessDecision> EvaluateAsync(
            AccessRequest request,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(AccessDecision.Allowed);
    }

    private sealed class CancellableEvaluator : IAccessPolicyEvaluator
    {
        public ValueTask<AccessDecision> EvaluateAsync(
            AccessRequest request,
            CancellationToken cancellationToken
        )
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(AccessDecision.Allowed);
        }
    }

    private sealed class ThrowingEvaluator : IAccessPolicyEvaluator
    {
        public ValueTask<AccessDecision> EvaluateAsync(
            AccessRequest request,
            CancellationToken cancellationToken
        ) => throw new InvalidOperationException("The policy is down.");
    }

    // A clock that starts working, so the snapshot builds, and fails once
    // the test turns it.
    private sealed class FailingClock(DateTimeOffset now) : TimeProvider
    {
        public bool Failing { get; set; }

        public override DateTimeOffset GetUtcNow() =>
            Failing ? throw new InvalidOperationException("No time.") : now;
    }

    private sealed class ThrowingResolver : ICountryResolver
    {
        public ValueTask<string?> ResolveAsync(
            IPAddress address,
            CancellationToken cancellationToken
        ) => throw new InvalidOperationException("The lookup is down.");
    }

    private sealed class FakeCorrelation
        : IStartupFilter,
            IRequestCorrelationStartupFilter
    {
        public Action<IApplicationBuilder> Configure(
            Action<IApplicationBuilder> next
        ) => next;
    }
}
