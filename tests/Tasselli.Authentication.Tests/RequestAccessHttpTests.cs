using System.Net;
using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Kernel.AspNetCore;

namespace Tasselli.Integrations.Tests;

// RFC 0002, Session behavior when the address changes: EvaluateEveryRequest
// applies the blocks, the host countries and the host Refresh rules to every
// request the session scheme authenticates. It refuses the request and ends
// nothing.
public sealed partial class SessionHttpTests
{
    private const string RequestDenied = "Authentication.AccessDenied";
    private const string RequestMe = "/auth/session/me";
    private const string RequestEnvelope = "/fixture/request-envelope";
    private const string RequestAnonymous = "/fixture/request-anonymous";

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ASessionWorksInsideTheZoneAndIsRefusedOutsideUntilItReturns(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        SessionEnds ends = new();
        await using var host = new HttpFixture();
        await StartRequestAsync(host, peer, ends: ends);
        Caller caller = await Caller.LoginAsync(host, profile);
        await AllowedAsync(caller);

        peer.Address = ZoneOutside;
        await DeniedAsync(caller);
        await DeniedAsync(caller);
        Assert.Equal(
            RequestDenied,
            await ErrorAsync(
                await caller.SendAsync("/protected-write", new { }),
                HttpStatusCode.Forbidden
            )
        );
        Assert.Equal(0, host.Writes);

        // Another address of the zone, then a refresh: the session is whole.
        peer.Address = ZoneOtherInside;
        await AllowedAsync(caller);
        await caller.RefreshAsync();
        await AllowedAsync(caller);
        Assert.Empty(ends.Ends);
        Assert.Equal(0, await ZoneAuditCountAsync(host, ZoneRevoked));
        Assert.Empty(await ZoneRowsAsync(host));
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task TheRequestCheckIsOffByDefault(SessionProfile profile)
    {
        Assert.False(new TasselliAccessOptions().EvaluateEveryRequest);
        AccessPeer peer = new() { Address = ZoneInside };
        using var metrics = new AccessMetrics();
        await using var host = new HttpFixture { PreserveContext = true };
        await StartRequestAsync(host, peer, configure: options =>
        {
            options.EvaluateEveryRequest = false;
            options.StandingBlocks = [RequestBlock()];
        });
        Caller caller = await Caller.LoginAsync(host, profile);

        foreach (string address in new[] { ZoneOutside, ZoneBlocked })
        {
            peer.Address = address;
            await AllowedAsync(caller);
        }

        Assert.DoesNotContain(metrics.Seen, item =>
            item.Tags.Contains("point=request", StringComparison.Ordinal)
        );
    }

    [Theory]
    [InlineData(SessionProfile.Browser, ZoneOutside)]
    [InlineData(SessionProfile.Native, ZoneOutside)]
    [InlineData(SessionProfile.Browser, ZoneBlocked)]
    [InlineData(SessionProfile.Native, ZoneBlocked)]
    public async Task ARefusedPersonCanStillSignOut(
        SessionProfile profile,
        string address
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        SessionEnds ends = new();
        await using var host = new HttpFixture();
        await StartRequestAsync(host, peer, ends: ends, configure: options =>
            options.StandingBlocks = [RequestBlock()]
        );
        Caller caller = await Caller.LoginAsync(host, profile);
        peer.Address = address;
        await DeniedAsync(caller);

        using HttpResponseMessage logout = await caller.LogoutAsync();

        Assert.Equal(HttpStatusCode.NoContent, logout.StatusCode);
        Assert.Equal(SessionEndReasons.Logout, Assert.Single(ends.Ends).Reason);
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ABlockAddedDuringASessionRefusesItsNextRequest(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = ZoneOutside };
        var signals = new RecordingSignalWriter();
        SessionEnds ends = new();
        await using var host = new HttpFixture();
        await StartRequestAsync(
            host,
            peer,
            rule: false,
            ends: ends,
            extra: services =>
                services.AddSingleton<ISecuritySignalWriter>(signals)
        );
        Caller caller = await Caller.LoginAsync(host, profile);
        await AllowedAsync(caller);
        AccessPolicySnapshot snapshot =
            host.App.Services.GetRequiredService<AccessPolicySnapshot>();
        DateTimeOffset now = host.State.Base.Clock.GetUtcNow();

        snapshot.ReplaceRuntimeBlocks(
            [
                new SourceBlock("bad", [ZoneOutside + "/32"], "test", null)
                {
                    Permanent = true,
                },
            ],
            now
        );
        await DeniedAsync(caller);
        await DeniedAsync(caller);
        // The scheme and the route both refuse this one, which counts once.
        using HttpResponseMessage refresh = await caller.SendRefreshAsync();
        Assert.Equal(HttpStatusCode.Unauthorized, refresh.StatusCode);

        // Each counts for the hourly row of the block; no row of their own.
        RefusedHour hour = Assert.Single(
            host.App.Services.GetRequiredService<AccessRefusals>().TakeAll(now)
        );
        Assert.Equal("bad", hour.BlockId);
        Assert.Equal(3, hour.Hits);
        Assert.Empty(await ZoneRowsAsync(host));
        Assert.Single(signals.Signals, signal =>
            signal.Rule == SecurityRules.AccessBlockHit
        );
        Assert.Empty(ends.Ends);

        snapshot.ReplaceRuntimeBlocks([], now);
        await AllowedAsync(caller);
    }

    [Fact]
    public async Task ABlockMatchesTheSocketPeerOfARequestWithoutAnAddress()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await host.StartAsync(
            services: ZoneServices(host, peer, null, null, options =>
            {
                options.EvaluateEveryRequest = true;
                options.AddressSource = ClientAddressSource.BffAuthenticated;
                options.BffPeers = ["198.51.100.250/32"];
                options.BffClientIp = new BffClientIpOptions
                {
                    TrustBffClientIpHeader = true,
                    BffClientIpSecret = new string('s', 32),
                };
                options.StandingBlocks = [RequestBlock()];
            })
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await AllowedAsync(caller);

        peer.Address = ZoneBlocked;

        await DeniedAsync(caller);
    }

    [Fact]
    public async Task AStaleBlockListRefusesTheRequestAndRecovers()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        // The only store read is the one that fails, so the list ages with
        // the clock.
        await StartRequestAsync(host, peer, rule: false, extra: services =>
            services.AddSingleton(Unusable.Of<IAccessPolicyStore>())
        );
        AccessPolicySnapshot snapshot =
            host.App.Services.GetRequiredService<AccessPolicySnapshot>();
        // A session younger than the list: its access token is still good
        // when the list goes stale.
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(4));
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await AllowedAsync(caller);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(2));

        Assert.Equal(
            ZoneUnavailable,
            await ErrorAsync(
                await caller.SendAsync(RequestMe),
                HttpStatusCode.ServiceUnavailable
            )
        );
        Assert.Equal(
            ZoneUnavailable,
            await EnvelopeAsync(
                await caller.SendAsync(RequestEnvelope),
                HttpStatusCode.ServiceUnavailable
            )
        );

        snapshot.ReplaceRuntimeBlocks([], host.State.Base.Clock.GetUtcNow());
        await AllowedAsync(caller);
    }

    // Late: the gate is there, but behind the authentication middleware.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AMissingOrLateGateRefusesTheRequest(bool late)
    {
        AccessPeer peer = new() { Address = ZoneInside };
        bool gated = true;
        await using var host = new HttpFixture();
        await StartRequestAsync(
            host,
            peer,
            configure: options => options.AutoInstallGate = false,
            extra: services =>
                services.AddSingleton<IStartupFilter>(
                    new SwitchedGateFilter(() => gated)
                ),
            map: app =>
            {
                if (late)
                {
                    app.UseTasselliAccessGate();
                }
            }
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await AllowedAsync(caller);

        gated = false;

        Assert.Equal(
            ZoneUnavailable,
            await ErrorAsync(
                await caller.SendAsync(RequestMe),
                HttpStatusCode.ServiceUnavailable
            )
        );
    }

    [Fact]
    public async Task AnUntrustedPeerRefusesTheRequest()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await StartRequestAsync(host, peer);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        peer.OriginalFor = true;

        Assert.Equal(
            ZoneUnavailable,
            await ErrorAsync(
                await caller.SendAsync(RequestMe),
                HttpStatusCode.ServiceUnavailable
            )
        );
    }

    [Fact]
    public async Task AnEvaluatorThatFailsRefusesTheRequest()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var evaluator = new SwitchedEvaluator();
        await using var host = new HttpFixture();
        await StartRequestAsync(host, peer, extra: services =>
            services.AddSingleton<IAccessPolicyEvaluator>(evaluator)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await AllowedAsync(caller);
        evaluator.Failing = true;

        Assert.Equal(
            ZoneUnavailable,
            await ErrorAsync(
                await caller.SendAsync(RequestMe),
                HttpStatusCode.ServiceUnavailable
            )
        );
    }

    [Theory]
    [InlineData(AccessOutcome.RequireMultiFactor)]
    [InlineData(AccessOutcome.RequireFreshStepUp)]
    public async Task AFactorRuleRefusesASessionWithoutOne(
        AccessOutcome outcome
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await StartRequestAsync(host, peer, outcome);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await AllowedAsync(caller);

        peer.Address = ZoneOutside;

        await DeniedAsync(caller);
        Assert.Equal(0, await ZoneAuditCountAsync(host, ZoneRevoked));
    }

    [Theory]
    [InlineData(AccessOutcome.RequireMultiFactor)]
    [InlineData(AccessOutcome.RequireFreshStepUp)]
    public async Task AFactorRuleLetsAMultiFactorSessionWorkWithoutAStepUp(
        AccessOutcome outcome
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await StartIdentityAsync(host, Admitted(host), more: services =>
            ZoneServices(host, peer, ZoneRule(outcome), null, options =>
                options.EvaluateEveryRequest = true
            )(services)
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        peer.Address = ZoneOutside;
        // Older than the one minute the rule asks of a step-up.
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(2));

        await AllowedAsync(caller);
        using HttpResponseMessage state = await caller.SendAsync(
            Identity + "/state"
        );
        Assert.Equal(HttpStatusCode.OK, state.StatusCode);
    }

    [Theory]
    [InlineData(AccessOutcome.RequireMultiFactor, HttpStatusCode.OK)]
    [InlineData(AccessOutcome.Deny, HttpStatusCode.Forbidden)]
    public async Task ASetupSessionMayFinishUnderAFactorRuleAndNotUnderADeny(
        AccessOutcome outcome,
        HttpStatusCode expected
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        host.State.Principals.Restriction = new(
            SessionRestrictionKind.SetupRequired,
            TimeSpan.FromMinutes(10)
        );
        await StartRequestAsync(host, peer, outcome);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        peer.Address = ZoneOutside;

        using HttpResponseMessage setup = await caller.SendAsync(
            "/restricted/setup"
        );

        Assert.Equal(expected, setup.StatusCode);
    }

    [Fact]
    public async Task TheStateAndTheEnvelopeRoutesRefuseWithTheSameCode()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await StartIdentityAsync(
            host,
            Admitted(host),
            more: services =>
                ZoneServices(
                    host,
                    peer,
                    ZoneRule(AccessOutcome.Deny),
                    null,
                    options => options.EvaluateEveryRequest = true
                )(services),
            map: MapRequestFixtures
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        using (
            HttpResponseMessage inside = await caller.SendAsync(
                Identity + "/state"
            )
        )
        {
            Assert.Equal(HttpStatusCode.OK, inside.StatusCode);
        }
        peer.Address = ZoneOutside;

        foreach (string path in new[] { Identity + "/state", RequestEnvelope })
        {
            Assert.Equal(
                RequestDenied,
                await EnvelopeAsync(
                    await caller.SendAsync(path),
                    HttpStatusCode.Forbidden
                )
            );
        }
    }

    [Theory]
    [InlineData(false, HttpStatusCode.Forbidden, "The request is not allowed.")]
    [InlineData(
        true,
        HttpStatusCode.ServiceUnavailable,
        "The access policy is unavailable; try again later."
    )]
    public async Task AConfirmedActionSaysWhyTheRequestIsRefused(
        bool untrusted,
        HttpStatusCode status,
        string message
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartActionAccessAsync(
            host,
            projects,
            peer,
            ZoneRule(AccessOutcome.Deny),
            options => options.EvaluateEveryRequest = true
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        peer.Address = ZoneOutside;
        peer.OriginalFor = untrusted;

        using HttpResponseMessage response = await caller.SendAsync(
            "/projects/" + id + "/delete",
            new { }
        );

        Assert.Equal(status, response.StatusCode);
        Assert.Contains(
            message,
            await response.Content.ReadAsStringAsync(),
            StringComparison.Ordinal
        );
        Assert.Equal(0, projects.Effects);
    }

    [Fact]
    public async Task AnAnonymousRouteAnswersARefusedSessionWithoutItsIdentity()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await StartRequestAsync(host, peer);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        Assert.Equal("known", await TextAsync(caller));

        peer.Address = ZoneOutside;

        Assert.Equal("nobody", await TextAsync(caller));

        static async Task<string> TextAsync(Caller caller)
        {
            using HttpResponseMessage response = await caller.SendAsync(
                RequestAnonymous
            );
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return await response.Content.ReadAsStringAsync();
        }
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task WithReevaluationOffARefreshOutsideKeepsARefusedSession(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await StartRequestAsync(host, peer, configure: options =>
            options.ReevaluateOnRefresh = false
        );
        Caller caller = await Caller.LoginAsync(host, profile);
        peer.Address = ZoneOutside;

        await caller.RefreshAsync();
        await DeniedAsync(caller);

        peer.Address = ZoneInside;
        await AllowedAsync(caller);
    }

    [Fact]
    public async Task ARefreshOutsideStillEndsTheSession()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await StartRequestAsync(host, peer);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        peer.Address = ZoneOutside;
        await DeniedAsync(caller);

        using HttpResponseMessage refresh = await caller.SendRefreshAsync();

        Assert.Equal(HttpStatusCode.Unauthorized, refresh.StatusCode);
        Assert.Equal(1, await ZoneAuditCountAsync(host, ZoneRevoked));
    }

    [Fact]
    public async Task ARequestInAnImpersonationSessionSeesTheStaffRoles()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        AccessRule rule = ZoneRule(AccessOutcome.Deny) with
        {
            SubjectRoles = ["staff"],
        };
        await StartImpersonationAsync(host, new Authorizer(), more: services =>
            ZoneServices(host, peer, rule, null, options =>
                options.EvaluateEveryRequest = true
            )(services)
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );
        await AllowedAsync(caller);

        // The target is a customer; the rule names the staff role.
        peer.Address = ZoneOutside;
        await DeniedAsync(caller);
        using HttpResponseMessage logout = await caller.LogoutAsync();
        Assert.Equal(HttpStatusCode.NoContent, logout.StatusCode);
    }

    [Fact]
    public async Task AHostCountryAppliesToEachRequestAndIsResolvedOnce()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        int asked = 0;
        var resolver = new AccessPolicyTestSupport.FakeResolver(address =>
        {
            Interlocked.Increment(ref asked);
            return ValueTask.FromResult<string?>(
                address.ToString() == ZoneOutside ? "US" : "IT"
            );
        });
        await using var host = new HttpFixture();
        await StartRequestAsync(
            host,
            peer,
            rule: false,
            configure: options => options.Countries = new(["US"], []),
            extra: services => services.AddSingleton<ICountryResolver>(resolver)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await AllowedAsync(caller);
        await AllowedAsync(caller);
        Assert.Equal(1, asked);

        peer.Address = ZoneOutside;
        await DeniedAsync(caller);
        await DeniedAsync(caller);
        Assert.Equal(2, asked);
    }

    // The tenant's policy needs the product's membership facts, so a request
    // is held to the host's rules alone and reads no tenant.
    [Fact]
    public async Task ATenantRuleIsNotReadOnEachRequest()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var tenants = new CountingTenants();
        await using var host = new HttpFixture();
        await StartRequestAsync(
            host,
            peer,
            rule: false,
            configure: options => options.AllowTenantZones = true,
            extra: services =>
            {
                services.AddSingleton<IAccessTenantSnapshots>(tenants);
                services.AddSingleton<IInteractiveSessionStore>(
                    new GuardStore(host.State.Base.Store)
                    {
                        Read = session => session with { ContextId = "team-a" },
                    }
                );
            }
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        int before = tenants.Reads;

        await AllowedAsync(caller);

        Assert.Equal(before, tenants.Reads);
    }

    [Theory]
    [InlineData(ZoneInside, true, true)]
    [InlineData(ZoneOutside, true, false)]
    [InlineData(ZoneInside, false, false)]
    public async Task ARememberedSessionIsHeldToItsZoneOnEachRequest(
        string address,
        bool enabled,
        bool allowed
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        string? fingerprint = null;
        await StartRequestAsync(
            host,
            peer,
            rule: false,
            configure: options =>
                options.RememberedFactor = enabled
                    ? new RememberedFactorOptions
                    {
                        AcknowledgeWeakerLogin = true,
                        Zones = ["office"],
                    }
                    : null,
            extra: services =>
            {
                services.AddSingleton(Unusable.Of<IRememberedFactorStore>());
                services.AddSingleton<IInteractiveSessionStore>(
                    new GuardStore(host.State.Base.Store)
                    {
                        Read = session =>
                            session with
                            {
                                Authentication = session.Authentication with
                                {
                                    RememberedFactorId = Guid.NewGuid(),
                                    RememberedFactorZoneId = "office",
                                    RememberedFactorZoneFingerprint =
                                        fingerprint,
                                },
                            },
                    }
                );
            }
        );
        fingerprint = host
            .App.Services.GetRequiredService<AccessPolicySnapshot>()
            .RelaxationZoneFingerprint("office");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        peer.Address = address;

        await (allowed ? AllowedAsync(caller) : DeniedAsync(caller));
    }

    // The reads are the session's own: the same with the option on and off,
    // for a request it lets through and for one it refuses.
    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task TheRequestCheckSendsNoDatabaseCommand(
        SessionProfile profile
    )
    {
        (int Inside, int Outside) off = await CommandsAsync(profile, false);
        (int Inside, int Outside) on = await CommandsAsync(profile, true);

        Assert.True(off.Inside > 0);
        Assert.Equal(off, on);
        Assert.Equal(on.Inside, on.Outside);
    }

    [Fact]
    public async Task ARequestIsCountedOnItsOwnPoint()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var metrics = new AccessMetrics();
        await using var host = new HttpFixture { PreserveContext = true };
        await StartRequestAsync(host, peer);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        await AllowedAsync(caller);
        peer.Address = ZoneOutside;
        await DeniedAsync(caller);

        Assert.Equal(
            [
                "point=request,outcome=allow,reason=none",
                "point=request,outcome=deny,reason=outside_zone",
            ],
            metrics
                .Seen.Where(item =>
                    item.Name == "tasselli.access.decisions"
                    && item.Tags.StartsWith(
                        "point=request",
                        StringComparison.Ordinal
                    )
                )
                .Select(item => item.Tags)
        );
    }

    // The commands of one request inside the zone and of one outside it.
    private static async Task<(int Inside, int Outside)> CommandsAsync(
        SessionProfile profile,
        bool on
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await StartRequestAsync(host, peer, configure: options =>
            options.EvaluateEveryRequest = on
        );
        Caller caller = await Caller.LoginAsync(host, profile);
        await AllowedAsync(caller);
        StoreCommands commands = host.State.Base.Commands;

        commands.Clear();
        await AllowedAsync(caller);
        int inside = commands.Count;
        peer.Address = ZoneOutside;
        commands.Clear();
        await (on ? DeniedAsync(caller) : AllowedAsync(caller));
        return (inside, commands.Count);
    }

    private static Task StartRequestAsync(
        HttpFixture host,
        AccessPeer peer,
        AccessOutcome outcome = AccessOutcome.Deny,
        bool rule = true,
        SessionEnds? ends = null,
        Action<TasselliAccessOptions>? configure = null,
        Action<IServiceCollection>? extra = null,
        Action<WebApplication>? map = null
    ) =>
        host.StartAsync(
            services: services =>
            {
                services.AddTasselliAuthorizationResults();
                ZoneServices(
                    host,
                    peer,
                    rule ? ZoneRule(outcome) : null,
                    ends,
                    options =>
                    {
                        options.EvaluateEveryRequest = true;
                        configure?.Invoke(options);
                    }
                )(services);
                extra?.Invoke(services);
            },
            map: app =>
            {
                map?.Invoke(app);
                MapRequestFixtures(app);
            }
        );

    private static void MapRequestFixtures(WebApplication app)
    {
        app.MapGet(RequestEnvelope, () => "ok")
            .RequireAuthorization()
            .WithTasselliDenials();
        app.MapGet(RequestAnonymous, (HttpContext http) =>
                http.User.Identity?.IsAuthenticated == true ? "known" : "nobody"
            )
            .AllowAnonymous();
    }

    private static StandingBlock RequestBlock() =>
        new("test", "test", [ZoneBlocked + "/32"]);

    private static async Task AllowedAsync(Caller caller)
    {
        using HttpResponseMessage response = await caller.SendAsync(RequestMe);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private static async Task DeniedAsync(Caller caller)
    {
        using HttpResponseMessage response = await caller.SendAsync(RequestMe);
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        using var json = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        // The code and the trace id, and no reason.
        Assert.Equal(
            ["code", "traceId"],
            json.RootElement.EnumerateObject().Select(item => item.Name)
        );
        Assert.Equal(
            RequestDenied,
            json.RootElement.GetProperty("code").GetString()
        );
    }

    // A port whose every member fails: what is not asked never notices.
    public class Unusable : DispatchProxy
    {
        public static T Of<T>()
            where T : class => Create<T, Unusable>();

        protected override object? Invoke(
            MethodInfo? targetMethod,
            object?[]? args
        ) => throw new InvalidOperationException("Not to be called.");
    }

    // Installs the gate by hand, for the requests the test says.
    private sealed class SwitchedGateFilter(Func<bool> gated) : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(
            Action<IApplicationBuilder> next
        ) =>
            app =>
            {
                app.UseWhen(
                    _ => gated(),
                    branch => branch.UseTasselliAccessGate()
                );
                next(app);
            };
    }

    private sealed class SwitchedEvaluator : IAccessPolicyEvaluator
    {
        public bool Failing { get; set; }

        public ValueTask<AccessDecision> EvaluateAsync(
            AccessRequest request,
            CancellationToken cancellationToken
        ) =>
            Failing
                ? throw new InvalidOperationException("Policy down.")
                : ValueTask.FromResult(AccessDecision.Allowed);
    }
}
