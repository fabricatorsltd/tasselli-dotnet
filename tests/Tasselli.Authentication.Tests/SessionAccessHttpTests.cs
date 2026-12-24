using System.Collections.Immutable;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// RFC 0002, Session behavior when the address changes: the Refresh point
// inside RefreshAsync and the StepUp point inside ElevateAsync, over the real
// session store behind a host whose socket peer the test chooses. A rule
// refuses, or asks a factor of, every refresh or elevation from outside the
// office zone.
public sealed partial class SessionHttpTests
{
    private const string ZoneInside = "198.51.100.7";
    private const string ZoneOtherInside = "198.51.100.8";
    private const string ZoneOutside = "203.0.113.50";
    private const string ZoneBlocked = "203.0.113.9";
    private const string ZoneRevoked = "Authentication.SessionRevoked";
    private const string ZoneUnavailable =
        "Authentication.AccessPolicyUnavailable";
    private const string ZoneNativeRefresh = "/auth/session/native/refresh";

    private static readonly string[] TenantIds = ["team-a", "team-b"];

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ARefreshInsideTheZoneRotatesAndWritesNothing(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await host.StartAsync(
            services: ZoneServices(host, peer, ZoneRule(AccessOutcome.Deny))
        );
        Caller caller = await Caller.LoginAsync(host, profile);

        await caller.RefreshAsync();
        await caller.RefreshAsync();

        Assert.Empty(await ZoneRowsAsync(host));
        Assert.Equal(0, await ZoneAuditCountAsync(host, ZoneRevoked));
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ADenyAtRefreshEndsTheSessionFromAnyAddress(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        SessionEnds ends = new();
        await using var host = new HttpFixture();
        var guard = new GuardStore(host.State.Base.Store);
        await host.StartAsync(services: services =>
        {
            services.AddSingleton<IInteractiveSessionStore>(guard);
            ZoneServices(host, peer, ZoneRule(AccessOutcome.Deny), ends)(
                services
            );
        });
        Caller caller = await Caller.LoginAsync(host, profile);
        peer.Address = ZoneOutside;

        Assert.Equal(
            "Authentication.InvalidSession",
            await ErrorAsync(
                await caller.SendRefreshAsync(),
                HttpStatusCode.Unauthorized
            )
        );

        // Nothing rotated, and the session is gone: the same token refuses
        // from inside the zone too.
        Assert.Equal(0, guard.Refreshes);
        peer.Address = ZoneInside;
        Assert.Equal(
            "Authentication.InvalidSession",
            await ErrorAsync(
                await caller.SendRefreshAsync(),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Equal(1, await ZoneAuditCountAsync(host, ZoneRevoked));
        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal("refresh", row.Point);
        Assert.Equal("deny", row.Outcome);
        Assert.Equal("outside_zone", row.Reason);
        Assert.Equal("refresh-deny", row.RuleId);
        Assert.Null(row.TenantId);
        SessionEnd end = Assert.Single(ends.Ends, end =>
            end.Reason == SessionEndReasons.AccessPolicy
        );
        Assert.Equal(host.State.Base.Subject, end.Subject);
    }

    [Theory]
    [InlineData(SessionProfile.Browser, AccessOutcome.RequireMultiFactor)]
    [InlineData(SessionProfile.Native, AccessOutcome.RequireMultiFactor)]
    [InlineData(SessionProfile.Browser, AccessOutcome.RequireFreshStepUp)]
    [InlineData(SessionProfile.Native, AccessOutcome.RequireFreshStepUp)]
    public async Task AFactorAtRefreshRevokesAPrimarySessionAndAsksForALogin(
        SessionProfile profile,
        AccessOutcome outcome
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        SessionEnds ends = new();
        await using var host = new HttpFixture();
        var guard = new GuardStore(host.State.Base.Store);
        await host.StartAsync(services: services =>
        {
            services.AddSingleton<IInteractiveSessionStore>(guard);
            ZoneServices(host, peer, ZoneRule(outcome), ends)(services);
        });
        Caller caller = await Caller.LoginAsync(host, profile);
        peer.Address = ZoneOutside;

        Assert.Equal(
            "Authentication.MfaLoginRequired",
            await ErrorAsync(
                await caller.SendRefreshAsync(),
                HttpStatusCode.Unauthorized
            )
        );

        Assert.Equal(0, guard.Refreshes);
        peer.Address = ZoneInside;
        Assert.Equal(
            "Authentication.InvalidSession",
            await ErrorAsync(
                await caller.SendRefreshAsync(),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Equal(1, await ZoneAuditCountAsync(host, ZoneRevoked));
        Assert.Single(ends.Ends, end =>
            end.Reason == SessionEndReasons.AccessPolicy
        );
        // The row records the real reason, which the answer does not.
        Assert.Equal(
            outcome == AccessOutcome.RequireMultiFactor
                ? "require_multi_factor"
                : "require_fresh_step_up",
            Assert.Single(await ZoneRowsAsync(host)).Outcome
        );
    }

    [Theory]
    [InlineData(SessionProfile.Browser, AccessOutcome.RequireMultiFactor)]
    [InlineData(SessionProfile.Native, AccessOutcome.RequireFreshStepUp)]
    public async Task AFactorAtRefreshChangesNothingForAMultiFactorSession(
        SessionProfile profile,
        AccessOutcome outcome
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        SessionEnds ends = new();
        await using var host = new HttpFixture();
        await StartZoneIdentityAsync(host, peer, ZoneRule(outcome), ends);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await Caller.PasskeyLoginAsync(host, profile, device);
        peer.Address = ZoneOutside;

        await caller.RefreshAsync();
        await caller.RefreshAsync();
        await caller.RefreshAsync();

        Assert.Equal(0, await ZoneAuditCountAsync(host, ZoneRevoked));
        Assert.DoesNotContain(ends.Ends, end =>
            end.Reason == SessionEndReasons.AccessPolicy
        );
        // A decision that refuses nothing is written once per session and
        // hour, whatever the number of refreshes.
        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal("refresh", row.Point);
        Assert.Null(row.TenantId);
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task AnUnreadablePolicyRefusesTheRefreshAndKeepsTheToken(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        bool failing = false;
        var resolver = new AccessPolicyTestSupport.FakeResolver(address =>
            failing && address.ToString() == ZoneOtherInside
                ? throw new InvalidOperationException("Resolver down.")
                : ValueTask.FromResult<string?>("IT")
        );
        await using var host = new HttpFixture();
        var guard = new GuardStore(host.State.Base.Store);
        await host.StartAsync(services: services =>
        {
            services.AddSingleton<IInteractiveSessionStore>(guard);
            services.AddSingleton<ICountryResolver>(resolver);
            ZoneServices(host, peer, null, null, options =>
                options.Countries = new([], ["IT"])
            )(services);
        });
        Caller caller = await Caller.LoginAsync(host, profile);
        peer.Address = ZoneOtherInside;
        failing = true;

        Assert.Equal(
            ZoneUnavailable,
            await ErrorAsync(
                await caller.SendRefreshAsync(),
                HttpStatusCode.ServiceUnavailable
            )
        );

        // Nothing rotated and nothing revoked: the same token refreshes
        // once the resolver answers.
        Assert.Equal(0, guard.Refreshes);
        failing = false;
        await caller.RefreshAsync();
        Assert.Equal(1, guard.Refreshes);
        Assert.Equal(0, await ZoneAuditCountAsync(host, ZoneRevoked));
        Assert.Empty(await ZoneRowsAsync(host));
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task AHostCountryDenyAtRefreshEndsTheSession(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var resolver = new AccessPolicyTestSupport.FakeResolver(address =>
            ValueTask.FromResult<string?>(
                address.ToString() == ZoneOutside ? "US" : "IT"
            )
        );
        var signals = new RecordingSignalWriter();
        await using var host = new HttpFixture();
        await host.StartAsync(services: services =>
        {
            services.AddSingleton<ICountryResolver>(resolver);
            services.AddSingleton<ISecuritySignalWriter>(signals);
            ZoneServices(host, peer, null, null, options =>
                options.Countries = new(["US"], [])
            )(services);
        });
        Caller caller = await Caller.LoginAsync(host, profile);
        peer.Address = ZoneOutside;

        Assert.Equal(
            "Authentication.InvalidSession",
            await ErrorAsync(
                await caller.SendRefreshAsync(),
                HttpStatusCode.Unauthorized
            )
        );

        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal("country", row.Reason);
        Assert.Equal("US", row.Country);
        Assert.Equal(1, await ZoneAuditCountAsync(host, ZoneRevoked));
        // The denial raises the country signal; the subject has its own row.
        SecuritySignal signal = Assert.Single(signals.Signals);
        Assert.Equal(SecurityRules.AccessCountryDenied, signal.Rule);
        Assert.Equal("country:US:host", signal.PlacementKey);
    }

    // With the re-evaluation off a session no remembered factor admitted is
    // judged by nothing, as before RFC 0002: a context the store answers
    // that the read did not have is not cleared (this store could not).
    [Fact]
    public async Task WithReevaluationOffARefreshLeavesTheContextAlone()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await host.StartAsync(services: services =>
        {
            ZoneServices(host, peer, null, null, options =>
                options.ReevaluateOnRefresh = false
            )(services);
            services.AddSingleton<IInteractiveSessionStore>(
                new GuardStore(host.State.Base.Store)
                {
                    Refreshed = grant =>
                        grant with
                        {
                            Session = grant.Session with
                            {
                                ContextId = "context-2",
                            },
                        },
                }
            );
        });
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        using HttpResponseMessage refreshed = await caller.SendRefreshAsync();

        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task WithReevaluationOffOnlyBlocksStillRefuseARefresh(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await host.StartAsync(
            services: ZoneServices(
                host,
                peer,
                ZoneRule(AccessOutcome.Deny),
                null,
                options =>
                {
                    options.ReevaluateOnRefresh = false;
                    options.StandingBlocks =
                    [
                        new StandingBlock(
                            "test",
                            "test",
                            [ZoneBlocked + "/32"]
                        ),
                    ];
                }
            )
        );
        Caller caller = await Caller.LoginAsync(host, profile);

        // The Deny rule would refuse this address, and does not.
        peer.Address = ZoneOutside;
        await caller.RefreshAsync();
        Assert.Empty(await ZoneRowsAsync(host));

        peer.Address = ZoneBlocked;
        Assert.Equal(
            "Authentication.InvalidSession",
            await ErrorAsync(
                await caller.SendRefreshAsync(),
                HttpStatusCode.Unauthorized
            )
        );
        peer.Address = ZoneOutside;
        await caller.RefreshAsync();
        Assert.Equal(0, await ZoneAuditCountAsync(host, ZoneRevoked));
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task AHostWithoutAccessRefreshesAndElevatesAsBefore(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        EnableElevation(host);
        Caller caller = await Caller.LoginAsync(host, profile);

        await caller.RefreshAsync();
        using HttpResponseMessage elevated = await caller.SendAsync(
            "/auth/session/" + caller.Path + "/elevate",
            new { proof = await StepUpAsync(caller) }
        );

        elevated.EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task ARefreshInAnImpersonationSessionSeesTheStaffRoles()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        SessionEnds ends = new();
        await using var host = new HttpFixture();
        AccessRule rule = ZoneRule(AccessOutcome.Deny) with
        {
            SubjectRoles = ["staff"],
        };
        await StartImpersonationAsync(host, new Authorizer(), more: services =>
            ZoneServices(host, peer, rule, ends)(services)
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );
        await caller.RefreshAsync();
        peer.Address = ZoneOutside;

        // The target is a customer; the rule names the staff role.
        Assert.Equal(
            "Authentication.InvalidSession",
            await ErrorAsync(
                await caller.SendRefreshAsync(),
                HttpStatusCode.Unauthorized
            )
        );

        Assert.Single(ends.Ends, end =>
            end.Reason == SessionEndReasons.AccessPolicy
        );
        Assert.Single(await ZoneRowsAsync(host));
    }

    [Theory]
    [InlineData(SessionProfile.Browser, AccessOutcome.Deny)]
    [InlineData(SessionProfile.Native, AccessOutcome.Deny)]
    [InlineData(SessionProfile.Browser, AccessOutcome.RequireMultiFactor)]
    [InlineData(SessionProfile.Native, AccessOutcome.RequireFreshStepUp)]
    public async Task ATenantOutcomeAtRefreshOnlyClearsTheSelectedContext(
        SessionProfile profile,
        AccessOutcome outcome
    )
    {
        using var metrics = new AccessMetrics();
        AccessPeer peer = new() { Address = ZoneInside };
        SessionEnds ends = new();
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture { PreserveContext = true };
        var tenants = new CountingTenants();
        tenants.Set("team-a", TenantPolicy("team-a", outcome));
        AssertionClaims claims = await StartTenantAsync(
            host,
            signing,
            peer,
            tenants,
            ends
        );
        Caller caller = await Caller.LoginAsync(host, profile);
        await SelectAsync(caller, "team-a");
        peer.Address = ZoneOutside;

        JsonElement grant = await caller.RefreshAsync();

        // The refresh itself works, the assertion carries no context and the
        // selection stays cleared from inside the zone too.
        Assert.False(
            Part(Context(caller, grant), 1).TryGetProperty("ctx", out _)
        );
        peer.Address = ZoneInside;
        Assert.False(
            Part(Context(caller, await caller.RefreshAsync()), 1)
                .TryGetProperty("ctx", out _)
        );
        Assert.Equal(0, await ZoneAuditCountAsync(host, ZoneRevoked));
        Assert.Empty(ends.Ends);
        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal("refresh", row.Point);
        Assert.Equal("team-a", row.TenantId);
        Assert.Contains("team-a", claims.Checks);
        // The tenant's decision is the one counted.
        Assert.Contains(metrics.Seen, seen =>
            seen.Name == "tasselli.access.decisions"
            && (
                seen.Tags.StartsWith(
                    "point=refresh,outcome=require",
                    StringComparison.Ordinal
                )
                || seen.Tags.StartsWith(
                    "point=refresh,outcome=deny",
                    StringComparison.Ordinal
                )
            )
        );
    }

    [Fact]
    public async Task ATenantWithoutARuleAtRefreshKeepsTheContext()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        var tenants = new CountingTenants();
        tenants.Set("team-a", TenantPolicy("team-a", null));
        tenants.Set("team-b", TenantPolicy("team-b", AccessOutcome.Deny));
        AssertionClaims claims = await StartTenantAsync(
            host,
            signing,
            peer,
            tenants,
            new SessionEnds()
        );
        claims.Allowed.Add("team-b");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        peer.Address = ZoneOutside;

        // Team A has policy and no rule that matches: its context stays.
        Assert.Equal(
            "team-a",
            Part(Context(caller, await caller.RefreshAsync()), 1)
                .GetProperty("ctx")
                .GetString()
        );
        await SelectAsync(caller, "team-b");
        Assert.False(
            Part(Context(caller, await caller.RefreshAsync()), 1)
                .TryGetProperty("ctx", out _)
        );
    }

    [Fact]
    public async Task AMultiFactorSessionKeepsItsContextUnderAHostOrATenantFactor()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        var tenants = new CountingTenants();
        tenants.Set(
            "team-a",
            TenantPolicy("team-a", AccessOutcome.RequireMultiFactor)
        );
        tenants.Set("team-b", TenantPolicy("team-b", null));
        AssertionClaims claims = await StartTenantAsync(
            host,
            signing,
            peer,
            tenants,
            new SessionEnds(),
            hostRule: ZoneRule(AccessOutcome.RequireMultiFactor)
        );
        claims.Allowed.Add("team-b");
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        await SelectAsync(caller, "team-b");
        peer.Address = ZoneOutside;

        // The host's factor is met and says nothing about the tenant: the
        // context stays. The same factor from the tenant's own rule is met
        // by the same session, and that context stays too.
        Assert.Equal(
            "team-b",
            Part(Context(caller, await caller.RefreshAsync()), 1)
                .GetProperty("ctx")
                .GetString()
        );
        await SelectAsync(caller, "team-a");
        Assert.Equal(
            "team-a",
            Part(Context(caller, await caller.RefreshAsync()), 1)
                .GetProperty("ctx")
                .GetString()
        );
        Assert.Equal(0, await ZoneAuditCountAsync(host, ZoneRevoked));
        // The host's met factor is written once, as the host's.
        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Null(row.TenantId);
    }

    [Fact]
    public async Task ATenantThatCannotBeReadRefusesTheRefreshAndKeepsTheContext()
    {
        using var metrics = new AccessMetrics();
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture { PreserveContext = true };
        var tenants = new CountingTenants();
        tenants.Set("team-a", TenantPolicy("team-a", null));
        AssertionClaims claims = await StartTenantAsync(
            host,
            signing,
            peer,
            tenants,
            new SessionEnds()
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        tenants.Set("team-a", null);

        // Unreadable tenant policy is 503 from anywhere, nothing revoked.
        Assert.Equal(
            ZoneUnavailable,
            await ErrorAsync(
                await caller.SendRefreshAsync(),
                HttpStatusCode.ServiceUnavailable
            )
        );
        Assert.Contains(
            (
                "tasselli.access.decisions",
                "point=refresh,outcome=unavailable,reason=none"
            ),
            metrics.Seen
        );
        claims.CheckThrows = true;
        Assert.Equal(
            ZoneUnavailable,
            await ErrorAsync(
                await caller.SendRefreshAsync(),
                HttpStatusCode.ServiceUnavailable
            )
        );

        claims.CheckThrows = false;
        tenants.Set("team-a", TenantPolicy("team-a", null));
        Assert.Equal(
            "team-a",
            Part(Context(caller, await caller.RefreshAsync()), 1)
                .GetProperty("ctx")
                .GetString()
        );
        Assert.Equal(0, await ZoneAuditCountAsync(host, ZoneRevoked));
    }

    [Fact]
    public async Task ATenantThatCannotBeReadWinsOverAHostDenyAtRefresh()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        SessionEnds ends = new();
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        var tenants = new CountingTenants();
        tenants.Set("team-a", TenantPolicy("team-a", null));
        await StartTenantAsync(
            host,
            signing,
            peer,
            tenants,
            ends,
            hostRule: ZoneRule(AccessOutcome.Deny)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        peer.Address = ZoneOutside;
        tenants.Set("team-a", null);

        // The host refuses this address, and the tenant cannot be read: as
        // in the fold, the policy that cannot be read answers, 503, and the
        // session is not revoked on a decision that is not known.
        Assert.Equal(
            ZoneUnavailable,
            await ErrorAsync(
                await caller.SendRefreshAsync(),
                HttpStatusCode.ServiceUnavailable
            )
        );
        Assert.Equal(0, await ZoneAuditCountAsync(host, ZoneRevoked));
        Assert.Empty(ends.Ends);

        // Once the tenant can be read the host's Deny ends the session.
        tenants.Set("team-a", TenantPolicy("team-a", null));
        Assert.Equal(
            "Authentication.InvalidSession",
            await ErrorAsync(
                await caller.SendRefreshAsync(),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Equal(1, await ZoneAuditCountAsync(host, ZoneRevoked));
    }

    [Fact]
    public async Task AContextTheSubjectCannotSelectIsNeverLookedUpAsATenant()
    {
        AccessPeer peer = new() { Address = ZoneOutside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        var tenants = new CountingTenants();
        tenants.Set("team-a", TenantPolicy("team-a", AccessOutcome.Deny));
        AssertionClaims claims = await StartTenantAsync(
            host,
            signing,
            peer,
            tenants,
            new SessionEnds()
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        int selecting = tenants.Reads;
        await SelectAsync(caller, "team-a");
        claims.Allowed.Clear();
        // The selection itself read the tenant's entry rules.
        int selected = tenants.Reads;
        Assert.Equal(selecting + 1, selected);

        // The product withdrew the membership: the issuer clears the context
        // and the tenant store is never read for it.
        JsonElement grant = await caller.RefreshAsync();

        Assert.False(
            Part(Context(caller, grant), 1).TryGetProperty("ctx", out _)
        );
        Assert.Equal(selected, tenants.Reads);
        Assert.Empty(await ZoneRowsAsync(host));
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ADenyAtElevateIs403AndLeavesTheProofUnspent(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var guard = new GuardStore(host.State.Base.Store);
        await host.StartAsync(services: services =>
        {
            services.AddSingleton<IInteractiveSessionStore>(guard);
            ZoneServices(
                host,
                peer,
                ZoneRule(AccessOutcome.Deny, AccessPoint.StepUp)
            )(services);
        });
        EnableElevation(host);
        Caller caller = await Caller.LoginAsync(host, profile);
        string proof = await StepUpAsync(caller);
        string path = "/auth/session/" + caller.Path + "/elevate";
        peer.Address = ZoneOutside;

        Assert.Equal(
            "Authentication.AccessDenied",
            await ErrorAsync(
                await caller.SendAsync(path, new { proof }),
                HttpStatusCode.Forbidden
            )
        );

        Assert.Equal(0, guard.Elevations);
        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal("step_up", row.Point);
        Assert.Equal("deny", row.Outcome);
        // The same proof elevates once the request comes from inside.
        peer.Address = ZoneInside;
        using HttpResponseMessage accepted = await caller.SendAsync(
            path,
            new { proof }
        );
        accepted.EnsureSuccessStatusCode();
        Assert.Equal(1, guard.Elevations);
        Assert.Equal(0, await ZoneAuditCountAsync(host, ZoneRevoked));
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task AnUnreadablePolicyAtElevateIs503AndLeavesTheProofUnspent(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        bool failing = false;
        var resolver = new AccessPolicyTestSupport.FakeResolver(address =>
            failing && address.ToString() == ZoneOtherInside
                ? throw new InvalidOperationException("Resolver down.")
                : ValueTask.FromResult<string?>("IT")
        );
        await using var host = new HttpFixture();
        var guard = new GuardStore(host.State.Base.Store);
        await host.StartAsync(services: services =>
        {
            services.AddSingleton<IInteractiveSessionStore>(guard);
            services.AddSingleton<ICountryResolver>(resolver);
            ZoneServices(host, peer, null, null, options =>
                options.Countries = new([], ["IT"])
            )(services);
        });
        EnableElevation(host);
        Caller caller = await Caller.LoginAsync(host, profile);
        string proof = await StepUpAsync(caller);
        string path = "/auth/session/" + caller.Path + "/elevate";
        peer.Address = ZoneOtherInside;
        failing = true;

        Assert.Equal(
            ZoneUnavailable,
            await ErrorAsync(
                await caller.SendAsync(path, new { proof }),
                HttpStatusCode.ServiceUnavailable
            )
        );

        Assert.Equal(0, guard.Elevations);
        failing = false;
        using HttpResponseMessage accepted = await caller.SendAsync(
            path,
            new { proof }
        );
        accepted.EnsureSuccessStatusCode();
    }

    [Theory]
    [InlineData(SessionProfile.Browser, AccessOutcome.RequireMultiFactor)]
    [InlineData(SessionProfile.Native, AccessOutcome.RequireFreshStepUp)]
    public async Task AFactorAtElevateIsLeftToTheEndpointThatNeedsIt(
        SessionProfile profile,
        AccessOutcome outcome
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await host.StartAsync(
            services: ZoneServices(
                host,
                peer,
                ZoneRule(outcome, AccessPoint.StepUp)
            )
        );
        EnableElevation(host);
        Caller caller = await Caller.LoginAsync(host, profile);
        peer.Address = ZoneOutside;

        using HttpResponseMessage elevated = await caller.SendAsync(
            "/auth/session/" + caller.Path + "/elevate",
            new { proof = await StepUpAsync(caller) }
        );

        elevated.EnsureSuccessStatusCode();
        // The decision is audited as a step-up decision that was not Allow.
        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal("step_up", row.Point);
        Assert.Equal(
            outcome == AccessOutcome.RequireMultiFactor
                ? "require_multi_factor"
                : "require_fresh_step_up",
            row.Outcome
        );
    }

    [Fact]
    public async Task AnAuditRowThatCannotBeWrittenAtElevateLeavesTheProofUnspent()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var guard = new GuardStore(host.State.Base.Store);
        await host.StartAsync(services: services =>
        {
            services.AddSingleton<IInteractiveSessionStore>(guard);
            ZoneServices(
                host,
                peer,
                ZoneRule(AccessOutcome.RequireMultiFactor, AccessPoint.StepUp)
            )(services);
        });
        EnableElevation(host);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string proof = await StepUpAsync(caller);
        string path = "/auth/session/native/elevate";
        ((AuditProbe)host.Audit!).Fail = true;
        peer.Address = ZoneOutside;

        Assert.Equal(
            ZoneUnavailable,
            await ErrorAsync(
                await caller.SendAsync(path, new { proof }),
                HttpStatusCode.ServiceUnavailable
            )
        );

        Assert.Equal(0, guard.Elevations);
        ((AuditProbe)host.Audit!).Fail = false;
        using HttpResponseMessage accepted = await caller.SendAsync(
            path,
            new { proof }
        );
        accepted.EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task ADenyAtElevateRevealsNothingWhenElevationIsOff()
    {
        AccessPeer peer = new() { Address = ZoneOutside };
        await using var host = new HttpFixture();
        await host.StartAsync(
            services: ZoneServices(
                host,
                peer,
                ZoneRule(AccessOutcome.Deny, AccessPoint.StepUp)
            )
        );
        peer.Address = ZoneInside;
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string proof = await StepUpAsync(caller);
        peer.Address = ZoneOutside;

        // The same answer for everyone: elevation is off, Deny or not.
        Assert.Equal(
            "Authentication.ElevationUnavailable",
            await ErrorAsync(
                await caller.SendAsync(
                    "/auth/session/native/elevate",
                    new { proof }
                ),
                HttpStatusCode.Forbidden
            )
        );
        Assert.Empty(await ZoneRowsAsync(host));
    }

    [Fact]
    public async Task ATenantDenyZoneAtElevateRefusesTheSelectedContextsSessions()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        var tenants = new CountingTenants();
        tenants.Set(
            "team-a",
            TenantPolicy("team-a", AccessOutcome.Deny, AccessPoint.StepUp)
        );
        IdentityFactsSource facts = Admitted(host);
        facts.Tenants["team-a"] = new AuthenticationTenantFacts(
            "team-a",
            ["admin"]
        );
        await host.StartAsync(
            services: services =>
            {
                services.AddSingleton<IAuthenticationFactsSource>(facts);
                services.AddSingleton<ISessionClaimsSource>(
                    new AssertionClaims()
                );
                services.AddSingleton<IAccessTenantSnapshots>(tenants);
                services.AddTasselliIdentity(_ => { }, passwords: false);
                services.AddTasselliSessionAssertions(options =>
                    options.Keys = [Key("k1", signing)]
                );
                ZoneServices(host, peer, null, null, options =>
                    options.AllowTenantZones = true
                )(services);
            },
            map: app => app.MapTasselliSessionContext()
        );
        EnableElevation(host);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        string proof = await StepUpAsync(caller);
        peer.Address = ZoneOutside;

        Assert.Equal(
            "Authentication.AccessDenied",
            await ErrorAsync(
                await caller.SendAsync(
                    "/auth/session/native/elevate",
                    new { proof }
                ),
                HttpStatusCode.Forbidden
            )
        );

        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal("team-a", row.TenantId);
        peer.Address = ZoneInside;
        using HttpResponseMessage accepted = await caller.SendAsync(
            "/auth/session/native/elevate",
            new { proof }
        );
        accepted.EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task AGateThatCannotBeTrustedRefusesElevateWith503AndSpendsNoProof()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var guard = new GuardStore(host.State.Base.Store);
        await host.StartAsync(services: services =>
        {
            services.AddSingleton<IInteractiveSessionStore>(guard);
            ZoneServices(host, peer, null)(services);
        });
        EnableElevation(host);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string proof = await StepUpAsync(caller);
        string path = "/auth/session/native/elevate";

        // An original-for header marks a peer that cannot be trusted: every
        // access point of the request answers 503.
        peer.OriginalFor = true;
        Assert.Equal(
            ZoneUnavailable,
            await ErrorAsync(
                await caller.SendAsync(path, new { proof }),
                HttpStatusCode.ServiceUnavailable
            )
        );

        Assert.Equal(0, guard.Elevations);
        peer.OriginalFor = false;
        using HttpResponseMessage accepted = await caller.SendAsync(
            path,
            new { proof }
        );
        accepted.EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task ARetryOfARefreshThatClearedTheContextCarriesNoContext()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        var tenants = new CountingTenants();
        tenants.Set("team-a", TenantPolicy("team-a", AccessOutcome.Deny));
        await StartTenantAsync(host, signing, peer, tenants, new SessionEnds());
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        peer.Address = ZoneOutside;
        string binding = caller.Login.GetProperty("binding").GetString()!;
        var body = new
        {
            refreshToken = caller.Login.GetProperty("refreshToken").GetString(),
            requestId = InteractiveSessionService.NewRequestId(),
        };

        JsonElement cleared = await GrantAsync(
            await host.SendAsync(ZoneNativeRefresh, body, binding)
        );
        JsonElement retried = await GrantAsync(
            await host.SendAsync(ZoneNativeRefresh, body, binding)
        );

        // The retry is answered with the grant saved at the rotation, before
        // the clear; it still issues no assertion for the cleared tenant.
        Assert.Equal(
            cleared.GetProperty("refreshToken").GetString(),
            retried.GetProperty("refreshToken").GetString()
        );
        Assert.False(
            Part(Context(caller, cleared), 1).TryGetProperty("ctx", out _)
        );
        Assert.False(
            Part(Context(caller, retried), 1).TryGetProperty("ctx", out _)
        );
    }

    [Fact]
    public async Task ARevokeDecidedAtRefreshIsNotCancelledWithTheRequest()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();
        using var cancel = new CancellationTokenSource();

        // The client goes away once access has decided: the revoke still
        // lands, so the same refresh token never works again.
        await InteractiveSessionGuardTests.InvalidSessionAsync(() =>
            f.Sessions.RefreshAsync(
                grant.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                f.Client(grant),
                async (_, _) =>
                {
                    await cancel.CancelAsync();
                    return RefreshAccessOutcome.Revoke;
                },
                cancel.Token
            )
        );

        await InteractiveSessionGuardTests.InvalidSessionAsync(() =>
            f.Sessions.RefreshAsync(
                grant.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                f.Client(grant)
            )
        );
    }

    [Fact]
    public async Task AnAuditRowThatCannotBeWrittenNeverKeepsTheSessionFromTheRevoke()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        SessionEnds ends = new();
        await using var host = new HttpFixture();
        await host.StartAsync(
            services: ZoneServices(
                host,
                peer,
                ZoneRule(AccessOutcome.Deny),
                ends
            )
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        ((AuditProbe)host.Audit!).Fail = true;
        peer.Address = ZoneOutside;

        Assert.Equal(
            "Authentication.InvalidSession",
            await ErrorAsync(
                await caller.SendRefreshAsync(),
                HttpStatusCode.Unauthorized
            )
        );

        peer.Address = ZoneInside;
        Assert.Equal(
            "Authentication.InvalidSession",
            await ErrorAsync(
                await caller.SendRefreshAsync(),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Equal(1, await ZoneAuditCountAsync(host, ZoneRevoked));
        Assert.Single(ends.Ends, end =>
            end.Reason == SessionEndReasons.AccessPolicy
        );
    }

    [Fact]
    public async Task AnAuditRowThatCannotBeWrittenRefusesARefreshThatWouldRotate()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        var tenants = new CountingTenants();
        tenants.Set("team-a", TenantPolicy("team-a", AccessOutcome.Deny));
        await StartTenantAsync(host, signing, peer, tenants, new SessionEnds());
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        ((AuditProbe)host.Audit!).Fail = true;
        peer.Address = ZoneOutside;

        // The context would be cleared and the token rotated, with no row
        // of why: 503, and nothing changes.
        Assert.Equal(
            ZoneUnavailable,
            await ErrorAsync(
                await caller.SendRefreshAsync(),
                HttpStatusCode.ServiceUnavailable
            )
        );

        ((AuditProbe)host.Audit!).Fail = false;
        peer.Address = ZoneInside;
        Assert.Equal(
            "team-a",
            Part(Context(caller, await caller.RefreshAsync()), 1)
                .GetProperty("ctx")
                .GetString()
        );
        Assert.Empty(await ZoneRowsAsync(host));
    }

    [Fact]
    public async Task AHostEvaluatorOfItsOwnNeverWaitsOnTheTenantSources()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        var tenants = new CountingTenants();
        tenants.Set("team-a", TenantPolicy("team-a", AccessOutcome.Deny));
        AssertionClaims claims = await StartTenantAsync(
            host,
            signing,
            peer,
            tenants,
            new SessionEnds(),
            extra: services =>
                services.AddScoped<IAccessPolicyEvaluator, AllowEvaluator>()
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        peer.Address = ZoneOutside;
        claims.CheckThrows = true;

        // Its decision stands for the host's and no tenant is read for it,
        // so neither a claims outage nor the tenant's Deny shows at refresh.
        await caller.RefreshAsync();

        Assert.Equal(0, tenants.Reads);
        Assert.Empty(await ZoneRowsAsync(host));
    }

    [Fact]
    public async Task AMultiFactorSessionMeetsATenantFactorAndATenantDenyStillClears()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        var tenants = new CountingTenants();
        tenants.Set(
            "team-a",
            TenantPolicy("team-a", AccessOutcome.RequireFreshStepUp)
        );
        tenants.Set("team-b", TenantPolicy("team-b", AccessOutcome.Deny));
        AssertionClaims claims = await StartTenantAsync(
            host,
            signing,
            peer,
            tenants,
            new SessionEnds()
        );
        claims.Allowed.Add("team-b");
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        await SelectAsync(caller, "team-a");
        peer.Address = ZoneOutside;

        Assert.Equal(
            "team-a",
            Part(Context(caller, await caller.RefreshAsync()), 1)
                .GetProperty("ctx")
                .GetString()
        );
        Assert.Equal(
            "team-a",
            Part(Context(caller, await caller.RefreshAsync()), 1)
                .GetProperty("ctx")
                .GetString()
        );
        // One row for the met factor in this hour, one in the next, then
        // one for each clear.
        AccessEvaluation met = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal("team-a", met.TenantId);
        Assert.Equal("require_fresh_step_up", met.Outcome);
        host.State.Base.Clock.Advance(TimeSpan.FromHours(1));
        host.App.Services.GetRequiredService<AccessPolicySnapshot>()
            .ReplaceRuntimeBlocks([], host.State.Base.Clock.GetUtcNow());
        await caller.RefreshAsync();
        await caller.RefreshAsync();
        Assert.Equal(2, (await ZoneRowsAsync(host)).Length);

        await SelectAsync(caller, "team-b");
        Assert.False(
            Part(Context(caller, await caller.RefreshAsync()), 1)
                .TryGetProperty("ctx", out _)
        );
        await SelectAsync(caller, "team-b");
        Assert.False(
            Part(Context(caller, await caller.RefreshAsync()), 1)
                .TryGetProperty("ctx", out _)
        );
        AccessEvaluation[] rows = await ZoneRowsAsync(host);
        Assert.Equal(4, rows.Length);
        Assert.All(rows[2..], row => Assert.Equal("deny", row.Outcome));
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ASetupSessionThatAFactorRuleAdmittedSurvivesItsRefresh(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = ZoneOutside };
        await using LoginHost host = await LoginHost.StartAsync(
            services: LoginAccessHttpTests.Access(
                peer,
                null,
                ImmutableArray.Create(
                    LoginAccessHttpTests.Rule(AccessOutcome.RequireMultiFactor),
                    ZoneRule(AccessOutcome.RequireMultiFactor)
                )
            )
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);
        JsonElement value = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );
        client.Remember(value);

        // The rule that made it a setup session at login leaves it to enroll
        // a factor at refresh: it is not ended for the factor it lacks.
        await client.RefreshedAsync();
        await client.RefreshedAsync();

        // One row for the login, one for the refreshes of this hour.
        Assert.Equal(
            2,
            await host.F.AuditCountAsync("Authentication.AccessEvaluated")
        );
        Assert.Equal(
            0,
            await host.F.AuditCountAsync("Authentication.SessionRevoked")
        );
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task AFactorEnrolledFromASetupSessionLeavesAPrimarySessionThatTheRuleEnds(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = ZoneOutside };
        await using LoginHost host = await LoginHost.StartAsync(
            services: LoginAccessHttpTests.Access(
                peer,
                null,
                ImmutableArray.Create(
                    LoginAccessHttpTests.Rule(AccessOutcome.RequireMultiFactor),
                    ZoneRule(AccessOutcome.RequireMultiFactor)
                )
            )
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);
        client.Remember(await LoginHost.ValueAsync(await client.LoginAsync()));
        JsonElement totp = await LoginHost.ValueAsync(
            await client.PostAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" }
            )
        );

        JsonElement enrolled = await LoginHost.ValueAsync(
            await client.PostAsync(
                Identity + "/factors/totp/enrollment/complete",
                new
                {
                    challengeId = totp.GetProperty("challengeId").GetString(),
                    code = host.Code(
                        totp.GetProperty("sharedSecret").GetString()!
                    ),
                }
            )
        );

        // The setup restriction is lifted and the session stays Primary.
        // signInAgainForMfa follows the subject's MFA policy, which the
        // access rule is not part of, so it stays false; the rule ends the
        // session at its next refresh with MfaLoginRequired instead, and a
        // login then asks for the new factor.
        Assert.False(enrolled.GetProperty("signInAgainForMfa").GetBoolean());
        JsonElement session = (
            await LoginHost.ValueAsync(
                await client.SendAsync(Identity + "/state")
            )
        ).GetProperty("session");
        Assert.Equal("primary", session.GetProperty("assurance").GetString());
        Assert.True(
            !session.TryGetProperty("restriction", out JsonElement restriction)
                || restriction.ValueKind == JsonValueKind.Null,
            session.GetRawText()
        );
        Assert.Equal(
            "Authentication.MfaLoginRequired",
            await ErrorAsync(
                await client.RefreshAsync(),
                HttpStatusCode.Unauthorized
            )
        );
    }

    [Fact]
    public async Task ConcurrentRefreshesFromInsideAndOutsideNeverKeepTheSession()
    {
        await using var host = new HttpFixture();
        await host.StartAsync(services: services =>
        {
            services.AddSingleton<IStartupFilter>(new HeaderPeerFilter());
            ZoneServices(host, new AccessPeer(), ZoneRule(AccessOutcome.Deny))(
                services
            );
        });

        for (int round = 0; round < 5; round++)
        {
            Caller caller = await Caller.LoginAsync(
                host,
                SessionProfile.Native
            );
            string binding = caller.Login.GetProperty("binding").GetString()!;
            string token = caller
                .Login.GetProperty("refreshToken")
                .GetString()!;

            HttpResponseMessage[] answers = await Task.WhenAll(
                RefreshFromAsync(host, token, binding, ZoneInside),
                RefreshFromAsync(host, token, binding, ZoneOutside)
            );

            // Whichever runs first, the outside refresh gets no grant and
            // the session ends: neither the old token nor one the inside
            // refresh received works afterwards.
            using HttpResponseMessage inside = answers[0];
            using HttpResponseMessage outside = answers[1];
            Assert.Equal(HttpStatusCode.Unauthorized, outside.StatusCode);
            List<string> tokens = [token];
            if (inside.IsSuccessStatusCode)
            {
                tokens.Add(
                    (await GrantAsync(inside))
                        .GetProperty("refreshToken")
                        .GetString()!
                );
            }
            foreach (string left in tokens)
            {
                Assert.Equal(
                    "Authentication.InvalidSession",
                    await ErrorAsync(
                        await RefreshFromAsync(host, left, binding, ZoneInside),
                        HttpStatusCode.Unauthorized
                    )
                );
            }
        }
    }

    [Fact]
    public async Task AnAdmittedContextWithoutTenantFactsIsRefusedAtElevateAndClearedAtRefresh()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        var tenants = new CountingTenants();
        tenants.Set("team-a", TenantPolicy("team-a", null));
        IdentityFactsSource facts = Admitted(host);
        facts.Tenants["team-a"] = new AuthenticationTenantFacts(
            "team-a",
            ["admin"]
        );
        await host.StartAsync(
            services: services =>
            {
                services.AddSingleton<IAuthenticationFactsSource>(facts);
                services.AddSingleton<ISessionClaimsSource>(
                    new AssertionClaims()
                );
                services.AddSingleton<IAccessTenantSnapshots>(tenants);
                services.AddTasselliIdentity(_ => { }, passwords: false);
                services.AddTasselliSessionAssertions(options =>
                    options.Keys = [Key("k1", signing)]
                );
                ZoneServices(host, peer, null, null, options =>
                    options.AllowTenantZones = true
                )(services);
            },
            map: app => app.MapTasselliSessionContext()
        );
        EnableElevation(host);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        string proof = await StepUpAsync(caller);
        // The claims source still lets the subject select the context, and
        // the product knows no facts for it: the tenant's decision is a Deny.
        facts.Tenants.Remove("team-a");

        Assert.Equal(
            "Authentication.AccessDenied",
            await ErrorAsync(
                await caller.SendAsync(
                    "/auth/session/native/elevate",
                    new { proof }
                ),
                HttpStatusCode.Forbidden
            )
        );
        Assert.False(
            Part(Context(caller, await caller.RefreshAsync()), 1)
                .TryGetProperty("ctx", out _)
        );
        AccessEvaluation[] rows = await ZoneRowsAsync(host);
        Assert.Equal(["step_up", "refresh"], rows.Select(row => row.Point));
        Assert.All(rows, row => Assert.Equal("team-a", row.TenantId));
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task AGateThatCannotBeTrustedRefusesTheRefreshWith503AndRotatesNothing(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var guard = new GuardStore(host.State.Base.Store);
        await host.StartAsync(services: services =>
        {
            services.AddSingleton<IInteractiveSessionStore>(guard);
            ZoneServices(host, peer, null)(services);
        });
        Caller caller = await Caller.LoginAsync(host, profile);

        peer.OriginalFor = true;
        Assert.Equal(
            ZoneUnavailable,
            await ErrorAsync(
                await caller.SendRefreshAsync(),
                HttpStatusCode.ServiceUnavailable
            )
        );

        Assert.Equal(0, guard.Refreshes);
        peer.OriginalFor = false;
        await caller.RefreshAsync();
        Assert.Equal(0, await ZoneAuditCountAsync(host, ZoneRevoked));
    }

    [Fact]
    public async Task ARefreshHandsItsSubjectAndAddressToTheAddressRules()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await host.StartAsync(services: ZoneServices(host, peer, null));
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        peer.Address = ZoneOutside;

        await caller.RefreshAsync();

        // The address is outside every host zone, so the subject counts
        // toward the dominant address rule of that address.
        AccessAddressWatch watch =
            host.App.Services.GetRequiredService<AccessAddressWatch>();
        var byAddress =
            (Dictionary<string, HashSet<string>>)
                typeof(AccessAddressWatch)
                    .GetField(
                        "_byAddress",
                        BindingFlags.NonPublic | BindingFlags.Instance
                    )!
                    .GetValue(watch)!;
        Assert.Contains(
            AuthenticationRules.SubjectKey(host.State.Base.Subject),
            byAddress["ip:" + ZoneOutside]
        );
    }

    [Fact]
    public async Task ACountryDenyAtElevateRaisesTheCountrySignal()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var resolver = new AccessPolicyTestSupport.FakeResolver(address =>
            ValueTask.FromResult<string?>(
                address.ToString() == ZoneOutside ? "US" : "IT"
            )
        );
        var signals = new RecordingSignalWriter();
        await using var host = new HttpFixture();
        await host.StartAsync(services: services =>
        {
            services.AddSingleton<ICountryResolver>(resolver);
            services.AddSingleton<ISecuritySignalWriter>(signals);
            ZoneServices(host, peer, null, null, options =>
            {
                options.Countries = new(["US"], []);
                options.ReevaluateOnRefresh = false;
            })(services);
        });
        EnableElevation(host);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string proof = await StepUpAsync(caller);
        peer.Address = ZoneOutside;

        Assert.Equal(
            "Authentication.AccessDenied",
            await ErrorAsync(
                await caller.SendAsync(
                    "/auth/session/native/elevate",
                    new { proof }
                ),
                HttpStatusCode.Forbidden
            )
        );

        SecuritySignal signal = Assert.Single(signals.Signals);
        Assert.Equal(SecurityRules.AccessCountryDenied, signal.Rule);
        Assert.Equal("country:US:host", signal.PlacementKey);
    }

    // The host policy: the office zone, the rule if any, and the options.
    private static Action<IServiceCollection> ZoneServices(
        HttpFixture host,
        AccessPeer peer,
        AccessRule? rule,
        SessionEnds? ends = null,
        Action<TasselliAccessOptions>? configure = null
    ) =>
        services =>
        {
            if (ends is not null)
            {
                services.AddSingleton<ISessionEndChannel>(ends);
            }
            // The test store maps no access detail table: the evaluations
            // are the ones the store was asked to record.
            host.Audit ??= new AuditProbe(host.State.Base.Store);
            services.AddSingleton<IStrongAuthenticationStore>(host.Audit);
            services.AddSingleton<IStartupFilter>(new AccessPeerFilter(peer));
            services.AddScoped<IAccessPolicyStore, NoAccessStore>();
            services.AddTasselliAccess(options =>
            {
                options.AddressSource = ClientAddressSource.SocketPeer;
                options.HostZones =
                [
                    new NetworkZone("office", "Office", ["198.51.100.0/24"]),
                ];
                options.HostRules = rule is null ? [] : [rule];
                configure?.Invoke(options);
            });
        };

    // A rule that applies the outcome to every request of the point from
    // outside the office.
    private static AccessRule ZoneRule(
        AccessOutcome outcome,
        AccessPoint point = AccessPoint.Refresh
    ) =>
        new(
            point == AccessPoint.Refresh ? "refresh-deny" : "step-up-rule",
            point,
            outcome
        )
        {
            Zone = ZoneCondition.OutsideZone,
            ZoneId = "office",
            StepUpMaximumAge =
                outcome == AccessOutcome.RequireFreshStepUp
                    ? TimeSpan.FromMinutes(1)
                    : null,
        };

    private static Task StartZoneIdentityAsync(
        HttpFixture host,
        AccessPeer peer,
        AccessRule rule,
        SessionEnds ends
    ) =>
        StartIdentityAsync(host, Admitted(host), more: services =>
            ZoneServices(host, peer, rule, ends)(services)
        );

    // A tenant policy of one office-like zone and one rule that applies the
    // outcome from outside it; null outcome is a policy with no rule.
    private static AccessTenantSnapshot TenantPolicy(
        string tenantId,
        AccessOutcome? outcome,
        AccessPoint point = AccessPoint.Refresh,
        int seconds = 60
    ) =>
        AccessTenantSnapshot.Create(
            tenantId,
            new AccessTenantPolicy(
                [AccessPolicyTestSupport.TenantZone("hq", "198.51.100.0/24")],
                outcome is { } value
                    ?
                    [
                        AccessPolicyTestSupport.Rule(
                            "tenant-rule",
                            value,
                            point,
                            ZoneCondition.OutsideZone,
                            AccessZoneReferences.Tenant(tenantId, "hq"),
                            age: value == AccessOutcome.RequireFreshStepUp
                                ? TimeSpan.FromSeconds(seconds)
                                : null
                        ),
                    ]
                    : [],
                null
            ),
            AccessPolicyTestSupport.Snapshot()
        );

    // Identity routes, session assertions and tenant policy behind the
    // gate; team-a is selectable and has the tenant role admin.
    private static async Task<AssertionClaims> StartTenantAsync(
        HttpFixture host,
        ECDsa signing,
        AccessPeer peer,
        CountingTenants tenants,
        SessionEnds ends,
        AccessRule? hostRule = null,
        Action<IServiceCollection>? extra = null
    )
    {
        IdentityFactsSource facts = Admitted(host);
        foreach (string id in TenantIds)
        {
            facts.Tenants[id] = new AuthenticationTenantFacts(id, ["admin"]);
        }
        return await StartAssertionsAsync(
            host,
            [Key("k1", signing)],
            facts,
            more: services =>
            {
                services.AddSingleton<IAccessTenantSnapshots>(tenants);
                ZoneServices(host, peer, hostRule, ends, options =>
                    options.AllowTenantZones = true
                )(services);
                extra?.Invoke(services);
            }
        );
    }

    private static async Task SelectAsync(Caller caller, string contextId)
    {
        using HttpResponseMessage selected = await caller.SendAsync(
            Identity + "/session-context",
            new { contextId }
        );
        selected.EnsureSuccessStatusCode();
    }

    private static async Task<int> ZoneAuditCountAsync(
        HttpFixture host,
        string code
    )
    {
        await using StrongAuthenticationTests.AuthenticationContext context =
            host.State.Base.Factory.CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .CountAsync(row => row.EventCode == code);
    }

    private static Task<AccessEvaluation[]> ZoneRowsAsync(HttpFixture host) =>
        Task.FromResult(((AuditProbe)host.Audit!).Evaluations.ToArray());

    private static async Task<JsonElement> GrantAsync(
        HttpResponseMessage response
    )
    {
        using (response)
        {
            response.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            return json.RootElement.Clone();
        }
    }

    private static Task<HttpResponseMessage> RefreshFromAsync(
        HttpFixture host,
        string refreshToken,
        string binding,
        string address
    ) =>
        host.SendAsync(
            ZoneNativeRefresh,
            new
            {
                refreshToken,
                requestId = InteractiveSessionService.NewRequestId(),
            },
            binding,
            headers: [(HeaderPeerFilter.Header, address)]
        );

    // The socket peer of each request from a test header, inside the office
    // when the header is absent, so two requests in flight can differ.
    private sealed class HeaderPeerFilter : IStartupFilter
    {
        public const string Header = "X-Test-Peer";

        public Action<IApplicationBuilder> Configure(
            Action<IApplicationBuilder> next
        ) =>
            app =>
            {
                app.Use(
                    (http, call) =>
                    {
                        http.Connection.RemoteIpAddress = IPAddress.Parse(
                            http.Request.Headers.TryGetValue(
                                Header,
                                out StringValues value
                            )
                                ? value.ToString()
                                : ZoneInside
                        );
                        return call(http);
                    }
                );
                next(app);
            };
    }

    // A host's own evaluator, which allows everything.
    private sealed class AllowEvaluator : IAccessPolicyEvaluator
    {
        public ValueTask<AccessDecision> EvaluateAsync(
            AccessRequest request,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(AccessDecision.Allowed);
    }

    // The store the host uses, with the access evaluations it was asked to
    // record kept in a list, as the test context maps no detail table.
    private sealed class AuditProbe(IStrongAuthenticationStore inner)
        : IStrongAuthenticationStore
    {
        public List<AccessEvaluation> Evaluations { get; } = [];

        // The time each row was written at.
        public List<DateTimeOffset> WrittenAt { get; } = [];

        // Every write of an evaluated row fails.
        public bool Fail { get; set; }

        public bool SupportsRevokeOthers => inner.SupportsRevokeOthers;

        public Task RecordAccessEvaluatedAsync(
            string authority,
            AuthenticationSubject subject,
            AccessEvaluation evaluation,
            DateTimeOffset now,
            CancellationToken cancellationToken
        )
        {
            if (Fail)
            {
                return Task.FromException(
                    new InvalidOperationException("Audit store down.")
                );
            }
            Evaluations.Add(evaluation);
            WrittenAt.Add(now);
            return Task.CompletedTask;
        }

        public Task<AuthenticationAccount?> ReadAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => inner.ReadAsync(subject, cancellationToken);

        public Task<AuthenticationAccount?> FindByPasskeyAsync(
            string authority,
            string credentialId,
            CancellationToken cancellationToken
        ) =>
            inner.FindByPasskeyAsync(
                authority,
                credentialId,
                cancellationToken
            );

        public Task CreateChallengeAsync(
            AuthenticationChallenge challenge,
            CancellationToken cancellationToken
        ) => inner.CreateChallengeAsync(challenge, cancellationToken);

        public Task<AuthenticationChallenge?> ReadChallengeAsync(
            string challengeId,
            CancellationToken cancellationToken
        ) => inner.ReadChallengeAsync(challengeId, cancellationToken);

        public Task<bool> UpdateChallengeAsync(
            AuthenticationChallenge challenge,
            long expectedVersion,
            DateTimeOffset now,
            string? eventCode,
            CancellationToken cancellationToken
        ) =>
            inner.UpdateChallengeAsync(
                challenge,
                expectedVersion,
                now,
                eventCode,
                cancellationToken
            );

        public Task<AuthenticationChallenge?> TryReserveAttemptAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) =>
            inner.TryReserveAttemptAsync(
                challenge,
                now,
                maximumAttempts,
                cancellationToken
            );

        public Task<bool> TryCommitAsync(
            AuthenticationCommit commit,
            CancellationToken cancellationToken
        ) => inner.TryCommitAsync(commit, cancellationToken);

        public Task RegisterFailureAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) =>
            inner.RegisterFailureAsync(
                challenge,
                now,
                maximumAttempts,
                cancellationToken
            );

        public Task<
            IReadOnlyList<AuthenticationFactorSummary>
        > ReadFactorSummariesAsync(
            string authority,
            IReadOnlyCollection<Guid> userIds,
            CancellationToken cancellationToken
        ) =>
            inner.ReadFactorSummariesAsync(
                authority,
                userIds,
                cancellationToken
            );

        public Task RecordLoginBlockedAsync(
            string authority,
            AuthenticationSubject subject,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) =>
            inner.RecordLoginBlockedAsync(
                authority,
                subject,
                now,
                cancellationToken
            );

        public Task RecordLoginFailureAsync(
            string authority,
            AuthenticationSubject? subject,
            string eventCode,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) =>
            inner.RecordLoginFailureAsync(
                authority,
                subject,
                eventCode,
                now,
                cancellationToken
            );

        public Task RecordSubjectEventAsync(
            string authority,
            AuthenticationSubject subject,
            string eventCode,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) =>
            inner.RecordSubjectEventAsync(
                authority,
                subject,
                eventCode,
                now,
                cancellationToken
            );

        public Task<bool> ResetFactorsAsync(
            AuthenticationFactorReset reset,
            CancellationToken cancellationToken
        ) => inner.ResetFactorsAsync(reset, cancellationToken);
    }

    // Tenant snapshots by id; a null entry is a tenant that cannot be read.
    private sealed class CountingTenants : IAccessTenantSnapshots
    {
        private readonly Dictionary<string, AccessTenantSnapshot?> _snapshots =
        [];

        public int Reads { get; private set; }

        public void Set(string tenantId, AccessTenantSnapshot? snapshot) =>
            _snapshots[tenantId] = snapshot;

        public ValueTask<AccessTenantSnapshot?> GetAsync(
            string tenantId,
            CancellationToken cancellationToken
        )
        {
            Reads++;
            return ValueTask.FromResult(_snapshots.GetValueOrDefault(tenantId));
        }
    }
}
