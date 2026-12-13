using System.Collections.Concurrent;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// The Refresh and StepUp points of a session behind a host's own evaluator,
// which answers whatever decision the test gives it: what each answer
// counts, writes and refuses.
public sealed partial class SessionHttpTests
{
    [Fact]
    public async Task AMetFactorAtRefreshNeedsNoAuthenticationStore()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var evaluator = new ScriptedEvaluator();
        var store = new StoreSwitch();
        await using var host = new HttpFixture();
        await host.StartAsync(services: services =>
        {
            ScriptedServices(host, peer, evaluator)(services);
            services.AddScoped<IStrongAuthenticationStore>(_ =>
                store.Off ? null! : host.Audit!
            );
        });
        string binding = await host.NativeContextAsync("ios");
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        JsonElement registration = await host.JsonAsync(
            "/fixture/native/enroll/options",
            new { },
            binding
        );
        await host.JsonAsync(
            "/fixture/native/enroll/complete",
            new
            {
                challengeId = registration
                    .GetProperty("challengeId")
                    .GetString(),
                credential = device.Register(
                    registration.GetProperty("publicKeyJson").GetString()!
                ),
            },
            binding
        );
        JsonElement options = await host.JsonAsync(
            "/fixture/native/login/options",
            new { },
            binding
        );
        JsonElement proof = await host.JsonAsync(
            "/fixture/native/login/complete",
            new
            {
                challengeId = options.GetProperty("challengeId").GetString(),
                credential = device.Assert(
                    options.GetProperty("publicKeyJson").GetString()!
                ),
            },
            binding
        );
        JsonElement login = await host.JsonAsync(
            "/auth/session/native/login",
            new
            {
                userId = host.State.Base.Subject.UserId,
                proof = proof.GetProperty("token").GetString(),
                requestId = InteractiveSessionService.NewRequestId(),
            },
            binding
        );
        evaluator.Decision = new AccessDecision(
            AccessOutcome.RequireMultiFactor,
            "host-own",
            null,
            AccessReason.Rule,
            null
        );
        store.Off = true;

        // A host without an authentication store writes no row of the factor
        // its session meets, and the refresh goes on.
        await host.JsonAsync(
            ZoneNativeRefresh,
            new
            {
                refreshToken = login.GetProperty("refreshToken").GetString(),
                requestId = InteractiveSessionService.NewRequestId(),
            },
            login.GetProperty("binding").GetString()!
        );
    }

    [Fact]
    public async Task ABlockSeenOnlyAtRefreshRefusesAndRevokesNothing()
    {
        using var metrics = new AccessMetrics();
        AccessPeer peer = new() { Address = ZoneInside };
        var evaluator = new ScriptedEvaluator();
        await using var host = new HttpFixture { PreserveContext = true };
        await host.StartAsync(
            services: ScriptedServices(host, peer, evaluator)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        evaluator.Decision = new AccessDecision(
            AccessOutcome.Deny,
            null,
            null,
            AccessReason.Block,
            null
        );

        Assert.Equal(
            "Authentication.InvalidSession",
            await ErrorAsync(
                await caller.SendRefreshAsync(),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Contains(
            (
                "tasselli.access.decisions",
                "point=refresh,outcome=deny,reason=block"
            ),
            metrics.Seen
        );

        // Nothing was revoked or written: the same token refreshes.
        evaluator.Decision = AccessDecision.Allowed;
        await caller.RefreshAsync();
        Assert.Empty(await ZoneRowsAsync(host));
        Assert.Equal(0, await ZoneAuditCountAsync(host, ZoneRevoked));
    }

    [Fact]
    public async Task ARefreshRowCarriesTheDecisionItWasGivenAtTheHostsTime()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var evaluator = new ScriptedEvaluator();
        await using var host = new HttpFixture();
        await host.StartAsync(
            services: ScriptedServices(host, peer, evaluator)
        );
        Caller first = await Caller.LoginAsync(host, SessionProfile.Native);
        Caller second = await Caller.LoginAsync(host, SessionProfile.Native);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(1));

        // A rule of the host's own evaluator, with a country it did not
        // decide by.
        evaluator.Decision = new AccessDecision(
            AccessOutcome.Deny,
            "own-rule",
            null,
            AccessReason.Rule,
            null
        )
        {
            Country = "RU",
            CountryTenantId = "team-a",
        };
        await ErrorAsync(
            await first.SendRefreshAsync(),
            HttpStatusCode.Unauthorized
        );
        evaluator.Decision = new AccessDecision(
            AccessOutcome.Deny,
            null,
            "own-zone",
            AccessReason.Country,
            null
        )
        {
            Country = "RU",
        };
        await ErrorAsync(
            await second.SendRefreshAsync(),
            HttpStatusCode.Unauthorized
        );

        AccessEvaluation[] rows = await ZoneRowsAsync(host);
        Assert.Equal(2, rows.Length);
        Assert.Equal(
            ("unknown", "team-a", (string?)null),
            (rows[0].ZoneId, rows[0].TenantId, rows[0].Country)
        );
        Assert.Equal(
            ("own-zone", (string?)null, "RU"),
            (rows[1].ZoneId, rows[1].TenantId, rows[1].Country)
        );
        Assert.All(((AuditProbe)host.Audit!).WrittenAt, at =>
            Assert.Equal(host.State.Base.Clock.GetUtcNow(), at)
        );
    }

    [Fact]
    public async Task EveryRefreshAnswerIsCounted()
    {
        using var metrics = new AccessMetrics();
        AccessPeer peer = new() { Address = ZoneInside };
        var evaluator = new ScriptedEvaluator();
        await using var host = new HttpFixture { PreserveContext = true };
        await host.StartAsync(
            services: ScriptedServices(host, peer, evaluator)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        evaluator.Decision = new AccessDecision(
            AccessOutcome.Deny,
            null,
            null,
            AccessReason.None,
            null
        )
        {
            Unavailable = true,
        };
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

        // A factor a Primary session does not have.
        evaluator.Decision = new AccessDecision(
            AccessOutcome.RequireMultiFactor,
            "own-rule",
            null,
            AccessReason.Rule,
            null
        );
        await ErrorAsync(
            await caller.SendRefreshAsync(),
            HttpStatusCode.Unauthorized
        );
        Assert.Contains(
            (
                "tasselli.access.decisions",
                "point=refresh,outcome=require_multi_factor,reason=rule"
            ),
            metrics.Seen
        );
    }

    [Fact]
    public async Task ARowThatCannotBeWrittenIsCountedLoggedAndTakenAgain()
    {
        using var metrics = new AccessMetrics();
        using var logs = new EveryLogSink();
        AccessPeer peer = new() { Address = ZoneInside };
        var evaluator = new ScriptedEvaluator();
        await using var host = new HttpFixture { PreserveContext = true };
        await StartIdentityAsync(host, Admitted(host), more: services =>
        {
            ScriptedServices(host, peer, evaluator)(services);
            services.AddSingleton<ILoggerProvider>(logs);
        });
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        // A factor the MultiFactor session meets: written once an hour.
        evaluator.Decision = new AccessDecision(
            AccessOutcome.RequireMultiFactor,
            "own-rule",
            null,
            AccessReason.Rule,
            null
        );
        var audit = (AuditProbe)host.Audit!;
        audit.Fail = true;

        Assert.Equal(
            ZoneUnavailable,
            await ErrorAsync(
                await caller.SendRefreshAsync(),
                HttpStatusCode.ServiceUnavailable
            )
        );
        Assert.Contains(
            ("tasselli.access.audit.errors", "operation=access_evaluated"),
            metrics.Seen
        );
        Assert.Contains(logs.Messages, message =>
            message.StartsWith(
                "The access evaluated row of the refresh point for session ",
                StringComparison.Ordinal
            )
            && message.EndsWith(
                " could not be written.",
                StringComparison.Ordinal
            )
        );

        // The hour was given back, so the next refresh writes the row.
        audit.Fail = false;
        await caller.RefreshAsync();
        Assert.Single(await ZoneRowsAsync(host));
    }

    [Fact]
    public async Task AnAllowedElevateWritesNothingAndFeedsNoAddressRule()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await host.StartAsync(services: ZoneServices(host, peer, null));
        EnableElevation(host);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string proof = await StepUpAsync(caller);
        peer.Address = ZoneOutside;

        using (
            HttpResponseMessage elevated = await caller.SendAsync(
                "/auth/session/native/elevate",
                new { proof }
            )
        )
        {
            elevated.EnsureSuccessStatusCode();
        }

        Assert.Empty(await ZoneRowsAsync(host));
        // Only the Refresh point hands its subject to the address rules.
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
        Assert.False(byAddress.ContainsKey("ip:" + ZoneOutside));
    }

    [Fact]
    public async Task AHostFactorAtElevateIsWrittenWithoutTheSelectedContext()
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
                ZoneServices(
                    host,
                    peer,
                    ZoneRule(
                        AccessOutcome.RequireMultiFactor,
                        AccessPoint.StepUp
                    ),
                    null,
                    options => options.AllowTenantZones = true
                )(services);
            },
            map: app => app.MapTasselliSessionContext()
        );
        EnableElevation(host);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        string proof = await StepUpAsync(caller);
        peer.Address = ZoneOutside;

        using (
            HttpResponseMessage elevated = await caller.SendAsync(
                "/auth/session/native/elevate",
                new { proof }
            )
        )
        {
            elevated.EnsureSuccessStatusCode();
        }

        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal("step_up", row.Point);
        Assert.Null(row.TenantId);
    }

    [Fact]
    public async Task WithoutTheIdentityServicesASelectedTenantHasNoRolesAndStays()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        var tenants = new CountingTenants();
        tenants.Set("team-a", TenantPolicy("team-a", null));
        await host.StartAsync(
            services: services =>
            {
                services.AddSingleton<ISessionClaimsSource>(
                    new AssertionClaims()
                );
                services.AddSingleton<IAccessTenantSnapshots>(tenants);
                services.AddTasselliSessionAssertions(options =>
                    options.Keys = [Key("k1", signing)]
                );
                ZoneServices(host, peer, null, null, options =>
                    options.AllowTenantZones = true
                )(services);
            },
            // A product without the identity routes selects the context
            // through the session service.
            map: app =>
                app.MapPost(
                        "/fixture/select-context",
                        async (
                            HttpContext http,
                            InteractiveSessionService sessions,
                            SessionHttpTransport transport
                        ) =>
                        {
                            SessionClient client = transport.ReadCurrent(http);
                            await sessions.SelectContextAsync(
                                transport.AccessToken(http, client),
                                client,
                                "team-a"
                            );
                            return Results.Ok();
                        }
                    )
                    .RequireAuthorization()
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        using (
            HttpResponseMessage selected = await caller.SendAsync(
                "/fixture/select-context",
                new { }
            )
        )
        {
            selected.EnsureSuccessStatusCode();
        }
        peer.Address = ZoneOutside;

        Assert.Equal(
            "team-a",
            Part(Context(caller, await caller.RefreshAsync()), 1)
                .GetProperty("ctx")
                .GetString()
        );
        Assert.Equal(1, tenants.Reads);
    }

    private static Action<IServiceCollection> ScriptedServices(
        HttpFixture host,
        AccessPeer peer,
        ScriptedEvaluator evaluator
    ) =>
        services =>
        {
            ZoneServices(host, peer, null)(services);
            services.AddSingleton<IAccessPolicyEvaluator>(evaluator);
        };

    // A host's own evaluator: Point answers the Decision the test set,
    // every other point Allow.
    private sealed class ScriptedEvaluator : IAccessPolicyEvaluator
    {
        public AccessPoint Point { get; set; } = AccessPoint.Refresh;

        public AccessDecision Decision { get; set; } = AccessDecision.Allowed;

        // Answers the Decision only for a request with a staff actor.
        public bool ActorOnly { get; set; }

        public ValueTask<AccessDecision> EvaluateAsync(
            AccessRequest request,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult(
                request.Point == Point
                && (!ActorOnly || request.Actor is not null)
                    ? Decision
                    : AccessDecision.Allowed
            );
    }

    // Keeps the message of every log entry.
    private sealed class EveryLogSink : ILoggerProvider
    {
        public ConcurrentQueue<string> Messages { get; } = new();

        public ILogger CreateLogger(string categoryName) => new Sink(Messages);

        public void Dispose() { }

        private sealed class Sink(ConcurrentQueue<string> messages) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state)
                where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(
                LogLevel logLevel,
                EventId eventId,
                TState state,
                Exception? exception,
                Func<TState, Exception?, string> formatter
            ) => messages.Enqueue(formatter(state, exception));
        }
    }

    private sealed class StoreSwitch
    {
        public bool Off { get; set; }
    }
}
