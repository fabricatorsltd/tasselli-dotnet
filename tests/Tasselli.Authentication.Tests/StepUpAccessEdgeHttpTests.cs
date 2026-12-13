using System.Collections.Immutable;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// The edges of the StepUp and TenantEntry points of the assurance wrapper,
// the minting routes and RequireTasselliTenantMfaAsync: what each counts,
// writes, reuses and refuses.
public sealed partial class SessionHttpTests
{
    [Fact]
    public async Task TenantMfaReusesTheDecisionsOfTheWrapperForItsTenant()
    {
        using var metrics = new AccessMetrics();
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var tenants = new CountingTenants();
        tenants.Set("team-a", TenantPolicy("team-a", null));
        await using var host = new HttpFixture { PreserveContext = true };
        await StartStepUpTenantAsync(host, signing, peer, tenants);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        int entries = Decisions(metrics, "tenant_entry");
        int steps = Decisions(metrics, "step_up");

        (HttpStatusCode status, string code, _) = await ProbeAsync(
            caller,
            "/tmfa-by/team-a"
        );

        Assert.Equal((HttpStatusCode.OK, "ok"), (status, code));
        Assert.Equal(entries + 1, Decisions(metrics, "tenant_entry"));
        Assert.Equal(steps + 1, Decisions(metrics, "step_up"));
    }

    [Fact]
    public async Task AMintingRouteWritesEveryMissingFactorAndAMetFactorOnce()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            new CountingTenants(),
            ZoneRule(AccessOutcome.RequireMultiFactor, AccessPoint.StepUp)
        );
        Caller primary = await Caller.LoginAsync(host, SessionProfile.Native);
        peer.Address = ZoneOutside;

        // No factor to give: refused and written every time.
        for (int attempt = 0; attempt < 2; attempt++)
        {
            Assert.Equal(
                "Authentication.MfaSetupRequired",
                await EnvelopeAsync(
                    await primary.SendAsync(
                        Identity + "/reauthentication/password",
                        new { password = StoredPassword }
                    ),
                    HttpStatusCode.Forbidden
                )
            );
        }
        Assert.Equal(2, (await ZoneRowsAsync(host)).Length);

        // A MultiFactor session meets the factor: one row in the hour.
        peer.Address = ZoneInside;
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller strong = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        int rows = (await ZoneRowsAsync(host)).Length;
        peer.Address = ZoneOutside;
        for (int attempt = 0; attempt < 2; attempt++)
        {
            Assert.NotEmpty(await PasskeyStepUpAsync(strong, device));
        }
        Assert.Equal(rows + 1, (await ZoneRowsAsync(host)).Length);
    }

    [Fact]
    public async Task AnEntryRefusalIsWrittenEveryTimeAndAnUnwrittenMetEntryIs503()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var tenants = new CountingTenants();
        tenants.Set(
            "team-a",
            TenantPolicy(
                "team-a",
                AccessOutcome.RequireMultiFactor,
                AccessPoint.TenantEntry
            )
        );
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(host, signing, peer, tenants);
        Caller primary = await Caller.LoginAsync(host, SessionProfile.Native);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller strong = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        peer.Address = ZoneOutside;

        // A factor the Primary login does not meet refuses, written each
        // time.
        for (int attempt = 0; attempt < 2; attempt++)
        {
            Assert.Equal(
                HttpStatusCode.Unauthorized,
                await EntryStatusAsync(primary, "team-a")
            );
        }
        Assert.Equal(2, (await ZoneRowsAsync(host)).Length);

        // One the MultiFactor login meets goes on only once it is written.
        ((AuditProbe)host.Audit!).Fail = true;
        Assert.Equal(
            HttpStatusCode.ServiceUnavailable,
            await EntryStatusAsync(strong, "team-a")
        );
    }

    [Fact]
    public async Task AWrapperRowCarriesTheDecisionItWasGivenAndRaisesItsSignal()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var evaluator = new ScriptedEvaluator { Point = AccessPoint.StepUp };
        var signals = new RecordingSignalWriter();
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            new CountingTenants(),
            extra: services =>
            {
                services.AddSingleton<IAccessPolicyEvaluator>(evaluator);
                services.AddSingleton<ISecuritySignalWriter>(signals);
            }
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(1));
        KeepBlocksFresh(host);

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
        await EnvelopeAsync(
            await caller.SendAsync("/su/primary", new { }),
            HttpStatusCode.Forbidden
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
        await EnvelopeAsync(
            await caller.SendAsync("/su/primary", new { }),
            HttpStatusCode.Forbidden
        );

        AccessEvaluation[] rows = await ZoneRowsAsync(host);
        Assert.Equal(2, rows.Length);
        Assert.Equal(
            ("step_up", "unknown", "team-a", (string?)null),
            (rows[0].Point, rows[0].ZoneId, rows[0].TenantId, rows[0].Country)
        );
        Assert.Equal(
            ("own-zone", (string?)null, "RU"),
            (rows[1].ZoneId, rows[1].TenantId, rows[1].Country)
        );
        Assert.All(((AuditProbe)host.Audit!).WrittenAt, at =>
            Assert.Equal(host.State.Base.Clock.GetUtcNow(), at)
        );
        SecuritySignal signal = Assert.Single(signals.Signals, signal =>
            signal.Rule == SecurityRules.AccessCountryDenied
        );
        Assert.Equal("country:RU:host", signal.PlacementKey);
    }

    [Fact]
    public async Task AWrapperRowThatCannotBeWrittenIs503CountedLoggedAndTakenAgain()
    {
        using var metrics = new AccessMetrics();
        using var logs = new EveryLogSink();
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var evaluator = new ScriptedEvaluator { Point = AccessPoint.StepUp };
        await using var host = new HttpFixture { PreserveContext = true };
        await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            new CountingTenants(),
            extra: services =>
            {
                services.AddSingleton<IAccessPolicyEvaluator>(evaluator);
                services.AddSingleton<ILoggerProvider>(logs);
            }
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        evaluator.Decision = new AccessDecision(
            AccessOutcome.RequireMultiFactor,
            "own-rule",
            null,
            AccessReason.Rule,
            null
        );
        var audit = (AuditProbe)host.Audit!;
        audit.Fail = true;

        await EnvelopeAsync(
            await caller.SendAsync("/su/primary", new { }),
            HttpStatusCode.ServiceUnavailable
        );
        Assert.Contains(
            ("tasselli.access.audit.errors", "operation=access_evaluated"),
            metrics.Seen
        );
        Assert.Contains(logs.Messages, message =>
            message.StartsWith(
                "The access evaluated row of the step_up point for session ",
                StringComparison.Ordinal
            )
            && message.EndsWith(
                " could not be written.",
                StringComparison.Ordinal
            )
        );

        // The hour was given back, so the next request writes the row.
        audit.Fail = false;
        using (
            HttpResponseMessage accepted = await caller.SendAsync(
                "/su/primary",
                new { }
            )
        )
        {
            accepted.EnsureSuccessStatusCode();
        }
        Assert.Single(await ZoneRowsAsync(host));
    }

    [Fact]
    public async Task AMetFactorIsMeasuredOnTheClockOfTheHost()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var evaluator = new ScriptedEvaluator { Point = AccessPoint.StepUp };
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            new CountingTenants(),
            extra: services =>
                services.AddSingleton<IAccessPolicyEvaluator>(evaluator)
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        evaluator.Decision = new AccessDecision(
            AccessOutcome.RequireFreshStepUp,
            "own-rule",
            null,
            AccessReason.Rule,
            TimeSpan.FromMinutes(1)
        );
        // Two minutes on the host's clock: the login is older than the
        // rule's minute, so it does not meet the rule and each request is
        // written.
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(2));
        KeepBlocksFresh(host);

        for (int attempt = 0; attempt < 2; attempt++)
        {
            using HttpResponseMessage response = await caller.SendAsync(
                "/su/accept",
                new { }
            );
        }

        Assert.Equal(2, (await ZoneRowsAsync(host)).Length);
    }

    [Fact]
    public async Task ARuleAgeBelowTenSecondsIsHeldToTenSeconds()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var evaluator = new ScriptedEvaluator { Point = AccessPoint.StepUp };
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            new CountingTenants(),
            extra: services =>
                services.AddSingleton<IAccessPolicyEvaluator>(evaluator)
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        evaluator.Decision = new AccessDecision(
            AccessOutcome.RequireFreshStepUp,
            "own-rule",
            null,
            AccessReason.Rule,
            TimeSpan.FromSeconds(1)
        );
        host.State.Base.Clock.Advance(TimeSpan.FromSeconds(5));

        (HttpStatusCode status, string code, _) = await ProbeAsync(
            caller,
            "/su/accept-check"
        );

        Assert.Equal((HttpStatusCode.OK, "ok"), (status, code));
    }

    [Fact]
    public async Task TenantMfaRefusesARepeatedOrMalformedProofHeader()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var tenants = new CountingTenants();
        tenants.Set(
            "team-a",
            TenantPolicy(
                "team-a",
                AccessOutcome.RequireMultiFactor,
                AccessPoint.StepUp
            )
        );
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(host, signing, peer, tenants);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        TotpEnrollment totp = await host.State.Base.EnrollTotpAsync();
        host.State.Base.Clock.Advance();
        string proof = await TotpProofAsync(caller, totp);
        peer.Address = ZoneOutside;

        (HttpStatusCode status, string code, _) = await ProbeAsync(
            caller,
            "/tmfa/team-a",
            (StepUpHeader, proof),
            (StepUpHeader, "second")
        );
        Assert.Equal(
            (HttpStatusCode.BadRequest, "Authentication.InvalidProof"),
            (status, code)
        );
        (status, code, _) = await ProbeAsync(
            caller,
            "/tmfa/team-a",
            (StepUpHeader, "not-a-proof")
        );
        Assert.Equal(
            (HttpStatusCode.BadRequest, "Authentication.InvalidProof"),
            (status, code)
        );
        // The repeated header left the proof unspent.
        (status, code, _) = await ProbeAsync(
            caller,
            "/tmfa/team-a",
            (StepUpHeader, proof)
        );
        Assert.Equal((HttpStatusCode.OK, "ok"), (status, code));
    }

    [Fact]
    public async Task TenantMfaWritesAMetFactorOnceUnlessAProofIsInPlay()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var tenants = new CountingTenants();
        tenants.Set(
            "team-a",
            TenantPolicy(
                "team-a",
                AccessOutcome.RequireMultiFactor,
                AccessPoint.StepUp
            )
        );
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(host, signing, peer, tenants);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        peer.Address = ZoneOutside;

        // The MultiFactor login meets the factor: one row in the hour.
        for (int attempt = 0; attempt < 2; attempt++)
        {
            host.State.Base.Clock.Advance(TimeSpan.FromSeconds(1));
            Assert.Equal(
                (HttpStatusCode.OK, "ok"),
                await TenantMfaAsync(caller, "team-a")
            );
        }
        Assert.Single(await ZoneRowsAsync(host));

        // A request with a proof is written each time.
        for (int attempt = 0; attempt < 2; attempt++)
        {
            host.State.Base.Clock.Advance();
            KeepBlocksFresh(host);
            peer.Address = ZoneInside;
            string proof = await PasskeyStepUpAsync(caller, device);
            peer.Address = ZoneOutside;
            (HttpStatusCode status, string code, _) = await ProbeAsync(
                caller,
                "/tmfa/team-a",
                (StepUpHeader, proof)
            );
            Assert.Equal((HttpStatusCode.OK, "ok"), (status, code));
        }
        Assert.Equal(3, (await ZoneRowsAsync(host)).Length);
    }

    [Fact]
    public async Task TenantMfaDoesNotCountAnElevationTowardTheRuleAge()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var tenants = new CountingTenants();
        tenants.Set(
            "team-a",
            TenantPolicy(
                "team-a",
                AccessOutcome.RequireFreshStepUp,
                AccessPoint.StepUp
            )
        );
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            tenants,
            extra: services =>
                services.Configure<TasselliIdentityOptions>(options =>
                    options.ElevationLifetime = TimeSpan.FromMinutes(5)
                )
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host, caller);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(2));
        KeepBlocksFresh(host);
        await caller.RefreshAsync();
        await ElevateAsync(caller, await PasskeyStepUpAsync(caller, device));
        peer.Address = ZoneOutside;

        // A fresh passkey elevation, a two minute old Primary login.
        Assert.Equal(
            (HttpStatusCode.Unauthorized, "Authentication.StepUpRequired"),
            await TenantMfaAsync(caller, "team-a")
        );
    }

    [Fact]
    public async Task ATenantWhoseFactsCannotBeReadIs503AtTheWrapper()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            new CountingTenants(),
            extra: services =>
                services.AddSingleton<IAuthenticationFactsSource>(
                    provider => new FailingTenantFacts(Admitted(host))
                )
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        await EnvelopeAsync(
            await caller.SendAsync("/su/by/team-a", new { }),
            HttpStatusCode.ServiceUnavailable
        );
    }

    [Fact]
    public async Task AnImpersonationSessionIsRefusedAtReauthenticationBeforeTheStepUpPoint()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await StartImpersonationAsync(host, new Authorizer(), more: services =>
            ZoneServices(
                host,
                peer,
                // The target's role outside the office, not the staff's.
                new AccessRule(
                    "deny-customer",
                    AccessPoint.StepUp,
                    AccessOutcome.Deny
                )
                {
                    Zone = ZoneCondition.OutsideZone,
                    ZoneId = "office",
                    SubjectRoles = ["customer"],
                }
            )(services)
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );
        peer.Address = ZoneOutside;

        // The StepUp point would deny: the impersonation answers first.
        (HttpStatusCode status, string? action) = await RefusalAsync(
            await caller.SendAsync(
                Identity + "/reauthentication/password",
                new { password = StoredPassword }
            )
        );
        Assert.Equal(HttpStatusCode.Conflict, status);
        Assert.Equal(ImpersonationActions.Password, action);
    }

    [Theory]
    [InlineData("/reauthentication/external/test/native/complete")]
    [InlineData("/reauthentication/external/complete")]
    public async Task AnImpersonationSessionIsRefusedAtAProviderCompletionBeforeTheStepUpPoint(
        string route
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await StartImpersonationAsync(host, new Authorizer(), more: services =>
        {
            ZoneServices(
                host,
                peer,
                new AccessRule(
                    "deny-customer",
                    AccessPoint.StepUp,
                    AccessOutcome.Deny
                )
                {
                    Zone = ZoneCondition.OutsideZone,
                    ZoneId = "office",
                    SubjectRoles = ["customer"],
                }
            )(services);
            // The provider ports are never reached: the routes refuse
            // the session first.
            services.AddSingleton<ILoginProviderLinks>(new NoLinks());
            services.AddSingleton<IOneTimeIntentStore>(_ =>
                throw new InvalidOperationException("Not reached.")
            );
            services.AddTasselliIdentityOidcReauthentication(
                (_, _, _) => Task.CompletedTask,
                (_, _, _, _, _) =>
                    Task.FromException<OidcNativeChallenge>(
                        new InvalidOperationException("Not reached.")
                    ),
                (_, _, _, _, _) => Task.CompletedTask
            );
        });
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );
        peer.Address = ZoneOutside;

        // The StepUp point would deny: the impersonation answers first.
        (HttpStatusCode status, string? action) = await RefusalAsync(
            await caller.SendAsync(Identity + route, new { })
        );
        Assert.Equal(HttpStatusCode.Conflict, status);
        Assert.Equal(ImpersonationActions.StepUp, action);
    }

    [Fact]
    public async Task TheAssuranceRefusalsDescribeThemselves()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var tenants = new CountingTenants();
        tenants.Set(
            "team-a",
            TenantPolicy(
                "team-a",
                AccessOutcome.RequireMultiFactor,
                AccessPoint.TenantEntry
            )
        );
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(host, signing, peer, tenants, map: app =>
            app.MapPost(
                "/tmfa-anonymous/{id}",
                async (HttpContext http, string id) =>
                {
                    try
                    {
                        await http.RequireTasselliTenantMfaAsync(id);
                        return Results.Json(new { code = "ok" });
                    }
                    catch (StrongAuthenticationException error)
                    {
                        return Results.Json(
                            new
                            {
                                code = error.ClientError?.Code,
                                description = error.ClientError?.Description,
                            }
                        );
                    }
                }
            )
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        peer.Address = ZoneOutside;

        Assert.Equal(
            "A multi-factor login is required for this tenant.",
            await DescriptionAsync(
                await caller.SendAsync("/su/by/team-a", new { }),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Equal(
            "The request is malformed.",
            await DescriptionAsync(
                await caller.SendAsync("/su/empty", new { }),
                HttpStatusCode.BadRequest
            )
        );
        using HttpResponseMessage anonymous = await host.Client.PostAsync(
            "/tmfa-anonymous/team-a",
            null
        );
        using var json = JsonDocument.Parse(
            await anonymous.Content.ReadAsStringAsync()
        );
        Assert.Equal(
            "A Tasselli session is required.",
            json.RootElement.GetProperty("description").GetString()
        );
    }

    [Fact]
    public async Task TwoTenantDelegatesNameTheEndpointThatHasThem()
    {
        await using var host = new HttpFixture();
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            {
                await host.StartAsync(
                    services: services => services.AddTasselliAssurance(),
                    map: app =>
                        app.MapGroup("/g")
                            .RequireTasselliAssurance(
                                AuthenticationAssurance.Primary,
                                FiveMinutes,
                                false,
                                _ => "a"
                            )
                            .MapPost("/x", StepUpSeen)
                            .RequireTasselliAssurance(
                                AuthenticationAssurance.Primary,
                                FiveMinutes,
                                false,
                                _ => "b"
                            )
                );
                _ = host
                    .App.Services.GetRequiredService<EndpointDataSource>()
                    .Endpoints;
            });

        Assert.StartsWith(
            "More than one RequireTasselliAssurance tenant delegate applies to ",
            error.Message,
            StringComparison.Ordinal
        );
        Assert.EndsWith(
            ". Declare one.",
            error.Message,
            StringComparison.Ordinal
        );
        Assert.Contains("/g/x", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TheStateReasonAsksNoTenantWithoutOneAndNeedsItsFacts()
    {
        await using var host = new HttpFixture();
        var peer = new AccessPeer { Address = "203.0.113.9" };
        IdentityFactsSource facts = Admitted(host);
        facts.Tenants["acme"] = new("acme", []);
        var once = new TenantFactsOnce(facts);
        await StartStateAccessAsync(
            host,
            peer,
            rules: [EntryRule(AccessOutcome.Deny)],
            facts: facts,
            more: services =>
                services.AddSingleton<IAuthenticationFactsSource>(once)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        // Without a tenant no tenant facts are read.
        await StateAsync(caller);
        Assert.Equal(0, once.TenantReads);

        // The tenant's facts are gone by the time the reason reads them:
        // a tenant without facts gives no reason.
        Assert.Equal(
            "{\"zone\":null,\"reason\":null}",
            (await StateAsync(caller, "acme"))
                .State.GetProperty("access")
                .GetRawText()
        );
    }

    [Fact]
    public async Task ACountryDenyOfTheTargetAtImpersonationStartRaisesItsSignal()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var evaluator = new ScriptedEvaluator
        {
            Point = AccessPoint.StepUp,
            ActorOnly = true,
            Decision = new AccessDecision(
                AccessOutcome.Deny,
                null,
                null,
                AccessReason.Country,
                null
            )
            {
                Country = "RU",
            },
        };
        var signals = new RecordingSignalWriter();
        await using var host = new HttpFixture();
        await StartImpersonationAsync(host, new Authorizer(), more: services =>
        {
            ZoneServices(host, peer, null)(services);
            services.AddSingleton<IAccessPolicyEvaluator>(evaluator);
            services.AddSingleton<ISecuritySignalWriter>(signals);
        });
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller staff = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );

        await EnvelopeAsync(
            await staff.SendAsync(Impersonation + staff.Path, Start("user-2")),
            HttpStatusCode.Forbidden
        );

        SecuritySignal signal = Assert.Single(signals.Signals, signal =>
            signal.Rule == SecurityRules.AccessCountryDenied
        );
        Assert.Equal("country:RU:host", signal.PlacementKey);
    }

    [Fact]
    public async Task AMultiFactorSessionMeetsAFactorRuleWhateverTheAgeOfItsLogin()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var tenants = new CountingTenants();
        tenants.Set(
            "team-a",
            TenantPolicy(
                "team-a",
                AccessOutcome.RequireMultiFactor,
                AccessPoint.StepUp
            )
        );
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(host, signing, peer, tenants);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(30));
        KeepBlocksFresh(host);
        await caller.RefreshAsync();
        peer.Address = ZoneOutside;

        // RequireMultiFactor asks the level only: a login older than the
        // host's step-up age still meets it.
        Assert.Equal(
            (HttpStatusCode.OK, "ok"),
            await TenantMfaAsync(caller, "team-a")
        );
    }

    [Fact]
    public async Task AProofTheRuleCannotRedeemIsAnInvalidProofOrADeny()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var tenants = new CountingTenants();
        tenants.Set(
            "team-a",
            TenantPolicy(
                "team-a",
                AccessOutcome.RequireMultiFactor,
                AccessPoint.StepUp
            )
        );
        var redeem = new RedeemSwitch();
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            tenants,
            extra: services =>
                services.AddScoped<IStrongAuthenticationAuthority>(
                    provider => new RedeemAuthority(
                        ActivatorUtilities.CreateInstance<TasselliHttpAuthenticationAuthority>(
                            provider
                        ),
                        redeem
                    )
                )
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        TotpEnrollment totp = await host.State.Base.EnrollTotpAsync();
        host.State.Base.Clock.Advance();
        string proof = await TotpProofAsync(caller, totp);
        peer.Address = ZoneOutside;

        // A header the service refuses as input.
        (HttpStatusCode status, string code, _) = await ProbeAsync(
            caller,
            "/tmfa/team-a",
            (StepUpHeader, new string('a', 129))
        );
        Assert.Equal(
            (HttpStatusCode.BadRequest, "Authentication.InvalidProof"),
            (status, code)
        );
        // A proof of a method the host's policy no longer offers.
        redeem.WithoutTotp = true;
        (status, code, _) = await ProbeAsync(
            caller,
            "/tmfa/team-a",
            (StepUpHeader, proof)
        );
        Assert.Equal(
            (HttpStatusCode.BadRequest, "Authentication.InvalidProof"),
            (status, code)
        );
        // A host that refuses the step-up policy at the redemption.
        redeem.WithoutTotp = false;
        redeem.Deny = true;
        (status, code, _) = await ProbeAsync(
            caller,
            "/tmfa/team-a",
            (StepUpHeader, proof)
        );
        Assert.Equal(
            (HttpStatusCode.Forbidden, "Authentication.AccessDenied"),
            (status, code)
        );
    }

    [Fact]
    public async Task AHostEvaluatorsAgeAboveADayIsHeldToADay()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var evaluator = new ScriptedEvaluator
        {
            Point = AccessPoint.StepUp,
            Decision = new AccessDecision(
                AccessOutcome.RequireFreshStepUp,
                "host-own",
                null,
                AccessReason.Rule,
                TimeSpan.FromDays(2)
            ),
        };
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            new CountingTenants(),
            extra: services =>
                services.AddSingleton<IAccessPolicyEvaluator>(evaluator)
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );

        Assert.Equal(
            (HttpStatusCode.OK, "ok"),
            await TenantMfaAsync(caller, "team-a")
        );
    }

    [Fact]
    public async Task TenantMfaMatchesTheTenantRolesOfTheFactsItWasGiven()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var tenants = new CountingTenants();
        tenants.Set(
            "team-a",
            AccessTenantSnapshot.Create(
                "team-a",
                new AccessTenantPolicy(
                    [],
                    [
                        AccessPolicyTestSupport.Rule(
                            "tenant-admins",
                            AccessOutcome.Deny,
                            AccessPoint.TenantEntry,
                            tenantRoles: ["admin"]
                        ),
                    ],
                    null
                ),
                AccessPolicyTestSupport.Snapshot()
            )
        );
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(host, signing, peer, tenants);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        // team-a gives the subject the role admin, which the rule denies.
        Assert.Equal(
            (HttpStatusCode.Forbidden, "Authentication.AccessDenied"),
            await TenantMfaAsync(caller, "team-a")
        );
    }

    [Fact]
    public async Task TheStateReasonReusesTheTenantFactsItRead()
    {
        await using var host = new HttpFixture();
        var peer = new AccessPeer { Address = "203.0.113.9" };
        IdentityFactsSource facts = Admitted(host);
        facts.Tenants["acme"] = new("acme", []);
        var counting = new CountingTenantFacts(facts);
        await StartStateAccessAsync(
            host,
            peer,
            rules: [EntryRule(AccessOutcome.Deny)],
            facts: facts,
            more: services =>
                services.AddSingleton<IAuthenticationFactsSource>(counting)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        Assert.Equal(
            "{\"zone\":null,\"reason\":\"outsideZone\"}",
            (await StateAsync(caller, "acme"))
                .State.GetProperty("access")
                .GetRawText()
        );
        Assert.Equal(2, counting.TenantReads);
    }

    private static async Task<string?> DescriptionAsync(
        HttpResponseMessage response,
        HttpStatusCode status
    )
    {
        using (response)
        {
            Assert.Equal(status, response.StatusCode);
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            return json
                .RootElement.GetProperty("error")
                .GetProperty("description")
                .GetString();
        }
    }

    private static int Decisions(AccessMetrics metrics, string point) =>
        metrics.Seen.Count(seen =>
            seen.Name == "tasselli.access.decisions"
            && seen.Tags.StartsWith(
                "point=" + point + ",",
                StringComparison.Ordinal
            )
        );

    // The facts of the identity source, except that no tenant can be read.
    private sealed class FailingTenantFacts(IdentityFactsSource inner)
        : IAuthenticationFactsSource
    {
        public Task<AuthenticationPrincipalFacts?> GetPrincipalAsync(
            AuthenticationSubject subject,
            string applicationId,
            CancellationToken cancellationToken
        ) => inner.GetPrincipalAsync(subject, applicationId, cancellationToken);

        public Task<AuthenticationFacts?> GetAsync(
            AuthenticationSubject subject,
            string applicationId,
            CancellationToken cancellationToken
        ) => inner.GetAsync(subject, applicationId, cancellationToken);

        public Task<AuthenticationTenantFacts?> GetTenantAsync(
            AuthenticationSubject subject,
            string applicationId,
            string tenantId,
            CancellationToken cancellationToken
        ) =>
            Task.FromException<AuthenticationTenantFacts?>(
                new InvalidOperationException("The tenant source is down.")
            );
    }

    // The identity facts, with each tenant answered once and then unknown.
    private sealed class TenantFactsOnce(IdentityFactsSource inner)
        : IAuthenticationFactsSource
    {
        public int TenantReads { get; private set; }

        public Task<AuthenticationPrincipalFacts?> GetPrincipalAsync(
            AuthenticationSubject subject,
            string applicationId,
            CancellationToken cancellationToken
        ) => inner.GetPrincipalAsync(subject, applicationId, cancellationToken);

        public Task<AuthenticationFacts?> GetAsync(
            AuthenticationSubject subject,
            string applicationId,
            CancellationToken cancellationToken
        ) => inner.GetAsync(subject, applicationId, cancellationToken);

        public Task<AuthenticationTenantFacts?> GetTenantAsync(
            AuthenticationSubject subject,
            string applicationId,
            string tenantId,
            CancellationToken cancellationToken
        ) =>
            ++TenantReads == 1
                ? inner.GetTenantAsync(
                    subject,
                    applicationId,
                    tenantId,
                    cancellationToken
                )
                : Task.FromResult<AuthenticationTenantFacts?>(null);
    }

    private sealed class RedeemSwitch
    {
        public bool WithoutTotp { get; set; }

        public bool Deny { get; set; }
    }

    // The host's authority, which drops TOTP from its methods or refuses
    // the step-up policy once told to.
    private sealed class RedeemAuthority(
        IStrongAuthenticationAuthority inner,
        RedeemSwitch redeem
    ) : IStrongAuthenticationAuthority
    {
        public Task<AuthenticationActor> GetActorAsync(
            CancellationToken cancellationToken
        ) => inner.GetActorAsync(cancellationToken);

        public async Task<AuthenticationPolicy> AuthorizeAsync(
            AuthenticationActor actor,
            AuthenticationSubject? subject,
            AuthenticationOperation operation,
            CancellationToken cancellationToken
        )
        {
            if (redeem.Deny && operation == AuthenticationOperation.StepUp)
            {
                throw new StrongAuthenticationException(
                    "Authentication.AccessDenied"
                );
            }
            AuthenticationPolicy policy = await inner.AuthorizeAsync(
                actor,
                subject,
                operation,
                cancellationToken
            );
            return redeem.WithoutTotp
                ? policy with
                {
                    Methods =
                        policy.Methods & ~StrongAuthenticationMethods.Totp,
                }
                : policy;
        }
    }

    // The identity facts, counting every tenant read.
    private sealed class CountingTenantFacts(IdentityFactsSource inner)
        : IAuthenticationFactsSource
    {
        public int TenantReads { get; private set; }

        public Task<AuthenticationPrincipalFacts?> GetPrincipalAsync(
            AuthenticationSubject subject,
            string applicationId,
            CancellationToken cancellationToken
        ) => inner.GetPrincipalAsync(subject, applicationId, cancellationToken);

        public Task<AuthenticationFacts?> GetAsync(
            AuthenticationSubject subject,
            string applicationId,
            CancellationToken cancellationToken
        ) => inner.GetAsync(subject, applicationId, cancellationToken);

        public Task<AuthenticationTenantFacts?> GetTenantAsync(
            AuthenticationSubject subject,
            string applicationId,
            string tenantId,
            CancellationToken cancellationToken
        )
        {
            TenantReads++;
            return inner.GetTenantAsync(
                subject,
                applicationId,
                tenantId,
                cancellationToken
            );
        }
    }

    // Links that hold nothing, with the lookup provider reauthentication
    // needs.
    private sealed class NoLinks : ILoginProviderLinks
    {
        public Task<ImmutableArray<string>> ListLinkedProvidersAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => Task.FromResult(ImmutableArray<string>.Empty);

        public Task<LoginProviderLink?> FindLinkAsync(
            AuthenticationSubject subject,
            string providerId,
            CancellationToken cancellationToken
        ) => Task.FromResult<LoginProviderLink?>(null);
    }
}
