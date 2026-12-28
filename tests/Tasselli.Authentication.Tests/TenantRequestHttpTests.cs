using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Kernel.AspNetCore;

namespace Tasselli.Integrations.Tests;

// RFC 0017, Requests: the endpoints marked with RequireTasselliTenant, their
// answers and the start checks.
public sealed partial class SessionHttpTests
{
    private const string TenantRoute = "/in/tenant";
    private const string TenantUnavailable = "Tenancy.Unavailable";
    private const string StepUpRequired = "Authentication.StepUpRequired";

    // Signs the assertions /session-context answers with.
    private static readonly ECDsa TenantSigning = ECDsa.Create(
        ECCurve.NamedCurves.nistP256
    );

    // ---- The answers ------------------------------------------------------

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task AMarkedEndpointRunsInTheTenantOfTheSession(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        AssertionClaims claims = await StartTenantScopeAsync(host);
        Caller caller = await Caller.LoginAsync(host, profile);
        await SelectAsync(caller, "team-a");
        claims.Checks.Clear();

        // Nothing the request carries selects a tenant.
        using HttpResponseMessage response = await caller.SendAsync(
            "/in/team-b/route?tenantId=team-b",
            new { tenantId = "team-b", contextId = "team-b" },
            ("X-Tenant-Id", "team-b")
        );

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("team-a", await TenantOfAsync(response));
        Assert.Equal(["team-a"], claims.Checks);
        Assert.Null(
            host.App.Services.GetRequiredService<ITenantScope>().Current
        );
    }

    [Fact]
    public async Task ARequestWithoutASessionIsUnauthorizedWithTheEnvelope()
    {
        await using var host = new HttpFixture();
        AssertionClaims claims = await StartTenantScopeAsync(host);

        using HttpResponseMessage response = await host.SendAsync(
            "/in/open",
            new { }
        );

        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.Equal(
            "Authentication.Unauthorized",
            await EnvelopeAsync(response, HttpStatusCode.Unauthorized)
        );
        Assert.Empty(claims.Checks);
    }

    [Fact]
    public async Task ASessionWithoutAContextIsAskedToSelectATenant()
    {
        await using var host = new HttpFixture();
        AssertionClaims claims = await StartTenantScopeAsync(host);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        Assert.Equal(
            "Tenancy.TenantRequired",
            await EnvelopeAsync(
                await caller.SendAsync(TenantRoute, new { }),
                HttpStatusCode.Conflict
            )
        );
        Assert.Empty(claims.Checks);
    }

    [Fact]
    public async Task AMembershipThatEndsClosesTheNextRequest()
    {
        await using var host = new HttpFixture();
        AssertionClaims claims = await StartTenantScopeAsync(host);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        await InTenantAsync(caller, TenantRoute, "team-a");

        claims.Allowed.Remove("team-a");

        Assert.Equal(
            AccessDenied,
            await EnvelopeAsync(
                await caller.SendAsync(TenantRoute, new { }),
                HttpStatusCode.Forbidden
            )
        );
    }

    // A caller that tries ids learns nothing from the body or its headers.
    [Fact]
    public async Task AnUnknownTenantAnswersAsOneThePersonIsNotIn()
    {
        await using var host = new HttpFixture();
        var scope = new RefusingScope();
        AssertionClaims claims = await StartTenantScopeAsync(
            host,
            extra: services => services.AddSingleton<ITenantScope>(scope)
        );
        var facts = (IdentityFactsSource)
            host.App.Services.GetRequiredService<IAuthenticationFactsSource>();
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");

        scope.Refusal = new TenantUnknownException();
        string unknown = await RefusedBodyAsync(caller, TenantRoute);
        scope.Refusal = null;
        claims.Allowed.Remove("team-a");
        string stranger = await RefusedBodyAsync(caller, TenantRoute);
        claims.Allowed.Add("team-a");
        facts.Tenants.Remove("team-a");
        string denied = await RefusedBodyAsync(caller, TenantRoute);

        Assert.Contains(AccessDenied, unknown, StringComparison.Ordinal);
        Assert.Equal(unknown, stranger);
        Assert.Equal(unknown, denied);
    }

    // A rule that denies the tenant answers with the same refusal, whoever
    // writes it: the middleware, or the endpoint's own step-up check.
    [Theory]
    [InlineData(TenantRoute, AccessPoint.TenantEntry)]
    [InlineData("/in/assured", AccessPoint.TenantEntry)]
    [InlineData("/in/accept", AccessPoint.TenantEntry)]
    [InlineData(TenantRoute, AccessPoint.StepUp)]
    [InlineData("/in/assured", AccessPoint.StepUp)]
    [InlineData("/in/accept", AccessPoint.StepUp)]
    public async Task ADenyOfARuleAnswersAsATenantThePersonIsNotIn(
        string path,
        AccessPoint point
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        CountingTenants tenants = OpenTenants();
        tenants.Set(
            "team-a",
            TenantPolicy("team-a", AccessOutcome.Deny, point)
        );
        await using var host = new HttpFixture();
        AssertionClaims claims = await StartTenantScopeAsync(
            host,
            peer,
            tenants
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        await InTenantAsync(caller, path, "team-a");
        peer.Address = ZoneOutside;

        string denied = await RefusedBodyAsync(caller, path);
        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal(("deny", "team-a"), (row.Outcome, row.TenantId));
        claims.Allowed.Remove("team-a");
        string stranger = await RefusedBodyAsync(caller, path);

        Assert.Contains(AccessDenied, denied, StringComparison.Ordinal);
        Assert.Equal(stranger, denied);
    }

    [Fact]
    public async Task ASuspendedTenantIsToldToItsMembersOnly()
    {
        await using var host = new HttpFixture();
        var scope = new RefusingScope();
        AssertionClaims claims = await StartTenantScopeAsync(
            host,
            extra: services => services.AddSingleton<ITenantScope>(scope)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        scope.Refusal = new TenantSuspendedException();

        Assert.Equal(
            "Tenancy.Suspended",
            await EnvelopeAsync(
                await caller.SendAsync(TenantRoute, new { }),
                HttpStatusCode.Forbidden
            )
        );
        claims.Allowed.Remove("team-a");
        Assert.Equal(
            AccessDenied,
            await EnvelopeAsync(
                await caller.SendAsync(TenantRoute, new { }),
                HttpStatusCode.Forbidden
            )
        );
    }

    [Theory]
    [InlineData("claims throw")]
    [InlineData("claims hang")]
    [InlineData("claims block")]
    [InlineData("claims refuse as authentication")]
    [InlineData("claims cancel")]
    [InlineData("facts throw")]
    [InlineData("facts hang")]
    [InlineData("facts block")]
    [InlineData("scope")]
    public async Task ASourceThatCannotAnswerMakesTheTenantUnavailable(
        string failure
    )
    {
        await using var host = new HttpFixture();
        var scope = new RefusingScope();
        var failing = new FailingSources(host);
        await StartTenantScopeAsync(host, extra: services =>
        {
            services.AddSingleton<ITenantScope>(scope);
            services.AddSingleton<TimeProvider>(
                new QuickLimit(host.State.Base.Clock, () =>
                    failing.Failure is not null
                )
            );
            services.AddSingleton<ISessionClaimsSource>(failing);
            services.AddSingleton<IAuthenticationFactsSource>(failing);
        });
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        await InTenantAsync(caller, TenantRoute, "team-a");
        failing.Failure = failure;
        scope.Refusal =
            failure == "scope" ? new TenantUnavailableException() : null;

        using HttpResponseMessage response = await failing.AnswerAsync(
            caller.SendAsync(TenantRoute, new { })
        );

        Assert.Equal("5", response.Headers.RetryAfter?.ToString());
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.Equal(
            TenantUnavailable,
            await EnvelopeAsync(response, HttpStatusCode.ServiceUnavailable)
        );
        // Before the failure ends: on a busy machine the source starts only now.
        if (failure.EndsWith("hang", StringComparison.Ordinal))
        {
            await failing.Cancelled.Task.WaitAsync(TimeSpan.FromSeconds(30));
        }
        failing.Failure = null;
        scope.Refusal = null;
        await InTenantAsync(caller, TenantRoute, "team-a");
    }

    // AdmissionReads.Always asks the facts source again for a StepUp rule that
    // matched, in the admission or in the endpoint's own check: with the limit
    // and the answer of the first read, and before a proof is spent.
    [Theory]
    [InlineData(TenantRoute, "throw")]
    [InlineData(TenantRoute, "hang")]
    [InlineData("/in/accept", "throw")]
    [InlineData("/in/accept", "hang")]
    [InlineData("/in/accept", "block")]
    [InlineData("/in/assured", "throw")]
    [InlineData("/in/assured", "hang")]
    public async Task AFactsSourceThatFailsLaterMakesTheTenantUnavailable(
        string path,
        string failure
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        LaterFacts facts = null!;
        await StartTenantScopeAsync(
            host,
            peer,
            FreshTenants(),
            extra: services =>
                facts = LaterFacts.AddTo(
                    services,
                    host,
                    host.State.Base.Subject
                )
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        TotpEnrollment totp = await host.State.Base.EnrollTotpAsync();
        host.State.Base.Clock.Advance();
        KeepBlocksFresh(host);
        string proof = await TotpProofAsync(caller, totp);
        peer.Address = ZoneOutside;

        await facts.UnavailableAsync(caller, path, failure, proof);

        using HttpResponseMessage met = await caller.SendAsync(
            path,
            new { },
            (StepUpHeader, proof)
        );
        Assert.Equal(HttpStatusCode.OK, met.StatusCode);
        Assert.Equal("team-a", await TenantOfAsync(met));
    }

    // The challenge of a marked action reads the person again when a StepUp
    // rule raises it. A database that fails there is the one of the host's
    // source, not the one of the confirmations.
    [Theory]
    [InlineData("throw")]
    [InlineData("hang")]
    [InlineData("database")]
    public async Task AFactsSourceThatFailsForAnActionMakesTheTenantUnavailable(
        string failure
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var projects = new Projects();
        LaterFacts facts = null!;
        await StartTenantActionAsync(
            host,
            peer,
            projects,
            FreshTenants(),
            extra: services =>
                facts = LaterFacts.AddTo(
                    services,
                    host,
                    host.State.Base.Subject
                )
        );
        string path = "/in/projects/" + projects.Add("Shared") + "/rename";
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await EnrollTotpAsync(caller, host);
        await SelectAsync(caller, "team-a");
        peer.Address = ZoneOutside;

        await facts.UnavailableAsync(caller, path, failure);

        await ChallengeAsync(await caller.SendAsync(path, new { }));
    }

    // The staff of an impersonated session is read again at each point.
    [Theory]
    [InlineData(TenantRoute, "throw")]
    [InlineData(TenantRoute, "hang")]
    [InlineData("/in/accept", "throw")]
    [InlineData("/in/accept", "hang")]
    public async Task AFactsSourceThatFailsForTheStaffMakesTheTenantUnavailable(
        string path,
        string failure
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        LaterFacts staff = null!;
        IdentityFactsSource facts = await StartImpersonationAsync(
            host,
            new Authorizer(),
            more: services =>
            {
                staff = LaterFacts.AddTo(
                    services,
                    host,
                    host.State.Base.Subject
                );
                services.AddSingleton<ISessionClaimsSource>(new ActorClaims());
                services.AddTasselliSessionAssertions(options =>
                    options.Keys = [Key("k1", TenantSigning)]
                );
                services.AddTasselliAssurance();
                services.AddTasselliTenantScope();
                services.AddScoped<TenantAtBirth>();
                services.AddSingleton<IAccessTenantSnapshots>(OpenTenants());
                ZoneServices(host, peer, null, null, options =>
                    options.AllowTenantZones = true
                )(services);
            },
            map: app =>
            {
                app.MapTasselliSessionContext();
                MapTenantWork(app, new TenantWork());
            }
        );
        facts.Tenants["team-a"] = new("team-a", []);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );
        await SelectAsync(caller, "team-a");
        await InTenantAsync(caller, path, "team-a");

        await staff.UnavailableAsync(caller, path, failure);

        await InTenantAsync(caller, path, "team-a");
    }

    [Fact]
    public async Task TheMfaOfTheTenantIsAskedOnEveryRequest()
    {
        await using var host = new HttpFixture();
        await StartTenantScopeAsync(host);
        var facts = (IdentityFactsSource)
            host.App.Services.GetRequiredService<IAuthenticationFactsSource>();
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        await InTenantAsync(caller, TenantRoute, "team-a");
        facts.Tenants["team-a"] = new("team-a", [])
        {
            Mfa = TenantMfaMode.RequiredForEveryone,
        };

        Assert.Equal(
            "Authentication.MfaSetupRequired",
            await EnvelopeAsync(
                await caller.SendAsync(TenantRoute, new { }),
                HttpStatusCode.Forbidden
            )
        );
        await host.State.Base.EnrollTotpAsync();
        Assert.Equal(
            "Authentication.MfaLoginRequired",
            await EnvelopeAsync(
                await caller.SendAsync(TenantRoute, new { }),
                HttpStatusCode.Unauthorized
            )
        );
    }

    [Fact]
    public async Task TheEntryRulesOfTheTenantHoldTheRequest()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var tenants = new CountingTenants();
        tenants.Set(
            "team-a",
            TenantPolicy("team-a", AccessOutcome.Deny, AccessPoint.TenantEntry)
        );
        var gate = new GateSwitch();
        await using var host = new HttpFixture();
        await StartTenantScopeAsync(host, peer, tenants, gate: gate);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        await InTenantAsync(caller, TenantRoute, "team-a");

        peer.Address = ZoneOutside;
        foreach (
            string path in new[] { TenantRoute, "/in/assured", "/in/accept" }
        )
        {
            int before = (await ZoneRowsAsync(host)).Length;
            Assert.Equal(
                AccessDenied,
                await EnvelopeAsync(
                    await caller.SendAsync(path, new { }),
                    HttpStatusCode.Forbidden
                )
            );
            // One decision, written once.
            AccessEvaluation row = Assert.Single(
                (await ZoneRowsAsync(host)).Skip(before)
            );
            Assert.Equal("tenant_entry", row.Point);
            Assert.Equal("team-a", row.TenantId);
        }

        gate.Strip = true;
        Assert.Equal(
            AccessUnavailable,
            await EnvelopeAsync(
                await caller.SendAsync(TenantRoute, new { }),
                HttpStatusCode.ServiceUnavailable
            )
        );
    }

    // ---- A step-up proof --------------------------------------------------

    [Theory]
    [InlineData(TenantRoute)]
    [InlineData("/in/assured")]
    [InlineData("/in/accept")]
    public async Task TheStepUpRuleOfTheTenantTakesOneProofOnce(string path)
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        AssertionClaims claims = await StartTenantScopeAsync(
            host,
            peer,
            FreshTenants()
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        await InTenantAsync(caller, path, "team-a");
        TotpEnrollment totp = await host.State.Base.EnrollTotpAsync();
        host.State.Base.Clock.Advance();
        string older = await TotpProofAsync(caller, totp);
        host.State.Base.Clock.Advance(TimeSpan.FromSeconds(45));
        KeepBlocksFresh(host);
        string proof = await TotpProofAsync(caller, totp);
        peer.Address = ZoneOutside;

        Assert.Equal(
            StepUpRequired,
            await EnvelopeAsync(
                await caller.SendAsync(path, new { }),
                HttpStatusCode.Unauthorized
            )
        );
        // Good for the five minutes of the endpoint, too old for the rule.
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(path, new { }, (StepUpHeader, older)),
                HttpStatusCode.BadRequest
            )
        );
        claims.Checks.Clear();
        using (
            HttpResponseMessage response = await caller.SendAsync(
                path,
                new { },
                (StepUpHeader, proof)
            )
        )
        {
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal("team-a", await TenantOfAsync(response));
        }
        Assert.Equal(["team-a"], claims.Checks);
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(path, new { }, (StepUpHeader, proof)),
                HttpStatusCode.BadRequest
            )
        );
        Assert.All(await ZoneRowsAsync(host), row =>
            Assert.Equal(("step_up", "team-a"), (row.Point, row.TenantId))
        );
        Assert.Equal(4, (await ZoneRowsAsync(host)).Length);
    }

    [Theory]
    [InlineData("/in/assured")]
    [InlineData("/in/accept")]
    public async Task AnElevationNeverMeetsTheStepUpRuleOfTheTenant(string path)
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await StartTenantScopeAsync(
            host,
            peer,
            FreshTenants(),
            extra: services =>
                services.Configure<TasselliIdentityOptions>(options =>
                    options.ElevationLifetime = FiveMinutes
                )
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        TotpEnrollment totp = await host.State.Base.EnrollTotpAsync();
        await SelectAsync(caller, "team-a");
        host.State.Base.Clock.Advance();
        using (
            HttpResponseMessage elevated = await caller.SendAsync(
                "/auth/session/native/elevate",
                new { proof = await TotpProofAsync(caller, totp) }
            )
        )
        {
            elevated.EnsureSuccessStatusCode();
        }
        await InTenantAsync(caller, path, "team-a");
        peer.Address = ZoneOutside;

        Assert.Equal(
            StepUpRequired,
            await EnvelopeAsync(
                await caller.SendAsync(path, new { }),
                HttpStatusCode.Unauthorized
            )
        );
    }

    // The proof belongs to the endpoint's own check: a refusal of the
    // admission leaves it whole.
    [Fact]
    public async Task ARefusedAdmissionSpendsNoProof()
    {
        await using var host = new HttpFixture();
        AssertionClaims claims = await StartTenantScopeAsync(host);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        TotpEnrollment totp = await host.State.Base.EnrollTotpAsync();
        await SelectAsync(caller, "team-a");
        host.State.Base.Clock.Advance();
        string proof = await TotpProofAsync(caller, totp);
        claims.Allowed.Remove("team-a");

        Assert.Equal(
            AccessDenied,
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/in/assured",
                    new { },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.Forbidden
            )
        );

        claims.Allowed.Add("team-a");
        using HttpResponseMessage response = await caller.SendAsync(
            "/in/assured",
            new { },
            (StepUpHeader, proof)
        );
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("team-a", await TenantOfAsync(response));
    }

    // The challenge and its verification follow the rules of the tenant the
    // endpoint runs in, also when Resolve names none, and a resource of
    // another tenant is an id the endpoint does not know.
    [Fact]
    public async Task AnActionIsHeldToTheTenantItsEndpointRunsIn()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartTenantActionAsync(host, peer, projects, FreshTenants());
        string path = "/in/projects/" + projects.Add("Shared") + "/rename";
        string own =
            "/in/projects/" + projects.Add("Own", "team-a") + "/rename";
        string other =
            "/in/projects/" + projects.Add("Other", "team-b") + "/rename";
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        await SelectAsync(caller, "team-a");
        using (
            HttpResponseMessage response = await caller.SendAsync(
                other,
                new { }
            )
        )
        {
            Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        }
        await ChallengeAsync(await caller.SendAsync(own, new { }));

        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync(path, new { })
        );
        host.State.Base.Clock.Advance();
        KeepBlocksFresh(host);
        peer.Address = ZoneOutside;
        // Issued inside the zone; the rule of the tenant holds the proof the
        // verification takes outside it.
        Assert.Equal(
            StepUpRequired,
            await EnvelopeAsync(
                await caller.SendAsync(
                    Verify,
                    new
                    {
                        challengeId = challenge
                            .GetProperty("challengeId")
                            .GetString(),
                    }
                ),
                HttpStatusCode.Unauthorized
            )
        );
        string ticket = await TicketAsync(
            caller,
            challenge,
            null,
            (StepUpHeader, await TotpStepUpAsync(caller, host, secret))
        );
        Assert.Equal(0, projects.Effects);
        using HttpResponseMessage confirmed = await caller.SendAsync(
            path,
            new { },
            (TicketHeader, ticket)
        );
        Assert.Equal(HttpStatusCode.OK, confirmed.StatusCode);
        Assert.Equal("team-a", await TenantOfAsync(confirmed));
        Assert.Equal(1, projects.Effects);
        Assert.Contains(await ZoneRowsAsync(host), row =>
            row is { Point: "step_up", TenantId: "team-a" }
        );
    }

    // The challenge belongs to the tenant its endpoint ran in, whatever the
    // person selected before the verification.
    [Fact]
    public async Task AChallengeIsVerifiedUnderTheTenantItsEndpointRanIn()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var projects = new Projects();
        AssertionClaims claims = await StartTenantActionAsync(
            host,
            peer,
            projects,
            DenyingTenants()
        );
        claims.Allowed.Add("team-b");
        string path = "/in/projects/" + projects.Add("Shared") + "/rename";
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync(path, new { })
        );
        await SelectAsync(caller, "team-b");
        peer.Address = ZoneOutside;

        Assert.Equal(
            AccessDenied,
            await EnvelopeAsync(
                await caller.SendAsync(
                    Verify,
                    new
                    {
                        challengeId = challenge
                            .GetProperty("challengeId")
                            .GetString(),
                    }
                ),
                HttpStatusCode.Forbidden
            )
        );
        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal(("deny", "team-a"), (row.Outcome, row.TenantId));
    }

    // A verified ticket is no way around a Deny of the tenant, and the
    // refusal does not spend it.
    [Fact]
    public async Task ATicketDoesNotSkipADenyOfTheTenant()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var gate = new GateSwitch();
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartTenantActionAsync(
            host,
            peer,
            projects,
            DenyingTenants(),
            gate
        );
        string path = "/in/projects/" + projects.Add("Shared") + "/rename";
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        string ticket = await TicketAsync(
            caller,
            await ChallengeAsync(await caller.SendAsync(path, new { })),
            null
        );
        peer.Address = ZoneOutside;

        using (
            HttpResponseMessage denied = await caller.SendAsync(
                path,
                new { },
                (TicketHeader, ticket)
            )
        )
        {
            Assert.True(denied.Headers.CacheControl?.NoStore);
            Assert.Equal(
                AccessDenied,
                await EnvelopeAsync(denied, HttpStatusCode.Forbidden)
            );
        }
        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal(
            ("step_up", "deny", "team-a"),
            (row.Point, row.Outcome, row.TenantId)
        );
        gate.Strip = true;
        Assert.Equal(
            AccessUnavailable,
            await EnvelopeAsync(
                await caller.SendAsync(path, new { }, (TicketHeader, ticket)),
                HttpStatusCode.ServiceUnavailable
            )
        );
        gate.Strip = false;
        Assert.Equal(0, projects.Effects);

        peer.Address = ZoneInside;
        using HttpResponseMessage confirmed = await caller.SendAsync(
            path,
            new { },
            (TicketHeader, ticket)
        );
        Assert.Equal(HttpStatusCode.OK, confirmed.StatusCode);
        Assert.Equal(1, projects.Effects);
    }

    // A rule of the tenant that asks for a factor counts as met by the
    // verification of the ticket: no second proof, and no floor under what
    // the handler checks itself.
    [Fact]
    public async Task ATicketMeetsAFactorTheTenantAsks()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartTenantActionAsync(host, peer, projects, FreshTenants());
        var facts = (IdentityFactsSource)
            host.App.Services.GetRequiredService<IAuthenticationFactsSource>();
        string path = "/in/projects/" + projects.Add("Shared") + "/rename";
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        string ticket = await TicketAsync(
            caller,
            await ChallengeAsync(await caller.SendAsync(path, new { })),
            null
        );
        host.State.Base.Clock.Advance(TimeSpan.FromSeconds(60));
        KeepBlocksFresh(host);
        peer.Address = ZoneOutside;
        int read = facts.TenantCalls;

        using HttpResponseMessage confirmed = await caller.SendAsync(
            path,
            new { },
            (TicketHeader, ticket)
        );

        Assert.Equal(HttpStatusCode.OK, confirmed.StatusCode);
        Assert.Equal("team-a", await TenantOfAsync(confirmed));
        Assert.Equal(1, projects.Effects);
        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal(
            ("step_up", "require_fresh_step_up", "team-a"),
            (row.Point, row.Outcome, row.TenantId)
        );
        // The admission read the facts of the tenant for the filter too.
        Assert.Equal(read + 1, facts.TenantCalls);
    }

    // ---- Which session ----------------------------------------------------

    [Fact]
    public async Task AnImpersonatedSessionIsAskedWithItsActor()
    {
        await using var host = new HttpFixture();
        var asked = new ActorClaims();
        var work = new TenantWork();
        IdentityFactsSource facts = await StartImpersonationAsync(
            host,
            new Authorizer(),
            more: services =>
            {
                services.AddSingleton<ISessionClaimsSource>(asked);
                services.AddTasselliSessionAssertions(options =>
                    options.Keys = [Key("k1", TenantSigning)]
                );
                services.AddTasselliAssurance();
                services.AddTasselliTenantScope();
                services.AddScoped<TenantAtBirth>();
            },
            map: app =>
            {
                app.MapTasselliSessionContext();
                MapTenantWork(app, work);
            }
        );
        facts.Tenants["team-a"] = new("team-a", []);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );
        await SelectAsync(caller, "team-a");
        asked.Asked.Clear();

        await InTenantAsync(caller, TenantRoute, "team-a");
        Assert.Equal([(Target, host.State.Base.Subject)], asked.Asked);
        work.Run = http =>
            http.RunInTasselliTenantAsync("team-a", _ => Task.CompletedTask);
        await InTenantAsync(caller, "/plain", null);
        Assert.Equal((Target, host.State.Base.Subject), asked.Asked[^1]);

        asked.AllowActor = false;
        foreach (string path in new[] { TenantRoute, "/plain" })
        {
            Assert.Equal(
                AccessDenied,
                await EnvelopeAsync(
                    await caller.SendAsync(path, new { }),
                    HttpStatusCode.Forbidden
                )
            );
        }
    }

    // The tenant belongs to the session the endpoint authorized. A cookie
    // that travels beside an API key does not lend the key its tenant.
    [Fact]
    public async Task ARequestOfAnotherSchemeHasNoTenant()
    {
        await using var host = new HttpFixture();
        AssertionClaims claims = await StartTenantScopeAsync(
            host,
            extra: services =>
                services
                    .AddAuthentication()
                    .AddScheme<AuthenticationSchemeOptions, OtherScheme>(
                        OtherScheme.Name,
                        _ => { }
                    )
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        claims.Checks.Clear();

        foreach (string path in new[] { "/in/key", "/run/key" })
        {
            Assert.Equal(
                "Authentication.Unauthorized",
                await EnvelopeAsync(
                    await caller.SendAsync(
                        path,
                        new { },
                        (OtherScheme.Header, "machine")
                    ),
                    HttpStatusCode.Unauthorized
                )
            );
            Assert.Equal(
                "Authentication.Unauthorized",
                await EnvelopeAsync(
                    await host.SendAsync(
                        path,
                        new { },
                        headers: [(OtherScheme.Header, "machine")]
                    ),
                    HttpStatusCode.Unauthorized
                )
            );
        }
        Assert.Empty(claims.Checks);
    }

    // Before UseAuthorization the middleware admits the session of the
    // request, and the policy of the endpoint then makes an API key its user.
    [Fact]
    public async Task AKeyNeverRunsInTheTenantOfASessionAdmittedBeforeIt()
    {
        await using var host = new HttpFixture();
        List<string?> ran = [];
        await StartStepUpTenantAsync(
            host,
            TenantSigning,
            new AccessPeer { Address = ZoneInside },
            OpenTenants(),
            extra: services =>
            {
                services.AddTasselliTenantScope();
                services
                    .AddAuthentication()
                    .AddScheme<AuthenticationSchemeOptions, OtherScheme>(
                        OtherScheme.Name,
                        _ => { }
                    );
            },
            map: app => app.Map("/early", branch =>
                {
                    branch.UseRouting();
                    branch.UseAuthentication();
                    branch.UseTasselliTenant();
                    branch.UseAuthorization();
                    branch.UseEndpoints(routes =>
                    {
                        routes
                            .MapPost("/key", (ITenantScope tenants) =>
                                ran.Add(tenants.Current)
                            )
                            .RequireAuthorization(policy =>
                                policy
                                    .AddAuthenticationSchemes(OtherScheme.Name)
                                    .RequireAuthenticatedUser()
                            )
                            .RequireTasselliTenant();
                        routes
                            .MapPost("/session", (ITenantScope tenants) =>
                                ran.Add(tenants.Current)
                            )
                            .RequireAuthorization()
                            .RequireTasselliTenant();
                    });
                })
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                caller.SendAsync(
                    "/early/key",
                    new { },
                    (OtherScheme.Header, "machine")
                )
            );

        Assert.Contains(
            "UseAuthorization",
            error.Message,
            StringComparison.Ordinal
        );
        Assert.Empty(ran);
        // The session itself is still the user, whatever the order.
        using HttpResponseMessage own = await caller.SendAsync(
            "/early/session",
            new { }
        );
        Assert.Equal(HttpStatusCode.OK, own.StatusCode);
        Assert.Equal(["team-a"], ran);
    }

    // EvaluateEveryRequest refuses the session before a tenant is asked for:
    // its answer stays, once for the observer too, and the caller is not told
    // to sign in again.
    [Fact]
    public async Task ASessionTheAccessPolicyRefusesKeepsItsAnswer()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var refusals = new RefusalObserver();
        await using var host = new HttpFixture();
        AssertionClaims claims = await StartTenantScopeAsync(
            host,
            peer,
            hostRule: ZoneRule(AccessOutcome.Deny),
            configure: options => options.EvaluateEveryRequest = true,
            extra: refusals.AddTo
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        await InTenantAsync(caller, "/in/open", "team-a");
        claims.Checks.Clear();
        peer.Address = ZoneOutside;

        Assert.Equal(
            AccessDenied,
            await EnvelopeAsync(
                await caller.SendAsync("/in/open", new { }),
                HttpStatusCode.Forbidden
            )
        );
        RequestRefusal refusal = Assert.Single(refusals.Seen);
        Assert.Equal((403, "/in/open"), (refusal.Status, refusal.RoutePattern));

        peer.OriginalFor = true;
        Assert.Equal(
            AccessUnavailable,
            await EnvelopeAsync(
                await caller.SendAsync("/in/open", new { }),
                HttpStatusCode.ServiceUnavailable
            )
        );
        Assert.Empty(claims.Checks);
    }

    [Fact]
    public async Task ARestrictedSessionKeepsItsAnswer()
    {
        await using var host = new HttpFixture();
        AssertionClaims claims = await StartTenantScopeAsync(host);
        var facts = (IdentityFactsSource)
            host.App.Services.GetRequiredService<IAuthenticationFactsSource>();
        facts.Principals[host.State.Base.Subject] = new(
            host.State.Base.Subject,
            []
        )
        {
            Restriction = new(
                SessionRestrictionKind.EnrollmentOnly,
                TimeSpan.FromHours(1)
            ),
        };
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        Assert.Equal(
            "Authentication.SessionRestricted",
            await EnvelopeAsync(
                await caller.SendAsync("/in/open", new { }),
                HttpStatusCode.Forbidden
            )
        );
        Assert.Empty(claims.Checks);
    }

    // ---- The handler ------------------------------------------------------

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task WhatTheHandlerThrowsIsNotTheAnswerOfTheTenant(
        bool exceptionHandler
    )
    {
        await using var host = new HttpFixture();
        var work = new TenantWork();
        await StartTenantScopeAsync(
            host,
            work: work,
            exceptionHandler: exceptionHandler
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");

        // A tenant that became unavailable in the handler is answered as one
        // that was before it, whatever the host's exception handler.
        work.Run = async http =>
        {
            http.Response.Headers["X-Half"] = "written";
            await Task.Yield();
            throw new TenantUnavailableException();
        };
        using (
            HttpResponseMessage late = await caller.SendAsync(
                TenantRoute,
                new { }
            )
        )
        {
            Assert.False(late.Headers.Contains("X-Half"));
            Assert.Equal("5", late.Headers.RetryAfter?.ToString());
            Assert.Equal(
                TenantUnavailable,
                await EnvelopeAsync(late, HttpStatusCode.ServiceUnavailable)
            );
        }

        // Everything else belongs to the host.
        foreach (
            Exception error in new Exception[]
            {
                new TenantRequiredException(),
                new InvalidOperationException("A mistake."),
            }
        )
        {
            work.Run = _ => throw error;
            if (exceptionHandler)
            {
                Assert.Equal(
                    TasselliExceptionHandler.ErrorCode,
                    await EnvelopeAsync(
                        await caller.SendAsync(TenantRoute, new { }),
                        HttpStatusCode.InternalServerError
                    )
                );
            }
            else
            {
                Exception thrown = await Assert.ThrowsAnyAsync<Exception>(() =>
                    caller.SendAsync(TenantRoute, new { })
                );
                Assert.Same(error, thrown);
            }
        }

        // The request left its tenant each time.
        work.Run = null;
        await InTenantAsync(caller, TenantRoute, "team-a");
    }

    [Fact]
    public async Task WorkThatOutlivesTheRequestHasNoTenant()
    {
        await using var host = new HttpFixture();
        var work = new TenantWork();
        await StartTenantScopeAsync(host, work: work);
        ITenantScope tenants =
            host.App.Services.GetRequiredService<ITenantScope>();
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        var answered = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var completed = new TaskCompletionSource<string?>(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        Task<(string? Before, string? After)> background = null!;
        work.Run = async http =>
        {
            var started = new TaskCompletionSource(
                TaskCreationOptions.RunContinuationsAsynchronously
            );
            background = Task.Run(async () =>
            {
                string? before = tenants.Current;
                started.SetResult();
                await answered.Task;
                return (before, tenants.Current);
            });
            http.Response.OnCompleted(() =>
            {
                completed.SetResult(tenants.Current);
                return Task.CompletedTask;
            });
            await started.Task;
        };

        await InTenantAsync(caller, TenantRoute, "team-a");
        answered.SetResult();

        Assert.Equal(
            ("team-a", null),
            await background.WaitAsync(TimeSpan.FromSeconds(30))
        );
        Assert.Null(await completed.Task.WaitAsync(TimeSpan.FromSeconds(30)));
    }

    // An error handler runs the pipeline again on the same items: the second
    // run is admitted and entered as the first.
    [Fact]
    public async Task ARequestThatRunsAgainIsAdmittedAgain()
    {
        await using var host = new HttpFixture();
        var work = new TenantWork();
        AssertionClaims claims = await StartStepUpTenantAsync(
            host,
            TenantSigning,
            new AccessPeer { Address = ZoneInside },
            OpenTenants(),
            extra: services =>
            {
                services.AddTasselliTenantScope();
                services.AddScoped<TenantAtBirth>();
            },
            map: app =>
            {
                app.Use(
                    async (http, next) =>
                    {
                        try
                        {
                            await next(http);
                        }
                        catch (NotSupportedException)
                        {
                            await next(http);
                        }
                    }
                );
                MapTenantWork(app, work, exceptionHandler: false);
            }
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        claims.Checks.Clear();
        int runs = 0;
        work.Run = _ =>
            ++runs == 1
                ? throw new NotSupportedException("The first run failed.")
                : Task.CompletedTask;

        await InTenantAsync(caller, TenantRoute, "team-a");

        Assert.Equal(2, runs);
        Assert.Equal(["team-a", "team-a"], claims.Checks);
    }

    // An answer that started cannot become a 503: the caller sees it break
    // off, and the host the reason.
    [Fact]
    public async Task ATenantLostAfterTheAnswerStartedKeepsItsException()
    {
        await using var host = new HttpFixture();
        var work = new TenantWork();
        await StartTenantScopeAsync(host, work: work, exceptionHandler: false);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        var lost = new TenantUnavailableException();
        work.Run = async http =>
        {
            await http.Response.WriteAsync("partial");
            await http.Response.Body.FlushAsync();
            throw lost;
        };

        Exception? seen = await Record.ExceptionAsync(async () =>
        {
            using HttpResponseMessage response = await caller.SendAsync(
                TenantRoute,
                new { }
            );
            await response.Content.ReadAsStringAsync();
        });

        while (seen is { InnerException: { } inner })
        {
            seen = inner;
        }
        Assert.Same(lost, seen);
    }

    // ---- Start ------------------------------------------------------------

    [Fact]
    public async Task AHostThatMarksNothingIsUnchanged()
    {
        await using var host = new HttpFixture();
        AssertionClaims claims = await StartTenantScopeAsync(host);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        claims.Checks.Clear();

        using HttpResponseMessage plain = await caller.SendAsync(
            "/plain",
            new { }
        );

        Assert.Equal(HttpStatusCode.OK, plain.StatusCode);
        Assert.Null(await TenantOfAsync(plain));
        Assert.Empty(claims.Checks);
    }

    [Fact]
    public async Task AHostThatRegistersNothingHasNoScopeAndNoStartCheck()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        AssertionClaims claims = await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            OpenTenants(),
            map: app =>
                app.MapPost("/plain", () => Results.Ok()).RequireAuthorization()
        );
        Assert.Null(host.App.Services.GetService<ITenantScope>());
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-a");
        claims.Checks.Clear();

        using HttpResponseMessage plain = await caller.SendAsync(
            "/plain",
            new { }
        );

        Assert.Equal(HttpStatusCode.OK, plain.StatusCode);
        Assert.Empty(claims.Checks);
    }

    [Fact]
    public async Task AMarkWithoutTheMiddlewareStopsTheStart() =>
        Assert.Contains(
            "Call UseTasselliTenant",
            await StartFailureAsync(app =>
                app.MapPost("/marked", () => "never").RequireTasselliTenant()
            ),
            StringComparison.Ordinal
        );

    // The check comes with the identity services: another package can be the
    // one that registers the scope.
    [Fact]
    public async Task AMarkWithoutTheMiddlewareStopsTheStartForAnyScope() =>
        Assert.Contains(
            "Call UseTasselliTenant",
            await StartFailureAsync(
                app =>
                    app.MapPost("/marked", () => "never")
                        .RequireTasselliTenant(),
                scope: services =>
                    services.AddSingleton<ITenantScope>(new RefusingScope())
            ),
            StringComparison.Ordinal
        );

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TheStartCheckLooksAtTheEndpointsOnlyWithAScope(bool scope)
    {
        var services = new ServiceCollection();
        services.AddTasselliIdentity(_ => { });
        var endpoints = new CountingEndpoints();
        services.AddSingleton<EndpointDataSource>(endpoints);
        if (scope)
        {
            services.AddSingleton<ITenantScope>(new RefusingScope());
        }
        using ServiceProvider provider = services.BuildServiceProvider();
        // Internal in a package without InternalsVisibleTo: reached by name.
        IStartupFilter check = Assert.Single(
            provider.GetServices<IStartupFilter>(),
            filter => filter.GetType().Name == "TenantStartupFilter"
        );

        check.Configure(_ => { })(new ApplicationBuilder(provider));

        Assert.Equal(scope ? 1 : 0, endpoints.Reads);
    }

    [Fact]
    public async Task AMarkWithoutTheScopeStopsTheStart()
    {
        await using var host = new HttpFixture();

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                StartIdentityAsync(host, Admitted(host), map: app =>
                    app.MapPost("/marked", () => "never")
                        .RequireTasselliTenant()
                )
            );

        Assert.Contains(
            "AddTasselliTenantScope",
            error.Message,
            StringComparison.Ordinal
        );
    }

    // A middleware in the wrong place is in the pipeline and never sees the
    // endpoint: the endpoint does not run without its tenant.
    [Fact]
    public async Task AMarkedEndpointOutsideTheMiddlewareNeverRuns()
    {
        await using var host = new HttpFixture();
        bool ran = false;
        await StartIdentityAsync(
            host,
            Admitted(host),
            more: services =>
            {
                services.AddSingleton<ISessionClaimsSource>(
                    new AssertionClaims()
                );
                services.AddTasselliTenantScope();
            },
            map: app =>
            {
                app.UseWhen(_ => false, branch => branch.UseTasselliTenant());
                app.MapPost("/marked", () => ran = true)
                    .RequireAuthorization()
                    .RequireTasselliTenant();
            }
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                caller.SendAsync("/marked", new { })
            );

        Assert.Contains(
            "UseTasselliTenant",
            error.Message,
            StringComparison.Ordinal
        );
        Assert.False(ran);
    }

    [Fact]
    public async Task AMarkWithoutAClaimsSourceStopsTheStart() =>
        Assert.Contains(
            "ISessionClaimsSource",
            await StartFailureAsync(
                app =>
                {
                    app.UseTasselliTenant();
                    app.MapPost("/marked", () => "never")
                        .RequireTasselliTenant();
                },
                claims: false
            ),
            StringComparison.Ordinal
        );

    [Fact]
    public async Task AMarkWithoutTheIdentityServicesStopsTheStart()
    {
        await using var host = new HttpFixture();

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.StartAsync(
                    services: services =>
                    {
                        services.AddSingleton<ISessionClaimsSource>(
                            new AssertionClaims()
                        );
                        services.AddTasselliTenantScope();
                    },
                    map: app =>
                    {
                        app.UseTasselliTenant();
                        app.MapPost("/marked", () => "never")
                            .RequireTasselliTenant();
                    }
                )
            );

        Assert.Contains(
            "AddTasselliIdentity",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AMarkedHubStopsTheStart(bool group) =>
        Assert.Contains(
            "SignalR hub",
            await StartFailureAsync(app =>
            {
                app.UseTasselliTenant();
                if (group)
                {
                    app.MapGroup("/live")
                        .RequireTasselliTenant()
                        .MapHub<TenantHub>("/hub");
                }
                else
                {
                    app.MapHub<TenantHub>("/hub").RequireTasselliTenant();
                }
            }),
            StringComparison.Ordinal
        );

    [Fact]
    public async Task AMarkBesideAnotherTenantStopsTheStart() =>
        Assert.Contains(
            "cannot name another one",
            await StartFailureAsync(app =>
            {
                app.UseTasselliTenant();
                app.MapPost("/marked", () => "never")
                    .RequireTasselliAssurance(
                        AuthenticationAssurance.Primary,
                        FiveMinutes,
                        true,
                        _ => "team-b"
                    )
                    .RequireTasselliTenant();
            }),
            StringComparison.Ordinal
        );

    [Fact]
    public async Task TheMiddlewareNeedsTheScope()
    {
        await using var host = new HttpFixture();

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                StartIdentityAsync(host, Admitted(host), map: app =>
                    app.UseTasselliTenant()
                )
            );

        Assert.Contains(
            "AddTasselliTenantScope",
            error.Message,
            StringComparison.Ordinal
        );
    }

    // ---- Fixtures ---------------------------------------------------------

    private static async Task<string> StartFailureAsync(
        Action<WebApplication> map,
        bool claims = true,
        Action<IServiceCollection>? scope = null
    )
    {
        await using var host = new HttpFixture();
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                StartIdentityAsync(
                    host,
                    Admitted(host),
                    more: services =>
                    {
                        services.AddSignalR();
                        services.AddTasselliAssurance();
                        if (scope is null)
                        {
                            services.AddTasselliTenantScope();
                        }
                        scope?.Invoke(services);
                        if (claims)
                        {
                            services.AddSingleton<ISessionClaimsSource>(
                                new AssertionClaims()
                            );
                        }
                    },
                    map: map
                )
            );
        return error.Message;
    }

    // Outside the office of team-a its StepUp point asks a factor of the last
    // thirty seconds.
    private static CountingTenants FreshTenants()
    {
        CountingTenants tenants = OpenTenants();
        tenants.Set(
            "team-a",
            TenantPolicy(
                "team-a",
                AccessOutcome.RequireFreshStepUp,
                AccessPoint.StepUp,
                seconds: 30
            )
        );
        return tenants;
    }

    // Outside the office of team-a its StepUp point denies.
    private static CountingTenants DenyingTenants()
    {
        CountingTenants tenants = OpenTenants();
        tenants.Set(
            "team-a",
            TenantPolicy("team-a", AccessOutcome.Deny, AccessPoint.StepUp)
        );
        return tenants;
    }

    // An action that asks for no assurance on an endpoint of team-a.
    private static async Task<AssertionClaims> StartTenantActionAsync(
        HttpFixture host,
        AccessPeer peer,
        Projects projects,
        CountingTenants tenants,
        GateSwitch? gate = null,
        Action<IServiceCollection>? extra = null
    )
    {
        var claims = new AssertionClaims();
        IdentityFactsSource facts = Admitted(host);
        foreach (string id in TenantIds)
        {
            facts.Tenants[id] = new(id, []);
        }
        await StartActionAsync(
            host,
            app =>
            {
                MapGateSwitch(app, gate);
                app.MapTasselliSessionContext();
                app.UseTasselliTenant();
                app.UseTasselliActionConfirmation();
                app.MapPost(
                        "/in/projects/{id:guid}/rename",
                        async (
                            Guid id,
                            HttpContext http,
                            ITenantScope tenant,
                            AuthenticationActorScope scope,
                            AuthenticationPolicyEvaluator principals
                        ) =>
                        {
                            Assert.Null(scope.Floor);
                            Assert.Null(principals.PrincipalRead);
                            await http.ConsumeTasselliActionTicketAsync();
                            projects.Effect();
                            return Results.Json(
                                new { tenant = tenant.Current }
                            );
                        }
                    )
                    .RequireTasselliActionConfirmation(
                        "project.rename",
                        action => Acknowledge(action, projects)
                    )
                    .RequireTasselliTenant();
            },
            facts: facts,
            more: services =>
            {
                services.AddSingleton<ISessionClaimsSource>(claims);
                services.AddTasselliSessionAssertions(options =>
                    options.Keys = [Key("k1", TenantSigning)]
                );
                services.AddTasselliTenantScope();
                services.AddSingleton<IAccessTenantSnapshots>(tenants);
                ZoneServices(host, peer, null, null, options =>
                    options.AllowTenantZones = true
                )(services);
                extra?.Invoke(services);
            }
        );
        return claims;
    }

    // Both tenants with a policy that has no rule.
    private static CountingTenants OpenTenants()
    {
        var tenants = new CountingTenants();
        foreach (string id in TenantIds)
        {
            tenants.Set(id, TenantPolicy(id, null));
        }
        return tenants;
    }

    private static async Task<AssertionClaims> StartTenantScopeAsync(
        HttpFixture host,
        AccessPeer? peer = null,
        CountingTenants? tenants = null,
        TenantWork? work = null,
        AccessRule? hostRule = null,
        Action<TasselliAccessOptions>? configure = null,
        GateSwitch? gate = null,
        Action<IServiceCollection>? extra = null,
        bool exceptionHandler = true
    )
    {
        return await StartStepUpTenantAsync(
            host,
            TenantSigning,
            peer ?? new AccessPeer { Address = ZoneInside },
            tenants ?? OpenTenants(),
            hostRule,
            configure,
            gate,
            services =>
            {
                extra?.Invoke(services);
                services.AddTasselliTenantScope();
                services.AddSingleton<RequestEnds>();
                services.AddScoped<TenantAtBirth>();
            },
            app =>
                MapTenantWork(app, work ?? new TenantWork(), exceptionHandler)
        );
    }

    private static void MapTenantWork(
        WebApplication app,
        TenantWork work,
        bool exceptionHandler = true
    )
    {
        if (exceptionHandler)
        {
            app.UseTasselliExceptionHandler();
        }
        // Registered before every other callback of the response, so it runs
        // after them.
        app.Use(
            (http, next) =>
            {
                if (http.RequestServices.GetService<RequestEnds>() is { } ends)
                {
                    var last = new TaskCompletionSource(
                        TaskCreationOptions.RunContinuationsAsynchronously
                    );
                    ends.Last = last;
                    http.Response.OnCompleted(() =>
                    {
                        last.SetResult();
                        return Task.CompletedTask;
                    });
                }
                return next(http);
            }
        );
        app.UseTasselliTenant();
        Delegate seen = async (
            HttpContext http,
            ITenantScope tenants,
            AuthenticationActorScope scope,
            AuthenticationPolicyEvaluator principals,
            TenantAtBirth born
        ) =>
        {
            // A scoped service of the handler, such as a database context, is
            // created inside the tenant.
            Assert.Equal(tenants.Current, born.TenantId);
            // The limit of the admission ends before the handler.
            Assert.Null(principals.PrincipalRead);
            if (work.Run is { } run)
            {
                await run(http);
            }
            return Results.Json(
                new
                {
                    tenant = tenants.Current,
                    stepUp = scope.StepUp?.Assurance.ToString(),
                }
            );
        };
        app.MapPost("/plain", seen).RequireAuthorization();
        app.MapPost("/run/assured", seen)
            .RequireTasselliAssurance(
                AuthenticationAssurance.Primary,
                FiveMinutes
            );
        app.MapPost(TenantRoute, seen)
            .RequireAuthorization()
            .RequireTasselliTenant();
        app.MapPost("/in/{tenantId}/route", seen)
            .RequireAuthorization()
            .RequireTasselliTenant();
        app.MapPost("/in/open", seen).AllowAnonymous().RequireTasselliTenant();
        // A group and its endpoint may both carry the mark.
        RouteGroupBuilder group = app.MapGroup("/in").RequireTasselliTenant();
        group
            .MapPost("/assured", seen)
            .RequireTasselliAssurance(
                AuthenticationAssurance.Primary,
                FiveMinutes,
                allowElevation: true
            )
            .RequireTasselliTenant();
        group.MapPost("/accept", seen).AcceptTasselliStepUp();
        if (
            app
                .Services.GetRequiredService<IAuthenticationSchemeProvider>()
                .GetSchemeAsync(OtherScheme.Name)
                .GetAwaiter()
                .GetResult()
            is null
        )
        {
            return;
        }
        app.MapPost("/in/key", seen)
            .RequireAuthorization(policy =>
                policy
                    .AddAuthenticationSchemes(OtherScheme.Name)
                    .RequireAuthenticatedUser()
            )
            .RequireTasselliTenant();
        app.MapPost("/run/key", http =>
                http.RunInTasselliTenantAsync("team-a", _ => Task.CompletedTask)
            )
            .RequireAuthorization(policy =>
                policy
                    .AddAuthenticationSchemes(OtherScheme.Name)
                    .RequireAuthenticatedUser()
            );
    }

    private static async Task InTenantAsync(
        Caller caller,
        string path,
        string? tenantId
    )
    {
        using HttpResponseMessage response = await caller.SendAsync(
            path,
            new { }
        );
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(tenantId, await TenantOfAsync(response));
    }

    private static async Task<string?> TenantOfAsync(
        HttpResponseMessage response
    )
    {
        using var json = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        return json.RootElement.GetProperty("tenant").GetString();
    }

    // The whole refusal as the caller sees it: the headers, and the body
    // without the trace id of the request.
    private static async Task<string> RefusedBodyAsync(
        Caller caller,
        string path
    )
    {
        using HttpResponseMessage response = await caller.SendAsync(
            path,
            new { }
        );
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        return string.Join(
                '\n',
                response.Headers.Select(header =>
                    header.Key + ": " + string.Join(',', header.Value)
                )
            )
            + "\n"
            + TraceId().Replace(await response.Content.ReadAsStringAsync(), "");
    }

    // What the handler of the mapped endpoints does before it answers.
    private sealed class TenantWork
    {
        public Func<HttpContext, Task>? Run { get; set; }
    }

    private sealed class TenantHub : Hub;

    private sealed class TenantAtBirth(ITenantScope tenants)
    {
        public string? TenantId { get; } = tenants.Current;
    }

    // A scope that resolves the tenant before it enters it, as one over a
    // catalog of tenants does.
    private sealed class RefusingScope : ITenantScope
    {
        public Exception? Refusal { get; set; }

        public string? Current => TenantFrame.Current?.TenantId;

        public Task RunAsync(
            string tenantId,
            Func<CancellationToken, Task> work,
            CancellationToken cancellationToken
        ) =>
            Refusal is { } refusal
                ? Task.FromException(refusal)
                : TenantFrame.RunAsync(tenantId, work, cancellationToken);
    }

    private sealed class ActorClaims : ISessionClaimsSource
    {
        public List<(
            AuthenticationSubject Subject,
            AuthenticationSubject? Actor
        )> Asked { get; } = [];

        public bool AllowActor { get; set; } = true;

        public Task<SessionClaims?> GetAsync(
            SessionClaimsRequest request,
            CancellationToken cancellationToken
        ) => Task.FromResult<SessionClaims?>(null);

        public Task<bool> CanSelectContextAsync(
            AuthenticationSubject subject,
            string applicationId,
            string contextId,
            AuthenticationSubject? actor,
            CancellationToken cancellationToken
        )
        {
            Asked.Add((subject, actor));
            return Task.FromResult(actor is null || AllowActor);
        }
    }

    // The sources of a host that fail on demand.
    private sealed class FailingSources(HttpFixture host)
        : ISessionClaimsSource,
            IAuthenticationFactsSource
    {
        private readonly IdentityFactsSource _facts = Admitted(host);

        public string? Failure { get; set; }

        // Holds the thread of a source that blocks before its first await.
        public ManualResetEventSlim Unblock { get; } = new();

        // The source was told that nobody waits for it any more.
        public TaskCompletionSource Cancelled { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        // The request answers while the source still blocks.
        public async Task<HttpResponseMessage> AnswerAsync(
            Task<HttpResponseMessage> request
        )
        {
            try
            {
                return await request.WaitAsync(TimeSpan.FromSeconds(30));
            }
            finally
            {
                Unblock.Set();
            }
        }

        public Task<SessionClaims?> GetAsync(
            SessionClaimsRequest request,
            CancellationToken cancellationToken
        ) => Task.FromResult<SessionClaims?>(null);

        public async Task<bool> CanSelectContextAsync(
            AuthenticationSubject subject,
            string applicationId,
            string contextId,
            AuthenticationSubject? actor,
            CancellationToken cancellationToken
        )
        {
            await FailAsync("claims", cancellationToken);
            return true;
        }

        public Task<AuthenticationPrincipalFacts?> GetPrincipalAsync(
            AuthenticationSubject subject,
            string applicationId,
            CancellationToken cancellationToken
        ) =>
            _facts.GetPrincipalAsync(subject, applicationId, cancellationToken);

        public Task<AuthenticationFacts?> GetAsync(
            AuthenticationSubject subject,
            string applicationId,
            CancellationToken cancellationToken
        ) => _facts.GetAsync(subject, applicationId, cancellationToken);

        public async Task<AuthenticationTenantFacts?> GetTenantAsync(
            AuthenticationSubject subject,
            string applicationId,
            string tenantId,
            CancellationToken cancellationToken
        )
        {
            await FailAsync("facts", cancellationToken);
            return new(tenantId, []);
        }

        private async Task FailAsync(
            string source,
            CancellationToken cancellationToken
        )
        {
            if (Failure == source + " throw")
            {
                throw new InvalidOperationException("The source is down.");
            }
            if (Failure == source + " refuse as authentication")
            {
                throw new StrongAuthenticationException(
                    "Authentication.StepUpRequired"
                );
            }
            if (Failure == source + " block")
            {
                Unblock.Wait(CancellationToken.None);
            }
            if (Failure == source + " cancel")
            {
                throw new OperationCanceledException();
            }
            if (Failure == source + " hang")
            {
                try
                {
                    // Throws here when the wait ended before the source began.
                    cancellationToken.Register(() =>
                        throw new InvalidOperationException(
                            "The callback failed."
                        )
                    );
                    await Task.Delay(Timeout.Infinite, cancellationToken);
                }
                catch (Exception)
                    when (cancellationToken.IsCancellationRequested)
                {
                    Cancelled.TrySetResult();
                    throw;
                }
            }
        }
    }

    // The facts of a host that reads them at every check and fails after the
    // first read of a request, which belongs to its authentication.
    private sealed class LaterFacts(
        IAuthenticationFactsSource inner,
        AuthenticationSubject watched
    ) : IAuthenticationFactsSource
    {
        private readonly TaskCompletionSource _release = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        private string? _failure;
        private int _reads;

        public ManualResetEventSlim Unblock { get; } = new();

        public static LaterFacts AddTo(
            IServiceCollection services,
            HttpFixture host,
            AuthenticationSubject watched
        )
        {
            var facts = new LaterFacts(
                (IAuthenticationFactsSource)
                    services
                        .Last(item =>
                            item.ServiceType
                            == typeof(IAuthenticationFactsSource)
                        )
                        .ImplementationInstance!,
                watched
            );
            services.AddSingleton<IAuthenticationFactsSource>(facts);
            services.AddSingleton<TimeProvider>(
                new QuickLimit(host.State.Base.Clock, () =>
                    facts._failure is not null
                )
            );
            services.Configure<TasselliIdentityOptions>(options =>
                options.AdmissionReads = AdmissionReads.Always
            );
            return facts;
        }

        // The request answers while the source still hangs.
        public async Task UnavailableAsync(
            Caller caller,
            string path,
            string failure,
            string? proof = null
        )
        {
            _failure = failure;
            _reads = 0;
            try
            {
                using HttpResponseMessage response = await caller
                    .SendAsync(
                        path,
                        new { },
                        proof is null ? [] : [(StepUpHeader, proof)]
                    )
                    .WaitAsync(TimeSpan.FromSeconds(30));
                Assert.Equal("5", response.Headers.RetryAfter?.ToString());
                Assert.Equal(
                    TenantUnavailable,
                    await EnvelopeAsync(
                        response,
                        HttpStatusCode.ServiceUnavailable
                    )
                );
            }
            finally
            {
                _failure = null;
                _release.TrySetResult();
                Unblock.Set();
            }
        }

        public async Task<AuthenticationPrincipalFacts?> GetPrincipalAsync(
            AuthenticationSubject subject,
            string applicationId,
            CancellationToken cancellationToken
        )
        {
            if (
                subject == watched
                && Interlocked.Increment(ref _reads) > 1
                && _failure is { } failure
            )
            {
                if (failure == "throw")
                {
                    throw new InvalidOperationException("The source is down.");
                }
                if (failure == "database")
                {
                    throw new FaultingDatabaseException();
                }
                if (failure == "block")
                {
                    Unblock.Wait(CancellationToken.None);
                }
                await _release.Task;
            }
            return await inner.GetPrincipalAsync(
                subject,
                applicationId,
                cancellationToken
            );
        }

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
            inner.GetTenantAsync(
                subject,
                applicationId,
                tenantId,
                cancellationToken
            );
    }

    private sealed class CountingEndpoints : EndpointDataSource
    {
        public int Reads { get; private set; }

        public override IReadOnlyList<Endpoint> Endpoints
        {
            get
            {
                Reads++;
                return [];
            }
        }

        public override Microsoft.Extensions.Primitives.IChangeToken GetChangeToken() =>
            new Microsoft.Extensions.Primitives.CancellationChangeToken(
                CancellationToken.None
            );
    }

    // The clock of the fixture with the limit of a host source run out in a
    // moment, or only while during says so: on a busy machine a healthy source
    // can need more than that moment.
    private sealed class QuickLimit(
        TimeProvider clock,
        Func<bool>? during = null
    ) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => clock.GetUtcNow();

        public override long GetTimestamp() => clock.GetTimestamp();

        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        ) =>
            clock.CreateTimer(
                callback,
                state,
                dueTime == TimeSpan.FromSeconds(5) && during?.Invoke() != false
                    ? TimeSpan.FromMilliseconds(50)
                    : dueTime,
                period
            );
    }
}
