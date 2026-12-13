using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Kernel.AspNetCore;

namespace Tasselli.Integrations.Tests;

// RFC 0002, Composition with existing policy: the StepUp point where an
// endpoint requirement is checked (the assurance wrapper), where a proof is
// minted, and the tenant of a point; the TenantEntry point at
// /session-context and inside RequireTasselliTenantMfaAsync.
public sealed partial class SessionHttpTests
{
    private static readonly TimeSpan FiveMinutes = TimeSpan.FromMinutes(5);

    private static readonly string[] UnmetAges =
    [
        "Authentication.StepUpRequired",
        "Authentication.ReauthenticationRequired",
    ];

    // ---- The assurance wrapper -------------------------------------------

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task AnAllowAtTheWrapperChangesNothingAndWritesNothing(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await StartStepUpAsync(
            host,
            peer,
            ZoneRule(AccessOutcome.Deny, AccessPoint.StepUp)
        );
        Caller caller = await Caller.LoginAsync(host, profile);

        Assert.Null(
            await StepUpSeenAsync(
                await caller.SendAsync("/su/primary", new { })
            )
        );

        Assert.Empty(await ZoneRowsAsync(host));
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ADenyAtTheWrapperIs403AndLeavesTheProofUnspent(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await StartStepUpAsync(
            host,
            peer,
            ZoneRule(AccessOutcome.Deny, AccessPoint.StepUp)
        );
        Caller caller = await OldAccessSessionAsync(host, profile);
        string proof = await StepUpAsync(caller);
        peer.Address = ZoneOutside;

        Assert.Equal(
            "Authentication.AccessDenied",
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/su/primary",
                    new { },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.Forbidden
            )
        );

        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal("step_up", row.Point);
        Assert.Equal("deny", row.Outcome);
        // The same proof is redeemed once the request comes from inside.
        peer.Address = ZoneInside;
        Assert.Equal(
            "Primary",
            await StepUpSeenAsync(
                await caller.SendAsync(
                    "/su/primary",
                    new { },
                    (StepUpHeader, proof)
                )
            )
        );
    }

    [Theory]
    [InlineData(AccessOutcome.Deny, HttpStatusCode.Forbidden)]
    [InlineData(AccessOutcome.RequireMultiFactor, HttpStatusCode.Unauthorized)]
    [InlineData(AccessOutcome.RequireFreshStepUp, HttpStatusCode.Unauthorized)]
    public async Task EveryStepUpDecisionAtTheWrapperIsAudited(
        AccessOutcome outcome,
        HttpStatusCode status
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await StartStepUpAsync(
            host,
            peer,
            ZoneRule(outcome, AccessPoint.StepUp)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        peer.Address = ZoneOutside;

        for (int attempt = 0; attempt < 3; attempt++)
        {
            await EnvelopeAsync(
                await caller.SendAsync("/su/primary", new { }),
                status
            );
        }

        // As at /elevate: a row for each decision, not one per hour.
        AccessEvaluation[] rows = await ZoneRowsAsync(host);
        Assert.Equal(3, rows.Length);
        Assert.All(rows, row => Assert.Equal("step_up", row.Point));
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task AFactorAtTheWrapperRaisesTheLevelAndSpendsAWeakProof(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await StartStepUpAsync(
            host,
            peer,
            ZoneRule(AccessOutcome.RequireMultiFactor, AccessPoint.StepUp)
        );
        Caller caller = await OldAccessSessionAsync(host, profile);
        string proof = await StepUpAsync(caller);

        // Outside, a Primary session and a Primary proof both fall short of
        // the level the rule asks: the proof is spent and the request gets
        // the answer it gets without one.
        peer.Address = ZoneOutside;
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/su/primary",
                    new { },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await EnvelopeAsync(
                await caller.SendAsync("/su/primary", new { }),
                HttpStatusCode.Unauthorized
            )
        );

        // Inside the rule does not match: the spent proof is refused and a
        // new one is accepted.
        peer.Address = ZoneInside;
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/su/primary",
                    new { },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.BadRequest
            )
        );
        proof = await StepUpAsync(caller);
        Assert.Equal(
            "Primary",
            await StepUpSeenAsync(
                await caller.SendAsync(
                    "/su/primary",
                    new { },
                    (StepUpHeader, proof)
                )
            )
        );
        // The proof request and the request without one.
        Assert.Equal(2, (await ZoneRowsAsync(host)).Length);
        Assert.All(await ZoneRowsAsync(host), row =>
            Assert.Equal("require_multi_factor", row.Outcome)
        );
    }

    [Fact]
    public async Task AFactorAtTheWrapperAcceptsAMultiFactorSessionAndProof()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await StartStepUpAsync(
            host,
            peer,
            ZoneRule(AccessOutcome.RequireMultiFactor, AccessPoint.StepUp)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        TotpEnrollment totp = await host.State.Base.EnrollTotpAsync();
        host.State.Base.Clock.Advance();
        peer.Address = ZoneOutside;

        Assert.Equal(
            "MultiFactor",
            await StepUpSeenAsync(
                await caller.SendAsync(
                    "/su/primary",
                    new { },
                    (StepUpHeader, await TotpProofAsync(caller, totp))
                )
            )
        );
    }

    [Fact]
    public async Task AFreshAgeAtTheWrapperBoundsTheProofFromTheRule()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await StartStepUpAsync(
            host,
            peer,
            ZoneRule(AccessOutcome.RequireFreshStepUp, AccessPoint.StepUp) with
            {
                StepUpMaximumAge = TimeSpan.FromSeconds(30),
            }
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        TotpEnrollment totp = await host.State.Base.EnrollTotpAsync();
        host.State.Base.Clock.Advance();
        string older = await TotpProofAsync(caller, totp);
        host.State.Base.Clock.Advance(TimeSpan.FromSeconds(45));
        KeepBlocksFresh(host);
        string fresh = await TotpProofAsync(caller, totp);
        peer.Address = ZoneOutside;

        // The endpoint allows five minutes and the rule thirty seconds: the older proof
        // is refused outside and still good inside.
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/su/primary",
                    new { },
                    (StepUpHeader, older)
                ),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Equal(
            "MultiFactor",
            await StepUpSeenAsync(
                await caller.SendAsync(
                    "/su/primary",
                    new { },
                    (StepUpHeader, fresh)
                )
            )
        );
        peer.Address = ZoneInside;
        Assert.Equal(
            "MultiFactor",
            await StepUpSeenAsync(
                await caller.SendAsync(
                    "/su/primary",
                    new { },
                    (StepUpHeader, older)
                )
            )
        );
        // The two requests from outside; the one from inside matched nothing.
        Assert.Equal(2, (await ZoneRowsAsync(host)).Length);
        Assert.All(await ZoneRowsAsync(host), row =>
            Assert.Equal("require_fresh_step_up", row.Outcome)
        );
    }

    [Theory]
    [InlineData(AccessOutcome.RequireMultiFactor)]
    [InlineData(AccessOutcome.RequireFreshStepUp)]
    public async Task AnElevationWindowIsMeasuredAgainstTheRuleAge(
        AccessOutcome outcome
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await StartStepUpAsync(
            host,
            peer,
            ZoneRule(outcome, AccessPoint.StepUp)
        );
        EnableElevation(host);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        TotpEnrollment totp = await host.State.Base.EnrollTotpAsync();
        host.State.Base.Clock.Advance();
        using (
            HttpResponseMessage elevated = await caller.SendAsync(
                "/auth/session/" + caller.Path + "/elevate",
                new { proof = await TotpProofAsync(caller, totp) }
            )
        )
        {
            elevated.EnsureSuccessStatusCode();
        }
        peer.Address = ZoneOutside;

        // A window as old as the proof is current for the endpoint.
        Assert.Null(
            await StepUpSeenAsync(
                await caller.SendAsync("/su/mfa-elevated", new { })
            )
        );
        host.State.Base.Clock.Advance(TimeSpan.FromSeconds(90));
        KeepBlocksFresh(host);

        // Ninety seconds on, inside the window's lifetime, the endpoint's
        // five minutes and the host policy's two: a rule with an age of one
        // minute refuses it from outside, a rule with none does not change
        // the window.
        if (outcome == AccessOutcome.RequireFreshStepUp)
        {
            Assert.Contains(
                await EnvelopeAsync(
                    await caller.SendAsync("/su/mfa-elevated", new { }),
                    HttpStatusCode.Unauthorized
                ),
                UnmetAges
            );
        }
        else
        {
            Assert.Null(
                await StepUpSeenAsync(
                    await caller.SendAsync("/su/mfa-elevated", new { })
                )
            );
        }
        peer.Address = ZoneInside;
        Assert.Null(
            await StepUpSeenAsync(
                await caller.SendAsync("/su/mfa-elevated", new { })
            )
        );
    }

    [Fact]
    public async Task APrimaryElevationWindowDoesNotMeetAFactorRule()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await StartStepUpAsync(
            host,
            peer,
            ZoneRule(AccessOutcome.RequireMultiFactor, AccessPoint.StepUp)
        );
        EnableElevation(host);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        using (
            HttpResponseMessage elevated = await caller.SendAsync(
                "/auth/session/" + caller.Path + "/elevate",
                new { proof = await StepUpAsync(caller) }
            )
        )
        {
            elevated.EnsureSuccessStatusCode();
        }

        Assert.Null(
            await StepUpSeenAsync(
                await caller.SendAsync("/su/primary-elevated", new { })
            )
        );
        peer.Address = ZoneOutside;
        Assert.Equal(
            "Authentication.StepUpRequired",
            await EnvelopeAsync(
                await caller.SendAsync("/su/primary-elevated", new { }),
                HttpStatusCode.Unauthorized
            )
        );
    }

    [Fact]
    public async Task AnUnreadablePolicyAtTheWrapperIs503AndLeavesTheProofUnspent()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        bool failing = false;
        var resolver = new AccessPolicyTestSupport.FakeResolver(address =>
            failing && address.ToString() == ZoneOtherInside
                ? throw new InvalidOperationException("Resolver down.")
                : ValueTask.FromResult<string?>("IT")
        );
        await using var host = new HttpFixture();
        await StartStepUpAsync(
            host,
            peer,
            null,
            options => options.Countries = new([], ["IT"]),
            services => services.AddSingleton<ICountryResolver>(resolver)
        );
        Caller caller = await OldAccessSessionAsync(
            host,
            SessionProfile.Native
        );
        string proof = await StepUpAsync(caller);
        peer.Address = ZoneOtherInside;
        failing = true;

        Assert.Equal(
            ZoneUnavailable,
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/su/primary",
                    new { },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.ServiceUnavailable
            )
        );

        failing = false;
        Assert.Equal(
            "Primary",
            await StepUpSeenAsync(
                await caller.SendAsync(
                    "/su/primary",
                    new { },
                    (StepUpHeader, proof)
                )
            )
        );
        Assert.Empty(await ZoneRowsAsync(host));
    }

    [Fact]
    public async Task AWrapperWithoutTheGateAnswers503()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var gate = new GateSwitch();
        await StartStepUpAsync(host, peer, null, gate: gate);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        gate.Strip = true;

        Assert.Equal(
            ZoneUnavailable,
            await EnvelopeAsync(
                await caller.SendAsync("/su/primary", new { }),
                HttpStatusCode.ServiceUnavailable
            )
        );
        // A gate that cannot be trusted answers alike.
        gate.Strip = false;
        peer.OriginalFor = true;
        Assert.Equal(
            ZoneUnavailable,
            await EnvelopeAsync(
                await caller.SendAsync("/su/primary", new { }),
                HttpStatusCode.ServiceUnavailable
            )
        );
    }

    [Fact]
    public async Task AnAcceptOnlyEndpointHoldsItsProofToTheFloorOfTheRule()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await StartStepUpAsync(
            host,
            peer,
            ZoneRule(AccessOutcome.RequireMultiFactor, AccessPoint.StepUp)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await host.State.Base.EnrollTotpAsync();
        string proof = await StepUpAsync(caller);
        peer.Address = ZoneOutside;

        // The endpoint declares no requirement, but the rule raises the
        // floor of the request: a Primary proof falls short of it, is spent,
        // and the endpoint runs as it does without a proof.
        Assert.Null(
            await StepUpSeenAsync(
                await caller.SendAsync(
                    "/su/accept",
                    new { },
                    (StepUpHeader, proof)
                )
            )
        );
        peer.Address = ZoneInside;
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/su/accept",
                    new { },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.BadRequest
            )
        );
        proof = await StepUpAsync(caller);
        Assert.Equal(
            "Primary",
            await StepUpSeenAsync(
                await caller.SendAsync(
                    "/su/accept",
                    new { },
                    (StepUpHeader, proof)
                )
            )
        );
    }

    [Fact]
    public async Task AnAcceptOnlyEndpointEvaluatesBeforeItRedeemsAProof()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var gate = new GateSwitch();
        await using var host = new HttpFixture();
        await StartStepUpAsync(
            host,
            peer,
            ZoneRule(AccessOutcome.Deny, AccessPoint.StepUp),
            gate: gate
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string proof = await StepUpAsync(caller);

        // Without a proof the endpoint is still a StepUp point: a Deny
        // refuses it before the handler.
        peer.Address = ZoneOutside;
        Assert.Equal(
            "Authentication.AccessDenied",
            await EnvelopeAsync(
                await caller.SendAsync("/su/accept", new { }),
                HttpStatusCode.Forbidden
            )
        );

        // With one, a Deny refuses it unspent, and so does a missing gate.
        Assert.Equal(
            "Authentication.AccessDenied",
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/su/accept",
                    new { },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.Forbidden
            )
        );
        gate.Strip = true;
        Assert.Equal(
            ZoneUnavailable,
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/su/accept",
                    new { },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.ServiceUnavailable
            )
        );
        gate.Strip = false;
        peer.Address = ZoneInside;
        Assert.Equal(
            "Primary",
            await StepUpSeenAsync(
                await caller.SendAsync(
                    "/su/accept",
                    new { },
                    (StepUpHeader, proof)
                )
            )
        );
        AccessEvaluation[] rows = await ZoneRowsAsync(host);
        Assert.Equal(2, rows.Length);
        Assert.All(rows, row => Assert.Equal("deny", row.Outcome));
    }

    [Fact]
    public async Task AHostWithoutAccessNeverCallsTheTenantDelegate()
    {
        int calls = 0;
        await using var counted = new HttpFixture();
        await counted.StartAsync(
            services: services => services.AddTasselliAssurance(),
            map: app =>
                app.MapPost("/su/by", StepUpSeen)
                    .RequireTasselliAssurance(
                        AuthenticationAssurance.Primary,
                        FiveMinutes,
                        true,
                        _ =>
                        {
                            calls++;
                            return "team-a";
                        }
                    )
        );
        Caller caller = await Caller.LoginAsync(counted, SessionProfile.Native);

        Assert.Null(
            await StepUpSeenAsync(await caller.SendAsync("/su/by", new { }))
        );
        Assert.Equal(0, calls);
    }

    [Fact]
    public async Task TwoTenantDelegatesOnOneEndpointFailAtEndpointBuild()
    {
        await using var host = new HttpFixture();
        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await host.StartAsync(
                services: services => services.AddTasselliAssurance(),
                map: app =>
                {
                    RouteGroupBuilder group = app.MapGroup("/g")
                        .RequireTasselliAssurance(
                            AuthenticationAssurance.Primary,
                            FiveMinutes,
                            false,
                            _ => "a"
                        );
                    group
                        .MapPost("/x", StepUpSeen)
                        .RequireTasselliAssurance(
                            AuthenticationAssurance.Primary,
                            FiveMinutes,
                            false,
                            _ => "b"
                        );
                }
            );
            _ = host
                .App.Services.GetRequiredService<EndpointDataSource>()
                .Endpoints;
        });

        // One delegate, from the group alone, is accepted.
        await using var accepted = new HttpFixture();
        await accepted.StartAsync(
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
        );
        Assert.NotEmpty(
            accepted
                .App.Services.GetRequiredService<EndpointDataSource>()
                .Endpoints
        );
    }

    // ---- The tenant of a point -------------------------------------------

    [Fact]
    public async Task AnExplicitTenantAppliesItsStepUpRulesWhateverContextIsSelected()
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
        tenants.Set("team-b", TenantPolicy("team-b", null));
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(host, signing, peer, tenants);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-b");
        peer.Address = ZoneOutside;

        // team-a's rule asks a factor of a request that names team-a.
        Assert.Equal(
            "Authentication.StepUpRequired",
            await EnvelopeAsync(
                await caller.SendAsync("/su/by/team-a", new { }),
                HttpStatusCode.Unauthorized
            )
        );
        // The selected context, team-b, has no rule; a request that names it
        // or a null answer (the context) passes.
        Assert.Null(
            await StepUpSeenAsync(
                await caller.SendAsync("/su/by/team-b", new { })
            )
        );
        Assert.Null(
            await StepUpSeenAsync(
                await caller.SendAsync("/su/context", new { })
            )
        );
        // An endpoint that names no tenant uses the selected context, which
        // is where the user can pick a lenient one.
        Assert.Null(
            await StepUpSeenAsync(
                await caller.SendAsync("/su/primary", new { })
            )
        );
        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal("team-a", row.TenantId);
        Assert.Equal("step_up", row.Point);
    }

    [Fact]
    public async Task ASelectedContextStandsInOnlyWithoutADelegateAnswer()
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
        AssertionClaims claims = await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            tenants
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        peer.Address = ZoneOutside;

        // No context selected: nothing to stand in.
        Assert.Null(
            await StepUpSeenAsync(
                await caller.SendAsync("/su/context", new { })
            )
        );
        peer.Address = ZoneInside;
        await SelectAsync(caller, "team-a");
        peer.Address = ZoneOutside;
        Assert.Equal(
            "Authentication.StepUpRequired",
            await EnvelopeAsync(
                await caller.SendAsync("/su/context", new { }),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Equal(
            "Authentication.StepUpRequired",
            await EnvelopeAsync(
                await caller.SendAsync("/su/primary", new { }),
                HttpStatusCode.Unauthorized
            )
        );
        // A context the claims source no longer admits is not a tenant.
        claims.Allowed.Remove("team-a");
        int reads = tenants.Reads;
        Assert.Null(
            await StepUpSeenAsync(
                await caller.SendAsync("/su/context", new { })
            )
        );
        Assert.Equal(reads, tenants.Reads);
    }

    [Fact]
    public async Task MembershipIsCheckedBeforeAnyTenantStoreRead()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var tenants = new CountingTenants();
        // team-x is unknown to the product and its policy cannot be read;
        // team-a is the subject's and its policy cannot be read either.
        tenants.Set("team-x", null);
        tenants.Set("team-a", null);
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(host, signing, peer, tenants);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        Assert.Equal(
            "Authentication.AccessDenied",
            await EnvelopeAsync(
                await caller.SendAsync("/su/by/team-x", new { }),
                HttpStatusCode.Forbidden
            )
        );
        Assert.Equal(0, tenants.Reads);
        // A member learns of the outage; a non-member never does.
        Assert.Equal(
            ZoneUnavailable,
            await EnvelopeAsync(
                await caller.SendAsync("/su/by/team-a", new { }),
                HttpStatusCode.ServiceUnavailable
            )
        );
        Assert.Equal(1, tenants.Reads);
        // A tenant id the product refuses as malformed answers alike.
        Assert.Equal(
            "Authentication.AccessDenied",
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/su/by/" + new string('x', 200),
                    new { }
                ),
                HttpStatusCode.Forbidden
            )
        );
        Assert.Equal(1, tenants.Reads);
    }

    [Fact]
    public async Task AStaffRoleRuleAtTheWrapperSeesTheStaffInAnImpersonationSession()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        AccessRule rule = ZoneRule(AccessOutcome.Deny, AccessPoint.StepUp) with
        {
            SubjectRoles = ["staff"],
        };
        await using var host = new HttpFixture();
        await StartImpersonationAsync(
            host,
            new Authorizer(),
            more: services =>
            {
                services.AddTasselliAssurance();
                ZoneServices(host, peer, rule)(services);
            },
            map: app =>
                app.MapPost("/su/imp", StepUpSeen)
                    .RequireTasselliAssurance(
                        AuthenticationAssurance.MultiFactor,
                        FiveMinutes
                    )
                    .AllowImpersonation()
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );
        Assert.Null(
            await StepUpSeenAsync(await caller.SendAsync("/su/imp", new { }))
        );
        peer.Address = ZoneOutside;

        // The target is a customer; the rule names the staff role.
        Assert.Equal(
            "Authentication.AccessDenied",
            await EnvelopeAsync(
                await caller.SendAsync("/su/imp", new { }),
                HttpStatusCode.Forbidden
            )
        );
        Assert.Single(await ZoneRowsAsync(host));
    }

    // ---- Routes that mint a proof ----------------------------------------

    [Fact]
    public async Task ADenyAtAMintingRouteSpendsNoAttemptAndMintsNothing()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            new CountingTenants(),
            ZoneRule(AccessOutcome.Deny, AccessPoint.StepUp)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        TotpEnrollment totp = await host.State.Base.EnrollTotpAsync();
        host.State.Base.Clock.Advance();
        JsonElement challenge = await ValueAsync(
            await caller.SendAsync(Identity + "/step-up/totp", new { })
        );
        object complete = new
        {
            challengeId = challenge.GetProperty("challengeId").GetString(),
            code = host.State.Base.Code(totp.SharedSecret),
        };
        peer.Address = ZoneOutside;

        Assert.Equal(
            "Authentication.AccessDenied",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/step-up/totp/complete",
                    complete
                ),
                HttpStatusCode.Forbidden
            )
        );
        Assert.Equal(
            "Authentication.AccessDenied",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/reauthentication/password",
                    new { password = StoredPassword }
                ),
                HttpStatusCode.Forbidden
            )
        );

        // The challenge was not attempted: the same code completes inside.
        peer.Address = ZoneInside;
        using HttpResponseMessage accepted = await caller.SendAsync(
            Identity + "/step-up/totp/complete",
            complete
        );
        accepted.EnsureSuccessStatusCode();
        Assert.Equal(2, (await ZoneRowsAsync(host)).Length);
    }

    [Fact]
    public async Task AFactorAtAMintingRouteNeedsAFactorToGive()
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
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        peer.Address = ZoneOutside;

        // No factor: the password cannot reach MultiFactor, so it is a
        // setup, as at login.
        Assert.Equal(
            "Authentication.MfaSetupRequired",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/reauthentication/password",
                    new { password = StoredPassword }
                ),
                HttpStatusCode.Forbidden
            )
        );

        // With a factor the TOTP step-up is minted, and the level is held
        // where an endpoint requires it.
        TotpEnrollment totp = await host.State.Base.EnrollTotpAsync();
        host.State.Base.Clock.Advance();
        Assert.NotEmpty(await TotpStepUpAsync(caller, host, totp.SharedSecret));
    }

    [Fact]
    public async Task AMintingRouteWithoutTheGateAnswers503()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        var gate = new GateSwitch();
        await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            new CountingTenants(),
            null,
            null,
            gate
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        gate.Strip = true;

        Assert.Equal(
            ZoneUnavailable,
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/reauthentication/password",
                    new { password = StoredPassword }
                ),
                HttpStatusCode.ServiceUnavailable
            )
        );
    }

    // ---- /session-context ------------------------------------------------

    [Fact]
    public async Task ATenantFactorAtEntryRefusesAPrimarySessionAndNotAMultiFactorOne()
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
        peer.Address = ZoneOutside;

        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await EntryStatusAsync(primary, "team-a")
        );
        Assert.Equal(
            "tenant_entry",
            Assert.Single(await ZoneRowsAsync(host)).Point
        );
        // Inside the zone the rule does not match.
        peer.Address = ZoneInside;
        Assert.Equal(
            HttpStatusCode.OK,
            await EntryStatusAsync(primary, "team-a")
        );

        peer.Address = ZoneOutside;
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller factor = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        Assert.Equal(
            HttpStatusCode.OK,
            await EntryStatusAsync(factor, "team-a")
        );
    }

    [Fact]
    public async Task ARefusedEntryStoresNoContext()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var tenants = new CountingTenants();
        tenants.Set(
            "team-a",
            TenantPolicy("team-a", AccessOutcome.Deny, AccessPoint.TenantEntry)
        );
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(host, signing, peer, tenants);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        peer.Address = ZoneOutside;

        using HttpResponseMessage refused = await caller.SendAsync(
            Identity + "/session-context",
            new { contextId = "team-a" }
        );
        Assert.Equal(
            "Authentication.AccessDenied",
            await EnvelopeAsync(refused, HttpStatusCode.Forbidden)
        );

        Assert.False(
            (
                await ValueAsync(await caller.SendAsync(Identity + "/session"))
            ).TryGetProperty("ctx", out _)
        );
        // Clearing is not an entry: nothing is evaluated for it.
        using HttpResponseMessage cleared = await caller.SendAsync(
            Identity + "/session-context",
            new { contextId = (string?)null }
        );
        cleared.EnsureSuccessStatusCode();
        Assert.Single(await ZoneRowsAsync(host));
    }

    [Fact]
    public async Task AHostRuleAtEntryAppliesToEveryTenant()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var tenants = new CountingTenants();
        tenants.Set("team-a", TenantPolicy("team-a", null));
        tenants.Set("team-b", TenantPolicy("team-b", null));
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            tenants,
            ZoneRule(AccessOutcome.Deny, AccessPoint.TenantEntry)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        peer.Address = ZoneOutside;

        Assert.Equal(
            HttpStatusCode.Forbidden,
            await EntryStatusAsync(caller, "team-a")
        );
        Assert.Equal(
            HttpStatusCode.Forbidden,
            await EntryStatusAsync(caller, "team-b")
        );
    }

    [Fact]
    public async Task AnUnreadableTenantAtEntryIs503AndAForeignContextIsNeverRead()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var tenants = new CountingTenants();
        tenants.Set("team-a", null);
        tenants.Set("team-c", null);
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(host, signing, peer, tenants);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        Assert.Equal(
            HttpStatusCode.ServiceUnavailable,
            await EntryStatusAsync(caller, "team-a")
        );
        Assert.Equal(1, tenants.Reads);
        // The claims source refuses team-c before any policy is read.
        Assert.Equal(
            HttpStatusCode.Forbidden,
            await EntryStatusAsync(caller, "team-c")
        );
        Assert.Equal(1, tenants.Reads);
    }

    [Fact]
    public async Task AMetTenantEntryIsWrittenOncePerHourAndARefusalEveryTime()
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
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        peer.Address = ZoneOutside;

        // A factor the MultiFactor login meets: one row in the hour.
        for (int attempt = 0; attempt < 3; attempt++)
        {
            Assert.Equal(
                HttpStatusCode.OK,
                await EntryStatusAsync(caller, "team-a")
            );
        }
        Assert.Equal(
            "require_multi_factor",
            Assert.Single(await ZoneRowsAsync(host)).Outcome
        );

        // A Deny in the same hour is written every time: the met row never
        // hides it.
        tenants.Set(
            "team-a",
            TenantPolicy("team-a", AccessOutcome.Deny, AccessPoint.TenantEntry)
        );
        for (int attempt = 0; attempt < 3; attempt++)
        {
            Assert.Equal(
                HttpStatusCode.Forbidden,
                await EntryStatusAsync(caller, "team-a")
            );
        }
        AccessEvaluation[] rows = await ZoneRowsAsync(host);
        Assert.Equal(4, rows.Length);
        Assert.All(rows[1..], row => Assert.Equal("deny", row.Outcome));
    }

    [Fact]
    public async Task ASessionContextWithoutTheGateAnswers503()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        var gate = new GateSwitch();
        await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            new CountingTenants(),
            null,
            null,
            gate
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        gate.Strip = true;

        Assert.Equal(
            HttpStatusCode.ServiceUnavailable,
            await EntryStatusAsync(caller, "team-a")
        );
        // Clearing the context is an evaluation point too: without the gate
        // it answers 503 before it reads anything.
        using HttpResponseMessage cleared = await caller.SendAsync(
            Identity + "/session-context",
            new { contextId = (string?)null }
        );
        Assert.Equal(HttpStatusCode.ServiceUnavailable, cleared.StatusCode);
    }

    // ---- RequireTasselliTenantMfaAsync -----------------------------------

    [Fact]
    public async Task TenantMfaAppliesTheEntryRulesOfTheTenant()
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
        tenants.Set(
            "team-b",
            TenantPolicy("team-b", AccessOutcome.Deny, AccessPoint.TenantEntry)
        );
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(host, signing, peer, tenants);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        peer.Address = ZoneOutside;

        Assert.Equal(
            (HttpStatusCode.Unauthorized, "Authentication.MfaLoginRequired"),
            await TenantMfaAsync(caller, "team-a")
        );
        Assert.Equal(
            (HttpStatusCode.Forbidden, "Authentication.AccessDenied"),
            await TenantMfaAsync(caller, "team-b")
        );
        peer.Address = ZoneInside;
        Assert.Equal(
            (HttpStatusCode.OK, "ok"),
            await TenantMfaAsync(caller, "team-a")
        );
    }

    [Fact]
    public async Task TenantMfaAsksTheMembershipBeforeTheStoreAndTheGate()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var tenants = new CountingTenants();
        tenants.Set("team-x", null);
        tenants.Set("team-a", null);
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(host, signing, peer, tenants);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        Assert.Equal(
            (HttpStatusCode.Forbidden, "Authentication.AccessDenied"),
            await TenantMfaAsync(caller, "team-x")
        );
        Assert.Equal(0, tenants.Reads);
        Assert.Equal(
            (HttpStatusCode.ServiceUnavailable, ZoneUnavailable),
            await TenantMfaAsync(caller, "team-a")
        );
        Assert.Equal(1, tenants.Reads);
    }

    [Fact]
    public async Task TenantMfaWithoutTheGateAnswers503()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        var gate = new GateSwitch();
        await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            new CountingTenants(),
            null,
            null,
            gate
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        gate.Strip = true;

        Assert.Equal(
            (HttpStatusCode.ServiceUnavailable, ZoneUnavailable),
            await TenantMfaAsync(caller, "team-a")
        );
    }

    [Theory]
    [InlineData("/tmfa/")]
    [InlineData("/tmfa-accept/")]
    public async Task TenantMfaRedeemsAHeaderProofOnlyWhenAStepUpRuleMatched(
        string path
    )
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

        // Inside no rule matches: a proof in the header is not spent on an
        // endpoint without the conventions, and the session is enough.
        (HttpStatusCode status, string code, string? seen) = await ProbeAsync(
            caller,
            path + "team-a",
            (StepUpHeader, proof)
        );
        Assert.Equal((HttpStatusCode.OK, "ok"), (status, code));
        Assert.Equal(path == "/tmfa/" ? null : "MultiFactor", seen);

        if (path == "/tmfa-accept/")
        {
            // The wrapper of an accept-only endpoint redeemed it already.
            return;
        }
        peer.Address = ZoneOutside;
        // Outside the rule asks MultiFactor of the request: the Primary
        // session alone is not enough and the client can retry with a proof.
        Assert.Equal(
            (HttpStatusCode.Unauthorized, "Authentication.StepUpRequired"),
            await TenantMfaAsync(caller, "team-a")
        );
        (status, code, seen) = await ProbeAsync(
            caller,
            path + "team-a",
            (StepUpHeader, proof)
        );
        Assert.Equal((HttpStatusCode.OK, "ok"), (status, code));
        Assert.Equal("MultiFactor", seen);
        // And the proof was spent there.
        (status, code, _) = await ProbeAsync(
            caller,
            path + "team-a",
            (StepUpHeader, proof)
        );
        Assert.Equal(
            (HttpStatusCode.BadRequest, "Authentication.InvalidProof"),
            (status, code)
        );
    }

    [Fact]
    public async Task AWeakProofIsRedeemedOnceAndTheRequestRunsAsWithoutOne()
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
        // A fresh PhishingResistant session: a TOTP proof is below it.
        Caller caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        JsonElement enrollment = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" }
            )
        );
        string secret = enrollment.GetProperty("sharedSecret").GetString()!;
        await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment/complete",
                new
                {
                    challengeId = enrollment
                        .GetProperty("challengeId")
                        .GetString(),
                    code = host.State.Base.Code(secret),
                }
            )
        );

        // A plain accept-only endpoint spends it and runs without it.
        host.State.Base.Clock.Advance();
        Assert.Null(
            await StepUpSeenAsync(
                await caller.SendAsync(
                    "/su/accept",
                    new { },
                    (StepUpHeader, await TotpStepUpAsync(caller, host, secret))
                )
            )
        );

        // Outside, the tenant rule behind the wrapper never redeems the
        // spent header again: the session alone meets it.
        peer.Address = ZoneOutside;
        host.State.Base.Clock.Advance();
        Assert.Equal(
            (HttpStatusCode.OK, "ok", (string?)null),
            await ProbeAsync(
                caller,
                "/tmfa-accept/team-a",
                (StepUpHeader, await TotpStepUpAsync(caller, host, secret))
            )
        );
    }

    [Fact]
    public async Task TenantMfaHoldsTheProofToTheAgeOfTheRule()
    {
        AccessPeer peer = new() { Address = ZoneOutside };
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
        await StartStepUpTenantAsync(host, signing, peer, tenants);
        peer.Address = ZoneInside;
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        TotpEnrollment totp = await host.State.Base.EnrollTotpAsync();
        host.State.Base.Clock.Advance();
        string older = await TotpProofAsync(caller, totp);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(2));
        KeepBlocksFresh(host);
        string fresh = await TotpProofAsync(caller, totp);
        peer.Address = ZoneOutside;

        (HttpStatusCode, string, string?) stale = await ProbeAsync(
            caller,
            "/tmfa/team-a",
            (StepUpHeader, older)
        );
        Assert.Equal(HttpStatusCode.BadRequest, stale.Item1);
        Assert.Equal("Authentication.InvalidProof", stale.Item2);
        (HttpStatusCode, string, string?) accepted = await ProbeAsync(
            caller,
            "/tmfa/team-a",
            (StepUpHeader, fresh)
        );
        Assert.Equal(HttpStatusCode.OK, accepted.Item1);
        Assert.Equal("MultiFactor", accepted.Item3);
    }

    [Fact]
    public async Task TenantMfaChecksTheAgeOfTheSessionLoginWithoutAProof()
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
        await StartStepUpTenantAsync(host, signing, peer, tenants);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        peer.Address = ZoneOutside;

        // A MultiFactor login inside the rule's minute.
        Assert.Equal(
            (HttpStatusCode.OK, "ok"),
            await TenantMfaAsync(caller, "team-a")
        );
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(2));
        KeepBlocksFresh(host);
        await caller.RefreshAsync();
        Assert.Equal(
            (HttpStatusCode.Unauthorized, "Authentication.StepUpRequired"),
            await TenantMfaAsync(caller, "team-a")
        );
        peer.Address = ZoneInside;
        Assert.Equal(
            (HttpStatusCode.OK, "ok"),
            await TenantMfaAsync(caller, "team-a")
        );
    }

    [Fact]
    public async Task TenantMfaSeesTheStaffRolesInAnImpersonationSession()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var tenants = new CountingTenants();
        tenants.Set("team-a", TenantPolicy("team-a", null));
        AccessRule rule = ZoneRule(
            AccessOutcome.Deny,
            AccessPoint.TenantEntry
        ) with
        {
            SubjectRoles = ["staff"],
        };
        await using var host = new HttpFixture();
        IdentityFactsSource facts = await StartImpersonationAsync(
            host,
            new Authorizer(),
            more: services =>
            {
                services.AddTasselliAssurance();
                services.AddSingleton<IAccessTenantSnapshots>(tenants);
                ZoneServices(host, peer, rule, null, options =>
                    options.AllowTenantZones = true
                )(services);
            },
            map: app => MapStepUpProbes(app, host)
        );
        facts.Tenants["team-a"] = new AuthenticationTenantFacts(
            "team-a",
            ["admin"]
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );
        Assert.Equal(
            (HttpStatusCode.OK, "ok"),
            await TenantMfaAsync(caller, "team-a")
        );
        peer.Address = ZoneOutside;

        Assert.Equal(
            (HttpStatusCode.Forbidden, "Authentication.AccessDenied"),
            await TenantMfaAsync(caller, "team-a")
        );
    }

    // ---- The access administration routes --------------------------------

    [Fact]
    public async Task ATenantAdminRouteAppliesTheStepUpRulesOfThatTenantBeforeTheHandler()
    {
        await using var host = new HttpFixture();
        // A tenant administrator who is not a host administrator.
        var admins = new AccessAdmins
        {
            Host = false,
            Tenants = { "tenant-1", "tenant-2" },
        };
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            admins
        );
        Caller caller = await AccessAdminAsync(host);
        await OkAsync(
            Put(
                caller,
                Tenant("/rules/no-step-up", "tenant-2"),
                new { points = Names("stepUp"), outcome = "deny" }
            )
        );

        // The tenant snapshot refreshes within thirty seconds.
        host.State.Base.Clock.Advance(TimeSpan.FromSeconds(31));
        // The rule of tenant-2 refuses every admin route that names it, and
        // only those: tenant-1 has none.
        foreach (
            Func<Task<HttpResponseMessage>> call in new Func<
                Task<HttpResponseMessage>
            >[]
            {
                () => Get(caller, Tenant("/zones", "tenant-2")),
                () => Get(caller, Tenant("/rules", "tenant-2")),
                () => Get(caller, Tenant("/countries", "tenant-2")),
                () =>
                    caller.RequestAsync(
                        HttpMethod.Post,
                        Tenant("/zones/test", "tenant-2"),
                        new { address = "203.0.113.5" }
                    ),
            }
        )
        {
            Assert.Equal(
                "Authentication.AccessDenied",
                await RefusedAsync(call(), HttpStatusCode.Forbidden)
            );
        }
        await OkAsync(Get(caller, Tenant("/zones", "tenant-1")));
        // A repeated tenantId is refused before any policy or predicate.
        int asked = admins.TenantCalls;
        Assert.Equal(
            "Authentication.InvalidInput",
            await RefusedAsync(
                Get(caller, Tenant("/zones", "tenant-1&tenantId=tenant-2")),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Equal(asked, admins.TenantCalls);
    }

    // ---- Fixes of the review of the step-up points -----------------------

    [Fact]
    public async Task AnAcceptOnlyFactorRouteRefusesADenyWithoutAProof()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            new CountingTenants(),
            ZoneRule(AccessOutcome.Deny, AccessPoint.StepUp)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await host.State.Base.EnrollTotpAsync();
        peer.Address = ZoneOutside;

        Assert.Equal(
            "Authentication.AccessDenied",
            await EnvelopeAsync(
                await caller.RequestAsync(
                    HttpMethod.Delete,
                    Identity + "/factors/" + Guid.NewGuid().ToString("N")
                ),
                HttpStatusCode.Forbidden
            )
        );
        Assert.Equal(
            "Authentication.AccessDenied",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/factors/recovery-codes",
                    new { }
                ),
                HttpStatusCode.Forbidden
            )
        );
        Assert.Equal(2, (await ZoneRowsAsync(host)).Length);
        // Inside, the route answers as it does without access.
        peer.Address = ZoneInside;
        Assert.Equal(
            "Authentication.StepUpRequired",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/factors/recovery-codes",
                    new { }
                ),
                HttpStatusCode.Unauthorized
            )
        );
    }

    [Fact]
    public async Task AFreshStepUpRuleHoldsFactorManagementToItsAge()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            new CountingTenants(),
            ZoneRule(AccessOutcome.RequireFreshStepUp, AccessPoint.StepUp)
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        host.State.Base.Clock.Advance(TimeSpan.FromSeconds(90));
        KeepBlocksFresh(host);
        peer.Address = ZoneOutside;

        // A MultiFactor login ninety seconds old: inside the host policy's
        // two minutes, outside the rule's one.
        Assert.Contains(
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/factors/recovery-codes",
                    new { }
                ),
                HttpStatusCode.Unauthorized
            ),
            UnmetAges
        );
        peer.Address = ZoneInside;
        Assert.Equal(
            10,
            (
                await ValueAsync(
                    await caller.SendAsync(
                        Identity + "/factors/recovery-codes",
                        new { }
                    )
                )
            )
                .GetProperty("codes")
                .GetArrayLength()
        );
    }

    [Fact]
    public async Task AProofOlderThanTheRuleIsRefusedUnspentOnAnAcceptOnlyRoute()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            new CountingTenants(),
            ZoneRule(AccessOutcome.RequireFreshStepUp, AccessPoint.StepUp) with
            {
                StepUpMaximumAge = TimeSpan.FromSeconds(30),
            }
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        TotpEnrollment totp = await host.State.Base.EnrollTotpAsync();
        host.State.Base.Clock.Advance();
        string proof = await TotpProofAsync(caller, totp);
        host.State.Base.Clock.Advance(TimeSpan.FromSeconds(45));
        KeepBlocksFresh(host);
        peer.Address = ZoneOutside;

        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/factors/recovery-codes",
                    new { },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.BadRequest
            )
        );
        // Unspent: inside the zone the same proof manages the factors.
        peer.Address = ZoneInside;
        Assert.Equal(
            10,
            (
                await ValueAsync(
                    await caller.SendAsync(
                        Identity + "/factors/recovery-codes",
                        new { },
                        (StepUpHeader, proof)
                    )
                )
            )
                .GetProperty("codes")
                .GetArrayLength()
        );
    }

    [Fact]
    public async Task AFirstFactorIsEnrolledOutsideUnderAFactorRule()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            new CountingTenants(),
            ZoneRule(AccessOutcome.RequireFreshStepUp, AccessPoint.StepUp)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        host.State.Base.Clock.Advance(TimeSpan.FromSeconds(90));
        KeepBlocksFresh(host);
        peer.Address = ZoneOutside;

        // No factor to give: the rule's floor cannot be met, so the first
        // enrollment is held to the host policy alone.
        JsonElement begun = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" }
            )
        );
        using HttpResponseMessage completed = await caller.SendAsync(
            Identity + "/factors/totp/enrollment/complete",
            new
            {
                challengeId = begun.GetProperty("challengeId").GetString(),
                code = host.State.Base.Code(
                    begun.GetProperty("sharedSecret").GetString()!
                ),
            }
        );
        completed.EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task AMetFactorAtTheWrapperIsWrittenOncePerHourAndNeverHidesADeny()
    {
        const string lab = "192.0.2.10";
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            new CountingTenants(),
            ZoneRule(AccessOutcome.RequireMultiFactor, AccessPoint.StepUp),
            LabDeny
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        peer.Address = ZoneOutside;

        for (int attempt = 0; attempt < 3; attempt++)
        {
            Assert.Null(
                await StepUpSeenAsync(
                    await caller.SendAsync("/su/primary", new { })
                )
            );
        }
        Assert.Equal(
            "require_multi_factor",
            Assert.Single(await ZoneRowsAsync(host)).Outcome
        );
        peer.Address = lab;
        for (int attempt = 0; attempt < 2; attempt++)
        {
            Assert.Equal(
                "Authentication.AccessDenied",
                await EnvelopeAsync(
                    await caller.SendAsync("/su/primary", new { }),
                    HttpStatusCode.Forbidden
                )
            );
        }
        AccessEvaluation[] rows = await ZoneRowsAsync(host);
        Assert.Equal(3, rows.Length);
        Assert.All(rows[1..], row => Assert.Equal("deny", row.Outcome));
    }

    [Fact]
    public async Task AnAuditStoreFailureIs503BeforeAProofIsSpentAndNeverHidesADeny()
    {
        const string lab = "192.0.2.10";
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await StartStepUpAsync(
            host,
            peer,
            ZoneRule(AccessOutcome.RequireMultiFactor, AccessPoint.StepUp),
            LabDeny
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        TotpEnrollment totp = await host.State.Base.EnrollTotpAsync();
        host.State.Base.Clock.Advance();
        string proof = await TotpProofAsync(caller, totp);
        var audit = (AuditProbe)host.Audit!;
        audit.Fail = true;
        peer.Address = ZoneOutside;

        // The proof would meet the rule, but its row cannot be written.
        Assert.Equal(
            ZoneUnavailable,
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/su/primary",
                    new { },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.ServiceUnavailable
            )
        );
        // A Deny is still a Deny, never a 500.
        peer.Address = lab;
        Assert.Equal(
            "Authentication.AccessDenied",
            await EnvelopeAsync(
                await caller.SendAsync("/su/primary", new { }),
                HttpStatusCode.Forbidden
            )
        );
        audit.Fail = false;
        peer.Address = ZoneOutside;
        Assert.Equal(
            "MultiFactor",
            await StepUpSeenAsync(
                await caller.SendAsync(
                    "/su/primary",
                    new { },
                    (StepUpHeader, proof)
                )
            )
        );
    }

    [Fact]
    public async Task AnEmptyTenantFromTheDelegateIs400()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var tenants = new CountingTenants();
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(host, signing, peer, tenants);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        // Only null falls back to the selected context.
        Assert.Equal(
            "Authentication.InvalidInput",
            await EnvelopeAsync(
                await caller.SendAsync("/su/empty", new { }),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Equal(0, tenants.Reads);
    }

    [Fact]
    public async Task AnEntryToAContextWithoutTenantFactsIsRefused()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var tenants = new CountingTenants();
        tenants.Set("team-b", TenantPolicy("team-b", null));
        tenants.Set("team-z", TenantPolicy("team-z", null));
        await using var host = new HttpFixture();
        AssertionClaims claims = await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            tenants
        );
        // The claims source admits team-z; the product knows no such tenant.
        claims.Allowed.Add("team-z");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        Assert.Equal(
            HttpStatusCode.Forbidden,
            await EntryStatusAsync(caller, "team-z")
        );
        Assert.Equal(
            HttpStatusCode.OK,
            await EntryStatusAsync(caller, "team-b")
        );
    }

    [Fact]
    public async Task TenantMfaAnswersAStepUpDenyBeforeAnyProofIsSpent()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var tenants = new CountingTenants();
        tenants.Set(
            "team-a",
            TenantPolicy("team-a", AccessOutcome.Deny, AccessPoint.StepUp)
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
            (StepUpHeader, proof)
        );
        Assert.Equal(
            (HttpStatusCode.Forbidden, "Authentication.AccessDenied"),
            (status, code)
        );
        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal(("step_up", "deny"), (row.Point, row.Outcome));
        peer.Address = ZoneInside;
        Assert.Equal(
            "MultiFactor",
            await StepUpSeenAsync(
                await caller.SendAsync(
                    "/su/primary",
                    new { },
                    (StepUpHeader, proof)
                )
            )
        );
    }

    [Fact]
    public async Task AWrapperThatNamesTheTenantRefusesItsEntryBeforeSpendingTheProof()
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
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        TotpEnrollment totp = await host.State.Base.EnrollTotpAsync();
        host.State.Base.Clock.Advance();
        string proof = await TotpProofAsync(caller, totp);
        peer.Address = ZoneOutside;

        // The entry needs a MultiFactor login, which no proof gives: the
        // wrapper refuses before it redeems the proof, as the tenant MFA
        // call behind it would refuse after.
        using (
            HttpResponseMessage refused = await caller.SendAsync(
                "/tmfa-by/team-a",
                new { },
                (StepUpHeader, proof)
            )
        )
        {
            Assert.Equal(
                "Authentication.MfaLoginRequired",
                await EnvelopeAsync(refused, HttpStatusCode.Unauthorized)
            );
        }
        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal("tenant_entry", row.Point);
        peer.Address = ZoneInside;
        (HttpStatusCode status, string code, string? seen) = await ProbeAsync(
            caller,
            "/tmfa-by/team-a",
            (StepUpHeader, proof)
        );
        Assert.Equal(
            (HttpStatusCode.OK, "ok", "MultiFactor"),
            (status, code, seen)
        );
        // Inside nothing matched, so nothing more was written.
        Assert.Single(await ZoneRowsAsync(host));
    }

    [Fact]
    public async Task ADenyAtThePasskeyStepUpMintsNothing()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            new CountingTenants(),
            ZoneRule(AccessOutcome.Deny, AccessPoint.StepUp)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host, caller);
        JsonElement options = await ValueAsync(
            await caller.SendAsync(Identity + "/step-up/passkey", new { })
        );
        using var assertion = JsonDocument.Parse(
            device.Assert(options.GetProperty("publicKey").GetRawText())
        );
        object complete = new
        {
            challengeId = options.GetProperty("challengeId").GetString(),
            credential = assertion.RootElement.Clone(),
        };
        peer.Address = ZoneOutside;

        Assert.Equal(
            "Authentication.AccessDenied",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/step-up/passkey/complete",
                    complete
                ),
                HttpStatusCode.Forbidden
            )
        );
        // The challenge was not consumed: the same assertion completes inside.
        peer.Address = ZoneInside;
        Assert.NotEmpty(
            (
                await ValueAsync(
                    await caller.SendAsync(
                        Identity + "/step-up/passkey/complete",
                        complete
                    )
                )
            )
                .GetProperty("proof")
                .GetString()!
        );
    }

    [Fact]
    public async Task AHostAdminIsHeldToTheHostRulesOnTheTenantAdminRoutes()
    {
        await using var host = new HttpFixture();
        var admins = new AccessAdmins
        {
            Host = false,
            Tenants = { "tenant-1", "tenant-2" },
        };
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            admins
        );
        Caller caller = await AccessAdminAsync(host);
        await OkAsync(
            Put(
                caller,
                Tenant("/rules/no-step-up", "tenant-2"),
                new
                {
                    points = Names("stepUp", "tenantEntry"),
                    outcome = "deny",
                }
            )
        );
        host.State.Base.Clock.Advance(TimeSpan.FromSeconds(31));

        // A tenant administrator is locked out by the tenant's own rule.
        Assert.Equal(
            "Authentication.AccessDenied",
            await RefusedAsync(
                Remove(caller, Tenant("/rules/no-step-up", "tenant-2")),
                HttpStatusCode.Forbidden
            )
        );
        // A host administrator is not, and removes it; the handler takes
        // the wrapper's tenant admin answer instead of asking again.
        admins.Host = true;
        int asked = admins.TenantCalls;
        await OkAsync(
            Remove(caller, Tenant("/rules/no-step-up", "tenant-2")),
            HttpStatusCode.NoContent
        );
        Assert.Equal(asked + 1, admins.TenantCalls);
    }

    [Fact]
    public async Task AHostAdminIsHeldToTheHostRulesOnTheHostAdminRoutes()
    {
        await using var host = new HttpFixture();
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var admins = new AccessAdmins
        {
            Host = false,
            Tenants = { "tenant-2" },
        };
        var claims = new AssertionClaims();
        claims.Allowed.Add("tenant-2");
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            admins,
            more: services =>
            {
                services.AddSingleton<ISessionClaimsSource>(claims);
                services.AddTasselliSessionAssertions(options =>
                    options.Keys = [Key("k1", signing)]
                );
            },
            map: app => app.MapTasselliSessionContext()
        );
        (
            (IdentityFactsSource)
                host.App.Services.GetRequiredService<IAuthenticationFactsSource>()
        ).Tenants["tenant-2"] = new("tenant-2", []);
        Caller caller = await AccessAdminAsync(host);
        await OkAsync(
            Put(
                caller,
                Tenant("/rules/no-step-up", "tenant-2"),
                new { points = Names("stepUp"), outcome = "deny" }
            )
        );
        host.State.Base.Clock.Advance(TimeSpan.FromSeconds(31));
        Assert.Equal(
            HttpStatusCode.OK,
            await EntryStatusAsync(caller, "tenant-2")
        );

        // The selected context's StepUp rule refuses everyone else first.
        Assert.Equal(
            "Authentication.AccessDenied",
            await RefusedAsync(
                Get(caller, AccessRoot + "/blocks"),
                HttpStatusCode.Forbidden
            )
        );
        // A host administrator is held to the host rules alone on a host
        // route, so the tenant's rule never locks the host out of it.
        admins.Host = true;
        await OkAsync(Get(caller, AccessRoot + "/blocks"));
    }

    [Fact]
    public async Task AnInvalidTenantIdOnATenantAdminRouteIs400BeforeAnyPolicyRead()
    {
        await using var host = new HttpFixture();
        var admins = new AccessAdmins
        {
            Host = false,
            Tenants = { new string('t', 129) },
        };
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            admins
        );
        Caller caller = await AccessAdminAsync(host);

        Assert.Equal(
            "Authentication.InvalidInput",
            await RefusedAsync(
                Get(caller, Tenant("/zones", new string('t', 129))),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Equal(0, admins.HostCalls);
    }

    [Fact]
    public async Task AnAcceptOnlyHandlerChecksTheSessionAgainstTheFloorOfTheRule()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            new CountingTenants(),
            ZoneRule(AccessOutcome.RequireFreshStepUp, AccessPoint.StepUp) with
            {
                StepUpMaximumAge = TimeSpan.FromSeconds(30),
            }
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        host.State.Base.Clock.Advance(TimeSpan.FromSeconds(45));
        KeepBlocksFresh(host);
        peer.Address = ZoneOutside;

        (HttpStatusCode status, string code, _) = await ProbeAsync(
            caller,
            "/su/accept-check"
        );
        Assert.Equal(HttpStatusCode.Unauthorized, status);
        Assert.Contains(code, UnmetAges);
        peer.Address = ZoneInside;
        (status, code, _) = await ProbeAsync(caller, "/su/accept-check");
        Assert.Equal((HttpStatusCode.OK, "ok"), (status, code));
    }

    [Fact]
    public async Task AHostEvaluatorIsGivenTheSameInputsAtEverySessionPoint()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var tenants = new CountingTenants();
        tenants.Set("team-b", TenantPolicy("team-b", null));
        var evaluator = new HostRecordingEvaluator();
        await using var host = new HttpFixture();
        await StartStepUpTenantAsync(
            host,
            signing,
            peer,
            tenants,
            extra: services =>
                services.AddSingleton<IAccessPolicyEvaluator>(evaluator)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await SelectAsync(caller, "team-b");

        Assert.Null(
            await StepUpSeenAsync(
                await caller.SendAsync("/su/by/team-a", new { })
            )
        );
        Assert.Null(
            await StepUpSeenAsync(
                await caller.SendAsync("/su/context", new { })
            )
        );
        await caller.RefreshAsync();
        // A non-member is still refused before any evaluation.
        int asked = evaluator.Requests.Count;
        Assert.Equal(
            "Authentication.AccessDenied",
            await EnvelopeAsync(
                await caller.SendAsync("/su/by/team-x", new { }),
                HttpStatusCode.Forbidden
            )
        );
        Assert.Equal(asked, evaluator.Requests.Count);

        // A host's own evaluator is given no tenant at any point, and no
        // tenant source is read for it.
        Assert.Contains(evaluator.Requests, request =>
            request.Point == AccessPoint.Refresh
        );
        Assert.All(evaluator.Requests, request =>
        {
            Assert.Null(request.TenantId);
            Assert.Empty(request.TenantRoles);
        });
        Assert.Equal(0, tenants.Reads);
    }

    // A second host zone, the lab, whose StepUp rule denies.
    private static void LabDeny(TasselliAccessOptions options)
    {
        options.HostZones =
        [
            .. options.HostZones,
            new NetworkZone("lab", "Lab", ["192.0.2.0/24"]),
        ];
        options.HostRules =
        [
            .. options.HostRules,
            new AccessRule("lab-deny", AccessPoint.StepUp, AccessOutcome.Deny)
            {
                Zone = ZoneCondition.InsideZone,
                ZoneId = "lab",
            },
        ];
    }

    // ---- Fixtures --------------------------------------------------------

    // The wrapper host: access with the office zone and the rule, assurance,
    // elevation-ready TOTP and the probes.
    private static Task StartStepUpAsync(
        HttpFixture host,
        AccessPeer peer,
        AccessRule? rule,
        Action<TasselliAccessOptions>? configure = null,
        Action<IServiceCollection>? more = null,
        GateSwitch? gate = null
    ) =>
        host.StartAsync(
            services: services =>
            {
                services.Configure<StrongAuthenticationOptions>(options =>
                    options.Methods |= StrongAuthenticationMethods.Totp
                );
                more?.Invoke(services);
                ZoneServices(host, peer, rule, null, configure)(services);
                services.AddTasselliAssurance();
            },
            map: app =>
            {
                MapGateSwitch(app, gate);
                MapStepUpProbes(app, host);
                MapTenantFixtures(app, host);
            }
        );

    // The identity host with tenant policy, context selection and the probes.
    private static async Task<AssertionClaims> StartStepUpTenantAsync(
        HttpFixture host,
        ECDsa signing,
        AccessPeer peer,
        CountingTenants tenants,
        AccessRule? hostRule = null,
        Action<TasselliAccessOptions>? configure = null,
        GateSwitch? gate = null,
        Action<IServiceCollection>? extra = null,
        Action<WebApplication>? map = null
    )
    {
        IdentityFactsSource facts = Admitted(host);
        foreach (string id in TenantIds)
        {
            facts.Tenants[id] = new AuthenticationTenantFacts(id, ["admin"]);
        }
        var claims = new AssertionClaims();
        claims.Allowed.Add("team-b");
        var passwords = new MemoryPasswords();
        passwords.Set(host.State.Base.Subject, StoredPassword);
        await StartIdentityAsync(
            host,
            facts,
            more: services =>
            {
                services.AddSingleton<IPasswordCredentialStore>(passwords);
                services.AddSingleton<ISessionClaimsSource>(claims);
                services.AddTasselliSessionAssertions(options =>
                    options.Keys = [Key("k1", signing)]
                );
                services.AddSingleton<IAccessTenantSnapshots>(tenants);
                services.AddTasselliAssurance();
                ZoneServices(host, peer, hostRule, null, options =>
                {
                    options.AllowTenantZones = true;
                    configure?.Invoke(options);
                })(services);
                extra?.Invoke(services);
            },
            map: app =>
            {
                MapGateSwitch(app, gate);
                app.MapTasselliSessionContext();
                MapStepUpProbes(app, host);
                MapTenantFixtures(app, host);
                map?.Invoke(app);
            }
        );
        return claims;
    }

    // Removes the feature the gate left, as a request that it never saw.
    private static void MapGateSwitch(WebApplication app, GateSwitch? gate)
    {
        if (gate is null)
        {
            return;
        }
        app.Use(
            (http, next) =>
            {
                if (gate.Strip)
                {
                    http.Features.Set<AccessGateFeature>(null);
                }
                return next(http);
            }
        );
    }

    private static void MapStepUpProbes(WebApplication app, HttpFixture host)
    {
        app.MapPost("/su/primary", StepUpSeen)
            .RequireTasselliAssurance(
                AuthenticationAssurance.Primary,
                FiveMinutes
            );
        app.MapPost("/su/primary-elevated", StepUpSeen)
            .RequireTasselliAssurance(
                AuthenticationAssurance.Primary,
                FiveMinutes,
                allowElevation: true
            );
        app.MapPost("/su/mfa-elevated", StepUpSeen)
            .RequireTasselliAssurance(
                AuthenticationAssurance.MultiFactor,
                FiveMinutes,
                allowElevation: true
            );
        app.MapPost("/su/accept", StepUpSeen).AcceptTasselliStepUp();
        // An accept-only endpoint whose handler checks the session itself.
        app.MapPost(
                "/su/accept-check",
                async (HttpContext http, StrongAuthenticationService service) =>
                {
                    try
                    {
                        await service.RequireCurrentAssuranceAsync(
                            false,
                            http.RequestAborted
                        );
                        return Results.Json(new { code = "ok" });
                    }
                    catch (StrongAuthenticationException error)
                    {
                        return Results.Json(
                            new { code = error.Code },
                            statusCode: StatusCodes.Status401Unauthorized
                        );
                    }
                }
            )
            .AcceptTasselliStepUp();
        // A tenant delegate reads the tenant facts of the identity services:
        // without them its endpoint fails to build.
        if (
            !app
                .Services.GetRequiredService<IServiceProviderIsService>()
                .IsService(typeof(AuthenticationPolicyEvaluator))
        )
        {
            return;
        }
        app.MapPost(
                "/su/by/{id}",
                (AuthenticationActorScope scope, string id) =>
                    Results.Json(
                        new { stepUp = scope.StepUp?.Assurance.ToString(), id }
                    )
            )
            .RequireTasselliAssurance(
                AuthenticationAssurance.Primary,
                FiveMinutes,
                true,
                http => (string?)http.Request.RouteValues["id"]
            );
        app.MapPost("/su/context", StepUpSeen)
            .RequireTasselliAssurance(
                AuthenticationAssurance.Primary,
                FiveMinutes,
                true,
                _ => null
            );
        app.MapPost("/su/empty", StepUpSeen)
            .RequireTasselliAssurance(
                AuthenticationAssurance.Primary,
                FiveMinutes,
                true,
                _ => ""
            );
        // Answers as UseTasselliExceptionHandler does: the exception's
        // ClientError at its ErrorHttpStatus.
        Delegate probe = async (
            HttpContext http,
            string id,
            AuthenticationActorScope scope
        ) =>
        {
            try
            {
                await http.RequireTasselliTenantMfaAsync(id);
                return Results.Json(
                    new
                    {
                        code = "ok",
                        stepUp = scope.StepUp?.Assurance.ToString(),
                    }
                );
            }
            catch (StrongAuthenticationException error)
                when (error.ClientError is { } client)
            {
                return Results.Json(
                    new { code = client.Code },
                    statusCode: ErrorHttpStatus.Resolve(client)
                );
            }
        };
        app.MapPost("/tmfa/{id}", probe).RequireAuthorization();
        app.MapPost("/tmfa-accept/{id}", probe).AcceptTasselliStepUp();
        app.MapPost("/tmfa-by/{id}", probe)
            .RequireTasselliAssurance(
                AuthenticationAssurance.Primary,
                FiveMinutes,
                true,
                http => (string?)http.Request.RouteValues["id"]
            );
    }

    // A session login, then more than the endpoints' five minutes later: it
    // needs a proof where one is required.
    private static async Task<Caller> OldAccessSessionAsync(
        HttpFixture host,
        SessionProfile profile
    )
    {
        Caller caller = await Caller.LoginAsync(host, profile);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(6));
        KeepBlocksFresh(host);
        await caller.RefreshAsync();
        return caller;
    }

    // The runtime block snapshot does not follow the test clock.
    private static void KeepBlocksFresh(HttpFixture host) =>
        host
            .App.Services.GetRequiredService<AccessPolicySnapshot>()
            .ReplaceRuntimeBlocks([], host.State.Base.Clock.GetUtcNow());

    private static async Task<string> TotpProofAsync(
        Caller caller,
        TotpEnrollment totp
    ) =>
        await ProofAsync(
            await caller.SendAsync(
                "/tenant/totp-proof",
                new { secret = totp.SharedSecret }
            )
        );

    private static async Task<HttpStatusCode> EntryStatusAsync(
        Caller caller,
        string contextId
    )
    {
        using HttpResponseMessage response = await caller.SendAsync(
            Identity + "/session-context",
            new { contextId }
        );
        return response.StatusCode;
    }

    private static async Task<(
        HttpStatusCode Status,
        string Code
    )> TenantMfaAsync(Caller caller, string tenantId)
    {
        (HttpStatusCode status, string code, _) = await ProbeAsync(
            caller,
            "/tmfa/" + tenantId
        );
        return (status, code);
    }

    private static async Task<(
        HttpStatusCode Status,
        string Code,
        string? StepUp
    )> ProbeAsync(
        Caller caller,
        string path,
        params (string Name, string Value)[] headers
    )
    {
        using HttpResponseMessage response = await caller.SendAsync(
            path,
            new { },
            headers
        );
        using var json = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        return (
            response.StatusCode,
            json.RootElement.GetProperty("code").GetString()!,
            json.RootElement.TryGetProperty("stepUp", out JsonElement seen)
                ? seen.GetString()
                : null
        );
    }

    // A host's own evaluator that allows everything and keeps what it was
    // asked.
    private sealed class HostRecordingEvaluator : IAccessPolicyEvaluator
    {
        public List<AccessRequest> Requests { get; } = [];

        public ValueTask<AccessDecision> EvaluateAsync(
            AccessRequest request,
            CancellationToken cancellationToken
        )
        {
            Requests.Add(request);
            return ValueTask.FromResult(AccessDecision.Allowed);
        }
    }

    private sealed class GateSwitch
    {
        public bool Strip { get; set; }
    }
}
