using System.Net;
using System.Reflection;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// RFC 0002, Composition with existing policy: impersonation start is a
// StepUp point evaluated twice. The route's assurance wrapper evaluates the
// staff alone; the handler evaluates again with the target and the staff,
// before the product's authorizer and before any impersonation session.
// user-1 (roles staff) starts for user-2 (roles customer).
public sealed partial class SessionHttpTests
{
    private const string StaffRole = "staff";
    private const string CustomerRole = "customer";

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task AnAllowAtImpersonationStartChangesNothingAndWritesNothing(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        Authorizer authorizer = await StartAccessImpersonationAsync(
            host,
            peer,
            RoleRule(AccessOutcome.Deny, CustomerRole)
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller staff = await Caller.PasskeyLoginAsync(host, profile, device);

        using HttpResponseMessage started = await staff.SendAsync(
            Impersonation + staff.Path,
            Start("user-2")
        );

        started.EnsureSuccessStatusCode();
        Assert.Single(authorizer.Requests);
        Assert.Empty(await ZoneRowsAsync(host));
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ADenyForTheTargetsRolesIs403BeforeAnythingIsCreated(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        Authorizer authorizer = await StartAccessImpersonationAsync(
            host,
            peer,
            RoleRule(AccessOutcome.Deny, CustomerRole)
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller staff = await Caller.PasskeyLoginAsync(host, profile, device);
        peer.Address = ZoneOutside;

        Assert.Equal(
            "Authentication.AccessDenied",
            await EnvelopeAsync(
                await staff.SendAsync(
                    Impersonation + staff.Path,
                    Start("user-2")
                ),
                HttpStatusCode.Forbidden
            )
        );

        // Nothing was asked of the product or created, and the staff session
        // stands.
        Assert.Empty(authorizer.Requests);
        Assert.Equal(
            0,
            await ZoneAuditCountAsync(
                host,
                "Authentication.ImpersonationStarted"
            )
        );
        JsonElement me = await JsonOkAsync(
            await staff.SendAsync("/auth/session/me")
        );
        Assert.Equal(
            TestUserIds.Text("user-1"),
            me.GetProperty("userId").GetString()
        );
        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal("step_up", row.Point);
        Assert.Equal("deny", row.Outcome);
        Assert.Equal("target-rule", row.RuleId);
        Assert.Null(row.TenantId);
        // The same request from inside the office starts.
        peer.Address = ZoneInside;
        using HttpResponseMessage started = await staff.SendAsync(
            Impersonation + staff.Path,
            Start("user-2")
        );
        started.EnsureSuccessStatusCode();
        Assert.Single(authorizer.Requests);
    }

    [Fact]
    public async Task ADenyForTheStaffsRolesRefusesTheStartAndAsksNoProduct()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        Authorizer authorizer = await StartAccessImpersonationAsync(
            host,
            peer,
            RoleRule(AccessOutcome.Deny, StaffRole)
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller staff = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        peer.Address = ZoneOutside;

        Assert.Equal(
            "Authentication.AccessDenied",
            await EnvelopeAsync(
                await staff.SendAsync(
                    Impersonation + staff.Path,
                    Start("user-2")
                ),
                HttpStatusCode.Forbidden
            )
        );

        Assert.Empty(authorizer.Requests);
        Assert.Equal(
            0,
            await ZoneAuditCountAsync(
                host,
                "Authentication.ImpersonationStarted"
            )
        );
    }

    [Fact]
    public async Task TheHandlerEvaluatesTheTargetAsSubjectAndTheStaffAsActorWithBothRoleSets()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var recorder = new StartEvaluations();
        await StartAccessImpersonationAsync(
            host,
            peer,
            null,
            recorder: recorder
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller staff = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        peer.Address = ZoneOutside;
        recorder.Requests.Clear();

        using HttpResponseMessage started = await staff.SendAsync(
            Impersonation + staff.Path,
            Start("user-2")
        );

        started.EnsureSuccessStatusCode();
        // The wrapper evaluated the staff alone.
        AccessRequest wrapper = recorder.Requests[0];
        Assert.Equal(AccessPoint.StepUp, wrapper.Point);
        Assert.Equal(host.State.Base.Subject, wrapper.Subject);
        Assert.Equal([StaffRole], [.. wrapper.SubjectRoles]);
        Assert.Null(wrapper.Actor);
        // The handler evaluated the target with the staff as the actor.
        AccessRequest handler = Assert.Single(recorder.Requests, request =>
            request.Actor is not null
        );
        Assert.Equal(AccessPoint.StepUp, handler.Point);
        Assert.Equal(Target, handler.Subject);
        Assert.Equal([CustomerRole], [.. handler.SubjectRoles]);
        Assert.Equal(host.State.Base.Subject, handler.Actor);
        Assert.Equal([StaffRole], [.. handler.ActorRoles]);
        Assert.Null(handler.TenantId);
        Assert.Equal(IPAddress.Parse(ZoneOutside), handler.Address);
    }

    [Fact]
    public async Task ARequireMultiFactorForTheTargetsRolesStartsForAMultiFactorStaffAndIsAudited()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        Authorizer authorizer = await StartAccessImpersonationAsync(
            host,
            peer,
            RoleRule(AccessOutcome.RequireMultiFactor, CustomerRole)
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller staff = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        peer.Address = ZoneOutside;

        using HttpResponseMessage started = await staff.SendAsync(
            Impersonation + staff.Path,
            Start("user-2")
        );

        started.EnsureSuccessStatusCode();
        Assert.Single(authorizer.Requests);
        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal("step_up", row.Point);
        Assert.Equal("require_multi_factor", row.Outcome);
    }

    [Fact]
    public async Task ARequireFreshStepUpForTheTargetsRolesHoldsTheStaffAuthenticationToTheRulesAge()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        Authorizer authorizer = await StartAccessImpersonationAsync(
            host,
            peer,
            RoleRule(AccessOutcome.RequireFreshStepUp, CustomerRole)
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller staff = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        peer.Address = ZoneOutside;
        // Older than the rule's minute, younger than the route's five.
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(2));

        Assert.Equal(
            "Authentication.StepUpRequired",
            await EnvelopeAsync(
                await staff.SendAsync(
                    Impersonation + staff.Path,
                    Start("user-2")
                ),
                HttpStatusCode.Unauthorized
            )
        );

        Assert.Empty(authorizer.Requests);
        Assert.Equal(
            0,
            await ZoneAuditCountAsync(
                host,
                "Authentication.ImpersonationStarted"
            )
        );
        AccessEvaluation refused = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal("require_fresh_step_up", refused.Outcome);
        // A staff authentication inside the minute starts, and is audited.
        Caller fresh = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        using HttpResponseMessage started = await fresh.SendAsync(
            Impersonation + fresh.Path,
            Start("user-2")
        );
        started.EnsureSuccessStatusCode();
        Assert.Single(authorizer.Requests);
        Assert.Equal(2, (await ZoneRowsAsync(host)).Length);
    }

    [Theory]
    [InlineData(-1, true)]
    [InlineData(0, true)]
    [InlineData(1, false)]
    [InlineData(-61, false)]
    public void AStaffAuthenticationDatedAfterNowNeverMeetsAFreshStepUp(
        int secondsFromNow,
        bool met
    )
    {
        DateTimeOffset now = DateTimeOffset.UnixEpoch.AddDays(20_000);
        SessionAuthentication staff = new(
            new AuthenticationSubject("authority", Guid.NewGuid()),
            StrongAuthenticationMethods.Passkey,
            AuthenticationAssurance.MultiFactor,
            now.AddSeconds(secondsFromNow),
            1,
            1
        );

        // Shared by the impersonation start and the other StepUp points;
        // internal in a package without InternalsVisibleTo: reached by name.
        Assert.Equal(
            met,
            (bool)
                typeof(TasselliAssurance)
                    .Assembly.GetType(
                        "Tasselli.Authentication.AspNetCore.StepUpAccess"
                    )!
                    .GetMethod(
                        "Fresh",
                        BindingFlags.NonPublic | BindingFlags.Static
                    )!
                    .Invoke(
                        null,
                        [
                            staff,
                            AuthenticationAssurance.MultiFactor,
                            TimeSpan.FromMinutes(1),
                            now,
                        ]
                    )!
        );
    }

    [Fact]
    public async Task AStepUpProofAnswersTheStaffAuthenticationAFreshStepUpAsks()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        Authorizer authorizer = await StartAccessImpersonationAsync(
            host,
            peer,
            RoleRule(AccessOutcome.RequireFreshStepUp, CustomerRole)
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller staff = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        peer.Address = ZoneOutside;
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(2));
        Assert.Equal(
            "Authentication.StepUpRequired",
            await EnvelopeAsync(
                await staff.SendAsync(
                    Impersonation + staff.Path,
                    Start("user-2")
                ),
                HttpStatusCode.Unauthorized
            )
        );
        string proof = await PasskeyProofAsync(staff, device);

        using HttpResponseMessage started = await staff.SendAsync(
            Impersonation + staff.Path,
            Start("user-2"),
            (StepUpHeader, proof)
        );

        started.EnsureSuccessStatusCode();
        Assert.Single(authorizer.Requests);
    }

    [Fact]
    public async Task AnUnwrittenRowIs503BeforeAnythingIsCreatedAndNeverHidesARefusal()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        Authorizer authorizer = await StartAccessImpersonationAsync(
            host,
            peer,
            RoleRule(AccessOutcome.RequireFreshStepUp, CustomerRole)
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller staff = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        var audit = (AuditProbe)host.Audit!;
        audit.Fail = true;
        peer.Address = ZoneOutside;

        // The staff meets the rule, but its row cannot be written. The
        // wrapper's evaluation of the staff alone is an Allow and writes
        // nothing, so this is the handler's answer.
        Assert.Equal(
            ZoneUnavailable,
            await EnvelopeAsync(
                await staff.SendAsync(
                    Impersonation + staff.Path,
                    Start("user-2")
                ),
                HttpStatusCode.ServiceUnavailable
            )
        );
        Assert.Empty(authorizer.Requests);
        Assert.Equal(
            0,
            await ZoneAuditCountAsync(
                host,
                "Authentication.ImpersonationStarted"
            )
        );
        JsonElement me = await JsonOkAsync(
            await staff.SendAsync("/auth/session/me")
        );
        Assert.Equal(
            TestUserIds.Text("user-1"),
            me.GetProperty("userId").GetString()
        );
        // An authentication older than the rule is still refused as one.
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(2));
        Assert.Equal(
            "Authentication.StepUpRequired",
            await EnvelopeAsync(
                await staff.SendAsync(
                    Impersonation + staff.Path,
                    Start("user-2")
                ),
                HttpStatusCode.Unauthorized
            )
        );

        audit.Fail = false;
        Caller fresh = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        using HttpResponseMessage started = await fresh.SendAsync(
            Impersonation + fresh.Path,
            Start("user-2")
        );
        started.EnsureSuccessStatusCode();
        Assert.Single(authorizer.Requests);
        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal("require_fresh_step_up", row.Outcome);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnUnreadablePolicyAtStartIs503BeforeAnythingIsCreated(
        bool throws
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var recorder = new StartEvaluations
        {
            Answer = request =>
                request.Actor is null ? null
                : throws ? throw new InvalidOperationException("Policy down.")
                : new AccessDecision(
                    AccessOutcome.Deny,
                    null,
                    null,
                    AccessReason.None,
                    null
                )
                {
                    Unavailable = true,
                },
        };
        Authorizer authorizer = await StartAccessImpersonationAsync(
            host,
            peer,
            null,
            recorder: recorder
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller staff = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );

        Assert.Equal(
            ZoneUnavailable,
            await EnvelopeAsync(
                await staff.SendAsync(
                    Impersonation + staff.Path,
                    Start("user-2")
                ),
                HttpStatusCode.ServiceUnavailable
            )
        );

        Assert.Empty(authorizer.Requests);
        Assert.Equal(
            0,
            await ZoneAuditCountAsync(
                host,
                "Authentication.ImpersonationStarted"
            )
        );
        // A failure of the host is counted, never written as a decision.
        Assert.Empty(await ZoneRowsAsync(host));
    }

    [Fact]
    public async Task AStartWithoutTheGateAnswers503AndAsksNoProduct()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var gate = new GateSwitch();
        Authorizer authorizer = await StartAccessImpersonationAsync(
            host,
            peer,
            null,
            gate: gate
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller staff = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        gate.Strip = true;

        Assert.Equal(
            ZoneUnavailable,
            await EnvelopeAsync(
                await staff.SendAsync(
                    Impersonation + staff.Path,
                    Start("user-2")
                ),
                HttpStatusCode.ServiceUnavailable
            )
        );

        Assert.Empty(authorizer.Requests);
    }

    [Fact]
    public async Task ATenantRuleNeverMatchesAtStartBecauseNoTenantApplies()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        AccessRule tenantRule = RoleRule(AccessOutcome.Deny, CustomerRole) with
        {
            TenantRoles = ["admin"],
        };
        Authorizer authorizer = await StartAccessImpersonationAsync(
            host,
            peer,
            tenantRule
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller staff = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        peer.Address = ZoneOutside;

        using HttpResponseMessage started = await staff.SendAsync(
            Impersonation + staff.Path,
            Start("user-2")
        );

        started.EnsureSuccessStatusCode();
        Assert.Single(authorizer.Requests);
        Assert.Empty(await ZoneRowsAsync(host));
    }

    [Fact]
    public async Task AHostWithoutAccessStartsAnImpersonationAsBefore()
    {
        await using var host = new HttpFixture();
        var authorizer = new Authorizer();
        await StartImpersonationAsync(host, authorizer);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller staff = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );

        using HttpResponseMessage started = await staff.SendAsync(
            Impersonation + staff.Path,
            Start("user-2")
        );

        started.EnsureSuccessStatusCode();
        Assert.Single(authorizer.Requests);
        Assert.Null(host.App.Services.GetService<IAccessPolicyEvaluator>());
    }

    [Fact]
    public async Task TheHandlerDecisionIsCountedOnTheStepUpPoint()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var metrics = new AccessMetrics();
        await using var host = new HttpFixture { PreserveContext = true };
        await StartAccessImpersonationAsync(
            host,
            peer,
            RoleRule(AccessOutcome.Deny, CustomerRole)
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller staff = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        peer.Address = ZoneOutside;

        await EnvelopeAsync(
            await staff.SendAsync(Impersonation + staff.Path, Start("user-2")),
            HttpStatusCode.Forbidden
        );

        // The wrapper's pass was an Allow; only the handler denied.
        Assert.Contains(
            (
                "tasselli.access.decisions",
                "point=step_up,outcome=deny,reason=outside_zone"
            ),
            metrics.Seen
        );
        Assert.Contains(
            (
                "tasselli.access.decisions",
                "point=step_up,outcome=allow,reason=none"
            ),
            metrics.Seen
        );
    }

    // A rule at the StepUp point from outside the office for the roles.
    private static AccessRule RoleRule(
        AccessOutcome outcome,
        params string[] roles
    ) =>
        new(
            roles.Contains(StaffRole) ? "staff-rule" : "target-rule",
            AccessPoint.StepUp,
            outcome
        )
        {
            Zone = ZoneCondition.OutsideZone,
            ZoneId = "office",
            SubjectRoles = [.. roles],
            StepUpMaximumAge =
                outcome == AccessOutcome.RequireFreshStepUp
                    ? TimeSpan.FromMinutes(1)
                    : null,
        };

    private static async Task<Authorizer> StartAccessImpersonationAsync(
        HttpFixture host,
        AccessPeer peer,
        AccessRule? rule,
        StartEvaluations? recorder = null,
        GateSwitch? gate = null,
        Action<IServiceCollection>? extra = null
    )
    {
        var authorizer = new Authorizer();
        await StartImpersonationAsync(
            host,
            authorizer,
            more: services =>
            {
                ZoneServices(host, peer, rule)(services);
                extra?.Invoke(services);
                if (recorder is not null)
                {
                    services.AddScoped<IAccessPolicyEvaluator>(
                        provider => new RecordingEvaluator(
                            provider.GetRequiredService<AccessPolicyEvaluator>(),
                            recorder
                        )
                    );
                }
            },
            map: app => MapGateSwitch(app, gate)
        );
        return authorizer;
    }

    // What the evaluator was asked, and optionally what it answers instead.
    private sealed class StartEvaluations
    {
        public List<AccessRequest> Requests { get; } = [];

        // Null lets the real policy decide.
        public Func<AccessRequest, AccessDecision?>? Answer { get; set; }
    }

    private sealed class RecordingEvaluator(
        IAccessPolicyEvaluator inner,
        StartEvaluations recorder
    ) : IAccessPolicyEvaluator
    {
        public ValueTask<AccessDecision> EvaluateAsync(
            AccessRequest request,
            CancellationToken cancellationToken
        )
        {
            recorder.Requests.Add(request);
            return recorder.Answer?.Invoke(request) is { } answer
                ? ValueTask.FromResult(answer)
                : inner.EvaluateAsync(request, cancellationToken);
        }
    }
}
