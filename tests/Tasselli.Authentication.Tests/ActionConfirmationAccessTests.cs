using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// RFC 0002, Composition with existing policy: challenge issuance and
// POST /action-confirmations/verify are StepUp points with the tenant the
// action's Resolve admitted; the ticket check and the consume never evaluate.
public sealed partial class SessionHttpTests
{
    private const string AccessDenied = "Authentication.AccessDenied";
    private const string AccessUnavailable =
        "Authentication.AccessPolicyUnavailable";

    // ---- Challenge issuance ----------------------------------------------

    [Fact]
    public async Task AnAllowAtTheChallengeChangesNothingAndWritesNothing()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartActionAccessAsync(
            host,
            projects,
            peer,
            ZoneRule(AccessOutcome.Deny, AccessPoint.StepUp)
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);

        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync("/projects/" + id + "/delete", new { })
        );

        JsonElement assurance = challenge.GetProperty("assurance");
        Assert.Equal("multiFactor", assurance.GetProperty("level").GetString());
        Assert.Equal(
            300,
            assurance.GetProperty("maximumAgeSeconds").GetInt32()
        );
        host.State.Base.Clock.Advance();
        Assert.NotEmpty(
            await TicketAsync(
                caller,
                challenge,
                "Billing API",
                (StepUpHeader, await TotpStepUpAsync(caller, host, secret))
            )
        );
        Assert.Empty(await ZoneRowsAsync(host));
    }

    [Fact]
    public async Task ADenyAtTheChallengeCreatesNoRowAndSpendsNoWindow()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartActionAccessAsync(
            host,
            projects,
            peer,
            ZoneRule(AccessOutcome.Deny, AccessPoint.StepUp)
        );
        ActionConfirmationFixture store = ActionStore(host);
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await EnrollTotpAsync(caller, host);
        peer.Address = ZoneOutside;

        // More requests than the challenge window admits: none counts.
        for (int attempt = 0; attempt < 25; attempt++)
        {
            Assert.Equal(
                AccessDenied,
                await EnvelopeAsync(
                    await caller.SendAsync(
                        "/projects/" + id + "/delete",
                        new { }
                    ),
                    HttpStatusCode.Forbidden
                )
            );
        }

        Assert.Equal(0, await RowsAsync(store));
        Assert.Equal(0, projects.Effects);
        AccessEvaluation[] rows = await ZoneRowsAsync(host);
        Assert.Equal(25, rows.Length);
        Assert.All(rows, row =>
        {
            Assert.Equal("step_up", row.Point);
            Assert.Equal("deny", row.Outcome);
        });
        // From inside the first challenge is not limited.
        peer.Address = ZoneInside;
        await ChallengeAsync(
            await caller.SendAsync("/projects/" + id + "/delete", new { })
        );
        Assert.Equal(1, await RowsAsync(store));
    }

    [Fact]
    public async Task AMissingGateAtTheChallengeAnswers503AndCreatesNoRow()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var gate = new GateSwitch();
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartActionAccessAsync(
            host,
            projects,
            peer,
            ZoneRule(AccessOutcome.Deny, AccessPoint.StepUp),
            gate: gate
        );
        ActionConfirmationFixture store = ActionStore(host);
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await EnrollTotpAsync(caller, host);
        gate.Strip = true;

        Assert.Equal(
            AccessUnavailable,
            await EnvelopeAsync(
                await caller.SendAsync("/projects/" + id + "/delete", new { }),
                HttpStatusCode.ServiceUnavailable
            )
        );

        Assert.Equal(0, await RowsAsync(store));
        Assert.Empty(await ZoneRowsAsync(host));
    }

    [Fact]
    public async Task AnUnreadablePolicyAtTheChallengeAnswers503AndCreatesNoRow()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var tenants = new UnreadableTenants();
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartActionAccessAsync(
            host,
            projects,
            peer,
            null,
            options => options.AllowTenantZones = true,
            more: services =>
                services.AddSingleton<IAccessTenantSnapshots>(tenants)
        );
        ActionConfirmationFixture store = ActionStore(host);
        Guid id = projects.Add("Billing API", "team-a");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await EnrollTotpAsync(caller, host);

        Assert.Equal(
            AccessUnavailable,
            await EnvelopeAsync(
                await caller.SendAsync("/projects/" + id + "/delete", new { }),
                HttpStatusCode.ServiceUnavailable
            )
        );

        Assert.True(tenants.Reads > 0);
        Assert.Equal(0, await RowsAsync(store));
        // An unreadable policy is a failure of the host, not a decision about
        // the session: nothing is written.
        Assert.Empty(await ZoneRowsAsync(host));
    }

    [Fact]
    public async Task AFactorAtTheChallengeRaisesTheLevelOfAnAction()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartActionAccessAsync(
            host,
            projects,
            peer,
            ZoneRule(AccessOutcome.RequireMultiFactor, AccessPoint.StepUp)
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string export = "/projects/" + id + "/export";

        // Inside the rule does not match: the action's own Primary, while
        // the account has no factor.
        JsonElement inside = await ChallengeAsync(
            await caller.SendAsync(export, new { }, (KeyHeader, OperationKey))
        );
        Assert.Equal(
            "primary",
            inside.GetProperty("assurance").GetProperty("level").GetString()
        );
        Assert.Empty(await ZoneRowsAsync(host));

        await EnrollTotpAsync(caller, host);
        peer.Address = ZoneOutside;
        JsonElement outside = await ChallengeAsync(
            await caller.SendAsync(export, new { }, (KeyHeader, OperationKey))
        );

        JsonElement assurance = outside.GetProperty("assurance");
        Assert.Equal("multiFactor", assurance.GetProperty("level").GetString());
        Assert.Equal(
            300,
            assurance.GetProperty("maximumAgeSeconds").GetInt32()
        );
        Assert.Equal(["totp"], Strings(outside.GetProperty("methods")));
        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal("step_up", row.Point);
        Assert.Equal("require_multi_factor", row.Outcome);
    }

    [Theory]
    [InlineData(60, 60)]
    [InlineData(600, 300)]
    public async Task AFreshAgeAtTheChallengeShortensButNeverLengthensTheAction(
        int ruleSeconds,
        int expected
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartActionAccessAsync(
            host,
            projects,
            peer,
            ZoneRule(AccessOutcome.RequireFreshStepUp, AccessPoint.StepUp) with
            {
                StepUpMaximumAge = TimeSpan.FromSeconds(ruleSeconds),
            }
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await EnrollTotpAsync(caller, host);
        peer.Address = ZoneOutside;

        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync("/projects/" + id + "/delete", new { })
        );

        JsonElement assurance = challenge.GetProperty("assurance");
        Assert.Equal("multiFactor", assurance.GetProperty("level").GetString());
        Assert.Equal(
            expected,
            assurance.GetProperty("maximumAgeSeconds").GetInt32()
        );
    }

    [Fact]
    public async Task AFactorRuleGivesAnActionWithoutAssuranceTheRulesRequirement()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartActionAccessAsync(
            host,
            projects,
            peer,
            ZoneRule(AccessOutcome.RequireMultiFactor, AccessPoint.StepUp)
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await EnrollTotpAsync(caller, host);
        string rename = "/projects/" + id + "/rename";

        JsonElement inside = await ChallengeAsync(
            await caller.SendAsync(rename, new { name = "New" })
        );
        Assert.Equal(
            JsonValueKind.Null,
            inside.TryGetProperty("assurance", out JsonElement none)
                ? none.ValueKind
                : JsonValueKind.Null
        );

        peer.Address = ZoneOutside;
        JsonElement outside = await ChallengeAsync(
            await caller.SendAsync(rename, new { name = "New" })
        );

        JsonElement assurance = outside.GetProperty("assurance");
        Assert.Equal("multiFactor", assurance.GetProperty("level").GetString());
        Assert.Equal(["totp"], Strings(outside.GetProperty("methods")));
    }

    [Fact]
    public async Task AFactorRuleForAnAccountWithoutAFactorAnswersMfaSetupRequired()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartActionAccessAsync(
            host,
            projects,
            peer,
            ZoneRule(AccessOutcome.RequireMultiFactor, AccessPoint.StepUp)
        );
        ActionConfirmationFixture store = ActionStore(host);
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        peer.Address = ZoneOutside;

        Assert.Equal(
            "Authentication.MfaSetupRequired",
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/projects/" + id + "/rename",
                    new { name = "New" }
                ),
                HttpStatusCode.Forbidden
            )
        );

        Assert.Equal(0, await RowsAsync(store));
    }

    // ---- Verification ----------------------------------------------------

    [Fact]
    public async Task ADenyAtVerificationSpendsNoAttemptAndRedeemsNoProof()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartActionAccessAsync(
            host,
            projects,
            peer,
            ZoneRule(AccessOutcome.Deny, AccessPoint.StepUp)
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        host.State.Base.Clock.Advance();
        string proof = await TotpStepUpAsync(caller, host, secret);
        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync("/projects/" + id + "/delete", new { })
        );
        string challengeId = challenge.GetProperty("challengeId").GetString()!;
        peer.Address = ZoneOutside;

        // A wrong phrase and a proof: refused before either is read.
        Assert.Equal(
            AccessDenied,
            await EnvelopeAsync(
                await caller.SendAsync(
                    Verify,
                    new { challengeId, phrase = "wrong" },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.Forbidden
            )
        );
        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal("step_up", row.Point);

        peer.Address = ZoneInside;
        // No attempt was spent: the first mismatch leaves four of five.
        using (
            HttpResponseMessage miss = await caller.SendAsync(
                Verify,
                new { challengeId, phrase = "wrong" }
            )
        )
        {
            Assert.Equal(HttpStatusCode.BadRequest, miss.StatusCode);
            using var json = JsonDocument.Parse(
                await miss.Content.ReadAsStringAsync()
            );
            Assert.Equal(
                4,
                json.RootElement.GetProperty("error")
                    .GetProperty("attemptsLeft")
                    .GetInt32()
            );
        }
        // The same proof is still redeemable.
        Assert.NotEmpty(
            await TicketAsync(
                caller,
                challenge,
                "Billing API",
                (StepUpHeader, proof)
            )
        );
    }

    [Fact]
    public async Task AMissingGateAtVerificationAnswers503AndSpendsNothing()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var gate = new GateSwitch();
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartActionAccessAsync(
            host,
            projects,
            peer,
            ZoneRule(AccessOutcome.Deny, AccessPoint.StepUp),
            gate: gate
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        host.State.Base.Clock.Advance();
        string proof = await TotpStepUpAsync(caller, host, secret);
        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync("/projects/" + id + "/delete", new { })
        );
        string challengeId = challenge.GetProperty("challengeId").GetString()!;
        gate.Strip = true;

        Assert.Equal(
            AccessUnavailable,
            await EnvelopeAsync(
                await caller.SendAsync(
                    Verify,
                    new { challengeId, phrase = "wrong" },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.ServiceUnavailable
            )
        );

        gate.Strip = false;
        Assert.NotEmpty(
            await TicketAsync(
                caller,
                challenge,
                "Billing API",
                (StepUpHeader, proof)
            )
        );
    }

    [Fact]
    public async Task AnUnreadablePolicyAtVerificationAnswers503AndSpendsNothing()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var tenants = new UnreadableTenants { Readable = true };
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartActionAccessAsync(
            host,
            projects,
            peer,
            null,
            options => options.AllowTenantZones = true,
            more: services =>
                services.AddSingleton<IAccessTenantSnapshots>(tenants)
        );
        Guid id = projects.Add("Billing API", "team-a");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        host.State.Base.Clock.Advance();
        string proof = await TotpStepUpAsync(caller, host, secret);
        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync("/projects/" + id + "/delete", new { })
        );
        string challengeId = challenge.GetProperty("challengeId").GetString()!;
        tenants.Readable = false;

        Assert.Equal(
            AccessUnavailable,
            await EnvelopeAsync(
                await caller.SendAsync(
                    Verify,
                    new { challengeId, phrase = "wrong" },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.ServiceUnavailable
            )
        );

        tenants.Readable = true;
        Assert.NotEmpty(
            await TicketAsync(
                caller,
                challenge,
                "Billing API",
                (StepUpHeader, proof)
            )
        );
    }

    [Fact]
    public async Task AStricterOutcomeAtVerificationHoldsAProofToTheRaisedLevel()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartActionAccessAsync(
            host,
            projects,
            peer,
            ZoneRule(AccessOutcome.RequireMultiFactor, AccessPoint.StepUp)
        );
        Guid id = projects.Add("Billing API");
        // An account without a factor, so the host policy asks only Primary.
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string password = await PasswordProofAsync(caller);
        // Issued inside, where the action asks only Primary.
        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync(
                "/projects/" + id + "/export",
                new { },
                (KeyHeader, OperationKey)
            )
        );
        Assert.Equal(
            "primary",
            challenge.GetProperty("assurance").GetProperty("level").GetString()
        );
        object body = new
        {
            challengeId = challenge.GetProperty("challengeId").GetString(),
            phrase = "EXPORT Billing API",
        };
        peer.Address = ZoneOutside;

        // The session's own Primary login falls short of the level the rule
        // asks, and so does a Primary proof: spent, and answered as none.
        string unmet = await EnvelopeAsync(
            await caller.SendAsync(Verify, body),
            HttpStatusCode.Unauthorized
        );
        Assert.Contains(unmet, UnmetAges);
        Assert.Equal(
            unmet,
            await EnvelopeAsync(
                await caller.SendAsync(Verify, body, (StepUpHeader, password)),
                HttpStatusCode.Unauthorized
            )
        );
        // Inside, the action's own requirement is met by a Primary proof.
        peer.Address = ZoneInside;
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(Verify, body, (StepUpHeader, password)),
                HttpStatusCode.BadRequest
            )
        );
        password = await PasswordProofAsync(caller);
        Assert.NotEmpty(
            await TicketAsync(
                caller,
                challenge,
                "EXPORT Billing API",
                (StepUpHeader, password)
            )
        );
    }

    [Fact]
    public async Task AStricterOutcomeAtVerificationRaisesAnActionWithoutAssurance()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartActionAccessAsync(
            host,
            projects,
            peer,
            ZoneRule(AccessOutcome.RequireMultiFactor, AccessPoint.StepUp)
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        host.State.Base.Clock.Advance();
        string totp = await TotpStepUpAsync(caller, host, secret);
        // Issued inside: no requirement is stored.
        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync(
                "/projects/" + id + "/rename",
                new { name = "New" }
            )
        );
        Assert.False(
            challenge.TryGetProperty("assurance", out JsonElement stored)
                && stored.ValueKind != JsonValueKind.Null
        );
        object body = new
        {
            challengeId = challenge.GetProperty("challengeId").GetString(),
            phrase = (string?)null,
        };
        peer.Address = ZoneOutside;

        Assert.Contains(
            await EnvelopeAsync(
                await caller.SendAsync(Verify, body),
                HttpStatusCode.Unauthorized
            ),
            UnmetAges
        );
        Assert.NotEmpty(
            await TicketAsync(caller, challenge, null, (StepUpHeader, totp))
        );
    }

    [Fact]
    public async Task ATicketMintedBeforeADenyIsStillConsumed()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartActionAccessAsync(
            host,
            projects,
            peer,
            ZoneRule(AccessOutcome.Deny, AccessPoint.StepUp)
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        string path = "/projects/" + id + "/delete";
        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync(path, new { })
        );
        host.State.Base.Clock.Advance();
        string ticket = await TicketAsync(
            caller,
            challenge,
            "Billing API",
            (StepUpHeader, await TotpStepUpAsync(caller, host, secret))
        );
        peer.Address = ZoneOutside;

        // The zone now denies the step-up point, and the ticket still runs
        // the action: neither the filter's check nor the consume evaluates.
        using (
            HttpResponseMessage done = await caller.SendAsync(
                path,
                new { },
                (TicketHeader, ticket)
            )
        )
        {
            Assert.Equal(HttpStatusCode.NoContent, done.StatusCode);
        }

        Assert.Equal(1, projects.Effects);
        Assert.Empty(await ZoneRowsAsync(host));
    }

    // ---- The floor and the row of a factor outcome ------------------------

    [Fact]
    public async Task AFactorRuleRaisesTheFloorOfTheChallengeAndTheVerification()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var floors = new FloorProbe();
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartActionAccessAsync(
            host,
            projects,
            peer,
            ZoneRule(AccessOutcome.RequireFreshStepUp, AccessPoint.StepUp),
            floors: floors
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        string rename = "/projects/" + id + "/rename";
        host.State.Base.Clock.Advance();
        string totp = await TotpStepUpAsync(caller, host, secret);

        JsonElement inside = await ChallengeAsync(
            await caller.SendAsync(rename, new { name = "New" })
        );
        Assert.Null(floors.Of(rename));
        peer.Address = ZoneOutside;
        JsonElement outside = await ChallengeAsync(
            await caller.SendAsync(rename, new { name = "New" })
        );

        // Every later check of the request is held to the rule, the
        // challenge's and the verification's alike.
        var rule = new AssuranceRequirement(
            AuthenticationAssurance.MultiFactor,
            TimeSpan.FromMinutes(1)
        );
        Assert.Equal(rule, floors.Of(rename));
        Assert.NotEmpty(
            await TicketAsync(caller, outside, null, (StepUpHeader, totp))
        );
        Assert.Equal(rule, floors.Of(Verify));
        peer.Address = ZoneInside;
        Assert.NotEmpty(await TicketAsync(caller, inside, null));
        Assert.Null(floors.Of(Verify));
    }

    [Fact]
    public async Task AnUnwrittenRowIs503BeforeAChallengeOrAnAttemptAndNeverHidesADeny()
    {
        const string lab = "192.0.2.10";
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartActionAccessAsync(
            host,
            projects,
            peer,
            ZoneRule(AccessOutcome.RequireMultiFactor, AccessPoint.StepUp),
            LabDeny
        );
        ActionConfirmationFixture store = ActionStore(host);
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        host.State.Base.Clock.Advance();
        string proof = await TotpStepUpAsync(caller, host, secret);
        string path = "/projects/" + id + "/delete";
        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync(path, new { })
        );
        string challengeId = challenge.GetProperty("challengeId").GetString()!;
        var audit = (AuditProbe)host.Audit!;
        audit.Fail = true;
        peer.Address = ZoneOutside;

        // The factor outcome goes on only once its row is written.
        Assert.Equal(
            AccessUnavailable,
            await EnvelopeAsync(
                await caller.SendAsync(path, new { }),
                HttpStatusCode.ServiceUnavailable
            )
        );
        Assert.Equal(1, await RowsAsync(store));
        Assert.Equal(
            AccessUnavailable,
            await EnvelopeAsync(
                await caller.SendAsync(
                    Verify,
                    new { challengeId, phrase = "wrong" },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.ServiceUnavailable
            )
        );
        // A Deny is still a Deny, never a 500.
        peer.Address = lab;
        Assert.Equal(
            AccessDenied,
            await EnvelopeAsync(
                await caller.SendAsync(path, new { }),
                HttpStatusCode.Forbidden
            )
        );
        Assert.Equal(
            AccessDenied,
            await EnvelopeAsync(
                await caller.SendAsync(
                    Verify,
                    new { challengeId, phrase = "wrong" }
                ),
                HttpStatusCode.Forbidden
            )
        );

        audit.Fail = false;
        peer.Address = ZoneOutside;
        // No attempt was spent and the proof is still redeemable.
        using (
            HttpResponseMessage miss = await caller.SendAsync(
                Verify,
                new { challengeId, phrase = "wrong" }
            )
        )
        {
            Assert.Equal(HttpStatusCode.BadRequest, miss.StatusCode);
            using var json = JsonDocument.Parse(
                await miss.Content.ReadAsStringAsync()
            );
            Assert.Equal(
                4,
                json.RootElement.GetProperty("error")
                    .GetProperty("attemptsLeft")
                    .GetInt32()
            );
        }
        Assert.NotEmpty(
            await TicketAsync(
                caller,
                challenge,
                "Billing API",
                (StepUpHeader, proof)
            )
        );
    }

    // ---- The tenant of the action ----------------------------------------

    [Fact]
    public async Task TheChallengeEvaluatesTheTenantTheActionResolved()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var tenants = new CountingTenants();
        tenants.Set(
            "team-a",
            TenantPolicy("team-a", AccessOutcome.Deny, AccessPoint.StepUp)
        );
        // The product knows nothing of team-z for this subject: Resolve
        // admitted it, so it is not refused as a stranger.
        tenants.Set("team-z", TenantPolicy("team-z", null));
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartActionAccessAsync(
            host,
            projects,
            peer,
            null,
            options => options.AllowTenantZones = true,
            more: services =>
                services.AddSingleton<IAccessTenantSnapshots>(tenants)
        );
        Guid inTeam = projects.Add("Billing API", "team-a");
        Guid unknown = projects.Add("Other", "team-z");
        Guid plain = projects.Add("Plain");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await EnrollTotpAsync(caller, host);
        peer.Address = ZoneOutside;

        Assert.Equal(
            AccessDenied,
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/projects/" + inTeam + "/delete",
                    new { }
                ),
                HttpStatusCode.Forbidden
            )
        );
        await ChallengeAsync(
            await caller.SendAsync("/projects/" + unknown + "/delete", new { })
        );
        // No tenant and no selected context: only the host's rules apply.
        await ChallengeAsync(
            await caller.SendAsync("/projects/" + plain + "/delete", new { })
        );

        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal("step_up", row.Point);
        Assert.Equal("team-a", row.TenantId);
    }

    [Fact]
    public async Task VerificationEvaluatesTheTenantTheChallengeRecorded()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var tenants = new CountingTenants();
        tenants.Set(
            "team-a",
            TenantPolicy("team-a", AccessOutcome.Deny, AccessPoint.StepUp)
        );
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartActionAccessAsync(
            host,
            projects,
            peer,
            null,
            options => options.AllowTenantZones = true,
            more: services =>
                services.AddSingleton<IAccessTenantSnapshots>(tenants)
        );
        Guid id = projects.Add("Billing API", "team-a");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        host.State.Base.Clock.Advance();
        string proof = await TotpStepUpAsync(caller, host, secret);
        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync("/projects/" + id + "/delete", new { })
        );
        peer.Address = ZoneOutside;

        // Resolve does not run here: the tenant is the challenge row's.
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
                        phrase = "Billing API",
                    },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.Forbidden
            )
        );

        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal("team-a", row.TenantId);
        peer.Address = ZoneInside;
        Assert.NotEmpty(
            await TicketAsync(
                caller,
                challenge,
                "Billing API",
                (StepUpHeader, proof)
            )
        );
    }

    [Fact]
    public async Task AnActionWithoutATenantUsesTheSelectedContext()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var tenants = new CountingTenants();
        tenants.Set(
            "team-a",
            TenantPolicy("team-a", AccessOutcome.Deny, AccessPoint.StepUp)
        );
        await using var host = new HttpFixture();
        var projects = new Projects();
        IdentityFactsSource facts = Admitted(host);
        facts.Tenants["team-a"] = new AuthenticationTenantFacts(
            "team-a",
            ["admin"]
        );
        await StartActionAsync(
            host,
            app =>
            {
                app.MapTasselliSessionContext();
                app.UseTasselliActionConfirmation();
                MapProjects(app, projects);
            },
            facts: facts,
            more: services =>
            {
                services.AddSingleton<ISessionClaimsSource>(
                    new AssertionClaims()
                );
                services.AddTasselliSessionAssertions(options =>
                    options.Keys = [Key("k1", signing)]
                );
                services.AddSingleton<IAccessTenantSnapshots>(tenants);
                ZoneServices(host, peer, null, null, options =>
                    options.AllowTenantZones = true
                )(services);
            }
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await EnrollTotpAsync(caller, host);
        string path = "/projects/" + id + "/delete";
        peer.Address = ZoneOutside;

        // No context selected: nothing stands in for a tenant.
        await ChallengeAsync(await caller.SendAsync(path, new { }));
        peer.Address = ZoneInside;
        await SelectAsync(caller, "team-a");
        peer.Address = ZoneOutside;

        Assert.Equal(
            AccessDenied,
            await EnvelopeAsync(
                await caller.SendAsync(path, new { }),
                HttpStatusCode.Forbidden
            )
        );
        Assert.Equal("team-a", (await ZoneRowsAsync(host)).Single().TenantId);
    }

    // ---- Impersonation ---------------------------------------------------

    [Fact]
    public async Task ImpersonationIsRefusedBeforeTheAccessDecision()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        await StartImpersonationAsync(
            host,
            new Authorizer(),
            more: services =>
            {
                services.AddTasselliActionConfirmation();
                AddActionStore(services);
                ZoneServices(
                    host,
                    peer,
                    ZoneRule(AccessOutcome.Deny, AccessPoint.StepUp)
                )(services);
            },
            map: MapActionFixtures
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );
        peer.Address = ZoneOutside;

        // A Deny would be 403; the filter and the route refuse first.
        Assert.Equal(
            (HttpStatusCode.Conflict, ImpersonationActions.ActionConfirmation),
            await RefusalAsync(await caller.SendAsync("/ac/action", new { }))
        );
        Assert.Equal(
            (HttpStatusCode.Conflict, ImpersonationActions.ActionConfirmation),
            await RefusalAsync(
                await caller.SendAsync(
                    Verify,
                    new { challengeId = new string('a', 22) }
                )
            )
        );
    }

    // ---- Fixtures --------------------------------------------------------

    // The projects host with access: the office zone, the host rule if any
    // and the options.
    private static Task StartActionAccessAsync(
        HttpFixture host,
        Projects projects,
        AccessPeer peer,
        AccessRule? rule,
        Action<TasselliAccessOptions>? configure = null,
        GateSwitch? gate = null,
        Action<IServiceCollection>? more = null,
        FloorProbe? floors = null
    ) =>
        StartActionAsync(
            host,
            app =>
            {
                floors?.Map(app);
                MapGateSwitch(app, gate);
                app.UseTasselliActionConfirmation();
                MapProjects(app, projects);
            },
            more: services =>
            {
                more?.Invoke(services);
                ZoneServices(host, peer, rule, null, configure)(services);
            }
        );

    // The floor of the request's AuthenticationActorScope once the endpoint
    // answered, the last one by path: what a later assurance check of the
    // request is held to.
    private sealed class FloorProbe
    {
        private readonly Dictionary<string, AssuranceRequirement?> _seen = [];

        public AssuranceRequirement? Of(string path)
        {
            lock (_seen)
            {
                return _seen[path];
            }
        }

        public void Map(WebApplication app) =>
            app.Use(
                async (http, next) =>
                {
                    await next(http);
                    AssuranceRequirement? floor = http
                        .RequestServices.GetRequiredService<AuthenticationActorScope>()
                        .Floor;
                    lock (_seen)
                    {
                        _seen[http.Request.Path.Value!] = floor;
                    }
                }
            );
    }

    // A tenant policy source that cannot be read, until it can.
    private sealed class UnreadableTenants : IAccessTenantSnapshots
    {
        public bool Readable { get; set; }

        public int Reads { get; private set; }

        public ValueTask<AccessTenantSnapshot?> GetAsync(
            string tenantId,
            CancellationToken cancellationToken
        )
        {
            Reads++;
            return Readable
                ? ValueTask.FromResult<AccessTenantSnapshot?>(
                    TenantPolicy(tenantId, null)
                )
                : throw new InvalidOperationException(
                    "The tenant policy cannot be read."
                );
        }
    }
}
