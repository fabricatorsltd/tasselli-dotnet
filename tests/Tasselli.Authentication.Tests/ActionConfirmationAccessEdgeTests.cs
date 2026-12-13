using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// The edges of the StepUp point of an action confirmation: what its
// refusals say and what its met factor writes.
public sealed partial class SessionHttpTests
{
    [Fact]
    public async Task ADenyAtTheChallengeSaysTheRequestIsNotAllowed()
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
        peer.Address = ZoneOutside;

        Assert.Equal(
            "The request is not allowed.",
            await DescriptionAsync(
                await caller.SendAsync(
                    "/projects/" + id + "/rename",
                    new { name = "New" }
                ),
                HttpStatusCode.Forbidden
            )
        );
    }

    [Fact]
    public async Task AHostPolicyThatDeniesTheRaisedActionSaysTheRequestIsNotAllowed()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var denial = new StepUpDenial();
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartActionAccessAsync(
            host,
            projects,
            peer,
            ZoneRule(AccessOutcome.RequireMultiFactor, AccessPoint.StepUp),
            more: services =>
                services.AddScoped<IStrongAuthenticationAuthority>(
                    provider => new DenyingAuthority(
                        ActivatorUtilities.CreateInstance<TasselliHttpAuthenticationAuthority>(
                            provider
                        ),
                        denial
                    )
                )
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await EnrollTotpAsync(caller, host);
        peer.Address = ZoneOutside;
        denial.On = true;

        // Rename asks for nothing: the rule's factor makes the host's step-up
        // policy apply, and the host refuses it.
        (HttpStatusCode status, string? code, string? description) =
            await ErrorOfAsync(
                await caller.SendAsync(
                    "/projects/" + id + "/rename",
                    new { name = "New" }
                )
            );
        Assert.Equal(
            (
                HttpStatusCode.Forbidden,
                "Authentication.AccessDenied",
                "The request is not allowed."
            ),
            (status, code, description)
        );
    }

    [Fact]
    public async Task AnAllowAtTheChallengeLeavesAnActionWithoutAssuranceToItself()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        var denial = new StepUpDenial();
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartActionAccessAsync(
            host,
            projects,
            peer,
            ZoneRule(AccessOutcome.RequireMultiFactor, AccessPoint.StepUp),
            more: services =>
                services.AddScoped<IStrongAuthenticationAuthority>(
                    provider => new DenyingAuthority(
                        ActivatorUtilities.CreateInstance<TasselliHttpAuthenticationAuthority>(
                            provider
                        ),
                        denial
                    )
                )
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        denial.On = true;

        // Inside the zone the rule raises nothing, so the host's step-up
        // policy, which would refuse, is never asked.
        await ChallengeAsync(
            await caller.SendAsync(
                "/projects/" + id + "/rename",
                new { name = "New" }
            )
        );
    }

    [Fact]
    public async Task AFactorRuleOnAnActionWithoutAssuranceIsNotMetByAnElevation()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartActionAsync(
            host,
            app =>
            {
                app.UseTasselliActionConfirmation();
                MapProjects(app, projects);
            },
            identity: options =>
                options.ElevationLifetime = TimeSpan.FromMinutes(5),
            more: ZoneServices(
                host,
                peer,
                ZoneRule(AccessOutcome.RequireMultiFactor, AccessPoint.StepUp)
            )
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        host.State.Base.Clock.Advance();
        await ElevateAsync(caller, await TotpStepUpAsync(caller, host, secret));
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(1));
        peer.Address = ZoneOutside;

        // Rename allows no elevation: the factor the rule raises it to needs
        // a proof, which the open window does not stand in for.
        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync(
                "/projects/" + id + "/rename",
                new { name = "New" }
            )
        );
        Assert.Equal(
            "Authentication.StepUpRequired",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Verify,
                    new
                    {
                        challengeId = challenge
                            .GetProperty("challengeId")
                            .GetString(),
                        phrase = (string?)null,
                    }
                ),
                HttpStatusCode.Unauthorized
            )
        );
    }

    [Fact]
    public async Task AHostsOwnEvaluatorReadsNoTenantFactsAtTheChallenge()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartActionAsync(
            host,
            app =>
            {
                app.UseTasselliActionConfirmation();
                MapProjects(app, projects);
            },
            more: services =>
            {
                ZoneServices(host, peer, null)(services);
                services.AddSingleton<IAccessPolicyEvaluator>(
                    new HostRecordingEvaluator()
                );
                services.AddSingleton<IAuthenticationFactsSource>(
                    new FailingTenantFacts(Admitted(host))
                );
            }
        );
        Guid id = projects.Add("Billing API", "team-a");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        // The evaluator is given no tenant, so the tenant source, which is
        // down, is never asked.
        await ChallengeAsync(
            await caller.SendAsync(
                "/projects/" + id + "/rename",
                new { name = "New" }
            )
        );
    }

    [Fact]
    public async Task AMetFactorAtTheChallengeIsWrittenOncePerHour()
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
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        peer.Address = ZoneOutside;

        for (int attempt = 0; attempt < 2; attempt++)
        {
            await ChallengeAsync(
                await caller.SendAsync(
                    "/projects/" + id + "/rename",
                    new { name = "New" }
                )
            );
        }

        AccessEvaluation row = Assert.Single(await ZoneRowsAsync(host));
        Assert.Equal("require_multi_factor", row.Outcome);
    }

    private static async Task<(
        HttpStatusCode Status,
        string? Code,
        string? Description
    )> ErrorOfAsync(HttpResponseMessage response)
    {
        using (response)
        {
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            JsonElement error = json.RootElement.GetProperty("error");
            return (
                response.StatusCode,
                error.GetProperty("code").GetString(),
                error.GetProperty("description").GetString()
            );
        }
    }

    private sealed class StepUpDenial
    {
        public bool On { get; set; }
    }

    // The host's authority, which refuses the step-up policy once told to.
    private sealed class DenyingAuthority(
        IStrongAuthenticationAuthority inner,
        StepUpDenial denial
    ) : IStrongAuthenticationAuthority
    {
        public Task<AuthenticationActor> GetActorAsync(
            CancellationToken cancellationToken
        ) => inner.GetActorAsync(cancellationToken);

        public Task<AuthenticationPolicy> AuthorizeAsync(
            AuthenticationActor actor,
            AuthenticationSubject? subject,
            AuthenticationOperation operation,
            CancellationToken cancellationToken
        ) =>
            denial.On && operation == AuthenticationOperation.StepUp
                ? Task.FromException<AuthenticationPolicy>(
                    new StrongAuthenticationException(
                        "Authentication.AccessDenied"
                    )
                )
                : inner.AuthorizeAsync(
                    actor,
                    subject,
                    operation,
                    cancellationToken
                );
    }
}
