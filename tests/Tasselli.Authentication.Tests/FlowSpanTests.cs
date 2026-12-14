using System.Diagnostics;
using System.Net;
using System.Text.Json;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

// The login, refresh, step-up and erasure spans: each flow runs through its
// real services and stores, every span appears once with its outcome, and no
// tag, name or status carries the subject, session, login or credentials.
[Collection(FlowSpanCollection.Name)]
public sealed class FlowSpanTests
{
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(5);

    [Fact]
    public async Task LoginAndRefreshSpansCarryOutcomesAndNoIdentity()
    {
        using var spans = new FlowSpans();
        await using LoginHost host = await LoginHost.StartAsync();
        string secret = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        using HttpResponseMessage refused = await client.LoginAsync(
            password: "not the password"
        );
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        using HttpResponseMessage first = await client.LoginAsync();
        JsonElement prompt = await LoginHost.ValueAsync(first);
        string continuation = prompt.GetProperty("continuation").GetString()!;
        string requestId = InteractiveSessionService.NewRequestId();
        using HttpResponseMessage wrong = await client.SecondFactorAsync(
            "totp",
            continuation,
            host.Code(secret, -20),
            requestId
        );
        Assert.Equal(HttpStatusCode.BadRequest, wrong.StatusCode);
        using HttpResponseMessage right = await client.SecondFactorAsync(
            "totp",
            continuation,
            host.Code(secret),
            requestId
        );
        JsonElement signedIn = await LoginHost.ValueAsync(right);
        client.Remember(signedIn);
        await client.RefreshedAsync();

        spans.AssertSpans(
            "tasselli.authentication.login",
            4,
            ("tasselli.login.step", "primary"),
            ("tasselli.login.method", "Password"),
            ("tasselli.login.outcome", "second_factor_required"),
            ("tasselli.login.step", "second_factor"),
            ("tasselli.login.factor", "Totp"),
            ("tasselli.login.outcome", "signed_in"),
            ("tasselli.error.code", "Authentication.InvalidCredentials"),
            ("tasselli.error.code", "Authentication.InvalidProof")
        );
        Activity[] failed =
        [
            .. spans
                .Named("tasselli.authentication.login")
                .Where(span => span.Status == ActivityStatusCode.Error),
        ];
        Assert.Equal(2, failed.Length);
        Assert.All(failed, span =>
            Assert.Equal(
                "StrongAuthenticationException",
                spans.Tag(span, "error.type")
            )
        );
        spans.AssertSpans(
            "tasselli.authentication.refresh",
            1,
            ("tasselli.refresh.outcome", "refreshed")
        );
        string session = signedIn
            .GetProperty("session")
            .GetProperty("id")
            .GetString()!;
        spans.AssertClean([
            LoginHostDefaults.Login,
            session,
            Guid.Parse(session).ToString("N"),
            secret,
            PasswordFixture.Password,
            "not the password",
            .. FlowSpans.Forms(host.F.Subject.UserId),
            .. client.Cookies.Values,
            client.Csrf,
            "127.0.0.1",
            "::1",
        ]);
    }

    [Fact]
    public async Task StepUpSpansCoverTheProofAndTheElevation()
    {
        using var spans = new FlowSpans();
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        f.Principals.Policy = f.Principals.Policy with
        {
            ElevationLifetime = Window,
        };
        TotpEnrollment totp = await f.Base.EnrollTotpAsync();
        SessionGrant grant = await f.LoginAsync();
        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.MultiFactor,
            MaximumAuthenticationAge = TimeSpan.FromMinutes(10),
            AllowStepUpFromExistingSession = true,
        };
        f.Base.Clock.Advance(TimeSpan.FromSeconds(450));
        grant = await f.Sessions.RefreshAsync(
            grant.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(grant)
        );
        SessionState session = (
            await f.Sessions.AuthenticateAsync(
                grant.AccessToken,
                f.Client(grant)
            )
        ).Session;
        f.Base.Authority.Actor = new(
            session.Authentication.Subject,
            grant.Binding,
            session.Authentication.AuthenticatedAt,
            session.Authentication.Assurance,
            session.Authentication.SecurityVersion
        )
        {
            Elevation = session.Elevation,
        };
        f.Base.Clock.Advance();
        AuthenticationOptions challenge =
            await f.Base.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp
            );
        string proof = (
            await f.Base.Service.CompleteVerificationAsync(
                challenge.ChallengeId,
                f.Base.Code(totp.SharedSecret)
            )
        ).Token;
        await f.Sessions.ElevateAsync(
            grant.AccessToken,
            f.Client(grant),
            proof
        );

        spans.AssertSpans(
            "tasselli.authentication.step_up",
            2,
            ("tasselli.step_up.phase", "verify"),
            ("tasselli.step_up.phase", "elevate"),
            ("tasselli.step_up.method", "Totp"),
            ("tasselli.step_up.assurance", "MultiFactor")
        );
        spans.AssertSpans("tasselli.authentication.refresh", 1);
        spans.AssertClean([
            totp.SharedSecret,
            proof,
            grant.AccessToken,
            grant.RefreshToken,
            grant.Binding,
            session.Id.ToString("D"),
            session.Id.ToString("N"),
            .. FlowSpans.Forms(f.Base.Subject.UserId),
        ]);
    }

    [Fact]
    public async Task AnErasureSpanCarriesTheStatusAndCountsOnly()
    {
        using var spans = new FlowSpans();
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        var subject = new AuthenticationSubject(
            "cloud",
            TestUserIds.Of("erased-subject")
        );

        SubjectErasureReport report = await h.Eraser()
            .EraseAsync(new(subject, "staff-1"), default);
        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        SubjectErasureReport refused = await h.Eraser()
            .EraseAsync(
                new(subject, "staff-1") { Logins = [new string('x', 300)] },
                default
            );
        Assert.Equal(SubjectErasureStatus.Refused, refused.Status);

        spans.AssertSpans(
            "tasselli.authentication.erasure",
            2,
            ("tasselli.erasure.kind", "subject"),
            ("tasselli.erasure.status", "completed"),
            ("tasselli.erasure.status", "refused"),
            ("tasselli.erasure.error_code", "Erasure.InvalidRequest")
        );
        spans.AssertClean([
            "staff-1",
            report.ErasureId.ToString("D"),
            report.ErasureId.ToString("N"),
            .. FlowSpans.Forms(subject.UserId),
        ]);
    }
}
