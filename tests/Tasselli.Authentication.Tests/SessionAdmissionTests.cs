using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

public sealed class SessionAdmissionTests
{
    [Fact]
    public async Task StrongerLoginPolicyPreservesExistingSessionsButRejectsNewPrimaryProofs()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant existing = await f.LoginAsync();
        f.Principals.Policy = f.Principals.Policy with
        {
            LoginRequiredAssurance = AuthenticationAssurance.MultiFactor,
        };
        await f.Sessions.AuthenticateAsync(
            existing.AccessToken,
            f.Client(existing)
        );
        await f.Sessions.RefreshAsync(
            existing.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(existing)
        );
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.LoginAsync(
                f.Base.Subject,
                proof.Token,
                InteractiveSessionService.NewRequestId(),
                client
            )
        );
    }

    [Theory]
    [InlineData(AuthenticationAssurance.Primary, false, false)]
    [InlineData(AuthenticationAssurance.MultiFactor, false, true)]
    [InlineData(AuthenticationAssurance.PhishingResistant, false, true)]
    [InlineData(AuthenticationAssurance.Recovery, false, false)]
    [InlineData(AuthenticationAssurance.Recovery, true, true)]
    public void RecoveryAdmissionIsExplicitAndNeverPromoted(
        AuthenticationAssurance assurance,
        bool recovery,
        bool allowed
    )
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var proof = new SessionAuthentication(
            new("cloud", TestUserIds.Of("user")),
            assurance == AuthenticationAssurance.Recovery
                ? StrongAuthenticationMethods.Recovery
                : StrongAuthenticationMethods.Totp,
            assurance,
            now,
            0,
            0
        );
        var policy = new SessionPolicy(
            AuthenticationAssurance.Primary,
            StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Recovery,
            TimeSpan.FromDays(1)
        )
        {
            LoginRequiredAssurance = AuthenticationAssurance.MultiFactor,
            AllowRecoverySessions = recovery,
        };
        if (allowed)
        {
            SessionRules.RequireLoginPolicy(proof, policy, now);
        }
        else
        {
            Assert.Throws<StrongAuthenticationException>(() =>
                SessionRules.RequireLoginPolicy(proof, policy, now)
            );
        }
    }
}
