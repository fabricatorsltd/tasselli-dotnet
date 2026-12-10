using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class ReauthenticationTests
{
    [Fact]
    public Task PrimaryProofPreservesExistingSessions() =>
        PrimaryProofAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresPrimaryProofPreservesSessionsAndHasOneWinner() =>
        PrimaryProofAsync(true);

    [Theory]
    [InlineData("credential")]
    [InlineData("session")]
    [InlineData("security")]
    [InlineData("mfa-policy")]
    [InlineData("provider-mfa-claim")]
    [InlineData("stale")]
    public async Task PrimaryProofRequiresFreshTrustedIdentityAndCurrentEpochs(
        string failure
    )
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        await f.LoginAsync();
        switch (failure)
        {
            case "security":
                f.Base.Authority.Actor = f.Base.Authority.Actor with
                {
                    SecurityVersion = 1,
                };
                break;
            case "mfa-policy":
                f.Base.Authority.Policy = f.Base.Authority.Policy with
                {
                    RequiredAssurance = AuthenticationAssurance.MultiFactor,
                };
                break;
            case "provider-mfa-claim":
                f.Base.Authority.Actor = f.Base.Authority.Actor with
                {
                    Assurance = AuthenticationAssurance.MultiFactor,
                };
                break;
            case "stale":
                f.Base.Clock.Advance(TimeSpan.FromHours(1));
                break;
        }
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Primary.CompletePrimaryStepUpAsync(
                failure == "credential" ? 1 : 0,
                failure == "session" ? 1 : 0
            )
        );
        Assert.Empty(
            (await f.Base.Store.ReadAsync(f.Base.Subject, default))!.Completions
        );
    }

    [Fact]
    public async Task PrimaryProofNeedsThePrimaryMethodInThePolicy()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        await f.LoginAsync();
        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            Methods =
                f.Base.Authority.Policy.Methods
                & ~StrongAuthenticationMethods.Primary,
        };

        StrongAuthenticationException refused =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Primary.CompletePrimaryStepUpAsync(0, 0)
            );

        Assert.Equal("Authentication.MethodUnavailable", refused.Code);
        Assert.Empty(
            (await f.Base.Store.ReadAsync(f.Base.Subject, default))!.Completions
        );
    }

    [Fact]
    public async Task ProofRetainsProviderTimeAndRechecksTightenedFreshnessAtRedemption()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        await f.LoginAsync();
        DateTimeOffset providerTime = f.Base.Clock.GetUtcNow();
        f.Base.Clock.Advance(TimeSpan.FromMinutes(1));
        AuthenticationTicket proof = await f.Primary.CompletePrimaryStepUpAsync(
            0,
            0
        );
        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            MaximumAuthenticationAge = TimeSpan.FromSeconds(30),
        };
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Primary.RedeemAsync(
                proof.Token,
                f.Base.Subject,
                AuthenticationPurpose.StepUp
            )
        );
        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            MaximumAuthenticationAge = TimeSpan.FromMinutes(10),
        };
        VerifiedAuthentication verified = await f.Primary.RedeemAsync(
            proof.Token,
            f.Base.Subject,
            AuthenticationPurpose.StepUp
        );
        Assert.Equal(providerTime, verified.AuthenticatedAt);
    }

    [Fact]
    public async Task StepUpProofCannotBeUsedForLoginOrAnotherSession()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant caller = await f.LoginAsync();
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            SessionBinding = caller.Binding,
        };
        AuthenticationTicket proof = await f.Primary.CompletePrimaryStepUpAsync(
            0,
            0
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Primary.RedeemAsync(
                proof.Token,
                f.Base.Subject,
                AuthenticationPurpose.Login
            )
        );
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            SessionBinding = "another-session",
        };
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Primary.RedeemAsync(
                proof.Token,
                f.Base.Subject,
                AuthenticationPurpose.StepUp
            )
        );
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            SessionBinding = caller.Binding,
        };
        await f.Primary.RedeemAsync(
            proof.Token,
            f.Base.Subject,
            AuthenticationPurpose.StepUp
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AValidOldSessionCanRenewThroughTotpOnlyWithExplicitPolicy(
        bool allow
    )
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        TotpEnrollment factor = await f.EnrollTotpAsync();
        f.Authority.Policy = f.Authority.Policy with
        {
            AllowStepUpFromExistingSession = allow,
        };
        f.Clock.Advance(TimeSpan.FromHours(1));
        if (!allow)
        {
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Service.BeginVerificationAsync(
                    StrongAuthenticationMethods.Totp
                )
            );
            return;
        }
        AuthenticationOptions challenge =
            await f.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp
            );
        AuthenticationTicket ticket = await f.Service.CompleteVerificationAsync(
            challenge.ChallengeId,
            f.Code(factor.SharedSecret)
        );
        VerifiedAuthentication proof = await f.Service.RedeemAsync(
            ticket.Token,
            f.Subject,
            AuthenticationPurpose.StepUp
        );
        Assert.Equal(f.Clock.GetUtcNow(), proof.AuthenticatedAt);
        Assert.Equal(AuthenticationAssurance.MultiFactor, proof.Assurance);
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Service.BeginTotpEnrollmentAsync("another")
        );
    }

    [Theory]
    [InlineData("revoked")]
    [InlineData("recovery")]
    [InlineData("future")]
    [InlineData("missing-time")]
    public async Task ExistingSessionOptInDoesNotAdmitInvalidActors(
        string failure
    )
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        await f.EnrollTotpAsync();
        f.Authority.Policy = f.Authority.Policy with
        {
            AllowStepUpFromExistingSession = true,
        };
        f.Authority.Actor = f.Authority.Actor with
        {
            SecurityVersion = failure == "revoked" ? 1 : 0,
            Assurance =
                failure == "recovery"
                    ? AuthenticationAssurance.Recovery
                    : AuthenticationAssurance.Primary,
            AuthenticatedAt = failure switch
            {
                "future" => f.Clock.GetUtcNow().AddHours(1),
                "missing-time" => null,
                _ => f.Clock.GetUtcNow().AddHours(-1),
            },
        };
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Service.BeginVerificationAsync(StrongAuthenticationMethods.Totp)
        );
    }

    [Fact]
    public Task AuditFailureRollsBackPrimaryProof() => AuditFailureAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAuditFailureRollsBackPrimaryProof() =>
        AuditFailureAsync(true);

    private static async Task AuditFailureAsync(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        await f.LoginAsync();
        f.Base.Failure.Enabled = true;
        await Assert.ThrowsAnyAsync<Exception>(() =>
            f.Primary.CompletePrimaryStepUpAsync(0, 0)
        );
        f.Base.Failure.Enabled = false;
        Assert.Empty(
            (await f.Base.Store.ReadAsync(f.Base.Subject, default))!.Completions
        );
    }

    private static async Task PrimaryProofAsync(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        SessionGrant caller = await f.LoginAsync();
        SessionGrant other = await f.LoginAsync(SessionProfile.Native);
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            SessionBinding = caller.Binding,
        };
        AuthenticationTicket ticket =
            await f.Primary.CompletePrimaryStepUpAsync(0, 0);
        async Task<bool> RedeemAsync()
        {
            try
            {
                await f.Primary.RedeemAsync(
                    ticket.Token,
                    f.Base.Subject,
                    AuthenticationPurpose.StepUp
                );
                return true;
            }
            catch (StrongAuthenticationException)
            {
                return false;
            }
        }
        bool[] results = await Task.WhenAll(
            Task.Run(RedeemAsync),
            Task.Run(RedeemAsync)
        );
        Assert.Single(results, success => success);
        await f.Sessions.AuthenticateAsync(
            caller.AccessToken,
            f.Client(caller)
        );
        await f.Sessions.AuthenticateAsync(other.AccessToken, f.Client(other));
        await f.Sessions.RefreshAsync(
            caller.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(caller)
        );
        await f.Sessions.RefreshAsync(
            other.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(other)
        );
        await using StrongAuthenticationTests.AuthenticationContext db =
            f.Base.Factory.CreateDbContext();
        Assert.True(await db.Set<AuthenticationAuditRecord>().AnyAsync());
    }
}
