using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

public sealed class SessionPolicyTests
{
    [Fact]
    public async Task APolicyTightenedDuringRevocationCannotBeBypassedByTheManagementDefault()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant caller = await f.LoginAsync();
        SessionGrant other = await f.LoginAsync();
        var sessions = new InteractiveSessionService(
            f.Base.Store,
            new TighteningPrincipalSource(f.Principals),
            Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            f.Base.Clock
        );
        StrongAuthenticationException failure =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                sessions.RevokeOtherSessionsAsync(
                    caller.AccessToken,
                    f.Client(caller)
                )
            );
        Assert.Equal("Authentication.ReauthenticationRequired", failure.Code);
        await f.Sessions.AuthenticateAsync(other.AccessToken, f.Client(other));
    }

    [Fact]
    public Task RoutineFactorChangesPreserveSessionsAndFencePendingProofs() =>
        MaintenanceAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresRoutineFactorChangesPreserveSessions() =>
        MaintenanceAsync(true);

    [Fact]
    public Task OtherSessionRevocationKeepsCallerAndOtherUsers() =>
        OtherSessionsAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresOtherSessionRevocationKeepsCaller() =>
        OtherSessionsAsync(true);

    [Fact]
    public async Task RevocationHasExplicitAssuranceFreshnessAndPermissionPolicy()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant caller = await f.LoginAsync();
        SessionGrant other = await f.LoginAsync();
        f.Principals.Policy = f.Principals.Policy with
        {
            Revocation = new(
                AuthenticationAssurance.MultiFactor,
                TimeSpan.FromMinutes(10)
            ),
        };
        StrongAuthenticationException missingMfa =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Sessions.RevokeOtherSessionsAsync(
                    caller.AccessToken,
                    f.Client(caller)
                )
            );
        Assert.Equal("Authentication.StepUpRequired", missingMfa.Code);
        f.Principals.Policy = f.Principals.Policy with
        {
            Revocation = new(
                AuthenticationAssurance.Primary,
                TimeSpan.FromMinutes(1)
            ),
        };
        f.Base.Clock.Advance(TimeSpan.FromMinutes(2));
        StrongAuthenticationException stale =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Sessions.RevokeOtherSessionsAsync(
                    caller.AccessToken,
                    f.Client(caller)
                )
            );
        Assert.Equal("Authentication.StepUpRequired", stale.Code);
        f.Principals.Policy = f.Principals.Policy with
        {
            Revocation = new(
                AuthenticationAssurance.Primary,
                TimeSpan.FromMinutes(10),
                false,
                false,
                false
            ),
        };
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.RevokeOtherSessionsAsync(
                caller.AccessToken,
                f.Client(caller)
            )
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.RevokeAsync(
                caller.AccessToken,
                f.Client(caller),
                other.Session.Id
            )
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.RevokeAsync(
                caller.AccessToken,
                f.Client(caller),
                all: true
            )
        );
        await f.Sessions.AuthenticateAsync(other.AccessToken, f.Client(other));
        // Ending one's own session remains possible after management admission expires.
        await f.Sessions.LogoutAsync(caller.RefreshToken, f.Client(caller));
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(caller.AccessToken, f.Client(caller))
        );
    }

    [Fact]
    public Task OtherSessionRevocationRollsBackWithAuditFailure() =>
        RollbackAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresOtherSessionRevocationRollsBackWithAuditFailure() =>
        RollbackAsync(true);

    [Fact]
    public async Task FactorManagementFreshnessAndExplicitGlobalEffectAreEnforced()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant caller = await f.LoginAsync();
        UseActor(f, caller);
        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            MaximumAuthenticationAge = TimeSpan.FromSeconds(10),
        };
        f.Base.Clock.Advance(TimeSpan.FromSeconds(11));
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Base.EnrollTotpAsync()
        );
        Assert.Null(
            (await f.Base.Store.ReadAsync(f.Base.Subject, default))!.Totp
        );
        await f.Sessions.AuthenticateAsync(
            caller.AccessToken,
            f.Client(caller)
        );
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            AuthenticatedAt = f.Base.Clock.GetUtcNow(),
        };
        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            SessionEffect = FactorChangeSessionEffect.RevokeAll,
        };
        await f.Base.EnrollTotpAsync();
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(caller.AccessToken, f.Client(caller))
        );
    }

    private static async Task MaintenanceAsync(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        SessionGrant caller = await f.LoginAsync();
        SessionGrant other = await f.LoginAsync(SessionProfile.Native);
        SessionClient pending = f.NewClient();
        AuthenticationTicket pendingProof = await f.ProofAsync(pending);
        UseActor(f, caller);
        TotpEnrollment factor = await f.Base.EnrollTotpAsync();
        AuthenticationAccount account = (
            await f.Base.Store.ReadAsync(f.Base.Subject, default)
        )!;
        Assert.Equal(0, account.SecurityVersion);
        Assert.Equal(1, account.CredentialVersion);
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.LoginAsync(
                f.Base.Subject,
                pendingProof.Token,
                InteractiveSessionService.NewRequestId(),
                pending
            )
        );
        await f.Base.ElevateAsync(factor.SharedSecret);
        string[] oldCodes =
        [
            .. await f.Base.Service.RegenerateRecoveryCodesAsync(),
        ];
        f.Base.Clock.Advance();
        AuthenticationOptions staleChallenge =
            await f.Base.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp
            );
        string[] newCodes =
        [
            .. await f.Base.Service.RegenerateRecoveryCodesAsync(),
        ];
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Base.Service.CompleteVerificationAsync(
                staleChallenge.ChallengeId,
                f.Base.Code(factor.SharedSecret)
            )
        );
        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.Recovery,
        };
        AuthenticationOptions recovery =
            await f.Base.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Recovery
            );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Base.Service.CompleteVerificationAsync(
                recovery.ChallengeId,
                oldCodes[0]
            )
        );
        recovery = await f.Base.Service.BeginVerificationAsync(
            StrongAuthenticationMethods.Recovery
        );
        await f.Base.Service.CompleteVerificationAsync(
            recovery.ChallengeId,
            newCodes[0]
        );
        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            RequireEnrolledFactor = false,
            RequiredAssurance = AuthenticationAssurance.MultiFactor,
        };
        string id = (await f.Base.Service.ListFactorsAsync()).Single().Id;
        await f.Base.Service.RemoveFactorAsync(id);
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Base.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp
            )
        );
        foreach (SessionGrant grant in new[] { caller, other })
        {
            SessionIdentity current = await f.Sessions.AuthenticateAsync(
                grant.AccessToken,
                f.Client(grant)
            );
            SessionGrant renewed = await f.Sessions.RefreshAsync(
                grant.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                f.Client(grant)
            );
            Assert.Equal(
                grant.Session.Authentication,
                current.Session.Authentication
            );
            Assert.Equal(
                grant.Session.Authentication,
                renewed.Session.Authentication
            );
        }
    }

    private static async Task OtherSessionsAsync(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        SessionGrant caller = await f.LoginAsync();
        SessionGrant other = await f.LoginAsync(SessionProfile.Native);
        var foreignSubject = new AuthenticationSubject(
            "cloud",
            TestUserIds.Of("another-user")
        );
        var foreignClient = new SessionClient(
            SessionProfile.Native,
            "ios",
            AuthenticationRules.Token()
        );
        f.Base.Authority.Actor = new(
            foreignSubject,
            foreignClient.Binding,
            f.Base.Clock.GetUtcNow(),
            AuthenticationAssurance.Primary,
            0
        );
        AuthenticationTicket foreignProof =
            await f.Primary.CompletePrimaryLoginAsync();
        var foreignSessions = new InteractiveSessionService(
            f.Base.Store,
            new SessionPrincipalSource(foreignSubject),
            Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            f.Base.Clock
        );
        SessionGrant foreign = await foreignSessions.LoginAsync(
            foreignSubject,
            foreignProof.Token,
            InteractiveSessionService.NewRequestId(),
            foreignClient
        );
        UseActor(f, caller);
        SessionClient pending = f.NewClient();
        AuthenticationTicket pendingProof = await f.ProofAsync(pending);
        await f.Sessions.RevokeOtherSessionsAsync(
            caller.AccessToken,
            f.Client(caller)
        );
        await f.Sessions.AuthenticateAsync(
            caller.AccessToken,
            f.Client(caller)
        );
        await f.Sessions.RefreshAsync(
            caller.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(caller)
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(other.AccessToken, f.Client(other))
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.RefreshAsync(
                other.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                f.Client(other)
            )
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.LoginAsync(
                f.Base.Subject,
                pendingProof.Token,
                InteractiveSessionService.NewRequestId(),
                pending
            )
        );
        await foreignSessions.AuthenticateAsync(
            foreign.AccessToken,
            new(
                foreign.Session.Profile,
                foreign.Session.ClientId,
                foreign.Binding
            )
        );
        Assert.Equal(
            0,
            (
                await f.Base.Store.ReadAsync(f.Base.Subject, default)
            )!.SessionVersion
        );
    }

    private static async Task RollbackAsync(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        SessionGrant caller = await f.LoginAsync();
        SessionGrant other = await f.LoginAsync();
        f.Base.Failure.Enabled = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            f.Sessions.RevokeOtherSessionsAsync(
                caller.AccessToken,
                f.Client(caller)
            )
        );
        f.Base.Failure.Enabled = false;
        await f.Sessions.AuthenticateAsync(
            caller.AccessToken,
            f.Client(caller)
        );
        await f.Sessions.AuthenticateAsync(other.AccessToken, f.Client(other));
        UseActor(f, caller);
        f.Base.Failure.Enabled = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            f.Base.EnrollTotpAsync()
        );
        f.Base.Failure.Enabled = false;
        AuthenticationAccount account = (
            await f.Base.Store.ReadAsync(f.Base.Subject, default)
        )!;
        Assert.Equal(0, account.CredentialVersion);
        Assert.Null(account.Totp);
    }

    private static void UseActor(SessionFixture f, SessionGrant grant) =>
        f.Base.Authority.Actor = new(
            f.Base.Subject,
            grant.Binding,
            grant.Session.Authentication.AuthenticatedAt,
            grant.Session.Authentication.Assurance,
            grant.Session.Authentication.SecurityVersion
        );

    private sealed class TighteningPrincipalSource(
        ISessionPrincipalSource inner
    ) : ISessionPrincipalSource
    {
        private int _calls;

        public async Task<SessionPrincipal?> ResolveAsync(
            AuthenticationSubject subject,
            string applicationId,
            CancellationToken cancellationToken
        )
        {
            SessionPrincipal? principal = await inner.ResolveAsync(
                subject,
                applicationId,
                cancellationToken
            );
            return principal is null || Interlocked.Increment(ref _calls) == 1
                ? principal
                : principal with
                {
                    Policy = principal.Policy with
                    {
                        RequiredAssurance = AuthenticationAssurance.MultiFactor,
                    },
                };
        }
    }
}
