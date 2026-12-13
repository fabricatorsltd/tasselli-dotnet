using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

// RFC 0002: a remembered factor never reaches an impersonation session. The
// staff session's marker is not copied into the session staff opens on the
// account, so nothing that reads it treats that session as remembered.
public sealed class RememberedFactorImpersonationTests
{
    [Fact]
    public async Task AnImpersonationSessionNeverCarriesTheStaffRememberedFactor()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant staff = await SessionListTests.LoginAsync(
            f,
            SessionListTests.Other
        );
        SessionClient client = f.NewClient();

        SessionGrant impersonation = await f.Base.Store.StartImpersonationAsync(
            new(
                staff.Session with
                {
                    Authentication = staff.Session.Authentication with
                    {
                        Assurance = AuthenticationAssurance.MultiFactor,
                        RememberedFactorId = Guid.NewGuid(),
                        RememberedFactorZoneId = "office",
                        RememberedFactorZoneFingerprint = new('f', 64),
                    },
                },
                f.Base.Subject,
                "test-product",
                client,
                AuthenticationRules.Hash(
                    InteractiveSessionService.NewRequestId()
                ),
                new(
                    AuthenticationRules.Token(),
                    AuthenticationRules.Token(),
                    client.Binding
                ),
                f.Principals.Policy,
                f.Base.Clock.GetUtcNow(),
                TimeSpan.FromMinutes(5),
                TimeSpan.FromHours(1),
                TimeSpan.FromSeconds(30)
            )
            {
                ReasonCode = "support",
            },
            CancellationToken.None
        );

        SessionState? stored = await f.Base.Store.ReadSessionAsync(
            AuthenticationRules.Hash(impersonation.AccessToken),
            false,
            "test-product",
            f.Client(impersonation),
            f.Base.Clock.GetUtcNow(),
            default
        );
        foreach (
            SessionAuthentication login in new[]
            {
                impersonation.Session.Authentication,
                stored!.Authentication,
            }
        )
        {
            Assert.Null(login.RememberedFactorId);
            Assert.Null(login.RememberedFactorZoneId);
            Assert.Null(login.RememberedFactorZoneFingerprint);
        }
        Assert.NotNull(stored.Actor);
    }
}
