using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

// A session a remembered factor admitted never outlives the grant: the EF
// session store caps the session at the expiry the completion carries and
// refuses a completion whose grant has already ended.
public sealed class RememberedSessionLifetimeStoreTests
{
    [Theory]
    [InlineData(0)]
    [InlineData(-60)]
    public async Task AGrantThatHasEndedStartsNoSession(int secondsFromNow)
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        DateTimeOffset now = f.Base.Clock.GetUtcNow();

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                StartAsync(f, now.AddSeconds(secondsFromNow))
            );

        Assert.Equal("Authentication.InvalidSession", error.Code);
    }

    [Fact]
    public async Task ASessionEndsWithTheGrantThatAdmittedIt()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        DateTimeOffset until = f.Base.Clock.GetUtcNow().AddMinutes(90);

        SessionGrant grant = await StartAsync(f, until);

        Assert.Equal(until, grant.Session.AbsoluteExpiresAt);
        Assert.Equal(until, grant.Session.RefreshExpiresAt);
    }

    // Starts a session from a login proof the account holds as a remembered
    // login whose grant ends at until.
    private static async Task<SessionGrant> StartAsync(
        SessionFixture f,
        DateTimeOffset until
    )
    {
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);
        AuthenticationAccount account = (
            await f.Base.Store.ReadAsync(f.Base.Subject, default)
        )!;
        Assert.True(
            await f.Base.Store.TryCommitAsync(
                new(
                    account with
                    {
                        Completions =
                        [
                            .. account.Completions.Select(item =>
                                item with
                                {
                                    RememberedFactorId = Guid.NewGuid(),
                                    RememberedFactorZoneId = "office",
                                    RememberedFactorZoneFingerprint =
                                        new string('a', 64),
                                    RememberedFactorExpiresAt = until,
                                }
                            ),
                        ],
                    },
                    account.Version,
                    null,
                    f.Base.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );
        return await f.Base.Store.StartSessionAsync(
            new SessionStart(
                f.Base.Subject,
                "test-product",
                client,
                AuthenticationRules.Hash(proof.Token),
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
                TimeSpan.FromDays(14),
                TimeSpan.FromDays(30),
                TimeSpan.FromSeconds(30),
                10
            ),
            default
        );
    }
}
