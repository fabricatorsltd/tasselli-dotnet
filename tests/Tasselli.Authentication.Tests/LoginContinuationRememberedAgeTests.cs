using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;

namespace Tasselli.Integrations.Tests;

// RFC 0002, The remembered factor inside a zone: the age of the session a
// remembered factor starts.
public sealed partial class LoginContinuationTests
{
    [Fact]
    public async Task ARememberedSessionIsNoNewerThanAPrimaryOlderThanTheFactor()
    {
        await using PasswordFixture f = await FixtureAsync();
        string totp = await SeedFactorsAsync(f);
        Rig rig = new(f);
        (_, string secret) = await rig.IssueAsync(totp);
        RememberedFactorGrant grant = await rig.GrantAsync(secret);
        SessionClient client = PasswordFixture.NewClient();
        PasswordLoginResult verified = await VerifyAsync(f, client);
        // A primary that an outside provider vouched for before the factor
        // was verified.
        DateTimeOffset primary =
            grant.FactorVerifiedAt - TimeSpan.FromMinutes(5);

        LoginStep step = await rig.Flow(Office)
            .StartAsync(
                verified with
                {
                    VerifiedAt = primary,
                },
                Start(client) with
                {
                    RememberedFactor = secret,
                }
            );

        Assert.Equal(LoginStepStatus.SignedIn, step.Status);
        Assert.Equal(
            primary,
            step.Grant!.Session.Authentication.AuthenticatedAt
        );
    }
}
