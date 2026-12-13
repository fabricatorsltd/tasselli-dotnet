using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// What the session end channels hear when revoking the other sessions of a
// staff member also ends an impersonation.
public sealed partial class ImpersonationTests
{
    [Fact]
    public async Task RevokingOtherSessionsPublishesTheEndOfAnImpersonationItEnds()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        EfStrongAuthenticationStore<StrongAuthenticationTests.AuthenticationContext> store =
            f.Base.Store;
        var ends = new SessionEnds();
        InteractiveSessionService sessions = new(
            store,
            new AnyPrincipals(f.Principals.Policy),
            Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            f.Base.Clock,
            [],
            new LoginFlowScope(),
            sessionEnds: [ends]
        );
        SessionClient client = f.NewClient();
        SessionGrant staff = await LoginAsync(f, Staff, 10);
        SessionGrant other = await LoginAsync(f, Staff, 10);
        SessionGrant started = await store.StartImpersonationAsync(
            Start(f, staff.Session, client, NewRequest()),
            CancellationToken.None
        );

        await sessions.RevokeOtherSessionsAsync(
            other.AccessToken,
            f.Client(other)
        );

        Assert.Null(await ReadAsync(f, started));
        Assert.Equal(2, ends.Ends.Count);
        SessionEnd revoked = Assert.Single(ends.Ends, end =>
            end.Reason == SessionEndReasons.RevokedOthers
        );
        Assert.Equal(Staff, revoked.Subject);
        Assert.Equal(other.Session.Id, revoked.KeepSessionId);
        // The impersonation ended by its own id, for its target.
        SessionEnd impersonation = Assert.Single(ends.Ends, end =>
            end.Reason == SessionEndReasons.Impersonation
        );
        Assert.Equal(f.Base.Subject, impersonation.Subject);
        Assert.Equal(started.Session.Id, impersonation.SessionId);
    }
}
