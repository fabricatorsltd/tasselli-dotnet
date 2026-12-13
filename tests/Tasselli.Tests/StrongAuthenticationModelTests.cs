using Tasselli.Application.Security.StrongAuthentication;
using Xunit;

namespace Tasselli.Tests;

// The defaults and redacted text of the strong authentication models.
public sealed class StrongAuthenticationModelTests
{
    [Fact]
    public void A_login_continuation_hides_its_values_in_its_text()
    {
        var continuation = new LoginContinuation(
            Guid.NewGuid(),
            "token-hash",
            new AuthenticationSubject("authority", Guid.NewGuid()),
            "app",
            "binding-hash",
            LoginMethods.Password,
            DateTimeOffset.UnixEpoch,
            new LoginEpoch(1, 2, 3),
            StrongAuthenticationMethods.Totp,
            DateTimeOffset.UnixEpoch,
            DateTimeOffset.UnixEpoch.AddMinutes(5)
        );

        Assert.Equal("[login continuation]", continuation.ToString());
    }

    [Fact]
    public void A_login_session_is_persistent_by_default()
    {
        Assert.True(new SessionLoginOptions().Persistent);
    }
}
