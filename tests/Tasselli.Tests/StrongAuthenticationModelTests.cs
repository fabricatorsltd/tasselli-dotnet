using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Xunit;

namespace Tasselli.Tests;

// The defaults and redacted text of the strong authentication models.
public sealed class StrongAuthenticationModelTests
{
    [Fact]
    public void A_login_continuation_hides_its_values_in_its_text() =>
        Assert.Equal("[login continuation]", Continuation().ToString());

    // Whatever store keeps it, one of the host included.
    [Fact]
    public void A_login_continuation_holds_no_address()
    {
        LoginContinuation continuation = Continuation();
        var resolution = new AccountResolution(
            continuation.Subject,
            AccountResolutionStatus.Blocked
        )
        {
            Reason = "suspended",
        };

        Assert.Equal(
            resolution,
            (
                continuation with
                {
                    Resolution = resolution with
                    {
                        Address = "stored@example.com",
                    },
                }
            ).Resolution
        );
        Assert.Same(
            resolution,
            (continuation with { Resolution = resolution }).Resolution
        );
        Assert.Null((continuation with { Resolution = null }).Resolution);
    }

    [Fact]
    public void An_email_login_link_hides_its_values_in_its_text() =>
        Assert.Equal(
            "[email login link]",
            new EmailLoginLink(
                Continuation().Subject,
                "alice.alias",
                "token",
                DateTimeOffset.UnixEpoch
            )
            {
                Address = "stored@example.com",
            }.ToString()
        );

    [Fact]
    public void A_login_session_is_persistent_by_default()
    {
        Assert.True(new SessionLoginOptions().Persistent);
    }

    private static LoginContinuation Continuation() =>
        new(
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
}
