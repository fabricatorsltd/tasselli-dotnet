using Tasselli.Application.Security.StrongAuthentication;
using Xunit;

namespace Tasselli.Tests;

// The redacted text and the defaults of the session models the remembered
// factor and the longer step-up use.
public sealed class RememberedSessionModelTests
{
    private static readonly AuthenticationSubject Subject = new(
        "authority",
        Guid.NewGuid()
    );

    [Fact]
    public void An_authentication_completion_hides_its_values_in_its_text()
    {
        var completion = new AuthenticationCompletion(
            "token-hash",
            StrongAuthenticationMethods.Totp,
            "app",
            "binding",
            AuthenticationPurpose.Login,
            AuthenticationAssurance.MultiFactor,
            DateTimeOffset.UnixEpoch,
            DateTimeOffset.UnixEpoch.AddMinutes(5),
            1
        );

        Assert.Equal("[authentication completion]", completion.ToString());
    }

    [Fact]
    public void A_session_elevation_request_hides_its_values_in_its_text()
    {
        var authentication = new SessionAuthentication(
            Subject,
            StrongAuthenticationMethods.Primary,
            AuthenticationAssurance.Primary,
            DateTimeOffset.UnixEpoch,
            1,
            1
        );
        var session = new SessionState(
            Guid.NewGuid(),
            "app",
            SessionProfile.Browser,
            "client",
            "binding-hash",
            authentication,
            DateTimeOffset.UnixEpoch,
            DateTimeOffset.UnixEpoch.AddDays(1),
            DateTimeOffset.UnixEpoch.AddHours(1),
            null
        );
        var request = new SessionElevationRequest(
            session,
            new SessionClient(SessionProfile.Browser, "client", "binding"),
            "proof-hash",
            new SessionPolicy(
                AuthenticationAssurance.Primary,
                StrongAuthenticationMethods.Primary,
                TimeSpan.FromDays(30)
            ),
            DateTimeOffset.UnixEpoch
        );

        Assert.Equal("[session elevation request]", request.ToString());
    }

    [Fact]
    public void A_session_start_is_persistent_by_default()
    {
        var start = new SessionStart(
            Subject,
            "app",
            new SessionClient(SessionProfile.Browser, "client", "binding"),
            "proof-hash",
            "request-hash",
            new SessionCredentials("access", "refresh", "binding"),
            new SessionPolicy(
                AuthenticationAssurance.Primary,
                StrongAuthenticationMethods.Primary,
                TimeSpan.FromDays(30)
            ),
            DateTimeOffset.UnixEpoch,
            TimeSpan.FromMinutes(5),
            TimeSpan.FromDays(14),
            TimeSpan.FromDays(30),
            TimeSpan.FromSeconds(30),
            10
        );

        Assert.True(start.Persistent);
    }
}
