using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// RFC 0009 native code redemption (Apple and Google): the pinned token
// request, the validation of the returned ID token, each outcome and its
// counter, and that a redemption never changes the result of the login.
[Collection("provider-token-capture")]
public sealed class ProviderTokenNativeTests
{
    private const string Code = "native-authorization-code-canary";
    private const string Refresh = "apple-refresh-token-canary";
    private const string Access = "apple-access-token-canary";
    private const string ClientSecret = "client-secret";

    [Fact]
    public async Task ARedeemedCodeIsDeliveredAfterTheCompletionWithTheBundleIdClient()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(sink);
        int loginsAtCall = -1;
        sink.OnAccept = _ => loginsAtCall = rig.F.Completion.Logins.Count;

        using HttpResponseMessage response = await rig.ExchangeAsync();

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal(1, loginsAtCall);
        ProviderTokens tokens = Assert.Single(sink.Received);
        Assert.Equal(Refresh, tokens.RevealRefreshToken());
        Assert.Null(tokens.RevealAccessToken());
        Assert.Equal("native-client", tokens.OAuthClientId);
        Assert.Equal(ProviderTokenOrigin.NativeCode, tokens.Origin);
        Assert.Equal(OidcLoginPurpose.Login, tokens.Purpose);
        Assert.Equal("trusted-product-intent", tokens.ContextId);
        Assert.Equal("test-provider", tokens.Account.ProviderId);
        Assert.Equal("external-subject", tokens.Account.Subject);
        Assert.Equal(1, metrics.Count("native-code", "delivered"));
        Assert.Equal(1, metrics.Total());
        SeenRequest seen = Assert.Single(rig.Endpoint.Seen);
        Assert.Equal(HttpMethod.Post, seen.Method);
        Assert.Equal(
            "https://appleid.apple.com/auth/token",
            seen.Uri.AbsoluteUri
        );
        Assert.Equal(
            new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code",
                ["code"] = Code,
                ["client_id"] = "native-client",
                ["client_secret"] = ClientSecret,
            },
            seen.Form
        );
        Assert.Equal(["client:test-provider:native-client"], rig.Secrets.Calls);
        rig.AssertNothingLeaked();
    }

    [Fact]
    public async Task ApiAccessDeliversBothTokensWithTheNativeClientId()
    {
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(
            sink,
            retention: ProviderTokenRetention.ApiAccess
        );

        using HttpResponseMessage response = await rig.ExchangeAsync();

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        ProviderTokens tokens = Assert.Single(sink.Received);
        Assert.Equal(Refresh, tokens.RevealRefreshToken());
        Assert.Equal(Access, tokens.RevealAccessToken());
        Assert.Equal(
            rig.F.Clock.Now.ToUniversalTime().AddSeconds(3600),
            tokens.AccessTokenExpiresAt
        );
    }

    [Fact]
    public async Task ALinkRedeemsToo()
    {
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(sink);
        rig.F.Context = new("link-context", OidcLoginPurpose.Link, "/done");

        using HttpResponseMessage response = await rig.ExchangeAsync();

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        ProviderTokens tokens = Assert.Single(sink.Received);
        Assert.Equal(OidcLoginPurpose.Link, tokens.Purpose);
        Assert.Equal(ProviderTokenOrigin.NativeCode, tokens.Origin);
    }

    [Fact]
    public async Task AReauthenticationNeverRedeems()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(
            sink,
            reauthentication: true
        );
        var binding = new OidcReauthenticationContext(
            new("cloud", TestUserIds.Of("oidc-only-user")),
            Guid.NewGuid(),
            new('a', 64),
            rig.F.Origin.AbsoluteUri.TrimEnd('/'),
            "external-subject",
            new('c', 64),
            TimeSpan.FromMinutes(2)
        );
        rig.F.Context = new(
            "trusted-operation",
            OidcLoginPurpose.Reauthenticate,
            "/confirmed"
        )
        {
            Reauthentication = binding,
        };
        rig.F.Reauthentication.Expected = binding;

        using HttpResponseMessage response = await rig.ExchangeAsync();

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Single(rig.F.Reauthentication.Verifications);
        Assert.Empty(rig.Endpoint.Seen);
        Assert.Empty(sink.Received);
        Assert.Equal(0, metrics.Total());
    }

    [Fact]
    public async Task NoCodeCallsNothingAndCountsNothing()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(sink);

        using HttpResponseMessage response = await rig.ExchangeAsync(
            code: null
        );

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Empty(rig.Endpoint.Seen);
        Assert.Empty(sink.Received);
        Assert.Equal(0, metrics.Total());
    }

    [Theory]
    [InlineData("")]
    [InlineData("line\nbreak")]
    public async Task AnInvalidCodeIsIgnoredAndCounted(string code)
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(sink);

        using HttpResponseMessage response = await rig.ExchangeAsync(code);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Empty(rig.Endpoint.Seen);
        Assert.Empty(sink.Received);
        Assert.Equal(1, metrics.Count("native-code", "invalid"));
    }

    [Fact]
    public async Task ACodeOverTheBoundIsIgnoredAndCounted()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(sink);

        using HttpResponseMessage response = await rig.ExchangeAsync(
            new string('c', 4097)
        );

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Empty(rig.Endpoint.Seen);
        Assert.Equal(1, metrics.Count("native-code", "invalid"));
    }

    [Fact]
    public async Task RetentionNoneIgnoresACodeAndChangesNothing()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(
            sink,
            retention: ProviderTokenRetention.None,
            redeem: false
        );

        using HttpResponseMessage response = await rig.ExchangeAsync();

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Empty(rig.Endpoint.Seen);
        Assert.Empty(sink.Received);
        Assert.Equal(0, metrics.Total());
        Assert.Empty(rig.Secrets.Calls);
        Assert.Single(rig.F.Completion.Logins);
    }

    [Fact]
    public async Task AClientWithoutARedemptionClientIdIgnoresACode()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(sink, redeem: false);

        using HttpResponseMessage response = await rig.ExchangeAsync();

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Empty(rig.Endpoint.Seen);
        Assert.Empty(sink.Received);
        Assert.Equal(0, metrics.Total());
    }

    [Fact]
    public async Task ATokenWithoutTheRedemptionAudienceIsCountedAudienceMissing()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(
            sink,
            redemptionClientId: "second-native-client"
        );

        using HttpResponseMessage response = await rig.ExchangeAsync();

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Empty(rig.Endpoint.Seen);
        Assert.Empty(sink.Received);
        Assert.Equal(1, metrics.Count("native-code", "audience-missing"));
        Assert.Equal(1, metrics.Total());
        Assert.Single(rig.F.Completion.Logins);
    }

    [Fact]
    public async Task AClientWithSeveralAudiencesRedeemsForTheNamedOne()
    {
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(sink);
        OidcNativeChallenge challenge = await rig.F.BeginNativeAsync();
        rig.Endpoint.Answer = _ =>
            RevocationProvider.Json(
                HttpStatusCode.OK,
                rig.F.RedeemedResponse(challenge)
            );

        using HttpResponseMessage response = await rig.F.ExchangeNativeAsync(
            challenge,
            rig.F.NativeToken(challenge, multiAudience: true),
            Code
        );

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal(
            "native-client",
            Assert.Single(sink.Received).OAuthClientId
        );
    }

    [Fact]
    public async Task AnotherSubjectIsDroppedCountedAndSignalledHigh()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(sink);

        using HttpResponseMessage response = await rig.ExchangeAsync(
            failure: "other-subject"
        );

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Single(rig.F.Completion.Logins);
        Assert.Empty(sink.Received);
        Assert.Equal(1, metrics.Count("native-code", "mismatch"));
        SecuritySignal signal = Assert.Single(rig.Signals.Signals);
        Assert.Equal("tasselli.provider-token.subject-mismatch", signal.Rule);
        Assert.Equal(SecuritySeverity.High, signal.Severity);
        Assert.Equal("provider=test-provider", signal.Detail);
        Assert.DoesNotContain("someone-else", signal.ToString());
        rig.AssertNothingLeaked("someone-else");
    }

    [Theory]
    [InlineData("nonce")]
    [InlineData("missing-nonce")]
    [InlineData("signature")]
    [InlineData("expired")]
    [InlineData("audience")]
    [InlineData("azp")]
    [InlineData("azp-trusted")]
    [InlineData("other-issuer")]
    public async Task AnIdTokenThatDoesNotValidateIsInvalidAndKeepsTheLogin(
        string failure
    )
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(sink);

        using HttpResponseMessage response = await rig.ExchangeAsync(
            failure: failure
        );

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Single(rig.F.Completion.Logins);
        Assert.Empty(sink.Received);
        Assert.Equal(1, metrics.Count("native-code", "invalid"));
        Assert.Empty(rig.Signals.Signals);
        rig.AssertNothingLeaked();
    }

    [Fact]
    public async Task AResponseWithoutAnIdTokenIsCountedNoIdToken()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(sink);

        using HttpResponseMessage response = await rig.ExchangeAsync(
            failure: "no-id-token"
        );

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Empty(sink.Received);
        Assert.Equal(1, metrics.Count("native-code", "no-id-token"));
    }

    [Theory]
    [InlineData("The code has already been used.")]
    [InlineData("The code has expired or has been revoked.")]
    public async Task AProviderThatRefusesTheCodeIsRejectedAndKeepsTheLogin(
        string description
    )
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(sink);
        rig.Endpoint.Answer = _ =>
            RevocationProvider.Json(
                HttpStatusCode.BadRequest,
                "{\"error\":\"invalid_grant\",\"error_description\":\""
                    + description
                    + "\"}"
            );

        using HttpResponseMessage response = await rig.ExchangeAsync();

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Single(rig.F.Completion.Logins);
        Assert.Empty(sink.Received);
        Assert.Equal(1, metrics.Count("native-code", "rejected"));
        rig.AssertNothingLeaked(description);
    }

    [Theory]
    [InlineData(429)]
    [InlineData(503)]
    public async Task AProviderOutageIsUnavailableAndKeepsTheLogin(int status)
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(sink);
        rig.Endpoint.Answer = _ =>
            RevocationProvider.Json((HttpStatusCode)status, "");

        using HttpResponseMessage response = await rig.ExchangeAsync();

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Empty(sink.Received);
        Assert.Equal(1, metrics.Count("native-code", "unavailable"));
    }

    [Fact]
    public async Task ANetworkFailureIsUnavailableAndKeepsTheLogin()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(sink);
        rig.Endpoint.Failure = new HttpRequestException("socket detail");

        using HttpResponseMessage response = await rig.ExchangeAsync();

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal(1, metrics.Count("native-code", "unavailable"));
        rig.AssertNothingLeaked("socket detail");
    }

    [Fact]
    public async Task ABodyThatIsNoJsonIsInvalid()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(sink);
        rig.Endpoint.Answer = _ =>
            RevocationProvider.Json(HttpStatusCode.OK, "<html>no</html>");

        using HttpResponseMessage response = await rig.ExchangeAsync();

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal(1, metrics.Count("native-code", "invalid"));
    }

    [Fact]
    public async Task TheBudgetExpiringIsUnavailableAndTheLoginSucceeds()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(sink);
        rig.F.Clock.CompressRedemptionBudget = true;
        rig.Endpoint.Wait = true;

        using HttpResponseMessage response = await rig.ExchangeAsync();

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Single(rig.F.Completion.Logins);
        Assert.Empty(sink.Received);
        Assert.Equal(1, metrics.Count("native-code", "unavailable"));
        Assert.Equal(1, metrics.Total());
    }

    [Fact]
    public async Task ARequestAbortedDuringTheRedemptionStillDeliversTheTokens()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(sink);
        using var abort = new CancellationTokenSource();
        // The client goes away while the provider answers: the grant exists
        // at the provider, so the sinks must still receive it.
        rig.Endpoint.Hold = TimeSpan.FromMilliseconds(500);
        rig.Endpoint.OnWait = abort.Cancel;

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            rig.ExchangeAsync(cancellationToken: abort.Token)
        );

        await rig.Exchanged.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Single(sink.Received);
        Assert.False(sink.Canceled);
        Assert.Equal(1, metrics.Count("native-code", "delivered"));
        Assert.Equal(1, metrics.Total());
    }

    [Fact]
    public async Task ASecretSourceWithoutAPerClientSecretCountsSecretUnavailableWithNoRequest()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(
            sink,
            secrets: new CountingClientSecretSource()
        );

        using HttpResponseMessage response = await rig.ExchangeAsync();

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Empty(rig.Endpoint.Seen);
        Assert.Empty(sink.Received);
        Assert.Equal(1, metrics.Count("native-code", "secret-unavailable"));
        Assert.Single(rig.F.Completion.Logins);
    }

    [Fact]
    public async Task AFailingSinkIsCountedAndKeepsTheLogin()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink
        {
            Failure = new InvalidOperationException("sink detail"),
        };
        await using Rig rig = await Rig.StartAsync(sink);

        using HttpResponseMessage response = await rig.ExchangeAsync();

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Single(rig.F.Completion.Logins);
        Assert.Equal(1, metrics.Count("native-code", "sink-failed"));
        rig.AssertNothingLeaked("sink detail");
    }

    [Fact]
    public async Task ACompletionThatThrowsNeverRedeemsTheCode()
    {
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(sink);
        rig.F.Completion.Reject = true;

        using HttpResponseMessage response = await rig.ExchangeAsync();

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(rig.Endpoint.Seen);
        Assert.Empty(sink.Received);
    }

    [Fact]
    public void TheExchangeNeverPrintsItsCode()
    {
        var exchange = new OidcNativeTokenExchange("id", "nonce", "token")
        {
            AuthorizationCode = Code,
        };

        Assert.DoesNotContain(Code, exchange.ToString());
    }

    [Fact]
    public async Task AGoogleCodeIsRedeemedWithTheWebClientAndItsSecretWithoutARedirectUri()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(
            sink,
            profile: OidcProviderProfile.Google
        );

        using HttpResponseMessage response = await rig.ExchangeAsync();

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        ProviderTokens tokens = Assert.Single(sink.Received);
        Assert.Equal(Refresh, tokens.RevealRefreshToken());
        Assert.Null(tokens.RevealAccessToken());
        Assert.Equal("test-client", tokens.OAuthClientId);
        Assert.Equal(ProviderTokenOrigin.NativeCode, tokens.Origin);
        Assert.Equal("external-subject", tokens.Account.Subject);
        Assert.Equal(1, metrics.Count("native-code", "delivered"));
        Assert.Equal(1, metrics.Total());
        SeenRequest seen = Assert.Single(rig.Endpoint.Seen);
        Assert.Equal(HttpMethod.Post, seen.Method);
        Assert.Equal(
            "https://oauth2.googleapis.com/token",
            seen.Uri.AbsoluteUri
        );
        Assert.Equal("application/x-www-form-urlencoded", seen.ContentType);
        Assert.Equal(
            new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code",
                ["code"] = Code,
                ["client_id"] = "test-client",
                ["client_secret"] = "web-secret",
            },
            seen.Form
        );
        Assert.Equal(["provider:test-provider"], rig.Secrets.Calls);
        rig.AssertNothingLeaked();
    }

    [Fact]
    public async Task AGoogleReturningUserWithoutARefreshTokenIsNoTokenWithNoSinkCall()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(
            sink,
            profile: OidcProviderProfile.Google
        );

        using HttpResponseMessage response = await rig.ExchangeAsync(
            failure: "returning-user"
        );

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Single(rig.F.Completion.Logins);
        Assert.Empty(sink.Received);
        Assert.Equal(1, metrics.Count("native-code", "no-token"));
        Assert.Equal(1, metrics.Total());
    }

    [Fact]
    public async Task GoogleApiAccessDeliversTheAccessTokenAndItsScopes()
    {
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(
            sink,
            retention: ProviderTokenRetention.ApiAccess,
            profile: OidcProviderProfile.Google
        );

        using HttpResponseMessage response = await rig.ExchangeAsync();

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        ProviderTokens tokens = Assert.Single(sink.Received);
        Assert.Equal(Refresh, tokens.RevealRefreshToken());
        Assert.Equal(Access, tokens.RevealAccessToken());
        Assert.Equal(
            "openid https://www.googleapis.com/auth/userinfo.email",
            string.Join(' ', tokens.Scopes)
        );
    }

    [Theory]
    [InlineData("with-nonce")]
    [InlineData("bare-issuer")]
    public async Task AGoogleIdTokenWithTheExpectedNonceOrTheBareIssuerIsDelivered(
        string variant
    )
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(
            sink,
            profile: OidcProviderProfile.Google
        );
        if (variant == "bare-issuer")
        {
            // Google signs with either spelling; both compare canonical.
            rig.F.NativeIssuer = "https://accounts.google.com";
        }

        using HttpResponseMessage response = await rig.ExchangeAsync(
            failure: variant
        );

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Single(sink.Received);
        Assert.Equal(1, metrics.Count("native-code", "delivered"));
    }

    [Theory]
    [InlineData("nonce")]
    [InlineData("azp")]
    [InlineData("azp-trusted")]
    [InlineData("audience")]
    [InlineData("signature")]
    [InlineData("expired")]
    [InlineData("other-issuer")]
    public async Task AGoogleIdTokenThatDoesNotValidateIsInvalidAndKeepsTheLogin(
        string failure
    )
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(
            sink,
            profile: OidcProviderProfile.Google
        );

        using HttpResponseMessage response = await rig.ExchangeAsync(
            failure: failure
        );

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Single(rig.F.Completion.Logins);
        Assert.Empty(sink.Received);
        Assert.Equal(1, metrics.Count("native-code", "invalid"));
        Assert.Empty(rig.Signals.Signals);
        rig.AssertNothingLeaked();
    }

    [Theory]
    [InlineData("other-subject")]
    [InlineData("google-issuer")]
    public async Task AGoogleCodeOfAnotherSubjectOrIssuerIsDroppedCountedAndSignalledHigh(
        string failure
    )
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(
            sink,
            profile: OidcProviderProfile.Google
        );

        using HttpResponseMessage response = await rig.ExchangeAsync(
            failure: failure
        );

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Single(rig.F.Completion.Logins);
        Assert.Empty(sink.Received);
        Assert.Equal(1, metrics.Count("native-code", "mismatch"));
        SecuritySignal signal = Assert.Single(rig.Signals.Signals);
        Assert.Equal("tasselli.provider-token.subject-mismatch", signal.Rule);
        Assert.Equal(SecuritySeverity.High, signal.Severity);
        Assert.Equal("provider=test-provider", signal.Detail);
        rig.AssertNothingLeaked("someone-else");
    }

    // A nonce in a Google redeemed token is compared in the client's mode.
    [Theory]
    [InlineData("with-nonce", "delivered")]
    [InlineData("nonce", "invalid")]
    public async Task AGoogleNonceIsComparedHashedInSha256HexMode(
        string variant,
        string outcome
    )
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(
            sink,
            profile: OidcProviderProfile.Google,
            nonceMode: OidcNonceMode.Sha256Hex
        );

        using HttpResponseMessage response = await rig.ExchangeAsync(
            failure: variant
        );

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Single(rig.F.Completion.Logins);
        Assert.Equal(outcome == "delivered" ? 1 : 0, sink.Received.Count);
        Assert.Equal(1, metrics.Count("native-code", outcome));
    }

    [Theory]
    [InlineData(400, "invalid_grant")]
    [InlineData(401, "unauthorized_client")]
    [InlineData(401, "invalid_client")]
    public async Task AGoogleRefusalIsRejectedAndKeepsTheLogin(
        int status,
        string error
    )
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(
            sink,
            profile: OidcProviderProfile.Google
        );
        rig.Endpoint.Answer = _ =>
            RevocationProvider.Json(
                (HttpStatusCode)status,
                "{\"error\":\""
                    + error
                    + "\",\"error_description\":\"Bad Request\"}"
            );

        using HttpResponseMessage response = await rig.ExchangeAsync();

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Single(rig.F.Completion.Logins);
        Assert.Empty(sink.Received);
        Assert.Equal(1, metrics.Count("native-code", "rejected"));
        rig.AssertNothingLeaked(error);
    }

    [Fact]
    public async Task TheGoogleBudgetExpiringIsUnavailableAndTheLoginSucceeds()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(
            sink,
            profile: OidcProviderProfile.Google
        );
        rig.F.Clock.CompressRedemptionBudget = true;
        rig.Endpoint.Wait = true;

        using HttpResponseMessage response = await rig.ExchangeAsync();

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Single(rig.F.Completion.Logins);
        Assert.Empty(sink.Received);
        Assert.Equal(1, metrics.Count("native-code", "unavailable"));
        Assert.Equal(1, metrics.Total());
    }

    [Fact]
    public async Task ARequestAbortedDuringAGoogleRedemptionStillDeliversTheTokens()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(
            sink,
            profile: OidcProviderProfile.Google
        );
        using var abort = new CancellationTokenSource();
        rig.Endpoint.Hold = TimeSpan.FromMilliseconds(500);
        rig.Endpoint.OnWait = abort.Cancel;

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            rig.ExchangeAsync(cancellationToken: abort.Token)
        );

        await rig.Exchanged.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Single(sink.Received);
        Assert.False(sink.Canceled);
        Assert.Equal(1, metrics.Count("native-code", "delivered"));
        Assert.Equal(1, metrics.Total());
    }

    [Fact]
    public async Task AProfileWithoutAPinnedTokenEndpointSendsNothingAndAsksForNoSecret()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using Rig rig = await Rig.StartAsync(sink);
        rig.Endpoint.Answer = _ => new HttpResponseMessage(
            HttpStatusCode.BadRequest
        );
        // Start refuses a CodeRedemptionClientId on any profile but Apple and
        // Google; the redemption must not fall back to Apple's endpoint.
        OidcProvider provider = rig.F.Provider with
        {
            Profile = OidcProviderProfile.Microsoft,
        };
        var secrets = new PerClientSecretSource();
        await using ServiceProvider services = new ServiceCollection()
            .AddSingleton<IProviderTokenSink>(sink)
            .AddSingleton<IOidcClientSecretSource>(secrets)
            .AddSingleton(_ => new FixedRevocationTransport(_ => rig.Endpoint))
            .BuildServiceProvider();

        await ProviderTokenCapture.RedeemAsync(
            new DefaultHttpContext { RequestServices = services },
            TimeProvider.System,
            provider,
            provider.NativeClients[0],
            new OidcNativeTokenExchange("challenge", "nonce", "id-token")
            {
                AuthorizationCode = Code,
            },
            new ClaimsPrincipal(
                new ClaimsIdentity([new Claim("aud", "native-client")])
            ),
            new OidcExternalIdentity(
                provider.Id,
                "https://login.microsoftonline.com/tenant/v2.0",
                "external-subject",
                null,
                false,
                DateTimeOffset.UnixEpoch,
                null
            ),
            new("trusted-product-intent", OidcLoginPurpose.Login, "/done")
        );

        Assert.Empty(rig.Endpoint.Seen);
        Assert.Empty(secrets.Calls);
        Assert.Empty(sink.Received);
        Assert.Equal(1, metrics.Count("native-code", "unavailable"));
        Assert.Equal(1, metrics.Total());
    }

    private sealed class Rig : IAsyncDisposable
    {
        public OidcFixture F { get; }
        public TokenEndpoint Endpoint { get; }
        public CountingClientSecretSource Secrets { get; }
        public RecordingSignalWriter Signals { get; }

        // Completed when the product finished the exchange request.
        public TaskCompletionSource Exchanged { get; }
        private OidcNativeChallenge? _challenge;
        private string _failure = "";

        private Rig(
            OidcFixture f,
            TokenEndpoint endpoint,
            CountingClientSecretSource secrets,
            RecordingSignalWriter signals,
            TaskCompletionSource exchanged
        )
        {
            F = f;
            Endpoint = endpoint;
            Secrets = secrets;
            Signals = signals;
            Exchanged = exchanged;
        }

        public static async Task<Rig> StartAsync(
            RecordingTokenSink sink,
            ProviderTokenRetention retention =
                ProviderTokenRetention.Revocation,
            bool redeem = true,
            string? redemptionClientId = null,
            bool reauthentication = false,
            CountingClientSecretSource? secrets = null,
            OidcProviderProfile profile = OidcProviderProfile.Apple,
            OidcNonceMode? nonceMode = null
        )
        {
            bool google = profile == OidcProviderProfile.Google;
            var endpoint = new TokenEndpoint();
            var signals = new RecordingSignalWriter();
            var exchanged = new TaskCompletionSource(
                TaskCreationOptions.RunContinuationsAsynchronously
            );
            // Google redeems with the web client id and its existing secret;
            // the native sign-in token's aud is that web client id and its
            // azp the platform client (ios-presenter).
            secrets ??= google
                ? new CountingClientSecretSource()
                : new PerClientSecretSource();
            OidcFixture f = await OidcFixture.StartAsync(
                profile,
                reauthentication: reauthentication,
                nonceMode: nonceMode
                    ?? (google ? OidcNonceMode.Raw : OidcNonceMode.Sha256Hex),
                provider: provider =>
                    provider with
                    {
                        TokenRetention = retention,
                        NativeClients =
                        [
                            provider.NativeClients[0] with
                            {
                                ValidAudiences = google
                                    ? [provider.ClientId]
                                    : provider.NativeClients[0].ValidAudiences,
                                ValidAuthorizedParties = google
                                    ? ["ios-presenter"]
                                    : provider
                                        .NativeClients[0]
                                        .ValidAuthorizedParties,
                                CodeRedemptionClientId = redeem
                                    ? redemptionClientId
                                        ?? (
                                            google
                                                ? provider.ClientId
                                                : "native-client"
                                        )
                                    : null,
                            },
                            provider.NativeClients[1],
                        ],
                    },
                services: (fixture, services) =>
                {
                    services.TryAddSingleton<IOidcLoginCompletion>(
                        fixture.Completion
                    );
                    services.AddSingleton<IProviderTokenSink>(sink);
                    services.AddSingleton<IOidcClientSecretSource>(secrets);
                    services.AddSingleton<ISecuritySignalWriter>(signals);
                    services.AddSingleton(_ => new FixedRevocationTransport(_ =>
                        endpoint
                    ));
                },
                map: (_, app) =>
                    app.Use(
                        async (http, next) =>
                        {
                            try
                            {
                                await next(http);
                            }
                            finally
                            {
                                if (http.Request.Path == "/native/exchange")
                                {
                                    exchanged.TrySetResult();
                                }
                            }
                        }
                    )
            );
            if (google)
            {
                f.NativeAudience = f.Provider.ClientId;
            }
            var rig = new Rig(f, endpoint, secrets, signals, exchanged);
            endpoint.Challenge = () => rig._challenge!;
            endpoint.Default = challenge =>
                RevocationProvider.Json(
                    HttpStatusCode.OK,
                    f.RedeemedResponse(
                        challenge,
                        rig._failure,
                        f.Provider.NativeClients[0].CodeRedemptionClientId
                            ?? "native-client"
                    )
                );
            return rig;
        }

        public async Task<HttpResponseMessage> ExchangeAsync(
            string? code = Code,
            string failure = "",
            CancellationToken cancellationToken = default
        )
        {
            _challenge = await F.BeginNativeAsync();
            _failure = failure;
            return await F.ExchangeNativeAsync(
                _challenge,
                F.NativeToken(_challenge),
                code,
                cancellationToken
            );
        }

        public void AssertNothingLeaked(params string[] extra)
        {
            foreach (string message in F.Logs.Messages)
            {
                foreach (
                    string canary in new[]
                    {
                        Code,
                        Refresh,
                        Access,
                        ClientSecret,
                        "native-client",
                        "web-secret",
                        F.Provider.ClientId,
                    }.Concat(extra)
                )
                {
                    Assert.DoesNotContain(
                        canary,
                        message,
                        StringComparison.Ordinal
                    );
                }
            }
        }

        public ValueTask DisposeAsync() => F.DisposeAsync();
    }

    // Apple's or Google's token endpoint of the recorded vectors, under the
    // policy handler: it records the request and answers from the fixture's
    // challenge, so an Apple ID token repeats the nonce of the request.
    private sealed class TokenEndpoint : HttpMessageHandler
    {
        private readonly System.Collections.Concurrent.ConcurrentQueue<SeenRequest> _seen =
            new();

        public IReadOnlyCollection<SeenRequest> Seen => [.. _seen];
        public Func<SeenRequest, HttpResponseMessage>? Answer { get; set; }
        public Exception? Failure { get; set; }
        public bool Wait { get; set; }
        public TimeSpan? Hold { get; set; }
        public Action? OnWait { get; set; }
        public Func<OidcNativeChallenge>? Challenge { get; set; }
        public Func<
            OidcNativeChallenge,
            HttpResponseMessage
        >? Default { get; set; }

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            var seen = new SeenRequest(
                request.Method,
                request.RequestUri!,
                await request.Content!.ReadAsStringAsync(cancellationToken),
                null,
                request.Content.Headers.ContentType?.MediaType
            );
            _seen.Enqueue(seen);
            if (Wait)
            {
                OnWait?.Invoke();
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }
            if (Hold is { } hold)
            {
                OnWait?.Invoke();
                await Task.Delay(hold, cancellationToken);
            }
            return Failure is null
                ? Answer?.Invoke(seen) ?? Default!(Challenge!())
                : throw Failure;
        }
    }
}
