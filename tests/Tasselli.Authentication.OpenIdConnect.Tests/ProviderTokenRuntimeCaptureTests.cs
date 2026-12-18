using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// Provider token capture for runtime providers, OIDC and OAuth 2 (RFC 0009).
[Collection("provider-token-capture")]
public sealed class ProviderTokenRuntimeCaptureTests
{
    private const string Refresh = "runtime-refresh-token-canary";
    private const string Access = "server-only-access-token";

    [Fact]
    public async Task RuntimeOidcHandsOverTheTokensAfterTheCompletion()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using ExternalRuntimeFixture f = await StartAsync(
            ProviderTokenRetention.ApiAccess,
            sink
        );
        f.TokenResponseShape = response =>
        {
            response["refresh_token"] = Refresh;
            response["scope"] = "openid email";
        };
        int loginsAtCall = -1;
        sink.OnAccept = _ => loginsAtCall = f.Completion.Logins.Count;
        ExternalStart start = await f.BeginAsync("tenant-a", "same");

        using HttpResponseMessage response = await f.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(1, loginsAtCall);
        ProviderTokens tokens = Assert.Single(sink.Received);
        Assert.Equal(Refresh, tokens.RevealRefreshToken());
        Assert.Equal(Access, tokens.RevealAccessToken());
        Assert.Equal("openid email", string.Join(' ', tokens.Scopes));
        Assert.Equal(
            tokens.ReceivedAt.AddSeconds(300),
            tokens.AccessTokenExpiresAt
        );
        Assert.Equal("oidc-client", tokens.OAuthClientId);
        Assert.Equal(OidcLoginPurpose.Login, tokens.Purpose);
        Assert.Equal("product-intent", tokens.ContextId);
        Assert.Equal(ProviderTokenOrigin.Redirect, tokens.Origin);
        Assert.Equal("oidc-subject", tokens.Account.Subject);
        Assert.Equal(f.Origin.AbsoluteUri.TrimEnd('/'), tokens.Account.Issuer);
        ExternalAccountNamespace account = tokens.Account.ExternalAccount!;
        Assert.Equal(ExternalLoginProtocol.OpenIdConnect, account.Protocol);
        Assert.Equal("oidc", account.DriverId);
        Assert.Equal("tenant-a", account.TenantId);
        Assert.Equal("same", account.ProviderId);
        Assert.Equal("client-tenant-a", account.ClientNamespace);
        Assert.Equal(account.LinkProviderId, tokens.Account.ProviderId);
        Assert.Equal(1, metrics.Count("redirect", "delivered"));
        Assert.Equal(1, metrics.Total());
    }

    [Fact]
    public async Task RuntimeOAuthHandsOverTheRefreshTokenForRevocation()
    {
        var sink = new RecordingTokenSink();
        await using ExternalRuntimeFixture f = await StartAsync(
            ProviderTokenRetention.Revocation,
            sink
        );
        f.TokenResponseShape = response => response["refresh_token"] = Refresh;
        ExternalStart start = await f.BeginAsync("tenant-a", "oauth");

        using HttpResponseMessage response = await f.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        ProviderTokens tokens = Assert.Single(sink.Received);
        Assert.Equal(Refresh, tokens.RevealRefreshToken());
        Assert.Null(tokens.RevealAccessToken());
        Assert.Null(tokens.AccessTokenExpiresAt);
        Assert.Empty(tokens.Scopes);
        Assert.Equal("oauth-subject", tokens.Account.Subject);
        Assert.Equal(
            ExternalLoginProtocol.OAuth2,
            tokens.Account.ExternalAccount!.Protocol
        );
        Assert.StartsWith(
            "external.",
            tokens.Account.ProviderId,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task RuntimeOAuthApiAccessReadsTheScopeOfTheTokenResponse()
    {
        var sink = new RecordingTokenSink();
        await using ExternalRuntimeFixture f = await StartAsync(
            ProviderTokenRetention.ApiAccess,
            sink
        );
        f.TokenResponseShape = response => response["scope"] = "read:user";
        ExternalStart start = await f.BeginAsync("tenant-a", "oauth");

        using HttpResponseMessage response = await f.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        ProviderTokens tokens = Assert.Single(sink.Received);
        Assert.Equal(Access, tokens.RevealAccessToken());
        Assert.Null(tokens.RevealRefreshToken());
        Assert.Equal("read:user", string.Join(' ', tokens.Scopes));
    }

    [Fact]
    public async Task RuntimeOAuthApiAccessReportsTheRequestedScopesWithoutAGrantedOne()
    {
        var sink = new RecordingTokenSink();
        await using ExternalRuntimeFixture f = await StartAsync(
            ProviderTokenRetention.ApiAccess,
            sink
        );
        ExternalStart start = await f.BeginAsync("tenant-a", "oauth");

        using HttpResponseMessage response = await f.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(
            "read:user",
            string.Join(' ', Assert.Single(sink.Received).Scopes)
        );
    }

    [Fact]
    public async Task RuntimeRevocationDropsAnExpiringAccessTokenAndKeepsAPermanentOne()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using ExternalRuntimeFixture f = await StartAsync(
            ProviderTokenRetention.Revocation,
            sink
        );
        ExternalStart expiring = await f.BeginAsync("tenant-a", "oauth");

        using (HttpResponseMessage first = await f.CompleteAsync(expiring))
        {
            Assert.Equal(HttpStatusCode.Redirect, first.StatusCode);
        }
        Assert.Empty(sink.Received);
        Assert.Equal(1, metrics.Count("redirect", "no-token"));

        // A GitHub OAuth app token does not expire: no expires_in.
        f.TokenResponseShape = response => response.Remove("expires_in");
        ExternalStart permanent = await f.BeginAsync("tenant-a", "oauth");

        using (HttpResponseMessage second = await f.CompleteAsync(permanent))
        {
            Assert.Equal(HttpStatusCode.Redirect, second.StatusCode);
        }
        ProviderTokens tokens = Assert.Single(sink.Received);
        Assert.Equal(Access, tokens.RevealAccessToken());
        Assert.Null(tokens.RevealRefreshToken());
    }

    [Theory]
    [InlineData("same")]
    [InlineData("oauth")]
    public async Task ARejectedRuntimeLoginCallsNoSink(string provider)
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using ExternalRuntimeFixture f = await StartAsync(
            ProviderTokenRetention.ApiAccess,
            sink
        );
        f.Completion.Reject = true;
        ExternalStart start = await f.BeginAsync("tenant-a", provider);

        using HttpResponseMessage response = await f.CompleteAsync(start);

        Assert.NotEqual(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Empty(sink.Received);
        Assert.Equal(0, metrics.Total());
        Assert.DoesNotContain(f.Logs, message =>
            message.Contains(Access, StringComparison.Ordinal)
            || message.Contains(Refresh, StringComparison.Ordinal)
        );
    }

    [Fact]
    public async Task ARuntimeReauthenticationNeverCallsTheSinks()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using ExternalRuntimeFixture f = await StartAsync(
            ProviderTokenRetention.ApiAccess,
            sink,
            oidcReauthentication: true
        );
        ExternalStart start = await f.BeginReauthenticationStartAsync(
            "tenant-a",
            "same"
        );

        using HttpResponseMessage response = await f.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Single(f.Completion.Logins);
        Assert.Empty(sink.Received);
        Assert.Equal(0, metrics.Total());
    }

    [Fact]
    public async Task AThrowingRuntimeSinkLeavesTheLoginIntact()
    {
        using var metrics = new CaptureMetrics();
        var failing = new RecordingTokenSink
        {
            Failure = new InvalidOperationException("sink-private-canary"),
        };
        var next = new RecordingTokenSink();
        await using ExternalRuntimeFixture f = await StartAsync(
            ProviderTokenRetention.ApiAccess,
            failing,
            next: next
        );
        ExternalStart start = await f.BeginAsync("tenant-a", "same");

        using HttpResponseMessage response = await f.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/done", response.Headers.Location!.OriginalString);
        Assert.Single(f.Completion.Logins);
        Assert.Single(failing.Received);
        Assert.Single(next.Received);
        Assert.Equal(1, metrics.Count("redirect", "sink-failed"));
        Assert.DoesNotContain(f.Logs, message =>
            message.Contains("sink-private-canary", StringComparison.Ordinal)
            || message.Contains(Access, StringComparison.Ordinal)
        );
    }

    [Fact]
    public async Task NoRetentionChangesNothingForARuntimeProvider()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using ExternalRuntimeFixture f = await StartAsync(
            ProviderTokenRetention.None,
            sink
        );
        ExternalStart start = await f.BeginAsync("tenant-a", "oauth");

        using HttpResponseMessage response = await f.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Empty(sink.Received);
        Assert.Equal(0, metrics.Total());
    }

    [Fact]
    public async Task NoTokenIsInTheRuntimeCookiesRedirectOrStart()
    {
        var sink = new RecordingTokenSink();
        await using ExternalRuntimeFixture f = await StartAsync(
            ProviderTokenRetention.ApiAccess,
            sink
        );
        f.TokenResponseShape = response => response["refresh_token"] = Refresh;
        ExternalStart start = await f.BeginAsync("tenant-a", "same");
        ExternalCallback callback = await f.AuthorizeAsync(start);

        using HttpResponseMessage response = await f.CallbackAsync(
            callback,
            start.Cookies
        );

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        string everything = string.Join(
            '\n',
            response
                .Headers.Select(header =>
                    header.Key + ": " + string.Join(',', header.Value)
                )
                .Append(start.Url.AbsoluteUri)
                .Append(start.Cookies)
                .Append(callback.State)
        );
        Assert.DoesNotContain(Refresh, everything, StringComparison.Ordinal);
        Assert.DoesNotContain(Access, everything, StringComparison.Ordinal);
        Assert.Single(sink.Received);
    }

    private static async Task<ExternalRuntimeFixture> StartAsync(
        ProviderTokenRetention retention,
        RecordingTokenSink sink,
        RecordingTokenSink? next = null,
        bool oidcReauthentication = false
    ) =>
        await ExternalRuntimeFixture.StartAsync(
            oidcReauthentication: oidcReauthentication,
            tokenRetention: retention,
            services: (_, services) =>
            {
                services.AddSingleton<IProviderTokenSink>(sink);
                if (next is not null)
                {
                    services.AddSingleton<IProviderTokenSink>(next);
                }
            }
        );
}
