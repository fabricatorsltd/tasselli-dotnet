using System.Net;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// Provider token capture in the redirect flow of a fixed provider (RFC 0009):
// what the sinks get, when they run, and that nothing else ever holds a token.
[Collection("provider-token-capture")]
public sealed class ProviderTokenCaptureTests
{
    private const string Refresh = "provider-refresh-token-canary";
    private const string Access = "provider-access-token-canary";

    [Fact]
    public async Task RevocationHandsOverTheRefreshTokenAfterTheCompletion()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using OidcFixture f = await StartAsync(
            OidcProviderProfile.Google,
            ProviderTokenRetention.Revocation,
            sink
        );
        int loginsAtCall = -1;
        sink.OnAccept = _ => loginsAtCall = f.Completion.Logins.Count;

        using HttpResponseMessage response = await LoginAsync(f);

        Assert.True(response.StatusCode == HttpStatusCode.Redirect, f.Failure);
        Assert.Equal("/done", response.Headers.Location!.OriginalString);
        Assert.Equal(1, loginsAtCall);
        ProviderTokens tokens = Assert.Single(sink.Received);
        Assert.Equal(Refresh, tokens.RevealRefreshToken());
        Assert.Null(tokens.RevealAccessToken());
        Assert.Null(tokens.AccessTokenExpiresAt);
        Assert.Empty(tokens.Scopes);
        Assert.Equal("test-client", tokens.OAuthClientId);
        Assert.Equal(OidcLoginPurpose.Login, tokens.Purpose);
        Assert.Equal("trusted-product-intent", tokens.ContextId);
        Assert.Equal(ProviderTokenOrigin.Redirect, tokens.Origin);
        Assert.Equal(f.Clock.Now.ToUniversalTime(), tokens.ReceivedAt);
        Assert.Equal("test-provider", tokens.Account.ProviderId);
        Assert.Equal(f.Origin.AbsoluteUri.TrimEnd('/'), tokens.Account.Issuer);
        Assert.Equal("external-subject", tokens.Account.Subject);
        Assert.Null(tokens.Account.ExternalAccount);
        Assert.Null(tokens.Subject);
        Assert.Equal(1, metrics.Count("redirect", "delivered"));
        Assert.Equal(1, metrics.Total());
    }

    [Fact]
    public async Task ApiAccessHandsOverBothTokensTheExpiryAndTheGrantedScopes()
    {
        var sink = new RecordingTokenSink();
        await using OidcFixture f = await StartAsync(
            OidcProviderProfile.Apple,
            ProviderTokenRetention.ApiAccess,
            sink
        );
        f.TokenResponseShape = response =>
            response["scope"] = "openid email extra:scope";

        using HttpResponseMessage response = await LoginAsync(f);

        Assert.True(response.StatusCode == HttpStatusCode.Redirect, f.Failure);
        ProviderTokens tokens = Assert.Single(sink.Received);
        Assert.Equal(Refresh, tokens.RevealRefreshToken());
        Assert.Equal(Access, tokens.RevealAccessToken());
        Assert.Equal(
            f.Clock.Now.ToUniversalTime().AddSeconds(300),
            tokens.AccessTokenExpiresAt
        );
        Assert.Equal(
            "openid email extra:scope",
            string.Join(' ', tokens.Scopes)
        );
    }

    [Fact]
    public async Task ApiAccessWithoutAGrantedScopeReportsTheRequestedOnes()
    {
        var sink = new RecordingTokenSink();
        await using OidcFixture f = await StartAsync(
            OidcProviderProfile.Google,
            ProviderTokenRetention.ApiAccess,
            sink
        );

        using HttpResponseMessage response = await LoginAsync(f);

        Assert.True(response.StatusCode == HttpStatusCode.Redirect, f.Failure);
        Assert.Equal(
            "openid email profile",
            string.Join(' ', Assert.Single(sink.Received).Scopes)
        );
    }

    [Fact]
    public async Task AGrantedScopeOutsideTheGrammarIsDroppedAndCounted()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using OidcFixture f = await StartAsync(
            OidcProviderProfile.Google,
            ProviderTokenRetention.ApiAccess,
            sink
        );
        f.TokenResponseShape = response => response["scope"] = "a b bad\"scope";

        using HttpResponseMessage response = await LoginAsync(f);

        Assert.True(response.StatusCode == HttpStatusCode.Redirect, f.Failure);
        ProviderTokens tokens = Assert.Single(sink.Received);
        Assert.Empty(tokens.Scopes);
        Assert.Equal(Refresh, tokens.RevealRefreshToken());
        Assert.Equal(1, metrics.Count("redirect", "invalid"));
        Assert.Equal(1, metrics.Count("redirect", "delivered"));
    }

    [Fact]
    public async Task ATokenOutsideTheBoundsIsDroppedAndCounted()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using OidcFixture f = await StartAsync(
            OidcProviderProfile.Google,
            ProviderTokenRetention.ApiAccess,
            sink
        );
        f.TokenResponseShape = response =>
            response["refresh_token"] = new string('r', 16_385);

        using HttpResponseMessage response = await LoginAsync(f);

        Assert.True(response.StatusCode == HttpStatusCode.Redirect, f.Failure);
        ProviderTokens tokens = Assert.Single(sink.Received);
        Assert.Null(tokens.RevealRefreshToken());
        Assert.Equal(Access, tokens.RevealAccessToken());
        Assert.Equal(1, metrics.Count("redirect", "invalid"));
    }

    [Fact]
    public async Task RevocationDropsAnExpiringAccessTokenWithNoRefreshToken()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using OidcFixture f = await StartAsync(
            OidcProviderProfile.Google,
            ProviderTokenRetention.Revocation,
            sink
        );
        // A returning Google user: no refresh token at the code exchange.
        f.TokenResponseShape = response => response.Remove("refresh_token");

        using HttpResponseMessage response = await LoginAsync(f);

        Assert.True(response.StatusCode == HttpStatusCode.Redirect, f.Failure);
        Assert.Empty(sink.Received);
        Assert.Single(f.Completion.Logins);
        Assert.Equal(1, metrics.Count("redirect", "no-token"));
        Assert.Equal(1, metrics.Total());
        AssertNoSecretInLogs(f);
    }

    [Fact]
    public async Task RevocationKeepsAnAccessTokenThatDoesNotExpire()
    {
        var sink = new RecordingTokenSink();
        await using OidcFixture f = await StartAsync(
            OidcProviderProfile.Google,
            ProviderTokenRetention.Revocation,
            sink
        );
        f.TokenResponseShape = response =>
        {
            response.Remove("refresh_token");
            response.Remove("expires_in");
        };

        using HttpResponseMessage response = await LoginAsync(f);

        Assert.True(response.StatusCode == HttpStatusCode.Redirect, f.Failure);
        ProviderTokens tokens = Assert.Single(sink.Received);
        Assert.Null(tokens.RevealRefreshToken());
        Assert.Equal(Access, tokens.RevealAccessToken());
        Assert.Null(tokens.AccessTokenExpiresAt);
    }

    [Fact]
    public async Task RevocationPrefersTheRefreshTokenToANonExpiringAccessToken()
    {
        var sink = new RecordingTokenSink();
        await using OidcFixture f = await StartAsync(
            OidcProviderProfile.Google,
            ProviderTokenRetention.Revocation,
            sink
        );
        f.TokenResponseShape = response => response.Remove("expires_in");

        using HttpResponseMessage response = await LoginAsync(f);

        Assert.True(response.StatusCode == HttpStatusCode.Redirect, f.Failure);
        ProviderTokens tokens = Assert.Single(sink.Received);
        Assert.Equal(Refresh, tokens.RevealRefreshToken());
        Assert.Null(tokens.RevealAccessToken());
    }

    [Fact]
    public async Task AResponseWithOnlyAnOutOfBoundsTokenCallsNoSink()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using OidcFixture f = await StartAsync(
            OidcProviderProfile.Google,
            ProviderTokenRetention.ApiAccess,
            sink
        );
        f.TokenResponseShape = response =>
        {
            response.Remove("refresh_token");
            response["access_token"] = new string('a', 16_385);
        };

        using HttpResponseMessage response = await LoginAsync(f);

        Assert.True(response.StatusCode == HttpStatusCode.Redirect, f.Failure);
        Assert.Empty(sink.Received);
        Assert.Equal(1, metrics.Count("redirect", "invalid"));
        Assert.Equal(1, metrics.Count("redirect", "no-token"));
    }

    [Fact]
    public async Task ARejectedLoginCallsNoSinkAndLeavesNoItem()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        var probe = new Probe();
        await using OidcFixture f = await StartAsync(
            OidcProviderProfile.Google,
            ProviderTokenRetention.Revocation,
            sink,
            probe: probe
        );
        f.Completion.Reject = true;

        using HttpResponseMessage response = await LoginAsync(f);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(sink.Received);
        Assert.True(probe.CapturedAtValidation);
        Assert.False(probe.ItemAfterTicket);
        Assert.Equal(0, metrics.Total());
        AssertNoSecretInLogs(f);
    }

    [Fact]
    public async Task AFailureAfterTheCaptureRemovesTheItemInTheRemoteFailure()
    {
        var sink = new RecordingTokenSink();
        var probe = new Probe { FailAfterValidation = true };
        await using OidcFixture f = await StartAsync(
            OidcProviderProfile.Google,
            ProviderTokenRetention.Revocation,
            sink,
            probe: probe
        );

        using HttpResponseMessage response = await LoginAsync(f);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(sink.Received);
        Assert.Empty(f.Completion.Logins);
        Assert.True(probe.CapturedAtValidation);
        Assert.False(probe.ItemAfterRemoteFailure);
        Assert.Null(probe.ItemAfterTicket);
    }

    [Fact]
    public async Task ASuccessfulLoginLeavesNoItemAndNoTokenInTheTicket()
    {
        var sink = new RecordingTokenSink();
        var probe = new Probe();
        await using OidcFixture f = await StartAsync(
            OidcProviderProfile.Google,
            ProviderTokenRetention.ApiAccess,
            sink,
            probe: probe
        );
        bool itemAtSink = true;
        sink.OnAccept = _ => itemAtSink = probe.ItemNow(probe.Http!);

        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);
        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback
        );

        Assert.True(response.StatusCode == HttpStatusCode.Redirect, f.Failure);
        Assert.Single(sink.Received);
        Assert.True(probe.CapturedAtValidation);
        Assert.False(itemAtSink);
        Assert.False(probe.ItemAfterTicket);
        // SaveTokens stays false: neither the properties nor the principal
        // of the ticket, the cookies, the state or the redirect carry one.
        Assert.Equal(0, probe.StoredTokens);
        string everything = string.Join(
            '\n',
            probe
                .PropertyValues.Concat(probe.Claims)
                .Concat(response.Headers.GetValues("Set-Cookie"))
                .Append(response.Headers.Location!.OriginalString)
                .Append(start.Url.AbsoluteUri)
                .Append(start.Cookies)
                .Append(callback.State)
        );
        Assert.DoesNotContain(Refresh, everything, StringComparison.Ordinal);
        Assert.DoesNotContain(Access, everything, StringComparison.Ordinal);
        AssertNoSecretInLogs(f);
    }

    [Fact]
    public async Task AThrowingSinkDoesNotStopTheNextOneOrFailTheLogin()
    {
        using var metrics = new CaptureMetrics();
        var failing = new RecordingTokenSink
        {
            Failure = new InvalidOperationException("sink-private-canary"),
        };
        var next = new RecordingTokenSink();
        await using OidcFixture f = await StartAsync(
            OidcProviderProfile.Google,
            ProviderTokenRetention.Revocation,
            failing,
            next
        );

        using HttpResponseMessage response = await LoginAsync(f);

        Assert.True(response.StatusCode == HttpStatusCode.Redirect, f.Failure);
        Assert.Equal("/done", response.Headers.Location!.OriginalString);
        Assert.Single(failing.Received);
        Assert.Single(next.Received);
        Assert.Single(f.Completion.Logins);
        Assert.Equal(1, metrics.Count("redirect", "sink-failed"));
        Assert.Equal(0, metrics.Count("redirect", "delivered"));
        Assert.Contains(f.Logs.Messages, message =>
            message.Contains("test-provider", StringComparison.Ordinal)
            && message.Contains("sink-failed", StringComparison.Ordinal)
        );
        AssertNoSecretInLogs(f);
        Assert.DoesNotContain(f.Logs.Messages, message =>
            message.Contains("sink-private-canary", StringComparison.Ordinal)
        );
    }

    [Fact]
    public async Task ASinkPastItsBudgetIsCanceledAndCountedAndTheLoginGoesOn()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink { Hang = true };
        await using OidcFixture f = await StartAsync(
            OidcProviderProfile.Google,
            ProviderTokenRetention.Revocation,
            sink
        );
        f.Clock.CompressRedemptionBudget = true;

        using HttpResponseMessage response = await LoginAsync(f)
            .WaitAsync(TimeSpan.FromSeconds(30));

        Assert.True(response.StatusCode == HttpStatusCode.Redirect, f.Failure);
        Assert.Equal("/done", response.Headers.Location!.OriginalString);
        Assert.Single(sink.Received);
        Assert.False(sink.Canceled);
        Assert.Equal(1, metrics.Count("redirect", "sink-failed"));
        Assert.Equal(0, metrics.Count("redirect", "delivered"));
    }

    [Fact]
    public async Task ASinkThatThrowsSynchronouslyIsIsolatedToo()
    {
        var sink = new RecordingTokenSink();
        await using OidcFixture f = await StartAsync(
            OidcProviderProfile.Google,
            ProviderTokenRetention.Revocation,
            sink
        );
        sink.OnAccept = _ => throw new InvalidOperationException("boom");

        using HttpResponseMessage response = await LoginAsync(f);

        Assert.True(response.StatusCode == HttpStatusCode.Redirect, f.Failure);
        Assert.Empty(sink.Received);
    }

    [Fact]
    public async Task AReauthenticationNeverCallsTheSinks()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        await using OidcFixture f = await StartAsync(
            OidcProviderProfile.Google,
            ProviderTokenRetention.ApiAccess,
            sink,
            reauthentication: true,
            force: true
        );
        OidcReauthenticationContext binding = new(
            new("cloud", TestUserIds.Of("oidc-only-user")),
            Guid.NewGuid(),
            new('a', 64),
            f.Origin.AbsoluteUri.TrimEnd('/'),
            "external-subject",
            new('c', 64),
            TimeSpan.FromMinutes(2)
        );
        f.Context = new(
            "trusted-operation-intent",
            OidcLoginPurpose.Reauthenticate,
            "/confirmed"
        )
        {
            Reauthentication = binding,
        };
        f.Reauthentication.Expected = binding;

        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);
        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback
        );

        Dictionary<string, StringValues> query = QueryHelpers.ParseQuery(
            start.Url.Query
        );
        Assert.Equal("login", query["prompt"]);
        Assert.False(query.ContainsKey("access_type"));
        Assert.True(response.StatusCode == HttpStatusCode.Redirect, f.Failure);
        Assert.Equal("/confirmed", response.Headers.Location!.OriginalString);
        Assert.Single(f.Reauthentication.Verifications);
        Assert.Empty(sink.Received);
        Assert.Equal(0, metrics.Total());
    }

    [Fact]
    public async Task NoRetentionChangesNothingEvenWithASinkRegistered()
    {
        using var metrics = new CaptureMetrics();
        var sink = new RecordingTokenSink();
        var probe = new Probe();
        await using OidcFixture f = await StartAsync(
            OidcProviderProfile.Google,
            ProviderTokenRetention.None,
            sink,
            probe: probe
        );

        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);
        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback
        );

        Assert.True(response.StatusCode == HttpStatusCode.Redirect, f.Failure);
        Dictionary<string, StringValues> query = QueryHelpers.ParseQuery(
            start.Url.Query
        );
        Assert.False(query.ContainsKey("access_type"));
        Assert.False(query.ContainsKey("prompt"));
        Assert.Empty(sink.Received);
        Assert.False(probe.CapturedAtValidation);
        Assert.Equal(0, metrics.Total());
    }

    [Theory]
    [InlineData(OidcProviderProfile.Google, ProviderTokenRetention.None, false)]
    [InlineData(
        OidcProviderProfile.Google,
        ProviderTokenRetention.Revocation,
        true
    )]
    [InlineData(
        OidcProviderProfile.Google,
        ProviderTokenRetention.ApiAccess,
        true
    )]
    [InlineData(
        OidcProviderProfile.Apple,
        ProviderTokenRetention.ApiAccess,
        false
    )]
    [InlineData(
        OidcProviderProfile.Microsoft,
        ProviderTokenRetention.ApiAccess,
        false
    )]
    public async Task OnlyAGoogleProviderWithRetentionAsksForOfflineAccess(
        OidcProviderProfile profile,
        ProviderTokenRetention retention,
        bool offline
    )
    {
        await using OidcFixture f = await StartAsync(
            profile,
            retention,
            new RecordingTokenSink()
        );

        OidcBrowserStart start = await f.BeginAsync();

        Dictionary<string, StringValues> query = QueryHelpers.ParseQuery(
            start.Url.Query
        );
        Assert.Equal(offline, query.ContainsKey("access_type"));
        if (offline)
        {
            Assert.Equal("offline", query["access_type"]);
        }
        Assert.False(query.ContainsKey("prompt"));
    }

    [Fact]
    public async Task ForcingARefreshTokenAddsTheConsentPromptOnly()
    {
        await using OidcFixture f = await StartAsync(
            OidcProviderProfile.Google,
            ProviderTokenRetention.Revocation,
            new RecordingTokenSink(),
            force: true
        );

        OidcBrowserStart start = await f.BeginAsync();

        Dictionary<string, StringValues> query = QueryHelpers.ParseQuery(
            start.Url.Query
        );
        Assert.Equal("consent", query["prompt"]);
        Assert.Equal("offline", query["access_type"]);
    }

    [Fact]
    public async Task AProductLoginCompletionNamesTheSubjectForTheSink()
    {
        var sink = new RecordingTokenSink();
        var subject = new AuthenticationSubject("product", Guid.NewGuid());
        await using OidcFixture f = await StartAsync(
            OidcProviderProfile.Google,
            ProviderTokenRetention.Revocation,
            sink,
            more: (_, services) =>
                services.AddScoped<IOidcLoginCompletion>(
                    provider => new SubjectCompletion(
                        provider.GetRequiredService<ProviderTokenSubject>(),
                        subject
                    )
                )
        );

        using HttpResponseMessage response = await LoginAsync(f);

        Assert.True(response.StatusCode == HttpStatusCode.Redirect, f.Failure);
        ProviderTokens tokens = Assert.Single(sink.Received);
        Assert.Equal(subject, tokens.Subject);
        Assert.Equal(OidcLoginPurpose.Login, tokens.Purpose);
    }

    [Fact]
    public async Task AProductLinkCompletionNamesTheSubjectForTheSink()
    {
        var sink = new RecordingTokenSink();
        var subject = new AuthenticationSubject("product", Guid.NewGuid());
        await using OidcFixture f = await StartAsync(
            OidcProviderProfile.Google,
            ProviderTokenRetention.Revocation,
            sink,
            more: (_, services) =>
                services.AddScoped<IOidcLoginCompletion>(
                    provider => new SubjectCompletion(
                        provider.GetRequiredService<ProviderTokenSubject>(),
                        subject
                    )
                )
        );
        f.Context = new("link-context", OidcLoginPurpose.Link, "/done");

        using HttpResponseMessage response = await LoginAsync(f);

        Assert.True(response.StatusCode == HttpStatusCode.Redirect, f.Failure);
        ProviderTokens tokens = Assert.Single(sink.Received);
        Assert.Equal(subject, tokens.Subject);
        Assert.Equal(OidcLoginPurpose.Link, tokens.Purpose);
        Assert.Equal("link-context", tokens.ContextId);
    }

    [Fact]
    public async Task ASecondDifferentSubjectRejectsTheLoginBeforeAnySink()
    {
        var sink = new RecordingTokenSink();
        await using OidcFixture f = await StartAsync(
            OidcProviderProfile.Google,
            ProviderTokenRetention.Revocation,
            sink,
            more: (_, services) =>
                services.AddScoped<IOidcLoginCompletion>(
                    provider => new SubjectCompletion(
                        provider.GetRequiredService<ProviderTokenSubject>(),
                        new("product", Guid.NewGuid()),
                        new("product", Guid.NewGuid())
                    )
                )
        );

        using HttpResponseMessage response = await LoginAsync(f);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(sink.Received);
    }

    private static async Task<OidcFixture> StartAsync(
        OidcProviderProfile profile,
        ProviderTokenRetention retention,
        RecordingTokenSink sink,
        RecordingTokenSink? next = null,
        Probe? probe = null,
        bool reauthentication = false,
        bool force = false,
        Action<OidcFixture, IServiceCollection>? more = null
    ) =>
        await OidcFixture.StartAsync(
            profile,
            reauthentication: reauthentication,
            provider: provider =>
                provider with
                {
                    TokenRetention = retention,
                    AllowUnrevocableRetention =
                        profile == OidcProviderProfile.Microsoft,
                    ForceRefreshToken = force,
                },
            services: (fixture, services) =>
            {
                more?.Invoke(fixture, services);
                services.TryAddSingleton<IOidcLoginCompletion>(
                    fixture.Completion
                );
                services.AddSingleton<IProviderTokenSink>(sink);
                if (next is not null)
                {
                    services.AddSingleton<IProviderTokenSink>(next);
                }
                if (probe is not null)
                {
                    Observe(fixture, services, probe);
                }
            }
        );

    private static async Task<HttpResponseMessage> LoginAsync(OidcFixture f)
    {
        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);
        return await f.CallbackAsync(start, callback);
    }

    private static void AssertNoSecretInLogs(OidcFixture f)
    {
        Assert.DoesNotContain(f.Logs.Messages, message =>
            message.Contains(Refresh, StringComparison.Ordinal)
            || message.Contains(Access, StringComparison.Ordinal)
        );
    }

    // Wraps the handler's events to look at the request after the bridge ran.
    private static void Observe(
        OidcFixture fixture,
        IServiceCollection services,
        Probe probe
    ) =>
        services.Configure<OpenIdConnectOptions>(
            fixture.Provider.Scheme,
            options => Wrap(options, probe)
        );

    private static void Wrap(OpenIdConnectOptions options, Probe probe)
    {
        Func<TokenValidatedContext, Task> validated = options
            .Events
            .OnTokenValidated;
        Func<TicketReceivedContext, Task> ticket = options
            .Events
            .OnTicketReceived;
        Func<RemoteFailureContext, Task> failure = options
            .Events
            .OnRemoteFailure;
        options.Events.OnTokenValidated = async context =>
        {
            await validated(context);
            probe.Http = context.HttpContext;
            probe.CapturedAtValidation = probe.ItemNow(context.HttpContext);
            if (probe.FailAfterValidation)
            {
                throw new InvalidOperationException("late failure");
            }
        };
        options.Events.OnTicketReceived = async context =>
        {
            probe.PropertyValues =
            [
                .. context.Properties!.Items.Values.Select(value =>
                    value ?? ""
                ),
            ];
            probe.Claims =
            [
                .. context.Principal!.Claims.Select(claim =>
                    claim.Type + "=" + claim.Value
                ),
            ];
            probe.StoredTokens = context.Properties.GetTokens().Count();
            await ticket(context);
            probe.ItemAfterTicket = probe.ItemNow(context.HttpContext);
        };
        options.Events.OnRemoteFailure = async context =>
        {
            await failure(context);
            probe.ItemAfterRemoteFailure = probe.ItemNow(context.HttpContext);
        };
    }

    private sealed class Probe
    {
        public bool FailAfterValidation { get; set; }
        public bool CapturedAtValidation { get; set; }
        public bool? ItemAfterTicket { get; set; }
        public bool ItemAfterRemoteFailure { get; set; } = true;
        public string[] PropertyValues { get; set; } = [];
        public string[] Claims { get; set; } = [];
        public int StoredTokens { get; set; } = -1;
        public HttpContext? Http { get; set; }

        public bool ItemNow(HttpContext http) =>
            http.Items.ContainsKey(ProviderTokenItem.Key);
    }

    private sealed class SubjectCompletion(
        ProviderTokenSubject holder,
        params AuthenticationSubject[] subjects
    ) : IOidcLoginCompletion
    {
        public Task CompleteAsync(
            ValidatedOidcLogin login,
            CancellationToken cancellationToken
        )
        {
            foreach (AuthenticationSubject subject in subjects)
            {
                holder.Set(subject);
            }
            return Task.CompletedTask;
        }
    }
}
