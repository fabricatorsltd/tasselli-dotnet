using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Mailing;
using Tasselli.Mailing.MicrosoftGraph;

namespace Tasselli.Integrations.Tests;

public sealed class GraphApplicationTokenTests
{
    internal const string ClientId = "11111111-2222-3333-4444-555555555555";
    internal const string Secret = "client-secret-canary";

    [Fact]
    public async Task TokensAreCachedAndRefreshedBeforeExpiry()
    {
        await using TokenServer server = await TokenServer.StartAsync();
        var clock = new ManualClock();
        using var source = new GraphApplicationTokenSource(
            server.Options(),
            clock
        );
        GraphApplicationToken first = await source.GetAsync();
        Assert.Equal("app-token-1", first.Reveal());
        Assert.Equal(clock.Now.AddHours(1), first.ExpiresAt);
        clock.Now = clock.Now.AddMinutes(54);
        Assert.Same(first, await source.GetAsync());
        Assert.Single(server.Requests);
        clock.Now = clock.Now.AddMinutes(1);
        Assert.Same(first, await source.GetAsync());
        GraphApplicationToken second = await RefreshedAsync(source, first);
        Assert.Equal("app-token-2", second.Reveal());
        Assert.Equal(2, server.Requests.Count);
        clock.Now = first.ExpiresAt.AddSeconds(-30);
        Assert.Same(second, await source.GetAsync());
    }

    [Fact]
    public async Task EarlyRefreshFailureKeepsTheUnexpiredTokenAndBacksOff()
    {
        await using TokenServer server = await TokenServer.StartAsync();
        var clock = new ManualClock();
        using var source = new GraphApplicationTokenSource(
            server.Options(),
            clock
        );
        GraphApplicationToken first = await source.GetAsync();
        clock.Now = clock.Now.AddMinutes(55);
        server.Status = 503;
        Assert.Same(first, await source.GetAsync());
        await WaitForAsync(() => server.Requests.Count == 2);
        await Task.Delay(100);
        Assert.Same(first, await source.GetAsync());
        Assert.Equal(2, server.Requests.Count);
        clock.Now = first.ExpiresAt.AddSeconds(-30);
        MailSubmissionException late =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                source.GetAsync()
            );
        Assert.Equal(MailFailure.Unavailable, late.Failure);
        Assert.Equal(3, server.Requests.Count);
    }

    [Fact]
    public async Task RetryAfterBlocksTokenRequestsUntilItPasses()
    {
        await using TokenServer server = await TokenServer.StartAsync();
        server.Status = 429;
        var clock = new ManualClock();
        using var source = new GraphApplicationTokenSource(
            server.Options(),
            clock
        );
        MailSubmissionException first =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                source.GetAsync()
            );
        server.Status = 200;
        clock.Now = clock.Now.AddSeconds(10);
        MailSubmissionException second =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                source.GetAsync()
            );
        Assert.NotSame(first, second);
        Assert.Equal(MailFailure.Throttled, second.Failure);
        Assert.Equal(TimeSpan.FromSeconds(20), second.RetryAfter);
        Assert.Equal(429, second.StatusCode);
        Assert.Single(server.Requests);
        clock.Now = clock.Now.AddSeconds(20);
        Assert.Equal("app-token-2", (await source.GetAsync()).Reveal());
        Assert.Equal(2, server.Requests.Count);
    }

    [Fact]
    public async Task DisposedSourcesFailAsUnavailableConfiguration()
    {
        await using TokenServer server = await TokenServer.StartAsync();
        var source = new GraphApplicationTokenSource(
            server.Options(),
            new ManualClock()
        );
        source.Dispose();
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                source.GetAsync()
            );
        Assert.Equal(MailFailure.Unavailable, error.Failure);
        Assert.Equal(
            MailTransportCause.Configuration,
            error.Diagnostics?.Cause
        );
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task ShortLifetimesRefreshAtHalfLife()
    {
        await using TokenServer server = await TokenServer.StartAsync();
        server.ExpiresIn = 120;
        var clock = new ManualClock();
        using var source = new GraphApplicationTokenSource(
            server.Options(),
            clock
        );
        GraphApplicationToken first = await source.GetAsync();
        clock.Now = clock.Now.AddSeconds(59);
        Assert.Same(first, await source.GetAsync());
        clock.Now = clock.Now.AddSeconds(1);
        Assert.NotSame(first, await source.GetAsync());
        Assert.Equal(2, server.Requests.Count);
    }

    [Fact]
    public async Task ConcurrentCallersTriggerExactlyOneTokenRequest()
    {
        await using TokenServer server = await TokenServer.StartAsync();
        server.Hold = new(TaskCreationOptions.RunContinuationsAsynchronously);
        using var source = new GraphApplicationTokenSource(
            server.Options(),
            new ManualClock()
        );
        Task<GraphApplicationToken>[] callers =
        [
            .. Enumerable.Range(0, 20).Select(_ => source.GetAsync()),
        ];
        await server.Arrived.Task.WaitAsync(TimeSpan.FromSeconds(60));
        server.Hold.SetResult();
        GraphApplicationToken[] tokens = await Task.WhenAll(callers);
        Assert.All(tokens, token => Assert.Same(tokens[0], token));
        Assert.Single(server.Requests);
    }

    [Theory]
    [InlineData(GraphClientAssertionAlgorithm.Ps256, "PS256")]
    [InlineData(GraphClientAssertionAlgorithm.Rs256, "RS256")]
    public async Task CertificateAssertionsAreSignedShortLivedAndBoundToTheEndpoint(
        GraphClientAssertionAlgorithm algorithm,
        string name
    )
    {
        await using TokenServer server = await TokenServer.StartAsync();
        using X509Certificate2 certificate = Certificate();
        var clock = new ManualClock();
        GraphApplicationTokenOptions options = server.Options(certificate);
        options.AssertionAlgorithm = algorithm;
        using var source = new GraphApplicationTokenSource(options, clock);
        await source.GetAsync();
        Dictionary<string, string> form = Assert.Single(server.Requests);
        Assert.Equal(ClientId, form["client_id"]);
        Assert.Equal("client_credentials", form["grant_type"]);
        Assert.Equal("https://graph.microsoft.com/.default", form["scope"]);
        Assert.Equal(
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            form["client_assertion_type"]
        );
        Assert.False(form.ContainsKey("client_secret"));
        string[] segments = form["client_assertion"].Split('.');
        Assert.Equal(3, segments.Length);
        using var header = JsonDocument.Parse(
            Base64Url.DecodeFromChars(segments[0])
        );
        using var payload = JsonDocument.Parse(
            Base64Url.DecodeFromChars(segments[1])
        );
        Assert.Equal(name, header.RootElement.GetProperty("alg").GetString());
        Assert.Equal("JWT", header.RootElement.GetProperty("typ").GetString());
        Assert.Equal(
            Base64Url.EncodeToString(SHA256.HashData(certificate.RawData)),
            header.RootElement.GetProperty("x5t#S256").GetString()
        );
        JsonElement claims = payload.RootElement;
        Assert.Equal(
            server.TokenEndpoint.AbsoluteUri,
            claims.GetProperty("aud").GetString()
        );
        Assert.Equal(ClientId, claims.GetProperty("iss").GetString());
        Assert.Equal(ClientId, claims.GetProperty("sub").GetString());
        long now = clock.Now.ToUnixTimeSeconds();
        Assert.Equal(now, claims.GetProperty("nbf").GetInt64());
        Assert.Equal(now, claims.GetProperty("iat").GetInt64());
        Assert.Equal(now + 300, claims.GetProperty("exp").GetInt64());
        Assert.Matches(
            "^[0-9a-f]{32}$",
            claims.GetProperty("jti").GetString()!
        );
        using RSA key = certificate.GetRSAPublicKey()!;
        Assert.True(
            key.VerifyData(
                Encoding.ASCII.GetBytes(segments[0] + "." + segments[1]),
                Base64Url.DecodeFromChars(segments[2]),
                HashAlgorithmName.SHA256,
                algorithm == GraphClientAssertionAlgorithm.Rs256
                    ? RSASignaturePadding.Pkcs1
                    : RSASignaturePadding.Pss
            )
        );
        clock.Now = clock.Now.AddHours(1);
        await source.GetAsync();
        Assert.NotEqual(
            claims.GetProperty("jti").GetString(),
            JsonDocument
                .Parse(
                    Base64Url.DecodeFromChars(
                        server.Requests.Last()["client_assertion"].Split('.')[1]
                    )
                )
                .RootElement.GetProperty("jti")
                .GetString()
        );
    }

    [Fact]
    public async Task ClientSecretIsTheAlternativeCredential()
    {
        await using TokenServer server = await TokenServer.StartAsync();
        using var source = new GraphApplicationTokenSource(
            server.Options(),
            new ManualClock()
        );
        await source.GetAsync();
        Dictionary<string, string> form = Assert.Single(server.Requests);
        Assert.Equal(Secret, form["client_secret"]);
        Assert.Equal("https://graph.microsoft.com/.default", form["scope"]);
        Assert.False(form.ContainsKey("client_assertion"));
        Assert.False(form.ContainsKey("client_assertion_type"));
    }

    [Theory]
    [InlineData(400, "invalid_client", MailFailure.AuthenticationRequired)]
    [InlineData(401, "invalid_client", MailFailure.AuthenticationRequired)]
    [InlineData(400, "unauthorized_client", MailFailure.InvalidConfiguration)]
    [InlineData(400, "invalid_scope", MailFailure.InvalidConfiguration)]
    [InlineData(400, "invalid_request", MailFailure.InvalidConfiguration)]
    [InlineData(429, null, MailFailure.Throttled)]
    [InlineData(500, null, MailFailure.Unavailable)]
    [InlineData(503, null, MailFailure.Unavailable)]
    public async Task TokenFailuresAreClassifiedAndNeverCached(
        int status,
        string? code,
        MailFailure failure
    )
    {
        await using TokenServer server = await TokenServer.StartAsync();
        server.Status = status;
        server.ErrorCode = code;
        var clock = new ManualClock();
        using var source = new GraphApplicationTokenSource(
            server.Options(),
            clock
        );
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                source.GetAsync()
            );
        Assert.Equal(failure, error.Failure);
        Assert.Equal(status, error.StatusCode);
        Assert.Equal(code, error.ProviderErrorCode);
        Assert.Null(error.InnerException);
        if (status is 429 or >= 500)
        {
            Assert.Equal(TimeSpan.FromSeconds(30), error.RetryAfter);
        }
        server.Status = 200;
        clock.Now = clock.Now.AddSeconds(30);
        Assert.Equal("app-token-2", (await source.GetAsync()).Reveal());
    }

    [Fact]
    public async Task UnreachableOrMalformedEndpointsAreTransientWithoutMailOutcome()
    {
        await using TokenServer server = await TokenServer.StartAsync();
        server.Body = """{"access_token":"x","expires_in":3600}""";
        using var source = new GraphApplicationTokenSource(
            server.Options(),
            new ManualClock()
        );
        MailSubmissionException malformed =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                source.GetAsync()
            );
        Assert.Equal(MailFailure.Unavailable, malformed.Failure);
        Assert.Equal(MailTransportCause.Protocol, malformed.Diagnostics?.Cause);
        server.Abort = true;
        MailSubmissionException unreachable =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                source.GetAsync()
            );
        Assert.Equal(MailFailure.Unavailable, unreachable.Failure);
        Assert.Equal(MailTransportCause.Socket, unreachable.Diagnostics?.Cause);
        Assert.Null(unreachable.InnerException);
    }

    [Fact]
    public async Task ConcurrentCallersShareOneFailedRequestWithoutCachingIt()
    {
        await using TokenServer server = await TokenServer.StartAsync();
        server.Hold = new(TaskCreationOptions.RunContinuationsAsynchronously);
        server.Status = 503;
        var clock = new ManualClock();
        using var source = new GraphApplicationTokenSource(
            server.Options(),
            clock
        );
        Task<GraphApplicationToken>[] callers =
        [
            .. Enumerable.Range(0, 20).Select(_ => source.GetAsync()),
        ];
        await server.Arrived.Task.WaitAsync(TimeSpan.FromSeconds(60));
        server.Hold.SetResult();
        foreach (Task<GraphApplicationToken> caller in callers)
        {
            MailSubmissionException error =
                await Assert.ThrowsAsync<MailSubmissionException>(() => caller);
            Assert.Equal(MailFailure.Unavailable, error.Failure);
        }
        Assert.Single(server.Requests);
        server.Status = 200;
        clock.Now = clock.Now.AddSeconds(30);
        Assert.Equal("app-token-2", (await source.GetAsync()).Reveal());
    }

    [Fact]
    public async Task CancellationStopsOnlyTheCallerWhileTheSharedRequestCompletes()
    {
        await using TokenServer server = await TokenServer.StartAsync();
        server.Hold = new(TaskCreationOptions.RunContinuationsAsynchronously);
        using var source = new GraphApplicationTokenSource(
            server.Options(),
            new ManualClock()
        );
        using var cancel = new CancellationTokenSource();
        Task<GraphApplicationToken> cancelled = source.GetAsync(cancel.Token);
        await server.Arrived.Task.WaitAsync(TimeSpan.FromSeconds(60));
        await cancel.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            cancelled
        );
        Task<GraphApplicationToken> waiting = source.GetAsync();
        server.Hold.SetResult();
        Assert.Equal("app-token-1", (await waiting).Reveal());
        Assert.Equal("app-token-1", (await source.GetAsync()).Reveal());
        Assert.Single(server.Requests);
    }

    [Fact]
    public async Task CryptographicFailuresFromTheCertificateAreConfigurationErrors()
    {
        await using TokenServer server = await TokenServer.StartAsync();
        X509Certificate2 certificate = Certificate();
        using var source = new GraphApplicationTokenSource(
            server.Options(certificate),
            new ManualClock()
        );
        // A disposed certificate throws CryptographicException from RawData and GetRSAPrivateKey.
        certificate.Dispose();
        Assert.Throws<CryptographicException>(() => certificate.RawData);
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                source.GetAsync()
            );
        Assert.Equal(MailFailure.InvalidConfiguration, error.Failure);
        Assert.Null(error.InnerException);
        Assert.NotSame(
            error,
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                source.GetAsync()
            )
        );
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task SecretsAssertionsAndTokensNeverAppearInFailuresOrToString()
    {
        await using TokenServer server = await TokenServer.StartAsync();
        using X509Certificate2 certificate = Certificate();
        server.Status = 401;
        server.ErrorCode = "invalid_client";
        server.EchoForm = true;
        GraphApplicationTokenOptions withCertificate = server.Options(
            certificate
        );
        GraphApplicationTokenOptions withSecret = server.Options();
        foreach (
            GraphApplicationTokenOptions options in new[]
            {
                withCertificate,
                withSecret,
            }
        )
        {
            using var source = new GraphApplicationTokenSource(
                options,
                new ManualClock()
            );
            MailSubmissionException error =
                await Assert.ThrowsAsync<MailSubmissionException>(() =>
                    source.GetAsync()
                );
            string assertion = server
                .Requests.Last()
                .GetValueOrDefault("client_assertion", Secret);
            foreach (
                string text in new[]
                {
                    error.ToString(),
                    error.Message,
                    source.ToString(),
                    options.ToString(),
                }
            )
            {
                Assert.DoesNotContain(Secret, text);
                Assert.DoesNotContain(assertion, text);
                Assert.DoesNotContain("description-canary", text);
            }
        }
        var token = new GraphApplicationToken(
            DateTimeOffset.UtcNow,
            "token-canary"
        );
        Assert.DoesNotContain("token-canary", token.ToString());
        Assert.DoesNotContain("token-canary", JsonSerializer.Serialize(token));
    }

    [Theory]
    [InlineData("contoso.onmicrosoft.com", true)]
    [InlineData("mail.example.com", true)]
    [InlineData("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", true)]
    [InlineData("common", false)]
    [InlineData("organizations", false)]
    [InlineData("consumers", false)]
    [InlineData("contoso..com", false)]
    [InlineData("-contoso.com", false)]
    [InlineData("contoso.com/../other", false)]
    [InlineData("contoso.c0m", false)]
    [InlineData("", false)]
    public void TenantMustBeAGuidOrADomainName(string tenant, bool valid)
    {
        GraphApplicationTokenOptions options = Valid();
        options.TenantId = tenant;
        Assert.Equal(valid, options.IsValid());
    }

    [Fact]
    public void AuthorityCredentialsAndTimingAreValidated()
    {
        using X509Certificate2 certificate = Certificate();
        using X509Certificate2 small = Certificate(1024);
        using X509Certificate2 publicOnly =
            X509CertificateLoader.LoadCertificate(certificate.RawData);
        Assert.True(Valid().IsValid());
        Assert.True(Valid(certificate, null).IsValid());
        foreach (
            Action<GraphApplicationTokenOptions> change in new Action<GraphApplicationTokenOptions>[]
            {
                options => options.Authority = new("https://evil.test/"),
                options =>
                    options.Authority = new(
                        "http://login.microsoftonline.com/"
                    ),
                options =>
                    options.Authority = new(
                        "https://login.microsoftonline.com/tenant/"
                    ),
                options =>
                    options.Authority = new(
                        "https://login.microsoftonline.com:8443/"
                    ),
                options => options.Authority = new("http://127.0.0.1:5000/"),
                options => options.ClientId = "not-a-guid",
                options => options.ClientSecret = null,
                options => options.ClientCertificate = certificate,
                options => options.TimeoutMilliseconds = 999,
                options =>
                    options.RefreshBeforeExpiry = TimeSpan.FromSeconds(30),
            }
        )
        {
            GraphApplicationTokenOptions options = Valid();
            change(options);
            Assert.False(options.IsValid());
        }
        Assert.False(Valid(small, null).IsValid());
        Assert.False(Valid(publicOnly, null).IsValid());
        GraphApplicationTokenOptions loopback = Valid();
        loopback.Authority = new("http://127.0.0.1:5000/");
        loopback.AllowUnencryptedLoopback = true;
        Assert.True(loopback.IsValid());
        Assert.Throws<Microsoft.Extensions.Options.OptionsValidationException>(
            () =>
                new GraphApplicationTokenSource(new(), TimeProvider.System)
        );
    }

    internal static async Task<GraphApplicationToken> RefreshedAsync(
        GraphApplicationTokenSource source,
        GraphApplicationToken previous
    )
    {
        // Up to a minute, so a loaded machine is not read as a refresh that
        // never completes.
        for (int attempt = 0; attempt < 2400; attempt++)
        {
            GraphApplicationToken token = await source.GetAsync();
            if (!ReferenceEquals(token, previous))
            {
                return token;
            }
            await Task.Delay(25);
        }
        throw new TimeoutException("Background refresh did not complete.");
    }

    internal static async Task WaitForAsync(Func<bool> condition)
    {
        // Up to a minute, as above.
        for (int attempt = 0; attempt < 2400 && !condition(); attempt++)
        {
            await Task.Delay(25);
        }
        Assert.True(condition());
    }

    internal static X509Certificate2 Certificate(int bits = 2048)
    {
        using var key = RSA.Create(bits);
        var request = new CertificateRequest(
            "CN=Tasselli mail fixture",
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        return request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1)
        );
    }

    private static GraphApplicationTokenOptions Valid(
        X509Certificate2? certificate = null,
        string? secret = Secret
    ) =>
        new()
        {
            TenantId = "contoso.onmicrosoft.com",
            ClientId = ClientId,
            ClientCertificate = certificate,
            ClientSecret = secret,
        };
}

internal sealed class TokenServer : IAsyncDisposable
{
    private readonly WebApplication _app;
    private int _issued;
    private bool _disposed;

    public ConcurrentQueue<Dictionary<string, string>> Requests { get; } =
        new();
    public TaskCompletionSource Arrived { get; } =
        new(TaskCreationOptions.RunContinuationsAsynchronously);
    public TaskCompletionSource? Hold { get; set; }
    public int Status { get; set; } = 200;
    public string? ErrorCode { get; set; }
    public string? Body { get; set; }
    public bool EchoForm { get; set; }
    public bool Abort { get; set; }
    public int ExpiresIn { get; set; } = 3600;
    public Uri Authority { get; }
    public Uri TokenEndpoint =>
        new(Authority, "contoso.onmicrosoft.com/oauth2/v2.0/token");

    private TokenServer(WebApplication app, Uri authority)
    {
        _app = app;
        Authority = authority;
    }

    public static async Task<TokenServer> StartAsync()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Logging.ClearProviders();
        WebApplication app = builder.Build();
        TokenServer? server = null;
        app.MapPost(
            "/contoso.onmicrosoft.com/oauth2/v2.0/token",
            async context =>
            {
                IFormCollection form = await context.Request.ReadFormAsync(
                    context.RequestAborted
                );
                server!.Requests.Enqueue(
                    form.ToDictionary(
                        pair => pair.Key,
                        pair => pair.Value.ToString(),
                        StringComparer.Ordinal
                    )
                );
                // Read first: a test may clear it as soon as Arrived is set.
                TaskCompletionSource? hold = server.Hold;
                server.Arrived.TrySetResult();
                if (hold is not null)
                {
                    await hold.Task.WaitAsync(context.RequestAborted);
                }
                if (server.Abort)
                {
                    context.Abort();
                    return;
                }
                int issued = Interlocked.Increment(ref server._issued);
                context.Response.StatusCode = server.Status;
                context.Response.ContentType = "application/json";
                context.Response.Headers.RetryAfter = "30";
                string echo = server.EchoForm
                    ? " " + string.Join(' ', form.Select(pair => pair.Value))
                    : "";
                await context.Response.WriteAsync(
                    server.Body
                        ?? (
                            server.Status == 200
                                ? JsonSerializer.Serialize(
                                    new Dictionary<string, object>
                                    {
                                        ["token_type"] = "Bearer",
                                        ["expires_in"] = server.ExpiresIn,
                                        ["access_token"] =
                                            "app-token-" + issued,
                                    }
                                )
                                : JsonSerializer.Serialize(
                                    new Dictionary<string, string?>
                                    {
                                        ["error"] = server.ErrorCode,
                                        ["error_description"] =
                                            "description-canary" + echo,
                                    }
                                )
                        ),
                    context.RequestAborted
                );
            }
        );
        await app.StartAsync();
        server = new TokenServer(app, new Uri(app.Urls.Single() + "/"));
        return server;
    }

    public GraphApplicationTokenOptions Options(
        X509Certificate2? certificate = null
    ) =>
        new()
        {
            Authority = Authority,
            AllowUnencryptedLoopback = true,
            TenantId = "contoso.onmicrosoft.com",
            ClientId = GraphApplicationTokenTests.ClientId,
            ClientCertificate = certificate,
            ClientSecret = certificate is null
                ? GraphApplicationTokenTests.Secret
                : null,
            // A wide limit, so a loaded machine never times out a token
            // request in a test that is not about timeouts.
            TimeoutMilliseconds = 60000,
        };

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;
        await _app.StopAsync();
        await _app.DisposeAsync();
    }
}
