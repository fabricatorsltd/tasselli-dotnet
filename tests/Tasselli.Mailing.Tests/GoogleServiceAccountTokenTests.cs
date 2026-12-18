using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Mailing.Google;

namespace Tasselli.Integrations.Tests;

public sealed class GoogleServiceAccountTokenTests
{
    [Fact]
    public async Task AssertionIsAnRs256JwtBearerGrantForTheDelegatedMailbox()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        var clock = new ManualClock();
        using GoogleServiceAccountTokenSource source = server.Source(clock);
        GoogleServiceAccountToken token = await source.GetAsync();
        Assert.Equal("google-token-1", token.Reveal());
        Assert.Equal(clock.Now.AddSeconds(3599), token.ExpiresAt);
        Dictionary<string, string> form = Assert.Single(server.TokenRequests);
        Assert.Equal(["assertion", "grant_type"], form.Keys.Order());
        Assert.Equal(
            "urn:ietf:params:oauth:grant-type:jwt-bearer",
            form["grant_type"]
        );
        string[] segments = form["assertion"].Split('.');
        Assert.Equal(3, segments.Length);
        using var header = JsonDocument.Parse(
            Base64Url.DecodeFromChars(segments[0])
        );
        using var payload = JsonDocument.Parse(
            Base64Url.DecodeFromChars(segments[1])
        );
        Assert.Equal(
            ["alg", "typ", "kid"],
            header.RootElement.EnumerateObject().Select(item => item.Name)
        );
        Assert.Equal(
            "RS256",
            header.RootElement.GetProperty("alg").GetString()
        );
        Assert.Equal("JWT", header.RootElement.GetProperty("typ").GetString());
        Assert.Equal(
            GoogleServer.KeyId,
            header.RootElement.GetProperty("kid").GetString()
        );
        JsonElement claims = payload.RootElement;
        Assert.Equal(
            ["iss", "sub", "scope", "aud", "iat", "exp"],
            claims.EnumerateObject().Select(item => item.Name)
        );
        Assert.Equal(
            GoogleServer.ClientEmail,
            claims.GetProperty("iss").GetString()
        );
        Assert.Equal(
            GoogleServer.Mailbox,
            claims.GetProperty("sub").GetString()
        );
        Assert.Equal(
            "https://www.googleapis.com/auth/gmail.send",
            claims.GetProperty("scope").GetString()
        );
        Assert.Equal(
            server.TokenEndpoint.AbsoluteUri,
            claims.GetProperty("aud").GetString()
        );
        long issued = claims.GetProperty("iat").GetInt64();
        Assert.Equal(clock.Now.ToUnixTimeSeconds(), issued);
        long expires = claims.GetProperty("exp").GetInt64();
        Assert.InRange(expires - issued, 1, 3600);
        using var key = RSA.Create();
        key.ImportFromPem(GoogleServer.PrivateKeyPem);
        using var verifier = RSA.Create(key.ExportParameters(false));
        Assert.True(
            verifier.VerifyData(
                Encoding.ASCII.GetBytes(segments[0] + "." + segments[1]),
                Base64Url.DecodeFromChars(segments[2]),
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1
            )
        );
        using var other = RSA.Create(2048);
        Assert.False(
            other.VerifyData(
                Encoding.ASCII.GetBytes(segments[0] + "." + segments[1]),
                Base64Url.DecodeFromChars(segments[2]),
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1
            )
        );
    }

    [Fact]
    public async Task AssertionOmitsKidWhenNoKeyIdIsConfigured()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        GoogleServiceAccountOptions options = server.ServiceAccount();
        options.PrivateKeyId = null;
        using var source = new GoogleServiceAccountTokenSource(
            options,
            GoogleServer.Mailbox,
            new ManualClock()
        );
        await source.GetAsync();
        string[] segments = Assert
            .Single(server.TokenRequests)["assertion"]
            .Split('.');
        using var header = JsonDocument.Parse(
            Base64Url.DecodeFromChars(segments[0])
        );
        Assert.False(header.RootElement.TryGetProperty("kid", out _));
    }

    [Fact]
    public async Task TokensAreCachedAndRefreshedBeforeExpiry()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.ExpiresIn = 3600;
        var clock = new ManualClock();
        using GoogleServiceAccountTokenSource source = server.Source(clock);
        GoogleServiceAccountToken first = await source.GetAsync();
        clock.Now = clock.Now.AddMinutes(54);
        Assert.Same(first, await source.GetAsync());
        Assert.Single(server.TokenRequests);
        clock.Now = clock.Now.AddMinutes(1);
        Assert.Same(first, await source.GetAsync());
        GoogleServiceAccountToken second = await RefreshedAsync(source, first);
        Assert.Equal("google-token-2", second.Reveal());
        Assert.Equal(2, server.TokenRequests.Count);
        clock.Now = first.ExpiresAt.AddSeconds(-30);
        Assert.Same(second, await source.GetAsync());
    }

    [Fact]
    public async Task EarlyRefreshFailureKeepsTheUnexpiredTokenAndBacksOff()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.ExpiresIn = 3600;
        var clock = new ManualClock();
        using GoogleServiceAccountTokenSource source = server.Source(clock);
        GoogleServiceAccountToken first = await source.GetAsync();
        clock.Now = clock.Now.AddMinutes(55);
        server.TokenStatus = 503;
        Assert.Same(first, await source.GetAsync());
        await GraphApplicationTokenTests.WaitForAsync(() =>
            server.TokenRequests.Count == 2
        );
        await Task.Delay(100);
        Assert.Same(first, await source.GetAsync());
        Assert.Equal(2, server.TokenRequests.Count);
        clock.Now = first.ExpiresAt.AddSeconds(-30);
        MailSubmissionException late =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                source.GetAsync()
            );
        Assert.Equal(MailFailure.Unavailable, late.Failure);
        Assert.Equal(3, server.TokenRequests.Count);
    }

    [Fact]
    public async Task RetryAfterBlocksTokenRequestsUntilItPasses()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.TokenStatus = 429;
        var clock = new ManualClock();
        using GoogleServiceAccountTokenSource source = server.Source(clock);
        MailSubmissionException first =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                source.GetAsync()
            );
        Assert.Equal(TimeSpan.FromSeconds(30), first.RetryAfter);
        server.TokenStatus = 200;
        clock.Now = clock.Now.AddSeconds(10);
        MailSubmissionException second =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                source.GetAsync()
            );
        Assert.NotSame(first, second);
        Assert.Equal(MailFailure.Throttled, second.Failure);
        Assert.Equal(TimeSpan.FromSeconds(20), second.RetryAfter);
        Assert.Single(server.TokenRequests);
        clock.Now = clock.Now.AddSeconds(20);
        Assert.Equal("google-token-2", (await source.GetAsync()).Reveal());
        Assert.Equal(2, server.TokenRequests.Count);
    }

    [Fact]
    public async Task ShortLifetimesRefreshAtHalfLife()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.ExpiresIn = 120;
        var clock = new ManualClock();
        using GoogleServiceAccountTokenSource source = server.Source(clock);
        GoogleServiceAccountToken first = await source.GetAsync();
        clock.Now = clock.Now.AddSeconds(59);
        Assert.Same(first, await source.GetAsync());
        clock.Now = clock.Now.AddSeconds(1);
        Assert.NotSame(first, await source.GetAsync());
        Assert.Equal(2, server.TokenRequests.Count);
    }

    [Fact]
    public async Task ConcurrentCallersTriggerExactlyOneTokenRequest()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.TokenHold = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        using GoogleServiceAccountTokenSource source = server.Source(
            new ManualClock()
        );
        Task<GoogleServiceAccountToken>[] callers =
        [
            .. Enumerable.Range(0, 20).Select(_ => source.GetAsync()),
        ];
        await server.TokenArrived.Task.WaitAsync(TimeSpan.FromSeconds(60));
        server.TokenHold.SetResult();
        GoogleServiceAccountToken[] tokens = await Task.WhenAll(callers);
        Assert.All(tokens, token => Assert.Same(tokens[0], token));
        Assert.Single(server.TokenRequests);
    }

    [Fact]
    public async Task ConcurrentCallersShareOneFailedRequestWithoutCachingIt()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.TokenHold = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        server.TokenStatus = 503;
        var clock = new ManualClock();
        using GoogleServiceAccountTokenSource source = server.Source(clock);
        Task<GoogleServiceAccountToken>[] callers =
        [
            .. Enumerable.Range(0, 20).Select(_ => source.GetAsync()),
        ];
        await server.TokenArrived.Task.WaitAsync(TimeSpan.FromSeconds(60));
        server.TokenHold.SetResult();
        foreach (Task<GoogleServiceAccountToken> caller in callers)
        {
            MailSubmissionException error =
                await Assert.ThrowsAsync<MailSubmissionException>(() => caller);
            Assert.Equal(MailFailure.Unavailable, error.Failure);
        }
        Assert.Single(server.TokenRequests);
        server.TokenStatus = 200;
        clock.Now = clock.Now.AddSeconds(30);
        Assert.Equal("google-token-2", (await source.GetAsync()).Reveal());
    }

    [Fact]
    public async Task CancellationStopsOnlyTheCallerWhileTheSharedRequestCompletes()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.TokenHold = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        using GoogleServiceAccountTokenSource source = server.Source(
            new ManualClock()
        );
        using var cancel = new CancellationTokenSource();
        Task<GoogleServiceAccountToken> cancelled = source.GetAsync(
            cancel.Token
        );
        await server.TokenArrived.Task.WaitAsync(TimeSpan.FromSeconds(60));
        await cancel.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            cancelled
        );
        Task<GoogleServiceAccountToken> waiting = source.GetAsync();
        server.TokenHold.SetResult();
        Assert.Equal("google-token-1", (await waiting).Reveal());
        Assert.Equal("google-token-1", (await source.GetAsync()).Reveal());
        Assert.Single(server.TokenRequests);
    }

    [Theory]
    [InlineData(400, "invalid_grant", MailFailure.InvalidConfiguration)]
    [InlineData(401, "unauthorized_client", MailFailure.InvalidConfiguration)]
    [InlineData(400, "access_denied", MailFailure.InvalidConfiguration)]
    [InlineData(400, "invalid_scope", MailFailure.InvalidConfiguration)]
    [InlineData(401, "invalid_client", MailFailure.AuthenticationRequired)]
    [InlineData(403, null, MailFailure.InvalidConfiguration)]
    [InlineData(408, null, MailFailure.Unavailable)]
    [InlineData(429, null, MailFailure.Throttled)]
    [InlineData(500, null, MailFailure.Unavailable)]
    [InlineData(503, null, MailFailure.Unavailable)]
    public async Task TokenFailuresAreClassifiedAndNeverCached(
        int status,
        string? code,
        MailFailure failure
    )
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.TokenStatus = status;
        server.TokenErrorCode = code;
        var clock = new ManualClock();
        using GoogleServiceAccountTokenSource source = server.Source(clock);
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                source.GetAsync()
            );
        Assert.Equal(failure, error.Failure);
        Assert.Equal(status, error.StatusCode);
        Assert.Equal(code, error.ProviderErrorCode);
        Assert.Null(error.InnerException);
        bool transient = status is 408 or 429 or >= 500;
        if (!transient)
        {
            // Permanent failures set no backoff: the next call asks again at once.
            server.TokenStatus = 200;
            Assert.Equal("google-token-2", (await source.GetAsync()).Reveal());
            return;
        }
        Assert.Equal(TimeSpan.FromSeconds(30), error.RetryAfter);
        server.TokenStatus = 200;
        await Assert.ThrowsAsync<MailSubmissionException>(() =>
            source.GetAsync()
        );
        Assert.Single(server.TokenRequests);
        clock.Now = clock.Now.AddSeconds(30);
        Assert.Equal("google-token-2", (await source.GetAsync()).Reveal());
    }

    [Fact]
    public async Task UnreachableOrMalformedEndpointsAreTransient()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.TokenBody = """{"access_token":"x","expires_in":3600}""";
        using GoogleServiceAccountTokenSource source = server.Source(
            new ManualClock()
        );
        MailSubmissionException malformed =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                source.GetAsync()
            );
        Assert.Equal(MailFailure.Unavailable, malformed.Failure);
        Assert.Equal(MailTransportCause.Protocol, malformed.Diagnostics?.Cause);
        server.TokenAbort = true;
        MailSubmissionException unreachable =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                source.GetAsync()
            );
        Assert.Equal(MailFailure.Unavailable, unreachable.Failure);
        Assert.Equal(MailTransportCause.Socket, unreachable.Diagnostics?.Cause);
        Assert.Null(unreachable.InnerException);
    }

    [Fact]
    public async Task DisposedSourcesFailAsUnavailableConfiguration()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        GoogleServiceAccountTokenSource source = server.Source(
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
        Assert.Empty(server.TokenRequests);
    }

    [Fact]
    public async Task SecretsAssertionsAndTokensNeverAppearInFailuresOrToString()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.TokenStatus = 400;
        server.TokenErrorCode = "invalid_grant";
        server.EchoForm = true;
        GoogleServiceAccountOptions options = server.ServiceAccount();
        using GoogleServiceAccountTokenSource source = server.Source();
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                source.GetAsync()
            );
        string assertion = server.TokenRequests.Last()["assertion"];
        string keyBody = GoogleServer.PrivateKeyPem.Split('\n').Skip(1).First();
        foreach (
            string text in new[]
            {
                error.ToString(),
                error.Message,
                source.ToString(),
                options.ToString(),
                new GoogleSystemMailOptions
                {
                    ServiceAccount = options,
                }.ToString(),
            }
        )
        {
            Assert.DoesNotContain(keyBody, text);
            Assert.DoesNotContain(assertion, text);
            Assert.DoesNotContain("description-canary", text);
            Assert.DoesNotContain(GoogleServer.ClientEmail, text);
        }
        var token = new GoogleServiceAccountToken(
            DateTimeOffset.UtcNow,
            "token-canary"
        );
        Assert.DoesNotContain("token-canary", token.ToString());
        Assert.DoesNotContain("token-canary", JsonSerializer.Serialize(token));
    }

    [Fact]
    public void ServiceAccountJsonKeysFillTheCredentialFields()
    {
        var options = new GoogleServiceAccountOptions();
        options.UseServiceAccountKey(Key());
        Assert.Equal(GoogleServer.ClientEmail, options.ClientEmail);
        Assert.Equal(GoogleServer.KeyId, options.PrivateKeyId);
        Assert.Equal(GoogleServer.PrivateKeyPem, options.PrivateKeyPem);
        Assert.Equal(
            new Uri("https://oauth2.googleapis.com/token"),
            options.TokenEndpoint
        );
        Assert.True(options.IsValid());
        var withoutId = new GoogleServiceAccountOptions();
        withoutId.UseServiceAccountKey(Key(keyId: null));
        Assert.Null(withoutId.PrivateKeyId);
        Assert.True(withoutId.IsValid());
    }

    [Theory]
    [InlineData("type")]
    [InlineData("email")]
    [InlineData("key")]
    [InlineData("key-id")]
    [InlineData("json")]
    [InlineData("array")]
    [InlineData("size")]
    public void InvalidServiceAccountJsonFailsWithoutEchoingIt(string invalid)
    {
        string json = invalid switch
        {
            "type" => Key(type: "authorized_user"),
            "email" => Key().Replace("client_email", "email"),
            "key" => Key().Replace("\"private_key\"", "\"key\""),
            "key-id" => Key().Replace("\"" + GoogleServer.KeyId + "\"", "42"),
            "json" => Key()[..^10],
            "array" => "[" + Key() + "]",
            "size" => Key()
                .Replace(
                    "\"type\"",
                    "\"pad\":\"" + new string('x', 70000) + "\",\"type\""
                ),
            _ => throw new ArgumentOutOfRangeException(nameof(invalid)),
        };
        var options = new GoogleServiceAccountOptions
        {
            ClientEmail = "kept@example.test",
        };
        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            options.UseServiceAccountKey(json)
        );
        Assert.Equal("Invalid service account key.", error.Message);
        Assert.Null(error.InnerException);
        Assert.Equal("kept@example.test", options.ClientEmail);
        Assert.DoesNotContain("PRIVATE KEY", error.ToString());
    }

    [Fact]
    public void EndpointKeyAndTimingAreValidated()
    {
        using var small = RSA.Create(1024);
        using var large = RSA.Create(2048);
        string encrypted = large.ExportEncryptedPkcs8PrivateKeyPem(
            "password",
            new PbeParameters(
                PbeEncryptionAlgorithm.Aes256Cbc,
                HashAlgorithmName.SHA256,
                1000
            )
        );
        Assert.True(Valid().IsValid());
        Assert.True(
            Valid(options =>
                    options.PrivateKeyPem = large.ExportRSAPrivateKeyPem()
                )
                .IsValid()
        );
        foreach (
            Action<GoogleServiceAccountOptions> change in new Action<GoogleServiceAccountOptions>[]
            {
                options =>
                    options.TokenEndpoint = new("https://evil.test/token"),
                options =>
                    options.TokenEndpoint = new(
                        "http://oauth2.googleapis.com/token"
                    ),
                options =>
                    options.TokenEndpoint = new(
                        "https://oauth2.googleapis.com:8443/token"
                    ),
                options =>
                    options.TokenEndpoint = new(
                        "https://oauth2.googleapis.com/token?x=1"
                    ),
                options =>
                    options.TokenEndpoint = new(
                        "https://oauth2.googleapis.com/o/oauth2/token"
                    ),
                options =>
                    options.TokenEndpoint = new(
                        "https://user@oauth2.googleapis.com/token"
                    ),
                options =>
                    options.TokenEndpoint = new("http://127.0.0.1:5000/token"),
                options => options.ClientEmail = "",
                options => options.ClientEmail = "Mailer <a@b.test>",
                options => options.PrivateKeyPem = "",
                options => options.PrivateKeyPem = "not a key",
                options =>
                    options.PrivateKeyPem = small.ExportPkcs8PrivateKeyPem(),
                options =>
                    options.PrivateKeyPem =
                        large.ExportSubjectPublicKeyInfoPem(),
                options => options.PrivateKeyPem = encrypted,
                options => options.PrivateKeyId = "",
                options => options.PrivateKeyId = "abc\r\ndef",
                options => options.TimeoutMilliseconds = 999,
                options =>
                    options.RefreshBeforeExpiry = TimeSpan.FromSeconds(30),
            }
        )
        {
            Assert.False(Valid(change).IsValid());
        }
        GoogleServiceAccountOptions loopback = Valid(options =>
        {
            options.TokenEndpoint = new("http://127.0.0.1:5000/token");
            options.AllowUnencryptedLoopback = true;
        });
        Assert.True(loopback.IsValid());
        Assert.Throws<OptionsValidationException>(() =>
            new GoogleServiceAccountTokenSource(
                new(),
                GoogleServer.Mailbox,
                TimeProvider.System
            )
        );
        foreach (
            string mailbox in new[]
            {
                "",
                "noreply",
                "Name <noreply@mail.example.com>",
                "noreply@mail.example.com/../x",
                "a@b@mail.example.com",
            }
        )
        {
            Assert.Throws<OptionsValidationException>(() =>
                new GoogleServiceAccountTokenSource(
                    Valid(),
                    mailbox,
                    TimeProvider.System
                )
            );
        }
    }

    internal static string Key(
        string type = "service_account",
        string? keyId = GoogleServer.KeyId
    ) =>
        JsonSerializer.Serialize(
            new Dictionary<string, string?>
            {
                ["type"] = type,
                ["project_id"] = "example-project",
                ["private_key_id"] = keyId,
                ["private_key"] = GoogleServer.PrivateKeyPem,
                ["client_email"] = GoogleServer.ClientEmail,
                ["client_id"] = "123456789012345678901",
                ["token_uri"] = "https://evil.test/token",
            }
                .Where(pair => pair.Value is not null)
                .ToDictionary(pair => pair.Key, pair => pair.Value)
        );

    private static GoogleServiceAccountOptions Valid(
        Action<GoogleServiceAccountOptions>? change = null
    )
    {
        var options = new GoogleServiceAccountOptions
        {
            ClientEmail = GoogleServer.ClientEmail,
            PrivateKeyPem = GoogleServer.PrivateKeyPem,
            PrivateKeyId = GoogleServer.KeyId,
        };
        change?.Invoke(options);
        return options;
    }

    private static async Task<GoogleServiceAccountToken> RefreshedAsync(
        GoogleServiceAccountTokenSource source,
        GoogleServiceAccountToken previous
    )
    {
        // Up to a minute, so a loaded machine is not read as a refresh that
        // never completes.
        for (int attempt = 0; attempt < 2400; attempt++)
        {
            GoogleServiceAccountToken token = await source.GetAsync();
            if (!ReferenceEquals(token, previous))
            {
                return token;
            }
            await Task.Delay(25);
        }
        throw new TimeoutException("Background refresh did not complete.");
    }
}
