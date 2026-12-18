using System.Net;
using System.Net.Http.Headers;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// RFC 0009 revocation of the fixed providers: the pinned RFC 7009 requests of
// Apple and Google, the answer mapping recorded against the real providers,
// the secret rules, host adapters, and that no token, client id, secret or
// provider error description reaches a log or a metric.
[Collection("provider-token-revocation")]
public sealed class ProviderTokenRevocationTests
{
    private const string Token = "provider-token-canary";
    private const string ClientId = "client-id-canary";
    private const string Description = "Token is not revocable.";

    public static TheoryData<
        int,
        string,
        string?,
        ProviderTokenRevocationOutcome,
        string?,
        int?
    > Answers =>
        new()
        {
            {
                200,
                "",
                null,
                ProviderTokenRevocationOutcome.Revoked,
                null,
                null
            },
            {
                400,
                "{\"error\":\"invalid_token\"}",
                null,
                ProviderTokenRevocationOutcome.AlreadyInvalid,
                "invalid_token",
                null
            },
            {
                400,
                "{\"error\":\"invalid_grant\"}",
                null,
                ProviderTokenRevocationOutcome.Rejected,
                "invalid_grant",
                null
            },
            {
                400,
                "{\"error\":\"unsupported_token_type\"}",
                null,
                ProviderTokenRevocationOutcome.Rejected,
                "unsupported_token_type",
                null
            },
            {
                400,
                "{\"error\":\"invalid_client\"}",
                null,
                ProviderTokenRevocationOutcome.Rejected,
                "invalid_client",
                null
            },
            {
                401,
                "{\"error\":\"invalid_client\"}",
                null,
                ProviderTokenRevocationOutcome.Rejected,
                "invalid_client",
                null
            },
            {
                401,
                "{\"error\":\"invalid_token\"}",
                null,
                ProviderTokenRevocationOutcome.Rejected,
                "invalid_token",
                null
            },
            {
                400,
                "<html>not json</html>",
                null,
                ProviderTokenRevocationOutcome.Rejected,
                null,
                null
            },
            {
                400,
                "{\"error\":\"Invalid Value\",\"error_description\":\"x\"}",
                null,
                ProviderTokenRevocationOutcome.Rejected,
                null,
                null
            },
            {
                400,
                "{\"error\":42}",
                null,
                ProviderTokenRevocationOutcome.Rejected,
                null,
                null
            },
            {
                403,
                "{\"error\":\"invalid_token\"}",
                null,
                ProviderTokenRevocationOutcome.Rejected,
                null,
                null
            },
            {
                429,
                "",
                null,
                ProviderTokenRevocationOutcome.Unavailable,
                null,
                null
            },
            {
                429,
                "",
                "120",
                ProviderTokenRevocationOutcome.Unavailable,
                null,
                120
            },
            {
                503,
                "",
                "7",
                ProviderTokenRevocationOutcome.Unavailable,
                null,
                7
            },
            {
                503,
                "",
                "999999",
                ProviderTokenRevocationOutcome.Unavailable,
                null,
                86_400
            },
            {
                503,
                "",
                "0",
                ProviderTokenRevocationOutcome.Unavailable,
                null,
                null
            },
            {
                500,
                "{\"error\":\"server_error\"}",
                "30",
                ProviderTokenRevocationOutcome.Unavailable,
                null,
                null
            },
            {
                502,
                "",
                null,
                ProviderTokenRevocationOutcome.Unavailable,
                null,
                null
            },
        };

    [Fact]
    public async Task AppleRevokesWithTheSecretOfTheRequestsClientAndTheHint()
    {
        using var metrics = new RevocationMetrics();
        var secrets = new CountingClientSecretSource("apple-secret-canary");
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Apple, "apple")],
            secrets
        );

        ProviderTokenRevocationResult result = await rig.RevokeAsync(
            Request("apple")
        );

        Assert.Equal(ProviderTokenRevocationOutcome.Revoked, result.Outcome);
        Assert.Null(result.ProviderError);
        SeenRequest seen = Assert.Single(rig.Provider.Seen);
        Assert.Equal(HttpMethod.Post, seen.Method);
        Assert.Equal(
            "https://appleid.apple.com/auth/revoke",
            seen.Uri.AbsoluteUri
        );
        Assert.Equal("application/x-www-form-urlencoded", seen.ContentType);
        Assert.Equal(
            new Dictionary<string, string>
            {
                ["token"] = Token,
                ["token_type_hint"] = "refresh_token",
                ["client_id"] = ClientId,
                ["client_secret"] = "apple-secret-canary",
            },
            seen.Form
        );
        Assert.Equal(["provider:apple"], secrets.Calls);
        Assert.Equal(1, metrics.Count("rfc7009", "revoked"));
        Assert.Equal(1, metrics.Total());
    }

    [Fact]
    public async Task AnAccessTokenIsSentWithItsHint()
    {
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Apple, "apple")],
            new CountingClientSecretSource()
        );

        await rig.RevokeAsync(
            Request("apple", type: ProviderTokenType.AccessToken)
        );

        Assert.Equal(
            "access_token",
            Assert.Single(rig.Provider.Seen).Form["token_type_hint"]
        );
    }

    // The 2026-12-17 vectors: Apple answers 200 for an unknown token, a
    // revoked one and a live one sent with the wrong client of the team.
    [Fact]
    public async Task AppleAnswers200ForUnknownRevokedAndWrongClientTokens()
    {
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Apple, "apple")],
            new CountingClientSecretSource()
        );

        for (int i = 0; i < 3; i++)
        {
            ProviderTokenRevocationResult result = await rig.RevokeAsync(
                Request("apple")
            );

            Assert.Equal(
                ProviderTokenRevocationOutcome.Revoked,
                result.Outcome
            );
        }
        Assert.Equal(3, rig.Provider.Seen.Count);
    }

    // A live token sent with a client id that does not exist answers 400
    // invalid_client: the provider refused the client authentication.
    [Fact]
    public async Task AppleInvalidClientIsRejectedAndRaisesTheSignalOncePerHour()
    {
        using var metrics = new RevocationMetrics();
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Apple, "apple")],
            new CountingClientSecretSource()
        );
        rig.Provider.Answer = _ =>
            RevocationProvider.Json(
                HttpStatusCode.BadRequest,
                "{\"error\":\"invalid_client\",\"error_description\":\""
                    + Description
                    + "\"}"
            );

        ProviderTokenRevocationResult first = await rig.RevokeAsync(
            Request("apple")
        );
        await rig.RevokeAsync(Request("apple"));

        Assert.Equal(ProviderTokenRevocationOutcome.Rejected, first.Outcome);
        Assert.Equal("invalid_client", first.ProviderError);
        SecuritySignal signal = Assert.Single(rig.Signals.Signals);
        Assert.Equal(
            "tasselli.provider-token.revocation-rejected",
            signal.Rule
        );
        Assert.Equal(SecuritySeverity.Medium, signal.Severity);
        Assert.Equal("provider=apple", signal.Detail);
        Assert.Equal(2, metrics.Count("rfc7009", "rejected"));

        rig.Time.Now = rig.Time.Now.AddMinutes(59);
        await rig.RevokeAsync(Request("apple"));
        Assert.Single(rig.Signals.Signals);

        rig.Time.Now = rig.Time.Now.AddMinutes(2);
        await rig.RevokeAsync(Request("apple"));
        Assert.Equal(2, rig.Signals.Signals.Count);
    }

    [Fact]
    public async Task OtherRejectionsRaiseNoSignal()
    {
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Google, "google")],
            null
        );
        rig.Provider.Answer = _ =>
            RevocationProvider.Json(
                HttpStatusCode.BadRequest,
                "{\"error\":\"unsupported_token_type\"}"
            );

        await rig.RevokeAsync(Request("google"));

        Assert.Empty(rig.Signals.Signals);
    }

    // Google's endpoint takes the token alone: no client id, no secret, and
    // the secret source is never asked.
    [Fact]
    public async Task GoogleSendsTheTokenAloneAndNeverAsksForASecret()
    {
        var secrets = new ThrowingClientSecretSource();
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Google, "google")],
            secrets
        );
        rig.Provider.Answer = _ =>
            RevocationProvider.Json(HttpStatusCode.OK, "{\n}");

        ProviderTokenRevocationResult result = await rig.RevokeAsync(
            Request("google")
        );

        Assert.Equal(ProviderTokenRevocationOutcome.Revoked, result.Outcome);
        SeenRequest seen = Assert.Single(rig.Provider.Seen);
        Assert.Equal(
            "https://oauth2.googleapis.com/revoke",
            seen.Uri.AbsoluteUri
        );
        Assert.Equal(
            new Dictionary<string, string> { ["token"] = Token },
            seen.Form
        );
        Assert.Null(seen.Authorization);
        Assert.Equal(0, secrets.Calls);
    }

    // Google answers an already revoked or unknown token with 400
    // invalid_token: the work is done, not blocked.
    [Fact]
    public async Task GoogleInvalidTokenIsAlreadyInvalidWithNoDescriptionAnywhere()
    {
        using var metrics = new RevocationMetrics();
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Google, "google")],
            null
        );
        rig.Provider.Answer = _ =>
            RevocationProvider.Json(
                HttpStatusCode.BadRequest,
                "{\n  \"error\": \"invalid_token\",\n  \"error_description\": \""
                    + Description
                    + "\"\n}"
            );

        ProviderTokenRevocationResult result = await rig.RevokeAsync(
            Request("google")
        );

        Assert.Equal(
            ProviderTokenRevocationOutcome.AlreadyInvalid,
            result.Outcome
        );
        Assert.Equal("invalid_token", result.ProviderError);
        Assert.Equal(1, metrics.Count("rfc7009", "already-invalid"));
        Assert.DoesNotContain(
            Description,
            result.ToString(),
            StringComparison.Ordinal
        );
        rig.AssertNothingLeaked(Description);
    }

    [Fact]
    public async Task MicrosoftIsUnsupportedWithNoRequest()
    {
        using var metrics = new RevocationMetrics();
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Microsoft, "microsoft")],
            new ThrowingClientSecretSource()
        );

        ProviderTokenRevocationResult result = await rig.RevokeAsync(
            Request("microsoft")
        );

        Assert.Equal(
            ProviderTokenRevocationOutcome.Unsupported,
            result.Outcome
        );
        Assert.Empty(rig.Provider.Seen);
        Assert.Equal(1, metrics.Count("none", "unsupported"));
    }

    // Another host may still configure the provider: the material is kept.
    [Fact]
    public async Task AProviderThatIsNotConfiguredInThisHostIsUnavailableAndLogged()
    {
        using var metrics = new RevocationMetrics();
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Google, "google")],
            null
        );

        ProviderTokenRevocationResult result = await rig.RevokeAsync(
            Request("removed")
        );

        Assert.Equal(
            ProviderTokenRevocationOutcome.Unavailable,
            result.Outcome
        );
        Assert.Empty(rig.Provider.Seen);
        Assert.Equal(1, metrics.Count("none", "unavailable"));
        Assert.Contains(rig.Logs.Messages, message =>
            message.Contains("removed", StringComparison.Ordinal)
            && message.Contains("unavailable", StringComparison.Ordinal)
        );
    }

    // The client was removed from configuration: Unsupported before any
    // secret is asked for, for Apple and an adapter alike.
    [Theory]
    [InlineData(OidcProviderProfile.Apple, false)]
    [InlineData(OidcProviderProfile.Apple, true)]
    [InlineData(OidcProviderProfile.Google, true)]
    public async Task AStoredClientIdThatIsNotConfiguredIsUnsupportedWithoutASecret(
        OidcProviderProfile profile,
        bool adapter
    )
    {
        var secrets = new ThrowingClientSecretSource();
        var host = ScriptedAdapter.Of(_ =>
            new(ProviderTokenRevocationOutcome.Revoked)
        );
        using var rig = Rig.Create(
            [Provider(profile, "p")],
            secrets,
            services =>
            {
                if (adapter)
                {
                    services.AddKeyedSingleton<IProviderTokenRevocationAdapter>(
                        "p",
                        host
                    );
                }
            }
        );

        ProviderTokenRevocationResult result = await rig.RevokeAsync(
            Request("p", client: "removed.bundle.id")
        );

        Assert.Equal(
            ProviderTokenRevocationOutcome.Unsupported,
            result.Outcome
        );
        Assert.Empty(rig.Provider.Seen);
        Assert.Equal(0, secrets.Calls);
        Assert.Equal(0, host.Calls);
    }

    // Google sends no client authentication: a client that left the
    // configuration still revokes its tokens.
    [Fact]
    public async Task GoogleRevokesATokenOfAClientThatLeftTheConfiguration()
    {
        var secrets = new ThrowingClientSecretSource();
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Google, "google")],
            secrets
        );
        rig.Provider.Answer = _ =>
            RevocationProvider.Json(HttpStatusCode.OK, "");

        ProviderTokenRevocationResult result = await rig.RevokeAsync(
            Request("google", client: "removed.bundle.id")
        );

        Assert.Equal(ProviderTokenRevocationOutcome.Revoked, result.Outcome);
        SeenRequest seen = Assert.Single(rig.Provider.Seen);
        Assert.Equal(
            new Dictionary<string, string> { ["token"] = Token },
            seen.Form
        );
        Assert.Equal(0, secrets.Calls);
    }

    [Fact]
    public async Task ASecretThatIsUnavailableIsUnavailableWithNoRequest()
    {
        using var metrics = new RevocationMetrics();
        var secrets = new ThrowingClientSecretSource();
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Apple, "apple")],
            secrets
        );

        ProviderTokenRevocationResult result = await rig.RevokeAsync(
            Request("apple")
        );

        Assert.Equal(
            ProviderTokenRevocationOutcome.Unavailable,
            result.Outcome
        );
        Assert.Empty(rig.Provider.Seen);
        Assert.Equal(1, secrets.Calls);
        Assert.Equal(1, metrics.Count("rfc7009", "unavailable"));
        rig.AssertNothingLeaked("secret store down");
    }

    [Fact]
    public async Task AMissingSourceAndAnInvalidSecretAreUnavailable()
    {
        using var none = Rig.Create(
            [Provider(OidcProviderProfile.Apple, "apple")],
            null
        );
        Assert.Equal(
            ProviderTokenRevocationOutcome.Unavailable,
            (await none.RevokeAsync(Request("apple"))).Outcome
        );
        Assert.Empty(none.Provider.Seen);

        foreach (
            string bad in new[] { " ", "line\nbreak", new string('s', 16_385) }
        )
        {
            using var rig = Rig.Create(
                [Provider(OidcProviderProfile.Apple, "apple")],
                new CountingClientSecretSource(bad)
            );

            Assert.Equal(
                ProviderTokenRevocationOutcome.Unavailable,
                (await rig.RevokeAsync(Request("apple"))).Outcome
            );
            Assert.Empty(rig.Provider.Seen);
        }
    }

    [Fact]
    public async Task ANativeClientsRedemptionClientIdIsConfiguredAndUsesThePerClientSecret()
    {
        var secrets = new PerClientSecretSource();
        using var rig = Rig.Create(
            [
                Provider(OidcProviderProfile.Apple, "apple") with
                {
                    TokenRetention = ProviderTokenRetention.Revocation,
                    NativeClients =
                    [
                        new("ios", ["bundle.id", "other.bundle.id"])
                        {
                            CodeRedemptionClientId = "bundle.id",
                        },
                    ],
                },
            ],
            secrets
        );

        ProviderTokenRevocationResult result = await rig.RevokeAsync(
            Request("apple", client: "bundle.id")
        );
        ProviderTokenRevocationResult unnamed = await rig.RevokeAsync(
            Request("apple", client: "other.bundle.id")
        );

        Assert.Equal(ProviderTokenRevocationOutcome.Revoked, result.Outcome);
        Assert.Equal(
            ProviderTokenRevocationOutcome.Unsupported,
            unnamed.Outcome
        );
        SeenRequest seen = Assert.Single(rig.Provider.Seen);
        Assert.Equal("bundle.id", seen.Form["client_id"]);
        Assert.Equal("client-secret", seen.Form["client_secret"]);
        Assert.Equal(["client:apple:bundle.id"], secrets.Calls);
    }

    // A Google native code is redeemed with the web client id, so its stored
    // client id is the provider's ClientId and it revokes as a web token.
    [Fact]
    public async Task AGoogleNativeCodesWebClientIdRevokesWithTheTokenAlone()
    {
        var secrets = new ThrowingClientSecretSource();
        using var rig = Rig.Create(
            [
                Provider(OidcProviderProfile.Google, "google") with
                {
                    TokenRetention = ProviderTokenRetention.Revocation,
                    NativeClients =
                    [
                        new("android", [ClientId])
                        {
                            ValidAuthorizedParties = ["android.client"],
                            CodeRedemptionClientId = ClientId,
                        },
                    ],
                },
            ],
            secrets
        );
        rig.Provider.Answer = _ =>
            RevocationProvider.Json(HttpStatusCode.OK, "{\n}");

        ProviderTokenRevocationResult result = await rig.RevokeAsync(
            Request("google", client: ClientId)
        );

        Assert.Equal(ProviderTokenRevocationOutcome.Revoked, result.Outcome);
        SeenRequest seen = Assert.Single(rig.Provider.Seen);
        Assert.Equal(
            "https://oauth2.googleapis.com/revoke",
            seen.Uri.AbsoluteUri
        );
        Assert.Equal(
            new Dictionary<string, string> { ["token"] = Token },
            seen.Form
        );
        Assert.Equal(0, secrets.Calls);
    }

    [Fact]
    public async Task TheExistingMemberServesTheProvidersClientAndTheNewOneAnyOther()
    {
        var source = new PerClientSecretSource();

        Assert.Equal(
            "web-secret",
            await ProviderTokenRevocation.FixedSecretAsync(
                source,
                "apple",
                "web.id",
                "web.id",
                CancellationToken.None
            )
        );
        Assert.Equal(
            "client-secret",
            await ProviderTokenRevocation.FixedSecretAsync(
                source,
                "apple",
                "web.id",
                "bundle.id",
                CancellationToken.None
            )
        );
        Assert.Equal(
            ["provider:apple", "client:apple:bundle.id"],
            source.Calls
        );
    }

    [Fact]
    public async Task ASourceWithoutTheNewMemberThrowsRatherThanSendAnotherClientsSecret()
    {
        var source = new CountingClientSecretSource();

        await Assert.ThrowsAsync<NotSupportedException>(() =>
            ProviderTokenRevocation.FixedSecretAsync(
                source,
                "apple",
                "web.id",
                "bundle.id",
                CancellationToken.None
            )
        );
        Assert.Empty(source.Calls);
    }

    [Theory]
    [MemberData(nameof(Answers))]
    public async Task TheAnswerMapsToTheRfcOutcome(
        int status,
        string body,
        string? retryAfter,
        ProviderTokenRevocationOutcome outcome,
        string? error,
        int? seconds
    )
    {
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Google, "google")],
            null
        );
        rig.Provider.Answer = _ =>
        {
            HttpResponseMessage response = RevocationProvider.Json(
                (HttpStatusCode)status,
                body
            );
            if (retryAfter is not null)
            {
                response.Headers.RetryAfter = new RetryConditionHeaderValue(
                    TimeSpan.FromSeconds(int.Parse(retryAfter, null))
                );
            }
            return response;
        };

        ProviderTokenRevocationResult result = await rig.RevokeAsync(
            Request("google")
        );

        Assert.Equal(outcome, result.Outcome);
        Assert.Equal(error, result.ProviderError);
        Assert.Equal(
            seconds is null ? null : TimeSpan.FromSeconds(seconds.Value),
            result.RetryAfter
        );
    }

    [Fact]
    public async Task ARetryAfterDateIsReadAgainstTheClock()
    {
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Google, "google")],
            null
        );
        rig.Provider.Answer = _ =>
        {
            HttpResponseMessage response = RevocationProvider.Json(
                HttpStatusCode.TooManyRequests,
                ""
            );
            response.Headers.RetryAfter = new RetryConditionHeaderValue(
                rig.Time.Now.AddMinutes(30)
            );
            return response;
        };

        ProviderTokenRevocationResult result = await rig.RevokeAsync(
            Request("google")
        );

        Assert.Equal(TimeSpan.FromMinutes(30), result.RetryAfter);
    }

    [Fact]
    public async Task ARedirectIsUnavailableAndIsNotFollowed()
    {
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Google, "google")],
            null
        );
        rig.Provider.Answer = _ =>
        {
            HttpResponseMessage response = new(HttpStatusCode.Found);
            response.Headers.Location = new Uri("https://evil.example.test/");
            return response;
        };

        ProviderTokenRevocationResult result = await rig.RevokeAsync(
            Request("google")
        );

        Assert.Equal(
            ProviderTokenRevocationOutcome.Unavailable,
            result.Outcome
        );
        Assert.Single(rig.Provider.Seen);
    }

    [Theory]
    [InlineData(typeof(HttpRequestException))]
    [InlineData(typeof(TaskCanceledException))]
    [InlineData(typeof(InvalidOperationException))]
    public async Task ANetworkFailureAndATimeoutAreUnavailable(Type failure)
    {
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Google, "google")],
            null
        );
        rig.Provider.Failure = (Exception)
            Activator.CreateInstance(failure, "network down")!;

        ProviderTokenRevocationResult result = await rig.RevokeAsync(
            Request("google")
        );

        Assert.Equal(
            ProviderTokenRevocationOutcome.Unavailable,
            result.Outcome
        );
        rig.AssertNothingLeaked("network down");
    }

    [Fact]
    public async Task CancellationByTheCallerPropagates()
    {
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Google, "google")],
            null
        );
        using var cancel = new CancellationTokenSource();
        await cancel.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            rig.Revocation.RevokeAsync(Request("google"), cancel.Token)
        );
        Assert.Empty(rig.Provider.Seen);
    }

    [Fact]
    public async Task ABodyOfOneMebibyteIsReadAndOneByteMoreIsUnavailable()
    {
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Google, "google")],
            null
        );
        static string Padded(int total)
        {
            const string head = "{\"error\":\"invalid_token\",\"pad\":\"";
            const string tail = "\"}";
            return head
                + new string('a', total - head.Length - tail.Length)
                + tail;
        }

        rig.Provider.Answer = _ =>
            RevocationProvider.Json(
                HttpStatusCode.BadRequest,
                Padded(1_048_576)
            );
        Assert.Equal(
            ProviderTokenRevocationOutcome.AlreadyInvalid,
            (await rig.RevokeAsync(Request("google"))).Outcome
        );

        rig.Provider.Answer = _ =>
            RevocationProvider.Json(
                HttpStatusCode.BadRequest,
                Padded(1_048_577)
            );
        Assert.Equal(
            ProviderTokenRevocationOutcome.Unavailable,
            (await rig.RevokeAsync(Request("google"))).Outcome
        );
    }

    [Fact]
    public async Task ARejectedRequestIsNotRetried()
    {
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Google, "google")],
            null
        );
        rig.Provider.Answer = _ =>
            RevocationProvider.Json(
                HttpStatusCode.BadRequest,
                "{\"error\":\"unsupported_token_type\"}"
            );

        await rig.RevokeAsync(Request("google"));

        Assert.Single(rig.Provider.Seen);
    }

    [Fact]
    public async Task AFixedAdapterWinsOverTheProfileAndGetsTheContext()
    {
        using var metrics = new RevocationMetrics();
        ProviderTokenRevocationContext? seen = null;
        string? secret = null;
        var adapter = new ScriptedAdapter(async context =>
        {
            seen = context;
            secret = await context.ClientSecretAsync(CancellationToken.None);
            return new(ProviderTokenRevocationOutcome.Revoked);
        });
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Google, "google")],
            new CountingClientSecretSource("host-secret"),
            services =>
                services.AddKeyedSingleton<IProviderTokenRevocationAdapter>(
                    "google",
                    adapter
                )
        );

        ProviderTokenRevocationResult result = await rig.RevokeAsync(
            Request("google")
        );

        Assert.Equal(ProviderTokenRevocationOutcome.Revoked, result.Outcome);
        Assert.Empty(rig.Provider.Seen);
        Assert.NotNull(seen);
        Assert.Equal(Token, seen.Request.RevealToken());
        Assert.Null(seen.Definition);
        Assert.Equal("host-secret", secret);
        Assert.Throws<InvalidOperationException>(() => seen.Client);
        Assert.Equal("[provider token revocation context]", seen.ToString());
        Assert.Equal(1, metrics.Count("adapter", "revoked"));
    }

    [Fact]
    public async Task AnAdapterServesAMicrosoftProvider()
    {
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Microsoft, "microsoft")],
            null,
            services =>
                services.AddKeyedSingleton<IProviderTokenRevocationAdapter>(
                    "microsoft",
                    ScriptedAdapter.Of(_ =>
                        new(ProviderTokenRevocationOutcome.AlreadyInvalid)
                    )
                )
        );

        Assert.Equal(
            ProviderTokenRevocationOutcome.AlreadyInvalid,
            (await rig.RevokeAsync(Request("microsoft"))).Outcome
        );
    }

    [Fact]
    public async Task AnAdapterThatThrowsOrAnswersNothingIsUnavailable()
    {
        foreach (
            ScriptedAdapter adapter in new[]
            {
                ScriptedAdapter.Of(_ => throw new HttpRequestException("boom")),
                ScriptedAdapter.Of(_ => null!),
                ScriptedAdapter.Of(_ =>
                    new((ProviderTokenRevocationOutcome)99)
                ),
            }
        )
        {
            using var rig = Rig.Create(
                [Provider(OidcProviderProfile.Google, "google")],
                null,
                services =>
                    services.AddKeyedSingleton<IProviderTokenRevocationAdapter>(
                        "google",
                        adapter
                    )
            );

            Assert.Equal(
                ProviderTokenRevocationOutcome.Unavailable,
                (await rig.RevokeAsync(Request("google"))).Outcome
            );
            rig.AssertNothingLeaked("boom");
        }
    }

    [Fact]
    public async Task AnAdaptersResultIsHeldToTheBoundsOfTheContract()
    {
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Google, "google")],
            null,
            services =>
                services.AddKeyedSingleton<IProviderTokenRevocationAdapter>(
                    "google",
                    ScriptedAdapter.Of(_ =>
                        new(ProviderTokenRevocationOutcome.Unavailable)
                        {
                            ProviderError = "Not A Code!",
                            RetryAfter = TimeSpan.FromDays(9),
                        }
                    )
                )
        );

        ProviderTokenRevocationResult result = await rig.RevokeAsync(
            Request("google")
        );

        Assert.Null(result.ProviderError);
        Assert.Equal(TimeSpan.FromDays(1), result.RetryAfter);
    }

    [Fact]
    public async Task AnAdapterSeesTheCallersCancellation()
    {
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Google, "google")],
            null,
            services =>
                services.AddKeyedSingleton<IProviderTokenRevocationAdapter>(
                    "google",
                    ScriptedAdapter.Of(_ =>
                        throw new OperationCanceledException()
                    )
                )
        );
        using var cancel = new CancellationTokenSource();
        await cancel.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            rig.Revocation.RevokeAsync(Request("google"), cancel.Token)
        );
    }

    [Fact]
    public async Task ARequestIsCheckedAndTheOutcomeNeverThrowsForAnAnswer()
    {
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Google, "google")],
            null
        );

        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            rig.Revocation.RevokeAsync(null!, CancellationToken.None)
        );
        Assert.Throws<ArgumentException>(() =>
            new ProviderTokenRevocationRequest(
                new("google", "issuer", "subject"),
                ClientId,
                new string('t', 16_385),
                ProviderTokenType.RefreshToken
            )
        );
    }

    [Fact]
    public async Task NoTokenClientIdSecretOrDescriptionReachesALogOrAMetric()
    {
        using var metrics = new RevocationMetrics();
        const string secret = "apple-secret-canary";
        using var apple = Rig.Create(
            [Provider(OidcProviderProfile.Apple, "apple")],
            new CountingClientSecretSource(secret)
        );
        apple.Provider.Answer = _ =>
            RevocationProvider.Json(
                HttpStatusCode.BadRequest,
                "{\"error\":\"invalid_client\",\"error_description\":\""
                    + Description
                    + "\"}"
            );
        await apple.RevokeAsync(Request("apple"));
        apple.Provider.Failure = new HttpRequestException(
            "failed for " + Token + " " + secret
        );
        await apple.RevokeAsync(Request("apple"));
        using var google = Rig.Create(
            [Provider(OidcProviderProfile.Google, "google")],
            null
        );
        google.Provider.Answer = _ =>
            RevocationProvider.Json(
                HttpStatusCode.BadRequest,
                "{\"error\":\"invalid_token\",\"error_description\":\""
                    + Description
                    + "\"}"
            );
        await google.RevokeAsync(Request("google"));

        foreach (Rig rig in new[] { apple, google })
        {
            rig.AssertNothingLeaked(Description, secret);
            Assert.All(rig.Signals.Signals, signal =>
            {
                Assert.DoesNotContain(
                    Token,
                    signal.Detail,
                    StringComparison.Ordinal
                );
                Assert.DoesNotContain(
                    ClientId,
                    signal.Detail,
                    StringComparison.Ordinal
                );
            });
        }
        Assert.NotEmpty(apple.Logs.Messages);
        Assert.Equal(3, metrics.Total());
    }

    [Fact]
    public void TheRequestAndTheResultCarryNoTokenInTheirTextOrJson()
    {
        var request = new ProviderTokenRevocationRequest(
            new("google", "issuer", "subject"),
            ClientId,
            Token,
            ProviderTokenType.RefreshToken
        );

        Assert.DoesNotContain(
            Token,
            request.ToString(),
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            Token,
            System.Text.Json.JsonSerializer.Serialize(request),
            StringComparison.Ordinal
        );
    }

    // GetOrAdd may run its factory on two threads at once: one client is
    // built per endpoint, so none is left undisposed.
    [Fact]
    public async Task ConcurrentCallersBuildOneClientPerEndpoint()
    {
        int built = 0;
        using var both = new Barrier(2);
        using var transport = new FixedRevocationTransport(_ =>
        {
            Interlocked.Increment(ref built);
            both.SignalAndWait(TimeSpan.FromMilliseconds(500));
            return new RevocationProvider();
        });

        HttpClient[] clients = await Task.WhenAll(
            Task.Run(() => transport.Client(FixedRevocationTransport.Google)),
            Task.Run(() => transport.Client(FixedRevocationTransport.Google))
        );

        Assert.Equal(1, built);
        Assert.Same(clients[0], clients[1]);
    }

    [Fact]
    public void TheServiceIsScopedAndOneImplementationServesBothRegistrations()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddTasselliOidc(
            Provider(OidcProviderProfile.Google, "google")
        );
        services.AddTasselliExternalProviders(
            new(new Uri("https://login.example.test")),
            new ExternalProviderDriver("oauth", ExternalLoginProtocol.OAuth2)
            {
                AuthorizationOrigins = [new("https://issuer.example.test")],
                TokenOrigins = [new("https://issuer.example.test")],
                UserInfoOrigins = [new("https://issuer.example.test")],
                AuthorizationEndpoints =
                [
                    new("https://issuer.example.test/authorize"),
                ],
                TokenEndpoints = [new("https://issuer.example.test/token")],
                UserInfoEndpoints = [new("https://issuer.example.test/me")],
            }
        );
        using ServiceProvider provider = services.BuildServiceProvider(
            new ServiceProviderOptions { ValidateScopes = true }
        );

        Assert.Single(services, descriptor =>
            descriptor.ServiceType == typeof(IProviderTokenRevocation)
        );
        Assert.Throws<InvalidOperationException>(() =>
            provider.GetRequiredService<IProviderTokenRevocation>()
        );
        using IServiceScope scope = provider.CreateScope();
        Assert.NotNull(
            scope.ServiceProvider.GetRequiredService<IProviderTokenRevocation>()
        );
    }

    [Fact]
    public void AHostsOwnRevocationIsKept()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IProviderTokenRevocation, HostRevocation>();
        services.AddTasselliOidc(
            Provider(OidcProviderProfile.Google, "google")
        );
        using ServiceProvider provider = services.BuildServiceProvider();

        Assert.IsType<HostRevocation>(
            provider.GetRequiredService<IProviderTokenRevocation>()
        );
    }

    [Fact]
    public async Task AScopedSecretSourceResolvesFromTheCallersScope()
    {
        using var rig = Rig.Create(
            [Provider(OidcProviderProfile.Apple, "apple")],
            null,
            services =>
                services.AddScoped<IOidcClientSecretSource, ScopedSource>()
        );

        ProviderTokenRevocationResult result = await rig.RevokeAsync(
            Request("apple")
        );

        Assert.Equal(ProviderTokenRevocationOutcome.Revoked, result.Outcome);
        Assert.Equal(
            "scoped-secret",
            Assert.Single(rig.Provider.Seen).Form["client_secret"]
        );
    }

    private static OidcProvider Provider(
        OidcProviderProfile profile,
        string id
    ) =>
        new(
            id,
            profile,
            ClientId,
            new("https://login.example.test"),
            profile == OidcProviderProfile.Microsoft ? "common" : null
        );

    private static ProviderTokenRevocationRequest Request(
        string providerId,
        string client = ClientId,
        ProviderTokenType type = ProviderTokenType.RefreshToken
    ) =>
        new(
            new(providerId, "https://issuer.example.test", "subject-1"),
            client,
            Token,
            type
        );

    private sealed class Rig : IDisposable
    {
        private readonly ServiceProvider _services;
        private readonly IServiceScope _scope;

        public RevocationProvider Provider { get; }
        public RecordingSignalWriter Signals { get; }
        public RuntimeLogProvider Logs { get; }
        public ManualTime Time { get; }
        public IProviderTokenRevocation Revocation { get; }

        private Rig(
            ServiceProvider services,
            RevocationProvider provider,
            RecordingSignalWriter signals,
            RuntimeLogProvider logs,
            ManualTime time
        )
        {
            _services = services;
            Provider = provider;
            Signals = signals;
            Logs = logs;
            Time = time;
            _scope = services.CreateScope();
            Revocation =
                _scope.ServiceProvider.GetRequiredService<IProviderTokenRevocation>();
        }

        public static Rig Create(
            OidcProvider[] providers,
            IOidcClientSecretSource? secrets,
            Action<IServiceCollection>? configure = null
        )
        {
            var provider = new RevocationProvider();
            var signals = new RecordingSignalWriter();
            var logs = new RuntimeLogProvider();
            var time = new ManualTime();
            var services = new ServiceCollection();
            services.AddLogging(builder => builder.AddProvider(logs));
            services.AddSingleton<TimeProvider>(time);
            services.AddSingleton<ISecuritySignalWriter>(signals);
            if (secrets is not null)
            {
                services.AddSingleton(secrets);
            }
            services.AddTasselliOidc(providers);
            services.AddSingleton(_ => new FixedRevocationTransport(_ =>
                provider
            ));
            configure?.Invoke(services);
            return new(
                services.BuildServiceProvider(
                    new ServiceProviderOptions { ValidateScopes = true }
                ),
                provider,
                signals,
                logs,
                time
            );
        }

        public Task<ProviderTokenRevocationResult> RevokeAsync(
            ProviderTokenRevocationRequest request
        ) => Revocation.RevokeAsync(request, CancellationToken.None);

        public void AssertNothingLeaked(params string[] extra)
        {
            foreach (string message in Logs.Messages)
            {
                foreach (
                    string canary in new[]
                    {
                        Token,
                        ClientId,
                        "subject-1",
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

        public void Dispose()
        {
            _scope.Dispose();
            _services.Dispose();
            Logs.Dispose();
        }
    }

    private sealed class ScriptedAdapter(
        Func<
            ProviderTokenRevocationContext,
            Task<ProviderTokenRevocationResult>
        > run
    ) : IProviderTokenRevocationAdapter
    {
        public int Calls { get; private set; }

        public static ScriptedAdapter Of(
            Func<
                ProviderTokenRevocationContext,
                ProviderTokenRevocationResult
            > run
        ) => new(context => Task.FromResult(run(context)));

        public Task<ProviderTokenRevocationResult> RevokeAsync(
            ProviderTokenRevocationContext context,
            CancellationToken cancellationToken
        )
        {
            Calls++;
            return run(context);
        }
    }

    private sealed class HostRevocation : IProviderTokenRevocation
    {
        public Task<ProviderTokenRevocationResult> RevokeAsync(
            ProviderTokenRevocationRequest request,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                new ProviderTokenRevocationResult(
                    ProviderTokenRevocationOutcome.Revoked
                )
            );
    }

    private sealed class ScopedSource : IOidcClientSecretSource
    {
        public Task<string> GetAsync(
            string providerId,
            CancellationToken cancellationToken
        ) => Task.FromResult("scoped-secret");
    }
}
