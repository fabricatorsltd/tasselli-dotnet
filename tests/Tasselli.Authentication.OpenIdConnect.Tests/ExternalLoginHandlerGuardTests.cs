using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

public sealed class ExternalLoginHandlerGuardTests
{
    private const string Rejected = "Authentication.ExternalRejected";
    private const string DuplicateDrivers =
        "Register distinct external login drivers once.";

    [Fact]
    public async Task SecretFetchRefusesAProviderRevisedSinceTheCallbackStarted()
    {
        RevisingProviderSource? source = null;
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync(
                services: (fixture, services) =>
                {
                    source = new(fixture.Source);
                    services.AddSingleton<IExternalProviderSource>(source);
                }
            );
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");
        ExternalCallback callback = await fixture.AuthorizeAsync(start);
        source!.ReviseAfterNextLookup();

        using HttpResponseMessage response = await fixture.CallbackAsync(
            callback,
            start.Cookies
        );

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(Rejected, await CodeAsync(response));
        Assert.Equal(0, fixture.TokenRequests);
        Assert.Empty(fixture.Completion.Logins);
        Assert.Equal(1, fixture.PendingIntents);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SecretFetchRefusesAMalformedClientSecret(bool oversized)
    {
        string secret = oversized
            ? new string('s', 16_385)
            : "runtime-secret-canary\u0001";
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync(
                services: (_, services) =>
                    services.AddSingleton<IExternalProviderSecretSource>(
                        new FixedSecretSource(secret)
                    )
            );
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(Rejected, await CodeAsync(response));
        Assert.Equal(0, fixture.TokenRequests);
        Assert.Empty(fixture.Completion.Logins);
    }

    [Fact]
    public async Task OAuthCallbackRefusesAnOversizedAccessToken()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        fixture.AccessToken = new string('t', 16_385);
        ExternalStart start = await fixture.BeginAsync("tenant-a", "oauth");

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(Rejected, await CodeAsync(response));
        Assert.Empty(fixture.Completion.Logins);
        Assert.Equal(1, fixture.PendingIntents);
    }

    [Fact]
    public async Task OAuthCallbackRefusesAnOversizedSubjectBeforeConsumingTheIntent()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        fixture.OAuthSubject = new string('s', 257);
        ExternalStart start = await fixture.BeginAsync("tenant-a", "oauth");

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(Rejected, await CodeAsync(response));
        Assert.Empty(fixture.Completion.Logins);
        Assert.Equal(1, fixture.PendingIntents);
    }

    [Fact]
    public async Task OAuthTokenFailureAnswersOnceWithoutTheProviderBody()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        fixture.TokenErrorWithCanary = true;
        ExternalStart start = await fixture.BeginAsync("tenant-a", "oauth");

        using HttpResponseMessage response = await fixture.CompleteAsync(start);
        string body = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(Rejected, await CodeAsync(response));
        Assert.DoesNotContain("external-token-body-canary", body);
        Assert.Equal(1, fixture.TokenRequests);
        Assert.Empty(fixture.Completion.Logins);
    }

    [Fact]
    public void RulesAcceptTheReferenceDefinition()
    {
        ExternalLoginRules.Validate(Definition(), Driver());
        ExternalLoginRules.Validate(
            Definition() with
            {
                UsePkce = false,
            },
            Driver() with
            {
                AllowPkceDisabled = true,
            }
        );
    }

    [Fact]
    public void RulesRefuseADefinitionWhoseOwnKeyIsMalformed()
    {
        ExternalProviderDefinition definition = Definition() with
        {
            Key = new("tenant\u0001a", "google"),
        };

        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() =>
                ExternalLoginRules.Validate(definition, Driver())
            );

        Assert.Equal(Rejected, error.Message);
    }

    [Fact]
    public void RulesRefuseDisabledPkceTheDriverDoesNotAllow()
    {
        ExternalProviderDefinition definition = Definition() with
        {
            UsePkce = false,
        };

        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() =>
                ExternalLoginRules.Validate(definition, Driver())
            );

        Assert.Equal(Rejected, error.Message);
    }

    [Fact]
    public void RulesAcceptEveryLengthAtItsExactBound()
    {
        var issuer = new Uri(
            "https://issuer.example.test/" + new string('p', 2020)
        );

        Assert.True(ExternalLoginRules.Text(new string('t', 256), 256));
        Assert.False(ExternalLoginRules.Text(new string('t', 257), 256));
        Assert.Equal(2048, issuer.OriginalString.Length);
        Assert.True(ExternalLoginRules.Https(issuer));
        Assert.False(
            ExternalLoginRules.Https(new Uri(issuer.OriginalString + "p"))
        );
        ExternalLoginRules.ValidateKey(new(new string('t', 128), "google"));
        Assert.Equal(
            Rejected,
            Assert
                .Throws<InvalidOperationException>(() =>
                    ExternalLoginRules.ValidateKey(
                        new(new string('t', 129), "google")
                    )
                )
                .Message
        );
    }

    [Fact]
    public void RulesAcceptEveryScopeAndAlgorithmBoundInclusively()
    {
        ImmutableArray<string> sixtyFour =
        [
            "openid",
            .. Enumerable.Range(0, 63).Select(i => "s" + i),
        ];
        ImmutableArray<string> fullSum =
        [
            "openid",
            .. Enumerable
                .Range(0, 32)
                .Select(i =>
                    i.ToString("D2", CultureInfo.InvariantCulture)
                    + new string('x', i < 25 ? 253 : 252)
                ),
        ];
        ImmutableArray<string> algorithms =
        [
            "RS256",
            "RS384",
            "RS512",
            "ES256",
            "ES384",
            "ES512",
            "PS256",
            "PS384",
        ];

        Assert.Equal(8192, fullSum.Sum(s => s.Length + 1));
        foreach (
            ExternalProviderDefinition accepted in new[]
            {
                Definition() with
                {
                    Scopes = sixtyFour,
                },
                Definition() with
                {
                    Scopes = ["openid", new string('s', 256)],
                },
                Definition() with
                {
                    Scopes = ["openid", "#[]~"],
                },
                Definition() with
                {
                    Scopes = fullSum,
                },
                Definition() with
                {
                    ValidAlgorithms = algorithms,
                },
            }
        )
        {
            ExternalLoginRules.Validate(accepted, Driver());
        }
        foreach (
            ExternalProviderDefinition refused in new[]
            {
                Definition() with
                {
                    Scopes = sixtyFour.Add("s63"),
                },
                Definition() with
                {
                    Scopes = ["openid", new string('s', 257)],
                },
                Definition() with
                {
                    Scopes = fullSum.SetItem(32, fullSum[32] + "x"),
                },
                Definition() with
                {
                    ValidAlgorithms = algorithms.Add("PS512"),
                },
            }
        )
        {
            Assert.Equal(
                Rejected,
                Assert
                    .Throws<InvalidOperationException>(() =>
                        ExternalLoginRules.Validate(refused, Driver())
                    )
                    .Message
            );
        }
    }

    [Theory]
    [InlineData("http://login.example.test")]
    [InlineData("https://login.example.test/app")]
    public void RegistrationRefusesAnInvalidPublicOrigin(string origin)
    {
        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            new ServiceCollection().AddTasselliExternalProviders(
                new(new Uri(origin)),
                Driver()
            )
        );

        Assert.Equal("Invalid public BFF origin or prefix.", error.Message);
    }

    [Fact]
    public void RegistrationRefusesAnEmptyDriverSet()
    {
        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            new ServiceCollection().AddTasselliExternalProviders(
                new(new Uri("https://login.example.test"))
            )
        );

        Assert.Equal(DuplicateDrivers, error.Message);
    }

    // An OpenID Connect driver may still allow it.
    [Fact]
    public void RegistrationRefusesAnOAuthDriverWithoutPkce()
    {
        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            new ServiceCollection().AddTasselliExternalProviders(
                new(new Uri("https://login.example.test")),
                new ExternalProviderDriver(
                    "oauth",
                    ExternalLoginProtocol.OAuth2
                )
                {
                    AllowPkceDisabled = true,
                }
            )
        );

        Assert.Contains("AllowPkceDisabled", error.Message);
        Assert.Contains("UsePkce", error.Message);
        new ServiceCollection().AddTasselliExternalProviders(
            new(new Uri("https://login.example.test")),
            Driver() with
            {
                AllowPkceDisabled = true,
            }
        );
    }

    [Fact]
    public void RegistrationRefusesTwoDriversWithOneId()
    {
        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            new ServiceCollection().AddTasselliExternalProviders(
                new(new Uri("https://login.example.test")),
                Driver(),
                Driver() with
                {
                    AllowPkceDisabled = true,
                }
            )
        );

        Assert.Equal(DuplicateDrivers, error.Message);
    }

    [Fact]
    public void RegistrationRefusesASecondRegistration()
    {
        IServiceCollection services = new ServiceCollection();
        services.AddTasselliExternalProviders(
            new(new Uri("https://login.example.test")),
            Driver()
        );

        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            services.AddTasselliExternalProviders(
                new(new Uri("https://login.example.test")),
                Driver("other-oidc")
            )
        );

        Assert.Equal(DuplicateDrivers, error.Message);
        Assert.Single(services, value =>
            value.ServiceType == typeof(ExternalLoginHost)
        );
    }

    [Fact]
    public void RegistrationTakesAtMostThirtyTwoDrivers()
    {
        ExternalProviderDriver[] drivers =
        [
            .. Enumerable
                .Range(0, 33)
                .Select(index =>
                    Driver(
                        "oidc-" + index.ToString(CultureInfo.InvariantCulture)
                    )
                ),
        ];
        new ServiceCollection().AddTasselliExternalProviders(
            new(new Uri("https://login.example.test")),
            drivers[..32]
        );

        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            new ServiceCollection().AddTasselliExternalProviders(
                new(new Uri("https://login.example.test")),
                drivers
            )
        );

        Assert.Equal(DuplicateDrivers, error.Message);
    }

    [Theory]
    [InlineData("origins")]
    [InlineData("authorization")]
    [InlineData("token")]
    [InlineData("user-info")]
    public void RegistrationTakesAtMostThirtyTwoEntriesPerDriverList(
        string list
    )
    {
        new ServiceCollection().AddTasselliExternalProviders(
            new(new Uri("https://login.example.test")),
            OAuthDriver(list, 32)
        );

        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            new ServiceCollection().AddTasselliExternalProviders(
                new(new Uri("https://login.example.test")),
                OAuthDriver(list, 33)
            )
        );

        Assert.Equal("Invalid external login driver policy.", error.Message);
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.InternalServerError)]
    public async Task ProfileReaderRefusesAnUnsuccessfulProfileResponse(
        HttpStatusCode status
    )
    {
        using var handler = new StatusJson(status, "{\"id\":\"1\"}");
        using var client = new HttpClient(handler, disposeHandler: false);
        var context = new ExternalOAuthIdentityContext(
            new ExternalProviderDefinition(
                new("tenant-a", "oauth"),
                "oauth",
                "client-tenant-a",
                "1",
                "oauth-client",
                new Uri("https://api.example.test")
            )
            {
                UserInfoEndpoint = new Uri("https://api.example.test/user"),
            },
            client,
            "server-only-access-token"
        );

        HttpRequestException error =
            await Assert.ThrowsAsync<HttpRequestException>(() =>
                new JsonOAuthIdentityReader().ReadAsync(
                    context,
                    CancellationToken.None
                )
            );

        Assert.Equal(status, error.StatusCode);
    }

    [Fact]
    public async Task ProfileReaderLeavesAnAbsentOptionalFieldEmpty()
    {
        using var handler = new StatusJson(HttpStatusCode.OK, "{\"id\":\"1\"}");
        using var client = new HttpClient(handler, disposeHandler: false);
        var context = new ExternalOAuthIdentityContext(
            new ExternalProviderDefinition(
                new("tenant-a", "oauth"),
                "oauth",
                "client-tenant-a",
                "1",
                "oauth-client",
                new Uri("https://api.example.test")
            )
            {
                UserInfoEndpoint = new Uri("https://api.example.test/user"),
            },
            client,
            "server-only-access-token"
        );

        ExternalLoginIdentity identity =
            await new JsonOAuthIdentityReader().ReadAsync(
                context,
                CancellationToken.None
            );

        Assert.Equal("1", identity.Subject);
        Assert.Null(identity.Email);
        Assert.Null(identity.DisplayName);
    }

    // An OAuth driver whose named list holds count entries.
    private static ExternalProviderDriver OAuthDriver(string list, int count)
    {
        var origin = new Uri("https://oauth.example.test");
        ImmutableArray<Uri> origins = [origin];
        ImmutableArray<Uri> many =
        [
            .. Enumerable.Repeat(
                list == "origins" ? origin : new Uri(origin, "endpoint"),
                count
            ),
        ];
        ImmutableArray<Uri> endpoint = [new Uri(origin, "endpoint")];
        return new("generic-oauth", ExternalLoginProtocol.OAuth2)
        {
            AuthorizationOrigins = list == "origins" ? many : origins,
            TokenOrigins = origins,
            UserInfoOrigins = origins,
            MetadataOrigins = [],
            KeyOrigins = [],
            AuthorizationEndpoints = list == "authorization" ? many : endpoint,
            TokenEndpoints = list == "token" ? many : endpoint,
            UserInfoEndpoints = list == "user-info" ? many : endpoint,
        };
    }

    private static ExternalProviderDriver Driver(string id = "generic-oidc") =>
        new(id, ExternalLoginProtocol.OpenIdConnect)
        {
            AuthorizationOrigins =
            [
                new Uri("https://authorization.example.test"),
            ],
            MetadataOrigins = [new Uri("https://metadata.example.test")],
            KeyOrigins = [new Uri("https://keys.example.test")],
            TokenOrigins = [new Uri("https://token.example.test")],
            UserInfoOrigins = [],
        };

    private static ExternalProviderDefinition Definition() =>
        new(
            new("tenant", "google"),
            "generic-oidc",
            "client-namespace",
            "1",
            "client-id",
            new Uri("https://issuer.example.test")
        )
        {
            MetadataAddress = new Uri(
                "https://metadata.example.test/.well-known/openid-configuration"
            ),
            Scopes = ["openid", "email"],
        };

    private static async Task<string?> CodeAsync(HttpResponseMessage response)
    {
        using var body = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        return body.RootElement.GetProperty("code").GetString();
    }

    private sealed class StatusJson(HttpStatusCode status, string body)
        : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                new HttpResponseMessage(status)
                {
                    Content = new StringContent(
                        body,
                        Encoding.UTF8,
                        "application/json"
                    ),
                }
            );
    }
}

internal sealed class FixedSecretSource(string secret)
    : IExternalProviderSecretSource
{
    public Task<string> GetAsync(
        ExternalProviderBinding provider,
        CancellationToken cancellationToken
    ) => Task.FromResult(secret);
}

/// <summary>Once armed, answers the next lookup unchanged and every later one with a new revision.</summary>
internal sealed class RevisingProviderSource(RuntimeProviderSource inner)
    : IExternalProviderSource
{
    private int _lookups = -1;

    public void ReviseAfterNextLookup() =>
        Interlocked.Exchange(ref _lookups, 0);

    public async Task<ExternalProviderDefinition?> GetAsync(
        ExternalProviderKey key,
        CancellationToken cancellationToken
    )
    {
        ExternalProviderDefinition? value = await inner.GetAsync(
            key,
            cancellationToken
        );
        return
            Volatile.Read(ref _lookups) >= 0
            && Interlocked.Increment(ref _lookups) > 1
            && value is not null
            ? value with
            {
                Revision = "2",
            }
            : value;
    }
}
