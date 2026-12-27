using System.Collections.Immutable;
using System.Net;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// RFC 0009 revocation of runtime providers: the driver's pinned endpoints,
// the discovered endpoint check, the definition rules, host adapters pinned
// by origin, and the driver options and start checks.
[Collection("provider-token-revocation")]
public sealed class ProviderTokenRuntimeRevocationTests
{
    private const string Token = "runtime-token-canary";
    private const string Secret = "runtime-secret-canary";
    private const string Origin = "https://issuer.example.test";
    private const string Revoke = Origin + "/revoke";

    [Fact]
    public async Task AnOidcDriverRevokesAtTheDiscoveredEndpointItListsWithTheBindingsSecret()
    {
        using var metrics = new RevocationMetrics();
        using var rig = Rig.Create();

        ProviderTokenRevocationResult result = await rig.RevokeAsync();

        Assert.Equal(ProviderTokenRevocationOutcome.Revoked, result.Outcome);
        SeenRequest seen = Assert.Single(rig.Provider.Revocations);
        Assert.Equal(Revoke, seen.Uri.AbsoluteUri);
        Assert.Equal(
            new Dictionary<string, string>
            {
                ["token"] = Token,
                ["token_type_hint"] = "refresh_token",
                ["client_id"] = "runtime-client",
                ["client_secret"] = Secret,
            },
            seen.Form
        );
        Assert.Equal("1", Assert.Single(rig.Secrets.Bindings).Revision);
        Assert.Equal(1, metrics.Count("rfc7009", "revoked"));
    }

    [Fact]
    public async Task TheMetricsOfATestLeaveOutThoseOfAnother()
    {
        using var metrics = new RevocationMetrics();
        using var rig = Rig.Create();
        Task<ProviderTokenRevocationResult> other;
        using (ExecutionContext.SuppressFlow())
        {
            other = Task.Run(() => rig.RevokeAsync());
        }

        Assert.Equal(
            ProviderTokenRevocationOutcome.Revoked,
            (await other).Outcome
        );
        Assert.Equal(0, metrics.Total());
    }

    [Fact]
    public async Task ARotatedSecretOfTheSameClientStillRevokes()
    {
        using var rig = Rig.Create();
        ProviderTokenRevocationRequest request = rig.Request();
        rig.Set(Definition() with { Revision = "2" });

        ProviderTokenRevocationResult result = await rig.RevokeAsync(request);

        Assert.Equal(ProviderTokenRevocationOutcome.Revoked, result.Outcome);
        Assert.Equal("2", Assert.Single(rig.Secrets.Bindings).Revision);
    }

    [Fact]
    public async Task ADisabledDefinitionStillRevokes()
    {
        using var rig = Rig.Create();
        ProviderTokenRevocationRequest request = rig.Request();
        rig.Set(Definition() with { Enabled = false });

        Assert.Equal(
            ProviderTokenRevocationOutcome.Revoked,
            (await rig.RevokeAsync(request)).Outcome
        );
        Assert.Single(rig.Provider.Revocations);
        // The secret source gets the binding the login resolved.
        Assert.Equal(
            ExternalLoginRules.Bind(Definition(), Driver()),
            Assert.Single(rig.Secrets.Bindings)
        );
    }

    [Fact]
    public async Task ASourceThatReturnsNothingForTheDefinitionIsUnavailable()
    {
        using var metrics = new RevocationMetrics();
        using var rig = Rig.Create();
        ProviderTokenRevocationRequest request = rig.Request();
        rig.Set(null);

        ProviderTokenRevocationResult result = await rig.RevokeAsync(request);

        Assert.Equal(
            ProviderTokenRevocationOutcome.Unavailable,
            result.Outcome
        );
        Assert.Empty(rig.Provider.Seen);
        Assert.Empty(rig.Secrets.Bindings);
        Assert.Equal(1, metrics.Count("rfc7009", "unavailable"));
    }

    [Fact]
    public async Task ASourceThatThrowsIsUnavailable()
    {
        using var rig = Rig.Create();
        ProviderTokenRevocationRequest request = rig.Request();
        rig.SourceFailure = new InvalidOperationException("source outage");

        Assert.Equal(
            ProviderTokenRevocationOutcome.Unavailable,
            (await rig.RevokeAsync(request)).Outcome
        );
        Assert.Empty(rig.Provider.Seen);
        Assert.DoesNotContain(rig.Logs.Messages, message =>
            message.Contains("source outage", StringComparison.Ordinal)
        );
    }

    [Fact]
    public async Task AMissingDriverIsUnavailable()
    {
        using var rig = Rig.Create();
        ExternalProviderBinding binding = rig.Binding();
        var ghost = ExternalAccountNamespace.Of(
            ExternalLoginProtocol.OpenIdConnect,
            binding with
            {
                DriverId = "ghost",
            }
        );

        ProviderTokenRevocationResult result = await rig.RevokeAsync(
            new ProviderTokenRevocationRequest(
                new(ghost.LinkProviderId, Origin, "subject")
                {
                    ExternalAccount = ghost,
                },
                "runtime-client",
                Token,
                ProviderTokenType.RefreshToken
            )
        );

        Assert.Equal(
            ProviderTokenRevocationOutcome.Unavailable,
            result.Outcome
        );
        Assert.Empty(rig.Provider.Seen);
    }

    [Fact]
    public async Task AChangedClientIdIsUnsupportedBeforeAnySecretIsAsked()
    {
        using var metrics = new RevocationMetrics();
        using var rig = Rig.Create();
        ProviderTokenRevocationRequest request = rig.Request();
        rig.Set(Definition() with { ClientId = "another-client" });

        ProviderTokenRevocationResult result = await rig.RevokeAsync(request);

        Assert.Equal(
            ProviderTokenRevocationOutcome.Unsupported,
            result.Outcome
        );
        Assert.Empty(rig.Provider.Seen);
        Assert.Empty(rig.Secrets.Bindings);
        Assert.Equal(1, metrics.Count("rfc7009", "unsupported"));
    }

    [Fact]
    public async Task AClientNamespaceThatChangedIsUnavailable()
    {
        using var rig = Rig.Create();
        ProviderTokenRevocationRequest request = rig.Request();
        rig.Set(Definition() with { ClientNamespace = "recreated" });

        Assert.Equal(
            ProviderTokenRevocationOutcome.Unavailable,
            (await rig.RevokeAsync(request)).Outcome
        );
        Assert.Empty(rig.Provider.Seen);
    }

    // The key and its namespace, or the key and the definition's issuer,
    // disagree: nothing is fetched, asked for or sent.
    [Theory]
    [InlineData("provider")]
    [InlineData("issuer")]
    public async Task AKeyThatDoesNotMatchItsProviderIsUnavailableWithNoRequest(
        string mismatch
    )
    {
        using var metrics = new RevocationMetrics();
        using var rig = Rig.Create();
        ProviderTokenRevocationRequest request = rig.Request();
        ProviderAccountKey account = request.Account;
        account =
            mismatch == "provider"
                ? account with
                {
                    ProviderId = "external.another",
                }
                : account with
                {
                    Issuer = "https://attacker.example.test",
                };

        ProviderTokenRevocationResult result = await rig.RevokeAsync(
            new ProviderTokenRevocationRequest(
                account,
                request.OAuthClientId,
                Token,
                request.Type
            )
        );

        Assert.Equal(
            ProviderTokenRevocationOutcome.Unavailable,
            result.Outcome
        );
        Assert.Empty(rig.Provider.Seen);
        Assert.Empty(rig.Secrets.Bindings);
        Assert.Equal(
            1,
            metrics.Count(
                mismatch == "provider" ? "none" : "rfc7009",
                "unavailable"
            )
        );
    }

    // A token sent alone needs no configured client: a rotated client id
    // still revokes it.
    [Fact]
    public async Task NoAuthenticationRevokesATokenOfAClientThatLeftTheConfiguration()
    {
        using var rig = Rig.Create(
            driver: Driver() with
            {
                RevocationAuthentication = ExternalClientAuthentication.None,
            }
        );
        ProviderTokenRevocationRequest request = rig.Request();
        rig.Set(Definition() with { ClientId = "another-client" });

        Assert.Equal(
            ProviderTokenRevocationOutcome.Revoked,
            (await rig.RevokeAsync(request)).Outcome
        );
        Assert.Single(rig.Provider.Revocations);
        Assert.Empty(rig.Secrets.Bindings);
    }

    [Fact]
    public async Task ADriverWithNoRevocationAndNoAdapterIsUnsupported()
    {
        using var metrics = new RevocationMetrics();
        using var rig = Rig.Create(
            driver: Driver() with
            {
                RevocationEndpoints = [],
                RevocationOrigins = [],
            }
        );

        ProviderTokenRevocationResult result = await rig.RevokeAsync();

        Assert.Equal(
            ProviderTokenRevocationOutcome.Unsupported,
            result.Outcome
        );
        Assert.Empty(rig.Provider.Seen);
        Assert.Equal(1, metrics.Count("none", "unsupported"));

        // Whatever the source answers: the driver is what cannot revoke.
        ProviderTokenRevocationRequest request = rig.Request();
        rig.Set(null);
        Assert.Equal(
            ProviderTokenRevocationOutcome.Unsupported,
            (await rig.RevokeAsync(request)).Outcome
        );
        rig.SourceFailure = new InvalidOperationException("source outage");
        Assert.Equal(
            ProviderTokenRevocationOutcome.Unsupported,
            (await rig.RevokeAsync(request)).Outcome
        );
    }

    // The discovered revocation_endpoint counts only when it equals a pinned
    // entry; the login path, which reads the same document, never fails on it.
    [Theory]
    [InlineData("https://evil.example.test/revoke")]
    [InlineData("https://issuer.example.test/other")]
    [InlineData("https://issuer.example.test/revoke?x=1")]
    [InlineData("not a url")]
    [InlineData(null)]
    public async Task ADiscoveredEndpointOutsideThePinnedListIsUnavailableAndLoginIsUnaffected(
        string? discovered
    )
    {
        using var metrics = new RevocationMetrics();
        using var rig = Rig.Create(discoveredRevocation: discovered);

        ProviderTokenRevocationResult result = await rig.RevokeAsync();

        Assert.Equal(
            ProviderTokenRevocationOutcome.Unavailable,
            result.Outcome
        );
        Assert.Empty(rig.Provider.Revocations);
        Assert.Empty(rig.Secrets.Bindings);
        Assert.Equal(1, metrics.Count("rfc7009", "unavailable"));
        Assert.Contains(rig.Logs.Messages, message =>
            message.Contains(
                "not one the driver lists",
                StringComparison.Ordinal
            )
        );
        // What login runs: the configuration manager and its retriever.
        OpenIdConnectConfigurationProbe configuration =
            await rig.LoginConfigurationAsync();
        Assert.Equal(Origin, configuration.Issuer);
    }

    [Fact]
    public async Task ADiscoveryThatFailsIsUnavailable()
    {
        using var rig = Rig.Create();
        ProviderTokenRevocationRequest request = rig.Request();
        rig.Provider.Answer = seen =>
            seen.Method == HttpMethod.Get
                ? RevocationProvider.Json(
                    HttpStatusCode.InternalServerError,
                    ""
                )
                : RevocationProvider.Json(HttpStatusCode.OK, "");

        Assert.Equal(
            ProviderTokenRevocationOutcome.Unavailable,
            (await rig.RevokeAsync(request)).Outcome
        );
        Assert.Empty(rig.Provider.Revocations);
    }

    [Fact]
    public async Task BasicAuthenticationMovesTheSecretToTheHeader()
    {
        using var rig = Rig.Create(
            driver: Driver() with
            {
                RevocationAuthentication =
                    ExternalClientAuthentication.ClientSecretBasic,
            }
        );

        Assert.Equal(
            ProviderTokenRevocationOutcome.Revoked,
            (await rig.RevokeAsync()).Outcome
        );

        SeenRequest seen = Assert.Single(rig.Provider.Revocations);
        Assert.Equal(
            "Basic "
                + Convert.ToBase64String(
                    Encoding.ASCII.GetBytes("runtime-client:" + Secret)
                ),
            seen.Authorization
        );
        Assert.False(seen.Form.ContainsKey("client_secret"));
        Assert.DoesNotContain(Secret, seen.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task NoAuthenticationSendsTheTokenAndNeverAsksForASecret()
    {
        using var rig = Rig.Create(
            driver: Driver() with
            {
                RevocationAuthentication = ExternalClientAuthentication.None,
            }
        );

        Assert.Equal(
            ProviderTokenRevocationOutcome.Revoked,
            (await rig.RevokeAsync()).Outcome
        );

        SeenRequest seen = Assert.Single(rig.Provider.Revocations);
        Assert.Equal(
            new Dictionary<string, string>
            {
                ["token"] = Token,
                ["token_type_hint"] = "refresh_token",
            },
            seen.Form
        );
        Assert.Empty(rig.Secrets.Bindings);
    }

    [Fact]
    public async Task ASecretThatIsUnavailableIsUnavailableWithNoRequest()
    {
        using var rig = Rig.Create();
        rig.Secrets.Failure = new InvalidOperationException("vault down");

        Assert.Equal(
            ProviderTokenRevocationOutcome.Unavailable,
            (await rig.RevokeAsync()).Outcome
        );
        Assert.Empty(rig.Provider.Revocations);
        Assert.DoesNotContain(rig.Logs.Messages, message =>
            message.Contains("vault down", StringComparison.Ordinal)
        );
    }

    [Fact]
    public async Task AnOAuthDriverUsesTheDefinitionsEndpointWithoutDiscovery()
    {
        using var rig = Rig.Create(oauth: true);

        ProviderTokenRevocationResult result = await rig.RevokeAsync();

        Assert.Equal(ProviderTokenRevocationOutcome.Revoked, result.Outcome);
        SeenRequest seen = Assert.Single(rig.Provider.Seen);
        Assert.Equal(Revoke, seen.Uri.AbsoluteUri);
    }

    [Fact]
    public async Task AnOAuthDefinitionWithoutAnEndpointIsUnavailable()
    {
        using var rig = Rig.Create(oauth: true);
        ProviderTokenRevocationRequest request = rig.Request();
        rig.Set(OAuthDefinition() with { RevocationEndpoint = null });

        Assert.Equal(
            ProviderTokenRevocationOutcome.Unavailable,
            (await rig.RevokeAsync(request)).Outcome
        );
        Assert.Empty(rig.Provider.Seen);
    }

    [Fact]
    public async Task AnAdapterPinnedByOriginOnlyGetsAClientThatStaysInsideIt()
    {
        using var metrics = new RevocationMetrics();
        HttpClient? client = null;
        ExternalProviderDefinition? definition = null;
        string? secret = null;
        HttpStatusCode path = 0;
        Exception? other = null;
        var adapter = new AdapterProbe(async context =>
        {
            client = context.Client;
            definition = context.Definition;
            secret = await context.ClientSecretAsync(CancellationToken.None);
            using HttpResponseMessage response = await client.PostAsync(
                Origin + "/grants/runtime-client",
                new StringContent("{}")
            );
            path = response.StatusCode;
            other = await Record.ExceptionAsync(() =>
                client.GetAsync("https://evil.example.test/grants")
            );
            return new(ProviderTokenRevocationOutcome.Revoked);
        });
        using var rig = Rig.Create(
            driver: Driver() with
            {
                RevocationEndpoints = [],
                RevocationOrigins = [new(Origin)],
            },
            configure: services =>
                services.AddKeyedSingleton<IProviderTokenRevocationAdapter>(
                    "oidc",
                    adapter
                )
        );

        ProviderTokenRevocationResult result = await rig.RevokeAsync();

        Assert.Equal(ProviderTokenRevocationOutcome.Revoked, result.Outcome);
        Assert.Equal(HttpStatusCode.OK, path);
        Assert.IsType<InvalidOperationException>(other);
        Assert.NotNull(client);
        Assert.Equal("runtime-client", definition?.ClientId);
        Assert.Equal(Secret, secret);
        Assert.Equal(
            Origin + "/grants/runtime-client",
            Assert.Single(rig.Provider.Revocations).Uri.AbsoluteUri
        );
        Assert.Equal(1, metrics.Count("adapter", "revoked"));
    }

    [Fact]
    public async Task AnAdapterOfADriverWithNoRevocationOriginGetsNoClient()
    {
        bool threw = false;
        var adapter = new AdapterProbe(context =>
        {
            threw =
                Record.Exception(() => context.Client)
                is InvalidOperationException;
            return Task.FromResult(
                new ProviderTokenRevocationResult(
                    ProviderTokenRevocationOutcome.Unsupported
                )
            );
        });
        using var rig = Rig.Create(
            driver: Driver() with
            {
                RevocationEndpoints = [],
                RevocationOrigins = [],
            },
            configure: services =>
                services.AddKeyedSingleton<IProviderTokenRevocationAdapter>(
                    "oidc",
                    adapter
                )
        );

        Assert.Equal(
            ProviderTokenRevocationOutcome.Unsupported,
            (await rig.RevokeAsync()).Outcome
        );
        Assert.True(threw);
    }

    [Fact]
    public async Task AScopedSecretSourceResolvesFromTheCallersScope()
    {
        using var rig = Rig.Create(scopedSecrets: true);

        Assert.Equal(
            ProviderTokenRevocationOutcome.Revoked,
            (await rig.RevokeAsync()).Outcome
        );
        Assert.Equal(
            "scoped-secret",
            Assert.Single(rig.Provider.Revocations).Form["client_secret"]
        );
    }

    [Fact]
    public async Task NoTokenSecretOrClientIdReachesALogOrAMetric()
    {
        using var metrics = new RevocationMetrics();
        using var rig = Rig.Create();
        rig.Provider.Answer = seen =>
            seen.Method == HttpMethod.Get
                ? Metadata(seen, Revoke)
                : RevocationProvider.Json(
                    HttpStatusCode.BadRequest,
                    "{\"error\":\"invalid_client\",\"error_description\":\"secret was "
                        + Secret
                        + "\"}"
                );

        ProviderTokenRevocationResult result = await rig.RevokeAsync();

        Assert.Equal(ProviderTokenRevocationOutcome.Rejected, result.Outcome);
        foreach (string message in rig.Logs.Messages)
        {
            Assert.DoesNotContain(Token, message, StringComparison.Ordinal);
            Assert.DoesNotContain(Secret, message, StringComparison.Ordinal);
            Assert.DoesNotContain(
                "runtime-client",
                message,
                StringComparison.Ordinal
            );
            Assert.DoesNotContain(
                "subject-1",
                message,
                StringComparison.Ordinal
            );
        }
        Assert.Equal(1, metrics.Total());
        Assert.Single(rig.Signals.Signals);
    }

    [Fact]
    public void TheDriverDefaultsKeepOldBehavior()
    {
        var driver = new ExternalProviderDriver(
            "d",
            ExternalLoginProtocol.OAuth2
        );

        Assert.Empty(driver.RevocationEndpoints);
        Assert.Empty(driver.RevocationOrigins);
        Assert.Equal(
            ExternalClientAuthentication.ClientSecretPost,
            driver.RevocationAuthentication
        );
        Assert.False(driver.AllowUnrevocableRetention);
        Assert.Equal(0, (int)ExternalClientAuthentication.ClientSecretPost);
    }

    [Fact]
    public void NoneIsRefusedForTheTokenEndpointAndAcceptedForRevocation()
    {
        Assert.Throws<ArgumentException>(() =>
            Register(
                Driver() with
                {
                    ClientAuthentication = ExternalClientAuthentication.None,
                }
            )
        );
        Register(
            Driver() with
            {
                RevocationAuthentication = ExternalClientAuthentication.None,
            }
        );
    }

    [Fact]
    public void AnUndefinedRevocationAuthenticationIsRefused() =>
        Assert.Throws<ArgumentException>(() =>
            Register(
                Driver() with
                {
                    RevocationAuthentication = (ExternalClientAuthentication)99,
                }
            )
        );

    [Fact]
    public void RevocationListsFollowTheDriverListRules()
    {
        ImmutableArray<Uri> thirtyThree =
        [
            .. Enumerable
                .Range(0, 33)
                .Select(i => new Uri($"https://r{i}.example.test")),
        ];
        Assert.Throws<ArgumentException>(() =>
            Register(
                Driver() with
                {
                    RevocationOrigins = thirtyThree,
                    RevocationEndpoints = [],
                }
            )
        );
        Assert.Throws<ArgumentException>(() =>
            Register(
                Driver() with
                {
                    RevocationOrigins = [new("http://issuer.example.test")],
                    RevocationEndpoints = [],
                }
            )
        );
        Assert.Throws<ArgumentException>(() =>
            Register(
                Driver() with
                {
                    RevocationOrigins = [new(Origin + "/path")],
                    RevocationEndpoints = [],
                }
            )
        );
        Assert.Throws<ArgumentException>(() =>
            Register(
                Driver() with
                {
                    RevocationEndpoints = [new("https://other.example.test/r")],
                }
            )
        );
        Assert.Throws<ArgumentException>(() =>
            Register(
                Driver() with
                {
                    RevocationOrigins = [],
                    RevocationEndpoints = [new(Revoke)],
                }
            )
        );
        Assert.Throws<ArgumentException>(() =>
            Register(
                Driver() with
                {
                    RevocationEndpoints =
                    [
                        .. Enumerable
                            .Range(0, 33)
                            .Select(i => new Uri($"{Origin}/r{i}")),
                    ],
                }
            )
        );
        Register(Driver());
    }

    [Fact]
    public void ADefinitionsRevocationEndpointFollowsTheTokenEndpointRules()
    {
        ExternalProviderDriver oauth = OAuthDriver();

        ExternalLoginRules.Validate(OAuthDefinition(), oauth);
        ExternalLoginRules.Validate(
            OAuthDefinition() with
            {
                RevocationEndpoint = null,
            },
            oauth
        );
        Assert.Throws<InvalidOperationException>(() =>
            ExternalLoginRules.Validate(
                OAuthDefinition() with
                {
                    RevocationEndpoint = new(Origin + "/other"),
                },
                oauth
            )
        );
        Assert.Throws<InvalidOperationException>(() =>
            ExternalLoginRules.Validate(
                Definition() with
                {
                    RevocationEndpoint = new(Revoke),
                },
                Driver()
            )
        );
    }

    [Fact]
    public async Task TheTransportBuildsARevocationClientPinnedToTheDriversLists()
    {
        ExternalProviderDriver driver = Driver();
        using var host = new ExternalLoginHost(
            new(new Uri("https://login.example.test")),
            [driver],
            new EphemeralDataProtectionProvider()
        );
        using var transport = new ExternalProviderTransport(
            host,
            _ => new RevocationProvider()
        );

        HttpClient client = transport.Client(
            driver,
            ExternalDestination.Revocation
        );

        using var content = new StringContent("");
        using HttpResponseMessage pinned = await client.PostAsync(
            Revoke,
            content
        );
        Assert.Equal(HttpStatusCode.OK, pinned.StatusCode);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            client.PostAsync(Origin + "/other", content)
        );
    }

    [Fact]
    public void ADriverWithNoRevocationOriginHasNoRevocationClient()
    {
        ExternalProviderDriver driver = Driver() with
        {
            RevocationEndpoints = [],
            RevocationOrigins = [],
        };
        using var host = new ExternalLoginHost(
            new(new Uri("https://login.example.test")),
            [driver],
            new EphemeralDataProtectionProvider()
        );
        using var transport = new ExternalProviderTransport(
            host,
            _ => new RevocationProvider()
        );

        Assert.Null(
            transport.FindClient(driver, ExternalDestination.Revocation)
        );
        Assert.Throws<InvalidOperationException>(() =>
            transport.Client(driver, ExternalDestination.Revocation)
        );
    }

    [Fact]
    public void RetentionWithNoWayToRevokeFailsAtStartUnlessTheDriverOptsOut()
    {
        ExternalProviderDriver keeping = Driver() with
        {
            TokenRetention = ProviderTokenRetention.Revocation,
            RevocationEndpoints = [],
            RevocationOrigins = [],
        };

        AssertStartFails(keeping);
        AssertStarts(keeping with { AllowUnrevocableRetention = true });
        AssertStarts(
            Driver() with
            {
                TokenRetention = ProviderTokenRetention.ApiAccess,
            }
        );
        AssertStarts(keeping, services =>
            services.AddKeyedSingleton<IProviderTokenRevocationAdapter>(
                "oidc",
                new AdapterProbe(_ =>
                    Task.FromResult(
                        new ProviderTokenRevocationResult(
                            ProviderTokenRevocationOutcome.Revoked
                        )
                    )
                )
            )
        );
    }

    [Fact]
    public void AnOriginOnlyDriverNeedsAKeyedAdapter()
    {
        ExternalProviderDriver origins = Driver() with
        {
            RevocationEndpoints = [],
        };

        AssertStartFails(origins);
        AssertStarts(origins, services =>
            services.AddKeyedSingleton<IProviderTokenRevocationAdapter>(
                "oidc",
                new AdapterProbe(_ =>
                    Task.FromResult(
                        new ProviderTokenRevocationResult(
                            ProviderTokenRevocationOutcome.Revoked
                        )
                    )
                )
            )
        );
    }

    [Fact]
    public void AHostWithNoRetentionAndNoRevocationListsSeesNoNewStartCheck()
    {
        var services = new ServiceCollection();
        services.AddTasselliExternalProviders(
            new(new Uri("https://login.example.test")),
            Driver() with
            {
                RevocationEndpoints = [],
                RevocationOrigins = [],
            }
        );

        Assert.DoesNotContain(services, descriptor =>
            descriptor.ServiceType
            == typeof(IValidateOptions<ProviderTokenRevocationCheck>)
        );
    }

    [Fact]
    public async Task OptingOutOfRevocationLogsAWarningAtStart()
    {
        using var logs = new RuntimeLogProvider();
        var services = new ServiceCollection();
        services.AddLogging(builder => builder.AddProvider(logs));
        services.AddTasselliExternalProviders(
            new(new Uri("https://login.example.test")),
            Driver() with
            {
                TokenRetention = ProviderTokenRetention.Revocation,
                AllowUnrevocableRetention = true,
                RevocationEndpoints = [],
                RevocationOrigins = [],
            }
        );
        await using ServiceProvider provider = services.BuildServiceProvider();

        foreach (
            IHostedService hosted in provider.GetServices<IHostedService>()
        )
        {
            await hosted.StartAsync(CancellationToken.None);
        }

        Assert.Contains(logs.Messages, message =>
            message.Contains("oidc", StringComparison.Ordinal)
            && message.Contains("no way to revoke", StringComparison.Ordinal)
        );
    }

    private static void AssertStartFails(
        ExternalProviderDriver driver,
        Action<IServiceCollection>? configure = null
    )
    {
        using ServiceProvider provider = Start(driver, configure);

        Assert.Throws<OptionsValidationException>(() =>
            provider
                .GetRequiredService<IOptions<ProviderTokenRevocationCheck>>()
                .Value
        );
    }

    private static void AssertStarts(
        ExternalProviderDriver driver,
        Action<IServiceCollection>? configure = null
    )
    {
        using ServiceProvider provider = Start(driver, configure);

        Assert.NotNull(
            provider
                .GetRequiredService<IOptions<ProviderTokenRevocationCheck>>()
                .Value
        );
    }

    private static ServiceProvider Start(
        ExternalProviderDriver driver,
        Action<IServiceCollection>? configure
    )
    {
        var services = new ServiceCollection();
        services.AddScoped<IProviderTokenSink, NoSink>();
        configure?.Invoke(services);
        services.AddTasselliExternalProviders(
            new(new Uri("https://login.example.test")),
            driver
        );
        return services.BuildServiceProvider();
    }

    private static void Register(ExternalProviderDriver driver) =>
        new ServiceCollection().AddTasselliExternalProviders(
            new(new Uri("https://login.example.test")),
            driver
        );

    private static ExternalProviderDriver Driver() =>
        new("oidc", ExternalLoginProtocol.OpenIdConnect)
        {
            AuthorizationOrigins = [new(Origin)],
            MetadataOrigins = [new(Origin)],
            KeyOrigins = [new(Origin)],
            TokenOrigins = [new(Origin)],
            RevocationOrigins = [new(Origin)],
            RevocationEndpoints = [new(Revoke)],
        };

    private static ExternalProviderDriver OAuthDriver() =>
        new("oauth", ExternalLoginProtocol.OAuth2)
        {
            AuthorizationOrigins = [new(Origin)],
            TokenOrigins = [new(Origin)],
            UserInfoOrigins = [new(Origin)],
            AuthorizationEndpoints = [new(Origin + "/authorize")],
            TokenEndpoints = [new(Origin + "/token")],
            UserInfoEndpoints = [new(Origin + "/me")],
            RevocationOrigins = [new(Origin)],
            RevocationEndpoints = [new(Revoke)],
        };

    private static ExternalProviderDefinition Definition() =>
        new(
            new("tenant", "provider"),
            "oidc",
            "ns",
            "1",
            "runtime-client",
            new Uri(Origin)
        )
        {
            MetadataAddress = new Uri(
                Origin + "/.well-known/openid-configuration"
            ),
            Scopes = ["openid", "email"],
        };

    private static ExternalProviderDefinition OAuthDefinition() =>
        new(
            new("tenant", "provider"),
            "oauth",
            "ns",
            "1",
            "runtime-client",
            new Uri(Origin)
        )
        {
            AuthorizationEndpoint = new Uri(Origin + "/authorize"),
            TokenEndpoint = new Uri(Origin + "/token"),
            UserInfoEndpoint = new Uri(Origin + "/me"),
            RevocationEndpoint = new Uri(Revoke),
            Scopes = ["read"],
        };

    private static HttpResponseMessage Discovery(string? revocation) =>
        RevocationProvider.Json(
            HttpStatusCode.OK,
            System.Text.Json.JsonSerializer.Serialize(
                new Dictionary<string, object?>
                {
                    ["issuer"] = Origin,
                    ["authorization_endpoint"] = Origin + "/authorize",
                    ["token_endpoint"] = Origin + "/token",
                    ["jwks_uri"] = Origin + "/keys",
                    ["revocation_endpoint"] = revocation,
                }
            )
        );

    // The provider's discovery document and key set; anything else is a POST.
    private static HttpResponseMessage Metadata(
        SeenRequest seen,
        string? revocation
    ) =>
        seen.Uri.AbsolutePath == "/keys"
            ? RevocationProvider.Json(HttpStatusCode.OK, "{\"keys\":[]}")
            : Discovery(revocation);

    // Only the member the login test reads from a discovery document.
    private sealed record OpenIdConnectConfigurationProbe(string Issuer);

    private sealed class Rig : IDisposable
    {
        private readonly ServiceProvider _services;
        private readonly IServiceScope _scope;
        private readonly ExternalProviderDriver _driver;
        private readonly FuncSource _source;

        public RevocationProvider Provider { get; }
        public RecordingExternalSecrets Secrets { get; }
        public RecordingSignalWriter Signals { get; }
        public RuntimeLogProvider Logs { get; }
        public Exception? SourceFailure
        {
            get => _source.Failure;
            set => _source.Failure = value;
        }

        private IProviderTokenRevocation Revocation { get; }

        private Rig(
            ServiceProvider services,
            ExternalProviderDriver driver,
            FuncSource source,
            RevocationProvider provider,
            RecordingExternalSecrets secrets,
            RecordingSignalWriter signals,
            RuntimeLogProvider logs
        )
        {
            _services = services;
            _driver = driver;
            _source = source;
            Provider = provider;
            Secrets = secrets;
            Signals = signals;
            Logs = logs;
            _scope = services.CreateScope();
            Revocation =
                _scope.ServiceProvider.GetRequiredService<IProviderTokenRevocation>();
        }

        public static Rig Create(
            ExternalProviderDriver? driver = null,
            bool oauth = false,
            string? discoveredRevocation = Revoke,
            bool scopedSecrets = false,
            Action<IServiceCollection>? configure = null
        )
        {
            driver ??= oauth ? OAuthDriver() : Driver();
            ExternalProviderDefinition definition = oauth
                ? OAuthDefinition()
                : Definition();
            var provider = new RevocationProvider(seen =>
                seen.Method == HttpMethod.Get
                    ? Metadata(seen, discoveredRevocation)
                    : RevocationProvider.Json(HttpStatusCode.OK, "")
            );
            var source = new FuncSource { Current = definition };
            var secrets = new RecordingExternalSecrets();
            var signals = new RecordingSignalWriter();
            var logs = new RuntimeLogProvider();
            var services = new ServiceCollection();
            services.AddLogging(builder => builder.AddProvider(logs));
            services.AddSingleton<TimeProvider>(new ManualTime());
            services.AddSingleton<Tasselli.Application.Security.Detection.ISecuritySignalWriter>(
                signals
            );
            services.AddSingleton<IExternalProviderSource>(source);
            if (scopedSecrets)
            {
                services.AddScoped<
                    IExternalProviderSecretSource,
                    ScopedExternalSecrets
                >();
            }
            else
            {
                services.AddSingleton<IExternalProviderSecretSource>(secrets);
            }
            configure?.Invoke(services);
            services.AddTasselliExternalProviders(
                new(new Uri("https://login.example.test")),
                driver
            );
            services.AddSingleton(sp => new ExternalProviderTransport(
                sp.GetRequiredService<ExternalLoginHost>(),
                _ => provider
            ));
            return new(
                services.BuildServiceProvider(
                    new ServiceProviderOptions { ValidateScopes = true }
                ),
                driver,
                source,
                provider,
                secrets,
                signals,
                logs
            );
        }

        public void Set(ExternalProviderDefinition? definition) =>
            _source.Current = definition;

        public ExternalProviderBinding Binding() =>
            ExternalLoginRules.Bind(_source.Current!, _driver);

        public ProviderTokenRevocationRequest Request()
        {
            var account = ExternalAccountNamespace.Of(
                _driver.Protocol,
                Binding()
            );
            return new(
                new(account.LinkProviderId, Origin, "subject-1")
                {
                    ExternalAccount = account,
                },
                "runtime-client",
                Token,
                ProviderTokenType.RefreshToken
            );
        }

        public Task<ProviderTokenRevocationResult> RevokeAsync() =>
            RevokeAsync(Request());

        public Task<ProviderTokenRevocationResult> RevokeAsync(
            ProviderTokenRevocationRequest request
        ) => Revocation.RevokeAsync(request, CancellationToken.None);

        // The configuration the login path builds from the same document.
        public async Task<OpenIdConnectConfigurationProbe> LoginConfigurationAsync()
        {
            ExternalLoginHost host =
                _services.GetRequiredService<ExternalLoginHost>();
            OpenIdConnectConfiguration configuration = await host.Configuration(
                    _source.Current!,
                    _driver,
                    _services.GetRequiredService<ExternalProviderTransport>(),
                    Binding()
                )
                .GetConfigurationAsync(CancellationToken.None);
            return new(configuration.Issuer);
        }

        public void Dispose()
        {
            _scope.Dispose();
            _services.Dispose();
            Logs.Dispose();
        }
    }

    private sealed class FuncSource : IExternalProviderSource
    {
        public ExternalProviderDefinition? Current { get; set; }
        public Exception? Failure { get; set; }

        public Task<ExternalProviderDefinition?> GetAsync(
            ExternalProviderKey key,
            CancellationToken cancellationToken
        ) =>
            Failure is null
                ? Task.FromResult(
                    Current is { } current && current.Key == key
                        ? current
                        : null
                )
                : Task.FromException<ExternalProviderDefinition?>(Failure);
    }

    private sealed class RecordingExternalSecrets
        : IExternalProviderSecretSource
    {
        public List<ExternalProviderBinding> Bindings { get; } = [];
        public Exception? Failure { get; set; }

        public Task<string> GetAsync(
            ExternalProviderBinding provider,
            CancellationToken cancellationToken
        )
        {
            Bindings.Add(provider);
            return Failure is null
                ? Task.FromResult(Secret)
                : Task.FromException<string>(Failure);
        }
    }

    private sealed class ScopedExternalSecrets : IExternalProviderSecretSource
    {
        public Task<string> GetAsync(
            ExternalProviderBinding provider,
            CancellationToken cancellationToken
        ) => Task.FromResult("scoped-secret");
    }

    private sealed class AdapterProbe(
        Func<
            ProviderTokenRevocationContext,
            Task<ProviderTokenRevocationResult>
        > run
    ) : IProviderTokenRevocationAdapter
    {
        public Task<ProviderTokenRevocationResult> RevokeAsync(
            ProviderTokenRevocationContext context,
            CancellationToken cancellationToken
        ) => run(context);
    }

    private sealed class NoSink : IProviderTokenSink
    {
        public Task AcceptAsync(
            ProviderTokens tokens,
            CancellationToken cancellationToken
        ) => Task.CompletedTask;
    }
}
