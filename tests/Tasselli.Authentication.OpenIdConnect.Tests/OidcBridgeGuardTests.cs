using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

public sealed class OidcBridgeGuardTests
{
    private const string Rejected = "Authentication.ExternalRejected";
    private static readonly Uri Second = new("https://second.example.test");

    [Fact]
    public async Task BeginRefusesAnInvalidProviderBeforeSettingTheBindingCookie()
    {
        OidcLoginBridge bridge = new(
            new OidcMemoryStore(),
            new OidcCompletion(),
            TimeProvider.System
        );
        DefaultHttpContext http = JsonPost();

        ArgumentException error = await Assert.ThrowsAsync<ArgumentException>(
            () =>
                bridge.BeginAsync(http, InvalidProvider(), LoginContext())
        );

        Assert.Equal("Invalid OIDC provider configuration.", error.Message);
        Assert.False(http.Response.Headers.ContainsKey("Set-Cookie"));
    }

    [Fact]
    public async Task NativeBeginRefusesAnInvalidProviderBeforeIssuingAChallenge()
    {
        RecordingIntentStore store = new();
        OidcLoginBridge bridge = new(
            store,
            new OidcCompletion(),
            TimeProvider.System
        );

        ArgumentException error = await Assert.ThrowsAsync<ArgumentException>(
            () =>
                bridge.BeginNativeAsync(
                    JsonPost(),
                    InvalidProvider(),
                    "mobile",
                    LoginContext(),
                    new string('b', 43)
                )
        );

        Assert.Equal("Invalid OIDC provider configuration.", error.Message);
        Assert.Equal(0, store.Created);
    }

    [Theory]
    [InlineData("https://evil.example.test")]
    [InlineData("http://login.example.test")]
    public async Task CallbackOnAnUnlistedOriginFailsBeforeTheStateIsRead(
        string origin
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync();

        using HttpResponseMessage response = await f.Browser.GetAsync(
            new Uri(
                new Uri(origin),
                QueryHelpers.AddQueryString(
                    f.Provider.CallbackPath,
                    new Dictionary<string, string?>
                    {
                        ["code"] = "attacker-code",
                        ["state"] = "attacker-state",
                    }
                )
            )
        );

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(Rejected, await CodeAsync(response));
        Assert.Equal(Rejected, f.Failure);
        Assert.Equal(0, f.TokenRequests);
    }

    [Fact]
    public async Task OversizedCallbackBodyIsRefusedBeforeTheTokenExchange()
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            OidcProviderProfile.Apple
        );
        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);

        using HttpResponseMessage response = await PaddedCallbackAsync(
            f,
            start,
            callback
        );

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(Rejected, await CodeAsync(response));
        Assert.Equal(Rejected, f.Failure);
        Assert.Equal(0, f.TokenRequests);
        Assert.Equal(0, f.Store.Consumed);
        Assert.Empty(f.Completion.Logins);
    }

    // Chunked, so the request names no length. Google answers with a GET: its
    // address reads no more of a POST than Apple's does.
    [Theory]
    [InlineData(OidcProviderProfile.Apple)]
    [InlineData(OidcProviderProfile.Google)]
    public async Task ACallbackBodyWithoutALengthIsReadOnlyUpToTheLimit(
        OidcProviderProfile profile
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync(profile);
        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);
        using var body = new ChunkedForm(
            "code="
                + callback.Code
                + "&state="
                + Uri.EscapeDataString(callback.State)
                + "&padding=",
            3_000_000
        );
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            f.Provider.CallbackPath
        )
        {
            Content = new StreamContent(body, 4096),
        };
        request.Headers.TransferEncodingChunked = true;
        request.Content.Headers.ContentType = new(
            "application/x-www-form-urlencoded"
        );
        request.Headers.Add("Cookie", start.Cookies);

        using HttpResponseMessage response = await f.Browser.SendAsync(request);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(Rejected, await CodeAsync(response));
        Assert.True(body.Taken < 1_000_000, $"read {body.Taken}");
        Assert.Equal(0, f.TokenRequests);
        Assert.Empty(f.Completion.Logins);
    }

    // Without an authority, or with one that cannot say who acts, the rule of
    // the product for links decides alone.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ALinkGoesOnWhenNoAuthorityNamesTheActor(bool registered)
    {
        var services = new ServiceCollection();
        if (registered)
        {
            services.AddSingleton<IStrongAuthenticationAuthority>(
                new UnresolvedActor()
            );
        }
        await using ServiceProvider provider = services.BuildServiceProvider();

        await OidcImpersonation.RefuseLinkAsync(
            new DefaultHttpContext { RequestServices = provider },
            new("product-link", OidcLoginPurpose.Link, "/")
        );
    }

    [Fact]
    public async Task ACallbackBodyOfExactlyTheLimitIsRead()
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            OidcProviderProfile.Apple
        );
        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);

        using HttpResponseMessage response = await PaddedCallbackAsync(
            f,
            start,
            callback,
            32_768
        );

        Assert.Equal(
            32_768,
            response.RequestMessage!.Content!.Headers.ContentLength
        );
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Single(f.Completion.Logins);
    }

    [Fact]
    public async Task ACallbackAfterTheStartInstantCompletes()
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        OidcBrowserStart start = await f.BeginAsync();
        f.Clock.Now = f.Clock.Now.AddSeconds(1);
        OidcCallback callback = await f.AuthorizeAsync(start);

        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback
        );

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Single(f.Completion.Logins);
    }

    // The node that began the sign-in may be ahead of the one that ends it.
    [Theory]
    [InlineData(30, true)]
    [InlineData(31, false)]
    public async Task ACallbackTakesAStartFromAClockUpToThirtySecondsAhead(
        int seconds,
        bool accepted
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        DateTimeOffset now = f.Clock.Now;
        f.Clock.Now = now.AddSeconds(seconds);
        OidcBrowserStart start = await f.BeginAsync();
        f.Clock.Now = now;
        OidcCallback callback = await f.AuthorizeAsync(start);

        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback
        );

        Assert.Equal(
            accepted ? HttpStatusCode.Redirect : HttpStatusCode.Unauthorized,
            response.StatusCode
        );
        Assert.Equal(accepted ? 1 : 0, f.Completion.Logins.Count);
    }

    [Theory]
    [InlineData(30, true)]
    [InlineData(31, false)]
    public async Task ANativeExchangeTakesABeginFromAClockUpToThirtySecondsAhead(
        int seconds,
        bool accepted
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        DateTimeOffset now = f.Clock.Now;
        f.Clock.Now = now.AddSeconds(seconds);
        OidcNativeChallenge challenge = await f.BeginNativeAsync();
        f.Clock.Now = now;

        using HttpResponseMessage response = await f.ExchangeNativeAsync(
            challenge,
            f.NativeToken(challenge)
        );

        Assert.Equal(
            accepted ? HttpStatusCode.NoContent : HttpStatusCode.Unauthorized,
            response.StatusCode
        );
        Assert.Equal(accepted ? 1 : 0, f.Completion.Logins.Count);
    }

    // A timeout inside the completion, while the browser is still there.
    [Fact]
    public async Task ATimeoutOfTheCompletionIsAnsweredAsARefusal()
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        f.Completion.Failure = new TaskCanceledException();
        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);

        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback
        );

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(Rejected, await CodeAsync(response));

        OidcNativeChallenge challenge = await f.BeginNativeAsync();
        using HttpResponseMessage native = await f.ExchangeNativeAsync(
            challenge,
            f.NativeToken(challenge)
        );
        Assert.Equal(HttpStatusCode.Unauthorized, native.StatusCode);
        Assert.Equal(Rejected, await CodeAsync(native));
    }

    // The binding cookie is read by its exact name, once.
    [Theory]
    [InlineData(true, true)]
    [InlineData(false, false)]
    public async Task ACookieThatDiffersInCaseIsNotTheBindingOfTheBrowser(
        bool otherCase,
        bool accepted
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);
        string name = start.Cookies[
            ..start.Cookies.IndexOf('=', StringComparison.Ordinal)
        ];

        using HttpResponseMessage response = await f.CallbackAsync(
            start with
            {
                Cookies =
                    start.Cookies
                    + "; "
                    + (otherCase ? name.ToUpperInvariant() : name)
                    + "="
                    + new string('A', 43),
            },
            callback
        );

        Assert.Equal(
            accepted ? HttpStatusCode.Redirect : HttpStatusCode.Unauthorized,
            response.StatusCode
        );
    }

    // The store hands back an intent that ends now, or one that lives
    // shorter than the bridge's lifetime.
    [Theory]
    [InlineData(0, false)]
    [InlineData(4, true)]
    public async Task CompletionRefusesAnIntentEndingNowAndKeepsAShorterOne(
        int minutes,
        bool accepted
    )
    {
        RecordingIntentStore store = new()
        {
            Alter = intent =>
                intent with
                {
                    ExpiresAt = intent.CreatedAt.AddMinutes(minutes),
                },
        };
        await using OidcFixture f = await OidcFixture.StartAsync(
            intentStore: store
        );
        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);

        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback
        );

        Assert.Equal(1, store.Lookups);
        if (accepted)
        {
            Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
            Assert.Single(f.Completion.Logins);
        }
        else
        {
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.Equal(Rejected, await CodeAsync(response));
            Assert.Empty(f.Completion.Logins);
        }
    }

    [Fact]
    public async Task AContextIdOfTheMaximumLengthCompletes()
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        f.Context = f.Context with { ContextId = new string('c', 256) };
        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);

        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback
        );

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(
            new string('c', 256),
            Assert.Single(f.Completion.Logins).Intent.Context.ContextId
        );
    }

    [Fact]
    public async Task CompletionRechecksTheCallbackShapeWithoutTheMessageHook()
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            OidcProviderProfile.Apple,
            services: (fixture, services) =>
            {
                services.AddSingleton<IOidcLoginCompletion>(fixture.Completion);
                services.Configure<OpenIdConnectOptions>(
                    fixture.Provider.Scheme,
                    options =>
                        options.Events.OnMessageReceived = _ =>
                            Task.CompletedTask
                );
            }
        );
        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);

        using HttpResponseMessage response = await PaddedCallbackAsync(
            f,
            start,
            callback
        );

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(Rejected, await CodeAsync(response));
        Assert.Null(response.Headers.Location);
        Assert.Equal(0, f.Store.Consumed);
        Assert.Empty(f.Completion.Logins);
    }

    [Fact]
    public async Task CompletionRechecksTheFlowOriginWithoutTheCodeHook()
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            bff: true,
            additionalOrigins: [Second],
            services: (fixture, services) =>
            {
                services.AddSingleton<IOidcLoginCompletion>(fixture.Completion);
                services.Configure<OpenIdConnectOptions>(
                    fixture.Provider.Scheme,
                    options =>
                        options.Events.OnAuthorizationCodeReceived = context =>
                        {
                            context.TokenEndpointRequest!.ClientSecret =
                                "runtime-client-secret-canary";
                            return Task.CompletedTask;
                        }
                );
            }
        );
        SelectProxy(f, "fixture-second-proxy");
        OidcBrowserStart start = await f.BeginAsync(
            Second.GetLeftPart(UriPartial.Authority)
        );
        OidcCallback callback = await f.AuthorizeAsync(start);
        SelectProxy(f, "fixture-proxy");

        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback
        );

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(Rejected, await CodeAsync(response));
        Assert.Equal(1, f.TokenRequests);
        Assert.Equal(0, f.Store.Consumed);
        Assert.Empty(f.Completion.Logins);
    }

    [Theory]
    [InlineData("code")]
    [InlineData("state")]
    public async Task OversizedCallbackParameterNeverReachesTheTokenEndpoint(
        string parameter
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);
        callback =
            parameter == "code"
                ? callback with
                {
                    Code = callback.Code + new string('c', 4096),
                }
                : callback with
                {
                    State = callback.State + new string('s', 16_384),
                };

        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback
        );

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(Rejected, await CodeAsync(response));
        Assert.Equal(Rejected, f.Failure);
        Assert.Equal(0, f.TokenRequests);
        Assert.Equal(0, f.Store.Consumed);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("runtime-client-secret-canary\u0001")]
    [InlineData("oversized")]
    public async Task MalformedClientSecretNeverReachesTheTokenEndpoint(
        string secret
    )
    {
        if (secret == "oversized")
        {
            secret = new string('s', 16_385);
        }
        await using OidcFixture f = await OidcFixture.StartAsync(
            services: (fixture, services) =>
            {
                services.AddSingleton<IOidcLoginCompletion>(fixture.Completion);
                services.AddSingleton<IOidcClientSecretSource>(
                    new FixedSecretSource(secret)
                );
            }
        );
        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);

        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback
        );

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(Rejected, await CodeAsync(response));
        Assert.Equal("Invalid OIDC client credential.", f.Failure);
        Assert.Equal(0, f.TokenRequests);
        Assert.Empty(f.Completion.Logins);
    }

    [Fact]
    public async Task AClientSecretOfTheMaximumLengthReachesTheTokenEndpoint()
    {
        string secret = new('s', 16_384);
        await using OidcFixture f = await OidcFixture.StartAsync(
            services: (fixture, services) =>
            {
                services.AddSingleton<IOidcLoginCompletion>(fixture.Completion);
                services.AddSingleton<IOidcClientSecretSource>(
                    new FixedSecretSource(secret)
                );
            }
        );
        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);

        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback
        );

        // The fixture issuer takes only its own canary secret.
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(1, f.TokenRequests);
        Assert.Equal(secret, f.LastSecret);
        Assert.Empty(f.Completion.Logins);
    }

    [Theory]
    [InlineData("offsite-return")]
    [InlineData("blank-context")]
    public async Task NativeBeginRefusesAnInvalidContextBeforeStoringAnIntent(
        string shape
    )
    {
        RecordingIntentStore store = new();
        await using OidcFixture f = await OidcFixture.StartAsync(
            intentStore: store
        );
        f.Context =
            shape == "offsite-return"
                ? f.Context with
                {
                    ReturnPath = "https://evil.example.test/",
                }
                : f.Context with
                {
                    ContextId = " ",
                };

        using HttpResponseMessage response = await f.Browser.PostAsJsonAsync(
            "/native/start",
            new { }
        );

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(Rejected, await CodeAsync(response));
        Assert.Equal(0, store.Created);
    }

    [Theory]
    [InlineData("short-binding")]
    [InlineData("control-binding")]
    [InlineData("plain-http")]
    [InlineData("form-body")]
    public async Task NativeBeginRefusesAMalformedRequest(string shape)
    {
        RecordingIntentStore store = new();
        await using OidcFixture f = await OidcFixture.StartAsync(
            intentStore: store
        );
        if (shape == "short-binding")
        {
            f.NativeBinding = new string('b', 42);
        }
        if (shape == "control-binding")
        {
            f.NativeBinding = new string('b', 43) + "\u0001";
        }
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            shape == "plain-http"
                ? new Uri("http://login.example.test/native/start")
                : new Uri("/native/start", UriKind.Relative)
        )
        {
            Content =
                shape == "form-body"
                    ? new FormUrlEncodedContent([])
                    : new StringContent(
                        "{}",
                        Encoding.UTF8,
                        "application/json"
                    ),
        };

        using HttpResponseMessage response = await f.Browser.SendAsync(request);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(Rejected, await CodeAsync(response));
        Assert.Equal(0, store.Created);
    }

    [Theory]
    [InlineData("challenge")]
    [InlineData("nonce")]
    public async Task MalformedNativeExchangeNeverReachesTheIntentStore(
        string field
    )
    {
        RecordingIntentStore store = new();
        await using OidcFixture f = await OidcFixture.StartAsync(
            intentStore: store
        );
        OidcNativeChallenge challenge = await f.BeginNativeAsync();
        OidcNativeChallenge malformed =
            field == "challenge"
                ? challenge with
                {
                    Id = new string('i', 4096),
                }
                : challenge with
                {
                    Nonce = challenge.Nonce + "!",
                };

        using HttpResponseMessage response = await f.ExchangeNativeAsync(
            malformed,
            f.NativeToken(malformed)
        );

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(Rejected, await CodeAsync(response));
        Assert.Equal(0, store.Lookups);
        Assert.Empty(f.Completion.Logins);
    }

    [Theory]
    [InlineData("id")]
    [InlineData("provider")]
    [InlineData("offset")]
    [InlineData("lifetime")]
    [InlineData("context")]
    public async Task NativeCompletionRefusesAnIntentTheStoreAltered(
        string alteration
    )
    {
        RecordingIntentStore store = new()
        {
            Alter = intent =>
                alteration switch
                {
                    "id" => intent with { Id = new string('o', 43) },
                    "provider" => intent with { ProviderId = "other-provider" },
                    "offset" => intent with
                    {
                        CreatedAt = intent.CreatedAt.ToOffset(
                            TimeSpan.FromHours(1)
                        ),
                    },
                    "lifetime" => intent with
                    {
                        ExpiresAt = intent.CreatedAt.AddHours(1),
                    },
                    _ => intent with
                    {
                        Context = intent.Context with
                        {
                            ReturnPath = "https://evil.example.test/",
                        },
                    },
                },
        };
        await using OidcFixture f = await OidcFixture.StartAsync(
            intentStore: store
        );
        OidcNativeChallenge challenge = await f.BeginNativeAsync();

        using HttpResponseMessage response = await f.ExchangeNativeAsync(
            challenge,
            f.NativeToken(challenge)
        );

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(Rejected, await CodeAsync(response));
        Assert.Equal(1, store.Lookups);
        Assert.Empty(f.Completion.Logins);
    }

    [Fact]
    public async Task NativeExchangeReadsSigningKeysFromACustomConfigurationSource()
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            services: (fixture, services) =>
            {
                services.AddSingleton<IOidcLoginCompletion>(fixture.Completion);
                services.PostConfigure<OpenIdConnectOptions>(
                    fixture.Provider.Scheme,
                    options =>
                        options.ConfigurationManager =
                            new ForwardingConfiguration(
                                options.ConfigurationManager!
                            )
                );
            }
        );
        OidcNativeChallenge challenge = await f.BeginNativeAsync();

        using HttpResponseMessage response = await f.ExchangeNativeAsync(
            challenge,
            f.NativeToken(challenge)
        );

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Single(f.Completion.Logins);
    }

    [Theory]
    [InlineData("none")]
    [InlineData("null")]
    [InlineData("duplicate")]
    [InlineData("too-many")]
    public void RegistrationRefusesAnEmptyDuplicateOrOversizedProviderList(
        string shape
    )
    {
        OidcProvider[] providers = shape switch
        {
            "none" => [],
            "null" => [Provider("first"), null!],
            "duplicate" => [Provider("first"), Provider("first")],
            _ =>
            [
                .. Enumerable
                    .Range(0, 33)
                    .Select(index =>
                        Provider(
                            "p" + index.ToString(CultureInfo.InvariantCulture)
                        )
                    ),
            ],
        };

        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            new ServiceCollection().AddTasselliOidc(providers)
        );

        Assert.Equal("Configure distinct OIDC providers.", error.Message);
    }

    [Theory]
    [InlineData("no-audience")]
    [InlineData("duplicate-audience")]
    [InlineData("control-id")]
    [InlineData("nonce-mode")]
    [InlineData("duplicate-party")]
    public void RegistrationRefusesAnInvalidNativeClientProfile(string shape)
    {
        OidcNativeClient client = shape switch
        {
            "no-audience" => new("mobile", []),
            "duplicate-audience" => new(
                "mobile",
                ["native-client", "native-client"]
            ),
            "control-id" => new("mobile\u0001", ["native-client"]),
            "nonce-mode" => new("mobile", ["native-client"])
            {
                NonceMode = (OidcNonceMode)7,
            },
            _ => new("mobile", ["native-client"])
            {
                ValidAuthorizedParties = ["ios-presenter", "ios-presenter"],
            },
        };

        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            new ServiceCollection().AddTasselliOidc(
                Provider("first") with
                {
                    NativeClients = [client],
                }
            )
        );

        Assert.Equal("Invalid native OIDC client profile.", error.Message);
    }

    [Theory]
    [InlineData("http://login.example.test", "")]
    [InlineData("https://login.example.test/app", "")]
    [InlineData("https://login.example.test", "api")]
    [InlineData("https://login.example.test", "/api/")]
    [InlineData("https://login.example.test", "/api.v1")]
    [InlineData("https://login.example.test", "/api v1")]
    public void BffRefusesAnInvalidPublicOriginOrPrefix(
        string origin,
        string pathBase
    )
    {
        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            UseBff(new OidcBffOptions(new Uri(origin), pathBase))
        );

        Assert.Equal("Invalid public BFF origin or prefix.", error.Message);
    }

    [Theory]
    [InlineData("")]
    [InlineData("/api")]
    [InlineData("/api/v1")]
    [InlineData("/my-api")]
    [InlineData("/my_api")]
    public void BffAcceptsNestedPrefixesWithDashesAndUnderscores(
        string pathBase
    )
    {
        IApplicationBuilder app = UseBff(
            new OidcBffOptions(new Uri("https://login.example.test"), pathBase)
        );

        Assert.NotNull(app.Build());
    }

    [Fact]
    public void BffBoundsThePrefixAndTheOriginsInclusively()
    {
        string prefix = "/" + new string('p', 127);
        var primary = new Uri("https://login.example.test");
        ImmutableArray<Uri> origins =
        [
            .. Enumerable
                .Range(0, 31)
                .Select(i => new Uri("https://s" + i + ".example.test")),
        ];
        Uri longest = LongOrigin(55);

        Assert.True(OidcBffOptions.ValidPathBase(prefix));
        Assert.False(OidcBffOptions.ValidPathBase(prefix + "p"));
        Assert.True(OidcBffOptions.ValidOrigins(primary, origins));
        Assert.False(
            OidcBffOptions.ValidOrigins(
                primary,
                origins.Add(new Uri("https://s31.example.test"))
            )
        );
        Assert.Equal(2048, longest.AbsoluteUri.Length);
        Assert.True(OidcBffOptions.ValidOrigins(primary, [longest]));
        Assert.False(OidcBffOptions.ValidOrigins(primary, [LongOrigin(56)]));
    }

    [Fact]
    public void ProviderBoundsAreInclusive()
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
                    + new string('x', i < 26 ? 253 : 252)
                ),
        ];
        ImmutableArray<OidcNativeClient> clients =
        [
            .. Enumerable
                .Range(0, 33)
                .Select(i => new OidcNativeClient(
                    "c" + i.ToString(CultureInfo.InvariantCulture),
                    ["native-client"]
                )),
        ];
        OidcProvider valid = Provider("first");

        Assert.Equal(
            8192,
            fullSum.Sum(scope => scope.Length) + fullSum.Length - 1
        );
        foreach (
            OidcProvider accepted in new[]
            {
                valid with
                {
                    Id = new string('a', 64),
                },
                valid with
                {
                    Id = "az09-",
                },
                valid with
                {
                    ClientId = new string('c', 256),
                },
                valid with
                {
                    Scopes = sixtyFour,
                },
                valid with
                {
                    Scopes = ["openid", new string('s', 256)],
                },
                valid with
                {
                    Scopes = ["openid", "!#[]~"],
                },
                valid with
                {
                    Scopes = fullSum,
                },
                valid with
                {
                    NativeClients = clients.RemoveAt(32),
                },
            }
        )
        {
            accepted.Validate();
        }
        foreach (
            OidcProvider refused in new[]
            {
                valid with
                {
                    Id = new string('a', 65),
                },
                valid with
                {
                    Id = "a_",
                },
                valid with
                {
                    ClientId = new string('c', 257),
                },
                valid with
                {
                    Scopes = sixtyFour.Add("s63"),
                },
                valid with
                {
                    Scopes = ["openid", new string('s', 257)],
                },
                valid with
                {
                    Scopes = ["openid", "\\"],
                },
                valid with
                {
                    Scopes = fullSum.SetItem(32, fullSum[32] + "x"),
                },
                valid with
                {
                    NativeClients = clients,
                },
            }
        )
        {
            Assert.Equal(
                "Invalid OIDC provider configuration.",
                Assert.Throws<ArgumentException>(refused.Validate).Message
            );
        }
    }

    [Fact]
    public void NativeClientBoundsAreInclusive()
    {
        ImmutableArray<string> audiences =
        [
            .. Enumerable
                .Range(0, 33)
                .Select(i => "a" + i.ToString(CultureInfo.InvariantCulture)),
        ];

        foreach (
            OidcNativeClient accepted in new OidcNativeClient[]
            {
                new(new string('m', 256), ["native-client"]),
                new("mobile", [new string('n', 256)]),
                new("mobile", audiences.RemoveAt(32)),
            }
        )
        {
            accepted.Validate();
        }
        foreach (
            OidcNativeClient refused in new OidcNativeClient[]
            {
                new(new string('m', 257), ["native-client"]),
                new("mobile", [new string('n', 257)]),
                new("mobile", audiences),
            }
        )
        {
            Assert.Equal(
                "Invalid native OIDC client profile.",
                Assert.Throws<ArgumentException>(refused.Validate).Message
            );
        }
    }

    [Fact]
    public void RegistrationAcceptsThirtyTwoProviders()
    {
        OidcProvider[] providers =
        [
            .. Enumerable
                .Range(0, 32)
                .Select(index =>
                    Provider("p" + index.ToString(CultureInfo.InvariantCulture))
                ),
        ];

        Assert.NotNull(new ServiceCollection().AddTasselliOidc(providers));
    }

    [Fact]
    public async Task ACallbackCodeOfTheMaximumLengthReachesTheTokenEndpoint()
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);

        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback with
            {
                Code = callback.Code.PadRight(4096, 'c'),
            }
        );

        // The issuer knows no such code; the message hook let it through.
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(1, f.TokenRequests);
        Assert.Empty(f.Completion.Logins);
    }

    // The handler clears a state it decrypts before the message hook, so
    // the hook bounds only one that does not decrypt.
    [Theory]
    [InlineData(16, false)]
    [InlineData(16_384, false)]
    [InlineData(16_385, true)]
    public async Task OnlyAnUndecryptedStateAboveTheLimitFailsTheMessageHook(
        int length,
        bool hook
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);

        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback with
            {
                State = new string('s', length),
            }
        );

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.NotNull(f.Failure);
        Assert.Equal(hook, f.Failure == Rejected);
        Assert.Equal(0, f.TokenRequests);
    }

    [Theory]
    [InlineData(32_768, true)]
    [InlineData(32_769, false)]
    public async Task NativeBeginReadsABodyOfExactlyTheLimit(
        int length,
        bool accepted
    )
    {
        RecordingIntentStore store = new();
        await using OidcFixture f = await OidcFixture.StartAsync(
            intentStore: store
        );
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            "/native/start"
        )
        {
            Content = new StringContent(
                "{}".PadRight(length),
                Encoding.UTF8,
                "application/json"
            ),
        };

        using HttpResponseMessage response = await f.Browser.SendAsync(request);

        Assert.Equal(
            length,
            response.RequestMessage!.Content!.Headers.ContentLength
        );
        Assert.Equal(
            accepted ? HttpStatusCode.OK : HttpStatusCode.Unauthorized,
            response.StatusCode
        );
        Assert.Equal(accepted ? 1 : 0, store.Created);
    }

    [Fact]
    public async Task ANativeExchangeAfterTheBeginInstantCompletes()
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        OidcNativeChallenge challenge = await f.BeginNativeAsync();
        string token = f.NativeToken(challenge);
        f.Clock.Now = f.Clock.Now.AddSeconds(1);

        using HttpResponseMessage response = await f.ExchangeNativeAsync(
            challenge,
            token
        );

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Single(f.Completion.Logins);
    }

    // A minute after the begin, the store hands back an intent that ends
    // now, or one that ends a minute later.
    [Theory]
    [InlineData(1, false)]
    [InlineData(2, true)]
    public async Task NativeCompletionRefusesAnIntentEndingNow(
        int minutes,
        bool accepted
    )
    {
        RecordingIntentStore store = new()
        {
            Alter = intent =>
                intent with
                {
                    ExpiresAt = intent.CreatedAt.AddMinutes(minutes),
                },
        };
        await using OidcFixture f = await OidcFixture.StartAsync(
            intentStore: store
        );
        OidcNativeChallenge challenge = await f.BeginNativeAsync();
        string token = f.NativeToken(challenge);
        f.Clock.Now = f.Clock.Now.AddMinutes(1);

        using HttpResponseMessage response = await f.ExchangeNativeAsync(
            challenge,
            token
        );

        Assert.Equal(1, store.Lookups);
        if (accepted)
        {
            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
            Assert.Single(f.Completion.Logins);
        }
        else
        {
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.Equal(Rejected, await CodeAsync(response));
            Assert.Empty(f.Completion.Logins);
        }
    }

    private static Uri LongOrigin(int lastLabel) =>
        new(
            "https://"
                + string.Concat(
                    Enumerable.Repeat(new string('a', 63) + ".", 31)
                )
                + new string('b', lastLabel)
                + "/"
        );

    private static IApplicationBuilder UseBff(OidcBffOptions options) =>
        new ApplicationBuilder(
            new ServiceCollection().BuildServiceProvider()
        ).UseTasselliOidcBff(options, (_, _) => ValueTask.FromResult(true));

    private static async Task<HttpResponseMessage> PaddedCallbackAsync(
        OidcFixture fixture,
        OidcBrowserStart start,
        OidcCallback callback,
        int? total = null
    )
    {
        int padding = 32_768;
        if (total is { } length)
        {
            using var bare = new FormUrlEncodedContent(
                new Dictionary<string, string>
                {
                    ["code"] = callback.Code,
                    ["state"] = callback.State,
                    ["padding"] = "",
                }
            );
            padding = length - (await bare.ReadAsByteArrayAsync()).Length;
        }
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            fixture.Provider.CallbackPath
        )
        {
            Content = new FormUrlEncodedContent(
                new Dictionary<string, string>
                {
                    ["code"] = callback.Code,
                    ["state"] = callback.State,
                    ["padding"] = new string('p', padding),
                }
            ),
        };
        request.Headers.Add("Cookie", start.Cookies);
        return await fixture.Browser.SendAsync(request);
    }

    private static void SelectProxy(OidcFixture fixture, string proxy)
    {
        fixture.Browser.DefaultRequestHeaders.Remove("X-Test-Proxy");
        fixture.Browser.DefaultRequestHeaders.Add("X-Test-Proxy", proxy);
    }

    private static DefaultHttpContext JsonPost()
    {
        var http = new DefaultHttpContext();
        http.Request.Method = HttpMethods.Post;
        http.Request.Scheme = Uri.UriSchemeHttps;
        http.Request.Host = new HostString("login.example.test");
        http.Request.ContentType = "application/json";
        http.Request.Headers.Origin = "https://login.example.test";
        return http;
    }

    private static OidcLoginContext LoginContext() =>
        new("trusted-product-intent", OidcLoginPurpose.Login, "/done");

    private static OidcProvider Provider(string id) =>
        new(
            id,
            OidcProviderProfile.Google,
            "test-client",
            new Uri("https://login.example.test")
        )
        {
            NativeClients = [new("mobile", ["native-client"])],
        };

    // Valid except for the missing openid scope.
    private static OidcProvider InvalidProvider() =>
        Provider("test-provider") with
        {
            Scopes = ["email"],
        };

    private static async Task<string?> CodeAsync(HttpResponseMessage response)
    {
        using var body = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        return body.RootElement.GetProperty("code").GetString();
    }

    private sealed class UnresolvedActor : IStrongAuthenticationAuthority
    {
        public Task<AuthenticationActor> GetActorAsync(
            CancellationToken cancellationToken
        ) =>
            throw new StrongAuthenticationException(
                "Authentication.AccessDenied"
            );

        public Task<AuthenticationPolicy> AuthorizeAsync(
            AuthenticationActor actor,
            AuthenticationSubject? subject,
            AuthenticationOperation operation,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    // The start of a form, then padding, counting what the host took.
    private sealed class ChunkedForm(string start, int padding) : Stream
    {
        private readonly byte[] _start = Encoding.UTF8.GetBytes(start);
        private int _taken;

        public int Taken => Volatile.Read(ref _taken);

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int read = 0;
            while (read < count && _taken < _start.Length + padding)
            {
                buffer[offset + read++] =
                    _taken < _start.Length ? _start[_taken] : (byte)'p';
                Interlocked.Increment(ref _taken);
            }
            return read;
        }

        public override void Flush() { }

        public override long Seek(long offset, SeekOrigin origin) =>
            throw new NotSupportedException();

        public override void SetLength(long value) =>
            throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) =>
            throw new NotSupportedException();
    }

    private sealed class RecordingIntentStore : IOidcLoginIntentStore
    {
        private readonly OidcMemoryStore _inner = new();
        public int Created { get; private set; }
        public int Lookups { get; private set; }
        public Func<OidcLoginIntent, OidcLoginIntent>? Alter { get; init; }

        public Task CreateAsync(
            OidcLoginIntent intent,
            CancellationToken cancellationToken
        )
        {
            Created++;
            return _inner.CreateAsync(intent, cancellationToken);
        }

        public async Task<OidcLoginIntent?> TryConsumeAsync(
            string intentId,
            string providerId,
            string browserBindingHash,
            DateTimeOffset now,
            CancellationToken cancellationToken
        )
        {
            Lookups++;
            OidcLoginIntent? intent = await _inner.TryConsumeAsync(
                intentId,
                providerId,
                browserBindingHash,
                now,
                cancellationToken
            );
            return intent is null || Alter is null ? intent : Alter(intent);
        }
    }

    private sealed class FixedSecretSource(string secret)
        : IOidcClientSecretSource
    {
        public Task<string> GetAsync(
            string providerId,
            CancellationToken cancellationToken
        ) => Task.FromResult(secret);
    }

    // Not a BaseConfigurationManager: the native validator reads the keys itself.
    private sealed class ForwardingConfiguration(
        IConfigurationManager<OpenIdConnectConfiguration> inner
    ) : IConfigurationManager<OpenIdConnectConfiguration>
    {
        public Task<OpenIdConnectConfiguration> GetConfigurationAsync(
            CancellationToken cancel
        ) => inner.GetConfigurationAsync(cancel);

        public void RequestRefresh() => inner.RequestRefresh();
    }
}
