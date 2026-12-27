using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

public sealed class ExternalLoginBridgeGuardTests
{
    private const string Rejected = "Authentication.ExternalRejected";
    private const string Site = "https://login.example.test";

    [Theory]
    [InlineData("https://evil.example.test", "application/json")]
    [InlineData(Site, "text/plain")]
    public async Task BeginRefusesACrossOriginOrNonJsonStart(
        string origin,
        string mediaType
    )
    {
        var probe = new BeginProbe();
        await using ExternalRuntimeFixture fixture = await StartAsync(probe);

        using HttpResponseMessage response = await ProbeAsync(
            fixture,
            origin,
            mediaType
        );

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(Rejected, await response.Content.ReadAsStringAsync());
        Assert.Equal(0, fixture.PendingIntents);
    }

    [Theory]
    [InlineData("probe-intent", "https://evil.example.test/")]
    [InlineData("probe-intent", "//evil.example.test/")]
    [InlineData(" ", "/done")]
    public async Task BeginRefusesAnInvalidLoginContext(
        string contextId,
        string returnPath
    )
    {
        var probe = new BeginProbe
        {
            Context = new(contextId, OidcLoginPurpose.Login, returnPath),
        };
        await using ExternalRuntimeFixture fixture = await StartAsync(probe);

        using HttpResponseMessage response = await ProbeAsync(fixture);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(Rejected, await response.Content.ReadAsStringAsync());
        Assert.Equal(0, fixture.PendingIntents);
    }

    [Theory]
    [InlineData(
        "tenant-a",
        "ppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppp"
    )]
    [InlineData("tenant\u0001a", "same")]
    public async Task BeginRefusesAMalformedProviderKeyBeforeAskingTheSource(
        string tenant,
        string provider
    )
    {
        var key = new ExternalProviderKey(tenant, provider);
        var probe = new BeginProbe { Key = key };
        await using ExternalRuntimeFixture fixture = await StartAsync(probe);

        using HttpResponseMessage response = await ProbeAsync(fixture);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(Rejected, await response.Content.ReadAsStringAsync());
        Assert.DoesNotContain(key, probe.Source!.Keys);
        Assert.Equal(0, fixture.PendingIntents);
    }

    [Fact]
    public async Task ProviderWithoutScopesUsesTheDriverDefaults()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        fixture.Source.Set(
            fixture.Oidc("tenant-a", "same") with
            {
                Scopes = default,
            }
        );

        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");
        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        Assert.Equal(
            "openid email",
            QueryHelpers.ParseQuery(start.Url.Query)["scope"].ToString()
        );
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Single(fixture.Completion.Logins);
    }

    [Fact]
    public async Task CallbackRefusesAStoredIntentWhoseReturnPathLeavesTheSite()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync(
                services: (_, services) =>
                    services.AddSingleton<IExternalLoginIntentStore>(
                        new RedirectingIntentStore()
                    )
            );
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(Rejected, await CodeAsync(response));
        Assert.Null(response.Headers.Location);
        Assert.Empty(fixture.Completion.Logins);
    }

    [Fact]
    public async Task CallbackRefusesAnOversizedProviderSubject()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        fixture.OidcSubject = new string('s', 257);
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(Rejected, await CodeAsync(response));
        Assert.Empty(fixture.Completion.Logins);
        Assert.Equal(1, fixture.PendingIntents);
    }

    [Theory]
    [InlineData("later")]
    [InlineData(-1)]
    public async Task CallbackRefusesAnAuthTimeThatIsNotUnixSeconds(
        object authTime
    )
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        fixture.ProfileClaims.Add("auth_time", authTime);
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(Rejected, await CodeAsync(response));
        Assert.Empty(fixture.Completion.Logins);
        Assert.Equal(1, fixture.PendingIntents);
    }

    [Fact]
    public async Task CallbackRefusesANameClaimThatIsNotAString()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        fixture.RawIdToken = (nonce, client) =>
        {
            Dictionary<string, object?> claims = fixture.Claims(nonce, client);
            claims["name"] = 42;
            return fixture.Sign(claims);
        };
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(Rejected, await CodeAsync(response));
        Assert.Empty(fixture.Completion.Logins);
        Assert.Equal(1, fixture.PendingIntents);
    }

    // A frozen clock at a whole second: the state keeps its times to the
    // second, so the callback runs at the very instant the flow started.
    [Theory]
    [InlineData(30, true)]
    [InlineData(31, false)]
    public async Task CallbackTakesAnAuthTimeUpToThirtySecondsAhead(
        int offset,
        bool accepted
    )
    {
        await using ExternalRuntimeFixture fixture = await ClockedAsync();
        fixture.ProfileClaims.Add(
            "auth_time",
            fixture.Clock.Now.ToUnixTimeSeconds() + offset
        );
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        await AssertOutcomeAsync(fixture, response, accepted);
    }

    [Fact]
    public async Task CallbackTakesAnAuthTimeOfZero()
    {
        await using ExternalRuntimeFixture fixture = await ClockedAsync();
        fixture.ProfileClaims.Add("auth_time", 0L);
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        await AssertOutcomeAsync(fixture, response, true);
    }

    [Theory]
    [InlineData("expires-now", false)]
    [InlineData("expires-later", true)]
    [InlineData("lifetime-shorter", true)]
    [InlineData("lifetime-longer", false)]
    [InlineData("binding-4096", true)]
    [InlineData("binding-4097", false)]
    public async Task CallbackBoundsTheTimesAndBindingTheStateCarries(
        string shape,
        bool accepted
    )
    {
        await using ExternalRuntimeFixture fixture = await ClockedAsync();
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");
        ExternalCallback callback = await fixture.AuthorizeAsync(start);
        ExternalLoginHost host =
            fixture.Services.GetRequiredService<ExternalLoginHost>();
        AuthenticationProperties properties = host.State.Unprotect(
            callback.State
        )!;
        DateTimeOffset now = fixture.Clock.Now;
        properties.IssuedUtc = now.AddMinutes(-1);
        var lifetime = TimeSpan.FromMinutes(5);
        switch (shape)
        {
            case "expires-now":
                properties.ExpiresUtc = now;
                break;
            case "expires-later":
                properties.ExpiresUtc = now.AddSeconds(1);
                break;
            case "lifetime-shorter":
                properties.ExpiresUtc =
                    properties.IssuedUtc + lifetime - TimeSpan.FromSeconds(1);
                break;
            case "lifetime-longer":
                properties.ExpiresUtc =
                    properties.IssuedUtc + lifetime + TimeSpan.FromSeconds(1);
                break;
            default:
                properties.ExpiresUtc = now.AddMinutes(1);
                string binding = properties.Items[
                    "tasselli.external.provider"
                ]!;
                properties.Items["tasselli.external.provider"] =
                    binding.PadRight(shape == "binding-4096" ? 4096 : 4097);
                break;
        }

        using HttpResponseMessage response = await fixture.CallbackAsync(
            callback with
            {
                State = host.State.Protect(properties),
            },
            start.Cookies
        );

        await AssertOutcomeAsync(fixture, response, accepted);
    }

    [Fact]
    public async Task ACookieThatDiffersInCaseIsNotTheBindingOfTheBrowser()
    {
        await using ExternalRuntimeFixture fixture = await ClockedAsync();
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");
        string name = start.Cookies[
            ..start.Cookies.IndexOf('=', StringComparison.Ordinal)
        ];

        using HttpResponseMessage response = await fixture.CompleteAsync(
            start with
            {
                Cookies =
                    start.Cookies
                    + "; "
                    + name.ToUpperInvariant()
                    + "="
                    + new string('A', 43),
            }
        );

        await AssertOutcomeAsync(fixture, response, true);
    }

    // The node that began the sign-in may be ahead of the one that ends it.
    [Theory]
    [InlineData(29_000, true)]
    [InlineData(28_900, true)]
    [InlineData(200, true)]
    [InlineData(31_000, false)]
    public async Task CallbackTakesASignInFromAClockUpToThirtySecondsAhead(
        int milliseconds,
        bool accepted
    )
    {
        await using ExternalRuntimeFixture fixture = await ClockedAsync();
        DateTimeOffset now = fixture.Clock.Now;
        fixture.Clock.Now = now.AddMilliseconds(milliseconds);
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");
        fixture.Clock.Now = now;

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        await AssertOutcomeAsync(fixture, response, accepted);
    }

    [Fact]
    public async Task CallbackWhoseProviderSourceTimesOutIsRefused()
    {
        SlowProviderSource? source = null;
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync(
                services: (f, services) =>
                {
                    source = new(f.Source);
                    services.AddSingleton<IExternalProviderSource>(source);
                }
            );
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");
        ExternalCallback callback = await fixture.AuthorizeAsync(start);
        source!.TimesOut = true;

        using HttpResponseMessage response = await fixture.CallbackAsync(
            callback,
            start.Cookies
        );

        await AssertOutcomeAsync(fixture, response, false);
    }

    [Theory]
    [InlineData("same", "client", "Credentials")]
    [InlineData("oauth", "client", "Credentials")]
    [InlineData("same", "token", "Exchange")]
    [InlineData("oauth", "token", "Exchange")]
    [InlineData("same", "signature", "IdToken")]
    [InlineData("same", "nonce", "IdToken")]
    [InlineData("oauth", "profile", "Profile")]
    [InlineData("same", "changed", "Configuration")]
    [InlineData("same", "completion", "Other")]
    [InlineData("oauth", "completion", "Other")]
    [InlineData("same", "declined", "Refused")]
    [InlineData("oauth", "declined", "Refused")]
    [InlineData("same", "", null)]
    [InlineData("oauth", "", null)]
    [InlineData("same", "foreign", null)]
    public async Task ARefusedSignInLogsItsProviderAndOneFixedReason(
        string provider,
        string cause,
        string? reason
    )
    {
        const string canary = "provider-text-canary";
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        ExternalStart start = await fixture.BeginAsync("tenant-a", provider);
        ExternalCallback callback = await fixture.AuthorizeAsync(start);
        fixture.TokenFailure = cause;
        fixture.Completion.Reject = cause == "completion";
        if (cause is "client" or "token")
        {
            fixture.Answer = path =>
                path == "/token"
                    ? Results.Json(
                        new
                        {
                            error = cause == "client"
                                ? "invalid_client"
                                : canary,
                            error_description = canary,
                        },
                        statusCode: StatusCodes.Status400BadRequest
                    )
                    : null;
        }
        if (cause == "profile")
        {
            fixture.OAuthSubject = new string('s', 257);
        }
        if (cause == "changed")
        {
            fixture.Source.Set(
                fixture.Oidc("tenant-a", provider) with
                {
                    Enabled = false,
                }
            );
        }
        if (cause == "foreign")
        {
            callback = callback with { State = "not-a-state" };
        }

        HttpResponseMessage response;
        if (cause == "declined")
        {
            using var request = new HttpRequestMessage(
                HttpMethod.Get,
                QueryHelpers.AddQueryString(
                    "/auth/external/callback",
                    new Dictionary<string, string?>
                    {
                        ["error"] = "access_denied",
                        ["error_description"] = canary,
                        ["state"] = callback.State,
                    }
                )
            );
            request.Headers.Add("Cookie", start.Cookies);
            response = await fixture.Browser.SendAsync(request);
        }
        else
        {
            response = await fixture.CallbackAsync(callback, start.Cookies);
        }

        using (response)
        {
            Assert.Equal(
                cause.Length == 0
                    ? HttpStatusCode.Redirect
                    : HttpStatusCode.Unauthorized,
                response.StatusCode
            );
        }
        Assert.Equal(
            reason is null
                ? []
                :
                [
                    $"A sign-in through the external provider {provider} of tenant 'tenant-a' was refused: {reason}.",
                ],
            fixture.Logs.Where(line =>
                line.StartsWith("A sign-in", StringComparison.Ordinal)
            )
        );
    }

    // Kestrel refuses a Location header with characters outside ASCII. Read on
    // the server, since HttpClient encodes what it receives.
    [Fact]
    public async Task CallbackEncodesAReturnPathOutsideAscii()
    {
        string? location = null;
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync(
                services: (_, services) =>
                    services.AddSingleton<IExternalLoginIntentStore>(
                        new AlteringIntentStore(intent =>
                            intent with
                            {
                                Context = intent.Context with
                                {
                                    ReturnPath = "/caff\u00e8",
                                },
                            }
                        )
                    ),
                pipeline: app =>
                    app.Use(
                        async (http, next) =>
                        {
                            await next(http);
                            location = http.Response.Headers.Location;
                        }
                    )
            );
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        await AssertOutcomeAsync(fixture, response, true);
        Assert.Equal("/caff%C3%A8", location);
    }

    [Theory]
    [InlineData("count", 16, true)]
    [InlineData("count", 17, false)]
    [InlineData("value", 16_384, true)]
    [InlineData("value", 16_385, false)]
    [InlineData("length", 32_768, true)]
    [InlineData("length", 32_769, false)]
    public async Task CallbackBoundsTheQueryInclusively(
        string shape,
        int size,
        bool accepted
    )
    {
        await using ExternalRuntimeFixture fixture = await ClockedAsync();
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");
        ExternalCallback callback = await fixture.AuthorizeAsync(start);
        string query =
            "?code="
            + callback.Code
            + "&state="
            + Uri.EscapeDataString(callback.State);
        switch (shape)
        {
            case "count":
                for (int index = 2; index < size; index++)
                {
                    query +=
                        "&p"
                        + index.ToString(CultureInfo.InvariantCulture)
                        + "=x";
                }
                break;
            case "value":
                query += "&p=" + new string('p', size);
                break;
            default:
                int rest = size - query.Length - "&p=&q=".Length;
                Assert.InRange(rest - 16_384, 1, 16_384);
                query +=
                    "&p="
                    + new string('p', 16_384)
                    + "&q="
                    + new string('q', rest - 16_384);
                Assert.Equal(size, query.Length);
                break;
        }

        using HttpResponseMessage response = await SendCallbackAsync(
            fixture,
            start,
            new HttpRequestMessage(
                HttpMethod.Get,
                new Uri(fixture.PublicOrigin, "/auth/external/callback" + query)
            )
        );

        await AssertOutcomeAsync(fixture, response, accepted);
    }

    [Theory]
    [InlineData("body", 32_768, true)]
    [InlineData("body", 32_769, false)]
    [InlineData("value", 16_384, true)]
    [InlineData("value", 16_385, false)]
    public async Task FormPostCallbackBoundsTheBodyInclusively(
        string shape,
        int size,
        bool accepted
    )
    {
        await using ExternalRuntimeFixture fixture = await ClockedAsync(
            formPost: true
        );
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");
        ExternalCallback callback = await fixture.AuthorizeAsync(start);
        var values = new Dictionary<string, string>
        {
            ["code"] = callback.Code,
            ["state"] = callback.State,
        };
        if (shape == "value")
        {
            values["p"] = new string('p', size);
        }
        else
        {
            values["p"] = new string('p', 16_384);
            values["q"] = "";
            int bare = await LengthAsync(values);
            values["q"] = new string('q', size - bare);
            Assert.InRange(size - bare, 1, 16_384);
            Assert.Equal(size, await LengthAsync(values));
        }

        using HttpResponseMessage response = await SendCallbackAsync(
            fixture,
            start,
            new HttpRequestMessage(
                HttpMethod.Post,
                new Uri(fixture.PublicOrigin, "/auth/external/callback")
            )
            {
                Content = new FormUrlEncodedContent(values),
            }
        );

        await AssertOutcomeAsync(fixture, response, accepted);
    }

    // A code of the limit reaches the token endpoint, which refuses it as
    // unknown; one past the limit never leaves the bridge.
    [Theory]
    [InlineData(false, 4096, 1)]
    [InlineData(false, 4097, 0)]
    [InlineData(true, 4096, 1)]
    [InlineData(true, 4097, 0)]
    public async Task CallbackBoundsTheCodeInclusively(
        bool formPost,
        int length,
        int tokenRequests
    )
    {
        await using ExternalRuntimeFixture fixture = await ClockedAsync(
            formPost: formPost
        );
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");
        ExternalCallback callback = await fixture.AuthorizeAsync(start);

        using HttpResponseMessage response = await fixture.CallbackAsync(
            callback with
            {
                Code = new string('c', length),
            },
            start.Cookies
        );

        Assert.Equal(tokenRequests, fixture.TokenRequests);
        await AssertOutcomeAsync(fixture, response, false);
    }

    [Theory]
    [InlineData("X-Test-Content-Length", "0", true)]
    [InlineData("X-Test-Content-Length", "5", false)]
    [InlineData("X-Test-Transfer-Encoding", "chunked", false)]
    public async Task QueryCallbackRefusesABody(
        string header,
        string value,
        bool accepted
    )
    {
        await using ExternalRuntimeFixture fixture = await ClockedAsync();
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");
        fixture.ProxyHeaders[header] = value;

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        await AssertOutcomeAsync(fixture, response, accepted);
    }

    // The store hands back the intent as it was created, ending at its
    // creation, or living four minutes instead of five.
    [Theory]
    [InlineData(0, false)]
    [InlineData(4, true)]
    public async Task CallbackRefusesAnIntentEndingNowAndKeepsAShorterOne(
        int minutes,
        bool accepted
    )
    {
        await using ExternalRuntimeFixture fixture = await ClockedAsync(
            alter: intent =>
                intent with
                {
                    ExpiresAt = intent.CreatedAt.AddMinutes(minutes),
                }
        );
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        await AssertOutcomeAsync(fixture, response, accepted);
    }

    // The flow started at this instant; the age bound comes from the stored
    // intent and the auth_time from the provider.
    [Theory]
    [InlineData(0, 0, false)]
    [InlineData(1, 0, true)]
    [InlineData(86_400, 0, true)]
    [InlineData(86_401, 0, false)]
    [InlineData(300, -30, true)]
    [InlineData(300, -31, false)]
    [InlineData(300, 30, true)]
    [InlineData(300, 31, false)]
    [InlineData(10, -10, true)]
    [InlineData(10, -11, false)]
    public async Task ReauthenticationBoundsTheAuthTimeInclusively(
        int maximumAgeSeconds,
        int authTimeOffset,
        bool accepted
    )
    {
        await using ExternalRuntimeFixture fixture = await ClockedAsync(
            reauthentication: true,
            alter: intent =>
                intent with
                {
                    Context = intent.Context with
                    {
                        Reauthentication = intent.Context.Reauthentication! with
                        {
                            MaximumAuthenticationAge = TimeSpan.FromSeconds(
                                maximumAgeSeconds
                            ),
                        },
                    },
                }
        );
        long now = fixture.Clock.Now.ToUnixTimeSeconds();
        fixture.RawIdToken = (nonce, client) =>
        {
            Dictionary<string, object?> claims = fixture.Claims(nonce, client);
            claims["auth_time"] = now + authTimeOffset;
            return fixture.Sign(claims);
        };
        ExternalStart start = await fixture.BeginReauthenticationStartAsync(
            "tenant-a",
            "same"
        );

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        Assert.Equal(
            accepted ? HttpStatusCode.Redirect : HttpStatusCode.Forbidden,
            response.StatusCode
        );
        Assert.Equal(accepted ? 1 : 0, fixture.Completion.Logins.Count);
    }

    private static async Task<ExternalRuntimeFixture> ClockedAsync(
        bool formPost = false,
        bool reauthentication = false,
        Func<ExternalLoginIntent, ExternalLoginIntent>? alter = null
    )
    {
        ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync(
                oidcReauthentication: reauthentication,
                oidcFormPost: formPost,
                services: (f, services) =>
                {
                    services.AddSingleton<TimeProvider>(f.Clock);
                    if (alter is not null)
                    {
                        services.AddSingleton<IExternalLoginIntentStore>(
                            new AlteringIntentStore(alter)
                        );
                    }
                },
                pipeline: app =>
                    app.Use(
                        async (http, next) =>
                        {
                            if (
                                http.Request.Headers.TryGetValue(
                                    "X-Test-Content-Length",
                                    out StringValues length
                                )
                            )
                            {
                                http.Request.ContentLength = long.Parse(
                                    length.ToString(),
                                    CultureInfo.InvariantCulture
                                );
                            }
                            if (
                                http.Request.Headers.TryGetValue(
                                    "X-Test-Transfer-Encoding",
                                    out StringValues encoding
                                )
                            )
                            {
                                http.Request.Headers.TransferEncoding =
                                    encoding;
                            }
                            await next(http);
                        }
                    )
            );
        fixture.Clock.Now = DateTimeOffset.FromUnixTimeSeconds(
            fixture.Clock.Now.ToUnixTimeSeconds()
        );
        return fixture;
    }

    private static async Task AssertOutcomeAsync(
        ExternalRuntimeFixture fixture,
        HttpResponseMessage response,
        bool accepted
    )
    {
        if (accepted)
        {
            Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
            Assert.Single(fixture.Completion.Logins);
        }
        else
        {
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.Equal(Rejected, await CodeAsync(response));
            Assert.Empty(fixture.Completion.Logins);
        }
    }

    private static async Task<HttpResponseMessage> SendCallbackAsync(
        ExternalRuntimeFixture fixture,
        ExternalStart start,
        HttpRequestMessage request
    )
    {
        using (request)
        {
            request.Headers.Add("Cookie", start.Cookies);
            return await fixture.Browser.SendAsync(request);
        }
    }

    private static async Task<int> LengthAsync(
        Dictionary<string, string> values
    )
    {
        using var content = new FormUrlEncodedContent(values);
        return (await content.ReadAsByteArrayAsync()).Length;
    }

    private static Task<ExternalRuntimeFixture> StartAsync(BeginProbe probe) =>
        ExternalRuntimeFixture.StartAsync(
            services: (fixture, services) =>
            {
                probe.Source = new(fixture.Source);
                services.AddSingleton<IExternalProviderSource>(probe.Source);
            },
            map: (_, app) =>
                app.MapPost(
                    "/probe",
                    async (HttpContext http, ExternalLoginBridge bridge) =>
                    {
                        try
                        {
                            await bridge.BeginAsync(
                                http,
                                probe.Key,
                                probe.Context
                            );
                        }
                        catch (InvalidOperationException error)
                        {
                            http.Response.StatusCode =
                                StatusCodes.Status403Forbidden;
                            await http.Response.WriteAsync(error.Message);
                        }
                    }
                )
        );

    private static async Task<HttpResponseMessage> ProbeAsync(
        ExternalRuntimeFixture fixture,
        string origin = Site,
        string mediaType = "application/json"
    )
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/probe")
        {
            Content = new StringContent("{}", Encoding.UTF8, mediaType),
        };
        request.Headers.Add("Origin", origin);
        return await fixture.Browser.SendAsync(request);
    }

    private static async Task<string?> CodeAsync(HttpResponseMessage response)
    {
        using var body = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        return body.RootElement.GetProperty("code").GetString();
    }
}

internal sealed class BeginProbe
{
    public ExternalProviderKey Key { get; init; } = new("tenant-a", "same");

    public OidcLoginContext Context { get; init; } =
        new("probe-intent", OidcLoginPurpose.Login, "/done");

    public RecordingProviderSource? Source { get; set; }
}

internal sealed class RecordingProviderSource(RuntimeProviderSource inner)
    : IExternalProviderSource
{
    private readonly ConcurrentQueue<ExternalProviderKey> _keys = new();

    public IReadOnlyCollection<ExternalProviderKey> Keys => [.. _keys];

    public Task<ExternalProviderDefinition?> GetAsync(
        ExternalProviderKey key,
        CancellationToken cancellationToken
    )
    {
        _keys.Enqueue(key);
        return inner.GetAsync(key, cancellationToken);
    }
}

/// <summary>A source whose own timeout passes, as a database command's does.</summary>
internal sealed class SlowProviderSource(RuntimeProviderSource inner)
    : IExternalProviderSource
{
    public bool TimesOut { get; set; }

    public Task<ExternalProviderDefinition?> GetAsync(
        ExternalProviderKey key,
        CancellationToken cancellationToken
    ) =>
        TimesOut
            ? throw new TaskCanceledException()
            : inner.GetAsync(key, cancellationToken);
}

/// <summary>A store that hands back the consumed intent as the test alters it.</summary>
internal sealed class AlteringIntentStore(
    Func<ExternalLoginIntent, ExternalLoginIntent> alter
) : IExternalLoginIntentStore
{
    private readonly RuntimeIntentStore _inner = new();

    public Task CreateAsync(
        ExternalLoginIntent intent,
        CancellationToken cancellationToken
    ) => _inner.CreateAsync(intent, cancellationToken);

    public async Task<ExternalLoginIntent?> TryConsumeAsync(
        string intentId,
        ExternalProviderBinding provider,
        string browserBindingHash,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        ExternalLoginIntent? intent = await _inner.TryConsumeAsync(
            intentId,
            provider,
            browserBindingHash,
            now,
            cancellationToken
        );
        return intent is null ? null : alter(intent);
    }
}

/// <summary>A store that hands back the intent with a return path the bridge never accepted.</summary>
internal sealed class RedirectingIntentStore : IExternalLoginIntentStore
{
    private readonly RuntimeIntentStore _inner = new();

    public Task CreateAsync(
        ExternalLoginIntent intent,
        CancellationToken cancellationToken
    ) => _inner.CreateAsync(intent, cancellationToken);

    public async Task<ExternalLoginIntent?> TryConsumeAsync(
        string intentId,
        ExternalProviderBinding provider,
        string browserBindingHash,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        ExternalLoginIntent? intent = await _inner.TryConsumeAsync(
            intentId,
            provider,
            browserBindingHash,
            now,
            cancellationToken
        );
        return intent is null
            ? null
            : intent with
            {
                Context = intent.Context with
                {
                    ReturnPath = "https://evil.example.test/",
                },
            };
    }
}
