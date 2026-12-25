using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// A definition with UseOwnCallback answers on an address of its own, and every
// definition refuses an answer that arrived on another one (RFC 0031).
public sealed class ExternalOwnCallbackTests
{
    private const string Shared = "/auth/external/callback";
    private const string Foreign = "https://other-issuer.example.test";
    private static readonly Uri First = new("https://login.example.test");
    private static readonly Uri Second = new("https://second.example.test");

    /// <summary>OIDC by query and by form_post, and OAuth, which cannot reauthenticate.</summary>
    public static TheoryData<string, OidcLoginPurpose> SignIns =>
        new()
        {
            { "query", OidcLoginPurpose.Login },
            { "query", OidcLoginPurpose.Link },
            { "query", OidcLoginPurpose.Reauthenticate },
            { "form", OidcLoginPurpose.Login },
            { "form", OidcLoginPurpose.Link },
            { "form", OidcLoginPurpose.Reauthenticate },
            { "oauth", OidcLoginPurpose.Login },
            { "oauth", OidcLoginPurpose.Link },
        };

    public static TheoryData<string, OidcLoginPurpose, string> RefusedSignIns
    {
        get
        {
            var rows = new TheoryData<string, OidcLoginPurpose, string>();
            foreach (object[] signIn in SignIns)
            {
                foreach (string arrival in Arrivals)
                {
                    rows.Add(
                        (string)signIn[0],
                        (OidcLoginPurpose)signIn[1],
                        arrival
                    );
                }
            }
            return rows;
        }
    }

    public static TheoryData<string, string> RefusedTests
    {
        get
        {
            var rows = new TheoryData<string, string>();
            foreach (string flow in new[] { "query", "form", "oauth" })
            {
                foreach (string arrival in Arrivals)
                {
                    rows.Add(flow, arrival);
                }
            }
            return rows;
        }
    }

    private static string[] Arrivals =>
        ["own-on-shared", "shared-on-own", "own-on-another", "own-on-nobody"];

    // The fixture refuses a token request whose redirect_uri is not the one of
    // the authorization request, so a login proves both.
    [Theory]
    [MemberData(nameof(SignIns))]
    public async Task ASignInCompletesOnTheOwnAddressBelowThePathBase(
        string flow,
        OidcLoginPurpose purpose
    )
    {
        await using ExternalRuntimeFixture fixture = await StartAsync(
            flow,
            pipeline: UseBff,
            publicPathBase: "/api"
        );
        ExternalProviderDefinition definition = Own(fixture, flow, true);

        ExternalStart start = await BeginAsync(fixture, purpose, definition);
        string own = ExternalLoginBridge.CallbackPathFor(definition.Key);
        Assert.Equal(
            "https://login.example.test/api" + own,
            RedirectUri(start.Url)
        );
        using HttpResponseMessage response = await AnswerAsync(
            fixture,
            start,
            own
        );

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/done", response.Headers.Location!.OriginalString);
        Assert.Equal(
            purpose,
            Assert.Single(fixture.Completion.Logins).Intent.Context.Purpose
        );
        Assert.Equal(1, fixture.TokenRequests);
        Assert.Equal(0, fixture.PendingIntents);
    }

    // Without UseAuthentication, WebApplication runs it first, when the path
    // base of the BFF is not set yet.
    [Theory]
    [InlineData("query", true)]
    [InlineData("form", true)]
    [InlineData("oauth", true)]
    [InlineData("oauth", false)]
    public async Task TheAddressKeepsThePathBaseWhenTheHostPlacesNoAuthentication(
        string flow,
        bool usesOwn
    )
    {
        await using ExternalRuntimeFixture fixture = await StartAsync(
            flow,
            pipeline: app =>
                app.UseTasselliOidcBff(new(First, "/api"), (_, _) =>
                    ValueTask.FromResult(true)
                ),
            publicPathBase: "/api"
        );
        ExternalProviderDefinition definition = Own(fixture, flow, usesOwn);
        string path = usesOwn
            ? ExternalLoginBridge.CallbackPathFor(definition.Key)
            : Shared;

        ExternalStart start = await BeginAsync(
            fixture,
            OidcLoginPurpose.Login,
            definition
        );
        Assert.Equal(
            "https://login.example.test/api" + path,
            RedirectUri(start.Url)
        );
        using HttpResponseMessage response = await AnswerAsync(
            fixture,
            start,
            path
        );

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Single(fixture.Completion.Logins);
    }

    [Theory]
    [InlineData("query")]
    [InlineData("form")]
    [InlineData("oauth")]
    public async Task ASignInCompletesOnTheOwnAddressOfTheSecondOrigin(
        string flow
    )
    {
        await using ExternalRuntimeFixture fixture = await StartAsync(
            flow,
            multipleOrigins: true
        );
        ExternalProviderDefinition definition = Own(fixture, flow, true);
        string own = ExternalLoginBridge.CallbackPathFor(definition.Key);
        fixture.PublicOrigin = Second;

        ExternalStart start = await BeginAsync(
            fixture,
            OidcLoginPurpose.Login,
            definition
        );
        Assert.Equal(
            "https://second.example.test" + own,
            RedirectUri(start.Url)
        );
        using HttpResponseMessage response = await AnswerAsync(
            fixture,
            start,
            own
        );

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Single(fixture.Completion.Logins);
    }

    [Theory]
    [InlineData("query")]
    [InlineData("form")]
    [InlineData("oauth")]
    public async Task ATestOfADisabledProviderCompletesOnItsOwnAddress(
        string flow
    )
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(
                ProviderOf(flow),
                formPost: flow == "form",
                pipeline: UseBff,
                publicPathBase: "/api"
            );
        browser.Configure(value =>
            value with
            {
                UseOwnCallback = true,
                Enabled = false,
            }
        );

        ExternalLoginTestStart start = await browser.BeginAsync();
        Assert.Equal(
            "https://login.example.test/api"
                + ExternalLoginBridge.CallbackPathFor(browser.Key),
            RedirectUri(start.AuthorizationUrl!)
        );
        ExternalLoginTest test = await browser.ReturnAsync(start);

        Assert.Null(test.Failure);
        Assert.Equal(1, browser.Fixture.TokenRequests);
    }

    [Theory]
    [MemberData(nameof(RefusedSignIns))]
    public async Task AnAnswerOnAnotherAddressIsRefusedAndUsesNothing(
        string flow,
        OidcLoginPurpose purpose,
        string arrival
    )
    {
        var secrets = new CountingSecretSource();
        await using ExternalRuntimeFixture fixture = await StartAsync(
            flow,
            secrets
        );
        ExternalProviderDefinition definition = Own(
            fixture,
            flow,
            arrival != "shared-on-own"
        );
        fixture.Source.Set(
            fixture.Oidc("tenant-b", "same") with
            {
                UseOwnCallback = true,
            }
        );
        ExternalStart start = await BeginAsync(fixture, purpose, definition);
        ExternalCallback answer = await fixture.AuthorizeAsync(start);
        int asked = fixture.ProviderRequests.Count;

        using (
            HttpResponseMessage response = await fixture.CallbackAsync(
                answer,
                start.Cookies,
                path: PathOf(arrival, definition.Key)
            )
        )
        {
            await AssertRefusedAsync(response, purpose);
        }

        Assert.Equal(asked, fixture.ProviderRequests.Count);
        Assert.Equal(0, fixture.TokenRequests);
        Assert.Equal(0, secrets.Count);
        Assert.Empty(fixture.Completion.Logins);
        Assert.Equal(1, fixture.PendingIntents);

        // The same answer still signs in where it belongs.
        using HttpResponseMessage right = await fixture.CallbackAsync(
            answer,
            start.Cookies,
            path: fixture.CallbackPathOf(start.Url)
        );
        Assert.Equal(HttpStatusCode.Redirect, right.StatusCode);
        Assert.Single(fixture.Completion.Logins);
    }

    // The wrong iss tells the comparison of the address from the refusal that
    // the handler gives later: without it the test ends with Issuer.
    [Theory]
    [MemberData(nameof(RefusedTests))]
    public async Task ATestThatArrivesOnAnotherAddressEndsWithOther(
        string flow,
        string arrival
    )
    {
        var secrets = new CountingSecretSource();
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(
                ProviderOf(flow),
                formPost: flow == "form",
                services: (_, services) =>
                    services.AddSingleton<IExternalProviderSecretSource>(
                        secrets
                    )
            );
        browser.Configure(value =>
            value with
            {
                UseOwnCallback = arrival != "shared-on-own",
            }
        );
        ExternalLoginTestStart start = await browser.BeginAsync();
        Dictionary<string, string?> answer = await browser.AuthorizeAsync(
            start
        );
        answer["iss"] = Foreign;
        int asked = browser.Fixture.ProviderRequests.Count;

        using HttpResponseMessage response = await browser.CallbackAsync(
            answer,
            path: PathOf(arrival, browser.Key)
        );
        ExternalLoginTest test = await browser.ResultAsync(response);

        Assert.Equal(ExternalLoginTestFailure.Other, test.Failure);
        Assert.Null(test.ProviderError);
        Assert.Equal(asked, browser.Fixture.ProviderRequests.Count);
        Assert.Equal(0, browser.Fixture.TokenRequests);
        Assert.Equal(0, secrets.Count);
    }

    [Theory]
    [InlineData("query")]
    [InlineData("form")]
    [InlineData("oauth")]
    public async Task ATestOnItsOwnAddressStillComparesTheIssuer(string flow)
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(
                ProviderOf(flow),
                formPost: flow == "form"
            );
        browser.Configure(value => value with { UseOwnCallback = true });

        ExternalLoginTest test = await browser.RunAsync(("iss", Foreign));

        Assert.Equal(ExternalLoginTestFailure.Issuer, test.Failure);
        Assert.Equal(0, browser.Fixture.TokenRequests);
    }

    [Theory]
    [InlineData(true, "own", true)]
    [InlineData(false, Shared, true)]
    [InlineData(false, "/AUTH/External/callback", true)]
    [InlineData(true, Shared, false)]
    [InlineData(false, "own", false)]
    [InlineData(true, "another", false)]
    [InlineData(false, "another", false)]
    [InlineData(true, "upper", false)]
    [InlineData(true, "own/", false)]
    [InlineData(false, Shared + "/", false)]
    [InlineData(true, "", false)]
    [InlineData(false, "", false)]
    public void TheAddressIsTheOneTheDefinitionUses(
        bool usesOwn,
        string path,
        bool accepted
    )
    {
        var key = new ExternalProviderKey("tenant-a", "same");
        var definition = new ExternalProviderDefinition(
            key,
            "oidc",
            "ns",
            "1",
            "client",
            First
        )
        {
            UseOwnCallback = usesOwn,
        };
        string own = ExternalLoginBridge.CallbackPathFor(key);
        string arrived = path switch
        {
            "own" => own,
            "own/" => own + "/",
            "upper" => own.ToUpperInvariant(),
            "another" => ExternalLoginBridge.CallbackPathFor(
                new("tenant-b", "same")
            ),
            _ => path,
        };

        Assert.Equal(
            accepted,
            ExternalLoginRules.ArrivedAt(new PathString(arrived), definition)
        );
    }

    [Theory]
    [InlineData("lower", true)]
    [InlineData("upper", false)]
    [InlineData("upper-prefix", false)]
    [InlineData("63", false)]
    [InlineData("65", false)]
    [InlineData("not-hex", false)]
    [InlineData("segment", false)]
    [InlineData("slash", false)]
    [InlineData("below-shared", false)]
    [InlineData("begin", false)]
    public async Task TheMiddlewareTakesOnlyTheExactForm(
        string shape,
        bool taken
    )
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync(
                map: (_, app) =>
                    app.MapFallback(() =>
                        Results.StatusCode(StatusCodes.Status418ImATeapot)
                    )
            );
        const string own = "/auth/external/return/";
        string digits = string.Concat(Enumerable.Repeat("0123456789abcdef", 4));
        string path = shape switch
        {
            "upper" => own + digits.ToUpperInvariant(),
            "upper-prefix" => "/auth/external/Return/" + digits,
            "63" => own + digits[1..],
            "65" => own + digits + "0",
            "not-hex" => own + digits[1..] + "g",
            "segment" => own + digits + "/begin",
            "slash" => own + digits + "/",
            "below-shared" => Shared + "/" + digits,
            "begin" => own + "begin",
            _ => own + digits,
        };

        using HttpResponseMessage response = await fixture.Browser.GetAsync(
            new Uri(path + "?code=code&state=state", UriKind.Relative)
        );

        if (taken)
        {
            await AssertRefusedAsync(response, OidcLoginPurpose.Login);
        }
        else
        {
            Assert.Equal(418, (int)response.StatusCode);
        }
    }

    // On the address the answer was sent to, and on the one that the changed
    // definition uses.
    [Theory]
    [InlineData("query", true, true)]
    [InlineData("query", true, false)]
    [InlineData("query", false, true)]
    [InlineData("query", false, false)]
    [InlineData("form", true, true)]
    [InlineData("form", true, false)]
    [InlineData("form", false, true)]
    [InlineData("form", false, false)]
    [InlineData("oauth", true, true)]
    [InlineData("oauth", true, false)]
    [InlineData("oauth", false, true)]
    [InlineData("oauth", false, false)]
    public async Task TheOptionChangedDuringASignInRefusesTheAnswer(
        string flow,
        bool turnedOn,
        bool arrivesOnOwn
    )
    {
        await using ExternalRuntimeFixture fixture = await StartAsync(flow);
        ExternalProviderDefinition definition = Own(fixture, flow, !turnedOn);
        ExternalStart start = await BeginAsync(
            fixture,
            OidcLoginPurpose.Login,
            definition
        );
        Own(fixture, flow, turnedOn);

        using HttpResponseMessage response = await AnswerAsync(
            fixture,
            start,
            arrivesOnOwn
                ? ExternalLoginBridge.CallbackPathFor(definition.Key)
                : Shared
        );

        await AssertRefusedAsync(response, OidcLoginPurpose.Login);
        Assert.Equal(0, fixture.TokenRequests);
        Assert.Equal(1, fixture.PendingIntents);
    }

    [Theory]
    [InlineData("query", true, true)]
    [InlineData("query", false, false)]
    [InlineData("query", true, false)]
    [InlineData("query", false, true)]
    [InlineData("oauth", true, true)]
    [InlineData("oauth", false, false)]
    [InlineData("oauth", true, false)]
    [InlineData("oauth", false, true)]
    public async Task TwoNodesSignInOnlyWithTheSameCopy(
        string flow,
        bool firstUsesOwn,
        bool secondUsesOwn
    )
    {
        await using ExternalRuntimeFixture first = await StartAsync(flow);
        await using ExternalRuntimeFixture second = await StartAsync(
            flow,
            node: first
        );
        ExternalProviderDefinition definition = Own(first, flow, firstUsesOwn);
        Own(second, flow, secondUsesOwn);

        ExternalStart start = await BeginAsync(
            first,
            OidcLoginPurpose.Login,
            definition
        );
        using HttpResponseMessage response = await second.CallbackAsync(
            await first.AuthorizeAsync(start),
            start.Cookies,
            path: first.CallbackPathOf(start.Url)
        );

        if (firstUsesOwn == secondUsesOwn)
        {
            Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
            Assert.Single(second.Completion.Logins);
            Assert.Equal(0, first.PendingIntents);
            return;
        }
        await AssertRefusedAsync(response, OidcLoginPurpose.Login);
        Assert.Equal(0, first.TokenRequests);
        Assert.Empty(second.Completion.Logins);
        Assert.Equal(1, first.PendingIntents);
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task ATestAcrossTwoCopiesEndsWithConfiguration(
        bool firstUsesOwn,
        bool secondUsesOwn
    )
    {
        await using ConnectionTestBrowser first =
            await ConnectionTestBrowser.StartAsync();
        await using ConnectionTestBrowser second =
            await ConnectionTestBrowser.StartAsync(
                services: (_, services) => ShareNode(services, first.Fixture),
                origin: first.Fixture.Origin
            );
        second.Fixture.Clock.Now = first.Fixture.Clock.Now;
        first.Configure(value => value with { UseOwnCallback = firstUsesOwn });
        second.Configure(value =>
            value with
            {
                UseOwnCallback = secondUsesOwn,
            }
        );

        ExternalLoginTestStart start = await first.BeginAsync();
        Dictionary<string, string?> answer = await first.AuthorizeAsync(start);
        foreach ((string name, string value) in first.Cookies)
        {
            second.Cookies[name] = value;
        }
        using HttpResponseMessage response = await second.CallbackAsync(
            answer,
            path: first.Fixture.CallbackPathOf(start.AuthorizationUrl!)
        );
        ExternalLoginTest test = await second.ResultAsync(response);

        bool same = firstUsesOwn == secondUsesOwn;
        Assert.Equal(
            same ? null : ExternalLoginTestFailure.Configuration,
            test.Failure
        );
        Assert.Equal(same ? 1 : 0, first.Fixture.TokenRequests);
    }

    // Registered with third parties: these values can never change.
    [Theory]
    [InlineData(
        "acme",
        "entra",
        "2535f027bd2100c17b063c72c27286a547fcec3c81488d14f5a7358f53d0a31a"
    )]
    [InlineData(
        "",
        "github",
        "c1a0dfa9eeb8b6f1f4af2844dd66fc14dcafc4a2021bc82347c45940be858a04"
    )]
    [InlineData(
        "tenant-\u00e4+<1>",
        "citt\u00e0",
        "1230c7188c89867b912ac6f287c9327d395755376cea3a0610c2cdeef52fe27a"
    )]
    public void TheOwnAddressIsFrozen(
        string tenant,
        string provider,
        string expected
    )
    {
        Assert.Equal(
            "/auth/external/return/" + expected,
            ExternalLoginBridge.CallbackPathFor(new(tenant, provider))
        );
    }

    [Fact]
    public void KeysWhoseIdsJoinToTheSameTextHaveDifferentAddresses()
    {
        Assert.NotEqual(
            ExternalLoginBridge.CallbackPathFor(new("ab", "c")),
            ExternalLoginBridge.CallbackPathFor(new("a", "bc"))
        );
    }

    [Theory]
    [InlineData(null, "same")]
    [InlineData("tenant-a", null)]
    [InlineData("tenant-a", "")]
    [InlineData("tenant-a", " ")]
    [InlineData("tenant\0a", "same")]
    [InlineData("tenant-a", "sa\0me")]
    [InlineData("long", "same")]
    [InlineData("tenant-a", "long")]
    [InlineData("high", "same")]
    [InlineData("low", "same")]
    [InlineData("tenant-a", "high")]
    [InlineData("tenant-a", "low")]
    public void AnInvalidKeyHasNoOwnAddress(string? tenant, string? provider)
    {
        // An attribute cannot carry a lone surrogate.
        static string? Id(string? value, int maximum) =>
            value switch
            {
                "long" => new string('i', maximum + 1),
                "high" => "id-" + (char)0xD83D,
                "low" => (char)0xDE00 + "-id",
                _ => value,
            };

        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() =>
                ExternalLoginBridge.CallbackPathFor(
                    new(Id(tenant, 128)!, Id(provider, 64)!)
                )
            );

        Assert.Equal("Authentication.ExternalRejected", error.Message);
        Assert.Null(error.InnerException);
    }

    [Fact]
    public void ANullKeyHasNoOwnAddress()
    {
        Assert.Equal(
            "Authentication.ExternalRejected",
            Assert
                .Throws<InvalidOperationException>(() =>
                    ExternalLoginBridge.CallbackPathFor(null!)
                )
                .Message
        );
    }

    // An id that is not valid Unicode has no own address: refused before the
    // host or the browser keeps anything. Without the option it begins as today.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AnIdThatIsNotUnicodeBeginsOnlyOnTheSharedAddress(
        bool usesOwn
    )
    {
        var key = new ExternalProviderKey("tenant-" + (char)0xD83D, "same");
        string? refusal = null;
        ExternalLoginTestStart? test = null;
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync(
                map: (_, app) =>
                {
                    app.MapPost(
                        "/begin",
                        async (HttpContext http, ExternalLoginBridge bridge) =>
                        {
                            try
                            {
                                await bridge.BeginAsync(
                                    http,
                                    key,
                                    new("intent", OidcLoginPurpose.Login, "/")
                                );
                            }
                            catch (InvalidOperationException error)
                            {
                                refusal = error.Message;
                            }
                        }
                    );
                    app.MapPost(
                        "/test",
                        async (HttpContext http, ExternalLoginBridge bridge) =>
                            test = await bridge.BeginTestAsync(
                                http,
                                new(key, "owner", "/")
                            )
                    );
                }
            );
        fixture.Source.Set(
            fixture.Oidc("tenant-a", "same") with
            {
                Key = key,
                UseOwnCallback = usesOwn,
            }
        );

        using HttpResponseMessage begin = await PostAsync(fixture, "/begin");
        using HttpResponseMessage tested = await PostAsync(fixture, "/test");

        Assert.Equal(
            usesOwn ? "Authentication.ExternalRejected" : null,
            refusal
        );
        Assert.Equal(usesOwn ? 0 : 1, fixture.PendingIntents);
        Assert.Equal(!usesOwn, begin.Headers.Contains("Set-Cookie"));
        Assert.Equal(
            usesOwn ? ExternalLoginTestFailure.Configuration : null,
            test!.Failed?.Failure
        );
    }

    // The order of the guide: the BFF, then the authentication of the product.
    private static void UseBff(WebApplication app)
    {
        app.UseTasselliOidcBff(new(First, "/api"), (_, _) =>
            ValueTask.FromResult(true)
        );
        app.UseAuthentication();
    }

    private static string ProviderOf(string flow) =>
        flow == "oauth" ? "oauth" : "same";

    private static string PathOf(string arrival, ExternalProviderKey key) =>
        arrival switch
        {
            "own-on-shared" => Shared,
            "shared-on-own" => ExternalLoginBridge.CallbackPathFor(key),
            "own-on-another" => ExternalLoginBridge.CallbackPathFor(
                new("tenant-b", "same")
            ),
            _ => "/auth/external/return/" + new string('0', 64),
        };

    private static string RedirectUri(Uri authorization) =>
        QueryHelpers.ParseQuery(authorization.Query)["redirect_uri"].ToString();

    private static Task<ExternalRuntimeFixture> StartAsync(
        string flow,
        CountingSecretSource? secrets = null,
        Action<WebApplication>? pipeline = null,
        string publicPathBase = "",
        bool multipleOrigins = false,
        ExternalRuntimeFixture? node = null
    ) =>
        ExternalRuntimeFixture.StartAsync(
            oidcReauthentication: true,
            oidcFormPost: flow == "form",
            multipleOrigins: multipleOrigins,
            services: (_, services) =>
            {
                if (secrets is not null)
                {
                    services.AddSingleton<IExternalProviderSecretSource>(
                        secrets
                    );
                }
                if (node is not null)
                {
                    ShareNode(services, node);
                }
            },
            map: (_, app) =>
                app.MapPost(
                    "/start-link/{tenant}/{provider}",
                    (
                        HttpContext http,
                        string tenant,
                        string provider,
                        ExternalLoginBridge bridge
                    ) =>
                        bridge.BeginAsync(
                            http,
                            new(tenant, provider),
                            new("link-intent", OidcLoginPurpose.Link, "/done")
                        )
                ),
            pipeline: pipeline,
            publicPathBase: publicPathBase,
            origin: node?.Origin
        );

    // What the nodes of one product have in common.
    private static void ShareNode(
        IServiceCollection services,
        ExternalRuntimeFixture node
    )
    {
        services.AddSingleton(
            node.Services.GetRequiredService<IDataProtectionProvider>()
        );
        services.AddSingleton(
            node.Services.GetRequiredService<IExternalLoginIntentStore>()
        );
    }

    /// <summary>Saves the provider of the flow with the option on or off.</summary>
    private static ExternalProviderDefinition Own(
        ExternalRuntimeFixture fixture,
        string flow,
        bool usesOwn
    )
    {
        ExternalProviderDefinition definition = (
            flow == "oauth"
                ? fixture.OAuth("tenant-a", "oauth")
                : fixture.Oidc("tenant-a", "same")
        ) with
        {
            UseOwnCallback = usesOwn,
        };
        fixture.Source.Set(definition);
        return definition;
    }

    private static async Task<ExternalStart> BeginAsync(
        ExternalRuntimeFixture fixture,
        OidcLoginPurpose purpose,
        ExternalProviderDefinition definition
    )
    {
        using HttpResponseMessage response = await PostAsync(
            fixture,
            purpose switch
            {
                OidcLoginPurpose.Link => "/start-link/",
                OidcLoginPurpose.Reauthenticate => "/start-reauthentication/",
                _ => "/start/",
            }
                + definition.Key.TenantId
                + "/"
                + definition.Key.ProviderId
        );
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        return new(response.Headers.Location!, AttackJws.Cookies(response));
    }

    private static async Task<HttpResponseMessage> PostAsync(
        ExternalRuntimeFixture fixture,
        string path
    )
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            new Uri(fixture.PublicOrigin, path)
        )
        {
            Content = new StringContent(
                "{}",
                Encoding.UTF8,
                "application/json"
            ),
        };
        request.Headers.Add(
            "Origin",
            fixture.PublicOrigin.GetLeftPart(UriPartial.Authority)
        );
        return await fixture.Browser.SendAsync(request);
    }

    private static async Task<HttpResponseMessage> AnswerAsync(
        ExternalRuntimeFixture fixture,
        ExternalStart start,
        string path
    ) =>
        await fixture.CallbackAsync(
            await fixture.AuthorizeAsync(start),
            start.Cookies,
            path: path
        );

    // The answer of every other refusal, with nothing that names the reason.
    private static async Task AssertRefusedAsync(
        HttpResponseMessage response,
        OidcLoginPurpose purpose
    )
    {
        bool reauthentication = purpose == OidcLoginPurpose.Reauthenticate;
        Assert.Equal(
            reauthentication
                ? HttpStatusCode.Forbidden
                : HttpStatusCode.Unauthorized,
            response.StatusCode
        );
        using var body = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        Assert.Equal(
            ["code", "traceId"],
            body.RootElement.EnumerateObject().Select(member => member.Name)
        );
        Assert.Equal(
            reauthentication
                ? "Authentication.ReauthenticationRejected"
                : "Authentication.ExternalRejected",
            body.RootElement.GetProperty("code").GetString()
        );
        Assert.False(response.Headers.Contains("Set-Cookie"));
    }

    private sealed class CountingSecretSource : IExternalProviderSecretSource
    {
        private int _count;

        public int Count => _count;

        public Task<string> GetAsync(
            ExternalProviderBinding provider,
            CancellationToken cancellationToken
        )
        {
            Interlocked.Increment(ref _count);
            return Task.FromResult("runtime-secret-canary");
        }
    }
}
