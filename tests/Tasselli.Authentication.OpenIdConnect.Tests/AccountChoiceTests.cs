using System.Net;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// When a begin asks the provider for its account chooser, for fixed and runtime
// providers, and what it sends for it.
public sealed class AccountChoiceTests
{
    private const string Chooser = "select_account";
    private const string Unsupported =
        "ChooseAccount needs a provider with SupportsAccountChoice.";

    private const OidcProviderProfile Google = OidcProviderProfile.Google;
    private const OidcProviderProfile Microsoft = OidcProviderProfile.Microsoft;
    private const OidcProviderProfile Apple = OidcProviderProfile.Apple;
    private const OidcLoginPurpose Login = OidcLoginPurpose.Login;
    private const OidcLoginPurpose Link = OidcLoginPurpose.Link;

    [Theory]
    [InlineData(Google, true)]
    [InlineData(Microsoft, true)]
    [InlineData(Apple, false)]
    public void AFixedProviderSaysWhetherItHasAChooser(
        OidcProviderProfile profile,
        bool supported
    ) =>
        Assert.Equal(
            supported,
            new OidcProvider(
                "provider",
                profile,
                "client",
                new("https://login.example.test")
            ).SupportsAccountChoice
        );

    [Theory]
    [InlineData(Google, Login, null, null)]
    [InlineData(Google, Login, false, null)]
    [InlineData(Google, Login, true, Chooser)]
    [InlineData(Google, Link, null, Chooser)]
    [InlineData(Google, Link, false, null)]
    [InlineData(Google, Link, true, Chooser)]
    [InlineData(Microsoft, Login, null, null)]
    [InlineData(Microsoft, Login, false, null)]
    [InlineData(Microsoft, Login, true, Chooser)]
    [InlineData(Microsoft, Link, null, Chooser)]
    [InlineData(Microsoft, Link, false, null)]
    [InlineData(Microsoft, Link, true, Chooser)]
    [InlineData(Apple, Login, null, null)]
    [InlineData(Apple, Login, false, null)]
    [InlineData(Apple, Link, null, null)]
    [InlineData(Apple, Link, false, null)]
    public async Task AFixedProviderIsAskedForTheChooser(
        OidcProviderProfile profile,
        OidcLoginPurpose purpose,
        bool? choose,
        string? prompt
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync(profile);
        f.Context = new("trusted-product-intent", purpose, "/done");
        f.BeginOptions = new() { ChooseAccount = choose };

        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);
        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback
        );

        AssertPrompt(prompt, start.Url);
        Assert.True(response.StatusCode == HttpStatusCode.Redirect, f.Failure);
        Assert.Equal(
            purpose,
            Assert.Single(f.Completion.Logins).Intent.Context.Purpose
        );
    }

    [Theory]
    [InlineData(Login, null)]
    [InlineData(Link, Chooser)]
    public async Task ABeginWithoutOptionsAsksOnlyForALink(
        OidcLoginPurpose purpose,
        string? prompt
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        f.Context = new("trusted-product-intent", purpose, "/done");

        OidcBrowserStart start = await f.BeginAsync();

        AssertPrompt(prompt, start.Url);
    }

    [Theory]
    [InlineData(Login, null, true, "consent")]
    [InlineData(Login, true, true, "select_account consent")]
    [InlineData(Link, null, true, "select_account consent")]
    [InlineData(Link, false, true, "consent")]
    [InlineData(Link, null, false, Chooser)]
    public async Task GoogleKeepsTheConsentAndTheOfflineAccessBesideTheChooser(
        OidcLoginPurpose purpose,
        bool? choose,
        bool force,
        string prompt
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            provider: provider =>
                provider with
                {
                    TokenRetention = ProviderTokenRetention.Revocation,
                    ForceRefreshToken = force,
                },
            services: (fixture, services) =>
            {
                services.AddSingleton<IOidcLoginCompletion>(fixture.Completion);
                services.AddSingleton<IProviderTokenSink>(
                    new RecordingTokenSink()
                );
            }
        );
        f.Context = new("trusted-product-intent", purpose, "/done");
        f.BeginOptions = new() { ChooseAccount = choose };

        OidcBrowserStart start = await f.BeginAsync();

        AssertPrompt(prompt, start.Url);
        Assert.Equal("offline", Query(start.Url)["access_type"]);
    }

    [Theory]
    [InlineData(Login)]
    [InlineData(Link)]
    public async Task AFixedProviderWithoutAChooserRefusesBeforeAnythingIsStored(
        OidcLoginPurpose purpose
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync(Apple);
        f.Context = new("trusted-product-intent", purpose, "/done");
        f.BeginOptions = new() { ChooseAccount = true };

        using HttpResponseMessage response = await f.RequestStartAsync();

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains(Unsupported, f.StartFailure, StringComparison.Ordinal);
        Assert.False(response.Headers.Contains("Set-Cookie"));
        Assert.Equal(0, f.Store.Count);
    }

    [Theory]
    [InlineData(Google, false, "login")]
    [InlineData(Google, true, null)]
    [InlineData(Microsoft, false, "login")]
    [InlineData(Apple, false, "login")]
    public async Task AReauthenticationIgnoresTheChoice(
        OidcProviderProfile profile,
        bool recent,
        string? prompt
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            profile,
            reauthentication: true,
            provider: provider =>
                recent
                    ? provider with
                    {
                        ReauthenticationFreshness =
                            OidcReauthenticationFreshness.RecentSession,
                        ReauthenticationMaximumSessionAge =
                            TimeSpan.FromMinutes(10),
                    }
                    : provider
        );
        OidcReauthenticationContext binding = Binding(f.Origin);
        f.Reauthentication.Expected = binding;
        f.Context = new(
            "trusted-operation-intent",
            OidcLoginPurpose.Reauthenticate,
            "/confirmed"
        )
        {
            Reauthentication = binding,
        };
        f.BeginOptions = new() { ChooseAccount = true };

        OidcBrowserStart start = await f.BeginAsync();

        AssertPrompt(prompt, start.Url);
    }

    [Theory]
    [InlineData("same", true, Login, null, null)]
    [InlineData("same", true, Login, false, null)]
    [InlineData("same", true, Login, true, Chooser)]
    [InlineData("same", true, Link, null, Chooser)]
    [InlineData("same", true, Link, false, null)]
    [InlineData("same", true, Link, true, Chooser)]
    [InlineData("same", false, Login, null, null)]
    [InlineData("same", false, Link, null, null)]
    [InlineData("same", false, Link, false, null)]
    [InlineData("oauth", true, Login, null, null)]
    [InlineData("oauth", true, Login, false, null)]
    [InlineData("oauth", true, Login, true, Chooser)]
    [InlineData("oauth", true, Link, null, Chooser)]
    [InlineData("oauth", true, Link, false, null)]
    [InlineData("oauth", true, Link, true, Chooser)]
    [InlineData("oauth", false, Login, null, null)]
    [InlineData("oauth", false, Link, null, null)]
    [InlineData("oauth", false, Link, false, null)]
    public async Task ARuntimeProviderIsAskedForTheChooserWhenItsDefinitionSaysSo(
        string provider,
        bool supported,
        OidcLoginPurpose purpose,
        bool? choose,
        string? prompt
    )
    {
        await using ExternalRuntimeFixture fixture = await StartAsync(
            new("product-intent", purpose, "/done"),
            new() { ChooseAccount = choose }
        );
        Define(fixture, provider, supported);

        using HttpResponseMessage begin = await PostAsync(fixture, provider);
        Assert.Equal(HttpStatusCode.Redirect, begin.StatusCode);
        ExternalStart start = new(
            begin.Headers.Location!,
            AttackJws.Cookies(begin)
        );
        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        AssertPrompt(prompt, start.Url);
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(
            purpose,
            Assert.Single(fixture.Completion.Logins).Intent.Context.Purpose
        );
    }

    [Fact]
    public async Task TheChooserReplacesThePromptOfAConfiguredEndpoint()
    {
        await using ExternalRuntimeFixture fixture = await StartAsync(
            new("product-intent", Link, "/done"),
            null
        );
        ExternalProviderDefinition definition = fixture.OAuth(
            "tenant-a",
            "oauth"
        );
        fixture.Source.Set(
            definition with
            {
                AuthorizationEndpoint = new Uri(
                    definition.AuthorizationEndpoint!,
                    "authorize?prompt=none&kind=user"
                ),
                SupportsAccountChoice = true,
            }
        );

        using HttpResponseMessage begin = await PostAsync(fixture, "oauth");

        Assert.Equal(HttpStatusCode.Redirect, begin.StatusCode);
        AssertPrompt(Chooser, begin.Headers.Location!);
        Dictionary<string, StringValues> query = Query(begin.Headers.Location!);
        Assert.Equal("user", query["kind"]);
        Assert.Equal("S256", query["code_challenge_method"]);
    }

    [Theory]
    [InlineData("same", Login, null)]
    [InlineData("same", Link, Chooser)]
    [InlineData("oauth", Login, null)]
    [InlineData("oauth", Link, Chooser)]
    public async Task ARuntimeBeginWithoutOptionsAsksOnlyForALink(
        string provider,
        OidcLoginPurpose purpose,
        string? prompt
    )
    {
        await using ExternalRuntimeFixture fixture = await StartAsync(
            new("product-intent", purpose, "/done"),
            options: null
        );
        Define(fixture, provider, supported: true);

        using HttpResponseMessage response = await PostAsync(fixture, provider);

        AssertPrompt(prompt, response.Headers.Location!);
    }

    [Theory]
    [InlineData("same", Login)]
    [InlineData("same", Link)]
    [InlineData("oauth", Login)]
    [InlineData("oauth", Link)]
    public async Task ARuntimeProviderWithoutTheFlagRefusesBeforeAnythingIsStored(
        string provider,
        OidcLoginPurpose purpose
    )
    {
        await using ExternalRuntimeFixture fixture = await StartAsync(
            new("product-intent", purpose, "/done"),
            new() { ChooseAccount = true }
        );
        bool authorized = false;
        fixture.DuringCompletionAuthorization = () => authorized = true;

        using HttpResponseMessage response = await PostAsync(fixture, provider);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(Unsupported, await response.Content.ReadAsStringAsync());
        Assert.False(response.Headers.Contains("Set-Cookie"));
        Assert.Equal(0, fixture.PendingIntents);
        Assert.False(authorized);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ARuntimeReauthenticationIgnoresTheChoice(bool supported)
    {
        await using ExternalRuntimeFixture fixture = await StartAsync(
            new("product-intent", OidcLoginPurpose.Reauthenticate, "/done")
            {
                Reauthentication = Binding(new("https://issuer.example.test")),
            },
            new() { ChooseAccount = true },
            reauthentication: true
        );
        Define(fixture, "same", supported);

        using HttpResponseMessage response = await PostAsync(fixture, "same");

        AssertPrompt("login", response.Headers.Location!);
    }

    [Theory]
    [InlineData("same")]
    [InlineData("oauth")]
    public async Task AConnectionTestDoesNotAskForTheChooser(string provider)
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(provider);
        browser.Configure(value => value with { SupportsAccountChoice = true });

        ExternalLoginTestStart start = await browser.BeginAsync();

        AssertPrompt(null, start.AuthorizationUrl!);
        Assert.Null((await browser.ReturnAsync(start)).Failure);
    }

    private static Dictionary<string, StringValues> Query(Uri address) =>
        QueryHelpers.ParseQuery(address.Query);

    // One value: a parameter sent twice is an error at a provider.
    private static void AssertPrompt(string? expected, Uri authorization)
    {
        Dictionary<string, StringValues> query = Query(authorization);
        Assert.Equal(
            expected,
            query.TryGetValue("prompt", out StringValues prompt)
                ? Assert.Single(prompt.ToArray())
                : null
        );
        Assert.False(query.ContainsKey("login_hint"));
    }

    private static OidcReauthenticationContext Binding(Uri issuer) =>
        new(
            new("product", TestUserIds.Of("user")),
            Guid.NewGuid(),
            new string('a', 64),
            issuer.AbsoluteUri.TrimEnd('/'),
            "external-subject",
            new string('b', 64),
            TimeSpan.FromMinutes(5)
        );

    private static void Define(
        ExternalRuntimeFixture fixture,
        string provider,
        bool supported
    ) =>
        fixture.Source.Set(
            (
                provider == "oauth"
                    ? fixture.OAuth("tenant-a", provider)
                    : fixture.Oidc("tenant-a", provider)
            ) with
            {
                SupportsAccountChoice = supported,
            }
        );

    private static Task<ExternalRuntimeFixture> StartAsync(
        OidcLoginContext context,
        OidcBeginOptions? options,
        bool reauthentication = false
    ) =>
        ExternalRuntimeFixture.StartAsync(
            oidcReauthentication: reauthentication,
            map: (_, app) =>
                app.MapPost(
                    "/choose/{provider}",
                    async (
                        HttpContext http,
                        string provider,
                        ExternalLoginBridge bridge
                    ) =>
                    {
                        ExternalProviderKey key = new("tenant-a", provider);
                        try
                        {
                            await (
                                options is null
                                    ? bridge.BeginAsync(http, key, context)
                                    : bridge.BeginAsync(
                                        http,
                                        key,
                                        context,
                                        options
                                    )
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

    private static async Task<HttpResponseMessage> PostAsync(
        ExternalRuntimeFixture fixture,
        string provider
    )
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            "/choose/" + provider
        )
        {
            Content = new StringContent(
                "{}",
                Encoding.UTF8,
                "application/json"
            ),
        };
        request.Headers.Add("Origin", "https://login.example.test");
        return await fixture.Browser.SendAsync(request);
    }
}
