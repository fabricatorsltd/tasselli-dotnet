using System.Net;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// What keeps a connection test and a sign-in apart, and a result with the person
// who made the test.
public sealed class ExternalConnectionGuardTests
{
    private const string Mark = "tasselli.external.test";

    [Theory]
    [InlineData("same", false)]
    [InlineData("same", true)]
    [InlineData("oauth", false)]
    [InlineData("oauth", true)]
    public async Task ACallbackInAnotherBrowserIsRefusedWithoutAResult(
        string provider,
        bool ownFlow
    )
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(provider);
        ExternalLoginTestStart start = await browser.BeginAsync();
        string flow = browser.FlowCookie!;
        // Everything else is there, so only this cookie can stop the callback.
        browser.Cookies.Remove(flow);
        if (ownFlow)
        {
            browser.Cookies[flow] = new string('a', 43);
        }

        using HttpResponseMessage callback = await browser.CallbackAsync(
            await browser.AuthorizeAsync(start)
        );

        await ConnectionTestBrowser.AssertRefusedAsync(callback);
        Assert.Null(await browser.ReadAsync());
        Assert.Equal(0, browser.Fixture.TokenRequests);
    }

    [Theory]
    [InlineData("same", false)]
    [InlineData("same", true)]
    [InlineData("oauth", false)]
    [InlineData("oauth", true)]
    public async Task ACallbackLoadedAgainChangesNothing(
        string provider,
        bool fails
    )
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(provider);
        browser.Fixture.TokenErrorWithCanary = fails;
        ExternalLoginTestStart start = await browser.BeginAsync();
        Dictionary<string, string?> answer = await browser.AuthorizeAsync(
            start
        );
        using HttpResponseMessage first = await browser.CallbackAsync(answer);
        ExternalLoginTest result = await browser.ResultAsync(first);

        browser.Fixture.Clock.Now += TimeSpan.FromMinutes(1);
        using HttpResponseMessage second = await browser.CallbackAsync(answer);

        await ConnectionTestBrowser.AssertRefusedAsync(second);
        Assert.Equal(1, browser.Fixture.TokenRequests);
        ExternalLoginTest again = (await browser.ReadAsync())!;
        Assert.Equal(
            fails ? ExternalLoginTestFailure.Exchange : null,
            again.Failure
        );
        Assert.Equal(result.FinishedAt, again.FinishedAt);
        Assert.Equal(result.Email, again.Email);
    }

    // The provider is disabled after the begin: only a mark could let the
    // sign-in through.
    [Theory]
    [InlineData("same", false)]
    [InlineData("same", true)]
    [InlineData("oauth", false)]
    [InlineData("oauth", true)]
    public async Task ASignInWithTheMarkOfATestIsRefused(
        string provider,
        bool ofARunningTest
    )
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(provider);
        ExternalRuntimeFixture fixture = browser.Fixture;
        ExternalLoginTestStart start = await browser.BeginAsync();
        string mark = Properties(browser, State(start.AuthorizationUrl!)).Items[
            Mark
        ]!;
        ExternalStart signIn = await fixture.BeginIsolatedAsync(
            "tenant-a",
            provider
        );
        ExternalCallback callback = await fixture.AuthorizeAsync(signIn);
        AuthenticationProperties properties = Properties(
            browser,
            callback.State
        );
        properties.Items[Mark] = ofARunningTest ? mark : "1";
        browser.Configure(value => value with { Enabled = false });

        using HttpResponseMessage response = await fixture.CallbackAsync(
            callback with
            {
                State = Host(browser).State.Protect(properties),
            },
            signIn.Cookies
                + "; "
                + browser.FlowCookie
                + "="
                + browser.Cookies[browser.FlowCookie!]
        );

        await ConnectionTestBrowser.AssertRefusedAsync(response);
        Assert.Empty(fixture.Completion.Logins);
        Assert.Equal(0, fixture.TokenRequests);
    }

    [Theory]
    [InlineData("same")]
    [InlineData("oauth")]
    public async Task ATestWithoutItsMarkSignsNobodyIn(string provider)
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(provider);
        ExternalLoginTestStart start = await browser.BeginAsync();
        Dictionary<string, string?> answer = await browser.AuthorizeAsync(
            start
        );
        AuthenticationProperties properties = Properties(
            browser,
            answer["state"]!
        );
        Assert.True(properties.Items.Remove(Mark));
        answer["state"] = Host(browser).State.Protect(properties);

        using HttpResponseMessage response = await browser.CallbackAsync(
            answer
        );

        await ConnectionTestBrowser.AssertRefusedAsync(response);
        Assert.Empty(browser.Fixture.Completion.Logins);
    }

    [Theory]
    [InlineData("same", "begin")]
    [InlineData("same", "callback")]
    [InlineData("same", "completion")]
    [InlineData("oauth", "begin")]
    [InlineData("oauth", "callback")]
    [InlineData("oauth", "completion")]
    public async Task ADisabledProviderPassesATestAndStillRefusesASignIn(
        string provider,
        string disabledAt
    )
    {
        var host = new SigningHost();
        RecordingProviderSource? source = null;
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(
                provider,
                services: (fixture, services) =>
                {
                    services.AddSingleton<IExternalLoginCompletion>(host);
                    services.AddSingleton<IExternalProviderSource>(
                        source = new RecordingProviderSource(fixture.Source)
                    );
                }
            );
        ExternalRuntimeFixture fixture = browser.Fixture;
        void Disable() =>
            browser.Configure(value => value with { Enabled = false });

        if (disabledAt == "begin")
        {
            Disable();
            using HttpResponseMessage begin = await fixture.BeginRequestAsync(
                "tenant-a",
                provider
            );
            Assert.Equal(HttpStatusCode.Forbidden, begin.StatusCode);
            Assert.Equal(0, fixture.PendingIntents);
        }
        else
        {
            ExternalStart signIn = await fixture.BeginIsolatedAsync(
                "tenant-a",
                provider
            );
            if (disabledAt == "callback")
            {
                Disable();
            }
            else
            {
                fixture.DuringToken = Disable;
            }
            using HttpResponseMessage callback = await fixture.CompleteAsync(
                signIn
            );
            await ConnectionTestBrowser.AssertRefusedAsync(callback);
            // The begin looked it up once. The callback stops at its own first
            // lookup, or at the third, between the exchange and the completion.
            Assert.Equal(disabledAt == "callback" ? 2 : 4, source!.Keys.Count);
            Assert.Equal(
                disabledAt == "callback" ? 0 : 1,
                fixture.TokenRequests
            );
        }

        Assert.DoesNotContain("complete", host.Calls);
        Assert.Null((await browser.RunAsync()).Failure);
    }

    [Theory]
    [InlineData("same", "revision", 0)]
    [InlineData("oauth", "revision", 0)]
    [InlineData("same", "settings", 0)]
    [InlineData("oauth", "settings", 0)]
    [InlineData("same", "during", 1)]
    [InlineData("oauth", "during", 1)]
    [InlineData("same", "removed-during", 1)]
    [InlineData("oauth", "removed-during", 1)]
    public async Task ADefinitionThatChangesEndsTheTest(
        string provider,
        string change,
        int tokenRequests
    )
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(provider);
        ExternalRuntimeFixture fixture = browser.Fixture;
        ExternalLoginTestStart start = await browser.BeginAsync();
        void Revise() =>
            browser.Configure(value => value with { Revision = "2" });
        switch (change)
        {
            case "revision":
                Revise();
                break;
            case "settings":
                browser.Configure(value => value with { Scopes = ["openid"] });
                break;
            case "during":
                fixture.DuringToken = Revise;
                break;
            default:
                fixture.DuringToken = () => fixture.Source.Remove(browser.Key);
                break;
        }

        ExternalLoginTest test = await browser.ReturnAsync(start);

        Assert.Equal(ExternalLoginTestFailure.Configuration, test.Failure);
        Assert.Equal("1", test.Revision);
        Assert.Null(test.Email);
        Assert.Equal(tokenRequests, fixture.TokenRequests);
    }

    [Theory]
    [InlineData("same")]
    [InlineData("oauth")]
    public async Task ADefinitionThatChangesBeforeTheExchangeKeepsTheSecret(
        string provider
    )
    {
        RevisingProviderSource? source = null;
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(
                provider,
                services: (fixture, services) =>
                    services.AddSingleton<IExternalProviderSource>(
                        source = new RevisingProviderSource(fixture.Source)
                    )
            );
        ExternalLoginTestStart start = await browser.BeginAsync();
        source!.ReviseAfterNextLookup();

        ExternalLoginTest test = await browser.ReturnAsync(start);

        Assert.Equal(ExternalLoginTestFailure.Configuration, test.Failure);
        Assert.Equal(0, browser.Fixture.TokenRequests);
    }

    [Theory]
    [InlineData("same", false)]
    [InlineData("same", true)]
    [InlineData("oauth", false)]
    [InlineData("oauth", true)]
    public async Task EnablingTheProviderDoesNotEndItsTest(
        string provider,
        bool duringTheExchange
    )
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(provider);
        browser.Configure(value => value with { Enabled = false });
        ExternalLoginTestStart start = await browser.BeginAsync();
        void Enable() => browser.Configure(value => value);
        if (duringTheExchange)
        {
            browser.Fixture.DuringToken = Enable;
        }
        else
        {
            Enable();
        }

        Assert.Null((await browser.ReturnAsync(start)).Failure);
    }

    [Fact]
    public async Task OnlyTheSameOwnerReadsTheResultOfTheSameProvider()
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync();
        ExternalProviderKey key = browser.Key;
        string owner = browser.Owner;
        Assert.Null((await browser.RunAsync()).Failure);

        browser.Owner = "another-session";
        Assert.Null(await browser.ReadAsync());
        browser.Owner = owner;
        foreach (
            ExternalProviderKey other in new ExternalProviderKey[]
            {
                new("tenant-b", "same"),
                new("tenant-a", "oauth"),
                new("", "same"),
            }
        )
        {
            browser.Key = other;
            Assert.Null(await browser.ReadAsync());
        }
        // The same characters, divided in another way.
        browser.Owner = owner + "tenant-a";
        browser.Key = new("", "same");
        Assert.Null(await browser.ReadAsync());

        browser.Owner = owner;
        browser.Key = key;
        Assert.NotNull(await browser.ReadAsync());
    }

    [Fact]
    public async Task AResultCanBeReadForFiveMinutes()
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync();
        OidcClock clock = browser.Fixture.Clock;
        DateTimeOffset finished = (await browser.RunAsync()).FinishedAt;

        clock.Now = finished.AddMinutes(5);
        Assert.NotNull(await browser.ReadAsync());
        clock.Now = finished.AddMinutes(5).AddSeconds(1);
        Assert.Null(await browser.ReadAsync());
        // The clock of another node may be a little behind.
        clock.Now = finished.AddSeconds(-30);
        Assert.NotNull(await browser.ReadAsync());
        clock.Now = finished.AddSeconds(-31);
        Assert.Null(await browser.ReadAsync());
    }

    [Fact]
    public async Task ATestThatTakesFiveMinutesIsRefused()
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync();
        ExternalLoginTestStart start = await browser.BeginAsync();
        Dictionary<string, string?> answer = await browser.AuthorizeAsync(
            start
        );
        browser.Fixture.Clock.Now += TimeSpan.FromMinutes(5);

        using HttpResponseMessage callback = await browser.CallbackAsync(
            answer
        );

        await ConnectionTestBrowser.AssertRefusedAsync(callback);
        Assert.Equal(0, browser.Fixture.TokenRequests);
    }

    [Fact]
    public async Task ABrokenOrForeignCookieIsNoResult()
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync();
        await browser.RunAsync();
        string sealedResult = browser.Cookies[
            ConnectionTestBrowser.ResultCookie
        ];
        int middle = sealedResult.Length / 2;
        string altered =
            sealedResult[..middle]
            + (sealedResult[middle] == 'A' ? 'B' : 'A')
            + sealedResult[(middle + 1)..];
        // The same content under the purpose of the state.
        string foreign = Host(browser)
            .State.Protect(Host(browser).TestResult.Unprotect(sealedResult)!);

        foreach (string value in new[] { "", "x", altered, foreign })
        {
            browser.Cookies[ConnectionTestBrowser.ResultCookie] = value;
            Assert.Null(await browser.ReadAsync());
        }
        browser.Cookies.Clear();
        Assert.Null(await browser.ReadAsync());
    }

    [Theory]
    [InlineData("method")]
    [InlineData("content")]
    [InlineData("other-origin")]
    [InlineData("no-origin")]
    [InlineData("path", "//evil.example.test")]
    [InlineData("path", "/result?tab=1")]
    [InlineData("path", "result")]
    [InlineData("owner", "")]
    [InlineData("owner", " ")]
    [InlineData("owner", "two\nlines")]
    [InlineData("owner", "long")]
    [InlineData("key")]
    public async Task ARequestThatBreaksARuleStartsNoTest(
        string rule,
        string value = ""
    )
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync();
        switch (rule)
        {
            case "path":
                browser.ReturnPath = value;
                break;
            case "owner":
                browser.Owner = value == "long" ? new('a', 129) : value;
                break;
            case "key":
                browser.Key = new("tenant-a", "");
                break;
        }

        using HttpResponseMessage response = await browser.PostAsync(request =>
        {
            if (rule == "method")
            {
                request.Method = HttpMethod.Put;
            }
            if (rule == "content")
            {
                request.Content = new StringContent("{}");
            }
            if (rule is "other-origin" or "no-origin")
            {
                request.Headers.Remove("Origin");
            }
            if (rule == "other-origin")
            {
                request.Headers.Add("Origin", "https://evil.example.test");
            }
        });

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Empty(browser.Cookies);
        Assert.Empty(browser.Fixture.ProviderRequests);
    }

    [Fact]
    public async Task TheLongestOwnerCanTest()
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync();
        browser.Owner = new('\u8a9e', 128);

        Assert.Null((await browser.RunAsync()).Failure);
    }

    [Fact]
    public async Task ArgumentsAreRequired()
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync();
        await using AsyncServiceScope scope =
            browser.Fixture.Services.CreateAsyncScope();
        ExternalLoginBridge bridge =
            scope.ServiceProvider.GetRequiredService<ExternalLoginBridge>();
        var http = new DefaultHttpContext();

        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            bridge.BeginTestAsync(null!, new(browser.Key, "a", "/"))
        );
        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            bridge.BeginTestAsync(http, null!)
        );
        Assert.Throws<ArgumentNullException>(() =>
            bridge.ReadTest(null!, browser.Key, "a")
        );
        Assert.Throws<ArgumentNullException>(() =>
            bridge.ReadTest(http, null!, "a")
        );
        Assert.Throws<ArgumentNullException>(() =>
            bridge.ReadTest(http, browser.Key, null!)
        );
    }

    // A broken store of the host is not a fact about the provider.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AFailingSourceIsNoResultAtTheBeginAndOtherAtTheCallback(
        bool timesOut
    )
    {
        Exception fault = timesOut
            ? new TaskCanceledException("store-canary")
            : new IOException("store-canary");
        HookedProviderSource? source = null;
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(
                services: (fixture, services) =>
                    services.AddSingleton<IExternalProviderSource>(
                        source = new HookedProviderSource(fixture.Source)
                    )
            );
        ExternalLoginTestStart start = await browser.BeginAsync();
        source!.OnLookup = () => throw fault;

        ExternalLoginTest test = await browser.ReturnAsync(start);
        Exception begin = await Assert.ThrowsAnyAsync<Exception>(() =>
            browser.PostAsync()
        );

        Assert.Same(fault, begin);

        Assert.Equal(ExternalLoginTestFailure.Other, test.Failure);
        Assert.Null(test.ProviderError);
        Assert.Equal("1", test.Revision);
    }

    [Theory]
    [InlineData("same", true)]
    [InlineData("same", false)]
    [InlineData("oauth", false)]
    public async Task ARequestThatIsAbortedLeavesNoResult(
        string provider,
        bool atTheBegin
    )
    {
        using var aborted = new CancellationTokenSource();
        IHeaderDictionary? headers = null;
        HookedProviderSource? source = null;
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(
                provider,
                services: (fixture, services) =>
                    services.AddSingleton<IExternalProviderSource>(
                        source = new HookedProviderSource(fixture.Source)
                    ),
                pipeline: app =>
                    app.Use(
                        async (http, next) =>
                        {
                            http.RequestAborted = aborted.Token;
                            headers = http.Response.Headers;
                            await next(http);
                        }
                    )
            );
        if (atTheBegin)
        {
            source!.OnLookup = aborted.Cancel;
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                browser.PostAsync()
            );
        }
        else
        {
            ExternalLoginTestStart start = await browser.BeginAsync();
            Dictionary<string, string?> answer = await browser.AuthorizeAsync(
                start
            );
            browser.Fixture.DuringToken = aborted.Cancel;
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                browser.CallbackAsync(answer)
            );
            Assert.Equal(1, browser.Fixture.TokenRequests);
        }

        // At most the deletion of an earlier one.
        Assert.DoesNotContain(headers!.SetCookie, value =>
            value!.StartsWith(
                ConnectionTestBrowser.ResultCookie + "=",
                StringComparison.Ordinal
            )
            && !value.StartsWith(
                ConnectionTestBrowser.ResultCookie + "=;",
                StringComparison.Ordinal
            )
        );
    }

    [Theory]
    [InlineData("same", false)]
    [InlineData("same", true)]
    [InlineData("oauth", false)]
    [InlineData("oauth", true)]
    public async Task AResultThatCannotBeSealedIsARefusal(
        string provider,
        bool fails
    )
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(
                provider,
                services: (_, services) =>
                    services.AddSingleton<IDataProtectionProvider>(
                        new UnsealedResults()
                    )
            );
        browser.Fixture.TokenErrorWithCanary = fails;
        ExternalLoginTestStart start = await browser.BeginAsync();

        using HttpResponseMessage callback = await browser.CallbackAsync(
            await browser.AuthorizeAsync(start)
        );

        await ConnectionTestBrowser.AssertRefusedAsync(callback);
        Assert.Equal(1, browser.Fixture.TokenRequests);
    }

    [Fact]
    public async Task TheRecordsPrintNoValue()
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync();

        ExternalLoginTestStart start = await browser.BeginAsync();
        ExternalLoginTest test = await browser.ReturnAsync(start);

        Assert.Equal("[external login test start]", start.ToString());
        Assert.Equal("[external login test]", test.ToString());
        Assert.Equal(
            "[external login test request]",
            new ExternalLoginTestRequest(browser.Key, "a", "/").ToString()
        );
    }

    private static ExternalLoginHost Host(ConnectionTestBrowser browser) =>
        browser.Fixture.Services.GetRequiredService<ExternalLoginHost>();

    private static AuthenticationProperties Properties(
        ConnectionTestBrowser browser,
        string state
    ) => Host(browser).State.Unprotect(state)!;

    private static string State(Uri authorization) =>
        QueryHelpers.ParseQuery(authorization.Query)["state"].ToString();
}

/// <summary>A source that runs a step of the test at each lookup.</summary>
internal sealed class HookedProviderSource(RuntimeProviderSource inner)
    : IExternalProviderSource
{
    public Action? OnLookup { get; set; }

    public Task<ExternalProviderDefinition?> GetAsync(
        ExternalProviderKey key,
        CancellationToken cancellationToken
    )
    {
        OnLookup?.Invoke();
        return inner.GetAsync(key, cancellationToken);
    }
}

/// <summary>Protects everything but the results of a connection test.</summary>
internal sealed class UnsealedResults : IDataProtector
{
    private readonly EphemeralDataProtectionProvider _others = new();

    public IDataProtector CreateProtector(string purpose) =>
        purpose is "Tasselli.ExternalLogin.Test" or "v1"
            ? this
            : _others.CreateProtector(purpose);

    public byte[] Protect(byte[] plaintext) =>
        throw new CryptographicException();

    public byte[] Unprotect(byte[] protectedData) =>
        throw new CryptographicException();
}
