using System.Collections.Concurrent;
using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// A connection test reaches nothing of the host that a sign-in reaches, even
// when the host would sign in for whatever it is given.
[Collection("provider-token-capture")]
public sealed class ExternalConnectionIsolationTests
{
    [Theory]
    [InlineData("same", false)]
    [InlineData("same", true)]
    [InlineData("oauth", false)]
    [InlineData("oauth", true)]
    public async Task ATestCallsNoIntentCompletionOrTokenSink(
        string provider,
        bool fails
    )
    {
        var host = new SigningHost();
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(
                provider,
                tokenRetention: ProviderTokenRetention.ApiAccess,
                services: (_, services) =>
                {
                    services.AddSingleton<IExternalLoginIntentStore>(host);
                    services.AddSingleton<IExternalLoginCompletion>(host);
                    services.AddSingleton<IProviderTokenSink>(host);
                }
            );
        using var metrics = new CaptureMetrics();
        browser.Fixture.TokenErrorWithCanary = fails;

        ExternalLoginTest test = await browser.RunAsync();

        Assert.Equal(
            fails ? ExternalLoginTestFailure.Exchange : null,
            test.Failure
        );
        Assert.Empty(host.Calls);
        Assert.Equal(0, metrics.Total());

        // The same host notices every step of a sign-in.
        browser.Fixture.TokenErrorWithCanary = false;
        using HttpResponseMessage signIn = await browser.Fixture.CompleteAsync(
            await browser.Fixture.BeginIsolatedAsync("tenant-a", provider)
        );
        Assert.Equal(HttpStatusCode.Redirect, signIn.StatusCode);
        Assert.Equal(
            "authorize,create,consume,authorize,complete,accept",
            string.Join(',', host.Calls)
        );
    }

    [Fact]
    public async Task TwoTestsAtOnceInOneBrowserEndAsThemselves()
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync();
        ExternalProviderKey oidc = browser.Key,
            oauth = new("tenant-a", "oauth");
        ExternalLoginTestStart first = await browser.BeginAsync();
        browser.Key = oauth;
        ExternalLoginTestStart second = await browser.BeginAsync();

        using HttpResponseMessage secondBack = await browser.CallbackAsync(
            await browser.AuthorizeAsync(second)
        );
        ExternalLoginTest? shown = await browser.ReadAsync();
        Assert.Equal("oauth@example.test", shown!.Email);
        browser.Key = oidc;
        Assert.Null(await browser.ReadAsync());

        // The first one ends last, and its result replaces the other.
        ExternalLoginTest last = await browser.ReturnAsync(first);
        Assert.Null(last.Failure);
        Assert.Equal("oidc@example.test", last.Email);
        browser.Key = oauth;
        Assert.Null(await browser.ReadAsync());
        Assert.Single(browser.Cookies);
    }

    [Theory]
    [InlineData("same", true)]
    [InlineData("same", false)]
    [InlineData("oauth", true)]
    [InlineData("oauth", false)]
    public async Task ATestAndASignInAtOnceInOneBrowserEndAsThemselves(
        string provider,
        bool signInEndsFirst
    )
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(provider);
        ExternalRuntimeFixture fixture = browser.Fixture;
        ExternalLoginTestStart start = await browser.BeginAsync();
        ExternalStart signIn = await fixture.BeginIsolatedAsync(
            "tenant-a",
            provider
        );
        foreach (string cookie in signIn.Cookies.Split("; "))
        {
            int at = cookie.IndexOf('=', StringComparison.Ordinal);
            browser.Cookies[cookie[..at]] = cookie[(at + 1)..];
        }
        Dictionary<string, string?> test = await browser.AuthorizeAsync(start);
        ExternalCallback login = await fixture.AuthorizeAsync(signIn);
        async Task ReturnAsync(Dictionary<string, string?> answer, string to)
        {
            using HttpResponseMessage response = await browser.CallbackAsync(
                answer
            );
            Assert.Equal(to, response.Headers.Location!.OriginalString);
        }
        async Task SignInAsync()
        {
            await ReturnAsync(
                new() { ["code"] = login.Code, ["state"] = login.State },
                "/done"
            );
            Assert.Single(fixture.Completion.Logins);
        }

        if (signInEndsFirst)
        {
            await SignInAsync();
        }
        await ReturnAsync(test, "/result");
        if (!signInEndsFirst)
        {
            Assert.Empty(fixture.Completion.Logins);
            await SignInAsync();
        }

        ExternalLoginTest? result = await browser.ReadAsync();
        Assert.Null(result!.Failure);
        Assert.Single(fixture.Completion.Logins);
        Assert.Equal(0, fixture.PendingIntents);
    }
}

/// <summary>A host that allows and signs in everything, and records each call.</summary>
internal sealed class SigningHost
    : IExternalLoginIntentStore,
        IExternalLoginCompletion,
        IProviderTokenSink
{
    private readonly RuntimeIntentStore _intents = new();
    private readonly ConcurrentQueue<string> _calls = new();

    public IReadOnlyCollection<string> Calls => [.. _calls];

    public Task CreateAsync(
        ExternalLoginIntent intent,
        CancellationToken cancellationToken
    )
    {
        _calls.Enqueue("create");
        return _intents.CreateAsync(intent, cancellationToken);
    }

    public Task<ExternalLoginIntent?> TryConsumeAsync(
        string intentId,
        ExternalProviderBinding provider,
        string browserBindingHash,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        _calls.Enqueue("consume");
        return _intents.TryConsumeAsync(
            intentId,
            provider,
            browserBindingHash,
            now,
            cancellationToken
        );
    }

    public Task AuthorizeAsync(
        ExternalProviderBinding provider,
        OidcLoginContext context,
        CancellationToken cancellationToken
    )
    {
        _calls.Enqueue("authorize");
        return Task.CompletedTask;
    }

    public Task CompleteAsync(
        ValidatedExternalLogin login,
        CancellationToken cancellationToken
    )
    {
        _calls.Enqueue("complete");
        return Task.CompletedTask;
    }

    public Task AcceptAsync(
        ProviderTokens tokens,
        CancellationToken cancellationToken
    )
    {
        _calls.Enqueue("accept");
        return Task.CompletedTask;
    }
}
