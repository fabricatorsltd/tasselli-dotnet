using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Protocols;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// Every reason a connection test can end with, where it is found. The codes of
// the provider come from the data of the handler exceptions: an update of
// ASP.NET Core that drops them fails here.
public sealed class ExternalConnectionReasonTests
{
    private const string Document = "/.well-known/openid-configuration";
    private const string Foreign = "https://other-issuer.example.test";

    [Theory]
    [InlineData("same", "removed", ExternalLoginTestFailure.Configuration, "")]
    [InlineData("oauth", "removed", ExternalLoginTestFailure.Configuration, "")]
    [InlineData(
        "same",
        "other-key",
        ExternalLoginTestFailure.Configuration,
        ""
    )]
    [InlineData("same", "policy", ExternalLoginTestFailure.Configuration, "1")]
    [InlineData("oauth", "policy", ExternalLoginTestFailure.Configuration, "1")]
    [InlineData("same", "document", ExternalLoginTestFailure.Discovery, "1")]
    [InlineData("same", "keys", ExternalLoginTestFailure.Discovery, "1")]
    [InlineData("same", "nameless", ExternalLoginTestFailure.Discovery, "1")]
    [InlineData("same", "no-keys", ExternalLoginTestFailure.Discovery, "1")]
    [InlineData("same", "endpoint", ExternalLoginTestFailure.Discovery, "1")]
    [InlineData("same", "timeout", ExternalLoginTestFailure.Discovery, "1")]
    [InlineData("same", "issuer", ExternalLoginTestFailure.Issuer, "1")]
    [InlineData("same", "pushed", ExternalLoginTestFailure.Other, "1")]
    public async Task AFailedBeginNamesItsReason(
        string provider,
        string cause,
        ExternalLoginTestFailure reason,
        string revision
    )
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(provider);
        await browser.RunAsync();
        Break(browser, cause);

        ExternalLoginTestStart start = await browser.BeginAsync();

        ExternalLoginTest failed = start.Failed!;
        Assert.Equal(reason, failed.Failure);
        Assert.Equal(revision, failed.Revision);
        Assert.Equal(browser.Key, failed.Key);
        Assert.Equal(browser.Fixture.Clock.Now, failed.FinishedAt);
        Assert.Null(failed.ProviderError);
        // No flow has begun, and the good result from before is gone.
        Assert.Null(browser.FlowCookie);
        Assert.Null(await browser.ReadAsync());
    }

    [Theory]
    [InlineData("same", "removed", ExternalLoginTestFailure.Configuration)]
    [InlineData("oauth", "removed", ExternalLoginTestFailure.Configuration)]
    [InlineData("same", "policy", ExternalLoginTestFailure.Configuration)]
    [InlineData("oauth", "policy", ExternalLoginTestFailure.Configuration)]
    [InlineData("same", "document", ExternalLoginTestFailure.Discovery)]
    [InlineData("same", "keys", ExternalLoginTestFailure.Discovery)]
    [InlineData("same", "endpoint", ExternalLoginTestFailure.Discovery)]
    [InlineData("same", "timeout", ExternalLoginTestFailure.Discovery)]
    [InlineData("same", "issuer", ExternalLoginTestFailure.Issuer)]
    [InlineData("same", "promised-issuer", ExternalLoginTestFailure.Issuer)]
    public async Task ACallbackThatCannotGoOnNamesItsReason(
        string provider,
        string cause,
        ExternalLoginTestFailure reason
    )
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(provider);
        ExternalLoginTestStart start = await browser.BeginAsync();
        Break(browser, cause);

        ExternalLoginTest test = await browser.ReturnAsync(start);

        AssertFailed(browser, test, reason, null);
        Assert.Equal(0, browser.Fixture.TokenRequests);
    }

    [Theory]
    [InlineData("same")]
    [InlineData("oauth")]
    public async Task AnAnswerOfAnotherIssuerNamesTheIssuer(string provider)
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(provider);

        ExternalLoginTest test = await browser.RunAsync(("iss", Foreign));

        AssertFailed(browser, test, ExternalLoginTestFailure.Issuer, null);
        Assert.Equal(0, browser.Fixture.TokenRequests);
    }

    [Theory]
    [InlineData("same", "access_denied", "access_denied")]
    [InlineData("oauth", "access_denied", "access_denied")]
    [InlineData("same", "server_error", "server_error")]
    [InlineData("oauth", "server_error", "server_error")]
    [InlineData("same", "A.b-9_", "A.b-9_")]
    [InlineData("oauth", "<b>call this number</b>", null)]
    [InlineData("same", "two words", null)]
    [InlineData(
        "same",
        "1234567890123456789012345678901234567890123456789012345678901234",
        "1234567890123456789012345678901234567890123456789012345678901234"
    )]
    [InlineData(
        "oauth",
        "12345678901234567890123456789012345678901234567890123456789012345",
        null
    )]
    public async Task AnErrorSentBackWithTheBrowserIsARefusal(
        string provider,
        string error,
        string? shown
    )
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(provider);

        ExternalLoginTest test = await browser.RunAsync(
            ("code", null),
            ("error", error),
            ("error_description", "A text of the provider")
        );

        AssertFailed(browser, test, ExternalLoginTestFailure.Refused, shown);
        Assert.Equal(0, browser.Fixture.TokenRequests);
    }

    [Theory]
    [InlineData("same", 401, "invalid_client")]
    [InlineData("oauth", 401, "invalid_client")]
    [InlineData("same", 200, "invalid_client")]
    [InlineData("oauth", 200, "invalid_client")]
    [InlineData("same", 400, "invalid_grant")]
    [InlineData("oauth", 400, "invalid_grant")]
    [InlineData("same", 200, "incorrect_client_credentials")]
    [InlineData("oauth", 200, "incorrect_client_credentials")]
    public async Task AnErrorOfTheTokenEndpointKeepsItsCode(
        string provider,
        int status,
        string error
    )
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(provider);
        browser.Fixture.Answer = path =>
            path == "/token"
                ? Results.Json(
                    new { error, error_description = "description-canary" },
                    statusCode: status
                )
                : null;

        ExternalLoginTest test = await browser.RunAsync();

        AssertFailed(
            browser,
            test,
            error == "invalid_client"
                ? ExternalLoginTestFailure.Credentials
                : ExternalLoginTestFailure.Exchange,
            error
        );
    }

    [Theory]
    [InlineData("same", "page")]
    [InlineData("oauth", "page")]
    [InlineData("same", "nameless")]
    [InlineData("oauth", "nameless")]
    [InlineData("same", "no-token")]
    [InlineData("oauth", "no-token")]
    [InlineData("same", "only-id-token")]
    [InlineData("same", "timeout")]
    [InlineData("oauth", "timeout")]
    public async Task ATokenEndpointWithoutAUsableAnswerFailsTheExchange(
        string provider,
        string answer
    )
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(provider);
        browser.Fixture.TimesOutAt = answer == "timeout" ? "/token" : null;
        browser.Fixture.TokenResponseShape = token =>
            token.Remove("access_token");
        browser.Fixture.Answer = path =>
            path != "/token" || answer == "only-id-token"
                ? null
                : answer switch
                {
                    "page" => Results.Content("<html></html>", "text/html"),
                    "nameless" => Results.Json(new { }, statusCode: 500),
                    _ => Results.Json(new { token_type = "Bearer" }),
                };

        ExternalLoginTest test = await browser.RunAsync();

        AssertFailed(browser, test, ExternalLoginTestFailure.Exchange, null);
    }

    [Theory]
    [InlineData("same", false)]
    [InlineData("oauth", false)]
    [InlineData("same", true)]
    public async Task ASecretThatCannotBeUsedIsAMatterOfCredentials(
        string provider,
        bool blank
    )
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(
                provider,
                services: (_, services) =>
                {
                    if (blank)
                    {
                        services.AddSingleton<IExternalProviderSecretSource>(
                            new FixedSecretSource(" ")
                        );
                    }
                    else
                    {
                        services.AddTasselliExternalProviderSecrets(
                            new ConfigurationBuilder().Build()
                        );
                    }
                }
            );

        ExternalLoginTest test = await browser.RunAsync();

        AssertFailed(browser, test, ExternalLoginTestFailure.Credentials, null);
        Assert.Equal(0, browser.Fixture.TokenRequests);
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("signature")]
    [InlineData("nonce")]
    [InlineData("algorithm")]
    [InlineData("issuer")]
    [InlineData("audience")]
    [InlineData("lifetime")]
    [InlineData("parties")]
    public async Task AnIdTokenThatFailsValidationIsNamed(string fault)
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync();
        ExternalRuntimeFixture fixture = browser.Fixture;
        fixture.TokenFailure = fault;
        if (fault == "missing")
        {
            fixture.TokenResponseShape = token => token.Remove("id_token");
        }
        if (fault == "algorithm")
        {
            browser.Configure(value =>
                value with
                {
                    ValidAlgorithms = ["ES256"],
                }
            );
        }
        if (fault is "issuer" or "audience" or "lifetime" or "parties")
        {
            fixture.RawIdToken = (nonce, client) =>
            {
                Dictionary<string, object?> claims = fixture.Claims(
                    nonce,
                    client
                );
                long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                (string name, object value) = fault switch
                {
                    "issuer" => ("iss", (object)Foreign),
                    "audience" => ("aud", "another-client"),
                    "lifetime" => ("exp", now - 50),
                    _ => ("aud", new[] { client, "another-client" }),
                };
                claims[name] = value;
                return fixture.Sign(claims);
            };
        }

        ExternalLoginTest test = await browser.RunAsync();

        AssertFailed(browser, test, ExternalLoginTestFailure.IdToken, null);
        Assert.Equal(1, fixture.TokenRequests);
    }

    [Theory]
    [InlineData("same", "repeated")]
    [InlineData("same", "subject")]
    [InlineData("oauth", "status")]
    [InlineData("oauth", "subject")]
    [InlineData("oauth", "timeout")]
    public async Task AProfileThatIsNoIdentityIsNamed(
        string provider,
        string fault
    )
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(provider);
        ExternalRuntimeFixture fixture = browser.Fixture;
        fixture.TimesOutAt = fault == "timeout" ? "/profile" : null;
        fixture.Answer = path =>
            path != "/profile" ? null
            : fault == "status" ? Results.StatusCode(503)
            : Results.Json(new { name = "Nobody" });
        fixture.RawIdToken = (nonce, client) =>
        {
            Dictionary<string, object?> claims = fixture.Claims(nonce, client);
            if (fault == "subject")
            {
                claims.Remove("sub");
            }
            else
            {
                claims["email"] = new[] { "a@example.test", "b@example.test" };
            }
            return fixture.Sign(claims);
        };

        ExternalLoginTest test = await browser.RunAsync();

        AssertFailed(browser, test, ExternalLoginTestFailure.Profile, null);
        Assert.Equal(1, fixture.TokenRequests);
    }

    // Only the way back and the token endpoint bring a code of the provider.
    [Fact]
    public async Task ACodeFromTheReaderOfTheHostIsNotShown()
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(
                "oauth",
                services: (_, services) =>
                    services.AddKeyedSingleton<IExternalOAuthIdentityReader>(
                        "oauth",
                        new CodedReader()
                    )
            );

        ExternalLoginTest test = await browser.RunAsync();

        AssertFailed(browser, test, ExternalLoginTestFailure.Profile, null);
    }

    [Theory]
    [InlineData("same")]
    [InlineData("oauth")]
    public async Task ALostCorrelationCookieIsNoReasonOfTheProvider(
        string provider
    )
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(provider);
        ExternalLoginTestStart start = await browser.BeginAsync();
        browser.Cookies.Remove(
            browser.Cookies.Keys.Single(name =>
                name.Contains("correlation", StringComparison.Ordinal)
            )
        );

        ExternalLoginTest test = await browser.ReturnAsync(start);

        AssertFailed(browser, test, ExternalLoginTestFailure.Other, null);
        Assert.Equal(0, browser.Fixture.TokenRequests);
    }

    [Fact]
    public async Task ACallbackByAnotherMethodIsNoReasonOfTheProvider()
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync();
        ExternalLoginTestStart start = await browser.BeginAsync();

        using HttpResponseMessage callback = await browser.CallbackAsync(
            await browser.AuthorizeAsync(start),
            post: true
        );

        AssertFailed(
            browser,
            await browser.ResultAsync(callback),
            ExternalLoginTestFailure.Other,
            null
        );
    }

    // A signature that does not match makes the configuration manager read the
    // document again behind the request, while the reason is being reported.
    [Fact]
    public async Task ALaterReadOfTheDocumentLeavesTheStepAlone()
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync();
        ExternalProviderDefinition definition = browser.Definition;
        var test = new ExternalLoginTestRun(
            browser.Key,
            "1",
            new("", "", "", "")
        );
        var reader = new ExternalConfigurationRetriever(
            definition,
            browser
                .Fixture.Services.GetRequiredService<ExternalLoginHost>()
                .Drivers["oidc"],
            test
        );
        string address = definition.MetadataAddress!.AbsoluteUri;
        IDocumentRetriever documents = new HttpDocumentRetriever(
            browser.Fixture.IssuerClient
        );

        await reader.GetConfigurationAsync(
            address,
            documents,
            CancellationToken.None
        );
        Assert.Equal(ExternalLoginTestFailure.Other, test.Step);
        test.Step = ExternalLoginTestFailure.IdToken;
        browser.Fixture.DiscoveryIssuerMismatch = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            reader.GetConfigurationAsync(
                address,
                documents,
                CancellationToken.None
            )
        );

        Assert.Equal(ExternalLoginTestFailure.IdToken, test.Step);
    }

    private static void Break(ConnectionTestBrowser browser, string cause)
    {
        ExternalRuntimeFixture fixture = browser.Fixture;
        var elsewhere = new Uri("https://untrusted.example.test/token");
        switch (cause)
        {
            case "removed":
                fixture.Source.Remove(browser.Key);
                break;
            case "other-key":
                fixture.Source.SetUnder(
                    browser.Key,
                    fixture.Oidc("tenant-b", "same")
                );
                break;
            case "policy":
                browser.Configure(value =>
                    browser.Key.ProviderId == "oauth"
                        ? value with
                        {
                            TokenEndpoint = elsewhere,
                        }
                        : value with
                        {
                            MetadataAddress = elsewhere,
                        }
                );
                break;
            case "document":
            case "keys":
                fixture.Answer = path =>
                    path == (cause == "keys" ? "/keys" : Document)
                        ? Results.StatusCode(503)
                        : null;
                break;
            case "nameless":
                fixture.Answer = path =>
                    path == Document
                        ? Results.Json(new { message = "Not here" })
                        : null;
                break;
            case "no-keys":
                fixture.Answer = path =>
                    path == "/keys"
                        ? Results.Json(new { keys = Array.Empty<object>() })
                        : null;
                break;
            case "endpoint":
                fixture.DiscoveryTokenOriginMismatch = true;
                break;
            case "timeout":
                fixture.TimesOutAt = Document;
                break;
            case "issuer":
                fixture.DiscoveryIssuerMismatch = true;
                break;
            case "promised-issuer":
                fixture.DiscoveryResponseIssuer = true;
                break;
            case "pushed":
                fixture.DiscoveryRequiresPushedAuthorization = true;
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(cause));
        }
    }

    // A failure shows its reason and never who signed in.
    private static void AssertFailed(
        ConnectionTestBrowser browser,
        ExternalLoginTest test,
        ExternalLoginTestFailure reason,
        string? error
    )
    {
        Assert.Equal(reason, test.Failure);
        Assert.Equal(error, test.ProviderError);
        Assert.Equal(browser.Key, test.Key);
        Assert.Equal("1", test.Revision);
        Assert.Null(test.Email);
        Assert.False(test.EmailVerified);
        Assert.Null(test.DisplayName);
        Assert.Empty(test.Methods);
        Assert.Empty(browser.Fixture.Completion.Logins);
        Assert.DoesNotContain(browser.Fixture.Logs, message =>
            message.Contains("canary", StringComparison.Ordinal)
        );
    }

    private sealed class CodedReader : IExternalOAuthIdentityReader
    {
        public Task<ExternalLoginIdentity> ReadAsync(
            ExternalOAuthIdentityContext context,
            CancellationToken cancellationToken
        )
        {
            var error = new InvalidOperationException("reader-canary");
            error.Data["error"] = "reader_code";
            throw error;
        }
    }
}
