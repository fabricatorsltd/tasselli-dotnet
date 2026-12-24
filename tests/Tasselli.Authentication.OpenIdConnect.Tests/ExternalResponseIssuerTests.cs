using System.Net;
using System.Text.Json;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// The iss parameter of an authorization response (RFC 9207) names the
// provider the login started with, or the code stays unused: the token
// endpoint is not called and the intent is not consumed.
public sealed class ExternalResponseIssuerTests
{
    private const string Foreign = "https://other-issuer.example.test";

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task TheConfiguredIssuerCompletesTheLogin(
        bool formPost,
        bool announced
    )
    {
        await using ExternalRuntimeFixture fixture = await StartAsync(
            formPost,
            announced
        );

        using HttpResponseMessage response = await RespondAsync(
            fixture,
            formPost,
            ("iss", Issuer(fixture))
        );

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Single(fixture.Completion.Logins);
        Assert.Equal(1, fixture.TokenRequests);
    }

    [Theory]
    [InlineData(false, "foreign")]
    [InlineData(false, "slash")]
    [InlineData(false, "case")]
    [InlineData(false, "space")]
    [InlineData(false, "empty")]
    [InlineData(true, "foreign")]
    [InlineData(true, "slash")]
    [InlineData(true, "empty")]
    public async Task AnotherIssuerIsRefusedBeforeTheCodeIsUsed(
        bool formPost,
        string shape
    )
    {
        await using ExternalRuntimeFixture fixture = await StartAsync(formPost);
        string issuer = Issuer(fixture);

        using HttpResponseMessage response = await RespondAsync(
            fixture,
            formPost,
            (
                "iss",
                shape switch
                {
                    "foreign" => Foreign,
                    "slash" => issuer + "/",
                    "case" => issuer.Replace(
                        "https",
                        "HTTPS",
                        StringComparison.Ordinal
                    ),
                    "space" => issuer + " ",
                    _ => "",
                }
            )
        );

        await AssertRefusedAsync(fixture, response);
    }

    [Theory]
    [InlineData(false, "iss")]
    [InlineData(false, "ISS")]
    [InlineData(true, "iss")]
    [InlineData(true, "ISS")]
    public async Task TwoIssuersAreRefused(bool formPost, string second)
    {
        await using ExternalRuntimeFixture fixture = await StartAsync(formPost);

        using HttpResponseMessage response = await RespondAsync(
            fixture,
            formPost,
            ("iss", Issuer(fixture)),
            (second, Foreign)
        );

        await AssertRefusedAsync(fixture, response);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AMissingIssuerIsRefusedWhenTheMetadataAnnouncesIt(
        bool formPost
    )
    {
        await using ExternalRuntimeFixture fixture = await StartAsync(
            formPost,
            announced: true
        );

        using HttpResponseMessage response = await RespondAsync(
            fixture,
            formPost
        );

        await AssertRefusedAsync(fixture, response);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AMissingIssuerIsAcceptedWhenTheMetadataIsSilent(
        bool formPost
    )
    {
        await using ExternalRuntimeFixture fixture = await StartAsync(formPost);

        using HttpResponseMessage response = await RespondAsync(
            fixture,
            formPost
        );

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Single(fixture.Completion.Logins);
    }

    [Fact]
    public async Task AReauthenticationWithAnotherIssuerGetsItsOwnRefusal()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync(oidcReauthentication: true);
        ExternalStart start = await fixture.BeginReauthenticationStartAsync(
            "tenant-a",
            "same"
        );

        using HttpResponseMessage response = await RespondAsync(
            fixture,
            false,
            start,
            ("iss", Foreign)
        );

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(
            "Authentication.ReauthenticationRejected",
            await CodeAsync(response)
        );
        Assert.Equal(0, fixture.TokenRequests);
    }

    // An OAuth definition has no metadata that proves its Issuer, so the
    // origin its user was sent to counts too.
    [Theory]
    [InlineData("configured", true)]
    [InlineData("authorization-origin", true)]
    [InlineData("none", true)]
    [InlineData("foreign", false)]
    [InlineData("plain-http", false)]
    [InlineData("text", false)]
    [InlineData("empty", false)]
    public async Task AnOAuthResponseNamesItsIssuerOrItsAuthorizationOrigin(
        string shape,
        bool accepted
    )
    {
        const string configured = "https://accounts.example.test";
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        fixture.Source.Set(
            fixture.OAuth("tenant-a", "oauth") with
            {
                Issuer = new Uri(configured),
            }
        );
        ExternalStart start = await fixture.BeginAsync("tenant-a", "oauth");
        string? issuer = shape switch
        {
            "configured" => configured,
            "authorization-origin" => Issuer(fixture) + "/login/oauth",
            "foreign" => Foreign,
            "plain-http" => Issuer(fixture)
                .Replace("https", "http", StringComparison.Ordinal),
            "text" => "accounts",
            "empty" => "",
            _ => null,
        };

        using HttpResponseMessage response = await RespondAsync(
            fixture,
            false,
            start,
            issuer is null ? [] : [("iss", issuer)]
        );

        if (!accepted)
        {
            await AssertRefusedAsync(fixture, response);
            return;
        }
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        ValidatedExternalLogin login = Assert.Single(fixture.Completion.Logins);
        Assert.Equal(configured, login.Identity.Issuer);
    }

    private static string Issuer(ExternalRuntimeFixture fixture) =>
        fixture.Origin.AbsoluteUri.TrimEnd('/');

    private static async Task<ExternalRuntimeFixture> StartAsync(
        bool formPost,
        bool announced = false
    )
    {
        ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync(oidcFormPost: formPost);
        fixture.DiscoveryResponseIssuer = announced;
        return fixture;
    }

    private static async Task<HttpResponseMessage> RespondAsync(
        ExternalRuntimeFixture fixture,
        bool formPost,
        params (string Name, string Value)[] added
    ) =>
        await RespondAsync(
            fixture,
            formPost,
            await fixture.BeginAsync("tenant-a", "same"),
            added
        );

    private static async Task<HttpResponseMessage> RespondAsync(
        ExternalRuntimeFixture fixture,
        bool formPost,
        ExternalStart start,
        params (string Name, string Value)[] added
    )
    {
        ExternalCallback callback = await fixture.AuthorizeAsync(start);
        using var content = new FormUrlEncodedContent([
            new("code", callback.Code),
            new("state", callback.State),
            .. added.Select(item => new KeyValuePair<string, string>(
                item.Name,
                item.Value
            )),
        ]);
        var address = new Uri(fixture.PublicOrigin, "/auth/external/callback");
        using HttpRequestMessage request = formPost
            ? new(HttpMethod.Post, address) { Content = content }
            : new(
                HttpMethod.Get,
                new Uri(address, "?" + await content.ReadAsStringAsync())
            );
        request.Headers.Add("Cookie", start.Cookies);
        return await fixture.Browser.SendAsync(request);
    }

    private static async Task AssertRefusedAsync(
        ExternalRuntimeFixture fixture,
        HttpResponseMessage response
    )
    {
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(
            "Authentication.ExternalRejected",
            await CodeAsync(response)
        );
        Assert.Equal(0, fixture.TokenRequests);
        Assert.Empty(fixture.Completion.Logins);
        Assert.Equal(1, fixture.PendingIntents);
    }

    private static async Task<string?> CodeAsync(HttpResponseMessage response)
    {
        using var body = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        return body.RootElement.GetProperty("code").GetString();
    }
}
