using System.Net;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Net.Http.Headers;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// An administrator who tests a connection: the two routes of the host and a
// browser that keeps the cookies of every answer.
internal sealed class ConnectionTestBrowser : IAsyncDisposable
{
    public const string ResultCookie = "__Host-tasselli.external.test";
    private const string CookiePrefix = "__Host-tasselli.external.";
    private const string Route = "/settings/sign-in/test";

    private ExternalRuntimeFixture? _fixture;
    private bool _formPost;
    private ExternalLoginTestStart? _start;
    private ExternalLoginTest? _test;

    public ExternalRuntimeFixture Fixture =>
        _fixture ?? throw new InvalidOperationException();

    public Dictionary<string, string> Cookies { get; } =
        new(StringComparer.Ordinal);
    public ExternalProviderKey Key { get; set; } = new("tenant-a", "same");
    public string Owner { get; set; } = "admin-session";
    public string ReturnPath { get; set; } = "/result";

    /// <summary>The cookie of a flow that has begun and not ended, null without one.</summary>
    public string? FlowCookie =>
        Cookies.Keys.SingleOrDefault(name =>
            name.StartsWith(CookiePrefix, StringComparison.Ordinal)
            && name.Length == CookiePrefix.Length + 43
        );

    public ExternalProviderDefinition Definition =>
        Key.ProviderId == "oauth"
            ? Fixture.OAuth(Key.TenantId, Key.ProviderId)
            : Fixture.Oidc(Key.TenantId, Key.ProviderId);

    public static async Task<ConnectionTestBrowser> StartAsync(
        string provider = "same",
        bool formPost = false,
        ProviderTokenRetention tokenRetention = ProviderTokenRetention.None,
        Action<ExternalRuntimeFixture, IServiceCollection>? services = null,
        Action<WebApplication>? pipeline = null,
        string publicPathBase = "",
        Uri? origin = null
    )
    {
        var browser = new ConnectionTestBrowser
        {
            Key = new("tenant-a", provider),
            _formPost = formPost,
        };
        browser._fixture = await ExternalRuntimeFixture.StartAsync(
            oidcFormPost: formPost,
            services: (fixture, collection) =>
            {
                // Cookies and the protected state keep whole seconds.
                fixture.Clock.Now = DateTimeOffset.FromUnixTimeSeconds(
                    fixture.Clock.Now.ToUnixTimeSeconds()
                );
                collection.AddSingleton<TimeProvider>(fixture.Clock);
                services?.Invoke(fixture, collection);
            },
            map: browser.Map,
            pipeline: pipeline,
            tokenRetention: tokenRetention,
            publicPathBase: publicPathBase,
            origin: origin
        );
        return browser;
    }

    public void Map(ExternalRuntimeFixture fixture, WebApplication app)
    {
        _fixture = fixture;
        app.MapMethods(
            Route,
            ["POST", "PUT"],
            async (HttpContext http, ExternalLoginBridge bridge) =>
            {
                // A status the begin has to leave as it is.
                http.Response.StatusCode = StatusCodes.Status202Accepted;
                try
                {
                    _start = await bridge.BeginTestAsync(
                        http,
                        new(Key, Owner, ReturnPath)
                    );
                }
                catch (InvalidOperationException)
                {
                    http.Response.StatusCode = StatusCodes.Status403Forbidden;
                }
            }
        );
        app.MapGet(Route, (HttpContext http, ExternalLoginBridge bridge) =>
        {
            _test = bridge.ReadTest(http, Key, Owner);
            return Results.NoContent();
        });
    }

    public void Configure(
        Func<ExternalProviderDefinition, ExternalProviderDefinition> change
    ) => Fixture.Source.Set(change(Definition));

    public async Task<HttpResponseMessage> PostAsync(
        Action<HttpRequestMessage>? change = null
    )
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, Route)
        {
            Content = new StringContent(
                "{}",
                Encoding.UTF8,
                "application/json"
            ),
        };
        request.Headers.Add("Origin", "https://login.example.test");
        change?.Invoke(request);
        return await SendAsync(request);
    }

    public async Task<ExternalLoginTestStart> BeginAsync()
    {
        _start = null;
        using HttpResponseMessage response = await PostAsync();
        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Null(response.Headers.Location);
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.Empty(await response.Content.ReadAsByteArrayAsync());
        ExternalLoginTestStart start = Assert.IsType<ExternalLoginTestStart>(
            _start
        );
        Assert.NotEqual(start.AuthorizationUrl is null, start.Failed is null);
        return start;
    }

    /// <summary>A sign-in at the provider: what the browser comes back with.</summary>
    public async Task<Dictionary<string, string?>> AuthorizeAsync(
        ExternalLoginTestStart start
    )
    {
        ExternalCallback callback = await Fixture.AuthorizeAsync(
            new(start.AuthorizationUrl!, "")
        );
        return new() { ["code"] = callback.Code, ["state"] = callback.State };
    }

    public async Task<HttpResponseMessage> CallbackAsync(
        Dictionary<string, string?> answer,
        bool? post = null,
        string path = "/auth/external/callback"
    )
    {
        using HttpRequestMessage request =
            post ?? _formPost
                ? new(HttpMethod.Post, path)
                {
                    Content = new FormUrlEncodedContent(answer),
                }
                : new(
                    HttpMethod.Get,
                    QueryHelpers.AddQueryString(path, answer)
                );
        return await SendAsync(request);
    }

    /// <summary>The way back from the provider, with values changed or, when null, left out, to the result page.</summary>
    public async Task<ExternalLoginTest> ReturnAsync(
        ExternalLoginTestStart start,
        params (string Name, string? Value)[] changes
    )
    {
        Dictionary<string, string?> answer = await AuthorizeAsync(start);
        foreach ((string name, string? value) in changes)
        {
            answer.Remove(name);
            if (value is not null)
            {
                answer[name] = value;
            }
        }
        using HttpResponseMessage response = await CallbackAsync(
            answer,
            path: Fixture.CallbackPathOf(start.AuthorizationUrl!)
        );
        return await ResultAsync(response);
    }

    public async Task<ExternalLoginTest> ResultAsync(
        HttpResponseMessage callback
    )
    {
        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        Assert.Equal(ReturnPath, callback.Headers.Location!.OriginalString);
        Assert.Null(FlowCookie);
        return Assert.IsType<ExternalLoginTest>(await ReadAsync());
    }

    public async Task<ExternalLoginTest> RunAsync(
        params (string Name, string? Value)[] changes
    )
    {
        ExternalLoginTestStart start = await BeginAsync();
        Assert.Null(start.Failed);
        return await ReturnAsync(start, changes);
    }

    public async Task<ExternalLoginTest?> ReadAsync()
    {
        _test = null;
        using var request = new HttpRequestMessage(HttpMethod.Get, Route);
        using HttpResponseMessage response = await SendAsync(request);
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.False(response.Headers.Contains("Set-Cookie"));
        return _test;
    }

    /// <summary>The generic refusal of a callback, which writes no result.</summary>
    public static async Task AssertRefusedAsync(HttpResponseMessage callback)
    {
        Assert.Equal(HttpStatusCode.Unauthorized, callback.StatusCode);
        Assert.Contains(
            "Authentication.ExternalRejected",
            await callback.Content.ReadAsStringAsync(),
            StringComparison.Ordinal
        );
        Assert.Null(ResultHeader(callback));
    }

    public static string? ResultHeader(HttpResponseMessage response) =>
        response.Headers.TryGetValues(
            "Set-Cookie",
            out IEnumerable<string>? values
        )
            ? values.SingleOrDefault(value =>
                value.StartsWith(ResultCookie + "=", StringComparison.Ordinal)
            )
            : null;

    public async ValueTask DisposeAsync()
    {
        if (_fixture is not null)
        {
            await _fixture.DisposeAsync();
        }
    }

    private async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request
    )
    {
        if (Cookies.Count > 0)
        {
            request.Headers.Add(
                "Cookie",
                string.Join(
                    "; ",
                    Cookies.Select(cookie => cookie.Key + "=" + cookie.Value)
                )
            );
        }
        HttpResponseMessage response = await Fixture.Browser.SendAsync(request);
        if (
            response.Headers.TryGetValues(
                "Set-Cookie",
                out IEnumerable<string>? values
            )
        )
        {
            foreach (string value in values)
            {
                Keep(SetCookieHeaderValue.Parse(value));
            }
        }
        return response;
    }

    // A browser ignores a __Host- cookie that breaks one of these rules, also
    // when it deletes one.
    private void Keep(SetCookieHeaderValue cookie)
    {
        string name = cookie.Name.ToString();
        Assert.True(cookie.Secure);
        Assert.True(cookie.HttpOnly);
        Assert.Equal("/", cookie.Path.ToString());
        Assert.False(cookie.Domain.HasValue);
        if (cookie.Expires == DateTimeOffset.UnixEpoch)
        {
            Cookies.Remove(name);
        }
        else
        {
            Cookies[name] = cookie.Value.ToString();
        }
    }
}
