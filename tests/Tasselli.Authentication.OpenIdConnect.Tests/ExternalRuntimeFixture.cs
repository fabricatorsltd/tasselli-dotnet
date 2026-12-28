using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

internal sealed partial class ExternalRuntimeFixture : IAsyncDisposable
{
    private static readonly string[] CodeResponses = ["code"];
    private static readonly string[] PublicSubjects = ["public"];
    private static readonly string[] RsaAlgorithms = ["RS256"];
    private readonly WebApplication _issuer;
    private WebApplication? _product;
    private readonly RSA _signing = RSA.Create(2048);
    private readonly RSA _wrongSigning = RSA.Create(2048);
    private readonly ConcurrentDictionary<string, IssuerCode> _codes = new();
    private readonly ConcurrentQueue<string> _providerRequests = new();
    private readonly CookieContainer _cookies = new();
    private readonly HttpClientHandler _tls;
    private HttpClient? _browser;
    private readonly ExternalClientAuthentication _clientAuthentication;
    private readonly bool _oidcReauthentication;
    private readonly bool _oidcFormPost;
    private readonly bool _multipleOrigins;
    private readonly string _publicPathBase;
    private readonly ProviderTokenRetention _tokenRetention;
    private readonly Action<
        ExternalRuntimeFixture,
        IServiceCollection
    >? _services;
    private readonly Action<ExternalRuntimeFixture, WebApplication>? _map;
    private readonly Action<WebApplication>? _pipeline;

    public Uri Origin { get; private set; } = new("https://127.0.0.1");
    public OidcClock Clock { get; } = new();

    /// <summary>Headers a trusted BFF adds to the begin and callback requests.</summary>
    public Dictionary<string, string> ProxyHeaders { get; } = [];
    public string OidcSubject { get; set; } = "oidc-subject";
    public string OAuthSubject { get; set; } = "oauth-subject";
    public string AccessToken { get; set; } = "server-only-access-token";
    public Uri PublicOrigin { get; set; } = new("https://login.example.test");
    public IServiceProvider Services =>
        _product?.Services ?? throw new InvalidOperationException();
    public HttpClient Browser =>
        _browser ?? throw new InvalidOperationException();
    public RuntimeCompletion Completion => CompletionStore;
    public int PendingIntents => IntentStore.Count;
    public RuntimeProviderSource Source => SourceStore;
    public HttpClient IssuerClient { get; }
    public int TokenRequests { get; private set; }
    public string? LastTokenAuthorization { get; private set; }

    /// <summary>Changes the members of the next token responses: add a refresh token or a scope, drop expires_in.</summary>
    public Action<Dictionary<string, object?>>? TokenResponseShape { get; set; }
    public string? LastTokenUserAgent { get; private set; }
    public bool TokenErrorWithCanary { get; set; }
    public string TokenFailure { get; set; } = "";
    public Dictionary<string, object> ProfileClaims { get; } = [];
    public Action? DuringToken { get; set; }
    public Action? DuringCompletionAuthorization
    {
        get => CompletionStore.DuringAuthorize;
        set => CompletionStore.DuringAuthorize = value;
    }
    public bool DiscoveryIssuerMismatch { get; set; }
    public bool DiscoveryTokenOriginMismatch { get; set; }

    /// <summary>The metadata says that every authorization response names its issuer.</summary>
    public bool DiscoveryResponseIssuer { get; set; }

    /// <summary>The metadata says that the provider takes only pushed authorization requests.</summary>
    public bool DiscoveryRequiresPushedAuthorization { get; set; }

    /// <summary>Answers a request in place of the provider; receives its path, null leaves it to the provider.</summary>
    public Func<string, IResult?>? Answer { get; set; }

    /// <summary>The path of the provider at which a request of the product times out, without waiting for it.</summary>
    public string? TimesOutAt { get; set; }

    /// <summary>The path of every request the provider got, in order.</summary>
    public IReadOnlyCollection<string> ProviderRequests =>
        [.. _providerRequests];
    public IReadOnlyCollection<string> Logs => LogProvider.Messages;

    private RuntimeProviderSource SourceStore { get; } = new();

    private RuntimeIntentStore IntentStore { get; } = new();

    private RuntimeCompletion CompletionStore { get; }

    private RuntimeLogProvider LogProvider { get; } = new();

    private ExternalRuntimeFixture(
        ExternalClientAuthentication clientAuthentication,
        bool oidcReauthentication,
        bool oidcFormPost,
        bool multipleOrigins,
        string publicPathBase,
        ProviderTokenRetention tokenRetention,
        Action<ExternalRuntimeFixture, IServiceCollection>? services = null,
        Action<ExternalRuntimeFixture, WebApplication>? map = null,
        Action<WebApplication>? pipeline = null
    )
    {
        _tokenRetention = tokenRetention;
        _services = services;
        _map = map;
        _pipeline = pipeline;
        _clientAuthentication = clientAuthentication;
        _oidcReauthentication = oidcReauthentication;
        _oidcFormPost = oidcFormPost;
        _multipleOrigins = multipleOrigins;
        _publicPathBase = publicPathBase;
        CompletionStore = new RuntimeCompletion(SourceStore);
        _tls = new HttpClientHandler
        {
            AllowAutoRedirect = false,
            ServerCertificateCustomValidationCallback = (
                _,
                certificate,
                _,
                _
            ) =>
                certificate?.Thumbprint
                == OidcTestCertificate.Shared.Thumbprint,
        };
        IssuerClient = new HttpClient(_tls, disposeHandler: false);
        WebApplicationBuilder issuerBuilder = WebApplication.CreateBuilder();
        issuerBuilder.Logging.ClearProviders();
        issuerBuilder.WebHost.ConfigureKestrel(options =>
            options.Listen(IPAddress.Loopback, 0, listener =>
                listener.UseHttps(OidcTestCertificate.Shared)
            )
        );
        _issuer = issuerBuilder.Build();
        _issuer.Use(
            async (http, next) =>
            {
                string path = http.Request.Path.ToString();
                _providerRequests.Enqueue(path);
                if (Answer?.Invoke(path) is { } answer)
                {
                    await answer.ExecuteAsync(http);
                    return;
                }
                await next(http);
            }
        );
        _issuer.MapGet("/.well-known/openid-configuration", () => new
            {
                issuer = DiscoveryIssuerMismatch
                    ? "https://wrong-issuer.example.test"
                    : Origin.AbsoluteUri.TrimEnd('/'),
                authorization_endpoint = new Uri(
                    Origin,
                    "authorize"
                ).AbsoluteUri,
                token_endpoint = DiscoveryTokenOriginMismatch
                    ? "https://untrusted.example.test/token"
                    : new Uri(Origin, "token").AbsoluteUri,
                jwks_uri = new Uri(Origin, "keys").AbsoluteUri,
                response_types_supported = CodeResponses,
                subject_types_supported = PublicSubjects,
                id_token_signing_alg_values_supported = RsaAlgorithms,
                authorization_response_iss_parameter_supported = DiscoveryResponseIssuer,
                require_pushed_authorization_requests = DiscoveryRequiresPushedAuthorization,
            });
        _issuer.MapGet("/keys", () =>
            new
            {
                keys = new[]
                {
                    JsonWebKeyConverter.ConvertFromRSASecurityKey(
                        new RsaSecurityKey(_signing.ExportParameters(false))
                        {
                            KeyId = "fixture-key",
                        }
                    ),
                },
            }
        );
        _issuer.MapGet("/authorize", (HttpContext http) =>
        {
            string code = Guid.NewGuid().ToString("N");
            _codes[code] = new(
                http.Request.Query["nonce"].ToString(),
                http.Request.Query["code_challenge"].ToString(),
                http.Request.Query["code_challenge_method"].ToString(),
                http.Request.Query["redirect_uri"].ToString(),
                http.Request.Query["client_id"].ToString(),
                http.Request.Query["prompt"] == "login"
            );
            return Results.Json(
                new { code, state = http.Request.Query["state"].ToString() }
            );
        });
        _issuer.MapPost("/token", (Delegate)TokenAsync);
        _issuer.MapGet("/profile", (HttpContext http) => http.Request
                .Headers
                .Authorization
            != "Bearer " + AccessToken
                ? Results.Unauthorized()
                : Results.Json(
                    new
                    {
                        id = OAuthSubject,
                        email = "oauth@example.test",
                        verified = true,
                        name = "OAuth User",
                        picture = "https://images.example.test/oauth.png",
                    }
                ));
    }

    public static async Task<ExternalRuntimeFixture> StartAsync(
        ExternalClientAuthentication clientAuthentication =
            ExternalClientAuthentication.ClientSecretBasic,
        bool oidcReauthentication = false,
        bool oidcFormPost = false,
        bool multipleOrigins = false,
        Action<ExternalRuntimeFixture, IServiceCollection>? services = null,
        Action<ExternalRuntimeFixture, WebApplication>? map = null,
        Action<WebApplication>? pipeline = null,
        ProviderTokenRetention tokenRetention = ProviderTokenRetention.None,
        string publicPathBase = "",
        Uri? origin = null
    )
    {
        var fixture = new ExternalRuntimeFixture(
            clientAuthentication,
            oidcReauthentication,
            oidcFormPost,
            multipleOrigins,
            publicPathBase,
            tokenRetention,
            services,
            map,
            pipeline
        );
        try
        {
            await fixture._issuer.StartAsync();
            // Another node of a product uses the provider of the first one.
            fixture.Origin = origin ?? new Uri(fixture._issuer.Urls.Single());
            fixture.Source.Set(fixture.Oidc("tenant-a", "same"));
            fixture.Source.Set(fixture.Oidc("tenant-b", "same"));
            fixture.Source.Set(fixture.OAuth("tenant-a", "oauth"));
            fixture.BuildProduct();
            await fixture._product!.StartAsync();
            fixture._browser = fixture._product.GetTestClient();
            fixture.Browser.BaseAddress = new Uri("https://login.example.test");
            return fixture;
        }
        catch
        {
            await fixture.DisposeAsync();
            throw;
        }
    }

    public ExternalProviderDefinition Oidc(string tenant, string provider) =>
        new(
            new(tenant, provider),
            "oidc",
            "client-" + tenant,
            "1",
            "oidc-client",
            new Uri(Origin.AbsoluteUri.TrimEnd('/'))
        )
        {
            MetadataAddress = new Uri(
                Origin,
                ".well-known/openid-configuration"
            ),
            Scopes = ["openid", "email", "profile"],
            SupportsReauthentication = _oidcReauthentication,
            UseFormPost = _oidcFormPost,
        };

    public ExternalProviderDefinition OAuth(string tenant, string provider) =>
        new(
            new(tenant, provider),
            "oauth",
            "client-" + tenant,
            "1",
            "oauth-client",
            new Uri(Origin.AbsoluteUri.TrimEnd('/'))
        )
        {
            AuthorizationEndpoint = new Uri(Origin, "authorize"),
            TokenEndpoint = new Uri(Origin, "token"),
            UserInfoEndpoint = new Uri(Origin, "profile"),
            Scopes = ["read:user"],
        };

    public async Task<ExternalStart> BeginAsync(string tenant, string provider)
    {
        using HttpResponseMessage response = await BeginRequestAsync(
            tenant,
            provider
        );
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        foreach (string cookie in response.Headers.GetValues("Set-Cookie"))
        {
            _cookies.SetCookies(PublicOrigin, cookie);
        }
        return new(
            response.Headers.Location!,
            _cookies.GetCookieHeader(
                new Uri(PublicOrigin, "/auth/external/callback")
            )
        );
    }

    public async Task<HttpResponseMessage> BeginRequestAsync(
        string tenant,
        string provider
    )
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            new Uri(PublicOrigin, "/start/" + tenant + "/" + provider)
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
            PublicOrigin.GetLeftPart(UriPartial.Authority)
        );
        foreach ((string name, string value) in ProxyHeaders)
        {
            request.Headers.Add(name, value);
        }
        return await Browser.SendAsync(request);
    }

    public async Task<HttpResponseMessage> BeginReauthenticationAsync(
        string tenant,
        string provider
    )
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            "/start-reauthentication/" + tenant + "/" + provider
        )
        {
            Content = new StringContent(
                "{}",
                Encoding.UTF8,
                "application/json"
            ),
        };
        request.Headers.Add("Origin", "https://login.example.test");
        return await Browser.SendAsync(request);
    }

    public async Task<ExternalStart> BeginReauthenticationStartAsync(
        string tenant,
        string provider
    )
    {
        using HttpResponseMessage response = await BeginReauthenticationAsync(
            tenant,
            provider
        );
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        foreach (string cookie in response.Headers.GetValues("Set-Cookie"))
        {
            _cookies.SetCookies(Browser.BaseAddress!, cookie);
        }
        return new(
            response.Headers.Location!,
            _cookies.GetCookieHeader(
                new Uri(Browser.BaseAddress!, "/auth/external/callback")
            )
        );
    }

    public async Task<HttpResponseMessage> CompleteAsync(ExternalStart start)
    {
        ExternalCallback callback = await AuthorizeAsync(start);
        return await CallbackAsync(
            callback,
            start.Cookies,
            path: CallbackPathOf(start.Url)
        );
    }

    /// <summary>Where the provider sends the browser back to, as the BFF forwards it.</summary>
    public string CallbackPathOf(Uri authorization) =>
        new Uri(
            QueryHelpers.ParseQuery(authorization.Query)["redirect_uri"]!
        ).AbsolutePath[_publicPathBase.Length..];

    public async Task<ExternalCallback> AuthorizeAsync(ExternalStart start)
    {
        using HttpResponseMessage authorize = await IssuerClient.GetAsync(
            start.Url
        );
        authorize.EnsureSuccessStatusCode();
        using var payload = JsonDocument.Parse(
            await authorize.Content.ReadAsStringAsync()
        );
        string code = payload.RootElement.GetProperty("code").GetString()!;
        string state = payload.RootElement.GetProperty("state").GetString()!;
        return new(code, state);
    }

    public async Task<HttpResponseMessage> CallbackAsync(
        ExternalCallback callback,
        string cookies,
        bool duplicateState = false,
        string path = "/auth/external/callback"
    )
    {
        var values = new Dictionary<string, string?>
        {
            ["code"] = callback.Code,
            ["state"] = callback.State,
        };
        HttpRequestMessage request;
        if (_oidcFormPost)
        {
            if (duplicateState)
            {
                throw new InvalidOperationException();
            }
            request = new(HttpMethod.Post, new Uri(PublicOrigin, path))
            {
                Content = new FormUrlEncodedContent(values),
            };
        }
        else
        {
            string address = QueryHelpers.AddQueryString(path, values);
            if (duplicateState)
            {
                address += "&state=" + Uri.EscapeDataString(callback.State);
            }
            request = new(HttpMethod.Get, new Uri(PublicOrigin, address));
        }
        using (request)
        {
            request.Headers.Add("Cookie", cookies);
            foreach ((string name, string value) in ProxyHeaders)
            {
                request.Headers.Add(name, value);
            }
            return await Browser.SendAsync(request);
        }
    }

    public async ValueTask DisposeAsync()
    {
        _browser?.Dispose();
        if (_product is not null)
        {
            await _product.DisposeAsync();
        }
        await _issuer.DisposeAsync();
        _tls.Dispose();
        _signing.Dispose();
        _wrongSigning.Dispose();
    }

    private void BuildProduct()
    {
        WebApplicationBuilder productBuilder = WebApplication.CreateBuilder();
        productBuilder.Logging.ClearProviders();
        productBuilder.Logging.AddProvider(LogProvider);
        productBuilder.WebHost.UseTestServer();
        ExternalProviderDriver oidcDriver = Driver(
            "oidc",
            ExternalLoginProtocol.OpenIdConnect,
            Origin,
            _clientAuthentication,
            _oidcReauthentication
        ) with
        {
            TokenRetention = _tokenRetention,
            AllowUnrevocableRetention = true,
        };
        ExternalProviderDriver oauthDriver = Driver(
            "oauth",
            ExternalLoginProtocol.OAuth2,
            Origin,
            _clientAuthentication
        ) with
        {
            TokenRetention = _tokenRetention,
            AllowUnrevocableRetention = true,
        };
        productBuilder.Services.AddSingleton<IExternalProviderSource>(
            SourceStore
        );
        // A test's own services come first; the fixture's doubles are only
        // the fallback.
        _services?.Invoke(this, productBuilder.Services);
        productBuilder.Services.TryAddSingleton<IExternalProviderSecretSource>(
            new RuntimeSecretSource()
        );
        productBuilder.Services.TryAddSingleton<IExternalLoginIntentStore>(
            IntentStore
        );
        productBuilder.Services.TryAddSingleton<IExternalLoginCompletion>(
            CompletionStore
        );
        productBuilder.Services.AddTasselliExternalProviders(
            new(new Uri("https://login.example.test"), _publicPathBase)
            {
                AdditionalPublicOrigins = _multipleOrigins
                    ? [new Uri("https://second.example.test")]
                    : [],
            },
            oidcDriver,
            oauthDriver
        );
        productBuilder.Services.TryAddKeyedSingleton<IExternalOAuthIdentityReader>(
            "oauth",
            new JsonOAuthIdentityReader(
                verifiedEmailProperty: "verified",
                pictureProperty: "picture"
            )
        );
        productBuilder.Services.AddSingleton(
            provider => new ExternalProviderTransport(
                provider.GetRequiredService<ExternalLoginHost>(),
                _ => new RuntimeTimeoutHandler(() => TimesOutAt)
                {
                    InnerHandler = new HttpClientHandler
                    {
                        AllowAutoRedirect = false,
                        ServerCertificateCustomValidationCallback = (
                            _,
                            certificate,
                            _,
                            _
                        ) =>
                            certificate?.Thumbprint
                            == OidcTestCertificate.Shared.Thumbprint,
                    },
                }
            )
        );
        _product = productBuilder.Build();
        _pipeline?.Invoke(_product);
        _product.UseTasselliExternalLoginCallbacks();
        _map?.Invoke(this, _product);
        _product.MapPost(
            "/start/{tenant}/{provider}",
            async (
                HttpContext http,
                string tenant,
                string provider,
                ExternalLoginBridge bridge
            ) =>
            {
                try
                {
                    await bridge.BeginAsync(
                        http,
                        new(tenant, provider),
                        new("product-intent", OidcLoginPurpose.Login, "/done")
                    );
                }
                catch (InvalidOperationException)
                {
                    http.Response.StatusCode = StatusCodes.Status403Forbidden;
                }
            }
        );
        _product.MapPost(
            "/start-reauthentication/{tenant}/{provider}",
            async (
                HttpContext http,
                string tenant,
                string provider,
                ExternalLoginBridge bridge
            ) =>
            {
                try
                {
                    await bridge.BeginAsync(
                        http,
                        new(tenant, provider),
                        new(
                            "product-intent",
                            OidcLoginPurpose.Reauthenticate,
                            "/done"
                        )
                        {
                            Reauthentication = new(
                                new("product", TestUserIds.Of("user")),
                                Guid.NewGuid(),
                                new string('a', 64),
                                Origin.AbsoluteUri.TrimEnd('/'),
                                "oidc-subject",
                                new string('b', 64),
                                TimeSpan.FromMinutes(5)
                            ),
                        }
                    );
                }
                catch (InvalidOperationException)
                {
                    http.Response.StatusCode = StatusCodes.Status403Forbidden;
                }
            }
        );
        _product.MapGet("/done", () => Results.NoContent());
    }

    private async Task<IResult> TokenAsync(HttpContext http)
    {
        TokenRequests++;
        LastTokenAuthorization = http.Request.Headers.Authorization;
        LastTokenUserAgent = http.Request.Headers.UserAgent;
        DuringToken?.Invoke();
        if (TokenErrorWithCanary)
        {
            return Results.BadRequest(
                new
                {
                    error = "invalid_grant",
                    error_description = "external-token-body-canary",
                }
            );
        }
        IFormCollection form = await http.Request.ReadFormAsync();
        if (!_codes.TryRemove(form["code"].ToString(), out IssuerCode? code))
        {
            return Results.BadRequest();
        }
        bool basic = http.Request.Headers.Authorization.Count == 1;
        string? clientId = basic
            ? BasicClientId(http.Request.Headers.Authorization.ToString())
            : form["client_id"].ToString();
        string? secret = basic
            ? BasicSecret(http.Request.Headers.Authorization.ToString())
            : form["client_secret"].ToString();
        if (
            form["grant_type"] != "authorization_code"
            || form["redirect_uri"] != code.RedirectUri
            || form["client_id"] != code.ClientId
            || clientId != code.ClientId
            || secret != "runtime-secret-canary"
            || code.ChallengeMethod != "S256"
            || Base64UrlEncoder.Encode(
                SHA256.HashData(
                    Encoding.ASCII.GetBytes(form["code_verifier"].ToString())
                )
            ) != code.Challenge
        )
        {
            return Results.BadRequest();
        }
        DateTime now = DateTime.UtcNow;
        var claims = new Dictionary<string, object>
        {
            ["sub"] = OidcSubject,
            ["email"] = "oidc@example.test",
            ["email_verified"] = true,
            ["name"] = "OIDC User",
            ["picture"] = "https://images.example.test/oidc.png",
            ["nonce"] = TokenFailure == "nonce" ? "other-nonce" : code.Nonce,
        };
        foreach (KeyValuePair<string, object> claim in ProfileClaims)
        {
            claims.Add(claim.Key, claim.Value);
        }
        string token = new JsonWebTokenHandler().CreateToken(
            new SecurityTokenDescriptor
            {
                Issuer = Origin.AbsoluteUri.TrimEnd('/'),
                Audience = form["client_id"].ToString(),
                IssuedAt = now.AddMinutes(-1),
                NotBefore = now.AddMinutes(-1),
                Expires = now.AddMinutes(5),
                Claims = claims,
                SigningCredentials = new SigningCredentials(
                    new RsaSecurityKey(
                        TokenFailure == "signature" ? _wrongSigning : _signing
                    )
                    {
                        KeyId = "fixture-key",
                    },
                    SecurityAlgorithms.RsaSha256
                ),
            }
        );
        if (code.Reauthentication && TokenFailure != "missing-auth-time")
        {
            token = new JsonWebTokenHandler().CreateToken(
                new SecurityTokenDescriptor
                {
                    Issuer = Origin.AbsoluteUri.TrimEnd('/'),
                    Audience = form["client_id"].ToString(),
                    IssuedAt = now.AddMinutes(-1),
                    NotBefore = now.AddMinutes(-1),
                    Expires = now.AddMinutes(5),
                    Claims = new Dictionary<string, object>
                    {
                        ["sub"] = "oidc-subject",
                        ["email"] = "oidc@example.test",
                        ["email_verified"] = true,
                        ["name"] = "OIDC User",
                        ["picture"] = "https://images.example.test/oidc.png",
                        ["nonce"] =
                            TokenFailure == "nonce"
                                ? "other-nonce"
                                : code.Nonce,
                        ["auth_time"] =
                            TokenFailure == "old-auth-time"
                                ? DateTimeOffset
                                    .UtcNow.AddHours(-1)
                                    .ToUnixTimeSeconds()
                                : DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                    },
                    SigningCredentials = new SigningCredentials(
                        new RsaSecurityKey(
                            TokenFailure == "signature"
                                ? _wrongSigning
                                : _signing
                        )
                        {
                            KeyId = "fixture-key",
                        },
                        SecurityAlgorithms.RsaSha256
                    ),
                }
            );
        }
        if (RawIdToken is { } raw)
        {
            token = raw(code.Nonce, code.ClientId);
        }
        var response = new Dictionary<string, object?>
        {
            ["access_token"] = AccessToken,
            ["token_type"] = "Bearer",
            ["expires_in"] = 300,
            ["id_token"] = token,
        };
        TokenResponseShape?.Invoke(response);
        return Results.Json(response);
    }

    private static string? BasicClientId(string? value) =>
        Basic(value)?.Split(':', 2)[0];

    private static string? BasicSecret(string? value)
    {
        string? decoded = Basic(value);
        int separator = decoded?.IndexOf(':') ?? -1;
        return separator < 0 ? null : decoded![(separator + 1)..];
    }

    private static string? Basic(string? value)
    {
        if (
            !AuthenticationHeaderValue.TryParse(
                value,
                out AuthenticationHeaderValue? parsed
            )
            || parsed.Scheme != "Basic"
            || string.IsNullOrEmpty(parsed.Parameter)
        )
        {
            return null;
        }
        try
        {
            return Encoding.ASCII.GetString(
                Convert.FromBase64String(parsed.Parameter)
            );
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private static ExternalProviderDriver Driver(
        string id,
        ExternalLoginProtocol protocol,
        Uri origin,
        ExternalClientAuthentication clientAuthentication,
        bool supportsReauthentication = false
    )
    {
        return new(id, protocol)
        {
            AllowPrivateNetwork = true,
            ClientAuthentication = clientAuthentication,
            SupportsReauthentication = supportsReauthentication,
            AuthorizationEndpoints =
                protocol == ExternalLoginProtocol.OAuth2
                    ?
                    [
                        new Uri(origin, "authorize"),
                        new Uri(origin, "authorize?prompt=none&kind=user"),
                    ]
                    : [],
            TokenEndpoints =
                protocol == ExternalLoginProtocol.OAuth2
                    ? [new Uri(origin, "token")]
                    : [],
            UserInfoEndpoints =
                protocol == ExternalLoginProtocol.OAuth2
                    ? [new Uri(origin, "profile")]
                    : [],
            AuthorizationOrigins = [origin],
            MetadataOrigins =
                protocol == ExternalLoginProtocol.OpenIdConnect ? [origin] : [],
            KeyOrigins =
                protocol == ExternalLoginProtocol.OpenIdConnect ? [origin] : [],
            TokenOrigins = [origin],
            UserInfoOrigins =
                protocol == ExternalLoginProtocol.OAuth2 ? [origin] : [],
        };
    }
}

internal sealed record ExternalStart(Uri Url, string Cookies);

internal sealed record ExternalCallback(string Code, string State);

internal sealed record IssuerCode(
    string Nonce,
    string Challenge,
    string ChallengeMethod,
    string RedirectUri,
    string ClientId,
    bool Reauthentication
);

internal sealed class RuntimeProviderSource : IExternalProviderSource
{
    private readonly Lock _gate = new();
    private readonly ConcurrentDictionary<
        ExternalProviderKey,
        ExternalProviderDefinition
    > _values = new();

    public Task<ExternalProviderDefinition?> GetAsync(
        ExternalProviderKey key,
        CancellationToken cancellationToken
    )
    {
        lock (_gate)
        {
            return Task.FromResult(_values.GetValueOrDefault(key));
        }
    }

    public void Set(ExternalProviderDefinition value)
    {
        lock (_gate)
        {
            _values[value.Key] = value;
        }
    }

    public void SetUnder(
        ExternalProviderKey key,
        ExternalProviderDefinition value
    )
    {
        lock (_gate)
        {
            _values[key] = value;
        }
    }

    public void Remove(ExternalProviderKey key)
    {
        lock (_gate)
        {
            _values.TryRemove(key, out _);
        }
    }

    public bool Matches(ExternalProviderBinding binding)
    {
        lock (_gate)
        {
            return _values.TryGetValue(
                    binding.Key,
                    out ExternalProviderDefinition? value
                )
                && value.Enabled
                && value.DriverId == binding.DriverId
                && value.Revision == binding.Revision
                && value.ClientNamespace == binding.ClientNamespace;
        }
    }
}

/// <summary>Fails a request at one path as HttpClient does when its timeout is over.</summary>
internal sealed class RuntimeTimeoutHandler(Func<string?> path)
    : DelegatingHandler
{
    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken
    ) =>
        request.RequestUri!.AbsolutePath == path()
            ? throw new TaskCanceledException(null, new TimeoutException())
            : base.SendAsync(request, cancellationToken);
}

internal sealed class RuntimeSecretSource : IExternalProviderSecretSource
{
    public Task<string> GetAsync(
        ExternalProviderBinding provider,
        CancellationToken cancellationToken
    ) => Task.FromResult("runtime-secret-canary");
}

internal sealed class RuntimeIntentStore : IExternalLoginIntentStore
{
    private readonly ConcurrentDictionary<string, ExternalLoginIntent> _values =
        new();

    public int Count => _values.Count;

    public Task CreateAsync(
        ExternalLoginIntent intent,
        CancellationToken cancellationToken
    )
    {
        Assert.True(_values.TryAdd(intent.Id, intent));
        return Task.CompletedTask;
    }

    public Task<ExternalLoginIntent?> TryConsumeAsync(
        string intentId,
        ExternalProviderBinding provider,
        string browserBindingHash,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        if (
            _values.TryGetValue(intentId, out ExternalLoginIntent? intent)
            && intent.Provider == provider
            && intent.BrowserBindingHash == browserBindingHash
            && intent.CreatedAt <= now
            && intent.ExpiresAt > now
            && _values.TryRemove(
                new KeyValuePair<string, ExternalLoginIntent>(intentId, intent)
            )
        )
        {
            return Task.FromResult<ExternalLoginIntent?>(intent);
        }
        return Task.FromResult<ExternalLoginIntent?>(null);
    }
}

internal sealed class RuntimeCompletion : IExternalLoginCompletion
{
    private readonly RuntimeProviderSource _source;

    public ConcurrentBag<ValidatedExternalLogin> Logins { get; } = [];
    public bool Reject { get; set; }
    public Action? DuringAuthorize { get; set; }

    public RuntimeCompletion(RuntimeProviderSource source) => _source = source;

    public Task AuthorizeAsync(
        ExternalProviderBinding provider,
        OidcLoginContext context,
        CancellationToken cancellationToken
    )
    {
        DuringAuthorize?.Invoke();
        return Task.CompletedTask;
    }

    public Task CompleteAsync(
        ValidatedExternalLogin login,
        CancellationToken cancellationToken
    )
    {
        if (Reject)
        {
            throw new InvalidOperationException("product-private-canary");
        }
        if (!_source.Matches(login.Intent.Provider))
        {
            throw new InvalidOperationException("provider-revision-fenced");
        }
        Logins.Add(login);
        return Task.CompletedTask;
    }
}

internal sealed class RuntimeLogProvider : ILoggerProvider
{
    private readonly ConcurrentQueue<(string, string)> _lines = new();

    public IReadOnlyCollection<string> Messages =>
        [.. _lines.Select(line => line.Item2)];

    public IReadOnlyCollection<(string Category, string Text)> Lines =>
        [.. _lines];

    public ILogger CreateLogger(string categoryName) =>
        new RuntimeLogger(categoryName, _lines);

    public void Dispose() { }

    private sealed class RuntimeLogger(
        string category,
        ConcurrentQueue<(string, string)> lines
    ) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        ) => lines.Enqueue((category, formatter(state, exception)));
    }
}
