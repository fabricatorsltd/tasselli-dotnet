using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

internal sealed partial class OidcFixture : IAsyncDisposable
{
    private static readonly string[] CodeResponses = ["code"];
    private static readonly string[] PublicSubjects = ["public"];
    private static readonly string[] RsaAlgorithms = ["RS256"];
    private readonly WebApplication _issuer;
    private readonly WebApplication _product;
    private readonly RSA _signing = RSA.Create(2048);
    private readonly RSA _wrongSigning = RSA.Create(2048);
    private readonly ConcurrentDictionary<string, IssuerCode> _codes = new();
    private readonly CookieContainer _cookies = new();
    private readonly HttpClientHandler _tls;
    private HttpClient? _browser;
    public OidcProvider Provider { get; }
    public Uri Origin { get; private set; } = new("https://127.0.0.1");
    public string MicrosoftDirectoryTenant { get; set; } =
        "2f453bd6-e97e-4835-9b56-65e1bdd059d0";
    public string TokenIssuer =>
        IsMicrosoftMultiTenant
            ? "https://login.microsoftonline.com/"
                + MicrosoftDirectoryTenant
                + "/v2.0"
            : Origin.AbsoluteUri.TrimEnd('/');
    public HttpClient IssuerClient { get; }
    public HttpClient Browser =>
        _browser ?? throw new InvalidOperationException();
    public OidcMemoryStore Store { get; } = new();
    public OidcCompletion Completion { get; } = new();
    public OidcReauthenticationAuthority Reauthentication { get; } = new();
    public OidcClock Clock { get; } = new();
    public string TokenFailure { get; set; } = "";

    /// <summary>The auth_time of the next tokens, relative to Clock.Now; null is Clock.Now.</summary>
    public TimeSpan? AuthTimeOffset { get; set; }

    /// <summary>The iat of the next tokens; null keeps five minutes ago.</summary>
    public DateTime? IssuedAt { get; set; }
    public RuntimeLogProvider Logs { get; } = new();

    /// <summary>The iss of the next tokens instead of TokenIssuer, signed with the same key.</summary>
    public string? IssuerOverride { get; set; }
    public bool RedirectToken { get; set; }
    public int TokenRequests { get; private set; }
    public string? LastVerifier { get; private set; }

    /// <summary>Changes the members of the next token responses: drop the refresh token, add a scope.</summary>
    public Action<Dictionary<string, object?>>? TokenResponseShape { get; set; }
    public string? LastSecret { get; private set; }
    public string? Failure { get; private set; }
    public string? StartFailure { get; private set; }
    public Dictionary<string, object> ProfileClaims { get; } = [];
    public OidcLoginContext Context { get; set; } =
        new("trusted-product-intent", OidcLoginPurpose.Login, "/done");

    /// <summary>What the next begin asks for; null calls the overload without options.</summary>
    public OidcBeginOptions? BeginOptions { get; set; }
    private bool IsMicrosoftMultiTenant =>
        Provider.Profile == OidcProviderProfile.Microsoft
        && Provider.MicrosoftTenantId
            is "common"
                or "organizations"
                or "consumers";

    private OidcFixture(
        OidcProviderProfile profile,
        bool reauthentication,
        bool registerAuthority,
        bool bff,
        OidcNonceMode nonceMode,
        IOidcLoginIntentStore? intentStore,
        ImmutableArray<string>? scopes,
        ImmutableArray<Uri>? additionalOrigins,
        string? microsoftTenantId,
        Action<OidcFixture, IServiceCollection>? services,
        Action<OidcFixture, WebApplication>? map,
        Func<OidcProvider, OidcProvider>? provider
    )
    {
        Provider = new(
            "test-provider",
            profile,
            "test-client",
            new("https://login.example.test"),
            profile == OidcProviderProfile.Microsoft
                ? microsoftTenantId ?? OidcProvider.MicrosoftConsumerTenant
                : null
        )
        {
            SupportsReauthentication = reauthentication,
            PublicPathBase = bff ? "/api" : "",
            AdditionalPublicOrigins = additionalOrigins ?? [],
            NativeClients =
            [
                new("mobile", ["native-client", "second-native-client"])
                {
                    NonceMode = nonceMode,
                    ValidAuthorizedParties = ["native-client", "ios-presenter"],
                },
                new("other-mobile", ["other-client"]),
            ],
        };
        if (microsoftTenantId == "consumers")
        {
            MicrosoftDirectoryTenant = OidcProvider.MicrosoftConsumerTenant;
        }
        if (scopes is { } scopeList)
        {
            Provider = Provider with { Scopes = scopeList };
        }
        if (provider is not null)
        {
            Provider = provider(Provider);
        }
        _tls = new HttpClientHandler
        {
            AllowAutoRedirect = false,
            ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
                cert?.Thumbprint == OidcTestCertificate.Shared.Thumbprint,
        };
        IssuerClient = new(_tls, disposeHandler: false);
        WebApplicationBuilder issuerBuilder = WebApplication.CreateBuilder();
        issuerBuilder.Logging.ClearProviders();
        issuerBuilder.WebHost.ConfigureKestrel(options =>
            options.Listen(IPAddress.Loopback, 0, listen =>
                listen.UseHttps(OidcTestCertificate.Shared)
            )
        );
        _issuer = issuerBuilder.Build();
        _issuer.MapGet("/.well-known/openid-configuration", () => new
            {
                issuer = IsMicrosoftMultiTenant
                    ? "https://login.microsoftonline.com/{tenantid}/v2.0"
                    : Origin.AbsoluteUri.TrimEnd('/'),
                authorization_endpoint = new Uri(
                    Origin,
                    "authorize"
                ).AbsoluteUri,
                token_endpoint = new Uri(Origin, "token").AbsoluteUri,
                jwks_uri = new Uri(Origin, "keys").AbsoluteUri,
                response_types_supported = CodeResponses,
                subject_types_supported = PublicSubjects,
                id_token_signing_alg_values_supported = RsaAlgorithms,
            });
        _issuer.MapGet("/keys", () => new { keys = new[] { IssuerKey() } });
        _issuer.MapGet("/authorize", (HttpContext http) =>
        {
            IQueryCollection query = http.Request.Query;
            string code = Guid.NewGuid().ToString("N");
            _codes[code] = new(
                query["nonce"].ToString(),
                query["code_challenge"].ToString(),
                query["redirect_uri"].ToString()
            );
            return Results.Json(
                new { code, state = query["state"].ToString() }
            );
        });
        _issuer.MapPost("/token", (Delegate)TokenAsync);

        WebApplicationBuilder productBuilder = WebApplication.CreateBuilder(
            new WebApplicationOptions { EnvironmentName = "Development" }
        );
        productBuilder.Logging.ClearProviders();
        productBuilder.Logging.AddProvider(Logs);
        productBuilder.WebHost.UseTestServer();
        productBuilder.Services.AddSingleton(
            intentStore ?? (IOidcLoginIntentStore)Store
        );
        productBuilder.Services.AddSingleton<TimeProvider>(Clock);
        if (services is null)
        {
            productBuilder.Services.AddSingleton<IOidcLoginCompletion>(
                Completion
            );
        }
        if (registerAuthority)
        {
            productBuilder.Services.AddSingleton<IOidcReauthenticationAuthority>(
                Reauthentication
            );
        }
        productBuilder.Services.AddSingleton<IOidcClientSecretSource>(
            new OidcSecrets()
        );
        productBuilder.Services.AddTasselliOidc(Provider);
        // A product app with more services, for example the Tasselli
        // session and identity stack; it registers its own completion.
        services?.Invoke(this, productBuilder.Services);
        productBuilder.Services.Configure<Microsoft.AspNetCore.Authentication.OpenIdConnect.OpenIdConnectOptions>(
            Provider.Scheme,
            options =>
            {
                options.Authority = Origin.AbsoluteUri.TrimEnd('/');
                options.MetadataAddress = new Uri(
                    Origin,
                    ".well-known/openid-configuration"
                ).AbsoluteUri;
                if (!IsMicrosoftMultiTenant)
                {
                    options.TokenValidationParameters.ValidIssuer =
                        Origin.AbsoluteUri.TrimEnd('/');
                }
                options.Backchannel = IssuerClient;
                Func<
                    Microsoft.AspNetCore.Authentication.RemoteFailureContext,
                    Task
                > failure = options.Events.OnRemoteFailure;
                options.Events.OnRemoteFailure = context =>
                {
                    Failure = context.Failure?.Message;
                    return failure(context);
                };
            }
        );
        _product = productBuilder.Build();
        if (bff)
        {
            _product.UseTasselliOidcBff(
                new(Provider.PublicOrigin, Provider.PublicPathBase)
                {
                    AdditionalPublicOrigins = Provider.AdditionalPublicOrigins,
                },
                (http, _) =>
                    ValueTask.FromResult(
                        http.Request.Headers["X-Test-Proxy"] == "fixture-proxy"
                            || Provider.AdditionalPublicOrigins.Length > 0
                                && http.Request.Headers["X-Test-Proxy"]
                                    == "fixture-second-proxy"
                    ),
                (http, _) =>
                    ValueTask.FromResult(
                        http.Request.Headers["X-Test-Proxy"]
                        == "fixture-second-proxy"
                            ? Provider.AdditionalPublicOrigins[0]
                            : Provider.PublicOrigin
                    )
            );
        }
        _product.UseAuthentication();
        map?.Invoke(this, _product);
        MapNativeEndpoints();
        _product.MapPost(
            "/start",
            async (HttpContext http, OidcLoginBridge bridge) =>
            {
                try
                {
                    await (
                        BeginOptions is { } options
                            ? bridge.BeginAsync(
                                http,
                                Provider,
                                Context,
                                options
                            )
                            : bridge.BeginAsync(http, Provider, Context)
                    );
                }
                catch (InvalidOperationException error)
                {
                    StartFailure = error.ToString();
                    http.Response.StatusCode = StatusCodes.Status403Forbidden;
                }
            }
        );
    }

    public static async Task<OidcFixture> StartAsync(
        OidcProviderProfile profile = OidcProviderProfile.Google,
        bool reauthentication = false,
        bool registerAuthority = true,
        bool bff = false,
        OidcNonceMode nonceMode = OidcNonceMode.Raw,
        IOidcLoginIntentStore? intentStore = null,
        ImmutableArray<string>? scopes = null,
        ImmutableArray<Uri>? additionalOrigins = null,
        string? microsoftTenantId = null,
        Action<OidcFixture, IServiceCollection>? services = null,
        Action<OidcFixture, WebApplication>? map = null,
        Func<OidcProvider, OidcProvider>? provider = null
    )
    {
        var fixture = new OidcFixture(
            profile,
            reauthentication,
            registerAuthority,
            bff,
            nonceMode,
            intentStore,
            scopes,
            additionalOrigins,
            microsoftTenantId,
            services,
            map,
            provider
        );
        try
        {
            await fixture._issuer.StartAsync();
            fixture.Origin = new Uri(fixture._issuer.Urls.Single());
            await fixture._product.StartAsync();
            fixture._browser = fixture._product.GetTestClient();
            fixture.Browser.BaseAddress = bff
                ? new Uri("https://private-api.example.test")
                : fixture.Provider.PublicOrigin;
            if (bff)
            {
                fixture.Browser.DefaultRequestHeaders.Add(
                    "X-Test-Proxy",
                    "fixture-proxy"
                );
            }
            return fixture;
        }
        catch
        {
            await fixture.DisposeAsync();
            throw;
        }
    }

    public async Task<OidcBrowserStart> BeginAsync(
        string origin = "https://login.example.test"
    )
    {
        using HttpResponseMessage response = await RequestStartAsync(origin);
        Assert.True(
            response.StatusCode == HttpStatusCode.Redirect,
            StartFailure
        );
        foreach (string cookie in response.Headers.GetValues("Set-Cookie"))
        {
            _cookies.SetCookies(Provider.PublicOrigin, cookie);
            Assert.Contains(
                "secure",
                cookie,
                StringComparison.OrdinalIgnoreCase
            );
            Assert.Contains(
                "httponly",
                cookie,
                StringComparison.OrdinalIgnoreCase
            );
        }
        return new(
            response.Headers.Location!,
            _cookies.GetCookieHeader(
                new Uri(Provider.PublicOrigin, Provider.CallbackPath)
            )
        );
    }

    public async Task<HttpResponseMessage> RequestStartAsync(
        string origin = "https://login.example.test"
    )
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/start")
        {
            Content = new StringContent(
                "{}",
                Encoding.UTF8,
                "application/json"
            ),
        };
        request.Headers.Add("Origin", origin);
        return await Browser.SendAsync(request);
    }

    public async Task<OidcCallback> AuthorizeAsync(OidcBrowserStart start)
    {
        using HttpResponseMessage response = await IssuerClient.GetAsync(
            start.Url
        );
        response.EnsureSuccessStatusCode();
        using var result = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        return new(
            result.RootElement.GetProperty("code").GetString()!,
            result.RootElement.GetProperty("state").GetString()!
        );
    }

    public Task<HttpResponseMessage> CallbackAsync(
        OidcBrowserStart start,
        OidcCallback callback,
        string? error = null
    )
    {
        var values = new Dictionary<string, string?>
        {
            ["code"] = callback.Code,
            ["state"] = callback.State,
        };
        if (error is not null)
        {
            values["error"] = error;
        }
        var request = new HttpRequestMessage(
            Provider.Profile == OidcProviderProfile.Apple
                ? HttpMethod.Post
                : HttpMethod.Get,
            Provider.Profile == OidcProviderProfile.Apple
                ? Provider.CallbackPath
                : QueryHelpers.AddQueryString(Provider.CallbackPath, values)
        );
        if (Provider.Profile == OidcProviderProfile.Apple)
        {
            request.Content = new FormUrlEncodedContent(values!);
        }
        request.Headers.Add("Cookie", start.Cookies);
        return SendAndDisposeAsync(request);
    }

    public async ValueTask DisposeAsync()
    {
        _browser?.Dispose();
        await _product.DisposeAsync();
        IssuerClient.Dispose();
        _tls.Dispose();
        await _issuer.DisposeAsync();
        _signing.Dispose();
        _wrongSigning.Dispose();
    }

    private JsonWebKey IssuerKey()
    {
        JsonWebKey key = JsonWebKeyConverter.ConvertFromRSASecurityKey(
            new RsaSecurityKey(
                (NativeKeyRotated ? _wrongSigning : _signing).ExportParameters(
                    false
                )
            )
            {
                KeyId = NativeKeyRotated
                    ? "rotated-fixture-key"
                    : "fixture-key",
            }
        );
        if (IsMicrosoftMultiTenant)
        {
            key.AdditionalData["issuer"] =
                "https://login.microsoftonline.com/{tenantid}/v2.0";
        }
        return key;
    }

    private async Task<HttpResponseMessage> SendAndDisposeAsync(
        HttpRequestMessage request
    )
    {
        using (request)
        {
            return await Browser.SendAsync(request);
        }
    }

    private async Task<IResult> TokenAsync(HttpContext http)
    {
        TokenRequests++;
        if (RedirectToken)
        {
            return Results.Redirect("https://untrusted.example.test/collect");
        }
        IFormCollection form = await http.Request.ReadFormAsync();
        LastSecret = form["client_secret"].ToString();
        LastVerifier = form["code_verifier"].ToString();
        if (
            !_codes.TryRemove(form["code"].ToString(), out IssuerCode? code)
            || form["grant_type"] != "authorization_code"
            || form["client_id"] != Provider.ClientId
            || form["redirect_uri"] != code.RedirectUri
            || LastSecret != "runtime-client-secret-canary"
            || code.Challenge.Length > 0
                && Base64UrlEncoder.Encode(
                    SHA256.HashData(Encoding.ASCII.GetBytes(LastVerifier))
                ) != code.Challenge
        )
        {
            return Results.BadRequest(new { error = "invalid_grant" });
        }
        DateTime now = DateTime.UtcNow;
        var claims = new Dictionary<string, object>
        {
            ["sub"] = "external-subject",
            ["nonce"] = TokenFailure == "nonce" ? "wrong-nonce" : code.Nonce,
            ["email"] = "owner@example.test",
            ["email_verified"] = true,
            ["amr"] = new[] { "mfa" },
            ["auth_time"] = Clock.Now.ToUnixTimeSeconds(),
        };
        if (IsMicrosoftMultiTenant && !ProfileClaims.ContainsKey("tid"))
        {
            claims["tid"] = MicrosoftDirectoryTenant;
        }
        foreach (KeyValuePair<string, object> claim in ProfileClaims)
        {
            claims.Add(claim.Key, claim.Value);
        }
        if (TokenFailure == "subject")
        {
            claims.Remove("sub");
        }
        if (TokenFailure == "other-subject")
        {
            claims["sub"] = "different-user-with-same-email";
        }
        if (AuthTimeOffset is { } offset)
        {
            claims["auth_time"] = (Clock.Now + offset).ToUnixTimeSeconds();
        }
        if (TokenFailure == "missing-auth-time")
        {
            claims.Remove("auth_time");
        }
        if (TokenFailure == "old-auth-time")
        {
            claims["auth_time"] = DateTimeOffset
                .UtcNow.AddHours(-1)
                .ToUnixTimeSeconds();
        }
        if (TokenFailure == "auth_time")
        {
            claims["auth_time"] = DateTimeOffset
                .UtcNow.AddHours(1)
                .ToUnixTimeSeconds();
        }
        string token = new JsonWebTokenHandler().CreateToken(
            new SecurityTokenDescriptor
            {
                Issuer =
                    TokenFailure == "issuer"
                        ? "https://wrong.example.test"
                        : IssuerOverride ?? TokenIssuer,
                Audience =
                    TokenFailure == "audience"
                        ? "other-client"
                        : Provider.ClientId,
                Claims = claims,
                IssuedAt = IssuedAt ?? now.AddMinutes(-5),
                NotBefore = now.AddMinutes(-5),
                Expires =
                    TokenFailure == "expired"
                        ? now.AddMinutes(-2)
                        : now.AddMinutes(5),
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
        if (RawIdToken is { } raw)
        {
            token = raw(code.Nonce);
        }
        var response = new Dictionary<string, object?>
        {
            ["id_token"] = token,
            ["access_token"] = "provider-access-token-canary",
            ["refresh_token"] = "provider-refresh-token-canary",
            ["token_type"] = "Bearer",
            ["expires_in"] = 300,
        };
        TokenResponseShape?.Invoke(response);
        return Results.Json(response);
    }

    private sealed record IssuerCode(
        string Nonce,
        string Challenge,
        string RedirectUri
    );
}

internal sealed record OidcBrowserStart(Uri Url, string Cookies);

internal sealed record OidcCallback(string Code, string State);

internal sealed class OidcMemoryStore : IOidcLoginIntentStore
{
    private readonly ConcurrentDictionary<string, OidcLoginIntent> _intents =
        new();
    public int Consumed { get; private set; }
    public int Count => _intents.Count;

    public Task CreateAsync(
        OidcLoginIntent intent,
        CancellationToken cancellationToken
    )
    {
        Assert.True(_intents.TryAdd(intent.Id, intent));
        return Task.CompletedTask;
    }

    public Task<OidcLoginIntent?> TryConsumeAsync(
        string intentId,
        string providerId,
        string browserBindingHash,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        if (
            _intents.TryGetValue(intentId, out OidcLoginIntent? intent)
            && intent.ProviderId == providerId
            && intent.BrowserBindingHash == browserBindingHash
            && intent.CreatedAt <= now
            && intent.ExpiresAt > now
            && _intents.TryRemove(
                new KeyValuePair<string, OidcLoginIntent>(intentId, intent)
            )
        )
        {
            Consumed++;
            return Task.FromResult<OidcLoginIntent?>(intent);
        }
        return Task.FromResult<OidcLoginIntent?>(null);
    }
}

internal sealed class OidcCompletion : IOidcLoginCompletion
{
    public ConcurrentBag<ValidatedOidcLogin> Logins { get; } = [];
    public bool Reject { get; set; }
    public Exception? Failure { get; set; }

    public Task CompleteAsync(
        ValidatedOidcLogin login,
        CancellationToken cancellationToken
    )
    {
        if (Failure is not null)
        {
            throw Failure;
        }
        if (Reject)
        {
            throw new InvalidOperationException("private-product-detail");
        }
        Logins.Add(login);
        return Task.CompletedTask;
    }
}

internal sealed class OidcSecrets : IOidcClientSecretSource
{
    public Task<string> GetAsync(
        string providerId,
        CancellationToken cancellationToken
    ) => Task.FromResult("runtime-client-secret-canary");
}

internal sealed class OidcClock : TimeProvider
{
    public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>Runs the 10 second budgets of the native code redemption and of each provider token sink in 50 ms.</summary>
    public bool CompressRedemptionBudget { get; set; }

    public override DateTimeOffset GetUtcNow() => Now;

    public override ITimer CreateTimer(
        TimerCallback callback,
        object? state,
        TimeSpan dueTime,
        TimeSpan period
    ) =>
        base.CreateTimer(
            callback,
            state,
            CompressRedemptionBudget && dueTime == TimeSpan.FromSeconds(10)
                ? TimeSpan.FromMilliseconds(50)
                : dueTime,
            period
        );
}
