using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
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
