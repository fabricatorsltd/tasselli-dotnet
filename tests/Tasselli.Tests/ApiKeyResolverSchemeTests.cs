using System.Net;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Security;
using Xunit;

namespace Tasselli.Tests;

// A registered IApiKeyResolver answers for every API key scheme, so a scheme
// with keys or a validator of its own never runs beside it.
public sealed class ApiKeyResolverSchemeTests
{
    private const string Own = "Own";

    [Theory]
    [InlineData("Keys", true)]
    [InlineData("Keys", false)]
    [InlineData("Validator", true)]
    [InlineData("Validator", false)]
    [InlineData("Keys and Validator", true)]
    public async Task A_scheme_with_a_check_of_its_own_stops_the_start_beside_a_resolver(
        string settings,
        bool resolverFirst
    )
    {
        await using WebApplication app = Build(
            options =>
            {
                if (settings.Contains("Keys", StringComparison.Ordinal))
                {
                    options.Keys = ["own-key"];
                }
                if (settings.Contains("Validator", StringComparison.Ordinal))
                {
                    options.Validator = _ => null;
                }
            },
            resolverFirst
        );

        OptionsValidationException refused =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                app.StartAsync()
            );

        Assert.Contains("'" + Own + "'", refused.Message);
        Assert.Contains("Remove " + settings + " from", refused.Message);
        Assert.DoesNotContain("own-key", refused.Message);
    }

    [Fact]
    public async Task The_resolver_answers_for_every_scheme_without_a_check_of_its_own()
    {
        await using WebApplication app = Build(_ => { });
        await app.StartAsync();

        Assert.Equal(HttpStatusCode.OK, await SendAsync(app, "resolved"));
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await SendAsync(app, "own-key")
        );
    }

    [Fact]
    public async Task Keys_and_a_validator_start_without_a_resolver()
    {
        await using WebApplication app = Build(
            options => options.Keys = ["own-key"],
            resolver: false
        );
        await app.StartAsync();

        Assert.Equal(HttpStatusCode.OK, await SendAsync(app, "own-key"));
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await SendAsync(app, "resolved")
        );
    }

    // The original constructor takes no resolver: a host that registers the
    // handler through it keeps its keys, also beside a resolver.
    [Fact]
    public async Task A_handler_built_without_the_resolver_keeps_its_keys()
    {
        await using WebApplication app = Build(
            options => options.Keys = ["own-key"],
            services: services =>
                services.AddTransient(
                    provider => new ApiKeyAuthenticationHandler(
                        provider.GetRequiredService<
                            IOptionsMonitor<ApiKeyAuthenticationOptions>
                        >(),
                        provider.GetRequiredService<ILoggerFactory>(),
                        System.Text.Encodings.Web.UrlEncoder.Default
                    )
                )
        );
        await app.StartAsync();

        Assert.Equal(HttpStatusCode.OK, await SendAsync(app, "own-key"));
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await SendAsync(app, "resolved")
        );
    }

    // No start check sees keys that arrive with a reload, nor a scheme added
    // with AddScheme: its requests fail, with either kind of key.
    [Theory]
    [InlineData("resolved")]
    [InlineData("own-key")]
    [InlineData(null)]
    public async Task Keys_that_arrive_after_the_start_fail_the_requests(
        string? key
    )
    {
        string[] keys = [];
        await using WebApplication app = Build(options => options.Keys = keys);
        await app.StartAsync();
        Assert.Equal(HttpStatusCode.OK, await SendAsync(app, "resolved"));

        keys = ["own-key"];
        app.Services.GetRequiredService<
                IOptionsMonitorCache<ApiKeyAuthenticationOptions>
            >()
            .Clear();

        InvalidOperationException refused =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                SendAsync(app, key)
            );
        Assert.Contains("Remove Keys from", refused.Message);
        Assert.DoesNotContain("own-key", refused.Message);
    }

    private static WebApplication Build(
        Action<ApiKeyAuthenticationOptions> configure,
        bool resolverFirst = true,
        bool resolver = true,
        Action<IServiceCollection>? services = null
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        if (resolver && resolverFirst)
        {
            builder.Services.AddSingleton<IApiKeyResolver, Resolver>();
        }
        AuthenticationBuilder authentication =
            builder.Services.AddAuthentication();
        if (resolver)
        {
            authentication.AddApiKey(_ => { });
        }
        authentication.AddApiKey(Own, configure);
        if (resolver && !resolverFirst)
        {
            builder.Services.AddSingleton<IApiKeyResolver, Resolver>();
        }
        // After AddApiKey, whose own registration of the handler it replaces.
        services?.Invoke(builder.Services);
        builder.Services.AddAuthorization();
        WebApplication app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapGet("/own", () => "ok")
            .RequireAuthorization(policy =>
                policy.AddAuthenticationSchemes(Own).RequireAuthenticatedUser()
            );
        return app;
    }

    private static async Task<HttpStatusCode> SendAsync(
        WebApplication app,
        string? key
    )
    {
        using HttpClient client = app.GetTestClient();
        using HttpRequestMessage request = new(HttpMethod.Get, "/own");
        if (key is not null)
        {
            request.Headers.Add(ApiKeyDefaults.HeaderName, key);
        }
        using HttpResponseMessage response = await client.SendAsync(request);
        return response.StatusCode;
    }

    private sealed class Resolver : IApiKeyResolver
    {
        public ApiKeyIdentity? Resolve(string presentedKey) =>
            presentedKey == "resolved"
                ? new ApiKeyIdentity("consumer-1", "Mirror", "key-1", [])
                : null;
    }
}
