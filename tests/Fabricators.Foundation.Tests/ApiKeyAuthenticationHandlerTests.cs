using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using Fabricators.Kernel.AspNetCore;
using Fabricators.Kernel.Security;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Xunit;

namespace Fabricators.Foundation.Tests;

public sealed class ApiKeyAuthenticationHandlerTests
{
    [Fact]
    public async Task No_header_yields_no_result()
    {
        AuthenticateResult result = await AuthenticateAsync(
            new ApiKeyAuthenticationOptions { Keys = ["secret"] },
            header: null
        );

        Assert.True(result.None);
    }

    [Fact]
    public async Task Wrong_key_fails()
    {
        AuthenticateResult result = await AuthenticateAsync(
            new ApiKeyAuthenticationOptions { Keys = ["secret"] },
            header: "nope"
        );

        Assert.False(result.Succeeded);
        Assert.NotNull(result.Failure);
    }

    [Fact]
    public async Task Right_key_succeeds()
    {
        AuthenticateResult result = await AuthenticateAsync(
            new ApiKeyAuthenticationOptions { Keys = ["secret"] },
            header: "secret"
        );

        Assert.True(result.Succeeded);
    }

    [Fact]
    public async Task Reads_the_configured_header_name()
    {
        ApiKeyAuthenticationOptions options = new()
        {
            Keys = ["secret"],
            HeaderName = "X-Brain-Auth",
        };

        Assert.True(
            (
                await AuthenticateAsync(
                    options,
                    header: "secret",
                    headerName: "X-Brain-Auth"
                )
            ).Succeeded
        );
        Assert.True(
            (
                await AuthenticateAsync(
                    options,
                    header: "secret",
                    headerName: "X-Api-Key"
                )
            ).None
        );
    }

    [Fact]
    public async Task Custom_validator_replaces_the_key_match()
    {
        ApiKeyAuthenticationOptions options = new()
        {
            Keys = ["ignored"],
            Validator = key =>
                key == "open"
                    ? new ClaimsPrincipal(new ClaimsIdentity("ApiKey"))
                    : null,
        };

        Assert.True(
            (await AuthenticateAsync(options, header: "open")).Succeeded
        );
        Assert.False(
            (await AuthenticateAsync(options, header: "ignored")).Succeeded
        );
    }

    [Fact]
    public async Task Resolver_has_precedence_and_emits_stable_identity_and_scope_claims()
    {
        ApiKeyAuthenticationOptions options = new()
        {
            Keys = ["legacy"],
            Validator = _ =>
                throw new InvalidOperationException("validator must not run"),
        };
        StaticResolver resolver = new(key =>
            key == "resolved"
                ? new ApiKeyIdentity(
                    "consumer-1",
                    "Mirror",
                    "key-1",
                    ["sport:football:read"]
                )
                : null
        );

        AuthenticateResult result = await AuthenticateAsync(
            options,
            "resolved",
            resolver: resolver
        );

        Assert.True(result.Succeeded);
        Assert.Equal(
            "consumer-1",
            result.Principal?.FindFirstValue(FabricatorsClaimTypes.ConsumerId)
        );
        Assert.Equal(
            "Mirror",
            result.Principal?.FindFirstValue(FabricatorsClaimTypes.ConsumerName)
        );
        Assert.Equal(
            "key-1",
            result.Principal?.FindFirstValue(FabricatorsClaimTypes.KeyId)
        );
        Assert.Equal(
            "sport:football:read",
            result.Principal?.FindFirstValue(FabricatorsClaimTypes.Scope)
        );
    }

    [Fact]
    public async Task Resolver_rejection_does_not_fall_through_to_legacy_keys()
    {
        ApiKeyAuthenticationOptions options = new() { Keys = ["legacy"] };

        AuthenticateResult result = await AuthenticateAsync(
            options,
            "legacy",
            resolver: new StaticResolver(_ => null)
        );

        Assert.False(result.Succeeded);
    }

    [Fact]
    public async Task Multiple_or_oversized_header_values_are_rejected_before_resolution()
    {
        ApiKeyAuthenticationOptions options = new() { MaximumKeyLength = 5 };
        StaticResolver resolver = new(_ =>
            throw new InvalidOperationException("resolver must not run")
        );
        (
            ApiKeyAuthenticationHandler multiHandler,
            DefaultHttpContext multiContext
        ) = CreateHandler(options, resolver);
        multiContext.Request.Headers[ApiKeyDefaults.HeaderName] =
            new StringValues(["one", "two"]);
        (
            ApiKeyAuthenticationHandler longHandler,
            DefaultHttpContext longContext
        ) = CreateHandler(options, resolver);
        longContext.Request.Headers[ApiKeyDefaults.HeaderName] = "too-long";

        Assert.False((await multiHandler.AuthenticateAsync()).Succeeded);
        Assert.False((await longHandler.AuthenticateAsync()).Succeeded);
    }

    [Theory]
    [InlineData(
        false,
        StatusCodes.Status401Unauthorized,
        "Authentication.Unauthorized"
    )]
    [InlineData(
        true,
        StatusCodes.Status403Forbidden,
        "Authorization.Forbidden"
    )]
    public async Task Challenge_and_forbidden_write_result_envelopes(
        bool forbidden,
        int expectedStatus,
        string expectedCode
    )
    {
        (ApiKeyAuthenticationHandler handler, DefaultHttpContext context) =
            CreateHandler(new ApiKeyAuthenticationOptions(), resolver: null);

        if (forbidden)
        {
            await handler.ForbidAsync(new AuthenticationProperties());
        }
        else
        {
            await handler.ChallengeAsync(new AuthenticationProperties());
        }

        context.Response.Body.Position = 0;
        using JsonDocument json = await JsonDocument.ParseAsync(
            context.Response.Body
        );
        Assert.Equal(expectedStatus, context.Response.StatusCode);
        if (!forbidden)
        {
            Assert.Equal(
                ApiKeyDefaults.AuthenticationScheme,
                context.Response.Headers.WWWAuthenticate
            );
        }
        Assert.False(json.RootElement.GetProperty("isSuccess").GetBoolean());
        Assert.Equal(
            expectedCode,
            json.RootElement.GetProperty("error")
                .GetProperty("code")
                .GetString()
        );
    }

    private static async Task<AuthenticateResult> AuthenticateAsync(
        ApiKeyAuthenticationOptions options,
        string? header,
        string headerName = ApiKeyDefaults.HeaderName,
        IApiKeyResolver? resolver = null
    )
    {
        (ApiKeyAuthenticationHandler handler, DefaultHttpContext context) =
            CreateHandler(options, resolver);
        if (header is not null)
        {
            context.Request.Headers[headerName] = header;
        }

        return await handler.AuthenticateAsync();
    }

    private static (
        ApiKeyAuthenticationHandler Handler,
        DefaultHttpContext Context
    ) CreateHandler(
        ApiKeyAuthenticationOptions options,
        IApiKeyResolver? resolver
    )
    {
        ApiKeyAuthenticationHandler handler = resolver is null
            ? new ApiKeyAuthenticationHandler(
                new StaticOptionsMonitor(options),
                NullLoggerFactory.Instance,
                UrlEncoder.Default
            )
            : new ApiKeyAuthenticationHandler(
                new StaticOptionsMonitor(options),
                NullLoggerFactory.Instance,
                UrlEncoder.Default,
                resolver
            );

        DefaultHttpContext context = new()
        {
            RequestServices = new ServiceCollection()
                .AddOptions()
                .BuildServiceProvider(),
        };
        context.Response.Body = new MemoryStream();

        AuthenticationScheme scheme = new(
            ApiKeyDefaults.AuthenticationScheme,
            null,
            typeof(ApiKeyAuthenticationHandler)
        );
        handler.InitializeAsync(scheme, context).GetAwaiter().GetResult();
        return (handler, context);
    }

    private sealed class StaticOptionsMonitor(
        ApiKeyAuthenticationOptions options
    ) : IOptionsMonitor<ApiKeyAuthenticationOptions>
    {
        public ApiKeyAuthenticationOptions CurrentValue => options;

        public ApiKeyAuthenticationOptions Get(string? name) => options;

        public IDisposable? OnChange(
            Action<ApiKeyAuthenticationOptions, string?> listener
        ) => null;
    }

    private sealed class StaticResolver(Func<string, ApiKeyIdentity?> resolve)
        : IApiKeyResolver
    {
        public ApiKeyIdentity? Resolve(string presentedKey) =>
            resolve(presentedKey);
    }
}
