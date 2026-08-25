using System.Security.Claims;
using System.Text.Encodings.Web;
using Fabricators.Kernel.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace Fabricators.Foundation.Tests;

public sealed class ApiKeyAuthenticationHandlerTests
{
    [Fact]
    public async Task No_header_yields_no_result()
    {
        AuthenticateResult result = await AuthenticateAsync(
            new ApiKeyAuthenticationOptions { Keys = ["secret"] }, header: null);

        Assert.True(result.None);
    }

    [Fact]
    public async Task Wrong_key_fails()
    {
        AuthenticateResult result = await AuthenticateAsync(
            new ApiKeyAuthenticationOptions { Keys = ["secret"] }, header: "nope");

        Assert.False(result.Succeeded);
        Assert.NotNull(result.Failure);
    }

    [Fact]
    public async Task Right_key_succeeds()
    {
        AuthenticateResult result = await AuthenticateAsync(
            new ApiKeyAuthenticationOptions { Keys = ["secret"] }, header: "secret");

        Assert.True(result.Succeeded);
    }

    [Fact]
    public async Task Reads_the_configured_header_name()
    {
        ApiKeyAuthenticationOptions options = new() { Keys = ["secret"], HeaderName = "X-Brain-Auth" };

        Assert.True((await AuthenticateAsync(options, header: "secret", headerName: "X-Brain-Auth")).Succeeded);
        Assert.True((await AuthenticateAsync(options, header: "secret", headerName: "X-Api-Key")).None);
    }

    [Fact]
    public async Task Custom_validator_replaces_the_key_match()
    {
        ApiKeyAuthenticationOptions options = new()
        {
            Keys = ["ignored"],
            Validator = key => key == "open"
                ? new ClaimsPrincipal(new ClaimsIdentity("ApiKey"))
                : null,
        };

        Assert.True((await AuthenticateAsync(options, header: "open")).Succeeded);
        Assert.False((await AuthenticateAsync(options, header: "ignored")).Succeeded);
    }

    private static async Task<AuthenticateResult> AuthenticateAsync(
        ApiKeyAuthenticationOptions options,
        string? header,
        string headerName = ApiKeyDefaults.HeaderName)
    {
        ApiKeyAuthenticationHandler handler = new(
            new StaticOptionsMonitor(options), NullLoggerFactory.Instance, UrlEncoder.Default);

        DefaultHttpContext context = new();
        if (header is not null)
        {
            context.Request.Headers[headerName] = header;
        }

        AuthenticationScheme scheme = new(
            ApiKeyDefaults.AuthenticationScheme, null, typeof(ApiKeyAuthenticationHandler));
        await handler.InitializeAsync(scheme, context);
        return await handler.AuthenticateAsync();
    }

    private sealed class StaticOptionsMonitor(ApiKeyAuthenticationOptions options)
        : IOptionsMonitor<ApiKeyAuthenticationOptions>
    {
        public ApiKeyAuthenticationOptions CurrentValue => options;

        public ApiKeyAuthenticationOptions Get(string? name) => options;

        public IDisposable? OnChange(Action<ApiKeyAuthenticationOptions, string?> listener) => null;
    }
}
