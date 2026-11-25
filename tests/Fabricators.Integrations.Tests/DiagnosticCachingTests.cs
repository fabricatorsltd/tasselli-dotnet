using System.Net;
using Fabricators.Observability.AspNetCore;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Hosting;

namespace Fabricators.Integrations.Tests;

public sealed class DiagnosticCachingTests
{
    [Theory]
    [InlineData("public, max-age=3600")]
    [InlineData("private, max-age=60")]
    [InlineData("no-cache")]
    [InlineData("max-age=0")]
    [InlineData("s-maxage=300")]
    public async Task ExplicitCachingIsPreservedWithoutDiagnosticHeaders(
        string policy
    )
    {
        int rendered = 0;
        WebApplicationBuilder builder = Builder();
        await using WebApplication app = builder.Build();
        app.UseRouting();
        app.UseFoundationRequestDiagnosticsWithPolicy(options =>
        {
            options.ExposeInDevelopment = true;
            options.JsonHeaderName = "X-Test-Timing";
            options.JsonPayloadFactory = _ =>
            {
                rendered++;
                return new { duration = 1 };
            };
        });
        app.MapGet("/cacheable", (HttpContext http) =>
        {
            // Endpoint callbacks run before the outer diagnostics callback.
            http.Response.OnStarting(() =>
            {
                http.Response.Headers.CacheControl = policy;
                http.Response.Headers.Vary = "Accept-Language";
                return Task.CompletedTask;
            });
            return "cacheable";
        });
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        using HttpResponseMessage result = await client.GetAsync("/cacheable");
        Assert.Equal(HttpStatusCode.OK, result.StatusCode);
        Assert.Equal(
            System
                .Net.Http.Headers.CacheControlHeaderValue.Parse(policy)
                .ToString(),
            result.Headers.CacheControl!.ToString()
        );
        Assert.Equal("Accept-Language", result.Headers.Vary.Single());
        Assert.False(result.Headers.Contains("Server-Timing"));
        Assert.True(result.Headers.Contains("X-Fabricators-TraceId"));
        Assert.False(result.Headers.Contains("X-Test-Timing"));
        Assert.Equal(0, rendered);
    }

    [Theory]
    [InlineData("ETag", "\"v1\"")]
    [InlineData("Last-Modified", "Tue, 17 Nov 2026 10:00:00 GMT")]
    [InlineData("Expires", "Tue, 17 Nov 2026 12:00:00 GMT")]
    [InlineData("Age", "30")]
    public async Task ExistingValidatorsAndCacheMetadataAreNotMadeUncacheable(
        string name,
        string value
    )
    {
        WebApplicationBuilder builder = Builder();
        await using WebApplication app = builder.Build();
        app.UseRouting();
        app.UseFoundationRequestDiagnosticsWithPolicy(options =>
            options.ExposeInDevelopment = true
        );
        app.MapGet("/asset", (HttpContext http) =>
        {
            http.Response.Headers[name] = value;
            return "asset";
        });
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        using HttpResponseMessage result = await client.GetAsync("/asset");
        Assert.False(result.Headers.Contains("Cache-Control"));
        Assert.False(result.Headers.Contains("Server-Timing"));
    }

    [Fact]
    public async Task ExistingPrivateNoStorePolicyIsNotOverwritten()
    {
        WebApplicationBuilder builder = Builder();
        await using WebApplication app = builder.Build();
        app.UseRouting();
        app.UseFoundationRequestDiagnosticsWithPolicy(options =>
            options.ExposeInDevelopment = true
        );
        app.MapGet("/private", (HttpContext http) =>
        {
            http.Response.Headers.CacheControl = "private, no-store";
            return "private";
        });
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        using HttpResponseMessage result = await client.GetAsync("/private");
        Assert.Equal(
            "no-store, private",
            result.Headers.CacheControl!.ToString()
        );
        Assert.True(result.Headers.Contains("Server-Timing"));
    }

    private static WebApplicationBuilder Builder()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder(
            new WebApplicationOptions
            {
                EnvironmentName = Environments.Development,
            }
        );
        builder.WebHost.UseTestServer();
        return builder;
    }
}
