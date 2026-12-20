using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

public sealed class ConditionalRequestHttpTests
{
    [Theory]
    [InlineData(
        "/required/7",
        null,
        428,
        PreconditionRequiredError.DefaultCode
    )]
    [InlineData("/optional/7", null, 200, null)]
    [InlineData("/required/7", "*", 200, null)]
    [InlineData(
        "/required/missing",
        "*",
        412,
        PreconditionFailedError.DefaultCode
    )]
    [InlineData(
        "/required/missing",
        "\"7\"",
        412,
        PreconditionFailedError.DefaultCode
    )]
    [InlineData("/required/7", "\"7\"", 200, null)]
    [InlineData("/optional/7", "\"7\"", 200, null)]
    [InlineData(
        "/required/7",
        "W/\"7\"",
        412,
        PreconditionFailedError.DefaultCode
    )]
    [InlineData(
        "/required/7",
        "\"6\"",
        412,
        PreconditionFailedError.DefaultCode
    )]
    [InlineData(
        "/optional/7",
        "\"6\"",
        412,
        PreconditionFailedError.DefaultCode
    )]
    [InlineData("/required/7", "\"5\", W/\"7\", \"7\"", 200, null)]
    [InlineData(
        "/required/7",
        "\"5\", W/\"7\"",
        412,
        PreconditionFailedError.DefaultCode
    )]
    [InlineData(
        "/required/7",
        "*, \"7\"",
        412,
        PreconditionFailedError.DefaultCode
    )]
    [InlineData("/required/7", "7", 412, PreconditionFailedError.DefaultCode)]
    [InlineData("/required/7", "\"7", 412, PreconditionFailedError.DefaultCode)]
    [InlineData("/required/7", ", ,", 412, PreconditionFailedError.DefaultCode)]
    public async Task IfMatchGuardsTheWriteBeforeItRuns(
        string path,
        string? ifMatch,
        int status,
        string? code
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        await using WebApplication app = builder.Build();
        int writes = 0;
        IResult Write(HttpContext http, string id, bool required)
        {
            Result check = http.Request.CheckIfMatch(
                id == "missing" ? null : id,
                required
            );
            if (check.IsFailure)
            {
                return check.ToApiResult();
            }
            writes++;
            http.Response.SetEntityTag("8");
            return Result.Success().ToApiResult();
        }
        app.MapPut("/required/{id}", (HttpContext http, string id) =>
            Write(http, id, true)
        );
        app.MapPut("/optional/{id}", (HttpContext http, string id) =>
            Write(http, id, false)
        );
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        using var request = new HttpRequestMessage(HttpMethod.Put, path);
        if (ifMatch is not null)
        {
            Assert.True(
                request.Headers.TryAddWithoutValidation("If-Match", ifMatch)
            );
        }
        using HttpResponseMessage response = await client.SendAsync(request);
        Assert.Equal((HttpStatusCode)status, response.StatusCode);
        JsonElement body =
            await response.Content.ReadFromJsonAsync<JsonElement>();
        if (code is null)
        {
            Assert.Equal(1, writes);
            Assert.True(body.GetProperty("isSuccess").GetBoolean());
            Assert.Equal("\"8\"", response.Headers.ETag?.ToString());
        }
        else
        {
            Assert.Equal(0, writes);
            Assert.False(body.GetProperty("isSuccess").GetBoolean());
            Assert.Equal(
                code,
                body.GetProperty("error").GetProperty("code").GetString()
            );
            Assert.False(
                string.IsNullOrEmpty(body.GetProperty("traceId").GetString())
            );
            Assert.Null(response.Headers.ETag);
        }
    }

    [Fact]
    public async Task SeveralIfMatchLinesFormOneList()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        await using WebApplication app = builder.Build();
        app.MapPut("/items", (HttpRequest request) =>
            request.CheckIfMatch("7").ToApiResult()
        );
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        using var request = new HttpRequestMessage(HttpMethod.Put, "/items");
        request.Headers.TryAddWithoutValidation("If-Match", "\"5\"");
        request.Headers.TryAddWithoutValidation("If-Match", "\"7\"");
        using HttpResponseMessage response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }
}
