using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Fabricators.Kernel.AspNetCore;
using Fabricators.Kernel.Common;
using Fabricators.Kernel.Common.Pagination;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;

namespace Fabricators.Integrations.Tests;

public sealed class PaginationHttpTests
{
    [Theory]
    [InlineData("?page=2&pageSize=5&search=hello", 200, 5, 5)]
    [InlineData("?from=5&to=10", 200, 5, 5)]
    [InlineData("?after=opaque_key&limit=5", 200, -1, 5)]
    [InlineData("?page=1&page=2", 422, 0, 0)]
    [InlineData("?page=1&PAGE=2", 422, 0, 0)]
    [InlineData("?page=1&after=opaque", 422, 0, 0)]
    [InlineData("?pageSize=10&limit=10", 422, 0, 0)]
    [InlineData("?page=", 422, 0, 0)]
    [InlineData("?page=2147483648", 422, 0, 0)]
    [InlineData("?page=-1", 422, 0, 0)]
    [InlineData("?page=%2B1", 422, 0, 0)]
    [InlineData("?page=%201", 422, 0, 0)]
    [InlineData("?from=5", 422, 0, 0)]
    [InlineData("?after=", 422, 0, 0)]
    [InlineData("?after=two%20words", 422, 0, 0)]
    [InlineData("?limit=201", 422, 0, 0)]
    public async Task QueryAdapterValidatesTransportBeforeQueryExecution(
        string query,
        int status,
        int offset,
        int limit
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        await using WebApplication app = builder.Build();
        int executions = 0;
        app.MapGet("/items", (Microsoft.AspNetCore.Http.HttpRequest request) =>
        {
            Result<PaginationRequest> parsed = request.ReadPagination();
            if (parsed.IsFailure)
            {
                return parsed.ToApiResult();
            }
            executions++;
            return Microsoft.AspNetCore.Http.Results.Ok(
                new
                {
                    offset = (parsed.Value as OffsetPaginationRequest)?.Offset
                        ?? -1,
                    parsed.Value.Limit,
                }
            );
        });
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        using HttpResponseMessage response = await client.GetAsync(
            "/items" + query
        );
        Assert.Equal((HttpStatusCode)status, response.StatusCode);
        JsonElement body =
            await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(status == 200 ? 1 : 0, executions);
        if (status == 200)
        {
            Assert.Equal(offset, body.GetProperty("offset").GetInt32());
            Assert.Equal(limit, body.GetProperty("limit").GetInt32());
        }
        else
        {
            Assert.Equal(
                PaginationParser.InvalidRequestCode,
                body.GetProperty("error").GetProperty("code").GetString()
            );
        }
    }
}
