using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Tasselli.Application.Scoping;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;
using Xunit;

namespace Tasselli.Tests;

// RFC 0017: what UseTasselliExceptionHandler answers for each exception.
[Collection(nameof(ErrorHttpStatus))]
public sealed class TenantAccessExceptionTests
{
    public static TheoryData<
        TenantAccessException,
        HttpStatusCode,
        string,
        string?
    > Answers =>
        new()
        {
            {
                new TenantUnknownException(),
                HttpStatusCode.Forbidden,
                "Authentication.AccessDenied",
                null
            },
            {
                new TenantSuspendedException(),
                HttpStatusCode.Forbidden,
                "Tenancy.Suspended",
                null
            },
            {
                new TenantUnavailableException(new TimeoutException("db-7")),
                HttpStatusCode.ServiceUnavailable,
                "Tenancy.Unavailable",
                "5"
            },
            {
                new TenantRequiredException(),
                HttpStatusCode.InternalServerError,
                TasselliExceptionHandler.ErrorCode,
                null
            },
        };

    [Theory]
    [MemberData(nameof(Answers), DisableDiscoveryEnumeration = true)]
    public async Task The_exception_handler_answers_each_exception(
        TenantAccessException exception,
        HttpStatusCode status,
        string code,
        string? retryAfter
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();
        await using WebApplication app = builder.Build();
        app.UseTasselliExceptionHandler();
        app.MapGet("/", string () => throw exception);
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();

        using HttpResponseMessage response = await client.GetAsync(
            new Uri("/", UriKind.Relative)
        );

        Assert.Equal(status, response.StatusCode);
        Assert.Equal(retryAfter, response.Headers.RetryAfter?.ToString());
        string body = await response.Content.ReadAsStringAsync();
        using var json = JsonDocument.Parse(body);
        Assert.Equal(
            code,
            json.RootElement.GetProperty("error")
                .GetProperty("code")
                .GetString()
        );
        Assert.DoesNotContain("db-7", body, StringComparison.Ordinal);
    }

    [Fact]
    public void Only_the_unavailable_tenant_turns_a_retry_into_a_503()
    {
        Assert.Equal(
            503,
            ErrorHttpStatus.Resolve(
                new TenantUnavailableException().ClientError!
            )
        );
        Assert.Equal(
            429,
            ErrorHttpStatus.Resolve(
                new RetryAfterError("Tenancy.Other", "Wait.", 5)
            )
        );
        Assert.Null(new TenantRequiredException().ClientError);
        Assert.Null(new TenantRequiredException().RetryAfterSeconds);
    }
}
