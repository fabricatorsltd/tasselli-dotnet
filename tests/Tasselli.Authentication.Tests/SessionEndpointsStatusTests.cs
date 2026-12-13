using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// The status table of the session routes' error writer, which is private:
// reached by reflection so every route's list is checked without a host.
public sealed class SessionEndpointsStatusTests
{
    private static readonly MethodInfo Handle =
        typeof(SessionEndpoints).GetMethod(
            "HandleAsync",
            BindingFlags.NonPublic | BindingFlags.Static
        )!;

    [Theory]
    [InlineData(
        "Authentication.AccessPolicyUnavailable",
        503,
        "The access policy is unavailable; try again later."
    )]
    [InlineData(
        "Authentication.InvalidNetworkZone",
        400,
        "The network zone is not valid."
    )]
    [InlineData(
        "Authentication.InvalidAccessRule",
        400,
        "The access rule is not valid."
    )]
    [InlineData(
        "Authentication.AccessDenied",
        403,
        "The request is not allowed."
    )]
    [InlineData(
        "Authentication.CompletionLimit",
        409,
        "The request conflicts with the current factors."
    )]
    public void Identity_routes_describe_the_access_codes(
        string code,
        int status,
        string description
    )
    {
        var described = (Error?)
            typeof(IdentityEndpoints)
                .GetMethod(
                    "Describe",
                    BindingFlags.NonPublic | BindingFlags.Static
                )!
                .Invoke(null, [new StrongAuthenticationException(code)]);

        Assert.NotNull(described);
        Assert.Equal(code, described.Code);
        Assert.Equal(status, ErrorHttpStatus.Resolve(described));
        Assert.Equal(description, described.Description);
    }

    [Theory]
    [InlineData("Authentication.AccessPolicyUnavailable", 503)]
    [InlineData("Authentication.AccessDenied", 401)]
    [InlineData("Authentication.MfaSetupRequired", 401)]
    [InlineData("Authentication.SessionRestricted", 403)]
    [InlineData("Authentication.ElevationUnavailable", 403)]
    [InlineData("Authentication.RevocationDenied", 403)]
    [InlineData("Authentication.InvalidSession", 401)]
    [InlineData("Authentication.RefreshConflict", 409)]
    [InlineData("Authentication.InvalidLoginInformation", 400)]
    public async Task A_route_without_lists_keeps_its_current_answers(
        string code,
        int status
    )
    {
        Assert.Equal((status, code), await RunAsync(code));
    }

    [Theory]
    [InlineData("Authentication.AccessDenied", 403)]
    [InlineData("Authentication.MfaSetupRequired", 403)]
    [InlineData("Authentication.InvalidSession", 401)]
    [InlineData("Authentication.AccessPolicyUnavailable", 503)]
    public async Task A_forbidden_list_answers_403_for_its_codes_only(
        string code,
        int status
    )
    {
        Assert.Equal(
            (status, code),
            await RunAsync(
                code,
                forbidden:
                [
                    "Authentication.AccessDenied",
                    "Authentication.MfaSetupRequired",
                ]
            )
        );
    }

    [Fact]
    public async Task The_503_does_not_depend_on_any_list()
    {
        Assert.Equal(
            (503, "Authentication.AccessPolicyUnavailable"),
            await RunAsync(
                "Authentication.AccessPolicyUnavailable",
                badRequest: ["Authentication.AccessPolicyUnavailable"],
                conflict: ["Authentication.AccessPolicyUnavailable"],
                forbidden: ["Authentication.AccessPolicyUnavailable"]
            )
        );
    }

    [Fact]
    public async Task Every_answer_is_not_stored()
    {
        DefaultHttpContext http = new();

        await (Task<IResult>)
            Handle.Invoke(
                null,
                [
                    http,
                    (Func<Task<IResult>>)(() => Task.FromResult(Results.Ok())),
                    null,
                    null,
                    null,
                ]
            )!;

        Assert.Equal("no-store", http.Response.Headers.CacheControl.ToString());
    }

    private static async Task<(int Status, string Code)> RunAsync(
        string code,
        string[]? badRequest = null,
        string[]? conflict = null,
        string[]? forbidden = null
    )
    {
        DefaultHttpContext http = new()
        {
            RequestServices = new ServiceCollection()
                .AddLogging()
                .BuildServiceProvider(),
        };
        http.Response.Body = new MemoryStream();
        Func<Task<IResult>> action = () =>
            throw new StrongAuthenticationException(code);
        var task =
            (Task<IResult>)
                Handle.Invoke(
                    null,
                    [http, action, badRequest, conflict, forbidden]
                )!;
        IResult result = await task;
        await result.ExecuteAsync(http);
        http.Response.Body.Position = 0;
        using JsonDocument body = await JsonDocument.ParseAsync(
            http.Response.Body
        );
        return (
            http.Response.StatusCode,
            body.RootElement.GetProperty("code").GetString()!
        );
    }
}
