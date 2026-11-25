using System.Net;
using System.Text.Json;
using Fabricators.Application.Security.Passwords;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;
using Fabricators.Authentication.AspNetCore;
using Fabricators.Kernel.AspNetCore;
using Fabricators.Kernel.Common;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Integrations.Tests;

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class ErrorRegistryCollection
{
    public const string Name = "Process-wide error registry";
}

// Resets the process-wide error registry, so each test fails when the
// registration it covers is removed.
[Collection(ErrorRegistryCollection.Name)]
public sealed class AccountBlockedHttpTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RegistrationLetsAccountBlockedErrorSerialize(bool identity)
    {
        ErrorPolymorphism.Reset();
        var services = new ServiceCollection();
        if (identity)
        {
            services.AddFoundationIdentity(_ => { }, passwords: false);
        }
        else
        {
            services.AddFoundationPasswords();
        }
        JsonSerializerOptions options = new JsonSerializerOptions(
            JsonSerializerDefaults.Web
        ).AddErrorPolymorphism();

        Assert.Equal(
            """{"reason":"suspended","code":"Authentication.AccountBlocked","description":"The account cannot sign in.","type":9}""",
            JsonSerializer.Serialize<Error>(
                new AccountBlockedError("suspended"),
                options
            )
        );
    }

    [Fact]
    public async Task ExceptionHandlerAnswers403WithTheBlockedError()
    {
        ErrorPolymorphism.Reset();
        new ServiceCollection().AddFoundationPasswords();
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        await using WebApplication app = builder.Build();
        app.UseFoundationExceptionHandler();
        app.MapGet("/blocked", IResult () =>
            throw new StrongAuthenticationException(
                "Authentication.AccountBlocked"
            )
        );
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();

        using HttpResponseMessage response = await client.GetAsync("/blocked");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        using var json = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        JsonElement error = json.RootElement.GetProperty("error");
        Assert.Equal(
            "Authentication.AccountBlocked",
            error.GetProperty("code").GetString()
        );
        Assert.True(error.TryGetProperty("reason", out _));
    }
}
