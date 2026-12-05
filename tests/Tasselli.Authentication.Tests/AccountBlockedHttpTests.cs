using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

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
            services.AddTasselliIdentity(_ => { }, passwords: false);
        }
        else
        {
            services.AddTasselliPasswords();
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
        new ServiceCollection().AddTasselliPasswords();
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        await using WebApplication app = builder.Build();
        app.UseTasselliExceptionHandler();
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
