using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The summary columns disagree with the account here: a login follows the
// account.
public sealed class SignInFactorsTests
{
    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ALoginAsksForTheFactorOfTheAccount(SessionProfile profile)
    {
        await using LoginHost host = await LoginHost.StartAsync(
            identity: options => options.Mfa.Required = true
        );
        string secret = await host.SeedFactorsAsync();
        await SummarizeAsync(host, totp: false);
        LoginClient client = await host.ClientAsync(profile);

        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );

        Assert.Equal(
            "secondFactorRequired",
            prompt.GetProperty("status").GetString()
        );
        await SummarizeAsync(host, totp: false);
        JsonElement value = await LoginHost.ValueAsync(
            await client.SecondFactorAsync(
                "totp",
                prompt.GetProperty("continuation").GetString()!,
                host.Code(secret),
                InteractiveSessionService.NewRequestId()
            )
        );
        Assert.Equal("signedIn", value.GetProperty("status").GetString());
        // The subject has a factor, so nothing asks for a setup.
        Assert.False(
            value
                .GetProperty("session")
                .TryGetProperty("restriction", out JsonElement restriction)
                && restriction.ValueKind != JsonValueKind.Null
        );
    }

    [Fact]
    public async Task ALoginAsksForNoFactorTheAccountDoesNotHave()
    {
        await using LoginHost host = await LoginHost.StartAsync();
        await host.SeedAsync();
        await SummarizeAsync(host, totp: true);
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        JsonElement value = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );

        Assert.Equal("signedIn", value.GetProperty("status").GetString());
    }

    private static async Task SummarizeAsync(LoginHost host, bool totp)
    {
        await using PasswordContext context = host.F.Factory.CreateDbContext();
        Assert.Equal(
            1,
            await context
                .Set<AuthenticationAccountRecord>()
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(row => row.HasTotp, (bool?)totp)
                        .SetProperty(row => row.HasRecovery, (bool?)totp)
                )
        );
    }
}
