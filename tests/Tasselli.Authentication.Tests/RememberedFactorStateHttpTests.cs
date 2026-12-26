using System.Net;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using static Tasselli.Integrations.Tests.RememberedFactorHttpTests;

namespace Tasselli.Integrations.Tests;

// RFC 0002, the remembered factor member of /state: when a grant the request
// presents counts as in effect, and what an unreadable or missing store says.
public sealed class RememberedFactorStateHttpTests
{
    [Fact]
    public async Task APresentedGrantIsInEffectUpToTheSecondItExpires()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer, access: options =>
            options.RememberedFactor!.Lifetime = TimeSpan.FromHours(1)
        );
        string totp = await host.SeedFactorsAsync();
        (string token, DateTimeOffset expiresAt) = await IssueAsync(host, totp);
        LoginClient client = await FreshAsync(host, totp);
        client.Headers[Header] = token;
        Assert.True(await ActiveAsync(client));

        // The clock of the host, not the system clock, decides: it is an
        // hour on, to the second, when the grant lapses.
        client.Headers.Remove(Header);
        while (expiresAt - host.F.Clock.GetUtcNow() > TimeSpan.FromMinutes(20))
        {
            await AgeAsync(host, client, TimeSpan.FromMinutes(20));
        }
        await AgeAsync(host, client, expiresAt - host.F.Clock.GetUtcNow());
        client.Headers[Header] = token;

        Assert.Equal(expiresAt, host.F.Clock.GetUtcNow());
        Assert.False(await ActiveAsync(client));
    }

    // A login a remembered factor admits carries the age of that factor and
    // ends with its grant.
    [Fact]
    public async Task TheStateOfARememberedLoginEndsWithTheGrant()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer, access: options =>
            options.RememberedFactor!.Lifetime = TimeSpan.FromHours(1)
        );
        string totp = await host.SeedFactorsAsync();
        (string token, DateTimeOffset expiresAt) = await IssueAsync(host, totp);
        Advance(host, TimeSpan.FromMinutes(10));
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        client.Headers[Header] = token;
        client.Remember(await LoginHost.ValueAsync(await client.LoginAsync()));
        client.Headers.Remove(Header);
        Assert.Equal(expiresAt, await EndsAsync(client));

        while (expiresAt - host.F.Clock.GetUtcNow() > TimeSpan.FromMinutes(20))
        {
            await AgeAsync(host, client, TimeSpan.FromMinutes(20));
        }
        var tick = TimeSpan.FromTicks(1);
        await AgeAsync(
            host,
            client,
            expiresAt - tick - host.F.Clock.GetUtcNow()
        );
        Assert.Equal(expiresAt, await EndsAsync(client));

        host.F.Clock.Advance(tick);
        using HttpResponseMessage state = await client.SendAsync(
            "/auth/identity/state"
        );
        Assert.Equal(HttpStatusCode.Unauthorized, state.StatusCode);
        using HttpResponseMessage refresh = await client.RefreshAsync();
        Assert.False(refresh.IsSuccessStatusCode);
    }

    [Theory]
    [InlineData("credential")]
    [InlineData("security")]
    public async Task AGrantIssuedAtOtherVersionsOfTheAccountIsNotInEffect(
        string version
    )
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);
        string totp = await host.SeedFactorsAsync();
        (string token, _) = await IssueAsync(host, totp);
        LoginClient client = await FreshAsync(host, totp);
        client.Headers[Header] = token;
        Assert.True(await ActiveAsync(client));

        // One of the two versions differs, never both.
        await using (PasswordContext context = host.F.Factory.CreateDbContext())
        {
            await context
                .Set<RememberedFactorRecord>()
                .ExecuteUpdateAsync(update =>
                {
                    if (version == "credential")
                    {
                        update.SetProperty(
                            row => row.CredentialVersion,
                            row => row.CredentialVersion + 1
                        );
                    }
                    else
                    {
                        update.SetProperty(
                            row => row.SecurityVersion,
                            row => row.SecurityVersion + 1
                        );
                    }
                });
        }

        Assert.False(await ActiveAsync(client));
    }

    [Fact]
    public async Task AStoreThatCannotAnswerLeavesTheRememberedFactorInactiveAndTheStateReadable()
    {
        AccessPeer peer = new() { Address = Inside };
        FlakyRememberedStore flaky = new();
        await using LoginHost host = await StartAsync(peer, more: services =>
            flaky.Register(services)
        );
        string totp = await host.SeedFactorsAsync();
        (string token, _) = await IssueAsync(host, totp);
        LoginClient client = await FreshAsync(host, totp);
        client.Headers[Header] = token;
        Assert.True(await ActiveAsync(client));
        flaky.FailFind = true;

        Assert.False(await ActiveAsync(client));
    }

    [Fact]
    public async Task AHostWhoseOptionWasSwitchedOnWithoutAStoreShowsNoRememberedFactor()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(
            peer,
            remembered: false,
            more: services => services.RemoveAll<IRememberedFactorStore>()
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await FreshAsync(host, totp);
        host
            .App.Services.GetRequiredService<IOptions<TasselliAccessOptions>>()
            .Value.RememberedFactor = new()
        {
            AcknowledgeWeakerLogin = true,
            Zones = ["office"],
        };

        Assert.False(await ActiveAsync(client));
    }

    // ---- Support ----------------------------------------------------------

    // A first login that remembers the factor: the secret and its expiry.
    private static async Task<(
        string Token,
        DateTimeOffset ExpiresAt
    )> IssueAsync(LoginHost host, string totp)
    {
        LoginClient issuing = await host.ClientAsync(SessionProfile.Native);
        (_, HttpResponseMessage first, string body) =
            await LoginRememberingAsync(host, issuing, totp);
        first.Dispose();
        using var json = JsonDocument.Parse(body);
        JsonElement grant = json
            .RootElement.GetProperty("value")
            .GetProperty("rememberedFactor");
        return (
            grant.GetProperty("token").GetString()!,
            grant.GetProperty("expiresAt").GetDateTimeOffset()
        );
    }

    // A native session that proved a password and a TOTP and asked for no
    // grant.
    private static async Task<LoginClient> FreshAsync(
        LoginHost host,
        string totp
    )
    {
        host.F.Clock.Advance(TimeSpan.FromSeconds(31));
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );
        client.Remember(
            await LoginHost.ValueAsync(
                await client.SecondFactorAsync(
                    "totp",
                    prompt.GetProperty("continuation").GetString()!,
                    host.Code(totp),
                    InteractiveSessionService.NewRequestId()
                )
            )
        );
        return client;
    }

    // Moves the clock, keeps the block snapshot fresh and refreshes, so the
    // access token of the session is current.
    private static async Task AgeAsync(
        LoginHost host,
        LoginClient client,
        TimeSpan by
    )
    {
        Advance(host, by);
        await client.RefreshedAsync();
    }

    private static void Advance(LoginHost host, TimeSpan by)
    {
        host.F.Clock.Advance(by);
        host.App.Services.GetRequiredService<AccessPolicySnapshot>()
            .ReplaceRuntimeBlocks([], host.F.Clock.GetUtcNow());
    }

    private static async Task<DateTimeOffset> EndsAsync(LoginClient client) =>
        (await StateAsync(client))
            .GetProperty("session")
            .GetProperty("endsAt")
            .GetDateTimeOffset();

    private static async Task<bool> ActiveAsync(LoginClient client) =>
        (await StateAsync(client))
            .GetProperty("access")
            .GetProperty("rememberedFactor")
            .GetProperty("active")
            .GetBoolean();
}
