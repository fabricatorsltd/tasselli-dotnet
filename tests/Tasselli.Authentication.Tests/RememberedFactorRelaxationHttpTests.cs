using System.Text.Json;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using static Tasselli.Integrations.Tests.RememberedFactorHttpTests;

namespace Tasselli.Integrations.Tests;

// RFC 0002, the remembered factor: what the DELETE routes count.
// The counters are process wide, so these tests run alone.
[Collection(AccessMetricsCollection.Name)]
public sealed class RememberedFactorRelaxationHttpTests
{
    private const string Revoked =
        "relaxation=remembered_factor,result=revoked";

    // ---- The DELETE routes ------------------------------------------------

    [Fact]
    public async Task ForgettingDevicesCountsOneRevocationForEachGrantRevoked()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient laptop = await host.ClientAsync(SessionProfile.Browser);
        LoginClient phone = await host.ClientAsync(SessionProfile.Browser);
        LoginClient tablet = await host.ClientAsync(SessionProfile.Browser);
        foreach (LoginClient client in new[] { laptop, phone, tablet })
        {
            (_, HttpResponseMessage signed, _) = await LoginRememberingAsync(
                host,
                client,
                totp,
                keep: true
            );
            signed.Dispose();
        }
        using RelaxationCounters counters = new();

        // The device that presents no grant of the user revokes nothing.
        LoginClient stranger = await host.ClientAsync(SessionProfile.Native);
        host.F.Clock.Advance(TimeSpan.FromSeconds(31));
        stranger.Remember(
            await LoginHost.ValueAsync(
                await SecondFactorSessionAsync(host, stranger, totp)
            )
        );
        using (
            HttpResponseMessage none = await stranger.DeleteAsync(
                Identity + "/remembered-factors"
            )
        )
        {
            Assert.Equal(
                0,
                (await LoginHost.ValueAsync(none))
                    .GetProperty("revoked")
                    .GetInt32()
            );
        }
        Assert.Equal(
            0,
            counters.Count(RelaxationCounters.Relaxations, Revoked)
        );

        using (
            HttpResponseMessage one = await laptop.DeleteAsync(
                Identity + "/remembered-factors"
            )
        )
        {
            Assert.Equal(
                1,
                (await LoginHost.ValueAsync(one))
                    .GetProperty("revoked")
                    .GetInt32()
            );
        }
        Assert.Equal(
            1,
            counters.Count(RelaxationCounters.Relaxations, Revoked)
        );

        using (
            HttpResponseMessage all = await phone.DeleteAsync(
                Identity + "/remembered-factors/all"
            )
        )
        {
            Assert.Equal(
                2,
                (await LoginHost.ValueAsync(all))
                    .GetProperty("revoked")
                    .GetInt32()
            );
        }
        Assert.Equal(
            3,
            counters.Count(RelaxationCounters.Relaxations, Revoked)
        );
    }

    // ---- Support ----------------------------------------------------------

    // The second factor of a password login that was just made.
    private static async Task<HttpResponseMessage> SecondFactorSessionAsync(
        LoginHost host,
        LoginClient client,
        string totp
    )
    {
        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );
        return await client.SecondFactorAsync(
            "totp",
            prompt.GetProperty("continuation").GetString()!,
            host.Code(totp),
            InteractiveSessionService.NewRequestId()
        );
    }
}
