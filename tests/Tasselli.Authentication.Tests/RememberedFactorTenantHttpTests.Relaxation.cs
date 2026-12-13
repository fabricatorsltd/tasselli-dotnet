using System.Net;
using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using static Tasselli.Integrations.Tests.RememberedFactorHttpTests;

namespace Tasselli.Integrations.Tests;

// The counters are process wide, so the tests of this class run alone.
[Collection(AccessMetricsCollection.Name)]
public sealed partial class RememberedFactorTenantHttpTests
{
    private const string Rejected =
        "relaxation=remembered_factor,result=rejected";

    // ---- Refresh, in detail -----------------------------------------------

    [Fact]
    public async Task ARefreshEndsASessionWhoseZoneWasEditedAfterItsGrantAndCountsIt()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(peer, []);
        string totp = await host.SeedFactorsAsync();
        LoginClient remembered = await RememberedSessionAsync(host, totp);
        using RelaxationCounters counters = new();
        // Still holds the address, no longer the ranges the grant was for.
        EditZone(host);

        using HttpResponseMessage ended = await remembered.RefreshAsync();

        Assert.Equal(
            "Authentication.MfaLoginRequired",
            await CodeAsync(ended, HttpStatusCode.Unauthorized)
        );
        await using PasswordContext context = host.F.Factory.CreateDbContext();
        Assert.Equal(
            "policy",
            await context
                .Set<AuthenticationAuditAccessRecord>()
                .Where(row => row.Kind == "remembered-rejected")
                .Select(row => row.Reason!)
                .SingleAsync()
        );
        Assert.Equal(
            1,
            counters.Count(RelaxationCounters.Relaxations, Rejected)
        );
    }

    [Fact]
    public async Task AnAnyNetworkGrantHoldsItsSessionAtARefreshOnlyWhileTheOptionIsOn()
    {
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartTenantsAsync(
            peer,
            [],
            remembered: options =>
            {
                options.AnyNetwork = true;
                options.AcknowledgeAnyNetworkLogin = true;
            }
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient remembered = await RememberedSessionAsync(host, totp);

        using HttpResponseMessage kept = await remembered.RefreshAsync();
        Assert.True(kept.IsSuccessStatusCode);

        host
            .App.Services.GetRequiredService<IOptions<TasselliAccessOptions>>()
            .Value.RememberedFactor!.AnyNetwork = false;
        using HttpResponseMessage ended = await remembered.RefreshAsync();

        Assert.Equal(
            "Authentication.MfaLoginRequired",
            await CodeAsync(ended, HttpStatusCode.Unauthorized)
        );
    }

    [Fact]
    public async Task ARejectionThatCannotBeRecordedStillEndsTheSessionAndIsCounted()
    {
        AccessPeer peer = new() { Address = Inside };
        FlakyRememberedStore flaky = new() { FailRejected = true };
        await using LoginHost host = await StartTenantsAsync(
            peer,
            [],
            more: services => flaky.Register(services)
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient remembered = await RememberedSessionAsync(host, totp);
        peer.Address = Outside;
        using RelaxationCounters counters = new();

        using HttpResponseMessage ended = await remembered.RefreshAsync();

        Assert.Equal(
            "Authentication.MfaLoginRequired",
            await CodeAsync(ended, HttpStatusCode.Unauthorized)
        );
        Assert.Equal(
            1,
            counters.Count(
                RelaxationCounters.AuditErrors,
                "operation=remembered_rejected"
            )
        );
        Assert.Equal(
            1,
            counters.Count(RelaxationCounters.Relaxations, Rejected)
        );
    }

    // ---- What counts as MultiFactor ---------------------------------------

    [Fact]
    public async Task ARememberedSessionPassesAHostEndpointAndOnlyTheTenantsThatOptedIn()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(
            peer,
            ["opted"],
            map: app =>
                app.MapPost("/assured/{id}", (string id) => Results.Ok(id))
                    .RequireTasselliAssurance(
                        AuthenticationAssurance.MultiFactor,
                        TimeSpan.FromHours(1),
                        false,
                        http => (string?)http.Request.RouteValues["id"]
                    )
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient remembered = await RememberedSessionAsync(host, totp);
        LoginClient fresh = await FreshSessionAsync(host, totp);

        // Inside the zone with every decision Allow, a host endpoint sees the
        // MultiFactor the session was admitted with.
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(remembered, "/host"));
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(fresh, "/host"));
        // A tenant that did not opt in sees it as Primary; one that did, not.
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await StatusAsync(remembered, "/assured/ruled")
        );
        Assert.Equal(
            HttpStatusCode.OK,
            await StatusAsync(remembered, "/assured/opted")
        );
        Assert.Equal(
            HttpStatusCode.OK,
            await StatusAsync(fresh, "/assured/ruled")
        );
    }

    // ---- The offer --------------------------------------------------------

    [Fact]
    public async Task ARoleTheOptionExcludesIsNeverIssuedAGrantAndOtherRolesAre()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(
            peer,
            [],
            remembered: options => options.ExcludedRoles = ["vip"]
        );
        string totp = await host.SeedFactorsAsync();
        host.Facts.Principals[host.F.Subject] = new(host.F.Subject, ["vip"]);
        LoginClient excluded = await host.ClientAsync(SessionProfile.Native);

        (_, HttpResponseMessage refused, string without) =
            await LoginRememberingAsync(host, excluded, totp);
        refused.Dispose();

        Assert.DoesNotContain(
            "rememberedFactor",
            without,
            StringComparison.Ordinal
        );
        host.Facts.Principals[host.F.Subject] = new(host.F.Subject, ["member"]);
        LoginClient other = await host.ClientAsync(SessionProfile.Native);

        (_, HttpResponseMessage issued, string with) =
            await LoginRememberingAsync(host, other, totp);
        issued.Dispose();

        Assert.Contains("rememberedFactor", with, StringComparison.Ordinal);
    }

    // ---- /state by tenant -------------------------------------------------

    [Fact]
    public async Task TheStateAdvertisesTheRememberedFactorOnlyForATenantThatOptedIn()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(peer, ["opted"]);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await FreshSessionAsync(host, totp);

        Assert.Equal(
            ["rememberedFactor"],
            await RelaxationsAsync(client, "opted")
        );
        Assert.Empty(await RelaxationsAsync(client, "strict"));
        Assert.Empty(await RelaxationsAsync(client, "ruled"));
        // No tenant, and an empty one, ask the host's own policy.
        Assert.Equal(
            ["rememberedFactor"],
            await RelaxationsAsync(client, null)
        );
        Assert.Equal(["rememberedFactor"], await RelaxationsAsync(client, ""));
    }

    [Fact]
    public async Task TheStateAdvertisesNothingForATenantWhoseOptInCannotBeRead()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(
            peer,
            ["opted"],
            unreadable: true
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await FreshSessionAsync(host, totp);

        Assert.Empty(await RelaxationsAsync(client, "opted"));
    }

    // ---- Support ----------------------------------------------------------

    private static async Task<HttpStatusCode> StatusAsync(
        LoginClient client,
        string path
    )
    {
        using HttpResponseMessage response = await client.PostAsync(
            path,
            new { }
        );
        return response.StatusCode;
    }

    private static async Task<string[]> RelaxationsAsync(
        LoginClient client,
        string? tenantId
    )
    {
        using HttpResponseMessage response = await client.SendAsync(
            Identity
                + "/state"
                + (tenantId is null ? "" : "?tenantId=" + tenantId)
        );
        string body = await response.Content.ReadAsStringAsync();
        Assert.True(response.IsSuccessStatusCode, body);
        using var json = JsonDocument.Parse(body);
        return
        [
            .. json
                .RootElement.GetProperty("value")
                .GetProperty("access")
                .GetProperty("relaxations")
                .EnumerateArray()
                .Select(item => item.GetString()!),
        ];
    }

    // The ranges of the listed zone change under the sessions already
    // admitted, with the same id and still the address of the request.
    private static void EditZone(LoginHost host)
    {
        IServiceProvider services = host.App.Services;
        TasselliAccessOptions options = services
            .GetRequiredService<IOptions<TasselliAccessOptions>>()
            .Value;
        System.Collections.Immutable.ImmutableArray<NetworkZone> was =
            options.HostZones;
        options.HostZones =
        [
            new NetworkZone("office", "Office", ["198.51.100.0/25"]),
        ];
        try
        {
            Assembly assembly = typeof(TasselliAccess).Assembly;
            var snapshot = (AccessPolicySnapshot)
                assembly
                    .GetType(
                        "Tasselli.Authentication.AspNetCore.AccessWiring",
                        true
                    )!
                    .GetMethod(
                        "CreateSnapshot",
                        BindingFlags.Static | BindingFlags.NonPublic
                    )!
                    .Invoke(null, [options, services, false])!;
            Type stateType = assembly.GetType(
                "Tasselli.Authentication.AspNetCore.AccessGateState",
                true
            )!;
            stateType
                .GetField(
                    "<Snapshot>k__BackingField",
                    BindingFlags.Instance | BindingFlags.NonPublic
                )!
                .SetValue(services.GetRequiredService(stateType), snapshot);
        }
        finally
        {
            options.HostZones = was;
        }
    }
}
