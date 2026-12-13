using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using static Tasselli.Integrations.Tests.RememberedFactorHttpTests;

namespace Tasselli.Integrations.Tests;

// RFC 0002 relaxations are opt-in at startup: a host without AddTasselliAccess,
// or with it and without RememberedFactor, ZoneStepUp and
// AllowTenantRelaxation, sees no new route, header, wire member or row.
public sealed class RelaxationsOptInHttpTests
{
    private static readonly string[] NewMembers =
    [
        "rememberFactorOffered",
        "rememberFactorScope",
        "rememberedFactor",
    ];

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheRelaxationRoutesAreNotMapped(bool access)
    {
        await using LoginHost host = await StartAsync(access);

        string[] patterns =
        [
            .. host
                .App.Services.GetRequiredService<EndpointDataSource>()
                .Endpoints.OfType<RouteEndpoint>()
                .Select(route => route.RoutePattern.RawText ?? ""),
        ];

        Assert.DoesNotContain(patterns, pattern =>
            pattern.Contains("remembered-factors", StringComparison.Ordinal)
            || pattern.Contains("tenant-settings", StringComparison.Ordinal)
        );
        // The access routes are there when access is: the check looks.
        Assert.Equal(
            access,
            patterns.Any(pattern =>
                pattern.EndsWith("/access/zones", StringComparison.Ordinal)
            )
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheCorsPreflightDoesNotAllowTheRememberedFactorHeader(
        bool access
    )
    {
        await using LoginHost host = await StartAsync(access);
        // The identity policy; the login profile routes use the session
        // policies, which allow any header since before RFC 0002.
        using var request = new HttpRequestMessage(
            HttpMethod.Options,
            LoginHost.Origin + Identity + "/state"
        );
        request.Headers.Add("Origin", LoginHost.Origin);
        request.Headers.Add("Access-Control-Request-Method", "GET");
        request.Headers.Add("Access-Control-Request-Headers", Header);

        using HttpResponseMessage response = await host.Client.SendAsync(
            request
        );

        string headers = response.Headers.TryGetValues(
            "Access-Control-Allow-Headers",
            out IEnumerable<string>? values
        )
            ? string.Join(',', values)
            : "";
        Assert.DoesNotContain(
            Header,
            headers,
            StringComparison.OrdinalIgnoreCase
        );
    }

    [Theory]
    [InlineData(false, SessionProfile.Native)]
    [InlineData(false, SessionProfile.Browser)]
    [InlineData(true, SessionProfile.Native)]
    [InlineData(true, SessionProfile.Browser)]
    public async Task LoginRefreshAndStateCarryNoRelaxationMember(
        bool access,
        SessionProfile profile
    )
    {
        await using LoginHost host = await StartAsync(access);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(profile);
        host.F.Clock.Advance(TimeSpan.FromSeconds(31));

        string prompt = await TextAsync(await client.LoginAsync());
        string continuation = Parse(prompt)
            .GetProperty("value")
            .GetProperty("continuation")
            .GetString()!;
        // Asking to remember is ignored where nothing can be remembered.
        using HttpResponseMessage signed = await client.PostAsync(
            client.Path("/second-factor/totp"),
            new
            {
                continuation,
                code = host.Code(totp),
                requestId = InteractiveSessionService.NewRequestId(),
                rememberFactor = true,
            }
        );
        string body = await TextAsync(signed);
        client.Remember(Parse(body).GetProperty("value"));
        string refresh = await TextAsync(await client.RefreshAsync());
        client.Remember(Parse(refresh));
        string state = await TextAsync(
            await client.SendAsync(Identity + "/state")
        );

        foreach (string text in new[] { prompt, body, refresh, state })
        {
            foreach (string member in NewMembers)
            {
                Assert.DoesNotContain(
                    "\"" + member + "\"",
                    text,
                    StringComparison.Ordinal
                );
            }
            Assert.DoesNotContain(
                "\"relaxations\"",
                text,
                StringComparison.Ordinal
            );
            Assert.DoesNotContain(
                "stepUpZoneId",
                text,
                StringComparison.OrdinalIgnoreCase
            );
        }
        Assert.DoesNotContain(
            signed.Headers.TryGetValues(
                "Set-Cookie",
                out IEnumerable<string>? cookies
            )
                ? cookies
                : [],
            value =>
                value.StartsWith(
                    RememberedFactorHttpTests.Cookie,
                    StringComparison.Ordinal
                )
        );
        // Without access the state has no access member at all.
        Assert.Equal(
            access,
            Parse(state).GetProperty("value").TryGetProperty("access", out _)
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RevokingSessionsWritesNoRememberedFactorRevocation(
        bool access
    )
    {
        await using LoginHost host = await StartAsync(access);
        string totp = await host.SeedFactorsAsync();
        LoginClient first = await SignInAsync(host, totp);
        LoginClient second = await SignInAsync(host, totp);

        using (
            HttpResponseMessage others = await first.PostAsync(
                "/auth/session/native/revoke-others",
                new { }
            )
        )
        {
            Assert.Equal(HttpStatusCode.NoContent, others.StatusCode);
        }
        using (HttpResponseMessage gone = await second.RefreshAsync())
        {
            Assert.Equal(HttpStatusCode.Unauthorized, gone.StatusCode);
        }
        using (
            HttpResponseMessage all = await first.PostAsync(
                "/auth/session/native/revoke-all",
                new { }
            )
        )
        {
            Assert.Equal(HttpStatusCode.NoContent, all.StatusCode);
        }

        await using PasswordContext read = host.F.Factory.CreateDbContext();
        Assert.False(await read.Set<RememberedFactorRecord>().AnyAsync());
        Assert.False(
            await read.Set<AuthenticationAuditAccessRecord>()
                .AnyAsync(row => row.Kind.StartsWith("remembered"))
        );
    }

    // ---- Support ----------------------------------------------------------

    // access: AddTasselliAccess with host zones, tenant zones and the access
    // routes, and none of RememberedFactor, ZoneStepUp and
    // AllowTenantRelaxation.
    private static Task<LoginHost> StartAsync(bool access) =>
        LoginHost.StartAsync(
            services: collection =>
            {
                if (!access)
                {
                    return;
                }
                collection.AddSingleton<IStartupFilter>(
                    new AccessPeerFilter(new() { Address = Inside })
                );
                collection.AddScoped<IAccessPolicyStore, NoAccessStore>();
                collection.AddSingleton<IAccessTenantSnapshots, NoTenants>();
                collection.AddTasselliAccess(options =>
                {
                    options.AddressSource = ClientAddressSource.SocketPeer;
                    options.HostZones =
                    [
                        new NetworkZone(
                            "office",
                            "Office",
                            ["198.51.100.0/24"]
                        ),
                    ];
                    options.AllowTenantZones = true;
                    options.AuthorizeHostAdmin = (_, _) =>
                        ValueTask.FromResult(false);
                    options.AuthorizeTenantAdmin = (_, _, _) =>
                        ValueTask.FromResult(false);
                });
            },
            map: app =>
            {
                if (access)
                {
                    app.MapTasselliAccess();
                }
            }
        );

    private static async Task<LoginClient> SignInAsync(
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

    private static JsonElement Parse(string text)
    {
        using var json = JsonDocument.Parse(text);
        return json.RootElement.Clone();
    }

    private static async Task<string> TextAsync(HttpResponseMessage response)
    {
        using (response)
        {
            string text = await response.Content.ReadAsStringAsync();
            Assert.True(response.IsSuccessStatusCode, text);
            return text;
        }
    }

    // No tenant has a policy: enough for the tenant routes to be mapped.
    private sealed class NoTenants : IAccessTenantSnapshots
    {
        public ValueTask<AccessTenantSnapshot?> GetAsync(
            string tenantId,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult<AccessTenantSnapshot?>(null);
    }
}
