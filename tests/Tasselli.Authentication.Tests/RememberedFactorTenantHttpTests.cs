using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Kernel.AspNetCore;
using static Tasselli.Integrations.Tests.RememberedFactorHttpTests;

namespace Tasselli.Integrations.Tests;

// RFC 0002: a session a remembered factor admitted counts as below
// MultiFactor in a tenant that did not opt in, at the tenant MFA check, and
// is held to its grant at every refresh.
public sealed partial class RememberedFactorTenantHttpTests
{
    private const string Outside = RememberedFactorHttpTests.Outside;

    private static readonly ECDsa Signing = ECDsa.Create(
        ECCurve.NamedCurves.nistP256
    );

    [Fact]
    public async Task ARememberedSessionIsRefusedByTenantMfaUnlessTheTenantOptedIn()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(peer, ["opted"]);
        string totp = await host.SeedFactorsAsync();
        LoginClient remembered = await RememberedSessionAsync(host, totp);
        LoginClient fresh = await FreshSessionAsync(host, totp);

        Assert.Equal(
            "Authentication.MfaLoginRequired",
            await TenantAsync(remembered, "strict", HttpStatusCode.Unauthorized)
        );
        Assert.Null(await TenantAsync(remembered, "opted", HttpStatusCode.OK));
        // The same tenant accepts a session that proved a factor itself.
        Assert.Null(await TenantAsync(fresh, "strict", HttpStatusCode.OK));
    }

    [Fact]
    public async Task WithoutAllowTenantRelaxationEveryTenantRefusesARememberedSession()
    {
        AccessPeer peer = new() { Address = Inside };
        // The tenant stored an opt-in, but the host does not allow it.
        await using LoginHost host = await StartTenantsAsync(
            peer,
            ["opted"],
            relaxation: false
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient remembered = await RememberedSessionAsync(host, totp);

        Assert.Equal(
            "Authentication.MfaLoginRequired",
            await TenantAsync(remembered, "opted", HttpStatusCode.Unauthorized)
        );
    }

    [Fact]
    public async Task AnUnreadableTenantOptInCountsAsNotOptedIn()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(
            peer,
            ["opted"],
            unreadable: true
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient remembered = await RememberedSessionAsync(host, totp);

        string? code = await TenantAsync(
            remembered,
            "opted",
            HttpStatusCode.Unauthorized,
            HttpStatusCode.ServiceUnavailable
        );

        // Below MultiFactor, never trusted: not a pass.
        Assert.NotNull(code);
    }

    // ---- Refresh ----------------------------------------------------------

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ARefreshOutsideTheZoneOfTheGrantEndsTheSessionWhateverTheOutcome(
        bool reevaluate
    )
    {
        AccessPeer peer = new() { Address = Inside };
        var signals = new RecordingSignalWriter();
        await using LoginHost host = await StartTenantsAsync(
            peer,
            [],
            reevaluate: reevaluate,
            more: services =>
                services.AddSingleton<ISecuritySignalWriter>(signals)
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient remembered = await RememberedSessionAsync(host, totp);
        LoginClient fresh = await FreshSessionAsync(host, totp);
        peer.Address = Outside;

        using HttpResponseMessage ended = await remembered.RefreshAsync();
        using HttpResponseMessage kept = await fresh.RefreshAsync();

        Assert.Equal(
            "Authentication.MfaLoginRequired",
            await CodeAsync(ended, HttpStatusCode.Unauthorized)
        );
        Assert.True(kept.IsSuccessStatusCode);
        Assert.Contains(signals.Signals, signal =>
            signal.Rule == SecurityRules.AccessRememberedOutside
        );
        await using PasswordContext context = host.F.Factory.CreateDbContext();
        Assert.Equal(
            "outsideZone",
            await context
                .Set<AuthenticationAuditAccessRecord>()
                .Where(row => row.Kind == "remembered-rejected")
                .Select(row => row.Reason!)
                .SingleAsync()
        );
        // The family is revoked: the refresh token works no more.
        using HttpResponseMessage again = await remembered.RefreshAsync();
        Assert.Equal(HttpStatusCode.Unauthorized, again.StatusCode);
    }

    [Fact]
    public async Task ARefreshInsideTheZoneKeepsARememberedSession()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(peer, []);
        string totp = await host.SeedFactorsAsync();
        LoginClient remembered = await RememberedSessionAsync(host, totp);

        using HttpResponseMessage response = await remembered.RefreshAsync();

        Assert.True(response.IsSuccessStatusCode);
    }

    [Fact]
    public async Task AHostFactorRuleAtRefreshEndsARememberedSessionAndLeavesAFreshOne()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(
            peer,
            [],
            access: options =>
                options.HostRules = [
                    new AccessRule(
                        "refresh-mfa",
                        AccessPoint.Refresh,
                        AccessOutcome.RequireMultiFactor
                    )
                    {
                        Zone = ZoneCondition.InsideZone,
                        ZoneId = "office",
                    },
                ]
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient remembered = await RememberedSessionAsync(host, totp);
        LoginClient fresh = await FreshSessionAsync(host, totp);

        using HttpResponseMessage ended = await remembered.RefreshAsync();
        using HttpResponseMessage kept = await fresh.RefreshAsync();

        Assert.Equal(
            "Authentication.MfaLoginRequired",
            await CodeAsync(ended, HttpStatusCode.Unauthorized)
        );
        Assert.True(kept.IsSuccessStatusCode);
    }

    [Theory]
    [InlineData("revoked")]
    [InlineData("excluded-role")]
    public async Task ARefreshEndsASessionWhoseGrantIsRevokedOrWhoseRoleIsNowExcluded(
        string change
    )
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(
            peer,
            [],
            remembered: options => options.ExcludedRoles = ["vip"]
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient remembered = await RememberedSessionAsync(host, totp);
        if (change == "revoked")
        {
            await host
                .App.Services.GetRequiredService<IRememberedFactorStore>()
                .RevokeAllAsync(host.F.Subject, host.F.Clock.GetUtcNow());
        }
        else
        {
            host.Facts.Principals[host.F.Subject] = new(
                host.F.Subject,
                ["vip"]
            );
        }

        using HttpResponseMessage response = await remembered.RefreshAsync();

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    // ---- The grant bounds the session ---------------------------------------

    [Fact]
    public async Task ARememberedSessionEndsWhenItsGrantExpires()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(
            peer,
            [],
            remembered: options => options.Lifetime = TimeSpan.FromHours(1)
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient issuing = await host.ClientAsync(SessionProfile.Native);
        (_, HttpResponseMessage first, string body) =
            await LoginRememberingAsync(host, issuing, totp);
        first.Dispose();
        using var issued = JsonDocument.Parse(body);
        JsonElement grant = issued
            .RootElement.GetProperty("value")
            .GetProperty("rememberedFactor");
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        client.Headers[Header] = grant.GetProperty("token").GetString()!;

        JsonElement signed = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );

        Assert.Equal(
            grant.GetProperty("expiresAt").GetDateTimeOffset(),
            signed
                .GetProperty("session")
                .GetProperty("absoluteExpiresAt")
                .GetDateTimeOffset()
        );
    }

    [Theory]
    [InlineData("expired")]
    [InlineData("version")]
    public async Task ARefreshEndsASessionWhoseGrantExpiredOrIsAtOtherVersions(
        string change
    )
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(peer, []);
        string totp = await host.SeedFactorsAsync();
        LoginClient remembered = await RememberedSessionAsync(host, totp);
        long now = host.F.Clock.GetUtcNow().UtcTicks;
        await using (PasswordContext context = host.F.Factory.CreateDbContext())
        {
            await context
                .Set<RememberedFactorRecord>()
                .ExecuteUpdateAsync(update =>
                {
                    if (change == "expired")
                    {
                        update.SetProperty(row => row.ExpiresUtcTicks, now);
                    }
                    else
                    {
                        update.SetProperty(
                            row => row.CredentialVersion,
                            row => row.CredentialVersion + 1
                        );
                    }
                });
        }

        using HttpResponseMessage response = await remembered.RefreshAsync();

        Assert.Equal(
            "Authentication.MfaLoginRequired",
            await CodeAsync(response, HttpStatusCode.Unauthorized)
        );
        await using PasswordContext audit = host.F.Factory.CreateDbContext();
        Assert.Equal(
            change,
            await audit
                .Set<AuthenticationAuditAccessRecord>()
                .Where(row => row.Kind == "remembered-rejected")
                .Select(row => row.Reason!)
                .SingleAsync()
        );
    }

    [Fact]
    public async Task SwitchingTheOptionOffEndsRememberedSessionsWithoutReevaluation()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(
            peer,
            [],
            reevaluate: false
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient remembered = await RememberedSessionAsync(host, totp);
        LoginClient fresh = await FreshSessionAsync(host, totp);
        host
            .App.Services.GetRequiredService<IOptions<TasselliAccessOptions>>()
            .Value.RememberedFactor = null;

        using HttpResponseMessage ended = await remembered.RefreshAsync();
        using HttpResponseMessage kept = await fresh.RefreshAsync();

        Assert.Equal(
            "Authentication.MfaLoginRequired",
            await CodeAsync(ended, HttpStatusCode.Unauthorized)
        );
        Assert.True(kept.IsSuccessStatusCode);
    }

    // ---- Any outcome but Allow voids the relaxation -----------------------

    [Fact]
    public async Task AFactorRuleAtTheEntryOfAnOptedInTenantRefusesARememberedSession()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(
            peer,
            ["ruled"],
            tenantRules: [Rule(AccessPoint.TenantEntry)]
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient remembered = await RememberedSessionAsync(host, totp);
        LoginClient fresh = await FreshSessionAsync(host, totp);

        Assert.Equal(
            "Authentication.MfaLoginRequired",
            await TenantAsync(remembered, "ruled", HttpStatusCode.Unauthorized)
        );
        Assert.Null(await TenantAsync(fresh, "ruled", HttpStatusCode.OK));
        // The reason of /state names the rule the entry refuses with.
        Assert.Equal("rule", await ReasonAsync(remembered, "ruled"));
        Assert.Null(await ReasonAsync(fresh, "ruled"));
    }

    [Fact]
    public async Task AFactorRuleAtTheStepUpOfAnOptedInTenantAsksARememberedSessionForAFactor()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(
            peer,
            ["ruled"],
            tenantRules: [Rule(AccessPoint.StepUp)]
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient remembered = await RememberedSessionAsync(host, totp);
        LoginClient fresh = await FreshSessionAsync(host, totp);

        Assert.Equal(
            "Authentication.StepUpRequired",
            await TenantAsync(remembered, "ruled", HttpStatusCode.Unauthorized)
        );
        Assert.Null(await TenantAsync(fresh, "ruled", HttpStatusCode.OK));
    }

    [Fact]
    public async Task AHostFactorRuleAtTheStepUpAsksARememberedSessionForAFactorWithoutATenant()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(
            peer,
            [],
            access: options => options.HostRules = [Rule(AccessPoint.StepUp)]
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient remembered = await RememberedSessionAsync(host, totp);
        LoginClient fresh = await FreshSessionAsync(host, totp);

        using HttpResponseMessage refused = await remembered.PostAsync(
            "/host",
            new { }
        );
        using HttpResponseMessage passed = await fresh.PostAsync(
            "/host",
            new { }
        );

        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        Assert.Equal(HttpStatusCode.OK, passed.StatusCode);
    }

    [Fact]
    public async Task AHostFactorRuleAtTheStepUpAsksARememberedSessionForAFactorInAnOptedInTenant()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(
            peer,
            ["ruled"],
            access: options => options.HostRules = [Rule(AccessPoint.StepUp)]
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient remembered = await RememberedSessionAsync(host, totp);
        LoginClient fresh = await FreshSessionAsync(host, totp);

        Assert.Equal(
            "Authentication.StepUpRequired",
            await TenantAsync(remembered, "ruled", HttpStatusCode.Unauthorized)
        );
        Assert.Null(await TenantAsync(fresh, "ruled", HttpStatusCode.OK));
    }

    [Fact]
    public async Task AFactorRuleAtTheRefreshOfAnOptedInTenantClearsTheContextOfARememberedSession()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(
            peer,
            ["ruled"],
            tenantRules: [Rule(AccessPoint.Refresh)],
            contexts: true
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient remembered = await RememberedSessionAsync(host, totp);
        LoginClient fresh = await FreshSessionAsync(host, totp);
        foreach (LoginClient client in new[] { remembered, fresh })
        {
            using HttpResponseMessage selected = await client.PostAsync(
                Identity + "/session-context",
                new { contextId = "ruled" }
            );
            Assert.True(
                selected.IsSuccessStatusCode,
                await selected.Content.ReadAsStringAsync()
            );
        }

        Assert.Null(await RefreshedContextAsync(remembered));
        Assert.Equal("ruled", await RefreshedContextAsync(fresh));
    }

    // ---- Forgetting devices --------------------------------------------------

    // Both routes are held to the host rules alone: neither a tenant Deny
    // nor a tenant factor rule at StepUp of the selected context keeps a
    // user from forgetting their devices.
    [Theory]
    [InlineData(AccessOutcome.Deny)]
    [InlineData(AccessOutcome.RequireMultiFactor)]
    public async Task ATenantRuleNeverKeepsAUserFromForgettingTheirDevices(
        AccessOutcome outcome
    )
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(
            peer,
            [],
            tenantRules: [new("ruled-step-up", AccessPoint.StepUp, outcome)],
            contexts: true
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient issuing = await host.ClientAsync(SessionProfile.Native);
        (_, HttpResponseMessage first, _) = await LoginRememberingAsync(
            host,
            issuing,
            totp
        );
        first.Dispose();
        LoginClient fresh = await FreshSessionAsync(host, totp);
        using (
            HttpResponseMessage selected = await fresh.PostAsync(
                Identity + "/session-context",
                new { contextId = "ruled" }
            )
        )
        {
            Assert.True(selected.IsSuccessStatusCode);
        }

        using HttpResponseMessage device = await fresh.DeleteAsync(
            Identity + "/remembered-factors"
        );
        using HttpResponseMessage all = await fresh.DeleteAsync(
            Identity + "/remembered-factors/all"
        );

        Assert.Equal(HttpStatusCode.OK, device.StatusCode);
        Assert.Equal(HttpStatusCode.OK, all.StatusCode);
        Assert.Equal(
            1,
            (await LoginHost.ValueAsync(all)).GetProperty("revoked").GetInt32()
        );
    }

    // ---- Support ----------------------------------------------------------

    private static AccessRule Rule(AccessPoint point) =>
        new("needs-factor", point, AccessOutcome.RequireMultiFactor);

    // The access reason of /state for the tenant; null when none.
    private static async Task<string?> ReasonAsync(
        LoginClient client,
        string tenant
    )
    {
        using HttpResponseMessage response = await client.SendAsync(
            Identity + "/state?tenantId=" + tenant
        );
        using var json = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        Assert.True(response.IsSuccessStatusCode);
        JsonElement access = json
            .RootElement.GetProperty("value")
            .GetProperty("access");
        return
            access.TryGetProperty("reason", out JsonElement reason)
            && reason.ValueKind == JsonValueKind.String
            ? reason.GetString()
            : null;
    }

    // Refreshes a native session and reads the context its new assertion
    // carries; null when the refresh cleared it.
    private static async Task<string?> RefreshedContextAsync(LoginClient client)
    {
        using HttpResponseMessage response = await client.RefreshAsync();
        string text = await response.Content.ReadAsStringAsync();
        Assert.True(response.IsSuccessStatusCode, text);
        using var json = JsonDocument.Parse(text);
        client.Remember(json.RootElement.Clone());
        string payload = json
            .RootElement.GetProperty("context")
            .GetString()!
            .Split('.')[1]
            .Replace('-', '+')
            .Replace('_', '/');
        payload = payload.PadRight((payload.Length + 3) / 4 * 4, '=');
        using var claims = JsonDocument.Parse(
            Convert.FromBase64String(payload)
        );
        return claims.RootElement.TryGetProperty("ctx", out JsonElement ctx)
            ? ctx.GetString()
            : null;
    }

    private static async Task<LoginHost> StartTenantsAsync(
        AccessPeer peer,
        string[] opted,
        bool relaxation = true,
        bool reevaluate = true,
        bool unreadable = false,
        Action<TasselliAccessOptions>? access = null,
        Action<RememberedFactorOptions>? remembered = null,
        Action<IServiceCollection>? more = null,
        AccessRule[]? tenantRules = null,
        bool contexts = false,
        Action<WebApplication>? map = null
    )
    {
        LoginHost host = await StartAsync(
            peer,
            access: options =>
            {
                options.AllowTenantZones = true;
                options.AllowTenantRelaxation = relaxation;
                options.ReevaluateOnRefresh = reevaluate;
                options.AuthorizeTenantAdmin = (_, _, _) =>
                    ValueTask.FromResult(false);
                remembered?.Invoke(options.RememberedFactor!);
                access?.Invoke(options);
            },
            more: services =>
            {
                services.AddScoped<IAccessTenantSnapshots>(
                    provider => new Tenants(
                        provider.GetRequiredService<AccessPolicySnapshot>(),
                        opted,
                        unreadable,
                        tenantRules ?? []
                    )
                );
                if (contexts)
                {
                    services.AddSingleton<ISessionClaimsSource>(
                        new AnyContext()
                    );
                    services.AddTasselliSessionAssertions(options =>
                        options.Keys = [
                            new SessionAssertionKey(
                                "k1",
                                Signing.ExportPkcs8PrivateKeyPem()
                            ),
                        ]
                    );
                }
                more?.Invoke(services);
            },
            map: app =>
            {
                if (contexts)
                {
                    app.MapTasselliSessionContext();
                }
                app.MapPost("/host", () => Results.Ok())
                    .RequireTasselliAssurance(
                        AuthenticationAssurance.MultiFactor,
                        TimeSpan.FromHours(1)
                    );
                app.MapPost(
                        "/tenant/{id}",
                        async (HttpContext http, string id) =>
                        {
                            try
                            {
                                await http.RequireTasselliTenantMfaAsync(id);
                                return Results.Ok();
                            }
                            catch (StrongAuthenticationException error)
                                when (error.ClientError is { } client)
                            {
                                return Results.Json(
                                    new { code = client.Code },
                                    statusCode: ErrorHttpStatus.Resolve(client)
                                );
                            }
                        }
                    )
                    .AcceptTasselliStepUp();
                map?.Invoke(app);
            }
        );
        host.Facts.Tenants["ruled"] = new("ruled", []);
        host.Facts.Tenants["strict"] = new("strict", [])
        {
            Mfa = TenantMfaMode.RequiredForEveryone,
        };
        host.Facts.Tenants["opted"] = new("opted", [])
        {
            Mfa = TenantMfaMode.RequiredForEveryone,
        };
        return host;
    }

    // A native session a remembered factor admitted: the grant issued by a
    // first login with a TOTP, presented by the header of a second client.
    private static async Task<LoginClient> RememberedSessionAsync(
        LoginHost host,
        string totp
    )
    {
        LoginClient issuing = await host.ClientAsync(SessionProfile.Native);
        (_, HttpResponseMessage first, string body) =
            await LoginRememberingAsync(host, issuing, totp);
        first.Dispose();
        using var json = JsonDocument.Parse(body);
        string token = json
            .RootElement.GetProperty("value")
            .GetProperty("rememberedFactor")
            .GetProperty("token")
            .GetString()!;
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        client.Headers[Header] = token;
        client.Remember(await LoginHost.ValueAsync(await client.LoginAsync()));
        client.Headers.Remove(Header);
        return client;
    }

    // A native session that proved a factor itself, with no grant asked.
    private static async Task<LoginClient> FreshSessionAsync(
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

    // The error code of the tenant check, or null when it passed.
    private static async Task<string?> TenantAsync(
        LoginClient client,
        string tenant,
        params HttpStatusCode[] expected
    )
    {
        using HttpResponseMessage response = await client.PostAsync(
            "/tenant/" + tenant,
            new { }
        );
        Assert.Contains(response.StatusCode, expected);
        if (response.IsSuccessStatusCode)
        {
            return null;
        }
        using var json = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        return json.RootElement.GetProperty("code").GetString();
    }

    // The refresh routes answer the code at the top or in an envelope.
    private static async Task<string?> CodeAsync(
        HttpResponseMessage response,
        HttpStatusCode status
    )
    {
        Assert.Equal(status, response.StatusCode);
        using var json = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        JsonElement root = json.RootElement;
        return (
            root.TryGetProperty("error", out JsonElement error) ? error : root
        )
            .GetProperty("code")
            .GetString();
    }

    private sealed class AnyContext : ISessionClaimsSource
    {
        public Task<SessionClaims?> GetAsync(
            SessionClaimsRequest request,
            CancellationToken cancellationToken
        ) => Task.FromResult<SessionClaims?>(null);

        public Task<bool> CanSelectContextAsync(
            AuthenticationSubject subject,
            string applicationId,
            string contextId,
            AuthenticationSubject? actor,
            CancellationToken cancellationToken
        ) => Task.FromResult(true);
    }

    private sealed class Tenants(
        AccessPolicySnapshot host,
        string[] opted,
        bool unreadable,
        AccessRule[] rules
    ) : IAccessTenantSnapshots
    {
        public ValueTask<AccessTenantSnapshot?> GetAsync(
            string tenantId,
            CancellationToken cancellationToken
        ) =>
            unreadable
                ? throw new InvalidOperationException("The store is down.")
                : ValueTask.FromResult<AccessTenantSnapshot?>(
                    AccessTenantSnapshot.Create(
                        tenantId,
                        new AccessTenantPolicy(
                            [],
                            [.. rules],
                            null,
                            opted.Contains(tenantId)
                        ),
                        host
                    )
                );
    }
}
