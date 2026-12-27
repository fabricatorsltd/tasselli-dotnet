using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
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

// RFC 0002, Weaker: longer step-up inside a zone, over HTTP: the age an
// endpoint's step-up check accepts for a session whose login, or whose
// elevation window, happened inside a listed zone that the request is inside
// too, and everything that never gets it.
public sealed partial class ZoneStepUpHttpTests
{
    private const string Lab = "192.0.2.77";
    private const string AgeCode = "Authentication.StepUpRequired";

    private static readonly TimeSpan Hour = TimeSpan.FromHours(1);

    // The endpoint marker of the longer age is internal: reached by
    // reflection, as the throttle is.
    private static readonly Type NoZoneType =
        typeof(TasselliAccess).Assembly.GetType(
            "Tasselli.Authentication.AspNetCore.NoZoneStepUp",
            true
        )!;

    private static readonly object NoZone = NoZoneType
        .GetProperty(
            "Instance",
            System.Reflection.BindingFlags.Static
                | System.Reflection.BindingFlags.NonPublic
        )!
        .GetValue(null)!;

    // ---- The longer age ---------------------------------------------------

    [Fact]
    public async Task ASessionOfTheZoneIsGivenTheLongerAgeAndItsRowIsWrittenOnceAnHour()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartZoneAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);

        // Young enough for the normal age: no relaxation, no row.
        await AgeAsync(host, client, TimeSpan.FromMinutes(2));
        Assert.Null(await CodeAsync(client, "/age/hour"));
        Assert.Empty(await RowsAsync(host));

        await AgeAsync(host, client, TimeSpan.FromMinutes(30));
        Assert.Null(await CodeAsync(client, "/age/hour"));
        Assert.Null(await CodeAsync(client, "/age/hour"));
        AuthenticationAuditAccessRecord row = Assert.Single(
            await RowsAsync(host)
        );
        Assert.Equal("office", row.ZoneId);
        Assert.Equal("none", row.Reason);
        Assert.Null(row.TenantId);

        // The next hour writes the next row; the explicit age of an hour
        // still bounds the endpoint that declared it.
        await AgeAsync(host, client, TimeSpan.FromMinutes(61));
        Assert.Equal(AgeCode, await CodeAsync(client, "/age/hour"));
        Assert.Null(await CodeAsync(client, "/age/day"));
        Assert.Equal(2, (await RowsAsync(host)).Length);
    }

    [Fact]
    public async Task TheLongerAgeIsBoundedByItsOwnCeiling()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartZoneAsync(peer, zone: options =>
            options.MaximumAge = TimeSpan.FromMinutes(45)
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);

        await AgeAsync(host, client, TimeSpan.FromMinutes(40));
        Assert.Null(await CodeAsync(client, "/age/day"));
        await AgeAsync(host, client, TimeSpan.FromMinutes(10));
        Assert.Equal(AgeCode, await CodeAsync(client, "/age/day"));
    }

    [Fact]
    public async Task AnExplicitMaximumAgeIsNeverExtended()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartZoneAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);

        await AgeAsync(host, client, TimeSpan.FromMinutes(20));

        Assert.Null(await CodeAsync(client, "/age/hour"));
        // Two minutes, and ten minutes (the StepUpMaximumAge a requirement
        // may equal): their own ages hold.
        Assert.Equal(AgeCode, await CodeAsync(client, "/age/two"));
        Assert.Equal(AgeCode, await CodeAsync(client, "/age/ten"));
        Assert.Single(await RowsAsync(host));
    }

    [Fact]
    public async Task WithoutTheOptionNothingIsRelaxed()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartZoneAsync(
            peer,
            access: options => options.ZoneStepUp = null
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);

        await AgeAsync(host, client, TimeSpan.FromMinutes(20));

        Assert.Equal(AgeCode, await CodeAsync(client, "/age/hour"));
        Assert.Empty(await RowsAsync(host));
    }

    // ---- Where it applies -------------------------------------------------

    [Theory]
    [InlineData(Outside)]
    [InlineData(Lab)]
    public async Task TheLongerAgeIsVoidOutsideTheZoneOfTheLogin(string address)
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartZoneAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);
        await AgeAsync(host, client, TimeSpan.FromMinutes(30));

        // Outside every zone, and inside another listed one: the zone of the
        // login is the one that counts.
        peer.Address = address;
        Assert.Equal(AgeCode, await CodeAsync(client, "/age/hour"));
        peer.Address = Inside;
        Assert.Null(await CodeAsync(client, "/age/hour"));
    }

    [Fact]
    public async Task ALoginOutsideEveryListedZoneRecordsNoZone()
    {
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartZoneAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);
        await AgeAsync(host, client, TimeSpan.FromMinutes(30));

        peer.Address = Inside;

        Assert.Equal(AgeCode, await CodeAsync(client, "/age/hour"));
    }

    [Fact]
    public async Task ALoginInAHostZoneThatIsNotListedRecordsNoZone()
    {
        AccessPeer peer = new() { Address = Lab };
        await using LoginHost host = await StartZoneAsync(peer, zone: options =>
            options.Zones = ["office"]
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);
        await AgeAsync(host, client, TimeSpan.FromMinutes(30));

        // Not at its own address, which is a zone the option does not list,
        // and not in the listed one.
        Assert.Equal(AgeCode, await CodeAsync(client, "/age/hour"));
        peer.Address = Inside;
        Assert.Equal(AgeCode, await CodeAsync(client, "/age/hour"));
    }

    [Fact]
    public async Task ALoginWhoseStepsWereInDifferentZonesRecordsNoZone()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartZoneAsync(peer);
        string totp = await host.SeedFactorsAsync();
        host.F.Clock.Advance(TimeSpan.FromSeconds(31));
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );
        peer.Address = Lab;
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
        await AgeAsync(host, client, TimeSpan.FromMinutes(30));

        Assert.Equal(AgeCode, await CodeAsync(client, "/age/hour"));
        peer.Address = Inside;
        Assert.Equal(AgeCode, await CodeAsync(client, "/age/hour"));
    }

    [Fact]
    public async Task ADiscoverablePasskeyLoginInsideAListedZoneRecordsItsZone()
    {
        AccessPeer peer = new() { Address = Inside };
        var passkeys = new LoginAccessHttpTests.Passkeys();
        await using LoginHost host = await StartZoneAsync(
            peer,
            identity: options => options.LoginMethods |= LoginMethods.Passkey,
            more: services =>
            {
                services.AddSingleton<IPasskeyVerifier>(passkeys);
                services.Configure<StrongAuthenticationOptions>(options =>
                    options.Methods |= StrongAuthenticationMethods.Passkey
                );
            }
        );
        await host.SeedAsync();
        await LoginAccessHttpTests.AddPasskeyAsync(host, passkeys);
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        client.Remember(
            await LoginHost.ValueAsync(
                await LoginAccessHttpTests.PasskeyLoginAsync(client)
            )
        );
        await AgeAsync(host, client, TimeSpan.FromMinutes(30));

        // The assertion is the whole login: its zone is recorded.
        Assert.Null(await CodeAsync(client, "/age/hour"));
        Assert.Equal("office", Assert.Single(await RowsAsync(host)).ZoneId);
        peer.Address = Lab;
        Assert.Equal(AgeCode, await CodeAsync(client, "/age/hour"));
    }

    // ---- Outcomes that are not Allow --------------------------------------

    [Theory]
    [InlineData(AccessOutcome.RequireMultiFactor)]
    [InlineData(AccessOutcome.RequireFreshStepUp)]
    public async Task AnyOutcomeButAllowVoidsTheLongerAge(AccessOutcome outcome)
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartZoneAsync(
            peer,
            access: options =>
                options.HostRules = [
                    new AccessRule("step-up", AccessPoint.StepUp, outcome)
                    {
                        Zone = ZoneCondition.InsideZone,
                        ZoneId = "office",
                        StepUpMaximumAge =
                            outcome == AccessOutcome.RequireFreshStepUp
                                ? TimeSpan.FromMinutes(5)
                                : null,
                    },
                ]
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);
        await AgeAsync(host, client, TimeSpan.FromMinutes(30));

        Assert.Equal(AgeCode, await CodeAsync(client, "/age/hour"));
        Assert.Empty(await RowsAsync(host));
    }

    [Fact]
    public async Task AHostRuleOfAnotherPointLeavesTheLongerAgeAlone()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartZoneAsync(
            peer,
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
        LoginClient client = await SignInAsync(host, totp);
        await AgeAsync(host, client, TimeSpan.FromMinutes(30));

        Assert.Null(await CodeAsync(client, "/age/hour"));
    }

    // ---- Tenants ----------------------------------------------------------

    [Fact]
    public async Task ATenantThatDidNotOptInGetsNoLongerAge()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);
        await AgeAsync(host, client, TimeSpan.FromMinutes(30));

        Assert.Null(await CodeAsync(client, "/age/tenant/opted"));
        Assert.Equal(AgeCode, await CodeAsync(client, "/age/tenant/strict"));
        // The request of the host alone is not held to a tenant.
        Assert.Null(await CodeAsync(client, "/age/hour"));
    }

    [Fact]
    public async Task WithoutAllowTenantRelaxationNoTenantGetsTheLongerAge()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(
            peer,
            relaxation: false
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);
        await AgeAsync(host, client, TimeSpan.FromMinutes(30));

        Assert.Equal(AgeCode, await CodeAsync(client, "/age/tenant/opted"));
    }

    [Fact]
    public async Task AnUnreadableTenantOptInIsNoRelaxation()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(
            peer,
            unreadable: true
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);
        await AgeAsync(host, client, TimeSpan.FromMinutes(30));

        using HttpResponseMessage response = await client.PostAsync(
            "/age/tenant/opted",
            new { }
        );

        Assert.False(response.IsSuccessStatusCode);
    }

    [Fact]
    public async Task TheSelectedContextOfASessionIsHeldToItsTenantOptIn()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);
        await AgeAsync(host, client, TimeSpan.FromMinutes(30));

        // An endpoint that names no tenant is asked in the context the
        // session selected: the one that opted in gives the longer age, the
        // other gives none.
        await SelectContextAsync(host, "strict");
        Assert.Equal(AgeCode, await CodeAsync(client, "/age/context"));
        await SelectContextAsync(host, "opted");
        Assert.Null(await CodeAsync(client, "/age/context"));
        Assert.Equal("opted", Assert.Single(await RowsAsync(host)).TenantId);
    }

    [Theory]
    [InlineData(AccessPoint.StepUp)]
    [InlineData(AccessPoint.TenantEntry)]
    public async Task ATenantRuleThatIsNotAllowVoidsTheLongerAgeEvenInATenantThatOptedIn(
        AccessPoint point
    )
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(
            peer,
            tenantRule: new AccessRule(
                "tenant-mfa",
                point,
                AccessOutcome.RequireMultiFactor
            )
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);
        await AgeAsync(host, client, TimeSpan.FromMinutes(30));

        Assert.Equal(AgeCode, await CodeAsync(client, "/age/tenant/opted"));
        Assert.Empty(await RowsAsync(host));
    }

    [Fact]
    public async Task ARelaxedRowCarriesTheTenantItWasMadeFor()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);
        await AgeAsync(host, client, TimeSpan.FromMinutes(30));

        Assert.Null(await CodeAsync(client, "/age/tenant/opted"));

        Assert.Equal("opted", Assert.Single(await RowsAsync(host)).TenantId);
    }

    // ---- What it never relaxes --------------------------------------------

    [Theory]
    [InlineData("zone")]
    [InlineData("anyNetwork")]
    public async Task ARememberedSessionNeverGetsTheLongerAge(string scope)
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartZoneAsync(
            peer,
            remembered: true,
            access: options =>
                options.RememberedFactor =
                    scope == "zone"
                        ? new()
                        {
                            AcknowledgeWeakerLogin = true,
                            Zones = ["office"],
                        }
                        : new()
                        {
                            AcknowledgeWeakerLogin = true,
                            AnyNetwork = true,
                            AcknowledgeAnyNetworkLogin = true,
                            Zones = ["lab"],
                        }
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient issuing = await host.ClientAsync(SessionProfile.Native);
        (_, HttpResponseMessage first, string body) =
            await LoginRememberingAsync(host, issuing, totp, keep: true);
        first.Dispose();
        using var json = JsonDocument.Parse(body);
        string token = json
            .RootElement.GetProperty("value")
            .GetProperty("rememberedFactor")
            .GetProperty("token")
            .GetString()!;
        await AgeAsync(host, issuing, TimeSpan.FromMinutes(20));
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        client.Headers[Header] = token;
        client.Remember(await LoginHost.ValueAsync(await client.LoginAsync()));
        client.Headers.Remove(Header);

        // Its authentication time is the factor's, twenty minutes old: the
        // session that proved the factor itself gets the longer age, this
        // one never does.
        Assert.Null(await CodeAsync(issuing, "/age/hour"));
        Assert.Equal(AgeCode, await CodeAsync(client, "/age/hour"));
    }

    [Fact]
    public async Task FactorManagementAndRecoveryRegenerationKeepTheNormalAge()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartZoneAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);
        await AgeAsync(host, client, TimeSpan.FromMinutes(30));
        Assert.Null(await CodeAsync(client, "/age/hour"));

        using HttpResponseMessage regenerate = await client.PostAsync(
            Identity + "/factors/recovery-codes",
            new { }
        );

        Assert.Equal(HttpStatusCode.Unauthorized, regenerate.StatusCode);
        Assert.Equal(AgeCode, await ErrorCodeAsync(regenerate));
    }

    [Fact]
    public async Task AnEndpointMarkedNoZoneStepUpNeverGetsTheLongerAge()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartZoneAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);
        await AgeAsync(host, client, TimeSpan.FromMinutes(30));

        Assert.Null(await CodeAsync(client, "/age/hour"));
        Assert.Equal(AgeCode, await CodeAsync(client, "/age/no-zone"));
    }

    [Fact]
    public async Task TheStartOfAnImpersonationIsMarkedNoZoneStepUp()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartZoneAsync(
            peer,
            more: services =>
                services.AddSingleton<IImpersonationAuthorizer>(
                    new NoImpersonation()
                ),
            identity: options => options.Impersonation.Enabled = true,
            map: app => app.MapTasselliImpersonation()
        );

        RouteEndpoint[] starts =
        [
            .. host
                .App.Services.GetRequiredService<EndpointDataSource>()
                .Endpoints.OfType<RouteEndpoint>()
                .Where(endpoint =>
                    endpoint.RoutePattern.RawText!.Contains(
                        "/impersonation/",
                        StringComparison.Ordinal
                    )
                    && !endpoint.RoutePattern.RawText.EndsWith(
                        "/end",
                        StringComparison.Ordinal
                    )
                ),
        ];
        Assert.Equal(2, starts.Length);
        Assert.All(starts, endpoint =>
            Assert.Contains(NoZone, endpoint.Metadata)
        );
        // And only they carry it among the routes of the library.
        Assert.DoesNotContain(
            host.App.Services.GetRequiredService<EndpointDataSource>()
                .Endpoints.Where(endpoint =>
                    endpoint.Metadata.Contains(NoZone)
                ),
            endpoint =>
                endpoint is RouteEndpoint route
                && !route.RoutePattern.RawText!.Contains(
                    "/impersonation/",
                    StringComparison.Ordinal
                )
                && !route.RoutePattern.RawText!.StartsWith(
                    "/age/",
                    StringComparison.Ordinal
                )
        );
    }

    // ---- Elevation windows ------------------------------------------------

    [Fact]
    public async Task AnElevationWindowOpenedInsideAListedZoneGetsTheLongerAge()
    {
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartElevationAsync(peer);
        string totp = await host.SeedFactorsAsync();
        // The session was proved outside every zone; its own age is out.
        LoginClient client = await SignInAsync(host, totp);
        peer.Address = Inside;
        await AgeAsync(host, client, TimeSpan.FromMinutes(20));
        await ElevateAsync(host, client, totp);
        await AgeAsync(host, client, TimeSpan.FromMinutes(7));

        // Seven minutes old against five, and inside the zone it began in.
        Assert.Null(await CodeAsync(client, "/age/elevated"));
        AuthenticationAuditAccessRecord row = Assert.Single(
            await RowsAsync(host)
        );
        Assert.Equal("office", row.ZoneId);
        // Outside the zone, or in another listed one, it is five minutes.
        peer.Address = Outside;
        Assert.Equal(AgeCode, await CodeAsync(client, "/age/elevated"));
        peer.Address = Lab;
        Assert.Equal(AgeCode, await CodeAsync(client, "/age/elevated"));
        // And the endpoint that does not accept an elevation never sees it.
        peer.Address = Inside;
        Assert.Equal(AgeCode, await CodeAsync(client, "/age/hour"));
    }

    [Fact]
    public async Task AnElevationWindowOpenedOutsideTheListedZonesNeverGetsIt()
    {
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartElevationAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);
        await AgeAsync(host, client, TimeSpan.FromMinutes(20));
        await ElevateAsync(host, client, totp);
        await AgeAsync(host, client, TimeSpan.FromMinutes(7));

        peer.Address = Inside;

        Assert.Equal(AgeCode, await CodeAsync(client, "/age/elevated"));
        Assert.Empty(await RowsAsync(host));
    }

    [Fact]
    public async Task TheHostsOwnEvaluatorNeverGetsTheLongerAge()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartZoneAsync(
            peer,
            zone: options => options.MaximumAge = TimeSpan.FromHours(2),
            identity: options =>
            {
                options.StepUpMaximumAge = TimeSpan.FromMinutes(5);
                options.ElevationLifetime = TimeSpan.FromMinutes(15);
            },
            more: services =>
                services.AddScoped<IAccessPolicyEvaluator, AllowEverything>()
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);
        await AgeAsync(host, client, TimeSpan.FromMinutes(20));
        await ElevateAsync(host, client, totp);
        await AgeAsync(host, client, TimeSpan.FromMinutes(7));

        // Neither the login nor the window opened inside the zone records
        // one: only the built-in evaluator measures a zone.
        Assert.Equal(AgeCode, await CodeAsync(client, "/age/hour"));
        Assert.Equal(AgeCode, await CodeAsync(client, "/age/elevated"));
        Assert.Empty(await RowsAsync(host));
        Assert.Empty(await RelaxationsAsync(client));
    }

    // ---- The row that could not be written --------------------------------

    [Fact]
    public async Task ARowThatCannotBeWrittenRefusesTheRequestThatReliedOnTheLongerAge()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartZoneAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);
        await AgeAsync(host, client, TimeSpan.FromMinutes(30));
        await using (PasswordContext context = host.F.Factory.CreateDbContext())
        {
            await context.Database.ExecuteSqlRawAsync(
                "DROP TABLE authentication_audit_access"
            );
        }

        using HttpResponseMessage failed = await client.PostAsync(
            "/age/hour",
            new { }
        );

        Assert.Equal(HttpStatusCode.ServiceUnavailable, failed.StatusCode);
        Assert.Equal(
            "Authentication.AccessPolicyUnavailable",
            await ErrorCodeAsync(failed)
        );
    }

    // ---- /state -----------------------------------------------------------

    [Fact]
    public async Task StateAdvertisesTheLongerAgeOnlyWhereItWouldApply()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartZoneAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);

        Assert.Equal(["zoneStepUp"], await RelaxationsAsync(client));
        peer.Address = Outside;
        Assert.Empty(await RelaxationsAsync(client));
        peer.Address = Lab;
        Assert.Empty(await RelaxationsAsync(client));
        // The member is there with the option alone: no remembered factor.
        using JsonDocument state = await StateAsync(client);
        Assert.False(
            state
                .RootElement.GetProperty("value")
                .GetProperty("access")
                .TryGetProperty("rememberedFactor", out _)
        );
    }

    [Fact]
    public async Task StateAdvertisesNothingForASessionWithNoRecordedZone()
    {
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartZoneAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);
        peer.Address = Inside;

        Assert.Empty(await RelaxationsAsync(client));
    }

    [Fact]
    public async Task StateAdvertisesNothingWhenAHostRuleIsNotAllow()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartZoneAsync(
            peer,
            access: options =>
                options.HostRules = [
                    new AccessRule(
                        "step-up",
                        AccessPoint.StepUp,
                        AccessOutcome.RequireMultiFactor
                    ),
                ]
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);

        Assert.Empty(await RelaxationsAsync(client));
    }

    [Fact]
    public async Task StateListsBothRelaxationsInAFixedOrder()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartZoneAsync(
            peer,
            remembered: true
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);

        Assert.Equal(
            ["rememberedFactor", "zoneStepUp"],
            await RelaxationsAsync(client)
        );
    }

    [Fact]
    public async Task StateWithATenantFollowsTheTenantOptIn()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);

        Assert.Equal(["zoneStepUp"], await RelaxationsAsync(client, "opted"));
        Assert.Empty(await RelaxationsAsync(client, "strict"));
    }

    // ---- Support ----------------------------------------------------------

    private static Task<LoginHost> StartZoneAsync(
        AccessPeer peer,
        Action<ZoneStepUpOptions>? zone = null,
        Action<TasselliAccessOptions>? access = null,
        Action<IServiceCollection>? more = null,
        Action<TasselliIdentityOptions>? identity = null,
        Action<WebApplication>? map = null,
        bool remembered = false
    ) =>
        StartAsync(
            peer,
            remembered: remembered,
            access: options =>
            {
                options.HostZones =
                [
                    .. options.HostZones,
                    new NetworkZone("lab", "Lab", ["192.0.2.0/24"]),
                ];
                options.ZoneStepUp = new ZoneStepUpOptions
                {
                    AcknowledgeWeakerStepUp = true,
                    Zones = ["office", "lab"],
                    MaximumAge = TimeSpan.FromHours(6),
                };
                zone?.Invoke(options.ZoneStepUp);
                access?.Invoke(options);
            },
            more: more,
            map: app =>
            {
                MapRoutes(app);
                map?.Invoke(app);
            },
            identity: identity
        );

    private static async Task<LoginHost> StartTenantsAsync(
        AccessPeer peer,
        bool relaxation = true,
        bool unreadable = false,
        AccessRule? tenantRule = null
    )
    {
        LoginHost host = await StartZoneAsync(
            peer,
            access: options =>
            {
                options.AllowTenantZones = true;
                options.AllowTenantRelaxation = relaxation;
                options.AuthorizeTenantAdmin = (_, _, _) =>
                    ValueTask.FromResult(false);
            },
            more: services =>
            {
                services.AddScoped<IAccessTenantSnapshots>(
                    provider => new Tenants(
                        provider.GetRequiredService<AccessPolicySnapshot>(),
                        unreadable,
                        tenantRule
                    )
                );
                services.AddSingleton<ISessionClaimsSource>(new AnyContext());
            }
        );
        host.Facts.Tenants["strict"] = new("strict", []);
        host.Facts.Tenants["opted"] = new("opted", []);
        return host;
    }

    // An elevation lifetime longer than the step-up age, so a window has a
    // life the normal age does not give it.
    private static Task<LoginHost> StartElevationAsync(AccessPeer peer) =>
        StartZoneAsync(
            peer,
            zone: options => options.MaximumAge = TimeSpan.FromHours(2),
            identity: options =>
            {
                options.StepUpMaximumAge = TimeSpan.FromMinutes(5);
                options.ElevationLifetime = TimeSpan.FromMinutes(15);
            }
        );

    private static void MapRoutes(WebApplication app)
    {
        app.MapPost("/age/hour", () => Results.Ok())
            .RequireTasselliAssurance(
                AuthenticationAssurance.MultiFactor,
                Hour
            );
        app.MapPost("/age/elevated", () => Results.Ok())
            .RequireTasselliAssurance(
                AuthenticationAssurance.MultiFactor,
                Hour,
                allowElevation: true
            );
        app.MapPost("/age/day", () => Results.Ok())
            .RequireTasselliAssurance(
                AuthenticationAssurance.MultiFactor,
                TimeSpan.FromDays(1)
            );
        app.MapPost("/age/ten", () => Results.Ok())
            .RequireTasselliAssurance(
                AuthenticationAssurance.MultiFactor,
                TimeSpan.FromMinutes(10)
            );
        app.MapPost("/age/two", () => Results.Ok())
            .RequireTasselliAssurance(
                AuthenticationAssurance.MultiFactor,
                TimeSpan.FromMinutes(2)
            );
        app.MapPost("/age/no-zone", () => Results.Ok())
            .RequireTasselliAssurance(AuthenticationAssurance.MultiFactor, Hour)
            .WithMetadata(NoZone);
        app.MapPost("/age/context", () => Results.Ok())
            .RequireTasselliAssurance(
                AuthenticationAssurance.MultiFactor,
                Hour,
                true,
                _ => null
            );
        app.MapPost("/age/tenant/{id}", (string id) => Results.Ok(id))
            .RequireTasselliAssurance(
                AuthenticationAssurance.MultiFactor,
                Hour,
                true,
                http => (string?)http.Request.RouteValues["id"]
            );
    }

    // A native session that proved a password and a TOTP.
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

    // Selects the context of the only session, as the session-context route
    // stores it.
    private static async Task SelectContextAsync(
        LoginHost host,
        string contextId
    )
    {
        await using PasswordContext context = host.F.Factory.CreateDbContext();
        InteractiveSessionRecord row = await context
            .Set<InteractiveSessionRecord>()
            .SingleAsync();
        row.ContextKey = contextId;
        await context.SaveChangesAsync();
    }

    // Moves the clock, keeps the block snapshot fresh and refreshes, so the
    // access token of the session is current.
    private static async Task AgeAsync(
        LoginHost host,
        LoginClient client,
        TimeSpan by
    )
    {
        host.F.Clock.Advance(by);
        host.App.Services.GetRequiredService<AccessPolicySnapshot>()
            .ReplaceRuntimeBlocks([], host.F.Clock.GetUtcNow());
        await client.RefreshedAsync();
    }

    // The proof of a TOTP step-up, spent on /elevate.
    private static async Task ElevateAsync(
        LoginHost host,
        LoginClient client,
        string totp
    )
    {
        host.F.Clock.Advance(TimeSpan.FromSeconds(31));
        JsonElement challenge = await LoginHost.ValueAsync(
            await client.PostAsync(Identity + "/step-up/totp", new { })
        );
        JsonElement proof = await LoginHost.ValueAsync(
            await client.PostAsync(
                Identity + "/step-up/totp/complete",
                new
                {
                    challengeId = challenge
                        .GetProperty("challengeId")
                        .GetString(),
                    code = host.Code(totp),
                }
            )
        );
        using HttpResponseMessage elevated = await client.PostAsync(
            "/auth/session/native/elevate",
            new { proof = proof.GetProperty("proof").GetString() }
        );
        Assert.True(
            elevated.IsSuccessStatusCode,
            await elevated.Content.ReadAsStringAsync()
        );
    }

    // The error code of the request, or null when it was let through.
    private static async Task<string?> CodeAsync(
        LoginClient client,
        string path
    )
    {
        using HttpResponseMessage response = await client.PostAsync(
            path,
            new { }
        );
        if (response.IsSuccessStatusCode)
        {
            return null;
        }
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        return await ErrorCodeAsync(response);
    }

    private static async Task<string> ErrorCodeAsync(
        HttpResponseMessage response
    )
    {
        using var json = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        JsonElement root = json.RootElement;
        return (
            root.TryGetProperty("error", out JsonElement error) ? error : root
        )
            .GetProperty("code")
            .GetString()!;
    }

    // The relaxed Allow rows of the StepUp point.
    private static async Task<AuthenticationAuditAccessRecord[]> RowsAsync(
        LoginHost host
    )
    {
        await using PasswordContext context = host.F.Factory.CreateDbContext();
        return await context
            .Set<AuthenticationAuditAccessRecord>()
            .Where(row =>
                row.Kind == "evaluated"
                && row.Point == "step_up"
                && row.Outcome == "allow"
            )
            .ToArrayAsync();
    }

    private static async Task<JsonDocument> StateAsync(
        LoginClient client,
        string? tenantId = null
    )
    {
        using HttpResponseMessage response = await client.SendAsync(
            Identity
                + "/state"
                + (tenantId is null ? "" : "?tenantId=" + tenantId)
        );
        string body = await response.Content.ReadAsStringAsync();
        Assert.True(response.IsSuccessStatusCode, body);
        return JsonDocument.Parse(body);
    }

    private static async Task<string[]> RelaxationsAsync(
        LoginClient client,
        string? tenantId = null
    )
    {
        using JsonDocument state = await StateAsync(client, tenantId);
        return
        [
            .. state
                .RootElement.GetProperty("value")
                .GetProperty("access")
                .GetProperty("relaxations")
                .EnumerateArray()
                .Select(item => item.GetString()!),
        ];
    }

    // A claims source that lets the subject select any context.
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

    private sealed class NoImpersonation : IImpersonationAuthorizer
    {
        public Task<ImpersonationGrant?> AuthorizeAsync(
            ImpersonationRequest request,
            CancellationToken cancellationToken
        ) => Task.FromResult<ImpersonationGrant?>(null);
    }

    // A host's own evaluator that lets everything through.
    private sealed class AllowEverything : IAccessPolicyEvaluator
    {
        public ValueTask<AccessDecision> EvaluateAsync(
            AccessRequest request,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult(
                new AccessDecision(
                    AccessOutcome.Allow,
                    null,
                    null,
                    AccessReason.None,
                    null
                )
            );
    }

    // The tenant "opted" accepts relaxations, "strict" does not.
    private sealed class Tenants(
        AccessPolicySnapshot host,
        bool unreadable,
        AccessRule? rule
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
                            tenantId == "opted" && rule is not null
                                ? [rule]
                                : [],
                            null,
                            tenantId == "opted"
                        ),
                        host
                    )
                );
    }
}
