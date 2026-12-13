using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.EntityFrameworkCore;
using AuditRow = (
    Tasselli.Authentication.EntityFrameworkCore.AuthenticationAuditRecord Event,
    Tasselli.Authentication.EntityFrameworkCore.AuthenticationAuditAccessRecord Detail
);

namespace Tasselli.Integrations.Tests;

// GET and PUT /access/tenant-settings: the tenant's opt-in to host
// relaxations, mapped only with TasselliAccessOptions.AllowTenantRelaxation.
public sealed partial class SessionHttpTests
{
    private static readonly object OptIn = new { acceptRelaxations = true };

    private static readonly object OptOut = new { acceptRelaxations = false };

    [Fact]
    public async Task TheTenantSettingsRoundTripAndAreNotRules()
    {
        await using var host = new HttpFixture();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins(),
            access => access.AllowTenantRelaxation = true
        );
        Caller caller = await AccessAdminAsync(host);

        Assert.False(
            (await OkAsync(Get(caller, Tenant("/tenant-settings"))))
                .GetProperty("acceptRelaxations")
                .GetBoolean()
        );
        Assert.True(
            (await OkAsync(Put(caller, Tenant("/tenant-settings"), OptIn)))
                .GetProperty("acceptRelaxations")
                .GetBoolean()
        );
        Assert.True(
            (await OkAsync(Get(caller, Tenant("/tenant-settings"))))
                .GetProperty("acceptRelaxations")
                .GetBoolean()
        );
        // Another tenant is not opted in by it.
        Assert.False(
            (
                await new AccessStoreReader(store).SettingsAsync("tenant-2")
            ).AcceptRelaxations
        );
        // The reserved row is not a rule or a country list.
        Assert.Single(await store.RuleRowsAsync("settings"));
        Assert.Empty(await store.RuleRowsAsync("rule"));
        Assert.Empty(
            (await OkAsync(Get(caller, Tenant("/rules"))))
                .GetProperty("rules")
                .EnumerateArray()
        );
        Assert.Equal(
            0,
            (await OkAsync(Get(caller, Tenant("/countries"))))
                .GetProperty("denyCountries")
                .GetArrayLength()
        );
        // Its id is not reachable as a rule.
        int events = (await store.EventsAsync()).Count;
        foreach (
            Func<Task<HttpResponseMessage>> call in new Func<
                Task<HttpResponseMessage>
            >[]
            {
                () => Get(caller, Tenant("/rules/%3Asettings")),
                () =>
                    Put(
                        caller,
                        Tenant("/rules/%3Asettings"),
                        new { points = Names("tenantEntry"), outcome = "deny" }
                    ),
                () => Remove(caller, Tenant("/rules/%3Asettings")),
            }
        )
        {
            (HttpStatusCode status, _) = await ReplyAsync(await call());
            Assert.True(
                status is HttpStatusCode.NotFound or HttpStatusCode.BadRequest
            );
        }
        Assert.Equal(events, (await store.EventsAsync()).Count);
        Assert.Equal(
            "{\"acceptRelaxations\":true}",
            Assert.Single(await store.RuleRowsAsync("settings")).RuleJson
        );

        await OkAsync(Put(caller, Tenant("/tenant-settings"), OptOut));
        Assert.Empty(await store.RuleRowsAsync("settings"));
        Assert.False(
            (await OkAsync(Get(caller, Tenant("/tenant-settings"))))
                .GetProperty("acceptRelaxations")
                .GetBoolean()
        );
    }

    [Fact]
    public async Task TheTenantSettingsRoutesAreNotMappedWithoutTheOption()
    {
        await using var host = new HttpFixture();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins()
        );
        Caller caller = await AccessAdminAsync(host);

        Assert.Equal(
            HttpStatusCode.NotFound,
            (await Get(caller, Tenant("/tenant-settings"))).StatusCode
        );
        Assert.Equal(
            HttpStatusCode.NotFound,
            (await Put(caller, Tenant("/tenant-settings"), OptIn)).StatusCode
        );
        Assert.Empty(await store.RuleRowsAsync("settings"));
        Assert.Empty(await store.EventsAsync());
        // The other tenant routes are there.
        await OkAsync(Get(caller, Tenant("/rules")));
    }

    [Fact]
    public async Task TheTenantSettingsStayMappedWithASourceOfTenantZones()
    {
        await using var host = new HttpFixture();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins(),
            access => access.AllowTenantRelaxation = true,
            more: services =>
                services.AddSingleton<IAccessZoneSource>(new SourceStub())
        );
        Caller caller = await AccessAdminAsync(host);

        // The zone routes are gone; the setting is not a zone.
        Assert.Equal(
            HttpStatusCode.NotFound,
            (await Get(caller, Tenant("/zones"))).StatusCode
        );
        await OkAsync(Put(caller, Tenant("/tenant-settings"), OptIn));
        Assert.True(
            (await OkAsync(Get(caller, Tenant("/tenant-settings"))))
                .GetProperty("acceptRelaxations")
                .GetBoolean()
        );
    }

    [Fact]
    public async Task AnotherTenantAndAnUnknownOneAreTheSame403OnTheTenantSettings()
    {
        await using var host = new HttpFixture();
        var admins = new AccessAdmins();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            admins,
            access => access.AllowTenantRelaxation = true
        );
        Caller caller = await AccessAdminAsync(host);
        await OkAsync(Put(caller, Tenant("/tenant-settings"), OptIn));
        int events = (await store.EventsAsync()).Count;

        string?[] descriptions = new string?[2];
        int index = 0;
        // Tenant 2 exists in the product, tenant 9 does not.
        foreach (string other in Names("tenant-2", "tenant-9"))
        {
            foreach (
                Func<Task<HttpResponseMessage>> call in new Func<
                    Task<HttpResponseMessage>
                >[]
                {
                    () => Get(caller, Tenant("/tenant-settings", other)),
                    () => Put(caller, Tenant("/tenant-settings", other), OptIn),
                }
            )
            {
                (HttpStatusCode status, JsonElement root) = await ReplyAsync(
                    await call()
                );
                Assert.Equal(HttpStatusCode.Forbidden, status);
                Assert.Equal(
                    "Authentication.AccessDenied",
                    root.GetProperty("error").GetProperty("code").GetString()
                );
                string? description = root.GetProperty("error")
                    .GetProperty("description")
                    .GetString();
                descriptions[index] ??= description;
                Assert.Equal(descriptions[index], description);
            }
            index++;
        }
        Assert.Equal(descriptions[0], descriptions[1]);
        // A host administrator is not a tenant administrator.
        admins.Tenants.Clear();
        Assert.Equal(
            "Authentication.AccessDenied",
            await RefusedAsync(
                Put(caller, Tenant("/tenant-settings"), OptOut),
                HttpStatusCode.Forbidden
            )
        );
        Assert.Equal(events, (await store.EventsAsync()).Count);
        Assert.Single(await store.RuleRowsAsync("settings"));
    }

    [Fact]
    public async Task AnImpersonatedSessionIsRefusedOnTheTenantSettings()
    {
        await using var host = new HttpFixture();
        var admins = new AccessAdmins();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            admins,
            access => access.AllowTenantRelaxation = true
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );

        foreach (
            Func<Task<HttpResponseMessage>> call in new Func<
                Task<HttpResponseMessage>
            >[]
            {
                () => Get(caller, Tenant("/tenant-settings")),
                () => Put(caller, Tenant("/tenant-settings"), OptIn),
            }
        )
        {
            Assert.Equal(
                (
                    HttpStatusCode.Conflict,
                    ImpersonationActions.AccessAdministration
                ),
                await RefusalAsync(await call())
            );
        }
        Assert.Equal(0, admins.HostCalls);
        Assert.Equal(0, admins.TenantCalls);
        Assert.Empty(await store.RuleRowsAsync("settings"));
        Assert.Empty(await store.EventsAsync());
    }

    [Fact]
    public async Task TheTenantSettingsNeedAFreshMultiFactorAuthentication()
    {
        await using var host = new HttpFixture();
        var admins = new AccessAdmins();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            admins,
            access => access.AllowTenantRelaxation = true
        );

        Caller primary = await Caller.LoginAsync(host, SessionProfile.Native);
        foreach (
            Func<Task<HttpResponseMessage>> call in new Func<
                Task<HttpResponseMessage>
            >[]
            {
                () => Get(primary, Tenant("/tenant-settings")),
                () => Put(primary, Tenant("/tenant-settings"), OptIn),
            }
        )
        {
            Assert.Equal(
                "Authentication.StepUpRequired",
                await RefusedAsync(call(), HttpStatusCode.Unauthorized)
            );
        }
        // The tenant predicate answers once per route before the step-up
        // answer, as on the other tenant routes.
        Assert.Equal(2, admins.TenantCalls);

        Caller caller = await AccessAdminAsync(host);
        await OkAsync(Get(caller, Tenant("/tenant-settings")));
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(6));
        host.App.Services.GetRequiredService<AccessPolicySnapshot>()
            .ReplaceRuntimeBlocks([], host.State.Base.Clock.GetUtcNow());
        await caller.RefreshAsync();
        foreach (
            Func<Task<HttpResponseMessage>> call in new Func<
                Task<HttpResponseMessage>
            >[]
            {
                () => Get(caller, Tenant("/tenant-settings")),
                () => Put(caller, Tenant("/tenant-settings"), OptIn),
            }
        )
        {
            (HttpStatusCode status, _) = await ReplyAsync(await call());
            Assert.Equal(HttpStatusCode.Unauthorized, status);
        }
        Assert.Empty(await store.RuleRowsAsync("settings"));
    }

    [Fact]
    public async Task TheTenantSettingsRefuseABadTenantIdAndABadBody()
    {
        await using var host = new HttpFixture();
        var admins = new AccessAdmins { Tenants = { "tenant-2" } };
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            admins,
            access => access.AllowTenantRelaxation = true
        );
        Caller caller = await AccessAdminAsync(host);
        const string both = "tenant-1&tenantId=tenant-2";

        // No tenantId, an empty one and a repeated one, before any predicate.
        foreach (
            string path in Names(
                AccessRoot + "/tenant-settings",
                AccessRoot + "/tenant-settings?tenantId=",
                Tenant("/tenant-settings", both)
            )
        )
        {
            Assert.Equal(
                "Authentication.InvalidInput",
                await RefusedAsync(Get(caller, path), HttpStatusCode.BadRequest)
            );
            Assert.Equal(
                "Authentication.InvalidInput",
                await RefusedAsync(
                    Put(caller, path, OptIn),
                    HttpStatusCode.BadRequest
                )
            );
        }
        Assert.Equal(0, admins.TenantCalls);

        // A missing member is not "false", and nothing else is a boolean.
        foreach (
            object body in new object[]
            {
                new { },
                new { acceptRelaxations = (bool?)null },
                new { acceptRelaxations = "true" },
                new { acceptRelaxations = 1 },
                new { acceptRelaxations = true, surprise = true },
            }
        )
        {
            Assert.Equal(
                "Authentication.InvalidInput",
                await RefusedAsync(
                    Put(caller, Tenant("/tenant-settings", "tenant-2"), body),
                    HttpStatusCode.BadRequest
                )
            );
        }
        Assert.Empty(await store.RuleRowsAsync("settings"));
        Assert.Empty(await store.EventsAsync());
    }

    [Fact]
    public async Task AnUnavailableStoreAnswers503OnTheTenantSettings()
    {
        await using var host = new HttpFixture();
        FlakyStore? flaky = null;
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins(),
            access => access.AllowTenantRelaxation = true,
            more: services =>
                services.AddSingleton<IAccessPolicyStore>(provider =>
                    flaky = new FlakyStore(
                        provider.GetRequiredService<
                            EfAccessPolicyStore<AccessStoreContext>
                        >()
                    )
                )
        );
        Caller caller = await AccessAdminAsync(host);
        flaky!.Fail = true;

        Assert.Equal(
            "Authentication.AccessPolicyUnavailable",
            await RefusedAsync(
                Get(caller, Tenant("/tenant-settings")),
                HttpStatusCode.ServiceUnavailable
            )
        );
        Assert.Equal(
            "Authentication.AccessPolicyUnavailable",
            await RefusedAsync(
                Put(caller, Tenant("/tenant-settings"), OptIn),
                HttpStatusCode.ServiceUnavailable
            )
        );
        Assert.Empty(await store.RuleRowsAsync("settings"));
    }

    [Fact]
    public async Task OnlyEnablingTheTenantOptInRaisesTheWidenedSignalAndEveryChangeIsAudited()
    {
        await using var host = new HttpFixture();
        var signals = new RecordingSignalWriter();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins(),
            access => access.AllowTenantRelaxation = true,
            more: services =>
                services.AddSingleton<ISecuritySignalWriter>(signals)
        );
        Caller caller = await AccessAdminAsync(host);
        string author = AuthenticationRules.SubjectKey(host.State.Base.Subject);

        // The login of the admin raised its own signals, if any.
        List<SecuritySignal> widened() =>
            [
                .. signals.Signals.Where(item =>
                    item.Rule == SecurityRules.AccessZoneWidened
                ),
            ];
        Assert.Empty(widened());
        await OkAsync(Put(caller, Tenant("/tenant-settings"), OptOut));
        Assert.Empty(widened());

        await OkAsync(Put(caller, Tenant("/tenant-settings"), OptIn));
        SecuritySignal signal = Assert.Single(widened());
        Assert.Equal("tasselli.access.zone.widened", signal.Rule);
        Assert.Equal("t:tenant-1", signal.PlacementKey);
        Assert.Equal(author, signal.ActorKey);

        // The same value again is no change: no signal and no audit row.
        await OkAsync(Put(caller, Tenant("/tenant-settings"), OptIn));
        await OkAsync(Put(caller, Tenant("/tenant-settings"), OptOut));
        Assert.Single(widened());

        List<AuditRow> rows = await store.EventsAsync(
            "Authentication.AccessRuleChanged"
        );
        Assert.Equal(2, rows.Count);
        foreach (AuditRow row in rows)
        {
            Assert.Equal(":settings", row.Detail.RuleId);
            Assert.Contains(
                author,
                row.Detail.Change,
                StringComparison.Ordinal
            );
        }
    }

    private sealed class AccessStoreReader(AccessStoreFixture store)
    {
        public Task<AccessTenantSettings> SettingsAsync(string tenantId) =>
            store.Store().GetTenantSettingsAsync(tenantId, default);
    }
}
