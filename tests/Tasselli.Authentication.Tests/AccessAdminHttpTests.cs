using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Data.Common;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// The access administration routes over HTTP, on the real EF store.
public sealed partial class SessionHttpTests
{
    private const string AccessRoot = Identity + "/access";

    private static readonly NetworkZone[] AccessHostZones =
    [
        new("hq", "Headquarters", ["198.51.100.0/24"])
        {
            TenantReferable = true,
        },
        new("secret", "Secret vault", ["192.0.2.0/24"]),
    ];

    [Fact]
    public async Task ATenantAdminWritesReadsAndDeletesZones()
    {
        await using var host = new HttpFixture();
        var admins = new AccessAdmins();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            admins
        );
        Caller caller = await AccessAdminAsync(host);

        JsonElement written = await OkAsync(
            Put(caller, Tenant("/zones/office"), OfficeZone())
        );
        Assert.Equal("office", written.GetProperty("id").GetString());
        Assert.Equal("zone", written.GetProperty("kind").GetString());
        JsonElement deny = await OkAsync(
            Put(
                caller,
                Tenant("/zones/blocked"),
                new
                {
                    displayName = "Blocked",
                    networks = Names("203.0.114.0/24"),
                    kind = "deny",
                }
            )
        );
        Assert.Equal("deny", deny.GetProperty("kind").GetString());

        JsonElement listed = await OkAsync(Get(caller, Tenant("/zones")));
        Assert.Equal(
            ["blocked", "office"],
            listed
                .GetProperty("zones")
                .EnumerateArray()
                .Select(zone => zone.GetProperty("id").GetString())
                .Order()
        );

        await OkAsync(
            Remove(caller, Tenant("/zones/office")),
            HttpStatusCode.NoContent
        );
        Assert.Equal(
            "Authentication.NotFound",
            await RefusedAsync(
                Remove(caller, Tenant("/zones/office")),
                HttpStatusCode.NotFound
            )
        );
        // The store audited each write with the signed-in subject.
        List<(
            AuthenticationAuditRecord Event,
            AuthenticationAuditAccessRecord Detail
        )> events = await store.EventsAsync();
        Assert.Equal(3, events.Count);
        string author = AuthenticationRules.SubjectKey(host.State.Base.Subject);
        Assert.All(events, row =>
            Assert.Contains(author, row.Detail.Change, StringComparison.Ordinal)
        );
    }

    [Fact]
    public async Task ARuleReferencesTheTenantZoneAndBlocksItsDeletion()
    {
        await using var host = new HttpFixture();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins()
        );
        Caller caller = await AccessAdminAsync(host);
        await OkAsync(Put(caller, Tenant("/zones/office"), OfficeZone()));

        JsonElement rule = await OkAsync(
            Put(
                caller,
                Tenant("/rules/mfa-outside"),
                MfaRule("t:tenant-1:office")
            )
        );
        Assert.Equal("mfa-outside", rule.GetProperty("id").GetString());
        Assert.Equal(
            "requireMultiFactor",
            rule.GetProperty("outcome").GetString()
        );
        Assert.Equal("tenantEntry", rule.GetProperty("points")[0].GetString());
        JsonElement read = await OkAsync(
            Get(caller, Tenant("/rules/mfa-outside"))
        );
        Assert.Equal(
            "t:tenant-1:office",
            read.GetProperty("zoneId").GetString()
        );

        // The reference would dangle.
        Assert.Equal(
            "Authentication.InvalidNetworkZone",
            await RefusedAsync(
                Remove(caller, Tenant("/zones/office")),
                HttpStatusCode.BadRequest
            )
        );
        // The countries row is reserved: it never shows among the rules.
        await OkAsync(
            Put(
                caller,
                Tenant("/countries"),
                new
                {
                    denyCountries = Names("KP"),
                    allowOnlyCountries = Array.Empty<string>(),
                }
            )
        );
        JsonElement rules = await OkAsync(Get(caller, Tenant("/rules")));
        Assert.Equal(
            ["mfa-outside"],
            rules
                .GetProperty("rules")
                .EnumerateArray()
                .Select(item => item.GetProperty("id").GetString())
        );
        await OkAsync(
            Remove(caller, Tenant("/rules/mfa-outside")),
            HttpStatusCode.NoContent
        );
        Assert.Equal(
            "Authentication.NotFound",
            await RefusedAsync(
                Get(caller, Tenant("/rules/mfa-outside")),
                HttpStatusCode.NotFound
            )
        );
        await OkAsync(
            Remove(caller, Tenant("/zones/office")),
            HttpStatusCode.NoContent
        );
    }

    [Fact]
    public async Task TenantCountriesRoundTripAndNeedAResolver()
    {
        await using var host = new HttpFixture();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins()
        );
        Caller caller = await AccessAdminAsync(host);

        JsonElement empty = await OkAsync(Get(caller, Tenant("/countries")));
        Assert.Equal(0, empty.GetProperty("denyCountries").GetArrayLength());
        JsonElement put = await OkAsync(
            Put(
                caller,
                Tenant("/countries"),
                new
                {
                    denyCountries = Names("KP"),
                    allowOnlyCountries = Names("IT", "DE"),
                }
            )
        );
        Assert.Equal("KP", put.GetProperty("denyCountries")[0].GetString());
        JsonElement read = await OkAsync(Get(caller, Tenant("/countries")));
        Assert.Equal(
            2,
            read.GetProperty("allowOnlyCountries").GetArrayLength()
        );
        // A member left out would clear a list by accident.
        Assert.Equal(
            "Authentication.InvalidInput",
            await RefusedAsync(
                Put(
                    caller,
                    Tenant("/countries"),
                    new { denyCountries = Names("KP") }
                ),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Equal(
            "Authentication.InvalidAccessRule",
            await RefusedAsync(
                Put(
                    caller,
                    Tenant("/countries"),
                    new
                    {
                        denyCountries = Names("kp"),
                        allowOnlyCountries = Array.Empty<string>(),
                    }
                ),
                HttpStatusCode.BadRequest
            )
        );

        await using var other = new HttpFixture();
        await using AccessStoreFixture bare = await StartAccessAsync(
            other,
            new AccessAdmins(),
            resolver: false
        );
        Caller second = await AccessAdminAsync(other);
        Assert.Equal(
            "Authentication.InvalidAccessRule",
            await RefusedAsync(
                Put(
                    second,
                    Tenant("/countries"),
                    new
                    {
                        denyCountries = Names("KP"),
                        allowOnlyCountries = Array.Empty<string>(),
                    }
                ),
                HttpStatusCode.BadRequest
            )
        );
    }

    [Fact]
    public async Task AHostAdminManagesRuntimeBlocksAndTheAuthorIsTheSession()
    {
        await using var host = new HttpFixture();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins()
        );
        Caller caller = await AccessAdminAsync(host);
        DateTimeOffset expires = host.State.Base.Clock.GetUtcNow().AddDays(7);
        string author = AuthenticationRules.SubjectKey(host.State.Base.Subject);

        JsonElement block = await OkAsync(
            Put(
                caller,
                AccessRoot + "/blocks/stuffing",
                new
                {
                    networks = Names("203.0.113.9"),
                    reason = "Credential stuffing",
                    expiresAt = expires,
                }
            )
        );
        Assert.Equal("stuffing", block.GetProperty("id").GetString());
        // The answer to the write names the author the store wrote.
        Assert.Equal(author, block.GetProperty("author").GetString());
        await OkAsync(
            Put(
                caller,
                AccessRoot + "/blocks/forever",
                new
                {
                    networks = Names("203.0.113.64/28"),
                    reason = "Known bad",
                    permanent = true,
                }
            )
        );

        JsonElement listed = await OkAsync(Get(caller, AccessRoot + "/blocks"));
        JsonElement[] blocks =
        [
            .. listed.GetProperty("blocks").EnumerateArray(),
        ];
        Assert.Equal(2, blocks.Length);
        Assert.All(blocks, item =>
            Assert.Equal(author, item.GetProperty("author").GetString())
        );
        Assert.Contains(blocks, item =>
            item.GetProperty("permanent").GetBoolean()
            && item.GetProperty("expiresAt").ValueKind == JsonValueKind.Null
        );
        // This node enforces the block at once, not at the next refresh.
        AccessPolicySnapshot snapshot =
            host.App.Services.GetRequiredService<AccessPolicySnapshot>();
        Assert.Equal(
            AccessBlockStatus.Blocked,
            snapshot
                .Blocks.Match(
                    IPAddress.Parse("203.0.113.9"),
                    host.State.Base.Clock.GetUtcNow()
                )
                .Status
        );

        await OkAsync(
            Remove(caller, AccessRoot + "/blocks/stuffing"),
            HttpStatusCode.NoContent
        );
        Assert.Equal(
            AccessBlockStatus.None,
            snapshot
                .Blocks.Match(
                    IPAddress.Parse("203.0.113.9"),
                    host.State.Base.Clock.GetUtcNow()
                )
                .Status
        );
        Assert.Equal(
            "Authentication.NotFound",
            await RefusedAsync(
                Remove(caller, AccessRoot + "/blocks/stuffing"),
                HttpStatusCode.NotFound
            )
        );
    }

    [Fact]
    public async Task ABlockBodyCannotNameItsAuthor()
    {
        await using var host = new HttpFixture();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins()
        );
        Caller caller = await AccessAdminAsync(host);

        Assert.Equal(
            "Authentication.InvalidInput",
            await RefusedAsync(
                Put(
                    caller,
                    AccessRoot + "/blocks/forged",
                    new
                    {
                        networks = Names("203.0.113.9"),
                        reason = "Forged",
                        permanent = true,
                        author = "someone-else",
                    }
                ),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Empty(await store.ZoneRowsAsync());
    }

    [Fact]
    public async Task InvalidInputAnswersTheCodesOfTheRfc()
    {
        await using var host = new HttpFixture();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins()
        );
        Caller caller = await AccessAdminAsync(host);
        DateTimeOffset now = host.State.Base.Clock.GetUtcNow();

        // Zones: width, private range, an id outside [a-z0-9-], too many
        // networks, an unknown kind.
        foreach (
            object body in new object[]
            {
                OfficeZone("203.0.0.0/8"),
                OfficeZone("10.0.0.0/24"),
                OfficeZone("0.0.0.0/0"),
                new { displayName = "", networks = Names("203.0.113.0/24") },
                new
                {
                    displayName = "Many",
                    networks = Enumerable
                        .Range(1, 65)
                        .Select(index => "203.0." + index + ".0/24"),
                },
                new
                {
                    displayName = "Kind",
                    networks = Names("203.0.113.0/24"),
                    kind = "allow",
                },
            }
        )
        {
            Assert.Equal(
                "Authentication.InvalidNetworkZone",
                await RefusedAsync(
                    Put(caller, Tenant("/zones/bad"), body),
                    HttpStatusCode.BadRequest
                )
            );
        }
        Assert.Equal(
            "Authentication.InvalidNetworkZone",
            await RefusedAsync(
                Put(caller, Tenant("/zones/Bad_Id"), OfficeZone()),
                HttpStatusCode.BadRequest
            )
        );
        // Rules: a tenant rule at Login, an unknown zone, an unknown name,
        // a number for a name, comma lists and spaces that Enum.TryParse
        // would fold into one value, a zone reference nobody defined.
        foreach (
            object body in new object[]
            {
                new { points = Names("login"), outcome = "deny" },
                new { points = Names("tenantEntry"), outcome = "nobody" },
                new { points = Names("7"), outcome = "deny" },
                new { points = Names("login, refresh"), outcome = "deny" },
                new { points = Names("tenantEntry"), outcome = "allow,deny" },
                new { points = Names("tenantEntry"), outcome = "deny " },
                new
                {
                    points = Names("tenantEntry,tenantEntry"),
                    outcome = "deny",
                },
                new
                {
                    points = Names("tenantEntry"),
                    outcome = "deny",
                    zone = "insideAny,outsideAll",
                    zoneId = "hq",
                },
                new { points = Array.Empty<string>(), outcome = "deny" },
                MfaRule("t:tenant-1:missing"),
                MfaRule("secret"),
            }
        )
        {
            Assert.Equal(
                "Authentication.InvalidAccessRule",
                await RefusedAsync(
                    Put(caller, Tenant("/rules/bad"), body),
                    HttpStatusCode.BadRequest
                )
            );
        }
        // A rule id in the body must be the one in the path.
        Assert.Equal(
            "Authentication.InvalidAccessRule",
            await RefusedAsync(
                Put(
                    caller,
                    Tenant("/rules/one"),
                    new
                    {
                        id = "two",
                        points = Names("tenantEntry"),
                        outcome = "deny",
                    }
                ),
                HttpStatusCode.BadRequest
            )
        );
        // Blocks: overlap with a host zone, an expiry past the cap, both
        // an expiry and permanent, none of them.
        foreach (
            object body in new object[]
            {
                new
                {
                    networks = Names("198.51.100.7"),
                    reason = "Overlaps",
                    permanent = true,
                },
                new
                {
                    networks = Names("203.0.113.9"),
                    reason = "Too long",
                    expiresAt = now.AddDays(91),
                },
                new
                {
                    networks = Names("203.0.113.9"),
                    reason = "Both",
                    expiresAt = now.AddDays(1),
                    permanent = true,
                },
                new { networks = Names("203.0.113.9"), reason = "Neither" },
                new
                {
                    networks = Names("2001:db8::1/128"),
                    reason = "Small IPv6",
                    permanent = true,
                },
            }
        )
        {
            Assert.Equal(
                "Authentication.InvalidNetworkZone",
                await RefusedAsync(
                    Put(caller, AccessRoot + "/blocks/bad", body),
                    HttpStatusCode.BadRequest
                )
            );
        }
        // Malformed bodies are InvalidInput, never a 500.
        foreach (
            string path in Names(
                Tenant("/zones/office"),
                Tenant("/rules/one"),
                Tenant("/countries"),
                AccessRoot + "/blocks/one"
            )
        )
        {
            Assert.Equal(
                "Authentication.InvalidInput",
                await RefusedAsync(
                    Put(caller, path, new { surprise = true }),
                    HttpStatusCode.BadRequest
                )
            );
        }
        // The body size limit: the validator would refuse it later anyway.
        Assert.Equal(
            "Authentication.InvalidInput",
            await RefusedAsync(
                Put(
                    caller,
                    AccessRoot + "/blocks/huge",
                    new
                    {
                        networks = Enumerable.Repeat("203.0.113.9", 2000),
                        reason = "Huge",
                        permanent = true,
                    }
                ),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Empty(await store.ZoneRowsAsync());
        Assert.Empty(await store.RuleRowsAsync("rule"));
    }

    [Fact]
    public async Task ATenantRouteNeedsATenantId()
    {
        await using var host = new HttpFixture();
        var admins = new AccessAdmins();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            admins
        );
        Caller caller = await AccessAdminAsync(host);

        foreach (string path in Names("/zones", "/rules", "/countries"))
        {
            Assert.Equal(
                "Authentication.InvalidInput",
                await RefusedAsync(
                    Get(caller, AccessRoot + path),
                    HttpStatusCode.BadRequest
                )
            );
            Assert.Equal(
                "Authentication.InvalidInput",
                await RefusedAsync(
                    Get(caller, AccessRoot + path + "?tenantId="),
                    HttpStatusCode.BadRequest
                )
            );
        }
        Assert.Equal(0, admins.TenantCalls);
    }

    [Fact]
    public async Task AnEmptyOrRepeatedTenantIdIsRefusedBeforeAnyPredicate()
    {
        await using var host = new HttpFixture();
        var admins = new AccessAdmins { Tenants = { "tenant-2" } };
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            admins,
            access =>
                access.ZoneTestLimit = new AttemptLimit(
                    TimeSpan.FromMinutes(1),
                    1
                )
        );
        Caller caller = await AccessAdminAsync(host);
        const string both = "tenant-1&tenantId=tenant-2";
        object test = new { address = "203.0.113.5" };

        // Bound as a string the pair would reach the predicate as
        // "tenant-1,tenant-2"; read as given it is refused before it.
        Func<Task<HttpResponseMessage>>[] calls =
        [
            () => Get(caller, Tenant("/zones", both)),
            () => Put(caller, Tenant("/zones/office", both), OfficeZone()),
            () => Remove(caller, Tenant("/zones/office", both)),
            () => Get(caller, Tenant("/rules", both)),
            () => Get(caller, Tenant("/rules/one", both)),
            () =>
                Put(
                    caller,
                    Tenant("/rules/one", both),
                    new { points = Names("tenantEntry"), outcome = "deny" }
                ),
            () => Remove(caller, Tenant("/rules/one", both)),
            () => Get(caller, Tenant("/countries", both)),
            () =>
                Put(
                    caller,
                    Tenant("/countries", both),
                    new
                    {
                        denyCountries = Names("KP"),
                        allowOnlyCountries = Array.Empty<string>(),
                    }
                ),
            () =>
                caller.RequestAsync(
                    HttpMethod.Post,
                    Tenant("/zones/test", both),
                    test
                ),
            // An empty tenantId is not the host form of the test.
            () =>
                caller.RequestAsync(
                    HttpMethod.Post,
                    AccessRoot + "/zones/test?tenantId=",
                    test
                ),
        ];
        foreach (Func<Task<HttpResponseMessage>> call in calls)
        {
            Assert.Equal(
                "Authentication.InvalidInput",
                await RefusedAsync(call(), HttpStatusCode.BadRequest)
            );
        }
        Assert.Equal(0, admins.TenantCalls);
        Assert.Equal(0, admins.HostCalls);
        Assert.Empty(await store.ZoneRowsAsync());
        Assert.Empty(await store.EventsAsync());
        // No attempt was spent: the one allowed test still answers.
        await OkAsync(
            caller.RequestAsync(HttpMethod.Post, Tenant("/zones/test"), test)
        );
    }

    [Fact]
    public async Task ATenantAdminOfAnotherTenantIsRefusedOnEveryTenantRoute()
    {
        await using var host = new HttpFixture();
        var admins = new AccessAdmins();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            admins
        );
        Caller caller = await AccessAdminAsync(host);
        await OkAsync(Put(caller, Tenant("/zones/office"), OfficeZone()));
        int writes = (await store.EventsAsync()).Count;
        object countries = new
        {
            denyCountries = Names("KP"),
            allowOnlyCountries = Array.Empty<string>(),
        };

        // Tenant 2 exists in the product, tenant 9 does not: the same answer.
        string?[] answers = new string?[2];
        int index = 0;
        foreach (string other in Names("tenant-2", "tenant-9"))
        {
            Func<Task<HttpResponseMessage>>[] calls =
            [
                () => Get(caller, Tenant("/zones", other)),
                () => Put(caller, Tenant("/zones/office", other), OfficeZone()),
                () => Remove(caller, Tenant("/zones/office", other)),
                () => Get(caller, Tenant("/rules", other)),
                () => Get(caller, Tenant("/rules/one", other)),
                () =>
                    Put(
                        caller,
                        Tenant("/rules/one", other),
                        new { points = Names("tenantEntry"), outcome = "deny" }
                    ),
                () => Remove(caller, Tenant("/rules/one", other)),
                () => Get(caller, Tenant("/countries", other)),
                () => Put(caller, Tenant("/countries", other), countries),
                () =>
                    caller.RequestAsync(
                        HttpMethod.Post,
                        Tenant("/zones/test", other),
                        new { address = "203.0.113.5" }
                    ),
            ];
            foreach (Func<Task<HttpResponseMessage>> call in calls)
            {
                (HttpStatusCode status, JsonElement root) = await ReplyAsync(
                    await call()
                );
                Assert.Equal(HttpStatusCode.Forbidden, status);
                Assert.Equal(
                    "Authentication.AccessDenied",
                    root.GetProperty("error").GetProperty("code").GetString()
                );
                answers[index] ??= root.GetProperty("error")
                    .GetProperty("description")
                    .GetString();
                Assert.Equal(
                    answers[index],
                    root.GetProperty("error")
                        .GetProperty("description")
                        .GetString()
                );
            }
            index++;
        }
        Assert.Equal(answers[0], answers[1]);
        // Nothing was written or read for the other tenants.
        Assert.Equal(writes, (await store.EventsAsync()).Count);
        Assert.Single(await store.ZoneRowsAsync());
    }

    [Fact]
    public async Task OnlyAHostAdminReachesTheBlockRoutesAndTheHostZoneTest()
    {
        await using var host = new HttpFixture();
        var admins = new AccessAdmins { Host = false };
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            admins
        );
        Caller caller = await AccessAdminAsync(host);

        // A tenant admin's rights never reach host data.
        Func<Task<HttpResponseMessage>>[] calls =
        [
            () => Get(caller, AccessRoot + "/blocks"),
            () =>
                Put(
                    caller,
                    AccessRoot + "/blocks/one",
                    new
                    {
                        networks = Names("203.0.113.9"),
                        reason = "No",
                        permanent = true,
                    }
                ),
            () => Remove(caller, AccessRoot + "/blocks/one"),
            () =>
                caller.RequestAsync(
                    HttpMethod.Post,
                    AccessRoot + "/zones/test",
                    new { address = "203.0.113.5" }
                ),
        ];
        foreach (Func<Task<HttpResponseMessage>> call in calls)
        {
            Assert.Equal(
                "Authentication.AccessDenied",
                await RefusedAsync(call(), HttpStatusCode.Forbidden)
            );
        }
        Assert.Equal(calls.Length, admins.HostCalls);
        Assert.Equal(0, admins.TenantCalls);
        Assert.Empty(await store.ZoneRowsAsync());
    }

    [Fact]
    public async Task AnImpersonatedSessionIsRefusedOnEveryAccessRoute()
    {
        await using var host = new HttpFixture();
        var admins = new AccessAdmins();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            admins
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );

        Func<Task<HttpResponseMessage>>[] calls =
        [
            () => Get(caller, Tenant("/zones")),
            () => Put(caller, Tenant("/zones/office"), OfficeZone()),
            () => Remove(caller, Tenant("/zones/office")),
            () => Get(caller, Tenant("/rules")),
            () => Get(caller, Tenant("/rules/one")),
            () =>
                Put(
                    caller,
                    Tenant("/rules/one"),
                    new { points = Names("tenantEntry"), outcome = "deny" }
                ),
            () => Remove(caller, Tenant("/rules/one")),
            () => Get(caller, Tenant("/countries")),
            () =>
                Put(
                    caller,
                    Tenant("/countries"),
                    new
                    {
                        denyCountries = Names("KP"),
                        allowOnlyCountries = Array.Empty<string>(),
                    }
                ),
            () => Get(caller, AccessRoot + "/blocks"),
            () =>
                Put(
                    caller,
                    AccessRoot + "/blocks/one",
                    new
                    {
                        networks = Names("203.0.113.9"),
                        reason = "No",
                        permanent = true,
                    }
                ),
            () => Remove(caller, AccessRoot + "/blocks/one"),
            () =>
                caller.RequestAsync(
                    HttpMethod.Post,
                    AccessRoot + "/zones/test",
                    new { address = "203.0.113.5" }
                ),
        ];
        foreach (Func<Task<HttpResponseMessage>> call in calls)
        {
            Assert.Equal(
                (
                    HttpStatusCode.Conflict,
                    ImpersonationActions.AccessAdministration
                ),
                await RefusalAsync(await call())
            );
        }
        // Refused before the host is asked or the store is read.
        Assert.Equal(0, admins.HostCalls);
        Assert.Equal(0, admins.TenantCalls);
        Assert.Empty(await store.ZoneRowsAsync());
    }

    [Fact]
    public async Task AnImpersonatedSessionIsRefusedOnTheRememberedFactorRoutes()
    {
        await using var host = new HttpFixture();
        var admins = new AccessAdmins();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            admins,
            access =>
                access.RememberedFactor = new()
                {
                    AcknowledgeWeakerLogin = true,
                    Zones = ["hq"],
                },
            // The access store keeps a database of its own here, which the
            // start check refuses for the EF session store: a session store
            // of another kind is not checked.
            more: services =>
                services.AddSingleton<IInteractiveSessionStore>(
                    new GuardStore(host.State.Base.Store)
                )
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );

        foreach (string route in new[] { "", "/all" })
        {
            Assert.Equal(
                (
                    HttpStatusCode.Conflict,
                    ImpersonationActions.AccessAdministration
                ),
                await RefusalAsync(
                    await Remove(
                        caller,
                        Identity + "/remembered-factors" + route
                    )
                )
            );
        }
    }

    [Fact]
    public async Task AccessRoutesNeedAFreshMultiFactorAuthentication()
    {
        await using var host = new HttpFixture();
        var admins = new AccessAdmins();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            admins
        );

        // Primary only.
        Caller primary = await Caller.LoginAsync(host, SessionProfile.Native);
        (HttpStatusCode status, JsonElement root) = await ReplyAsync(
            await Get(primary, AccessRoot + "/blocks")
        );
        Assert.Equal(HttpStatusCode.Unauthorized, status);
        Assert.False(root.GetProperty("isSuccess").GetBoolean());

        // MultiFactor, six minutes ago.
        Caller caller = await AccessAdminAsync(host);
        await OkAsync(Get(caller, AccessRoot + "/blocks"));
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(6));
        // The block refresh does not follow the test clock: refresh the
        // blocks here, or the session refresh answers 503 for them.
        host.App.Services.GetRequiredService<AccessPolicySnapshot>()
            .ReplaceRuntimeBlocks([], host.State.Base.Clock.GetUtcNow());
        await caller.RefreshAsync();
        (HttpStatusCode stale, _) = await ReplyAsync(
            await Get(caller, AccessRoot + "/blocks")
        );
        Assert.Equal(HttpStatusCode.Unauthorized, stale);
        // The wrapper asks the host admin check once per request, before
        // the freshness answer, and the handler reuses its answer.
        Assert.Equal(3, admins.HostCalls);
        Assert.Empty(await store.ZoneRowsAsync());
    }

    [Fact]
    public async Task AnUnavailableStoreAnswers503AndWritesNothing()
    {
        await using var host = new HttpFixture();
        FlakyStore? flaky = null;
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins(),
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
        await OkAsync(Put(caller, Tenant("/zones/office"), OfficeZone()));
        flaky!.Fail = true;

        Func<Task<HttpResponseMessage>>[] calls =
        [
            () => Get(caller, Tenant("/zones")),
            () => Put(caller, Tenant("/zones/office"), OfficeZone()),
            () => Remove(caller, Tenant("/zones/office")),
            () => Get(caller, Tenant("/rules")),
            () => Get(caller, Tenant("/rules/one")),
            () =>
                Put(
                    caller,
                    Tenant("/rules/one"),
                    new { points = Names("tenantEntry"), outcome = "deny" }
                ),
            () => Remove(caller, Tenant("/rules/one")),
            () => Get(caller, Tenant("/countries")),
            () =>
                Put(
                    caller,
                    Tenant("/countries"),
                    new
                    {
                        denyCountries = Names("KP"),
                        allowOnlyCountries = Array.Empty<string>(),
                    }
                ),
            () => Get(caller, AccessRoot + "/blocks"),
            () =>
                Put(
                    caller,
                    AccessRoot + "/blocks/one",
                    new
                    {
                        networks = Names("203.0.113.9"),
                        reason = "No",
                        permanent = true,
                    }
                ),
            () => Remove(caller, AccessRoot + "/blocks/one"),
            // The tenant zone test reads the store, not a cached snapshot.
            () =>
                caller.RequestAsync(
                    HttpMethod.Post,
                    Tenant("/zones/test"),
                    new { address = "203.0.113.5" }
                ),
        ];
        foreach (Func<Task<HttpResponseMessage>> call in calls)
        {
            Assert.Equal(
                "Authentication.AccessPolicyUnavailable",
                await RefusedAsync(call(), HttpStatusCode.ServiceUnavailable)
            );
        }
        // A caller refused for the tenant learns nothing of the store: the
        // predicate answers before any read.
        foreach (string other in Names("tenant-2", "tenant-9"))
        {
            Func<Task<HttpResponseMessage>>[] refused =
            [
                () => Get(caller, Tenant("/zones", other)),
                () => Put(caller, Tenant("/zones/office", other), OfficeZone()),
                () => Remove(caller, Tenant("/zones/office", other)),
                () => Get(caller, Tenant("/rules", other)),
                () => Get(caller, Tenant("/rules/one", other)),
                () =>
                    Put(
                        caller,
                        Tenant("/rules/one", other),
                        new { points = Names("tenantEntry"), outcome = "deny" }
                    ),
                () => Remove(caller, Tenant("/rules/one", other)),
                () => Get(caller, Tenant("/countries", other)),
                () =>
                    Put(
                        caller,
                        Tenant("/countries", other),
                        new
                        {
                            denyCountries = Names("KP"),
                            allowOnlyCountries = Array.Empty<string>(),
                        }
                    ),
                () =>
                    caller.RequestAsync(
                        HttpMethod.Post,
                        Tenant("/zones/test", other),
                        new { address = "203.0.113.5" }
                    ),
            ];
            foreach (Func<Task<HttpResponseMessage>> call in refused)
            {
                Assert.Equal(
                    "Authentication.AccessDenied",
                    await RefusedAsync(call(), HttpStatusCode.Forbidden)
                );
            }
        }
        // An exception that is not a database failure is a bug, not a 503:
        // it reaches the host's exception handler.
        flaky.Fail = false;
        flaky.Bug = true;
        Assert.Equal(
            FlakyStore.BugMessage,
            (
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    Get(caller, Tenant("/zones"))
                )
            ).Message
        );
        flaky.Bug = false;
        Assert.Single(await store.ZoneRowsAsync());
    }

    [Fact]
    public async Task ASourceOfTenantZonesUnmapsTheZoneRoutesOnly()
    {
        await using var host = new HttpFixture();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins(),
            more: services =>
                services.AddSingleton<IAccessZoneSource>(new SourceStub())
        );
        Caller caller = await AccessAdminAsync(host);

        Assert.Equal(
            HttpStatusCode.NotFound,
            (await Get(caller, Tenant("/zones"))).StatusCode
        );
        Assert.Equal(
            HttpStatusCode.NotFound,
            (
                await Put(caller, Tenant("/zones/office"), OfficeZone())
            ).StatusCode
        );
        Assert.Equal(
            HttpStatusCode.NotFound,
            (await Remove(caller, Tenant("/zones/office"))).StatusCode
        );
        // Rules, countries, blocks and the test stay.
        await OkAsync(Get(caller, Tenant("/rules")));
        await OkAsync(Get(caller, Tenant("/countries")));
        await OkAsync(Get(caller, AccessRoot + "/blocks"));
        await OkAsync(
            caller.RequestAsync(
                HttpMethod.Post,
                Tenant("/zones/test"),
                new { address = "203.0.113.5" }
            )
        );
    }

    [Fact]
    public async Task WithoutTenantZonesTheTenantRoutesAreNotMapped()
    {
        await using var host = new HttpFixture();
        var admins = new AccessAdmins();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            admins,
            access => access.AllowTenantZones = false
        );
        Caller caller = await AccessAdminAsync(host);

        foreach (string path in Names("/zones", "/rules", "/countries"))
        {
            Assert.Equal(
                HttpStatusCode.NotFound,
                (await Get(caller, Tenant(path))).StatusCode
            );
        }
        await OkAsync(Get(caller, AccessRoot + "/blocks"));
        // The host form of the test answers; the tenant form is refused.
        await OkAsync(
            caller.RequestAsync(
                HttpMethod.Post,
                AccessRoot + "/zones/test",
                new { address = "203.0.113.5" }
            )
        );
        Assert.Equal(
            "Authentication.AccessDenied",
            await RefusedAsync(
                caller.RequestAsync(
                    HttpMethod.Post,
                    Tenant("/zones/test"),
                    new { address = "203.0.113.5" }
                ),
                HttpStatusCode.Forbidden
            )
        );
    }

    [Fact]
    public async Task MappingFailsAtStartWithoutTheHostPredicates()
    {
        await using (var host = new HttpFixture())
        {
            InvalidOperationException error =
                await Assert.ThrowsAsync<InvalidOperationException>(async () =>
                {
                    await using AccessStoreFixture store =
                        await StartAccessAsync(
                            host,
                            new AccessAdmins(),
                            access => access.AuthorizeHostAdmin = null
                        );
                });
            Assert.Contains(
                "AuthorizeHostAdmin",
                error.Message,
                StringComparison.Ordinal
            );
        }
        await using (var host = new HttpFixture())
        {
            InvalidOperationException error =
                await Assert.ThrowsAsync<InvalidOperationException>(async () =>
                {
                    await using AccessStoreFixture store =
                        await StartAccessAsync(
                            host,
                            new AccessAdmins(),
                            access => access.AuthorizeTenantAdmin = null
                        );
                });
            Assert.Contains(
                "AuthorizeTenantAdmin",
                error.Message,
                StringComparison.Ordinal
            );
        }
    }

    [Fact]
    public async Task TheZoneTestReportsMatchesWithoutTheAddress()
    {
        await using var host = new HttpFixture();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins(),
            access =>
                access.HostRules = [
                    new AccessRule(
                        "mfa-outside-hq",
                        AccessPoint.Login,
                        AccessOutcome.RequireMultiFactor
                    )
                    {
                        Zone = ZoneCondition.OutsideZone,
                        ZoneId = "hq",
                        // Not the admin: the session /login is a Login
                        // point, and the test reads the rule, not a login.
                        SubjectRoles = ["contractor"],
                    },
                ]
        );
        Caller caller = await AccessAdminAsync(host);
        await OkAsync(
            Put(
                caller,
                AccessRoot + "/blocks/one",
                new
                {
                    networks = Names("203.0.113.0/28"),
                    reason = "Seen",
                    permanent = true,
                }
            )
        );

        // Host form: host zones, host rules and the block.
        (HttpStatusCode status, JsonElement root) = await ReplyAsync(
            await caller.RequestAsync(
                HttpMethod.Post,
                AccessRoot + "/zones/test",
                new { address = "198.51.100.77" }
            )
        );
        Assert.Equal(HttpStatusCode.OK, status);
        JsonElement host1 = root.GetProperty("value");
        Assert.Equal(
            "hq",
            host1.GetProperty("zones")[0].GetProperty("id").GetString()
        );
        Assert.Equal(0, host1.GetProperty("rules").GetArrayLength());
        Assert.Equal(JsonValueKind.Null, host1.GetProperty("block").ValueKind);
        Assert.DoesNotContain("198.51.100.77", root.GetRawText());
        // An IPv4-mapped address is the IPv4 address.
        JsonElement mapped = await OkAsync(
            caller.RequestAsync(
                HttpMethod.Post,
                AccessRoot + "/zones/test",
                new { address = "::ffff:203.0.113.5" }
            )
        );
        Assert.Equal(
            "mfa-outside-hq",
            mapped.GetProperty("rules")[0].GetProperty("id").GetString()
        );
        Assert.Equal("one", mapped.GetProperty("block").GetString());
        Assert.Equal(0, mapped.GetProperty("zones").GetArrayLength());
    }

    [Fact]
    public async Task TheTenantZoneTestSeesOnlyItsZonesAndMarkedHostZonesById()
    {
        await using var host = new HttpFixture();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins(),
            access =>
                access.HostRules = [
                    new AccessRule(
                        "host-only",
                        AccessPoint.Login,
                        AccessOutcome.Deny
                    )
                    {
                        // Not the admin, whose session /login is a Login
                        // point.
                        SubjectRoles = ["contractor"],
                    },
                ]
        );
        Caller caller = await AccessAdminAsync(host);
        await OkAsync(Put(caller, Tenant("/zones/office"), OfficeZone()));
        await OkAsync(
            Put(
                caller,
                Tenant("/rules/mfa-outside"),
                MfaRule("t:tenant-1:office")
            )
        );

        JsonElement office = await OkAsync(
            caller.RequestAsync(
                HttpMethod.Post,
                Tenant("/zones/test"),
                new { address = "203.0.113.9" }
            )
        );
        Assert.Equal(
            ["office"],
            office
                .GetProperty("zones")
                .EnumerateArray()
                .Select(zone => zone.GetProperty("id").GetString())
        );
        Assert.Equal(0, office.GetProperty("rules").GetArrayLength());

        // Outside the office the rule's condition holds.
        JsonElement outside = await OkAsync(
            caller.RequestAsync(
                HttpMethod.Post,
                Tenant("/zones/test"),
                new { address = "203.0.200.1" }
            )
        );
        Assert.Equal(
            "mfa-outside",
            outside.GetProperty("rules")[0].GetProperty("id").GetString()
        );
        Assert.DoesNotContain("host-only", outside.GetRawText());

        // A zone written now is reported at once: the test reads the
        // stored policy, not the evaluator's 30 second snapshot.
        await OkAsync(
            Put(caller, Tenant("/zones/lab"), OfficeZone("203.0.150.0/24"))
        );
        JsonElement lab = await OkAsync(
            caller.RequestAsync(
                HttpMethod.Post,
                Tenant("/zones/test"),
                new { address = "203.0.150.1" }
            )
        );
        Assert.Equal(
            ["lab"],
            lab.GetProperty("zones")
                .EnumerateArray()
                .Select(zone => zone.GetProperty("id").GetString())
        );

        // The marked host zone: its id, no name and no networks. The
        // unmarked one: nothing, though the address is inside it.
        JsonElement marked = await OkAsync(
            caller.RequestAsync(
                HttpMethod.Post,
                Tenant("/zones/test"),
                new { address = "198.51.100.9" }
            )
        );
        JsonElement zone = marked.GetProperty("zones")[0];
        Assert.Equal("hq", zone.GetProperty("id").GetString());
        Assert.Equal("host", zone.GetProperty("scope").GetString());
        Assert.False(zone.TryGetProperty("displayName", out _));
        Assert.False(zone.TryGetProperty("networks", out _));
        JsonElement unmarked = await OkAsync(
            caller.RequestAsync(
                HttpMethod.Post,
                Tenant("/zones/test"),
                new { address = "192.0.2.9" }
            )
        );
        Assert.Equal(0, unmarked.GetProperty("zones").GetArrayLength());
        Assert.DoesNotContain("secret", unmarked.GetRawText());
    }

    [Fact]
    public async Task TheZoneTestRefusesAnAddressThatIsNotOne()
    {
        await using var host = new HttpFixture();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins()
        );
        Caller caller = await AccessAdminAsync(host);

        foreach (
            object body in new object[]
            {
                new { address = "not an address" },
                new { address = "fe80::1%2" },
                new { address = "" },
                new { address = new string('1', 60) },
                new { other = "203.0.113.5" },
            }
        )
        {
            Assert.Equal(
                "Authentication.InvalidInput",
                await RefusedAsync(
                    caller.RequestAsync(
                        HttpMethod.Post,
                        AccessRoot + "/zones/test",
                        body
                    ),
                    HttpStatusCode.BadRequest
                )
            );
        }
    }

    [Fact]
    public async Task TheZoneTestLimitIsPerCallerAndAnswers429()
    {
        await using var host = new HttpFixture();
        var admins = new AccessAdmins { Host = false };
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            admins,
            access =>
                access.ZoneTestLimit = new AttemptLimit(
                    TimeSpan.FromMinutes(1),
                    3
                )
        );
        Caller caller = await AccessAdminAsync(host);

        // A refused caller spends no attempt.
        for (int refused = 0; refused < 5; refused++)
        {
            Assert.Equal(
                "Authentication.AccessDenied",
                await RefusedAsync(
                    caller.RequestAsync(
                        HttpMethod.Post,
                        AccessRoot + "/zones/test",
                        new { address = "203.0.113.5" }
                    ),
                    HttpStatusCode.Forbidden
                )
            );
        }
        for (int allowed = 0; allowed < 3; allowed++)
        {
            await OkAsync(
                caller.RequestAsync(
                    HttpMethod.Post,
                    Tenant("/zones/test"),
                    new { address = "203.0.113." + allowed }
                )
            );
        }
        using HttpResponseMessage limited = await caller.RequestAsync(
            HttpMethod.Post,
            Tenant("/zones/test"),
            new { address = "203.0.113.9" }
        );
        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        Assert.NotNull(limited.Headers.RetryAfter);
        Assert.Contains(
            "Authentication.AttemptsExceeded",
            await limited.Content.ReadAsStringAsync(),
            StringComparison.Ordinal
        );
        // An invalid address counts too, so the route cannot be swept.
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(2));
        for (int index = 0; index < 3; index++)
        {
            Assert.Equal(
                "Authentication.InvalidInput",
                await RefusedAsync(
                    caller.RequestAsync(
                        HttpMethod.Post,
                        Tenant("/zones/test"),
                        new { address = "nope" }
                    ),
                    HttpStatusCode.BadRequest
                )
            );
        }
        Assert.Equal(
            "Authentication.AttemptsExceeded",
            await RefusedAsync(
                caller.RequestAsync(
                    HttpMethod.Post,
                    Tenant("/zones/test"),
                    new { address = "203.0.113.5" }
                ),
                HttpStatusCode.TooManyRequests
            )
        );
    }

    [Fact]
    public async Task ARuleCannotNameTheZoneOfAnotherTenant()
    {
        await using var host = new HttpFixture();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins { Tenants = { "tenant-2" } }
        );
        Caller caller = await AccessAdminAsync(host);
        await OkAsync(
            Put(caller, Tenant("/zones/office", "tenant-2"), OfficeZone())
        );

        // A real zone of tenant 2 and a zone nobody defined: one answer.
        var answers = new List<(HttpStatusCode, string?, string?)>();
        foreach (
            string reference in Names("t:tenant-2:office", "t:tenant-1:missing")
        )
        {
            (HttpStatusCode status, JsonElement root) = await ReplyAsync(
                await Put(caller, Tenant("/rules/cross"), MfaRule(reference))
            );
            JsonElement error = root.GetProperty("error");
            answers.Add(
                (
                    status,
                    error.GetProperty("code").GetString(),
                    error.GetProperty("description").GetString()
                )
            );
        }
        Assert.Equal(HttpStatusCode.BadRequest, answers[0].Item1);
        Assert.Equal("Authentication.InvalidAccessRule", answers[0].Item2);
        Assert.Equal(answers[1], answers[0]);
        Assert.Empty(await store.RuleRowsAsync("rule"));
    }

    [Fact]
    public async Task TheZoneTestLimitIsOneBudgetPerSubjectWhateverTheTenant()
    {
        await using var host = new HttpFixture();
        var limiter = new RecordingLimiter();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins { Tenants = { "tenant-2" } },
            access =>
                access.ZoneTestLimit = new AttemptLimit(
                    TimeSpan.FromMinutes(1),
                    3
                ),
            more: services =>
                services.AddSingleton<IAuthenticationAttemptLimiter>(limiter)
        );
        Caller caller = await AccessAdminAsync(host);
        object test = new { address = "203.0.113.5" };

        // Two tenants and the host form spend the same three attempts.
        foreach (
            string path in Names(
                Tenant("/zones/test"),
                Tenant("/zones/test", "tenant-2"),
                AccessRoot + "/zones/test"
            )
        )
        {
            await OkAsync(caller.RequestAsync(HttpMethod.Post, path, test));
        }
        Assert.Equal(
            "Authentication.AttemptsExceeded",
            await RefusedAsync(
                caller.RequestAsync(
                    HttpMethod.Post,
                    Tenant("/zones/test", "tenant-2"),
                    test
                ),
                HttpStatusCode.TooManyRequests
            )
        );
        // Every attempt is keyed by the signed-in subject alone, so another
        // subject keeps a budget of its own.
        ActionLimitKey[] keys =
        [
            .. limiter.Keys.Where(key =>
                key.Name == AccessLimitOptions.ZoneTestKey
            ),
        ];
        Assert.Equal(4, keys.Length);
        string subject = AuthenticationRules.SubjectKey(
            host.State.Base.Subject
        );
        Assert.All(keys, key => Assert.Equal(subject, key.Partition));
        Assert.True(
            (
                await limiter.TryAcquireAsync(
                    [
                        new(
                            AccessLimitOptions.ZoneTestKey,
                            AuthenticationRules.SubjectKey(Target),
                            keys[0].Window,
                            keys[0].Max
                        ),
                    ],
                    host.State.Base.Clock.GetUtcNow(),
                    CancellationToken.None
                )
            ).IsSuccess
        );
    }

    [Fact]
    public async Task TheZoneTestSpendsTheRowTheErasureComputes()
    {
        await using var host = new HttpFixture();
        var limiter = new RecordingLimiter();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins(),
            access =>
                access.ZoneTestLimit = new AttemptLimit(
                    TimeSpan.FromMinutes(5),
                    7
                ),
            more: services =>
                services.AddSingleton<IAuthenticationAttemptLimiter>(limiter)
        );
        Caller caller = await AccessAdminAsync(host);
        await OkAsync(
            caller.RequestAsync(
                HttpMethod.Post,
                AccessRoot + "/zones/test",
                new { address = "203.0.113.5" }
            )
        );
        ActionLimitKey spent = Assert.Single(limiter.Keys, key =>
            key.Name == AccessLimitOptions.ZoneTestKey
        );

        // The digests the erasure deletes, from the options of this host as
        // EfSubjectErasure resolves them, hold the row the route wrote.
        byte[] partition = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];
        IServiceProvider services = host.App.Services;
        ImmutableArray<string> Digests(AccessLimitOptions access) =>
            ActionLimitDigest.Erasure(
                [.. partition],
                AuthenticationRules.SubjectKey(host.State.Base.Subject),
                [],
                services
                    .GetService<IOptions<PasswordCredentialOptions>>()
                    ?.Value
                    ?? new(),
                services
                    .GetRequiredService<IOptions<TasselliIdentityOptions>>()
                    .Value,
                new TasselliEmailConfirmationOptions(),
                access
            );
        string row = ActionLimitDigest.KeyHash(
            partition,
            spent.Name,
            spent.Window.Ticks,
            spent.Partition
        );
        Assert.Contains(
            row,
            Digests(
                services
                    .GetRequiredService<IOptions<AccessLimitOptions>>()
                    .Value
            )
        );
        // The default window would miss it.
        Assert.DoesNotContain(row, Digests(new AccessLimitOptions()));
    }

    [Fact]
    public async Task TheTenantZoneTestFailsClosedOnAnInvalidStoredPolicy()
    {
        await using var host = new HttpFixture();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins()
        );
        Caller caller = await AccessAdminAsync(host);
        await OkAsync(Put(caller, Tenant("/zones/office"), OfficeZone()));
        await OkAsync(
            Put(
                caller,
                Tenant("/rules/mfa-outside"),
                MfaRule("t:tenant-1:office")
            )
        );
        // The zone row disappears under the rule, as a bad deploy leaves it.
        await using (AccessStoreContext context = store.CreateDbContext())
        {
            Assert.Equal(
                1,
                await context
                    .Set<NetworkZoneRecord>()
                    .Where(row => row.ZoneId == "office")
                    .ExecuteDeleteAsync()
            );
        }

        Assert.Equal(
            "Authentication.AccessPolicyUnavailable",
            await RefusedAsync(
                caller.RequestAsync(
                    HttpMethod.Post,
                    Tenant("/zones/test"),
                    new { address = "203.0.113.5" }
                ),
                HttpStatusCode.ServiceUnavailable
            )
        );
    }

    [Fact]
    public async Task TheHostZoneTestAnswers503WhenTheBlocksAreStale()
    {
        await using var host = new HttpFixture();
        FlakyStore? flaky = null;
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins(),
            more: services =>
                services.AddSingleton<IAccessPolicyStore>(provider =>
                    flaky = new FlakyStore(
                        provider.GetRequiredService<
                            EfAccessPolicyStore<AccessStoreContext>
                        >()
                    )
                )
        );
        // No refresh of the blocks succeeds after the start.
        host.App.Services.GetRequiredService<IAccessPolicyStore>();
        flaky!.Fail = true;
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(4));
        Caller caller = await AccessAdminAsync(host);
        host.State.Base.Clock.Advance(TimeSpan.FromSeconds(90));

        // The blocks are past StaleAfter, the authentication is fresh.
        Assert.Equal(
            "Authentication.AccessPolicyUnavailable",
            await RefusedAsync(
                caller.RequestAsync(
                    HttpMethod.Post,
                    AccessRoot + "/zones/test",
                    new { address = "198.51.100.7" }
                ),
                HttpStatusCode.ServiceUnavailable
            )
        );
    }

    [Fact]
    public async Task ASourceSuppliesTheZonesOfTheTenantZoneTest()
    {
        await using var host = new HttpFixture();
        var source = new SourceStub(
            new TenantNetworkZone(
                new NetworkZone("branch", "Branch", ["203.0.120.0/24"]),
                false
            )
        );
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins(),
            more: services => services.AddSingleton<IAccessZoneSource>(source)
        );
        Caller caller = await AccessAdminAsync(host);
        await OkAsync(
            Put(
                caller,
                Tenant("/rules/mfa-outside"),
                MfaRule("t:tenant-1:branch")
            )
        );

        JsonElement inside = await OkAsync(
            caller.RequestAsync(
                HttpMethod.Post,
                Tenant("/zones/test"),
                new { address = "203.0.120.5" }
            )
        );
        Assert.Equal(
            "branch",
            inside.GetProperty("zones")[0].GetProperty("id").GetString()
        );
        Assert.Equal(0, inside.GetProperty("rules").GetArrayLength());
        JsonElement outside = await OkAsync(
            caller.RequestAsync(
                HttpMethod.Post,
                Tenant("/zones/test"),
                new { address = "203.0.121.5" }
            )
        );
        Assert.Equal(
            "mfa-outside",
            outside.GetProperty("rules")[0].GetProperty("id").GetString()
        );
        // A source that cannot answer fails the test closed.
        source.Down = true;
        Assert.Equal(
            "Authentication.AccessPolicyUnavailable",
            await RefusedAsync(
                caller.RequestAsync(
                    HttpMethod.Post,
                    Tenant("/zones/test"),
                    new { address = "203.0.120.5" }
                ),
                HttpStatusCode.ServiceUnavailable
            )
        );
    }

    [Fact]
    public async Task EveryAccessRouteRefusesAPrimarySession()
    {
        await using var host = new HttpFixture();
        var admins = new AccessAdmins();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            admins
        );
        Caller primary = await Caller.LoginAsync(host, SessionProfile.Native);

        foreach (
            Func<Task<HttpResponseMessage>> call in EveryAccessRoute(primary)
        )
        {
            Assert.Equal(
                "Authentication.StepUpRequired",
                await RefusedAsync(call(), HttpStatusCode.Unauthorized)
            );
        }
        // The host's tenant admin check answers once for each of the ten
        // tenant routes before the wrapper reads that tenant's step-up rules,
        // as a Deny there must come before the freshness answer, and the host
        // admin check then says whether the tenant's rules apply; on the four
        // host routes it says whether the selected context's rules do.
        Assert.Equal(14, admins.HostCalls);
        Assert.Equal(10, admins.TenantCalls);
        Assert.Empty(await store.ZoneRowsAsync());
    }

    [Fact]
    public async Task TheReservedRowIdsAreNotRules()
    {
        await using var host = new HttpFixture();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins()
        );
        Caller caller = await AccessAdminAsync(host);
        await OkAsync(
            Put(
                caller,
                Tenant("/countries"),
                new
                {
                    denyCountries = Names("KP"),
                    allowOnlyCountries = Array.Empty<string>(),
                }
            )
        );
        AccessRuleRecord countries = Assert.Single(
            await store.RuleRowsAsync("countries")
        );
        // A source snapshot row, as a zone source leaves one.
        await store.AddRowsAsync(
            new AccessRuleRecord
            {
                AuthorityHash = countries.AuthorityHash,
                TenantId = countries.TenantId,
                RuleId = ":source-hash",
                Kind = "source-hash",
                RuleJson = "{}",
                Version = 1,
                UpdatedUtcTicks = countries.UpdatedUtcTicks,
            }
        );
        int events = (await store.EventsAsync()).Count;

        foreach (string id in Names("%3Acountries", "%3Asource-hash"))
        {
            Func<Task<HttpResponseMessage>>[] calls =
            [
                () => Get(caller, Tenant("/rules/" + id)),
                () =>
                    Put(
                        caller,
                        Tenant("/rules/" + id),
                        new { points = Names("tenantEntry"), outcome = "deny" }
                    ),
                () => Remove(caller, Tenant("/rules/" + id)),
            ];
            foreach (Func<Task<HttpResponseMessage>> call in calls)
            {
                (HttpStatusCode status, JsonElement root) = await ReplyAsync(
                    await call()
                );
                Assert.Contains(
                    (
                        status,
                        root.GetProperty("error")
                            .GetProperty("code")
                            .GetString()
                    ),
                    new (HttpStatusCode, string?)[]
                    {
                        (HttpStatusCode.NotFound, "Authentication.NotFound"),
                        (
                            HttpStatusCode.BadRequest,
                            "Authentication.InvalidAccessRule"
                        ),
                    }
                );
            }
        }
        AccessRuleRecord after = Assert.Single(
            await store.RuleRowsAsync("countries")
        );
        Assert.Equal(
            (countries.RuleId, countries.RuleJson, countries.Version),
            (after.RuleId, after.RuleJson, after.Version)
        );
        AccessRuleRecord hash = Assert.Single(
            await store.RuleRowsAsync("source-hash")
        );
        Assert.Equal(("{}", 1L), (hash.RuleJson, hash.Version));
        Assert.Empty(await store.RuleRowsAsync("rule"));
        Assert.Equal(events, (await store.EventsAsync()).Count);
    }

    private static string Tenant(string path, string tenant = "tenant-1") =>
        AccessRoot + path + "?tenantId=" + tenant;

    // Every access route once, with valid bodies.
    private static Func<Task<HttpResponseMessage>>[] EveryAccessRoute(
        Caller caller
    ) =>
        [
            () => Get(caller, Tenant("/zones")),
            () => Put(caller, Tenant("/zones/office"), OfficeZone()),
            () => Remove(caller, Tenant("/zones/office")),
            () => Get(caller, Tenant("/rules")),
            () => Get(caller, Tenant("/rules/one")),
            () =>
                Put(
                    caller,
                    Tenant("/rules/one"),
                    new { points = Names("tenantEntry"), outcome = "deny" }
                ),
            () => Remove(caller, Tenant("/rules/one")),
            () => Get(caller, Tenant("/countries")),
            () =>
                Put(
                    caller,
                    Tenant("/countries"),
                    new
                    {
                        denyCountries = Names("KP"),
                        allowOnlyCountries = Array.Empty<string>(),
                    }
                ),
            () => Get(caller, AccessRoot + "/blocks"),
            () =>
                Put(
                    caller,
                    AccessRoot + "/blocks/one",
                    new
                    {
                        networks = Names("203.0.113.9"),
                        reason = "No",
                        permanent = true,
                    }
                ),
            () => Remove(caller, AccessRoot + "/blocks/one"),
            () =>
                caller.RequestAsync(
                    HttpMethod.Post,
                    Tenant("/zones/test"),
                    new { address = "203.0.113.5" }
                ),
            () =>
                caller.RequestAsync(
                    HttpMethod.Post,
                    AccessRoot + "/zones/test",
                    new { address = "203.0.113.5" }
                ),
        ];

    private static object OfficeZone(string network = "203.0.113.0/24") =>
        new { displayName = "Office", networks = Names(network) };

    private static object MfaRule(
        string zoneReference,
        string points = "tenantEntry"
    ) =>
        new
        {
            points = Names(points),
            outcome = "requireMultiFactor",
            zone = "outsideZone",
            zoneId = zoneReference,
        };

    private static async Task<AccessStoreFixture> StartAccessAsync(
        HttpFixture host,
        AccessAdmins admins,
        Action<TasselliAccessOptions>? configure = null,
        Action<IServiceCollection>? more = null,
        bool resolver = true,
        bool mapAccess = true,
        Action<WebApplication>? map = null
    )
    {
        var store = new AccessStoreFixture(false);
        await store.InitializeAsync();
        await StartImpersonationAsync(
            host,
            new Authorizer(),
            more: services =>
            {
                services.AddSingleton<IDbContextFactory<AccessStoreContext>>(
                    store
                );
                if (resolver)
                {
                    services.AddSingleton<ICountryResolver>(
                        new AccessPolicyTestSupport.FakeResolver(_ =>
                            ValueTask.FromResult<string?>("IT")
                        )
                    );
                }
                services.AddTasselliAccess(access =>
                {
                    access.AddressSource = ClientAddressSource.SocketPeer;
                    access.AllowTenantZones = true;
                    access.HostZones = [.. AccessHostZones];
                    access.AuthorizeHostAdmin = (_, _) =>
                    {
                        admins.HostCalls++;
                        return ValueTask.FromResult(admins.Host);
                    };
                    access.AuthorizeTenantAdmin = (_, tenant, _) =>
                    {
                        admins.TenantCalls++;
                        return ValueTask.FromResult(
                            admins.Tenants.Contains(tenant)
                        );
                    };
                    configure?.Invoke(access);
                });
                services.AddTasselliAccessStore<AccessStoreContext>();
                more?.Invoke(services);
            },
            map: app =>
            {
                if (mapAccess)
                {
                    app.MapTasselliAccess();
                }
                map?.Invoke(app);
            }
        );
        return store;
    }

    // A staff session with a fresh MultiFactor authentication.
    private static async Task<Caller> AccessAdminAsync(HttpFixture host)
    {
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        return await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
    }

    private static async Task<(
        HttpStatusCode Status,
        JsonElement Root
    )> ReplyAsync(HttpResponseMessage response)
    {
        using (response)
        {
            Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
            string text = await response.Content.ReadAsStringAsync();
            if (text.Length == 0)
            {
                return (response.StatusCode, default);
            }
            using var json = JsonDocument.Parse(text);
            return (response.StatusCode, json.RootElement.Clone());
        }
    }

    private static async Task<JsonElement> OkAsync(
        Task<HttpResponseMessage> request,
        HttpStatusCode status = HttpStatusCode.OK
    )
    {
        (HttpStatusCode code, JsonElement root) = await ReplyAsync(
            await request
        );
        Assert.Equal(status, code);
        return status == HttpStatusCode.NoContent
            ? default
            : root.GetProperty("value");
    }

    private static async Task<string> RefusedAsync(
        Task<HttpResponseMessage> request,
        HttpStatusCode status
    )
    {
        (HttpStatusCode code, JsonElement root) = await ReplyAsync(
            await request
        );
        Assert.Equal(status, code);
        Assert.False(root.GetProperty("isSuccess").GetBoolean());
        return root.GetProperty("error").GetProperty("code").GetString()!;
    }

    private static Task<HttpResponseMessage> Put(
        Caller caller,
        string path,
        object body
    ) => caller.RequestAsync(HttpMethod.Put, path, body);

    private static Task<HttpResponseMessage> Get(Caller caller, string path) =>
        caller.RequestAsync(HttpMethod.Get, path);

    private static Task<HttpResponseMessage> Remove(
        Caller caller,
        string path
    ) => caller.RequestAsync(HttpMethod.Delete, path);

    private static string[] Names(params string[] values) => values;

    // What the host's predicates answer, and how often they were asked.
    private sealed class AccessAdmins
    {
        public bool Host { get; set; } = true;

        public HashSet<string> Tenants { get; } = ["tenant-1"];

        public int HostCalls { get; set; }

        public int TenantCalls { get; set; }
    }

    // Throws a database exception once Fail is set, as a store that is down,
    // before the inner store is touched.
    private sealed class FlakyStore(IAccessPolicyStore inner)
        : IAccessPolicyStore
    {
        public const string BugMessage = "The store has a bug.";

        public bool Fail { get; set; }

        // Throws an exception that is not a database failure.
        public bool Bug { get; set; }

        public Task<AccessTenantPolicy> GetTenantPolicyAsync(
            string tenantId,
            CancellationToken cancellationToken
        )
        {
            Guard();
            return inner.GetTenantPolicyAsync(tenantId, cancellationToken);
        }

        public Task<AccessTenantSettings> GetTenantSettingsAsync(
            string tenantId,
            CancellationToken cancellationToken
        )
        {
            Guard();
            return inner.GetTenantSettingsAsync(tenantId, cancellationToken);
        }

        public Task PutTenantSettingsAsync(
            string tenantId,
            AccessTenantSettings settings,
            AccessChangeContext change,
            CancellationToken cancellationToken
        )
        {
            Guard();
            return inner.PutTenantSettingsAsync(
                tenantId,
                settings,
                change,
                cancellationToken
            );
        }

        public Task PutZoneAsync(
            string tenantId,
            TenantNetworkZone zone,
            AccessChangeContext change,
            CancellationToken cancellationToken
        )
        {
            Guard();
            return inner.PutZoneAsync(
                tenantId,
                zone,
                change,
                cancellationToken
            );
        }

        public Task<bool> DeleteZoneAsync(
            string tenantId,
            string zoneId,
            AccessChangeContext change,
            CancellationToken cancellationToken
        )
        {
            Guard();
            return inner.DeleteZoneAsync(
                tenantId,
                zoneId,
                change,
                cancellationToken
            );
        }

        public Task PutRuleAsync(
            string tenantId,
            AccessRule rule,
            AccessChangeContext change,
            CancellationToken cancellationToken
        )
        {
            Guard();
            return inner.PutRuleAsync(
                tenantId,
                rule,
                change,
                cancellationToken
            );
        }

        public Task<bool> DeleteRuleAsync(
            string tenantId,
            string ruleId,
            AccessChangeContext change,
            CancellationToken cancellationToken
        )
        {
            Guard();
            return inner.DeleteRuleAsync(
                tenantId,
                ruleId,
                change,
                cancellationToken
            );
        }

        public Task PutCountriesAsync(
            string tenantId,
            CountryConditions countries,
            AccessChangeContext change,
            CancellationToken cancellationToken
        )
        {
            Guard();
            return inner.PutCountriesAsync(
                tenantId,
                countries,
                change,
                cancellationToken
            );
        }

        public Task<ImmutableArray<SourceBlock>> ListBlocksAsync(
            CancellationToken cancellationToken
        )
        {
            Guard();
            return inner.ListBlocksAsync(cancellationToken);
        }

        public Task PutBlockAsync(
            SourceBlock block,
            AccessChangeContext change,
            CancellationToken cancellationToken
        )
        {
            Guard();
            return inner.PutBlockAsync(block, change, cancellationToken);
        }

        public Task<bool> DeleteBlockAsync(
            string blockId,
            AccessChangeContext change,
            CancellationToken cancellationToken
        )
        {
            Guard();
            return inner.DeleteBlockAsync(blockId, change, cancellationToken);
        }

        private void Guard()
        {
            if (Fail)
            {
                throw new FaultingDatabaseException();
            }
            if (Bug)
            {
                throw new InvalidOperationException(BugMessage);
            }
        }
    }

    private sealed class FaultingDatabaseException : DbException
    {
        public FaultingDatabaseException()
            : base("The database is down.") { }
    }

    // The zones it was given, or null (unavailable) while Down is set.
    private sealed class SourceStub(params TenantNetworkZone[] zones)
        : IAccessZoneSource
    {
        public bool Down { get; set; }

        public ValueTask<ImmutableArray<TenantNetworkZone>?> GetZonesAsync(
            string tenantId,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult<ImmutableArray<TenantNetworkZone>?>(
                Down ? null : [.. zones]
            );
    }

    // The in-memory limiter, keeping every key it was asked for.
    private sealed class RecordingLimiter : IAuthenticationAttemptLimiter
    {
        private readonly MemoryLimiter _inner = new();

        public ConcurrentQueue<ActionLimitKey> Keys { get; } = new();

        public Task<Result> TryAcquireAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset now,
            CancellationToken cancellationToken
        )
        {
            foreach (ActionLimitKey key in keys)
            {
                Keys.Enqueue(key);
            }
            return _inner.TryAcquireAsync(keys, now, cancellationToken);
        }

        public Task ReleaseAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset acquiredAt,
            CancellationToken cancellationToken
        ) => _inner.ReleaseAsync(keys, acquiredAt, cancellationToken);
    }
}
