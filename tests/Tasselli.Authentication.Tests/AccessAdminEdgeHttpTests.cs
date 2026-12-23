using System.Collections.Immutable;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The edges of the access administration routes: what each refuses, reads
// back and counts.
public sealed partial class SessionHttpTests
{
    private const string ZoneErrors = "tasselli.access.zone_store.errors";

    [Fact]
    public async Task MappingTheAccessRoutesNamesTheMissingRegistration()
    {
        await using (
            WebApplication bare = WebApplication.CreateBuilder().Build()
        )
        {
            Assert.Equal(
                "Call AddTasselliIdentity before MapTasselliAccess.",
                Assert
                    .Throws<InvalidOperationException>(() =>
                        bare.MapTasselliAccess()
                    )
                    .Message
            );
        }
        await using var host = new HttpFixture();
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                StartImpersonationAsync(host, new Authorizer(), map: app =>
                    app.MapTasselliAccess()
                )
            );
        Assert.Equal(
            "Call AddTasselliAccess before MapTasselliAccess.",
            error.Message
        );
    }

    [Fact]
    public async Task ATenantRuleReadsBackItsPointsRolesAndNoMethods()
    {
        await using var host = new HttpFixture();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins()
        );
        Caller caller = await AccessAdminAsync(host);

        // A repeated point is the point once; Allow and Any are values.
        await OkAsync(
            Put(
                caller,
                Tenant("/rules/open"),
                new
                {
                    points = Names("tenantEntry", "stepUp", "tenantEntry"),
                    outcome = "allow",
                    zone = "any",
                    subjectRoles = Names("auditor"),
                    tenantRoles = Names("owner"),
                }
            )
        );
        JsonElement rule = await OkAsync(Get(caller, Tenant("/rules/open")));
        Assert.Equal(
            ["tenantEntry", "stepUp"],
            rule.GetProperty("points")
                .EnumerateArray()
                .Select(point => point.GetString())
        );
        Assert.Equal("allow", rule.GetProperty("outcome").GetString());
        Assert.Equal("any", rule.GetProperty("zone").GetString());
        Assert.Equal(
            "auditor",
            rule.GetProperty("subjectRoles")[0].GetString()
        );
        Assert.Equal("owner", rule.GetProperty("tenantRoles")[0].GetString());
        Assert.Equal(0, rule.GetProperty("methods").GetArrayLength());

        // A tenant rule names no login method, however often it is named.
        Assert.Equal(
            "Authentication.InvalidAccessRule",
            await RefusedAsync(
                Put(
                    caller,
                    Tenant("/rules/methods"),
                    new
                    {
                        points = Names("tenantEntry"),
                        outcome = "deny",
                        methods = Names("password", "password"),
                    }
                ),
                HttpStatusCode.BadRequest
            )
        );
        // None is no point.
        Assert.Equal(
            "Authentication.InvalidAccessRule",
            await RefusedAsync(
                Put(
                    caller,
                    Tenant("/rules/none"),
                    new { points = Names("none"), outcome = "deny" }
                ),
                HttpStatusCode.BadRequest
            )
        );
    }

    [Fact]
    public async Task ANullEntryIsRefusedAndAnExplicitZoneKindIsAZone()
    {
        await using var host = new HttpFixture();
        ShapingStore? shaping = null;
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins(),
            more: services =>
                services.AddSingleton<IAccessPolicyStore>(provider =>
                    shaping = new ShapingStore(
                        provider.GetRequiredService<
                            EfAccessPolicyStore<AccessStoreContext>
                        >()
                    )
                )
        );
        Caller caller = await AccessAdminAsync(host);

        JsonElement zone = await OkAsync(
            Put(
                caller,
                Tenant("/zones/office"),
                new
                {
                    displayName = "Office",
                    networks = Names("203.0.113.0/24"),
                    kind = "zone",
                }
            )
        );
        Assert.Equal("zone", zone.GetProperty("kind").GetString());
        int writes = shaping!.Writes;

        foreach (string?[] networks in Nulls("203.0.114.0/24"))
        {
            Assert.Equal(
                "Authentication.InvalidNetworkZone",
                await RefusedAsync(
                    Put(
                        caller,
                        Tenant("/zones/null"),
                        new { displayName = "Null", networks }
                    ),
                    HttpStatusCode.BadRequest
                )
            );
            Assert.Equal(
                "Authentication.InvalidNetworkZone",
                await RefusedAsync(
                    Put(
                        caller,
                        AccessRoot + "/blocks/null",
                        new
                        {
                            networks,
                            reason = "Null",
                            permanent = true,
                        }
                    ),
                    HttpStatusCode.BadRequest
                )
            );
        }
        foreach (string?[] roles in Nulls("auditor"))
        {
            Assert.Equal(
                "Authentication.InvalidAccessRule",
                await RefusedAsync(
                    Put(
                        caller,
                        Tenant("/rules/null"),
                        new
                        {
                            points = Names("tenantEntry"),
                            outcome = "deny",
                            subjectRoles = roles,
                        }
                    ),
                    HttpStatusCode.BadRequest
                )
            );
        }
        foreach (string?[] codes in Nulls("KP"))
        {
            Assert.Equal(
                "Authentication.InvalidAccessRule",
                await RefusedAsync(
                    Put(
                        caller,
                        Tenant("/countries"),
                        new
                        {
                            denyCountries = codes,
                            allowOnlyCountries = Array.Empty<string>(),
                        }
                    ),
                    HttpStatusCode.BadRequest
                )
            );
        }
        // Each was refused before the store was asked.
        Assert.Equal(writes, shaping.Writes);

        (HttpStatusCode status, JsonElement root) = await ReplyAsync(
            await Remove(caller, Tenant("/zones/missing"))
        );
        Assert.Equal(HttpStatusCode.NotFound, status);
        Assert.Equal(
            "The resource does not exist.",
            root.GetProperty("error").GetProperty("description").GetString()
        );
    }

    [Fact]
    public async Task AStoreAnsweringDefaultListsIsReadAsEmptyLists()
    {
        await using var host = new HttpFixture();
        ShapingStore? shaping = null;
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins(),
            more: services =>
                services.AddSingleton<IAccessPolicyStore>(provider =>
                    shaping = new ShapingStore(
                        provider.GetRequiredService<
                            EfAccessPolicyStore<AccessStoreContext>
                        >()
                    )
                )
        );
        Caller caller = await AccessAdminAsync(host);
        await OkAsync(
            Put(
                caller,
                Tenant("/rules/one"),
                new { points = Names("tenantEntry"), outcome = "deny" }
            )
        );
        shaping!.Shape = policy =>
            policy with
            {
                Rules =
                [
                    .. policy.Rules.Select(rule =>
                        rule with
                        {
                            SubjectRoles = default,
                            TenantRoles = default,
                        }
                    ),
                ],
                Countries = new CountryConditions(default, default),
            };

        JsonElement rule = await OkAsync(Get(caller, Tenant("/rules/one")));
        Assert.Equal(0, rule.GetProperty("subjectRoles").GetArrayLength());
        Assert.Equal(0, rule.GetProperty("tenantRoles").GetArrayLength());
        JsonElement countries = await OkAsync(
            Get(caller, Tenant("/countries"))
        );
        Assert.Equal(
            0,
            countries.GetProperty("denyCountries").GetArrayLength()
        );
        Assert.Equal(
            0,
            countries.GetProperty("allowOnlyCountries").GetArrayLength()
        );
    }

    [Fact]
    public async Task ABlockIsExpiredFromItsExpiryOn()
    {
        await using var host = new HttpFixture();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins()
        );
        Caller caller = await AccessAdminAsync(host);
        DateTimeOffset expiresAt = host
            .State.Base.Clock.GetUtcNow()
            .AddMinutes(1);
        await OkAsync(
            Put(
                caller,
                AccessRoot + "/blocks/soon",
                new
                {
                    networks = Names("203.0.113.9"),
                    reason = "Seen",
                    expiresAt,
                }
            )
        );

        Assert.False(await ExpiredAsync());
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(1));
        host.App.Services.GetRequiredService<AccessPolicySnapshot>()
            .ReplaceRuntimeBlocks([], host.State.Base.Clock.GetUtcNow());
        Assert.True(await ExpiredAsync());

        async Task<bool> ExpiredAsync() =>
            (await OkAsync(Get(caller, AccessRoot + "/blocks")))
                .GetProperty("blocks")[0]
                .GetProperty("expired")
                .GetBoolean();
    }

    [Fact]
    public async Task TheHostZoneTestReportsEachZoneConditionAndTheScopes()
    {
        await using var host = new HttpFixture();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins(),
            access =>
            {
                access.HostZones =
                [
                    .. AccessHostZones,
                    new NetworkZone("v6", "Lab", ["2001:db8:1:2::/64"]),
                ];
                // Not the admin: the session /login is a Login point.
                access.HostRules =
                [
                    ContractorRule("any", ZoneCondition.Any),
                    ContractorRule("inside", ZoneCondition.InsideAny),
                    ContractorRule("outside", ZoneCondition.OutsideAll),
                ];
            }
        );
        Caller caller = await AccessAdminAsync(host);

        JsonElement inside = await TestAsync("198.51.100.7");
        JsonElement zone = Assert.Single(
            inside.GetProperty("zones").EnumerateArray()
        );
        Assert.Equal("hq", zone.GetProperty("id").GetString());
        Assert.Equal(
            "Headquarters",
            zone.GetProperty("displayName").GetString()
        );
        Assert.Equal("host", zone.GetProperty("scope").GetString());
        Assert.False(zone.GetProperty("deny").GetBoolean());
        Assert.Equal(["any", "inside"], RuleIds(inside));
        Assert.All(inside.GetProperty("rules").EnumerateArray(), rule =>
            Assert.Equal("host", rule.GetProperty("scope").GetString())
        );
        Assert.Equal(
            ["any", "outside"],
            RuleIds(await TestAsync("203.0.113.5"))
        );
        // An IPv6 address stays one.
        Assert.Equal(
            "v6",
            (await TestAsync("2001:db8:1:2::5"))
                .GetProperty("zones")[0]
                .GetProperty("id")
                .GetString()
        );
        // The longest address there is, and one character more.
        await TestAsync("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255");
        Assert.Equal(
            "Authentication.InvalidInput",
            await RefusedAsync(
                caller.RequestAsync(
                    HttpMethod.Post,
                    AccessRoot + "/zones/test",
                    new
                    {
                        address = "[ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255]",
                    }
                ),
                HttpStatusCode.BadRequest
            )
        );

        Task<JsonElement> TestAsync(string address) =>
            OkAsync(
                caller.RequestAsync(
                    HttpMethod.Post,
                    AccessRoot + "/zones/test",
                    new { address }
                )
            );
    }

    [Fact]
    public async Task TheTenantZoneTestShapesItsOwnZonesAndRules()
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
                Tenant("/zones/blocked"),
                new
                {
                    displayName = "Blocked",
                    networks = Names("203.0.113.0/24"),
                    kind = "deny",
                }
            )
        );
        await OkAsync(
            Put(
                caller,
                Tenant("/rules/everywhere"),
                new { points = Names("tenantEntry"), outcome = "allow" }
            )
        );

        JsonElement found = await OkAsync(
            caller.RequestAsync(
                HttpMethod.Post,
                Tenant("/zones/test"),
                new { address = "203.0.113.9" }
            )
        );
        JsonElement zone = Assert.Single(
            found.GetProperty("zones").EnumerateArray()
        );
        Assert.Equal("blocked", zone.GetProperty("id").GetString());
        Assert.Equal("Blocked", zone.GetProperty("displayName").GetString());
        Assert.Equal("tenant", zone.GetProperty("scope").GetString());
        Assert.True(zone.GetProperty("deny").GetBoolean());
        JsonElement rule = Assert.Single(
            found.GetProperty("rules").EnumerateArray()
        );
        Assert.Equal("everywhere", rule.GetProperty("id").GetString());
        Assert.Equal("tenant", rule.GetProperty("scope").GetString());
    }

    [Fact]
    public async Task TheZoneTestLimitAnswersTheLimitersRetryAfter()
    {
        await using var host = new HttpFixture();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins(),
            access =>
                access.ZoneTestLimit = new AttemptLimit(
                    TimeSpan.FromMinutes(1),
                    1
                )
        );
        Caller caller = await AccessAdminAsync(host);
        await OkAsync(
            caller.RequestAsync(
                HttpMethod.Post,
                AccessRoot + "/zones/test",
                new { address = "203.0.113.5" }
            )
        );

        using HttpResponseMessage limited = await caller.RequestAsync(
            HttpMethod.Post,
            AccessRoot + "/zones/test",
            new { address = "203.0.113.5" }
        );
        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        // The fixture limiter answers 60 seconds.
        Assert.Equal(
            TimeSpan.FromSeconds(60),
            limited.Headers.RetryAfter?.Delta
        );
    }

    [Fact]
    public async Task AFailedStoreReadIsCountedOnce()
    {
        using var metrics = new AccessMetrics();
        await using var host = new HttpFixture { PreserveContext = true };
        ShapingStore? shaping = null;
        var source = new SourceStub();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins(),
            more: services =>
            {
                services.AddSingleton<IAccessPolicyStore>(provider =>
                    shaping = new ShapingStore(
                        provider.GetRequiredService<
                            EfAccessPolicyStore<AccessStoreContext>
                        >()
                    )
                );
                services.AddSingleton<IAccessZoneSource>(source);
            }
        );
        Caller caller = await AccessAdminAsync(host);
        // The evaluator keeps the zones it read, so the wrapper of the later
        // zone test does not ask the source again.
        await OkAsync(
            caller.RequestAsync(
                HttpMethod.Post,
                Tenant("/zones/test"),
                new { address = "203.0.113.5" }
            )
        );
        int before = metrics.Seen.Count(seen => seen.Name == ZoneErrors);

        // A host route: only the handler reads the store.
        shaping!.ListFailure = new FaultingDatabaseException();
        Assert.Equal(
            "Authentication.AccessPolicyUnavailable",
            await RefusedAsync(
                Get(caller, AccessRoot + "/blocks"),
                HttpStatusCode.ServiceUnavailable
            )
        );
        Assert.Equal(
            before + 1,
            metrics.Seen.Count(seen => seen.Name == ZoneErrors)
        );

        shaping.ListFailure = null;
        source.Down = true;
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
        Assert.Equal(
            before + 2,
            metrics.Seen.Count(seen => seen.Name == ZoneErrors)
        );
    }

    [Fact]
    public async Task ABlockWriteOutlivesAFailedRefreshButNotABug()
    {
        await using var host = new HttpFixture();
        ShapingStore? shaping = null;
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins(),
            more: services =>
                services.AddSingleton<IAccessPolicyStore>(provider =>
                    shaping = new ShapingStore(
                        provider.GetRequiredService<
                            EfAccessPolicyStore<AccessStoreContext>
                        >()
                    )
                )
        );
        Caller caller = await AccessAdminAsync(host);

        shaping!.ListFailure = new FaultingDatabaseException();
        JsonElement written = await OkAsync(
            Put(
                caller,
                AccessRoot + "/blocks/one",
                new
                {
                    networks = Names("203.0.113.9"),
                    reason = "Seen",
                    permanent = true,
                }
            )
        );
        Assert.Equal("one", written.GetProperty("id").GetString());

        shaping.ListFailure = new InvalidOperationException(
            FlakyStore.BugMessage
        );
        Assert.Equal(
            FlakyStore.BugMessage,
            (
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    Put(
                        caller,
                        AccessRoot + "/blocks/two",
                        new
                        {
                            networks = Names("203.0.113.10"),
                            reason = "Seen",
                            permanent = true,
                        }
                    )
                )
            ).Message
        );
    }

    [Fact]
    public async Task AnInvalidStoredPolicyIsReadTwiceThenRefused()
    {
        await using var host = new HttpFixture();
        ShapingStore? shaping = null;
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins(),
            more: services =>
                services.AddSingleton<IAccessPolicyStore>(provider =>
                    shaping = new ShapingStore(
                        provider.GetRequiredService<
                            EfAccessPolicyStore<AccessStoreContext>
                        >()
                    )
                )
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
        // The rule's zone is gone from every read.
        shaping!.Shape = policy => policy with { Zones = [] };
        shaping.Reads = 0;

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
        Assert.Equal(2, shaping.Reads);
    }

    [Fact]
    public async Task ASourceThatCancelsOrFailsAsTheClientLeavesIsUnavailable()
    {
        using var metrics = new AccessMetrics();
        await using var host = new HttpFixture { PreserveContext = true };
        var source = new SlowSource();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins(),
            more: services =>
                services.AddSingleton<IAccessZoneSource>(provider =>
                {
                    source.Http =
                        provider.GetRequiredService<IHttpContextAccessor>();
                    return source;
                })
        );
        Caller caller = await AccessAdminAsync(host);
        // The evaluator keeps the zones it read for 30 seconds of the test
        // clock, so the wrapper of the later requests does not ask again.
        await OkAsync(TestAsync());

        // A source that cancels itself, the request still running, is
        // unavailable too.
        source.Mode = SlowSource.Cancel;
        Assert.Equal(
            "Authentication.AccessPolicyUnavailable",
            await RefusedAsync(TestAsync(), HttpStatusCode.ServiceUnavailable)
        );

        // A source that never answers is unavailable after its budget, and
        // its token is cancelled, which it may see after the answer.
        source.Mode = SlowSource.Hang;
        Assert.Equal(
            "Authentication.AccessPolicyUnavailable",
            await RefusedAsync(TestAsync(), HttpStatusCode.ServiceUnavailable)
        );
        await source.Stopped.Task.WaitAsync(TimeSpan.FromSeconds(30));

        // A source that fails as the client leaves is still counted.
        source.Mode = SlowSource.Abort;
        int before = metrics.Seen.Count(seen => seen.Name == ZoneErrors);
        await Assert.ThrowsAnyAsync<Exception>(TestAsync);
        // The client sees the abort before the server counts the failure.
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        while (metrics.Seen.Count(seen => seen.Name == ZoneErrors) == before)
        {
            await Task.Delay(10, limit.Token);
        }
        Assert.Equal(
            before + 1,
            metrics.Seen.Count(seen => seen.Name == ZoneErrors)
        );

        Task<HttpResponseMessage> TestAsync() =>
            caller.RequestAsync(
                HttpMethod.Post,
                Tenant("/zones/test"),
                new { address = "203.0.113.5" }
            );
    }

    [Fact]
    public async Task AnElevationWindowDoesNotAdmitTheAccessRoutes()
    {
        await using var host = new HttpFixture();
        await using AccessStoreFixture store = await StartAccessAsync(
            host,
            new AccessAdmins(),
            more: services =>
                services.Configure<TasselliIdentityOptions>(options =>
                    options.ElevationLifetime = TimeSpan.FromMinutes(5)
                )
        );
        Caller staff = await Caller.LoginAsync(host, SessionProfile.Native);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host, staff);
        await ElevateAsync(staff, await PasskeyStepUpAsync(staff, device));

        // The session's own login is Primary: the elevation does not count.
        foreach (string path in Names(Tenant("/zones"), AccessRoot + "/blocks"))
        {
            (HttpStatusCode status, _) = await ReplyAsync(
                await Get(staff, path)
            );
            Assert.Equal(HttpStatusCode.Unauthorized, status);
        }
    }

    private static AccessRule ContractorRule(string id, ZoneCondition zone) =>
        new(id, AccessPoint.Login, AccessOutcome.RequireMultiFactor)
        {
            Zone = zone,
            SubjectRoles = ["contractor"],
        };

    private static string[] RuleIds(JsonElement result) =>
        [
            .. result
                .GetProperty("rules")
                .EnumerateArray()
                .Select(rule => rule.GetProperty("id").GetString()!),
        ];

    // A list that is only a null, and one that ends with a null.
    private static string?[][] Nulls(string value) =>
        [
            [null],
            [value, null],
        ];

    // Forwards to the store, reshaping the tenant policy it reads and
    // counting the reads and writes; ListFailure, once set, fails the block
    // list.
    private sealed class ShapingStore(IAccessPolicyStore inner)
        : IAccessPolicyStore
    {
        public Func<
            AccessTenantPolicy,
            AccessTenantPolicy
        > Shape { get; set; } = policy => policy;

        public int Reads { get; set; }

        public int Writes { get; private set; }

        public Exception? ListFailure { get; set; }

        public async Task<AccessTenantPolicy> GetTenantPolicyAsync(
            string tenantId,
            CancellationToken cancellationToken
        )
        {
            Reads++;
            return Shape(
                await inner.GetTenantPolicyAsync(tenantId, cancellationToken)
            );
        }

        public Task<AccessTenantSettings> GetTenantSettingsAsync(
            string tenantId,
            CancellationToken cancellationToken
        ) => inner.GetTenantSettingsAsync(tenantId, cancellationToken);

        public Task PutTenantSettingsAsync(
            string tenantId,
            AccessTenantSettings settings,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) =>
            inner.PutTenantSettingsAsync(
                tenantId,
                settings,
                change,
                cancellationToken
            );

        public Task PutZoneAsync(
            string tenantId,
            TenantNetworkZone zone,
            AccessChangeContext change,
            CancellationToken cancellationToken
        )
        {
            Writes++;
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
        ) => inner.DeleteZoneAsync(tenantId, zoneId, change, cancellationToken);

        public Task PutRuleAsync(
            string tenantId,
            AccessRule rule,
            AccessChangeContext change,
            CancellationToken cancellationToken
        )
        {
            Writes++;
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
        ) => inner.DeleteRuleAsync(tenantId, ruleId, change, cancellationToken);

        public Task PutCountriesAsync(
            string tenantId,
            CountryConditions countries,
            AccessChangeContext change,
            CancellationToken cancellationToken
        )
        {
            Writes++;
            return inner.PutCountriesAsync(
                tenantId,
                countries,
                change,
                cancellationToken
            );
        }

        public Task<ImmutableArray<SourceBlock>> ListBlocksAsync(
            CancellationToken cancellationToken
        ) =>
            ListFailure is { } failure
                ? Task.FromException<ImmutableArray<SourceBlock>>(failure)
                : inner.ListBlocksAsync(cancellationToken);

        public Task PutBlockAsync(
            SourceBlock block,
            AccessChangeContext change,
            CancellationToken cancellationToken
        )
        {
            Writes++;
            return inner.PutBlockAsync(block, change, cancellationToken);
        }

        public Task<bool> DeleteBlockAsync(
            string blockId,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => inner.DeleteBlockAsync(blockId, change, cancellationToken);
    }

    // A zone source that answers no zones, cancels itself, never answers,
    // or aborts the request and then fails.
    private sealed class SlowSource : IAccessZoneSource
    {
        public const int Cancel = 1;
        public const int Abort = 2;
        public const int Answer = 3;
        public const int Hang = 4;

        public int Mode { get; set; } = Answer;

        public IHttpContextAccessor? Http { get; set; }

        public TaskCompletionSource Stopped { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public ValueTask<ImmutableArray<TenantNetworkZone>?> GetZonesAsync(
            string tenantId,
            CancellationToken cancellationToken
        )
        {
            switch (Mode)
            {
                case Cancel:
                    throw new OperationCanceledException();
                case Hang:
                    // Ignores the token, as a slow source may, and records
                    // only that it was told to stop.
                    cancellationToken.Register(() => Stopped.TrySetResult());
                    return new(
                        new TaskCompletionSource<ImmutableArray<TenantNetworkZone>?>().Task
                    );
                case Abort:
                    Http!.HttpContext!.Abort();
                    throw new InvalidOperationException("The source failed.");
                default:
                    return ValueTask.FromResult<ImmutableArray<TenantNetworkZone>?>([]);
            }
        }
    }
}
