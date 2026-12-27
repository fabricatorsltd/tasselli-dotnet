using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Scoping;
using Tasselli.Application.Search;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Infrastructure.Search;
using Tasselli.Infrastructure.Usage;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Security;
using Tasselli.Kernel.Security.Authorization;
using Tasselli.Search.AspNetCore;
using static Tasselli.Search.Tests.SearchHarness;

namespace Tasselli.Search.Tests;

public sealed class SearchHttpTests
{
    [Fact]
    public async Task ASearchAnswersTheGoldenShapeWithNoStoreAndScoresRoundedToFourDecimals()
    {
        await using ApiHost host = await ApiHost.StartAsync();
        using HttpClient anna = host.Client(ApiHost.Caller());
        host.Scripts.Of<TagA>().Run = Returns(
            new SearchHit("order", "8812", "Order 8812", 1.0)
            {
                Subtitle = "Example Ltd",
                Link = "/orders/8812",
                Group = "orders",
            },
            new SearchHit("order", "9", "Order 9", 0.123456)
            {
                Link = "/orders/9",
            }
        );
        host.Scripts.Of<TagB>().Run = (_, _) =>
            throw new InvalidOperationException("x");

        using HttpResponseMessage answer = await PostAsync(
            anna,
            """{"query":"INV-2026-000142","limit":5}"""
        );

        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        Assert.Equal("no-store", answer.Headers.CacheControl?.ToString());
        Assert.Equal(
            """{"isSuccess":true,"value":{"results":[{"type":"order","id":"8812","title":"Order 8812","subtitle":"Example Ltd","link":"/orders/8812","score":1,"group":"orders"},{"type":"order","id":"9","title":"Order 9","subtitle":null,"link":"/orders/9","score":0.1235,"group":"orders"}],"incomplete":["invoices"],"truncated":false}}""",
            Compact(await answer.Content.ReadAsStringAsync())
        );
    }

    [Fact]
    public async Task TheQueryTravelsInTheBodyAndNeverInTheUrl()
    {
        await using ApiHost host = await ApiHost.StartAsync();
        using HttpClient anna = host.Client(ApiHost.Caller());

        using HttpResponseMessage answer = await PostAsync(
            anna,
            """{"query":"canary-tax-code-001"}"""
        );

        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        string request = Assert.Single(host.Seen.Requests);
        Assert.Equal("POST /search", request);
        Assert.DoesNotContain("canary", request, StringComparison.Ordinal);
        Assert.Equal(
            "canary-tax-code-001",
            Assert.Single(host.Scripts.Of<TagA>().Queries).Text
        );
        Assert.DoesNotContain(
            "canary",
            host.Logs.All,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task TheBodyCapFollowsTheMaximumQueryLength()
    {
        await using ApiHost host = await ApiHost.StartAsync();
        using HttpClient anna = host.Client(ApiHost.Caller());
        // 6 * 200 + 256 = 1456 bytes by default.
        static string padding(int total)
        {
            string head = "{\"query\":\"abcd\",\"pad\":\"";
            string tail = "\"}";
            return head
                + new string('x', total - head.Length - tail.Length)
                + tail;
        }

        using HttpResponseMessage atCap = await PostAsync(anna, padding(1456));
        using HttpResponseMessage over = await PostAsync(anna, padding(1457));

        Assert.Equal(HttpStatusCode.OK, atCap.StatusCode);
        await AssertFailureAsync(
            over,
            HttpStatusCode.BadRequest,
            SearchErrors.InvalidInput
        );
    }

    [Fact]
    public async Task AMalformedBodyOrQueryAnswersInvalidInput()
    {
        await using ApiHost host = await ApiHost.StartAsync();
        using HttpClient anna = host.Client(ApiHost.Caller());
        foreach (
            (string body, string type) in ((string, string)[])
                [
                    ("""{"query":1}""", "application/json"),
                    ("""{"limit":5}""", "application/json"),
                    ("""["a"]""", "application/json"),
                    ("""{"query":""", "application/json"),
                    ("""{"query":"ab","limit":"5"}""", "application/json"),
                    ("""{"query":"ab","limit":1.5}""", "application/json"),
                    ("""{"query":"ab","limit":0}""", "application/json"),
                    ("""{"query":"ab","limit":9999}""", "application/json"),
                    ("""{"query":"a"}""", "application/json"),
                    ("""{"query":"   "}""", "application/json"),
                    ("""{"query":"bad\u0007text"}""", "application/json"),
                    // A lone surrogate escape parses but has no string.
                    ("""{"query":"ab\ud800cd"}""", "application/json"),
                    ("""{"\ud800uery":"abcd"}""", "application/json"),
                    ("query=abcd", "application/x-www-form-urlencoded"),
                ]
        )
        {
            using HttpResponseMessage answer = await PostAsync(
                anna,
                body,
                type
            );
            await AssertFailureAsync(
                answer,
                HttpStatusCode.BadRequest,
                SearchErrors.InvalidInput
            );
        }
        Assert.Equal(0, host.Scripts.Of<TagA>().Calls);
    }

    [Fact]
    public async Task ANonSessionPrincipalANullScopeAndANullBindingAnswerForbidden()
    {
        await using ApiHost host = await ApiHost.StartAsync();
        using HttpClient apiKey = host.Client();
        apiKey.DefaultRequestHeaders.Add("X-ApiKey", "k");
        using HttpClient unscoped = host.Client(
            ApiHost.Caller(),
            scope: "none"
        );
        using HttpClient badScope = host.Client(ApiHost.Caller(), scope: "bad");
        using HttpClient unbound = host.Client(ApiHost.Caller(), bind: "none");

        foreach (
            HttpClient client in new[] { apiKey, unscoped, badScope, unbound }
        )
        {
            using HttpResponseMessage answer = await PostAsync(
                client,
                """{"query":"abcd"}"""
            );
            await AssertFailureAsync(
                answer,
                HttpStatusCode.Forbidden,
                SearchErrors.Forbidden
            );
        }
        Assert.Equal(0, host.Scripts.Of<TagA>().Constructed);
    }

    [Fact]
    public async Task AScopeSourceBinderOrPermissionFailureAnswersUnavailableWithoutRetryAfter()
    {
        await using ApiHost host = await ApiHost.StartAsync();
        using HttpClient failingScope = host.Client(
            ApiHost.Caller(),
            scope: "fail"
        );
        using HttpClient failingBinder = host.Client(
            ApiHost.Caller(),
            bind: "fail"
        );
        using HttpClient anna = host.Client(ApiHost.Caller());

        foreach (HttpClient client in new[] { failingScope, failingBinder })
        {
            using HttpResponseMessage answer = await PostAsync(
                client,
                """{"query":"abcd"}"""
            );
            await AssertFailureAsync(
                answer,
                HttpStatusCode.ServiceUnavailable,
                SearchErrors.Unavailable
            );
        }
        host.Permissions.Fault = (_, _) =>
            throw new InvalidOperationException("db down");
        using HttpResponseMessage permission = await PostAsync(
            anna,
            """{"query":"abcd"}"""
        );
        await AssertFailureAsync(
            permission,
            HttpStatusCode.ServiceUnavailable,
            SearchErrors.Unavailable
        );
        Assert.Equal(0, host.Scripts.Of<TagA>().Constructed);
        Assert.DoesNotContain(
            "db down",
            host.Logs.All,
            StringComparison.Ordinal
        );

        // The exception handler answers the same status for a thrown error.
        using HttpResponseMessage thrown = await anna.GetAsync("/throws");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, thrown.StatusCode);
        Assert.False(thrown.Headers.Contains("Retry-After"));
        Assert.Contains(
            SearchErrors.Unavailable,
            await thrown.Content.ReadAsStringAsync(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task TheBinderReceivesTheTrustedScopeAsTheResourceObject()
    {
        await using ApiHost host = await ApiHost.StartAsync();
        using HttpClient anna = host.Client(ApiHost.Caller(), scope: "t-77");

        await PostAsync(anna, """{"query":"abcd"}""");

        WorkScope scope = Assert.IsType<WorkScope>(
            Assert.Single(host.Seen.BoundResources)
        );
        Assert.Equal("t-77", scope.Tenant);
        Assert.Equal(
            "t-77",
            Assert.Single(host.Scripts.Of<TagA>().Queries).Scope.Tenant
        );
    }

    [Fact]
    public async Task AScopeInTheBodyIsIgnored()
    {
        await using ApiHost host = await ApiHost.StartAsync();
        using HttpClient anna = host.Client(ApiHost.Caller());

        await PostAsync(
            anna,
            """{"query":"abcd","tenant":"t-evil","scope":{"tenant":"t-evil"}}"""
        );

        Assert.Equal(
            "t-42",
            Assert.Single(host.Scripts.Of<TagA>().Queries).Scope.Tenant
        );
    }

    [Fact]
    public async Task TheMapMethodsRefuseBlankPoliciesAndMissingServices()
    {
        await using ApiHost host = await ApiHost.StartAsync();
        Assert.Throws<ArgumentException>(() =>
            host.App.MapTasselliSearch("/s2", " ", "search")
        );
        Assert.Throws<ArgumentException>(() =>
            host.App.MapTasselliSearch("/s2", "app-user", "")
        );
        Assert.Throws<ArgumentException>(() =>
            host.App.MapTasselliUsage("/u2", "", "usage")
        );
        Assert.Throws<ArgumentException>(() =>
            host.App.MapTasselliUsage("/u2", "app-user", " ")
        );

        foreach (
            (Action<IServiceCollection> remove, bool search) in ((
                Action<IServiceCollection>,
                bool
            )[])
                [
                    (services => services.RemoveAll<IWorkScopeSource>(), true),
                    (
                        services =>
                            services.RemoveAll<Tasselli.Kernel.AspNetCore.IPermissionRequestBinder>(),
                        true
                    ),
                    (services => services.RemoveAll<ISearch>(), true),
                    (services => services.RemoveAll<IWorkScopeSource>(), false),
                    (
                        services =>
                            services.RemoveAll<Tasselli.Application.Usage.IUsageMemory>(),
                        false
                    ),
                ]
        )
        {
            WebApplicationBuilder builder = WebApplication.CreateBuilder();
            builder.Services.AddLogging();
            builder.Services.AddTasselliAuthorization();
            builder.Services.AddScoped<
                Tasselli.Kernel.AspNetCore.IPermissionRequestBinder,
                ApiHost.HeaderBinder
            >();
            builder.Services.AddSingleton<ApiHost.Recorder>();
            builder.Services.AddSingleton<
                IWorkScopeSource,
                ApiHost.HeaderScope
            >();
            builder.Services.AddTasselliSearch();
            builder.Services.AddSingleton<
                Tasselli.Application.Usage.IUsageItemResolver,
                ScriptedResolver
            >();
            builder.Services.AddTasselliUsage();
            builder.Services.AddTasselliUsageMemoryStore();
            remove(builder.Services);
            WebApplication app = builder.Build();

            Assert.Throws<InvalidOperationException>(() =>
                search
                    ? app.MapTasselliSearch("/s", "p", "r")
                    : app.MapTasselliUsage("/u", "p", "r")
            );
        }
    }

    [Fact]
    public void TheClaimNamesAreTheOnesTheSessionHandlerWrites()
    {
        Assert.Equal(
            InteractiveSessionDefaults.Scheme,
            SessionPrincipal.SessionScheme
        );
        Assert.Equal(
            InteractiveSessionDefaults.AuthorityClaim,
            SessionPrincipal.AuthorityClaim
        );
        Assert.Equal(
            InteractiveSessionDefaults.SessionIdClaim,
            SessionPrincipal.SessionIdClaim
        );
        Assert.Equal(
            InteractiveSessionDefaults.ActorKeyClaim,
            SessionPrincipal.ActorKeyClaim
        );
        Assert.Equal(
            InteractiveSessionDefaults.RestrictionClaim,
            SessionPrincipal.RestrictionClaim
        );
    }

    [Fact]
    public async Task ARestrictedSessionIsForbiddenEvenWhereTheHostAdmitsIt()
    {
        await using ApiHost host = await ApiHost.StartAsync();
        using HttpClient restricted = host.Client(
            ApiHost.Caller(restricted: true)
        );

        using HttpResponseMessage answer = await PostAsync(
            restricted,
            """{"query":"abcd"}"""
        );

        await AssertFailureAsync(
            answer,
            HttpStatusCode.Forbidden,
            SearchErrors.Forbidden
        );
        Assert.Equal(0, host.Scripts.Of<TagA>().Constructed);
        // A product's own RecordAsync call refuses it too.
        Assert.NotNull(UsageCallers.From(Session(restricted: false)));
        Assert.Null(UsageCallers.From(Session(restricted: true)));

        static ClaimsPrincipal Session(bool restricted) =>
            new(
                new ClaimsIdentity(
                    [
                        new(
                            InteractiveSessionDefaults.AuthorityClaim,
                            Authority
                        ),
                        new(TasselliClaimTypes.UserId, Id(1).ToString("D")),
                        new(
                            InteractiveSessionDefaults.SessionIdClaim,
                            Id(2).ToString("N")
                        ),
                        .. restricted
                            ? new Claim[]
                            {
                                new(
                                    InteractiveSessionDefaults.RestrictionClaim,
                                    "SetupRequired"
                                ),
                            }
                            : [],
                    ],
                    InteractiveSessionDefaults.Scheme
                )
            );
    }

    [Fact]
    public async Task ImpersonationRunsWithTheBinderPermissionsAndMarksTheCaller()
    {
        await using ApiHost host = await ApiHost.StartAsync();
        using HttpClient staff = host.Client(
            ApiHost.Caller(1, impersonated: true)
        );

        using HttpResponseMessage answer = await PostAsync(
            staff,
            """{"query":"abcd"}"""
        );

        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        Assert.Equal(1, host.Scripts.Of<TagA>().Calls);
    }

    [Fact]
    public async Task TheDeadlineCountsFromTheRequestStartAndNotFromTheFanOut()
    {
        // The binder spends most of the deadline: the provider that never
        // answers is cut at the deadline of the request, not a full deadline
        // after the binder.
        await using ApiHost host = await ApiHost.StartAsync(
            search: o =>
            {
                o.Deadline = TimeSpan.FromSeconds(1);
                o.ProviderTimeout = TimeSpan.FromSeconds(1);
                o.AuthorizationTimeout = TimeSpan.FromSeconds(3);
            },
            services: services =>
                services.AddScoped<IPermissionRequestBinder>(
                    _ => new SlowBinder(TimeSpan.FromMilliseconds(700))
                )
        );
        using HttpClient anna = host.Client(ApiHost.Caller());
        host.Scripts.Of<TagA>().Run = async (_, token) =>
        {
            await Task.Delay(Timeout.Infinite, token);
            return [];
        };
        host.Scripts.Of<TagB>().Run = Returns(
            new SearchHit("invoice", "1", "Invoice 1", 0.5)
            {
                Link = "/invoices/1",
            }
        );

        var watch = System.Diagnostics.Stopwatch.StartNew();
        using HttpResponseMessage answer = await PostAsync(
            anna,
            """{"query":"abcd"}"""
        );
        watch.Stop();

        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        Assert.Contains(
            "\"incomplete\":[\"orders\"]",
            Compact(await answer.Content.ReadAsStringAsync()),
            StringComparison.Ordinal
        );
        // A deadline counted from the fan-out answers after about 1.7 s.
        Assert.InRange(
            watch.Elapsed,
            TimeSpan.FromSeconds(0.7),
            TimeSpan.FromSeconds(1.45)
        );
    }

    [Fact]
    public async Task ADeadlineSpentBeforeTheFanOutCallsNoProvider()
    {
        await using ApiHost host = await ApiHost.StartAsync(
            search: o =>
            {
                o.Deadline = TimeSpan.FromMilliseconds(300);
                o.ProviderTimeout = TimeSpan.FromMilliseconds(300);
                o.AuthorizationTimeout = TimeSpan.FromSeconds(3);
            },
            services: services =>
                services.AddScoped<IPermissionRequestBinder>(
                    _ => new SlowBinder(TimeSpan.FromMilliseconds(500))
                )
        );
        using HttpClient anna = host.Client(ApiHost.Caller());

        using HttpResponseMessage answer = await PostAsync(
            anna,
            """{"query":"abcd"}"""
        );

        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        Assert.Equal(
            """{"isSuccess":true,"value":{"results":[],"incomplete":["orders","invoices"],"truncated":false}}""",
            Compact(await answer.Content.ReadAsStringAsync())
        );
        Assert.Equal(0, host.Scripts.Of<TagA>().Constructed);
        Assert.Equal(0, host.Scripts.Of<TagB>().Constructed);
    }

    internal static async Task AssertFailureAsync(
        HttpResponseMessage response,
        HttpStatusCode status,
        string code
    )
    {
        Assert.Equal(status, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        using var body = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        Assert.False(body.RootElement.GetProperty("isSuccess").GetBoolean());
        Assert.Equal(
            code,
            body.RootElement.GetProperty("error")
                .GetProperty("code")
                .GetString()
        );
        Assert.True(body.RootElement.TryGetProperty("traceId", out _));
        Assert.False(response.Headers.Contains("Retry-After"));
    }

    private static async Task<HttpResponseMessage> PostAsync(
        HttpClient client,
        string body,
        string type = "application/json"
    )
    {
        using StringContent content = new(body, Encoding.UTF8, type);
        return await client.PostAsync(ApiHost.SearchPath, content);
    }

    private static string Compact(string json)
    {
        using var document = JsonDocument.Parse(json);
        JsonElement root = document.RootElement;
        return "{\"isSuccess\":"
            + root.GetProperty("isSuccess").GetRawText()
            + ",\"value\":"
            + root.GetProperty("value").GetRawText()
            + "}";
    }

    // Binds the same actor as the host's binder after a delay.
    private sealed class SlowBinder(TimeSpan delay) : IPermissionRequestBinder
    {
        public async Task<PermissionBinding?> BindAsync(
            System.Security.Claims.ClaimsPrincipal principal,
            object? resource,
            CancellationToken cancellationToken = default
        )
        {
            await Task.Delay(delay, cancellationToken);
            return new PermissionBinding(
                new PermissionActor(
                    SearchHarness.Authority,
                    "user-1",
                    PermissionActorKind.Human
                )
            );
        }
    }
}
