using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Scoping;
using Tasselli.Application.Usage;
using Tasselli.Search.AspNetCore;
using static Tasselli.Search.Tests.SearchHttpTests;

namespace Tasselli.Search.Tests;

public sealed class UsageHttpTests
{
    private const string Events = ApiHost.UsagePath + "/events";

    [Fact]
    public async Task EventsAreRecordedAndListsAnswerTheGoldenShapeWithNoStore()
    {
        await using ApiHost host = await ApiHost.StartAsync();
        using HttpClient anna = host.Client(ApiHost.Caller());
        host.Resolver.Show(new UsageKey(UsageKind.Record, "order:8812"));
        host.Resolver.Visible[new UsageKey(UsageKind.Record, "order:8812")] =
            new UsageItem(
                new UsageKey(UsageKind.Record, "order:8812"),
                "Order 8812",
                "/orders/8812"
            );

        using HttpResponseMessage written = await PostAsync(
            anna,
            Events,
            """{"events":[{"kind":"record","id":"order:8812"},{"kind":"page","id":"orders.list"}]}"""
        );

        Assert.Equal(HttpStatusCode.NoContent, written.StatusCode);
        Assert.Equal("no-store", written.Headers.CacheControl?.ToString());
        Assert.Equal(2, await RowsAsync(host));
        foreach (string route in new[] { "frequent", "recent" })
        {
            using HttpResponseMessage list = await anna.GetAsync(
                ApiHost.UsagePath + "/" + route + "?limit=5"
            );
            Assert.Equal(HttpStatusCode.OK, list.StatusCode);
            Assert.Equal("no-store", list.Headers.CacheControl?.ToString());
            Assert.Equal(
                """{"isSuccess":true,"value":{"items":[{"kind":"record","id":"order:8812","title":"Order 8812","subtitle":null,"link":"/orders/8812"}],"optedOut":false,"incomplete":false}}""",
                Compact(await list.Content.ReadAsStringAsync())
            );
        }
        using HttpResponseMessage pages = await anna.GetAsync(
            ApiHost.UsagePath + "/frequent?kind=page"
        );
        Assert.Contains(
            "\"items\":[]",
            await pages.Content.ReadAsStringAsync(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ForgetAndSettingsAnswerTheirShapes()
    {
        await using ApiHost host = await ApiHost.StartAsync();
        using HttpClient anna = host.Client(ApiHost.Caller());
        await PostAsync(
            anna,
            Events,
            """{"events":[{"kind":"page","id":"a"},{"kind":"page","id":"b"}]}"""
        );

        using HttpResponseMessage forget = await PostAsync(
            anna,
            ApiHost.UsagePath + "/forget",
            """{"items":[{"kind":"page","id":"a"}]}"""
        );
        Assert.Equal(HttpStatusCode.NoContent, forget.StatusCode);
        Assert.Equal("no-store", forget.Headers.CacheControl?.ToString());
        Assert.Equal(1, await RowsAsync(host));
        using HttpResponseMessage all = await PostAsync(
            anna,
            ApiHost.UsagePath + "/forget",
            """{"all":true}"""
        );
        Assert.Equal(HttpStatusCode.NoContent, all.StatusCode);
        Assert.Equal(0, await RowsAsync(host));

        using HttpResponseMessage enabled = await anna.GetAsync(
            ApiHost.UsagePath + "/settings"
        );
        Assert.Equal(
            """{"isSuccess":true,"value":{"enabled":true}}""",
            Compact(await enabled.Content.ReadAsStringAsync())
        );
        Assert.Equal("no-store", enabled.Headers.CacheControl?.ToString());
        using HttpResponseMessage off = await PostAsync(
            anna,
            ApiHost.UsagePath + "/settings",
            """{"enabled":false}"""
        );
        Assert.Equal(HttpStatusCode.NoContent, off.StatusCode);
        using HttpResponseMessage disabled = await anna.GetAsync(
            ApiHost.UsagePath + "/settings"
        );
        Assert.Contains(
            "\"enabled\":false",
            await disabled.Content.ReadAsStringAsync(),
            StringComparison.Ordinal
        );
        using HttpResponseMessage list = await anna.GetAsync(
            ApiHost.UsagePath + "/recent"
        );
        Assert.Contains(
            "\"optedOut\":true",
            await list.Content.ReadAsStringAsync(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task MalformedInputAnswersInvalidInput()
    {
        await using ApiHost host = await ApiHost.StartAsync();
        using HttpClient anna = host.Client(ApiHost.Caller());
        foreach (
            (string path, string body, string type) in ((
                string,
                string,
                string
            )[])
                [
                    (
                        Events,
                        """{"events":[{"kind":"Page","id":"a"}]}""",
                        "application/json"
                    ),
                    (
                        Events,
                        """{"events":[{"kind":2,"id":"a"}]}""",
                        "application/json"
                    ),
                    (
                        Events,
                        """{"events":[{"kind":"page","id":"has space"}]}""",
                        "application/json"
                    ),
                    (
                        Events,
                        """{"events":[{"kind":"page"}]}""",
                        "application/json"
                    ),
                    (Events, """{"events":"page"}""", "application/json"),
                    (Events, """{"events":[1]}""", "application/json"),
                    // A lone surrogate escape parses but has no string.
                    (
                        Events,
                        """{"events":[{"kind":"page","id":"\ud800"}]}""",
                        "application/json"
                    ),
                    (
                        Events,
                        """{"events":[{"kind":"\udc00","id":"a"}]}""",
                        "application/json"
                    ),
                    (Events, """{"nothing":[]}""", "application/json"),
                    (Events, """["a"]""", "application/json"),
                    (Events, """{"events":""", "application/json"),
                    (Events, "events=a", "application/x-www-form-urlencoded"),
                    (
                        Events,
                        "{\"events\":["
                            + string.Join(
                                ",",
                                Enumerable
                                    .Range(0, 33)
                                    .Select(n =>
                                        "{\"kind\":\"page\",\"id\":\"p"
                                        + n
                                        + "\"}"
                                    )
                            )
                            + "]}",
                        "application/json"
                    ),
                    (
                        ApiHost.UsagePath + "/forget",
                        """{"all":"yes"}""",
                        "application/json"
                    ),
                    (
                        ApiHost.UsagePath + "/forget",
                        """{}""",
                        "application/json"
                    ),
                    (
                        ApiHost.UsagePath + "/settings",
                        """{"enabled":"false"}""",
                        "application/json"
                    ),
                    (
                        ApiHost.UsagePath + "/settings",
                        """{}""",
                        "application/json"
                    ),
                ]
        )
        {
            using HttpResponseMessage answer = await PostAsync(
                anna,
                path,
                body,
                type
            );
            await AssertFailureAsync(
                answer,
                HttpStatusCode.BadRequest,
                UsageErrors.InvalidInput
            );
        }
        foreach (
            string query in new[]
            {
                "kind=Page",
                "kind=1",
                "kind=page&kind=action",
                "limit=0",
                "limit=999",
                "limit=abc",
                "limit=-1",
                "limit=1&limit=2",
            }
        )
        {
            using HttpResponseMessage answer = await anna.GetAsync(
                ApiHost.UsagePath + "/frequent?" + query
            );
            await AssertFailureAsync(
                answer,
                HttpStatusCode.BadRequest,
                UsageErrors.InvalidInput
            );
        }
        Assert.Equal(0, await RowsAsync(host));
    }

    [Fact]
    public async Task EveryBodyCapIsEnforced()
    {
        await using ApiHost host = await ApiHost.StartAsync();
        using HttpClient anna = host.Client(ApiHost.Caller());
        static string padded(string head, int total)
        {
            string tail = "\"}";
            return head
                + new string('x', total - head.Length - tail.Length)
                + tail;
        }

        using HttpResponseMessage eventsAt = await PostAsync(
            anna,
            Events,
            padded("{\"events\":[],\"pad\":\"", 8192)
        );
        using HttpResponseMessage eventsOver = await PostAsync(
            anna,
            Events,
            padded("{\"events\":[],\"pad\":\"", 8193)
        );
        using HttpResponseMessage forgetOver = await PostAsync(
            anna,
            ApiHost.UsagePath + "/forget",
            padded("{\"all\":true,\"pad\":\"", 8193)
        );
        using HttpResponseMessage settingsAt = await PostAsync(
            anna,
            ApiHost.UsagePath + "/settings",
            padded("{\"enabled\":true,\"pad\":\"", 256)
        );
        using HttpResponseMessage settingsOver = await PostAsync(
            anna,
            ApiHost.UsagePath + "/settings",
            padded("{\"enabled\":true,\"pad\":\"", 257)
        );

        Assert.Equal(HttpStatusCode.NoContent, eventsAt.StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, settingsAt.StatusCode);
        await AssertFailureAsync(
            eventsOver,
            HttpStatusCode.BadRequest,
            UsageErrors.InvalidInput
        );
        await AssertFailureAsync(
            forgetOver,
            HttpStatusCode.BadRequest,
            UsageErrors.InvalidInput
        );
        await AssertFailureAsync(
            settingsOver,
            HttpStatusCode.BadRequest,
            UsageErrors.InvalidInput
        );
    }

    [Fact]
    public async Task ARestrictedSessionIsForbiddenEvenWhereTheHostAdmitsIt()
    {
        await using ApiHost host = await ApiHost.StartAsync();
        using HttpClient restricted = host.Client(
            ApiHost.Caller(restricted: true)
        );

        using HttpResponseMessage events = await PostAsync(
            restricted,
            Events,
            """{"events":[]}"""
        );
        await AssertFailureAsync(
            events,
            HttpStatusCode.Forbidden,
            UsageErrors.Forbidden
        );
        foreach (string path in new[] { "/frequent", "/recent", "/settings" })
        {
            using HttpResponseMessage read = await restricted.GetAsync(
                ApiHost.UsagePath + path
            );
            await AssertFailureAsync(
                read,
                HttpStatusCode.Forbidden,
                UsageErrors.Forbidden
            );
        }
    }

    [Fact]
    public async Task ANonSessionPrincipalAndANullScopeAnswerForbiddenAndAScopeFailureUnavailable()
    {
        await using ApiHost host = await ApiHost.StartAsync();
        using HttpClient apiKey = host.Client();
        apiKey.DefaultRequestHeaders.Add("X-ApiKey", "k");
        using HttpClient unscoped = host.Client(
            ApiHost.Caller(),
            scope: "none"
        );
        using HttpClient failing = host.Client(ApiHost.Caller(), scope: "fail");

        foreach (HttpClient client in new[] { apiKey, unscoped })
        {
            using HttpResponseMessage events = await PostAsync(
                client,
                Events,
                """{"events":[]}"""
            );
            await AssertFailureAsync(
                events,
                HttpStatusCode.Forbidden,
                UsageErrors.Forbidden
            );
            using HttpResponseMessage list = await client.GetAsync(
                ApiHost.UsagePath + "/frequent"
            );
            await AssertFailureAsync(
                list,
                HttpStatusCode.Forbidden,
                UsageErrors.Forbidden
            );
        }
        // The setting belongs to the person, not to a scope.
        using HttpResponseMessage settings = await unscoped.GetAsync(
            ApiHost.UsagePath + "/settings"
        );
        Assert.Equal(HttpStatusCode.OK, settings.StatusCode);
        using HttpResponseMessage keySettings = await apiKey.GetAsync(
            ApiHost.UsagePath + "/settings"
        );
        await AssertFailureAsync(
            keySettings,
            HttpStatusCode.Forbidden,
            UsageErrors.Forbidden
        );
        using HttpResponseMessage down = await PostAsync(
            failing,
            Events,
            """{"events":[]}"""
        );
        await AssertFailureAsync(
            down,
            HttpStatusCode.ServiceUnavailable,
            UsageErrors.Unavailable
        );
        using HttpResponseMessage thrown = await failing.GetAsync(
            "/throws-usage"
        );
        Assert.Equal(HttpStatusCode.ServiceUnavailable, thrown.StatusCode);
        Assert.False(thrown.Headers.Contains("Retry-After"));
    }

    [Fact]
    public async Task ImpersonationWritesNothingReadsEmptyAndAnswers409OnASettingsChange()
    {
        await using ApiHost host = await ApiHost.StartAsync();
        using HttpClient staff = host.Client(
            ApiHost.Caller(1, impersonated: true)
        );

        using HttpResponseMessage events = await PostAsync(
            staff,
            Events,
            """{"events":[{"kind":"page","id":"a"}]}"""
        );
        using HttpResponseMessage list = await staff.GetAsync(
            ApiHost.UsagePath + "/frequent"
        );
        using HttpResponseMessage settings = await PostAsync(
            staff,
            ApiHost.UsagePath + "/settings",
            """{"enabled":false}"""
        );

        Assert.Equal(HttpStatusCode.NoContent, events.StatusCode);
        Assert.Equal(0, await RowsAsync(host));
        Assert.Contains(
            "\"items\":[]",
            await list.Content.ReadAsStringAsync(),
            StringComparison.Ordinal
        );
        await AssertFailureAsync(
            settings,
            HttpStatusCode.Conflict,
            "Impersonation.ActorRefused"
        );
        using var body = JsonDocument.Parse(
            await settings.Content.ReadAsStringAsync()
        );
        Assert.Equal(
            "usage.settings",
            body.RootElement.GetProperty("error")
                .GetProperty("action")
                .GetString()
        );
        using HttpClient anna = host.Client(ApiHost.Caller());
        Assert.Contains(
            "\"enabled\":true",
            await anna.GetStringAsync(ApiHost.UsagePath + "/settings"),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ImpersonationCannotReadThePersonsSetting()
    {
        await using ApiHost host = await ApiHost.StartAsync();
        using HttpClient anna = host.Client(ApiHost.Caller());
        using HttpClient staff = host.Client(
            ApiHost.Caller(1, impersonated: true)
        );
        using HttpResponseMessage off = await PostAsync(
            anna,
            ApiHost.UsagePath + "/settings",
            """{"enabled":false}"""
        );
        Assert.Equal(HttpStatusCode.NoContent, off.StatusCode);

        using HttpResponseMessage read = await staff.GetAsync(
            ApiHost.UsagePath + "/settings"
        );

        await AssertFailureAsync(
            read,
            HttpStatusCode.Conflict,
            "Impersonation.ActorRefused"
        );
        string body = await read.Content.ReadAsStringAsync();
        Assert.DoesNotContain("enabled", body, StringComparison.Ordinal);
        Assert.Contains("usage.settings", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TheScopeComesFromTheSourceAndNeverFromTheRequest()
    {
        await using ApiHost host = await ApiHost.StartAsync();
        using HttpClient anna = host.Client(ApiHost.Caller());
        using HttpClient other = host.Client(ApiHost.Caller(), scope: "t-77");

        await PostAsync(
            anna,
            Events,
            """{"events":[{"kind":"page","id":"a"}],"tenant":"t-77"}"""
        );

        Assert.Equal(1, await RowsAsync(host));
        host.Resolver.Show(new UsageKey(UsageKind.Page, "a"));
        string foreign = await other.GetStringAsync(
            ApiHost.UsagePath + "/frequent"
        );
        Assert.Contains("\"items\":[]", foreign, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ACallerBuiltFromAnImpersonationPrincipalIsFlagged()
    {
        await using ApiHost host = await ApiHost.StartAsync();
        using HttpClient staff = host.Client(
            ApiHost.Caller(1, impersonated: true)
        );
        Assert.Equal(
            HttpStatusCode.NoContent,
            (await PostAsync(staff, Events, """{"events":[]}""")).StatusCode
        );

        System.Security.Claims.ClaimsPrincipal session = new(
            new System.Security.Claims.ClaimsIdentity(
                [
                    new("tasselli:authority", SearchHarness.Authority),
                    new("tasselli:user_id", SearchHarness.Id(1).ToString("D")),
                    new(
                        "tasselli:session_id",
                        SearchHarness.Id(1001).ToString("N")
                    ),
                    new("tasselli:actor_key", "staff"),
                ],
                "TasselliSession"
            )
        );
        System.Security.Claims.ClaimsPrincipal apiKey = new(
            new System.Security.Claims.ClaimsIdentity(
                [new("tasselli:user_id", SearchHarness.Id(1).ToString("D"))],
                "TasselliApiKey"
            )
        );

        Assert.True(UsageCallers.From(session)!.Impersonated);
        Assert.Null(UsageCallers.From(apiKey));
        Assert.Null(UsageCallers.From(null));
        Assert.Null(SearchCallers.From(session, null));
        Assert.True(
            SearchCallers
                .From(
                    session,
                    new(
                        new(
                            SearchHarness.Authority,
                            "u",
                            Tasselli
                                .Kernel
                                .Security
                                .Authorization
                                .PermissionActorKind
                                .Human
                        )
                    )
                )!
                .Impersonated
        );
    }

    private static async Task<HttpResponseMessage> PostAsync(
        HttpClient client,
        string path,
        string body,
        string type = "application/json"
    )
    {
        using StringContent content = new(body, Encoding.UTF8, type);
        return await client.PostAsync(path, content);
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

    private static async Task<int> RowsAsync(ApiHost host, int user = 1)
    {
        await using AsyncServiceScope scope =
            host.App.Services.CreateAsyncScope();
        return (
            await scope
                .ServiceProvider.GetRequiredService<IUsageStore>()
                .ListAsync(
                    UsageKeys.SubjectKey(UsageHarness.Subject(user)),
                    UsageKeys.ScopeKey(new WorkScope("t-42", "c-7", "crm")),
                    null,
                    UsageOrder.Rank,
                    0,
                    100
                )
        ).Count;
    }
}
