using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Presence;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Infrastructure.Presence;
using Tasselli.Kernel.Security;
using Tasselli.Presence.AspNetCore;
using static Tasselli.Presence.Tests.PresenceHarness;

namespace Tasselli.Presence.Tests;

public sealed class PresenceHttpTests
{
    private const string Order = PresenceHost.Prefix + "/order/8812";

    [Fact]
    public async Task ABeatAnswersTheSnapshotOnTheWire()
    {
        await using PresenceHost host = await PresenceHost.StartAsync();
        using HttpClient anna = host.Client(PresenceHost.Caller(1));
        using HttpClient marco = host.Client(PresenceHost.Caller(2));

        using HttpResponseMessage first = await BeatAsync(
            anna,
            Client(1),
            "editing"
        );
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Equal("no-store", first.Headers.CacheControl?.ToString());
        Assert.Equal(
            """{"isSuccess":true,"value":{"viewers":[],"truncated":false,"beatIntervalSeconds":20}}""",
            Compact(await first.Content.ReadAsStringAsync())
        );

        using HttpResponseMessage second = await BeatAsync(
            marco,
            Client(2),
            "viewing"
        );
        using var body = JsonDocument.Parse(
            await second.Content.ReadAsStringAsync()
        );
        JsonElement viewer = Assert.Single(
            body.RootElement.GetProperty("value")
                .GetProperty("viewers")
                .EnumerateArray()
        );
        Assert.Equal(
            $$"""{"subject":{"authority":"{{Authority}}","userId":"{{Id(1)}}"},"state":"editing","self":false}""",
            viewer.GetRawText()
        );

        using HttpResponseMessage read = await marco.GetAsync(
            Order + "?clientId=" + Client(2)
        );
        Assert.Equal(HttpStatusCode.OK, read.StatusCode);
        Assert.Equal("no-store", read.Headers.CacheControl?.ToString());

        using HttpResponseMessage leave = await marco.PostAsJsonAsync(
            Order + "/leave",
            new { clientId = Client(2) }
        );
        Assert.Equal(HttpStatusCode.NoContent, leave.StatusCode);
        Assert.Equal("no-store", leave.Headers.CacheControl?.ToString());
    }

    [Fact]
    public async Task MalformedBodiesAnswerInvalidInput()
    {
        await using PresenceHost host = await PresenceHost.StartAsync();
        using HttpClient anna = host.Client(PresenceHost.Caller(1));
        foreach (
            (string text, string type) in ((string, string)[])
                [
                    (
                        """{"clientId":"0123456789abcdef","state":"Editing"}""",
                        "application/json"
                    ),
                    (
                        """{"clientId":"0123456789abcdef","state":1}""",
                        "application/json"
                    ),
                    ("""{"state":"viewing"}""", "application/json"),
                    (
                        """{"clientId":"short","state":"viewing"}""",
                        "application/json"
                    ),
                    ("""["0123456789abcdef"]""", "application/json"),
                    ("""{"clientId":""", "application/json"),
                    // Half a character, in a value and in a name.
                    (
                        """{"clientId":"0123456789\ud800abcdef","state":"viewing"}""",
                        "application/json"
                    ),
                    (
                        """{"clientId":"0123456789abcdef","\ud800tate":"viewing"}""",
                        "application/json"
                    ),
                    (
                        "clientId=0123456789abcdef&state=viewing",
                        "application/x-www-form-urlencoded"
                    ),
                    (
                        """{"clientId":"0123456789abcdef","state":"viewing","pad":"""
                            + "\""
                            + new string('x', 1000)
                            + "\"}",
                        "application/json"
                    ),
                ]
        )
        {
            using StringContent content = new(text, Encoding.UTF8, type);
            using HttpResponseMessage answer = await anna.PostAsync(
                Order + "/beat",
                content
            );
            await AssertFailureAsync(
                answer,
                HttpStatusCode.BadRequest,
                PresenceErrors.InvalidInput
            );
        }
        using HttpResponseMessage repeated = await anna.GetAsync(
            Order + "?clientId=" + Client(1) + "&clientId=" + Client(2)
        );
        await AssertFailureAsync(
            repeated,
            HttpStatusCode.BadRequest,
            PresenceErrors.InvalidInput
        );
        Assert.Equal(0, host.Authorizer.Calls);
    }

    [Fact]
    public async Task AnUnknownOrMalformedResourceAnswersNotFoundAndALeaveNoContent()
    {
        await using PresenceHost host = await PresenceHost.StartAsync();
        using HttpClient anna = host.Client(PresenceHost.Caller(1));
        using HttpClient unscoped = host.Client(
            PresenceHost.Caller(1),
            scope: "none"
        );
        host.Authorizer.Answer = (_, resource, _) =>
            ValueTask.FromResult(
                resource.ResourceId == "8812"
                    ? PresenceAccess.Shared
                    : PresenceAccess.Denied
            );

        foreach (
            (HttpClient client, string path) in new[]
            {
                (anna, PresenceHost.Prefix + "/order/9999"),
                (anna, PresenceHost.Prefix + "/Order/8812"),
                (anna, PresenceHost.Prefix + "/order/88%2012"),
                (unscoped, Order),
            }
        )
        {
            using HttpResponseMessage beat = await BeatAsync(
                client,
                Client(1),
                "viewing",
                path
            );
            await AssertFailureAsync(
                beat,
                HttpStatusCode.NotFound,
                PresenceErrors.NotFound
            );
            using HttpResponseMessage read = await client.GetAsync(path);
            await AssertFailureAsync(
                read,
                HttpStatusCode.NotFound,
                PresenceErrors.NotFound
            );
            using HttpResponseMessage leave = await client.PostAsJsonAsync(
                path + "/leave",
                new { clientId = Client(1) }
            );
            Assert.Equal(HttpStatusCode.NoContent, leave.StatusCode);
        }
    }

    [Fact]
    public async Task AnApiKeyOrNoSessionAnswersNotFound()
    {
        await using PresenceHost host = await PresenceHost.StartAsync();
        using HttpClient key = host.Client();
        key.DefaultRequestHeaders.Add("X-ApiKey", "1");
        using HttpResponseMessage beat = await BeatAsync(
            key,
            Client(1),
            "viewing"
        );
        await AssertFailureAsync(
            beat,
            HttpStatusCode.NotFound,
            PresenceErrors.NotFound
        );
        using HttpResponseMessage leave = await key.PostAsJsonAsync(
            Order + "/leave",
            new { clientId = Client(1) }
        );
        await AssertFailureAsync(
            leave,
            HttpStatusCode.NotFound,
            PresenceErrors.NotFound
        );

        using HttpClient anonymous = host.Client();
        using HttpResponseMessage refused = await BeatAsync(
            anonymous,
            Client(1),
            "viewing"
        );
        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        Assert.Equal(0, host.Authorizer.Calls);
    }

    [Fact]
    public async Task UnavailableAnswers503WithoutRetryAfterThroughBothPaths()
    {
        await using PresenceHost host = await PresenceHost.StartAsync();
        using HttpClient failing = host.Client(
            PresenceHost.Caller(1),
            scope: "fail"
        );
        using HttpResponseMessage beat = await BeatAsync(
            failing,
            Client(1),
            "viewing"
        );
        await AssertFailureAsync(
            beat,
            HttpStatusCode.ServiceUnavailable,
            PresenceErrors.Unavailable
        );
        Assert.Null(beat.Headers.RetryAfter);

        using HttpClient anna = host.Client(PresenceHost.Caller(1));
        host.Authorizer.Answer = (_, _, _) =>
            throw new InvalidOperationException("down");
        using HttpResponseMessage read = await anna.GetAsync(Order);
        await AssertFailureAsync(
            read,
            HttpStatusCode.ServiceUnavailable,
            PresenceErrors.Unavailable
        );

        using HttpResponseMessage thrown = await anna.GetAsync("/throws");
        await AssertFailureAsync(
            thrown,
            HttpStatusCode.ServiceUnavailable,
            PresenceErrors.Unavailable
        );
        Assert.Null(thrown.Headers.RetryAfter);
        Assert.DoesNotContain(host.Logs.Entries, entry =>
            entry.Message.Contains("t-42", StringComparison.Ordinal)
        );
    }

    [Fact]
    public async Task TheResourceCapAnswersConflict()
    {
        await using PresenceHost host = await PresenceHost.StartAsync(
            services =>
                services.Configure<PresenceOptions>(options =>
                    options.MaximumResourcesPerSession = 1
                )
        );
        using HttpClient anna = host.Client(PresenceHost.Caller(1));
        using HttpResponseMessage first = await BeatAsync(
            anna,
            Client(1),
            "viewing"
        );
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        using HttpResponseMessage second = await BeatAsync(
            anna,
            Client(1),
            "viewing",
            PresenceHost.Prefix + "/order/8813"
        );
        await AssertFailureAsync(
            second,
            HttpStatusCode.Conflict,
            PresenceErrors.TooManyResources
        );
    }

    [Fact]
    public async Task AnImpersonationReadsWithoutAppearing()
    {
        await using PresenceHost host = await PresenceHost.StartAsync();
        using HttpClient staff = host.Client(
            PresenceHost.Caller(1, session: 9, impersonated: true)
        );
        using HttpClient anna = host.Client(PresenceHost.Caller(1));
        using HttpResponseMessage beat = await BeatAsync(
            staff,
            Client(9),
            "editing"
        );
        Assert.Equal(HttpStatusCode.OK, beat.StatusCode);
        using HttpResponseMessage read = await anna.GetAsync(Order);
        using var body = JsonDocument.Parse(
            await read.Content.ReadAsStringAsync()
        );
        Assert.Equal(
            0,
            body.RootElement.GetProperty("value")
                .GetProperty("viewers")
                .GetArrayLength()
        );
    }

    [Fact]
    public void MappingNeedsTheNamesAndTheScopeSource()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.Services.AddSingleton<IPresenceAuthorizer>(
            new ScriptedAuthorizer()
        );
        builder.Services.AddTasselliPresence();
        builder.Services.AddTasselliPresenceMemoryStore();
        builder.Services.AddTasselliPresenceHub();
        using WebApplication app = builder.Build();
        Assert.Throws<InvalidOperationException>(() =>
            app.MapTasselliPresence("/presence", "app-user", "presence")
        );
        Assert.Throws<InvalidOperationException>(() =>
            app.MapTasselliPresenceHub("/hubs/presence", "app-user")
        );
        Assert.Throws<ArgumentException>(() =>
            app.MapTasselliPresence("/presence", " ", "presence")
        );
        Assert.Throws<ArgumentException>(() =>
            app.MapTasselliPresence("/presence", "app-user", "")
        );
        Assert.Throws<ArgumentException>(() =>
            app.MapTasselliPresenceHub("", "app-user")
        );
    }

    // The generated route code would read a missing IPresence from the request
    // body, so mapping the routes refuses it.
    [Fact]
    public void MappingRefusesAHostWithoutPresence()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.Services.AddSingleton<IPresenceScopeSource>(_ =>
            throw new NotSupportedException()
        );
        using WebApplication app = builder.Build();
        Assert.Contains(
            "AddTasselliPresence",
            Assert
                .Throws<InvalidOperationException>(() =>
                    app.MapTasselliPresence("/presence", "app-user", "presence")
                )
                .Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void TheCallerKeysMatchTheSessionHandler()
    {
        Assert.Equal(
            InteractiveSessionDefaults.Scheme,
            PresenceCallers.SessionScheme
        );
        Assert.Equal(
            InteractiveSessionDefaults.AuthorityClaim,
            PresenceCallers.AuthorityClaim
        );
        Assert.Equal(
            InteractiveSessionDefaults.SessionIdClaim,
            PresenceCallers.SessionIdClaim
        );
        Assert.Equal(
            InteractiveSessionDefaults.ActorKeyClaim,
            PresenceCallers.ActorKeyClaim
        );
        Assert.Equal(
            InteractiveSessionDefaults.RestrictionClaim,
            PresenceCallers.RestrictionClaim
        );
        Assert.Equal("tasselli:user_id", TasselliClaimTypes.UserId);
    }

    [Fact]
    public void ARestrictedSessionIsNoCallerWhereverTheHostAdmitsIt()
    {
        Assert.NotNull(PresenceCallers.From(Session()));
        Assert.Null(
            PresenceCallers.From(
                Session(
                    new Claim(
                        InteractiveSessionDefaults.RestrictionClaim,
                        "SetupRequired"
                    )
                )
            )
        );

        static ClaimsPrincipal Session(params Claim[] more) =>
            new(
                new ClaimsIdentity(
                    [
                        new(InteractiveSessionDefaults.AuthorityClaim, "tests"),
                        new(
                            TasselliClaimTypes.UserId,
                            Guid.NewGuid().ToString("D")
                        ),
                        new(
                            InteractiveSessionDefaults.SessionIdClaim,
                            Guid.NewGuid().ToString("N")
                        ),
                        .. more,
                    ],
                    InteractiveSessionDefaults.Scheme
                )
            );
    }

    private static Task<HttpResponseMessage> BeatAsync(
        HttpClient client,
        string clientId,
        string state,
        string path = Order
    ) => client.PostAsJsonAsync(path + "/beat", new { clientId, state });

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

    private static async Task AssertFailureAsync(
        HttpResponseMessage answer,
        HttpStatusCode status,
        string code
    )
    {
        Assert.Equal(status, answer.StatusCode);
        Assert.True(answer.Headers.CacheControl?.NoStore);
        using var body = JsonDocument.Parse(
            await answer.Content.ReadAsStringAsync()
        );
        Assert.False(body.RootElement.GetProperty("isSuccess").GetBoolean());
        Assert.Equal(
            code,
            body.RootElement.GetProperty("error")
                .GetProperty("code")
                .GetString()
        );
        Assert.False(
            string.IsNullOrEmpty(
                body.RootElement.GetProperty("traceId").GetString()
            )
        );
    }
}
