using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Notifications;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Notifications.AspNetCore;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

// The inbox routes of NT 9.1 against the real store: every answer, its
// status and code, and the mapping guards.
public sealed class NotificationHttpTests
{
    private const string Scope = "a/1";

    [Fact]
    public async Task MappingThrowsWithoutPoliciesOrNotificationServices()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        await using WebApplication app = Builder(fixture).Build();
        Assert.ThrowsAny<ArgumentException>(() =>
            app.MapTasselliNotifications("/notifications", "", "inbox")
        );
        Assert.ThrowsAny<ArgumentException>(() =>
            app.MapTasselliNotifications("/notifications", "notifications", " ")
        );
        Assert.ThrowsAny<ArgumentException>(() =>
            app.MapTasselliNotifications("/notifications", null!, "inbox")
        );

        WebApplicationBuilder bare = WebApplication.CreateBuilder();
        bare.WebHost.UseTestServer();
        await using WebApplication empty = bare.Build();
        InvalidOperationException missing =
            Assert.Throws<InvalidOperationException>(() =>
                empty.MapTasselliNotifications(
                    "/notifications",
                    "notifications",
                    "inbox"
                )
            );
        Assert.Contains(
            "AddTasselliNotifications",
            missing.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public Task EveryRouteAnswersAsSpecifiedOnSqlite() =>
        EveryRouteAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task EveryRouteAnswersAsSpecifiedOnTheTestServer() =>
        EveryRouteAsync(server: true);

    [Fact]
    public async Task RoutesNeedTheAuthorizationPolicy()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        await using WebApplication app = await StartAsync(fixture);
        using HttpClient anonymous = app.GetTestClient();
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            (
                await anonymous.GetAsync("/notifications/unread?scope=a/1")
            ).StatusCode
        );
        Assert.Equal(0, fixture.Access.ReaderCalls);
    }

    [Fact]
    public async Task A_type_that_allows_push_shows_the_setting_and_takes_it()
    {
        const string PushType = "helpdesk.push";
        await using NotificationStoreFixture fixture = await CreateAsync();
        WebApplicationBuilder builder = Builder(fixture);
        builder.Services.AddTasselliNotificationTypes(types =>
            types.Add(PushType, type =>
                type.PublisherTexts()
                    .Allow(InboxChannel.InApp, InboxChannel.Push)
            )
        );
        await using WebApplication app = await StartAsync(fixture, builder);
        fixture.Access.Reader("ada", "a/1", Subject(1));
        HttpClient ada = Client(app, "ada");
        string url = $"/notifications/preferences/{PushType}?scope=a/1";

        Assert.Equal(
            """{"inApp":"on","mail":"off","push":"on"}""",
            await ChannelsAsync(ada, PushType)
        );
        await NoContentAsync(
            await ada.PutAsJsonAsync(
                url,
                new { channel = "push", setting = "off" }
            )
        );
        Assert.Equal(
            """{"inApp":"on","mail":"off","push":"off"}""",
            await ChannelsAsync(ada, PushType)
        );
        await FailsAsync(
            await ada.PutAsJsonAsync(
                url,
                new { channel = "push", setting = "daily" }
            ),
            HttpStatusCode.BadRequest,
            NotificationErrors.InvalidSetting
        );

        // A type without push answers as before and refuses the channel.
        Assert.Equal(
            """{"inApp":"on","mail":"immediate"}""",
            await ChannelsAsync(ada, TicketType)
        );
        await FailsAsync(
            await ada.PutAsJsonAsync(
                $"/notifications/preferences/{TicketType}?scope=a/1",
                new { channel = "push", setting = "on" }
            ),
            HttpStatusCode.BadRequest,
            NotificationErrors.InvalidSetting
        );
    }

    private static async Task EveryRouteAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server
        );
        fixture.Access.Reader("ada", Scope, Subject(1));
        fixture.Access.VisibleTypes = [TicketType, MandatoryType, QuietType];
        fixture.Access.Scopes.Add(new(Scope, "Team A"));
        fixture.Access.Scopes.Add(new("b/2", "Team B"));
        Guid older = (
            await fixture.PublishAsync(Publication(Scope, "first"))
        ).NotificationId;
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        Guid newer = (
            await fixture.PublishAsync(Publication(Scope, "second"))
        ).NotificationId;
        await using WebApplication app = await StartAsync(fixture);
        using HttpClient ada = Client(app, "ada");

        // List: newest first, one per page, the cursor ends on the last page.
        JsonElement first = await ValueAsync(
            await ada.GetAsync("/notifications?scope=a/1&limit=1")
        );
        JsonElement item = Assert.Single(
            first.GetProperty("items").EnumerateArray()
        );
        Assert.Equal(newer, item.GetProperty("id").GetGuid());
        Assert.Equal(
            [
                "id",
                "type",
                "tone",
                "title",
                "text",
                "link",
                "locale",
                "createdAt",
                "read",
            ],
            item.EnumerateObject().Select(property => property.Name)
        );
        Assert.Equal(TicketType, item.GetProperty("type").GetString());
        Assert.Equal("info", item.GetProperty("tone").GetString());
        Assert.Equal("en", item.GetProperty("locale").GetString());
        Assert.Equal(JsonValueKind.Null, item.GetProperty("link").ValueKind);
        Assert.False(item.GetProperty("read").GetBoolean());
        Assert.Equal(
            fixture.Clock.Now,
            item.GetProperty("createdAt").GetDateTimeOffset()
        );
        Assert.Equal(2, first.GetProperty("unread").GetInt32());
        Assert.False(first.GetProperty("unreadCapped").GetBoolean());
        string after = first.GetProperty("nextAfter").GetString()!;
        JsonElement second = await ValueAsync(
            await ada.GetAsync(
                "/notifications?scope=a/1&limit=1&after="
                    + Uri.EscapeDataString(after)
            )
        );
        Assert.Equal(
            older,
            Assert
                .Single(second.GetProperty("items").EnumerateArray())
                .GetProperty("id")
                .GetGuid()
        );
        Assert.Equal(
            JsonValueKind.Null,
            second.GetProperty("nextAfter").ValueKind
        );
        Assert.Equal(
            2,
            (await ValueAsync(await ada.GetAsync("/notifications?scope=a/1")))
                .GetProperty("items")
                .GetArrayLength()
        );
        foreach (
            string query in new[]
            {
                "limit=0",
                "limit=51",
                "limit=ten",
                "limit=-1",
                "after=bogus",
                "limit=1&limit=2",
                "scope=a/2",
            }
        )
        {
            await FailsAsync(
                await ada.GetAsync("/notifications?scope=a/1&" + query),
                HttpStatusCode.BadRequest,
                NotificationErrors.InvalidSetting
            );
        }

        // A repeated scope is refused on every route, writes included.
        await FailsAsync(
            await ada.GetAsync("/notifications/unread?scope=a/1&scope=a/2"),
            HttpStatusCode.BadRequest,
            NotificationErrors.InvalidSetting
        );
        await FailsAsync(
            await ada.PostAsJsonAsync(
                "/notifications/read-all?scope=a/1&scope=a/2",
                new { }
            ),
            HttpStatusCode.BadRequest,
            NotificationErrors.InvalidSetting
        );

        // A missing, reserved or foreign scope and an unknown reader are 404.
        foreach (
            string path in new[]
            {
                "/notifications",
                "/notifications?scope=tasselli:account",
                "/notifications?scope=b/2",
                "/notifications/unread?scope=",
            }
        )
        {
            await FailsAsync(
                await ada.GetAsync(path),
                HttpStatusCode.NotFound,
                NotificationErrors.NotFound
            );
        }
        using (HttpClient bob = Client(app, "bob"))
        {
            await FailsAsync(
                await bob.GetAsync("/notifications/unread?scope=a/1"),
                HttpStatusCode.NotFound,
                NotificationErrors.NotFound
            );
        }

        // Unread, mark read (idempotent), unknown ids, read-all.
        Assert.Equal(
            """{"unread":2,"capped":false}""",
            (
                await ValueAsync(
                    await ada.GetAsync("/notifications/unread?scope=a/1")
                )
            ).GetRawText()
        );
        for (int attempt = 0; attempt < 2; attempt++)
        {
            await NoContentAsync(
                await ada.PostAsJsonAsync(
                    $"/notifications/{newer}/read?scope=a/1",
                    new { }
                )
            );
        }
        Assert.Equal(
            1,
            (
                await ValueAsync(
                    await ada.GetAsync("/notifications/unread?scope=a/1")
                )
            )
                .GetProperty("unread")
                .GetInt32()
        );
        foreach (string id in new[] { Guid.NewGuid().ToString(), "not-an-id" })
        {
            await FailsAsync(
                await ada.PostAsJsonAsync(
                    $"/notifications/{id}/read?scope=a/1",
                    new { }
                ),
                HttpStatusCode.NotFound,
                NotificationErrors.NotFound
            );
        }
        using var form = new StringContent(
            "scope=a/1",
            Encoding.UTF8,
            "application/x-www-form-urlencoded"
        );
        await FailsAsync(
            await ada.PostAsync("/notifications/read-all?scope=a/1", form),
            HttpStatusCode.BadRequest,
            NotificationErrors.InvalidSetting
        );
        await NoContentAsync(
            await ada.PostAsJsonAsync(
                "/notifications/read-all?scope=a/1",
                new { }
            )
        );
        Assert.Equal(
            0,
            (
                await ValueAsync(
                    await ada.GetAsync("/notifications/unread?scope=a/1")
                )
            )
                .GetProperty("unread")
                .GetInt32()
        );
        Assert.True(
            (await ValueAsync(await ada.GetAsync("/notifications?scope=a/1")))
                .GetProperty("items")[0]
                .GetProperty("read")
                .GetBoolean()
        );

        // Remove (idempotent), and what is unknown or of somebody else.
        fixture.Access.Reader("eve", Scope, Subject(2));
        using HttpClient eve = Client(app, "eve");
        foreach (
            (HttpClient caller, string id) in new[]
            {
                (ada, Guid.NewGuid().ToString()),
                (ada, "not-an-id"),
                (eve, newer.ToString()),
            }
        )
        {
            await FailsAsync(
                await caller.PostAsJsonAsync(
                    $"/notifications/{id}/remove?scope=a/1",
                    new { }
                ),
                HttpStatusCode.NotFound,
                NotificationErrors.NotFound
            );
        }
        for (int attempt = 0; attempt < 2; attempt++)
        {
            await NoContentAsync(
                await ada.PostAsJsonAsync(
                    $"/notifications/{newer}/remove?scope=a/1",
                    new { }
                )
            );
        }
        Assert.Equal(
            older,
            Assert
                .Single(
                    (
                        await ValueAsync(
                            await ada.GetAsync("/notifications?scope=a/1")
                        )
                    )
                        .GetProperty("items")
                        .EnumerateArray()
                )
                .GetProperty("id")
                .GetGuid()
        );
        // After the watermark of the read-all.
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        Guid mandatory = (
            await fixture.PublishAsync(
                Publication(Scope, "mandatory", type: MandatoryType)
            )
        ).NotificationId;
        await FailsAsync(
            await ada.PostAsJsonAsync(
                $"/notifications/{mandatory}/remove?scope=a/1",
                new { }
            ),
            HttpStatusCode.Conflict,
            NotificationErrors.Mandatory
        );

        // Scopes.
        Assert.Equal(
            """{"scopes":[{"scope":"a/1","label":"Team A"},{"scope":"b/2","label":"Team B"}]}""",
            (
                await ValueAsync(await ada.GetAsync("/notifications/scopes"))
            ).GetRawText()
        );

        // Preferences and their writes.
        JsonElement preferences = await ValueAsync(
            await ada.GetAsync("/notifications/preferences?scope=a/1")
        );
        Assert.Equal(
            """{"enabled":true,"hour":8,"weekday":1}""",
            preferences.GetProperty("digest").GetRawText()
        );
        Assert.Equal(
            """{"type":"helpdesk.ticket.assigned","category":null,"mandatory":false,"channels":{"inApp":"on","mail":"immediate"}}""",
            preferences.GetProperty("types")[0].GetRawText()
        );
        await NoContentAsync(
            await ada.PutAsJsonAsync(
                $"/notifications/preferences/{TicketType}?scope=a/1",
                new { channel = "mail", setting = "daily" }
            )
        );
        await NoContentAsync(
            await ada.PutAsJsonAsync(
                "/notifications/preferences/digest?scope=a/1",
                new
                {
                    enabled = false,
                    hour = 7,
                    weekday = 5,
                }
            )
        );
        preferences = await ValueAsync(
            await ada.GetAsync("/notifications/preferences?scope=a/1")
        );
        Assert.Equal(
            """{"enabled":false,"hour":7,"weekday":5}""",
            preferences.GetProperty("digest").GetRawText()
        );
        Assert.Equal(
            "daily",
            preferences
                .GetProperty("types")[0]
                .GetProperty("channels")
                .GetProperty("mail")
                .GetString()
        );
        await FailsAsync(
            await ada.PutAsJsonAsync(
                $"/notifications/preferences/{MandatoryType}?scope=a/1",
                new { channel = "mail", setting = "off" }
            ),
            HttpStatusCode.Conflict,
            NotificationErrors.Mandatory
        );
        await FailsAsync(
            await ada.PutAsJsonAsync(
                $"/notifications/preferences/{MailType}?scope=a/1",
                new { channel = "mail", setting = "off" }
            ),
            HttpStatusCode.NotFound,
            NotificationErrors.NotFound
        );
        foreach (
            object body in new object[]
            {
                new { channel = "inApp", setting = "daily" },
                new { channel = "Mail", setting = "off" },
                new { channel = 1, setting = "off" },
                new { channel = "mail", setting = 0 },
                new { channel = "mail" },
            }
        )
        {
            await FailsAsync(
                await ada.PutAsJsonAsync(
                    $"/notifications/preferences/{TicketType}?scope=a/1",
                    body
                ),
                HttpStatusCode.BadRequest,
                NotificationErrors.InvalidSetting
            );
        }
        foreach (
            string body in new[]
            {
                // Half a character, in a value and in a name.
                """{"channel":"mail","setting":"\ud800ff"}""",
                """{"channel":"mail","\ud800etting":"off"}""",
            }
        )
        {
            using StringContent content = new(
                body,
                Encoding.UTF8,
                "application/json"
            );
            await FailsAsync(
                await ada.PutAsync(
                    $"/notifications/preferences/{TicketType}?scope=a/1",
                    content
                ),
                HttpStatusCode.BadRequest,
                NotificationErrors.InvalidSetting
            );
        }
        foreach (
            object body in new object[]
            {
                new
                {
                    enabled = true,
                    hour = 24,
                    weekday = 1,
                },
                new
                {
                    enabled = true,
                    hour = 8,
                    weekday = 0,
                },
                new { enabled = true, hour = 8 },
                new
                {
                    enabled = true,
                    hour = 8,
                    weekday = 1,
                    padding = new string('x', 8192),
                },
                new
                {
                    enabled = "yes",
                    hour = 8,
                    weekday = 1,
                },
            }
        )
        {
            await FailsAsync(
                await ada.PutAsJsonAsync(
                    "/notifications/preferences/digest?scope=a/1",
                    body
                ),
                HttpStatusCode.BadRequest,
                NotificationErrors.InvalidSetting
            );
        }
    }

    private static WebApplicationBuilder Builder(
        NotificationStoreFixture fixture
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        fixture.AddServices(builder.Services);
        builder
            .Services.AddAuthentication("reader")
            .AddScheme<AuthenticationSchemeOptions, ReaderAuthentication>(
                "reader",
                null
            );
        builder
            .Services.AddAuthorizationBuilder()
            .AddPolicy("notifications", policy =>
                policy.RequireAuthenticatedUser()
            );
        builder.Services.AddRateLimiter(options =>
            options.AddPolicy("inbox", _ =>
                RateLimitPartition.GetNoLimiter("inbox")
            )
        );
        return builder;
    }

    private static async Task<string> ChannelsAsync(
        HttpClient client,
        string type
    ) =>
        (
            await ValueAsync(
                await client.GetAsync("/notifications/preferences?scope=a/1")
            )
        )
            .GetProperty("types")
            .EnumerateArray()
            .Single(item => item.GetProperty("type").GetString() == type)
            .GetProperty("channels")
            .GetRawText();

    private static async Task<WebApplication> StartAsync(
        NotificationStoreFixture fixture,
        WebApplicationBuilder? builder = null
    )
    {
        WebApplication app = (builder ?? Builder(fixture)).Build();
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseRateLimiter();
        app.MapTasselliNotifications(
            "/notifications",
            "notifications",
            "inbox"
        );
        await app.StartAsync();
        return app;
    }

    private static HttpClient Client(WebApplication app, string reader)
    {
        HttpClient client = app.GetTestClient();
        client.DefaultRequestHeaders.Add("X-Reader", reader);
        return client;
    }

    private static async Task<JsonElement> ValueAsync(
        HttpResponseMessage response
    )
    {
        using (response)
        {
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            Assert.True(json.RootElement.GetProperty("isSuccess").GetBoolean());
            return json.RootElement.GetProperty("value").Clone();
        }
    }

    private static async Task NoContentAsync(HttpResponseMessage response)
    {
        using (response)
        {
            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
            Assert.Empty(await response.Content.ReadAsByteArrayAsync());
        }
    }

    private static async Task FailsAsync(
        HttpResponseMessage response,
        HttpStatusCode status,
        string code
    )
    {
        using (response)
        {
            Assert.Equal(status, response.StatusCode);
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            Assert.False(
                json.RootElement.GetProperty("isSuccess").GetBoolean()
            );
            Assert.Equal(
                code,
                json.RootElement.GetProperty("error")
                    .GetProperty("code")
                    .GetString()
            );
            Assert.False(
                string.IsNullOrEmpty(
                    json.RootElement.GetProperty("traceId").GetString()
                )
            );
        }
    }

    // Names the caller from X-Reader, as FakeAccess keys its readers.
    internal sealed class ReaderAuthentication(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder
    )
        : AuthenticationHandler<AuthenticationSchemeOptions>(
            options,
            logger,
            encoder
        )
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync() =>
            Task.FromResult(
                Request.Headers.TryGetValue(
                    "X-Reader",
                    out Microsoft.Extensions.Primitives.StringValues name
                )
                    ? AuthenticateResult.Success(
                        new(
                            new(
                                new ClaimsIdentity(
                                    [
                                        new Claim(
                                            ClaimTypes.Name,
                                            name.ToString()
                                        ),
                                    ],
                                    Scheme.Name
                                )
                            ),
                            Scheme.Name
                        )
                    )
                    : AuthenticateResult.NoResult()
            );
    }
}
