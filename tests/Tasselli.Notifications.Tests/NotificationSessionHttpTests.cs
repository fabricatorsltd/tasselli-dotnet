using System.Net;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Notifications;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Notifications.AspNetCore;

namespace Tasselli.Integrations.Tests;

public sealed partial class SessionHttpTests
{
    // NT 9.1: every notification write but GET passes the browser write
    // check of the Tasselli session before the inbox is called.
    [Fact]
    public async Task NotificationWritesNeedTheBrowserWriteCheck()
    {
        var inbox = new CountingInbox();
        var staff = new StaffClaim();
        await using var host = new HttpFixture();
        await host.StartAsync(
            services: services =>
            {
                services.AddSingleton<INotificationInbox>(inbox);
                services.AddSingleton<IClaimsTransformation>(staff);
                services.AddSingleton<IInboxAccess>(
                    new NotificationStoreFixture.FakeAccess()
                );
                services
                    .AddAuthorizationBuilder()
                    .AddPolicy("notifications", policy =>
                        policy.RequireAuthenticatedUser()
                    );
                services.AddRateLimiter(options =>
                    options.AddPolicy("inbox", _ =>
                        RateLimitPartition.GetNoLimiter("inbox")
                    )
                );
            },
            map: app =>
                app.MapTasselliNotifications(
                    "/notifications",
                    "notifications",
                    "inbox"
                )
        );
        var browser = new Browser(host);
        await browser.BeginAsync();
        await browser.JsonAsync(
            "/auth/session/browser/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof = await browser.PrimaryProofAsync(),
                requestId = InteractiveSessionService.NewRequestId(),
            }
        );

        using (
            HttpResponseMessage read = await browser.SendAsync(
                "/notifications/unread?scope=a/1",
                csrf: false
            )
        )
        {
            Assert.Equal(HttpStatusCode.OK, read.StatusCode);
        }
        var writes = new (string Path, object Body, HttpMethod Method)[]
        {
            ("/notifications/read-all?scope=a/1", new { }, HttpMethod.Post),
            (
                $"/notifications/{Guid.NewGuid()}/read?scope=a/1",
                new { },
                HttpMethod.Post
            ),
            (
                $"/notifications/{Guid.NewGuid()}/remove?scope=a/1",
                new { },
                HttpMethod.Post
            ),
            (
                "/notifications/preferences/helpdesk.ticket.assigned?scope=a/1",
                new { channel = "mail", setting = "off" },
                HttpMethod.Put
            ),
            (
                "/notifications/preferences/digest?scope=a/1",
                new
                {
                    enabled = true,
                    hour = 8,
                    weekday = 1,
                },
                HttpMethod.Put
            ),
        };
        foreach ((string path, object body, HttpMethod method) in writes)
        {
            using HttpResponseMessage refused = await browser.SendAsync(
                path,
                body,
                csrf: false,
                method: method
            );
            Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        }
        Assert.Equal(1, inbox.Calls);
        foreach ((string path, object body, HttpMethod method) in writes)
        {
            using HttpResponseMessage accepted = await browser.SendAsync(
                path,
                body,
                method: method
            );
            Assert.Equal(HttpStatusCode.NoContent, accepted.StatusCode);
        }
        Assert.Equal(1 + writes.Length, inbox.Calls);

        // A staff member who impersonates the person reads and writes nothing.
        staff.Active = true;
        foreach ((string path, object body, HttpMethod method) in writes)
        {
            using HttpResponseMessage refused = await browser.SendAsync(
                path,
                body,
                method: method
            );
            Assert.Equal(HttpStatusCode.Conflict, refused.StatusCode);
            using var envelope = JsonDocument.Parse(
                await refused.Content.ReadAsStringAsync()
            );
            JsonElement error = envelope.RootElement.GetProperty("error");
            Assert.Equal(
                "Impersonation.ActorRefused",
                error.GetProperty("code").GetString()
            );
            Assert.Equal(
                "tasselli.notifications",
                error.GetProperty("action").GetString()
            );
        }
        Assert.Equal(1 + writes.Length, inbox.Calls);
        using HttpResponseMessage seen = await browser.SendAsync(
            "/notifications/unread?scope=a/1"
        );
        Assert.Equal(HttpStatusCode.OK, seen.StatusCode);
    }

    // The claim of an impersonation session.
    private sealed class StaffClaim : IClaimsTransformation
    {
        public bool Active { get; set; }

        public Task<ClaimsPrincipal> TransformAsync(ClaimsPrincipal principal)
        {
            if (Active)
            {
                ((ClaimsIdentity)principal.Identity!).AddClaim(
                    new(InteractiveSessionDefaults.ActorKeyClaim, "staff")
                );
            }
            return Task.FromResult(principal);
        }
    }

    private sealed class CountingInbox : INotificationInbox
    {
        public int Calls { get; private set; }

        public Task<InboxPage> ListAsync(
            ClaimsPrincipal principal,
            string scope,
            string? after,
            int limit,
            CancellationToken cancellationToken = default
        )
        {
            Calls++;
            return Task.FromResult(new InboxPage([], 0, false, null));
        }

        public Task<InboxUnread> UnreadAsync(
            ClaimsPrincipal principal,
            string scope,
            CancellationToken cancellationToken = default
        )
        {
            Calls++;
            return Task.FromResult(new InboxUnread(0, false));
        }

        public Task MarkReadAsync(
            ClaimsPrincipal principal,
            string scope,
            Guid id,
            CancellationToken cancellationToken = default
        ) => Count();

        public Task RemoveAsync(
            ClaimsPrincipal principal,
            string scope,
            Guid id,
            CancellationToken cancellationToken = default
        ) => Count();

        public Task ReadAllAsync(
            ClaimsPrincipal principal,
            string scope,
            CancellationToken cancellationToken = default
        ) => Count();

        public Task<InboxPreferences> PreferencesAsync(
            ClaimsPrincipal principal,
            string scope,
            CancellationToken cancellationToken = default
        )
        {
            Calls++;
            return Task.FromResult(
                new InboxPreferences(InboxDigestSettings.Default, [])
            );
        }

        public Task SetPreferenceAsync(
            ClaimsPrincipal principal,
            string scope,
            string type,
            InboxChannel channel,
            InboxSetting setting,
            CancellationToken cancellationToken = default
        ) => Count();

        public Task SetDigestAsync(
            ClaimsPrincipal principal,
            string scope,
            InboxDigestSettings settings,
            CancellationToken cancellationToken = default
        ) => Count();

        private Task Count()
        {
            Calls++;
            return Task.CompletedTask;
        }
    }
}
