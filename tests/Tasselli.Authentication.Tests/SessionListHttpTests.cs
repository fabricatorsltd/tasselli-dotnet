using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Integrations.Tests;

public sealed partial class SessionHttpTests
{
    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task TheSessionListShowsTheCallerFirstWithoutAddressOrLocation(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await host.StartAsync(options =>
        {
            options.CaptureUserAgent = true;
            options.CaptureIpAddress = true;
            options.CaptureDeviceInformation = true;
        });
        host.Client.DefaultRequestHeaders.UserAgent.ParseAdd(
            "fixture-agent/1.0"
        );
        Caller other = await Caller.LoginAsync(host, SessionProfile.Native);
        Caller caller = await Caller.LoginAsync(host, profile);
        string sessions = "/auth/session/" + caller.Path + "/sessions";

        using HttpResponseMessage listed = await caller.SendAsync(sessions);
        Assert.Equal(HttpStatusCode.OK, listed.StatusCode);
        Assert.Equal("no-store", listed.Headers.CacheControl?.ToString());
        string text = await listed.Content.ReadAsStringAsync();
        Assert.DoesNotContain("192.0.2.45", text, StringComparison.Ordinal);
        Assert.DoesNotContain("ipAddress", text, StringComparison.Ordinal);
        Assert.DoesNotContain("location", text, StringComparison.Ordinal);
        using var json = JsonDocument.Parse(text);
        JsonElement[] entries =
        [
            .. json.RootElement.GetProperty("sessions").EnumerateArray(),
        ];
        Assert.Equal(2, entries.Length);
        Assert.Equal(
            SessionId(caller.Login),
            entries[0].GetProperty("id").GetGuid()
        );
        Assert.True(entries[0].GetProperty("current").GetBoolean());
        Assert.Equal(
            profile == SessionProfile.Browser ? "browser" : "native",
            entries[0].GetProperty("profile").GetString()
        );
        Assert.Equal(
            SessionId(other.Login),
            entries[1].GetProperty("id").GetGuid()
        );
        Assert.False(entries[1].GetProperty("current").GetBoolean());
        Assert.Equal("native", entries[1].GetProperty("profile").GetString());
        Assert.Equal("ios", entries[1].GetProperty("clientId").GetString());
        Assert.False(entries[1].GetProperty("impersonation").GetBoolean());
        Assert.True(entries[1].GetProperty("persistent").GetBoolean());
        Assert.Equal(
            "fixture-agent/1.0",
            entries[1]
                .GetProperty("loginInformation")
                .GetProperty("userAgent")
                .GetString()
        );
        Assert.Equal(
            entries[1].GetProperty("createdAt").GetDateTimeOffset(),
            entries[1].GetProperty("lastRefreshedAt").GetDateTimeOffset()
        );
        Assert.True(
            entries[1].GetProperty("absoluteExpiresAt").GetDateTimeOffset()
                >= entries[1]
                    .GetProperty("refreshExpiresAt")
                    .GetDateTimeOffset()
        );

        // A listed id is what revoke/{sessionId} takes.
        using HttpResponseMessage revoke = await caller.SendAsync(
            "/auth/session/"
                + caller.Path
                + "/revoke/"
                + SessionId(other.Login),
            new { }
        );
        Assert.Equal(HttpStatusCode.NoContent, revoke.StatusCode);
        using HttpResponseMessage after = await caller.SendAsync(sessions);
        using var remaining = JsonDocument.Parse(
            await after.Content.ReadAsStringAsync()
        );
        Assert.Equal(
            SessionId(caller.Login),
            Assert
                .Single(
                    remaining
                        .RootElement.GetProperty("sessions")
                        .EnumerateArray()
                )
                .GetProperty("id")
                .GetGuid()
        );
    }

    [Fact]
    public async Task TheSessionListNeedsTheProfileCredentials()
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Browser);
        var anonymous = new Browser(host);
        await anonymous.BeginAsync();

        using HttpResponseMessage noSession = await anonymous.SendAsync(
            "/auth/session/browser/sessions"
        );
        Assert.Equal(HttpStatusCode.Unauthorized, noSession.StatusCode);
        using HttpResponseMessage noBearer = await host.SendAsync(
            "/auth/session/native/sessions",
            binding: await host.NativeContextAsync("ios")
        );
        Assert.Equal(HttpStatusCode.Unauthorized, noBearer.StatusCode);
        // Browser cookies on the native route are refused.
        using HttpResponseMessage mixed = await caller.SendAsync(
            "/auth/session/native/sessions"
        );
        Assert.Equal(HttpStatusCode.Forbidden, mixed.StatusCode);
        using var rejected = JsonDocument.Parse(
            await mixed.Content.ReadAsStringAsync()
        );
        Assert.Equal(
            "Authentication.ClientRejected",
            rejected.RootElement.GetProperty("code").GetString()
        );
    }

    [Fact]
    public async Task AListedImpersonationNamesNoStaffAndTheNamesIgnoreTheHostPolicy()
    {
        await using var host = new HttpFixture();
        await host.StartAsync(services: services =>
            services.ConfigureHttpJsonOptions(options =>
                options.SerializerOptions.PropertyNamingPolicy =
                    new ListNamesPolicy()
            )
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Browser);
        SessionGrant started = await SessionListTests.ImpersonateAsync(
            host.State,
            SessionListTests.Other
        );
        SessionGrant stranger = await SessionListTests.LoginAsync(
            host.State,
            SessionListTests.Other
        );

        using HttpResponseMessage listed = await caller.SendAsync(
            "/auth/session/browser/sessions"
        );
        Assert.Equal(HttpStatusCode.OK, listed.StatusCode);
        string text = await listed.Content.ReadAsStringAsync();
        Assert.DoesNotContain(
            stranger.Session.Id.ToString(),
            text,
            StringComparison.OrdinalIgnoreCase
        );
        using var json = JsonDocument.Parse(text);
        JsonElement[] entries =
        [
            .. json.RootElement.GetProperty("sessions").EnumerateArray(),
        ];
        Assert.Equal(2, entries.Length);
        JsonElement impersonation = entries[1];
        Assert.Equal(
            started.Session.Id,
            impersonation.GetProperty("id").GetGuid()
        );
        Assert.True(impersonation.GetProperty("impersonation").GetBoolean());
        Assert.False(impersonation.GetProperty("persistent").GetBoolean());
        Assert.Equal(
            JsonValueKind.Null,
            impersonation.GetProperty("loginInformation").ValueKind
        );
        string[] members =
        [
            "id",
            "profile",
            "clientId",
            "createdAt",
            "lastRefreshedAt",
            "absoluteExpiresAt",
            "refreshExpiresAt",
            "persistent",
            "current",
            "impersonation",
            "loginInformation",
        ];
        foreach (JsonElement entry in entries)
        {
            Assert.Equal(
                members,
                entry.EnumerateObject().Select(member => member.Name)
            );
        }
        Assert.DoesNotContain(
            "actor",
            text,
            StringComparison.OrdinalIgnoreCase
        );
        Assert.DoesNotContain(
            TestUserIds.Text("user-2"),
            text,
            StringComparison.OrdinalIgnoreCase
        );
    }

    private static Guid SessionId(JsonElement grant) =>
        grant.GetProperty("session").GetProperty("id").GetGuid();

    // Renames only list members, so the fixture login replies, which follow
    // the host policy, stay readable.
    private sealed class ListNamesPolicy : JsonNamingPolicy
    {
        private static readonly HashSet<string> Renamed =
        [
            "sessions",
            "clientId",
            "createdAt",
            "lastRefreshedAt",
            "impersonation",
        ];

        public override string ConvertName(string name)
        {
            string camel = CamelCase.ConvertName(name);
            return Renamed.Contains(camel) ? "host_" + camel : camel;
        }
    }
}
