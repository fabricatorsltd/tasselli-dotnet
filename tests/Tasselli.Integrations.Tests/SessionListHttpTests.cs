using System.Net;
using System.Text.Json;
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
        Assert.False(mixed.IsSuccessStatusCode);
    }

    private static Guid SessionId(JsonElement grant) =>
        grant.GetProperty("session").GetProperty("id").GetGuid();
}
