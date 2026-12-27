using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

// POST /impersonation/{profile}/end: who may end which impersonation, and
// what is left of every credential after it.
public sealed partial class SessionHttpTests
{
    private const string Ended = "Authentication.ImpersonationEnded";

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task TheEndRouteEndsTheCallersImpersonationOnceAndSignsItOut(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        var events = new SecurityEventSink();
        await StartImpersonationAsync(host, new Authorizer(), more: services =>
            services.AddSingleton<ISecurityEventObserver>(events)
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller elsewhere = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        Caller second = await ImpersonatingAsync(host, profile, device);
        Caller caller = await ImpersonatingAsync(host, profile, device);
        string end = Impersonation + caller.Path + "/end";

        JsonElement value = await ValueAsync(
            await caller.SendAsync(end, new { })
        );

        // Nothing but the answer: no grant and no token of the staff member.
        Assert.Equal(
            ["signInRequired"],
            value.EnumerateObject().Select(member => member.Name)
        );
        Assert.True(value.GetProperty("signInRequired").GetBoolean());
        Assert.Equal(2, await AuditCountAsync(host, Ended));
        SecurityEvent reported = Assert.Single(
            events.Of(SecurityEventKind.ImpersonationEnded)
        );
        Assert.Equal(Target, reported.Subject);
        Assert.Equal(host.State.Base.Subject, reported.Actor);
        if (profile == SessionProfile.Browser)
        {
            foreach (
                string cookie in new[]
                {
                    "__Host-tasselli-access",
                    "__Host-tasselli-refresh",
                    "__Host-tasselli-client",
                }
            )
            {
                Assert.NotNull(second.BrowserCookie(cookie));
                Assert.Null(caller.BrowserCookie(cookie));
            }
        }
        await InvalidAsync(caller);

        // The second call finds no session and reports nothing again.
        using (HttpResponseMessage again = await caller.SendAsync(end, new { }))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, again.StatusCode);
        }
        Assert.Equal(2, await AuditCountAsync(host, Ended));
        Assert.Single(events.Of(SecurityEventKind.ImpersonationEnded));

        // Only the session that called: the staff member's other device and
        // other impersonation go on.
        await OkAsync(elsewhere);
        await OkAsync(second);
    }

    [Fact]
    public async Task NoCredentialFromBeforeTheEndWorksAfterIt()
    {
        await using var host = new HttpFixture();
        await StartImpersonationAsync(host, new Authorizer());
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        JsonElement staff = caller.Login;
        JsonElement started = await ValueAsync(
            await caller.SendAsync(Impersonation + "native", Start("user-2"))
        );
        caller.Adopt(started);

        await ValueAsync(
            await caller.SendAsync(Impersonation + "native/end", new { })
        );

        foreach (JsonElement grant in new[] { staff, started })
        {
            string binding = grant.GetProperty("binding").GetString()!;
            using HttpResponseMessage me = await host.SendAsync(
                "/auth/session/me",
                binding: binding,
                access: grant.GetProperty("accessToken").GetString()
            );
            using HttpResponseMessage refresh = await host.SendAsync(
                "/auth/session/native/refresh",
                new
                {
                    refreshToken = grant
                        .GetProperty("refreshToken")
                        .GetString(),
                    requestId = InteractiveSessionService.NewRequestId(),
                },
                binding
            );

            Assert.Equal(HttpStatusCode.Unauthorized, me.StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, refresh.StatusCode);
        }
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ASessionThatIsNoImpersonationIsNotEnded(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await StartImpersonationAsync(host, new Authorizer());
        Caller caller = await Caller.LoginAsync(host, profile);

        Assert.Equal(
            "Impersonation.NotActive",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Impersonation + caller.Path + "/end",
                    new { }
                ),
                HttpStatusCode.Conflict
            )
        );

        await OkAsync(caller);
        Assert.Equal(0, await AuditCountAsync(host, Ended));
    }

    [Fact]
    public async Task AForgedOrMisdirectedEndLeavesTheImpersonation()
    {
        await using var host = new HttpFixture();
        await StartImpersonationAsync(host, new Authorizer());
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Browser,
            device
        );
        string end = Impersonation + "browser/end";

        foreach (string? csrf in new[] { null, "made-up" })
        {
            using HttpResponseMessage forged = await caller.ForgedAsync(
                end,
                csrf
            );
            Assert.Equal(HttpStatusCode.Unauthorized, forged.StatusCode);
            Assert.False(forged.Headers.Contains("Set-Cookie"));
        }
        Assert.Equal(
            "Authentication.ClientRejected",
            await EnvelopeAsync(
                await caller.SendAsync(Impersonation + "native/end", new { }),
                HttpStatusCode.Forbidden
            )
        );
        using (
            HttpResponseMessage anonymous = await host.SendAsync(end, new { })
        )
        {
            Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
        }

        await OkAsync(caller);
        Assert.Equal(0, await AuditCountAsync(host, Ended));
    }

    [Fact]
    public async Task ARestrictionOfTheTargetDoesNotCloseTheExit()
    {
        await using var host = new HttpFixture();
        IdentityFactsSource facts = await StartImpersonationAsync(
            host,
            new Authorizer()
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );
        facts.Principals[Target] = new(Target, ["customer"])
        {
            Restriction = EnrollmentOnly,
        };

        await ValueAsync(
            await caller.SendAsync(Impersonation + "native/end", new { })
        );

        await InvalidAsync(caller);
        Assert.Equal(2, await AuditCountAsync(host, Ended));
    }
}
