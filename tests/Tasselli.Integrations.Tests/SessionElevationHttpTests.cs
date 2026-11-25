using System.Globalization;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

public sealed partial class SessionHttpTests
{
    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ElevateIsServedUnderTheProfilePrefixAndReachesTheActor(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        EnableElevation(host);
        Caller caller = await Caller.LoginAsync(host, profile);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(11));
        await caller.RefreshAsync();
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await ErrorAsync(
                await caller.SendAsync("/fixture/elevated-action", new { }),
                HttpStatusCode.Unauthorized
            )
        );

        string path =
            profile == SessionProfile.Browser
                ? "/auth/session/browser/elevate"
                : "/auth/session/native/elevate";
        using HttpResponseMessage elevated = await caller.SendAsync(
            path,
            new { proof = await StepUpAsync(caller) }
        );
        elevated.EnsureSuccessStatusCode();
        using var body = JsonDocument.Parse(
            await elevated.Content.ReadAsStringAsync()
        );
        JsonElement session = body.RootElement.GetProperty("session");
        DateTimeOffset until = session
            .GetProperty("elevatedUntil")
            .GetDateTimeOffset();
        Assert.Equal(
            host.State.Base.Clock.GetUtcNow() + TimeSpan.FromMinutes(5),
            until
        );
        Assert.Equal(
            (int)AuthenticationAssurance.Primary,
            session.GetProperty("elevatedAssurance").GetInt32()
        );

        using HttpResponseMessage action = await caller.SendAsync(
            "/fixture/elevated-action",
            new { }
        );
        action.EnsureSuccessStatusCode();
        Assert.Equal(
            until.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture),
            await action.Content.ReadAsStringAsync()
        );
        using HttpResponseMessage me = await caller.SendAsync(
            "/auth/session/me"
        );
        using var info = JsonDocument.Parse(
            await me.Content.ReadAsStringAsync()
        );
        Assert.Equal(
            until,
            info.RootElement.GetProperty("elevatedUntil").GetDateTimeOffset()
        );
    }

    [Fact]
    public async Task ElevateRequiresTheBrowserCsrfTokenAndTheNativeBinding()
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        EnableElevation(host);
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
        string proof = await ProofAsync(
            await browser.SendAsync("/fixture/step-up", new { })
        );
        using HttpResponseMessage forged = await browser.SendAsync(
            "/auth/session/browser/elevate",
            new { proof },
            csrf: false
        );
        Assert.Equal(HttpStatusCode.Unauthorized, forged.StatusCode);
        Assert.Equal(
            JsonValueKind.Null,
            await MeAsync(await browser.SendAsync("/auth/session/me"))
        );

        string binding = await host.NativeContextAsync("ios");
        JsonElement login = await host.JsonAsync(
            "/auth/session/native/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof = (
                    await host.JsonAsync(
                        "/fixture/native/primary",
                        new { },
                        binding
                    )
                )
                    .GetProperty("token")
                    .GetString(),
                requestId = InteractiveSessionService.NewRequestId(),
            },
            binding
        );
        string access = login.GetProperty("accessToken").GetString()!;
        string bound = login.GetProperty("binding").GetString()!;
        string nativeProof = await ProofAsync(
            await host.SendAsync(
                "/fixture/step-up",
                new { },
                binding: bound,
                access: access
            )
        );
        using HttpResponseMessage unbound = await host.SendAsync(
            "/auth/session/native/elevate",
            new { proof = nativeProof },
            binding: AuthenticationRules.Token(),
            access: access
        );
        Assert.Equal(HttpStatusCode.Unauthorized, unbound.StatusCode);
        using HttpResponseMessage accepted = await host.SendAsync(
            "/auth/session/native/elevate",
            new { proof = nativeProof },
            binding: bound,
            access: access
        );
        accepted.EnsureSuccessStatusCode();
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ElevateIsForbiddenForRestrictedSessionsAndWhenDisabled(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        Caller caller = await Caller.LoginAsync(host, profile);
        string proof = await StepUpAsync(caller);
        string path = "/auth/session/" + caller.Path + "/elevate";
        Assert.Equal(
            "Authentication.ElevationUnavailable",
            await ErrorAsync(
                await caller.SendAsync(path, new { proof }),
                HttpStatusCode.Forbidden
            )
        );

        EnableElevation(host);
        host.State.Principals.Restriction = EnrollmentOnly;
        Assert.Equal(
            "Authentication.SessionRestricted",
            await ErrorAsync(
                await caller.SendAsync(path, new { proof }),
                HttpStatusCode.Forbidden
            )
        );
        host.State.Principals.Restriction = null;
        using HttpResponseMessage accepted = await caller.SendAsync(
            path,
            new { proof }
        );
        accepted.EnsureSuccessStatusCode();
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ARejectedProofIsABadRequestAndKeepsTheSession(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        EnableElevation(host);
        Caller caller = await Caller.LoginAsync(host, profile);
        string path = "/auth/session/" + caller.Path + "/elevate";
        foreach (
            (string proof, string code) in new[]
            {
                (AuthenticationRules.Token(), "Authentication.InvalidProof"),
                (new string('a', 200), "Authentication.InvalidInput"),
            }
        )
        {
            Assert.Equal(
                code,
                await ErrorAsync(
                    await caller.SendAsync(path, new { proof }),
                    HttpStatusCode.BadRequest
                )
            );
        }
        using HttpResponseMessage me = await caller.SendAsync(
            "/auth/session/me"
        );
        me.EnsureSuccessStatusCode();
        using HttpResponseMessage accepted = await caller.SendAsync(
            path,
            new { proof = await StepUpAsync(caller) }
        );
        accepted.EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task CustomStoresWithoutSessionElevationReportItUnavailable()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        f.Principals.Policy = f.Principals.Policy with
        {
            ElevationLifetime = TimeSpan.FromMinutes(5),
        };
        var sessions = new InteractiveSessionService(
            new RestrictionDroppingStore(f.Base.Store),
            f.Principals,
            Microsoft.Extensions.Options.Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            f.Base.Clock
        );
        SessionGrant grant = await f.LoginAsync();
        string proof = (await f.Primary.CompletePrimaryStepUpAsync(0, 0)).Token;
        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                sessions.ElevateAsync(grant.AccessToken, f.Client(grant), proof)
            );
        Assert.Equal("Authentication.ElevationUnavailable", error.Code);
    }

    private static void EnableElevation(HttpFixture host) =>
        host.State.Principals.Policy = host.State.Principals.Policy with
        {
            ElevationLifetime = TimeSpan.FromMinutes(5),
        };

    private static async Task<string> StepUpAsync(Caller caller) =>
        await ProofAsync(await caller.SendAsync("/fixture/step-up", new { }));

    private static async Task<string> ProofAsync(HttpResponseMessage response)
    {
        using (response)
        {
            response.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            return json.RootElement.GetProperty("token").GetString()!;
        }
    }

    private static async Task<JsonValueKind> MeAsync(
        HttpResponseMessage response
    )
    {
        using (response)
        {
            response.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            return json.RootElement.GetProperty("elevatedUntil").ValueKind;
        }
    }

    private static async Task<string> ErrorAsync(
        HttpResponseMessage response,
        HttpStatusCode status
    )
    {
        using (response)
        {
            Assert.Equal(status, response.StatusCode);
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            return json.RootElement.GetProperty("code").GetString()!;
        }
    }

    // Stands in for the host's step-up flow (OIDC reauthentication, TOTP or
    // passkey) and for a sensitive endpoint that builds its actor from the
    // validated session, copying the elevation.
    private static void MapElevationFixtures(WebApplication app)
    {
        app.MapPost(
                "/fixture/step-up",
                async (
                    HttpContext http,
                    IStrongAuthenticationAuthority authority,
                    IStrongAuthenticationStore store,
                    StrongAuthenticationService authentication,
                    TimeProvider clock
                ) =>
                {
                    SessionHttpIdentityFeature feature =
                        http.Features.Get<SessionHttpIdentityFeature>()!;
                    AuthenticationSubject subject = feature
                        .Identity
                        .Session
                        .Authentication
                        .Subject;
                    AuthenticationAccount account = (
                        await store.ReadAsync(subject, http.RequestAborted)
                    )!;
                    ((StrongAuthenticationTests.TestAuthority)authority).Actor =
                        new(
                            subject,
                            feature.Client.Binding,
                            clock.GetUtcNow(),
                            AuthenticationAssurance.Primary,
                            account.SecurityVersion
                        );
                    return Results.Ok(
                        await authentication.CompletePrimaryStepUpAsync(
                            account.CredentialVersion,
                            account.SessionVersion
                        )
                    );
                }
            )
            .RequireAuthorization();
        app.MapPost(
                "/fixture/elevated-action",
                async (
                    HttpContext http,
                    IStrongAuthenticationAuthority authority,
                    StrongAuthenticationService authentication
                ) =>
                {
                    SessionHttpIdentityFeature feature =
                        http.Features.Get<SessionHttpIdentityFeature>()!;
                    SessionAuthentication login = feature
                        .Identity
                        .Session
                        .Authentication;
                    ((StrongAuthenticationTests.TestAuthority)authority).Actor =
                        new(
                            login.Subject,
                            feature.Client.Binding,
                            login.AuthenticatedAt,
                            login.Assurance,
                            login.SecurityVersion
                        )
                        {
                            Elevation = feature.Identity.Session.Elevation,
                        };
                    await authentication.RequireCurrentAssuranceAsync(
                        http.RequestAborted
                    );
                    return Results.Text(
                        http.User.FindFirst(
                            InteractiveSessionDefaults.ElevatedUntilClaim
                        )?.Value
                    );
                }
            )
            .RequireAuthorization();
    }
}
