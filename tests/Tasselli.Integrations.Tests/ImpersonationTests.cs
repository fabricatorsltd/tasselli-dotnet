using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// Staff impersonation (10.6) over HTTP: user-1 is the staff member, signed
// in with a passkey so each login is a fresh MultiFactor session; user-2 is
// the target.
public sealed partial class SessionHttpTests
{
    private const string Impersonation = Identity + "/impersonation/";
    private static readonly AuthenticationSubject Target = new(
        "cloud",
        TestUserIds.Of("user-2")
    );

    private static readonly string[] Gates =
    [
        "wrapper",
        "wrapper-allowed",
        "service-default",
        "service-flag",
        "service-requirement",
        "service-default-allowed",
        "service-flag-allowed",
        "service-requirement-allowed",
    ];

    private static readonly Microsoft.AspNetCore.Authorization.AuthorizeAttribute GateScheme =
        new() { AuthenticationSchemes = InteractiveSessionDefaults.Scheme };

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task StaffStartsAnImpersonationThatShowsTheActor(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        var authorizer = new Authorizer();
        var hook = new ActorHook();
        await StartImpersonationAsync(host, authorizer, more: services =>
            services.AddScoped<IPostLoginHook>(_ => hook)
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller staff = await Caller.PasskeyLoginAsync(host, profile, device);

        JsonElement grant = await ValueAsync(
            await staff.SendAsync(
                Impersonation + staff.Path,
                new
                {
                    userId = TestUserIds.Text("user-2"),
                    reasonCode = "support.ticket-42",
                    requestId = InteractiveSessionService.NewRequestId(),
                }
            )
        );
        staff.Adopt(grant);

        Assert.Equal(
            TestUserIds.Text("user-1"),
            grant
                .GetProperty("session")
                .GetProperty("actor")
                .GetProperty("userId")
                .GetString()
        );
        Assert.False(grant.TryGetProperty("context", out _));
        JsonElement me = await JsonOkAsync(
            await staff.SendAsync("/auth/session/me")
        );
        Assert.Equal(
            TestUserIds.Text("user-2"),
            me.GetProperty("userId").GetString()
        );
        Assert.Equal(
            TestUserIds.Text("user-1"),
            me.GetProperty("actor").GetProperty("userId").GetString()
        );
        JsonElement state = await ValueAsync(
            await staff.SendAsync(Identity + "/state")
        );
        Assert.Equal(
            TestUserIds.Text("user-2"),
            state.GetProperty("userId").GetString()
        );
        Assert.Equal(
            TestUserIds.Text("user-1"),
            state.GetProperty("actor").GetProperty("userId").GetString()
        );
        ImpersonationRequest request = Assert.Single(authorizer.Requests);
        Assert.Equal("support.ticket-42", request.ReasonCode);
        Assert.Equal(["staff"], [.. request.ActorRoles]);
        Assert.Equal(["customer"], [.. request.TargetRoles]);
        Assert.Equal(host.State.Base.Subject, Assert.Single(hook.Actors));
        Assert.Equal(
            2,
            await AuditCountAsync(host, "Authentication.ImpersonationStarted")
        );
    }

    // An impersonation session whose sealed staff actor no longer hashes to
    // the row's actor key, as a session sealed before 0.29 for another
    // spelling of the staff id: an invalid session (401), not a server error.
    [Fact]
    public async Task AnImpersonationWhoseSealedActorIsNotTheRowsAnswersInvalidSession()
    {
        await using var host = new HttpFixture();
        await StartImpersonationAsync(host, new Authorizer());
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller staff = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        JsonElement grant = await ValueAsync(
            await staff.SendAsync(
                Impersonation + staff.Path,
                new
                {
                    userId = TestUserIds.Text("user-2"),
                    reasonCode = "support",
                    requestId = InteractiveSessionService.NewRequestId(),
                }
            )
        );
        staff.Adopt(grant);
        var id = Guid.Parse(
            grant.GetProperty("session").GetProperty("id").GetString()!
        );
        string purpose = "session:" + id.ToString("N");
        IAuthenticationStateProtector protector = host.State
            .Base
            .StateProtector;
        await using (
            StrongAuthenticationTests.AuthenticationContext context =
                host.State.Base.Factory.CreateDbContext()
        )
        {
            InteractiveSessionRecord row = await context
                .Set<InteractiveSessionRecord>()
                .SingleAsync(value => value.Id == id);
            string json = protector.Unprotect(
                purpose,
                row.ProtectedAuthentication
            );
            Assert.Contains(
                TestUserIds.Text("user-1"),
                json,
                StringComparison.Ordinal
            );
            row.ProtectedAuthentication = protector.Protect(
                purpose,
                json.Replace(
                    TestUserIds.Text("user-1"),
                    TestUserIds.Text("user-3"),
                    StringComparison.Ordinal
                )
            );
            await context.SaveChangesAsync();
        }

        using HttpResponseMessage response = await staff.SendAsync(
            "/auth/session/me"
        );

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task ImpersonationNeedsAFreshMultiFactorStaffSession()
    {
        await using var host = new HttpFixture();
        await StartImpersonationAsync(host, new Authorizer());
        Caller primary = await Caller.LoginAsync(host, SessionProfile.Native);

        Assert.Equal(
            "Authentication.StepUpRequired",
            await EnvelopeAsync(
                await primary.SendAsync(
                    Impersonation + "native",
                    Start("user-2")
                ),
                HttpStatusCode.Unauthorized
            )
        );

        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host, primary);
        Caller staff = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(6));
        await staff.RefreshAsync();
        // The core reports an old authentication as a reauthentication.
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await EnvelopeAsync(
                await staff.SendAsync(
                    Impersonation + "native",
                    Start("user-2")
                ),
                HttpStatusCode.Unauthorized
            )
        );
    }

    [Fact]
    public async Task StaffWithAPendingMfaSetupCannotStart()
    {
        await using var host = new HttpFixture();
        var policy = new TogglePolicy();
        await StartImpersonationAsync(host, new Authorizer(), more: services =>
            services.AddSingleton<IIdentityPolicyProvider>(policy)
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller staff = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        // Now only TOTP counts, so the staff's passkey leaves setup pending.
        policy.Strict = true;

        Assert.Equal(
            "Authentication.MfaSetupRequired",
            await EnvelopeAsync(
                await staff.SendAsync(
                    Impersonation + "native",
                    Start("user-2")
                ),
                HttpStatusCode.Forbidden
            )
        );
    }

    [Fact]
    public async Task DeniedUnknownSelfAndNestedStartsAreRefused()
    {
        await using var host = new HttpFixture();
        var authorizer = new Authorizer { Lifetime = null };
        await StartImpersonationAsync(host, authorizer);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller staff = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );

        Assert.Equal(
            "Authentication.AccessDenied",
            await EnvelopeAsync(
                await staff.SendAsync(
                    Impersonation + "native",
                    Start("user-2")
                ),
                HttpStatusCode.Forbidden
            )
        );
        authorizer.Lifetime = TimeSpan.FromHours(1);
        Assert.Equal(
            "Authentication.AccessDenied",
            await EnvelopeAsync(
                await staff.SendAsync(
                    Impersonation + "native",
                    Start("nobody")
                ),
                HttpStatusCode.Forbidden
            )
        );
        Assert.Equal(
            "Authentication.InvalidInput",
            await EnvelopeAsync(
                await staff.SendAsync(
                    Impersonation + "native",
                    Start("user-1")
                ),
                HttpStatusCode.BadRequest
            )
        );
        // A target that is no Guid, or Guid.Empty, is malformed input.
        foreach (string target in new[] { "user-2", Guid.Empty.ToString("D") })
        {
            Assert.Equal(
                "Authentication.InvalidInput",
                await EnvelopeAsync(
                    await staff.SendAsync(
                        Impersonation + "native",
                        new
                        {
                            userId = target,
                            reasonCode = "support",
                            requestId = InteractiveSessionService.NewRequestId(),
                        }
                    ),
                    HttpStatusCode.BadRequest
                )
            );
        }
        Assert.Equal(
            "Authentication.ClientRejected",
            await EnvelopeAsync(
                await staff.SendAsync(
                    Impersonation + "browser",
                    Start("user-2")
                ),
                HttpStatusCode.Forbidden
            )
        );
        staff.Adopt(
            await ValueAsync(
                await staff.SendAsync(Impersonation + "native", Start("user-2"))
            )
        );
        Assert.Equal(
            (HttpStatusCode.Conflict, ImpersonationActions.Nested),
            await RefusalAsync(
                await staff.SendAsync(Impersonation + "native", Start("user-1"))
            )
        );
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task TasselliOperationsAreRefusedInsideImpersonation(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        var links = new UnlinkLinks(["corp", "other"]);
        var confirmations = new ConfirmationTarget();
        await StartImpersonationAsync(
            host,
            new Authorizer(),
            more: services =>
            {
                services.AddSingleton<ILoginProviderLinks>(links);
                // Every port the confirmation routes reach throws, so a
                // refusal that came late would fail the test.
                services.TryAddSingleton<IOneTimeIntentStore>(confirmations);
                services.TryAddSingleton<IAuthenticationAttemptLimiter>(
                    confirmations
                );
                services.AddSingleton<IEmailConfirmationMailer>(confirmations);
                services.AddSingleton<IEmailConfirmationTarget>(confirmations);
                services.AddTasselliEmailConfirmation(options =>
                {
                    options.Mode = EmailConfirmationMode.Code;
                    options.CodeKey = [.. new byte[32]];
                    options.MinimumDuration = TimeSpan.Zero;
                });
            },
            map: app =>
            {
                app.MapTasselliLoginProviders();
                app.MapTasselliPasswordRoutes();
                app.MapTasselliEmailConfirmation();
            }
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(host, profile, device);
        string path = caller.Path;

        (string Path, object? Body, string Action)[] refused =
        [
            (
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" },
                ImpersonationActions.FactorManagement
            ),
            (
                Identity + "/factors/passkeys/enrollment",
                new { },
                ImpersonationActions.FactorManagement
            ),
            (
                Identity + "/factors/recovery-codes",
                new { },
                ImpersonationActions.FactorManagement
            ),
            (Identity + "/step-up/totp", new { }, ImpersonationActions.StepUp),
            (
                Identity + "/step-up/passkey",
                new { },
                ImpersonationActions.StepUp
            ),
            (
                Identity + "/reauthentication/password",
                new { password = StoredPassword },
                ImpersonationActions.Password
            ),
            (
                Identity + "/password",
                new
                {
                    currentPassword = StoredPassword,
                    newPassword = "another long password",
                },
                ImpersonationActions.Password
            ),
            (
                Identity + "/email-confirmation/request",
                new { },
                ImpersonationActions.EmailConfirmation
            ),
            (
                Identity + "/email-confirmation/code",
                new { challengeId = "x", code = "123456" },
                ImpersonationActions.EmailConfirmation
            ),
            (
                Identity + "/email-confirmation/link",
                new { token = "x" },
                ImpersonationActions.EmailConfirmation
            ),
        ];
        foreach ((string route, object? body, string action) in refused)
        {
            Assert.Equal(
                (HttpStatusCode.Conflict, action),
                await RefusalAsync(await caller.SendAsync(route, body))
            );
        }
        Assert.Equal(0, confirmations.Calls);
        // The release gate: refused before the step-up requirement runs.
        Assert.Equal(
            (HttpStatusCode.Conflict, ImpersonationActions.LoginProviderUnlink),
            await RefusalAsync(
                await caller.DeleteAsync(Identity + "/login-providers/corp")
            )
        );
        Assert.Equal(["corp", "other"], links.Linked);
        Assert.Empty(links.KeepAtLeastOne);
        Assert.Equal(
            (HttpStatusCode.Conflict, ImpersonationActions.FactorManagement),
            await RefusalAsync(
                await caller.DeleteAsync(Identity + "/factors/any")
            )
        );
        // The flat /auth/session shape.
        foreach (
            string route in new[]
            {
                "/elevate",
                "/revoke-all",
                "/revoke-others",
                "/revoke/" + Guid.NewGuid(),
            }
        )
        {
            Assert.Equal(
                (HttpStatusCode.Conflict, (string?)null),
                await RefusalAsync(
                    await caller.SendAsync(
                        "/auth/session/" + path + route,
                        route == "/elevate"
                            ? new { proof = new string('a', 43) }
                            : new { }
                    )
                )
            );
        }
        Assert.Equal(
            (HttpStatusCode.Conflict, (string?)null),
            await RefusalAsync(
                await caller.SendAsync("/auth/session/" + path + "/sessions")
            )
        );
        // A step-up proof is never accepted inside impersonation.
        Assert.Equal(
            (HttpStatusCode.Conflict, ImpersonationActions.StepUp),
            await RefusalAsync(
                await caller.SendAsync(
                    Identity + "/factors/recovery-codes",
                    new { },
                    (StepUpHeader, new string('a', 43))
                )
            )
        );
        // Logging out of it is allowed and ends it.
        using (HttpResponseMessage logout = await caller.LogoutAsync())
        {
            Assert.Equal(HttpStatusCode.NoContent, logout.StatusCode);
        }
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            (await caller.SendAsync("/auth/session/me")).StatusCode
        );
        Assert.Equal(
            2,
            await AuditCountAsync(host, "Authentication.ImpersonationEnded")
        );
        string staffKey = AuthenticationRules.SubjectKey(
            host.State.Base.Subject
        );
        await using StrongAuthenticationTests.AuthenticationContext context =
            host.State.Base.Factory.CreateDbContext();
        Assert.Equal(
            staffKey,
            (
                await context
                    .Set<AuthenticationAuditRecord>()
                    .SingleAsync(value =>
                        value.EventCode == "Authentication.SessionRevoked"
                    )
            ).ActorKey
        );
    }

    [Fact]
    public async Task StaffAccountChangesEndTheImpersonation()
    {
        await using var host = new HttpFixture();
        IdentityFactsSource facts = await StartImpersonationAsync(
            host,
            new Authorizer()
        );
        AuthenticationSubject staff = host.State.Base.Subject;
        Caller other = await Caller.LoginAsync(host, SessionProfile.Native);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);

        // Staff revoke-all from another device.
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );
        await OkAsync(caller);
        using (
            HttpResponseMessage all = await other.SendAsync(
                "/auth/session/native/revoke-all",
                new { }
            )
        )
        {
            Assert.Equal(HttpStatusCode.NoContent, all.StatusCode);
        }
        await InvalidAsync(caller);

        // A staff credential reset.
        caller = await ImpersonatingAsync(host, SessionProfile.Native, device);
        await OkAsync(caller);
        Assert.True(
            await host.State.Base.Service.ResetFactorsAsync(
                staff,
                Guid.NewGuid(),
                FactorResetScope.Recovery,
                "operator-1"
            )
        );
        await InvalidAsync(caller);

        // Staff deactivated in the product.
        caller = await ImpersonatingAsync(host, SessionProfile.Native, device);
        AuthenticationPrincipalFacts? principal = facts.Principals[staff];
        facts.Principals[staff] = null;
        await InvalidAsync(caller);
        facts.Principals[staff] = principal;
        // The row was revoked, so restoring the staff member does not revive it.
        await InvalidAsync(caller);

        // A target credential reset.
        caller = await ImpersonatingAsync(host, SessionProfile.Native, device);
        await host.State.Base.Store.InvalidateSubjectAsync(
            Target,
            Guid.NewGuid(),
            host.State.Base.Clock.GetUtcNow(),
            CancellationToken.None
        );
        await InvalidAsync(caller);

        // Expiry.
        caller = await ImpersonatingAsync(host, SessionProfile.Native, device);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(61));
        await InvalidAsync(caller);
    }

    [Fact]
    public async Task ARefreshTheProductNoLongerAuthorizesEndsTheSession()
    {
        await using var host = new HttpFixture();
        var authorizer = new Authorizer();
        await StartImpersonationAsync(host, authorizer);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(1));
        await caller.RefreshAsync();
        Assert.Equal(2, authorizer.Requests.Count);

        authorizer.Lifetime = null;
        using (HttpResponseMessage refresh = await caller.SendRefreshAsync())
        {
            Assert.Equal(HttpStatusCode.Unauthorized, refresh.StatusCode);
        }
        authorizer.Lifetime = TimeSpan.FromHours(1);
        await InvalidAsync(caller);
    }

    [Fact]
    public async Task ARefreshCapsTheSessionAtAShorterRenewedGrant()
    {
        await using var host = new HttpFixture();
        var authorizer = new Authorizer();
        await StartImpersonationAsync(host, authorizer);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );
        DateTimeOffset started = host.State.Base.Clock.GetUtcNow();
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(1));
        authorizer.Lifetime = TimeSpan.FromMinutes(3);

        JsonElement refreshed = await caller.RefreshAsync();

        Assert.Equal(
            started + TimeSpan.FromMinutes(3),
            refreshed
                .GetProperty("session")
                .GetProperty("absoluteExpiresAt")
                .GetDateTimeOffset()
        );
        await OkAsync(caller);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(2));
        await InvalidAsync(caller);
    }

    [Fact]
    public async Task ThePolicyProviderSeesTheActorOnlyInsideImpersonation()
    {
        await using var host = new HttpFixture();
        var policy = new RecordingPolicy();
        await StartImpersonationAsync(host, new Authorizer(), more: services =>
            services.AddSingleton<IIdentityPolicyProvider>(policy)
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller staff = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        policy.Contexts.Clear();
        await ValueAsync(await staff.SendAsync(Identity + "/state"));
        Assert.All(policy.Contexts, context => Assert.Null(context.Actor));
        Assert.NotEmpty(policy.Contexts);

        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );
        policy.Contexts.Clear();
        await ValueAsync(await caller.SendAsync(Identity + "/state"));
        IdentityPolicyContext target = Assert.Single(policy.Contexts, context =>
            context.Subject == Target && context.Actor is not null
        );
        Assert.Equal(host.State.Base.Subject, target.Actor);
    }

    [Fact]
    public async Task AnOidcLinkIsRefusedInsideImpersonation()
    {
        var authority = new FixedAuthority();
        using ServiceProvider services = new ServiceCollection()
            .AddSingleton<IStrongAuthenticationAuthority>(authority)
            .BuildServiceProvider();
        var http = new DefaultHttpContext { RequestServices = services };
        var link = new OidcLoginContext(
            "context-1",
            OidcLoginPurpose.Link,
            "/"
        );

        await Tasselli.Authentication.OpenIdConnect.OidcImpersonation.RefuseLinkAsync(
            http,
            link
        );
        authority.Actor = authority.Actor with
        {
            Impersonator = new(
                new("cloud", TestUserIds.Of("staff-1")),
                Guid.NewGuid()
            ),
        };
        await Tasselli.Authentication.OpenIdConnect.OidcImpersonation.RefuseLinkAsync(
            http,
            link with
            {
                Purpose = OidcLoginPurpose.Login,
            }
        );
        StrongAuthenticationException refused =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                Tasselli.Authentication.OpenIdConnect.OidcImpersonation.RefuseLinkAsync(
                    http,
                    link
                )
            );
        Assert.Equal(
            "tasselli.login-provider-link",
            Assert.IsType<ImpersonationRefusedError>(refused.ClientError).Action
        );
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ProductAssuranceGatesAnswer409UnlessTheEndpointAllowsImpersonation(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await StartImpersonationAsync(host, new Authorizer(), map: MapGates);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);

        // Outside impersonation the gates are unchanged.
        Caller staff = await Caller.PasskeyLoginAsync(host, profile, device);
        foreach (string gate in Gates)
        {
            await OkAsync(staff, "/fixture/gate/" + gate);
        }

        Caller caller = await ImpersonatingAsync(host, profile, device);
        foreach (string gate in Gates)
        {
            if (gate.EndsWith("-allowed", StringComparison.Ordinal))
            {
                await OkAsync(caller, "/fixture/gate/" + gate);
                continue;
            }
            Assert.Equal(
                (HttpStatusCode.Conflict, ImpersonationActions.StepUp),
                await RefusalAsync(
                    await caller.SendAsync("/fixture/gate/" + gate, new { })
                )
            );
        }
    }

    [Fact]
    public async Task TargetProductRestrictionsStayAndTasselliSetupDoesNot()
    {
        await using var host = new HttpFixture();
        IdentityFactsSource facts = await StartImpersonationAsync(
            host,
            new Authorizer(),
            configure: options => options.Mfa.RequiredRoles = ["customer"],
            map: MapGates
        );
        facts.Tenants["t1"] = new("t1", ["member"])
        {
            Mfa = TenantMfaMode.RequiredForEveryone,
        };
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);

        // The target needs MFA and has no factor: Tasselli would restrict
        // its own sessions, never this one, and tenant MFA is judged on the
        // staff's factors.
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );
        JsonElement me = await JsonOkAsync(
            await caller.SendAsync("/auth/session/me")
        );
        Assert.Equal(
            JsonValueKind.Null,
            me.GetProperty("restriction").ValueKind
        );
        await OkAsync(caller, "/fixture/tenant/t1");
        JsonElement state = await ValueAsync(
            await caller.SendAsync(Identity + "/state")
        );
        Assert.False(
            state.GetProperty("mfa").GetProperty("setupRequired").GetBoolean()
        );

        // A product restriction stays in force.
        facts.Principals[Target] = new(Target, ["customer"])
        {
            Restriction = EnrollmentOnly,
        };
        me = await JsonOkAsync(await caller.SendAsync("/auth/session/me"));
        Assert.Equal(
            (int)SessionRestrictionKind.EnrollmentOnly,
            me.GetProperty("restriction").GetProperty("kind").GetInt32()
        );
        using HttpResponseMessage write = await caller.SendAsync(
            "/protected-write",
            new { }
        );
        Assert.Equal(HttpStatusCode.Forbidden, write.StatusCode);

        // So does the session policy it carries, judged on the copied staff
        // authentication: a passkey login fails a Primary-only policy.
        static AuthenticationPrincipalFacts carrying(
            StrongAuthenticationMethods methods
        ) =>
            new(Target, ["customer"])
            {
                Restriction = EnrollmentOnly with
                {
                    Policy = new(
                        AuthenticationAssurance.Primary,
                        methods,
                        TimeSpan.FromDays(1)
                    ),
                },
            };
        facts.Principals[Target] = carrying(
            StrongAuthenticationMethods.Primary
        );
        using (
            HttpResponseMessage refused = await caller.SendAsync(
                "/auth/session/me"
            )
        )
        {
            Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        }
        facts.Principals[Target] = carrying(
            StrongAuthenticationMethods.Primary
                | StrongAuthenticationMethods.Passkey
        );
        await JsonOkAsync(await caller.SendAsync("/auth/session/me"));
    }

    [Fact]
    public async Task ImpersonationsThatExpireOrEndNeverFillTheStaffSessionCap()
    {
        await using var host = new HttpFixture();
        await StartImpersonationAsync(host, new Authorizer());
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);

        // MaximumSessions is 10; the enrollment session is still active.
        for (int index = 0; index < 20; index++)
        {
            Caller caller = await ImpersonatingAsync(
                host,
                SessionProfile.Native,
                device
            );
            if (index % 2 == 0)
            {
                host.State.Base.Clock.Advance(TimeSpan.FromMinutes(61));
            }
            else
            {
                using HttpResponseMessage logout = await caller.LogoutAsync();
                Assert.Equal(HttpStatusCode.NoContent, logout.StatusCode);
                host.State.Base.Clock.Advance(TimeSpan.FromMinutes(2));
            }
        }
        await OkAsync(
            await Caller.PasskeyLoginAsync(host, SessionProfile.Native, device)
        );
    }

    [Fact]
    public async Task TheStartRouteIsAbsentUntilEnabled()
    {
        await using var host = new HttpFixture();
        InvalidOperationException disabled =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                StartIdentityAsync(
                    host,
                    Admitted(host),
                    more: services =>
                        services.AddSingleton<IImpersonationAuthorizer>(
                            new Authorizer()
                        ),
                    map: app => app.MapTasselliImpersonation()
                )
            );
        Assert.Contains("Impersonation.Enabled", disabled.Message);

        await using var other = new HttpFixture();
        InvalidOperationException authorizer =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                StartIdentityAsync(
                    other,
                    Admitted(other),
                    configure: options => options.Impersonation.Enabled = true,
                    map: app => app.MapTasselliImpersonation()
                )
            );
        Assert.Contains("IImpersonationAuthorizer", authorizer.Message);
    }

    private static void MapGates(WebApplication app)
    {
        app.MapPost("/fixture/gate/wrapper", () => Results.Ok())
            .RequireTasselliAssurance(
                AuthenticationAssurance.MultiFactor,
                TimeSpan.FromMinutes(10)
            );
        app.MapPost("/fixture/gate/wrapper-allowed", () => Results.Ok())
            .RequireTasselliAssurance(
                AuthenticationAssurance.MultiFactor,
                TimeSpan.FromMinutes(10)
            )
            .AllowImpersonation();
        foreach (bool allowed in new[] { false, true })
        {
            string suffix = allowed ? "-allowed" : "";
            foreach (
                string overload in new[] { "default", "flag", "requirement" }
            )
            {
                RouteHandlerBuilder route = app.MapPost(
                        "/fixture/gate/service-" + overload + suffix,
                        async (
                            HttpContext http,
                            StrongAuthenticationService service
                        ) =>
                        {
                            try
                            {
                                await (
                                    overload switch
                                    {
                                        "default" =>
                                            service.RequireCurrentAssuranceAsync(
                                                http.RequestAborted
                                            ),
                                        "flag" =>
                                            service.RequireCurrentAssuranceAsync(
                                                false,
                                                http.RequestAborted
                                            ),
                                        _ =>
                                            service.RequireCurrentAssuranceAsync(
                                                new AssuranceRequirement(
                                                    AuthenticationAssurance.MultiFactor,
                                                    TimeSpan.FromMinutes(10)
                                                ),
                                                false,
                                                http.RequestAborted
                                            ),
                                    }
                                );
                            }
                            catch (StrongAuthenticationException error)
                                when (error.ClientError is { } mapped)
                            {
                                return Results.Json(
                                    new { isSuccess = false, error = mapped },
                                    statusCode: (int)HttpStatusCode.Conflict
                                );
                            }
                            return Results.Ok();
                        }
                    )
                    .RequireAuthorization(GateScheme);
                if (allowed)
                {
                    route.AllowImpersonation();
                }
            }
        }
        app.MapPost(
                "/fixture/tenant/{tenantId}",
                async (HttpContext http, string tenantId) =>
                {
                    await http.RequireTasselliTenantMfaAsync(tenantId);
                    return Results.Ok();
                }
            )
            .RequireAuthorization(GateScheme);
    }

    private static object Start(string userId) =>
        new
        {
            userId = TestUserIds.Text(userId),
            reasonCode = "support",
            requestId = InteractiveSessionService.NewRequestId(),
        };

    private static async Task<IdentityFactsSource> StartImpersonationAsync(
        HttpFixture host,
        Authorizer authorizer,
        Action<TasselliIdentityOptions>? configure = null,
        Action<IServiceCollection>? more = null,
        Action<WebApplication>? map = null
    )
    {
        var facts = new IdentityFactsSource();
        facts.Principals[host.State.Base.Subject] = new(
            host.State.Base.Subject,
            ["staff"]
        );
        facts.Principals[Target] = new(Target, ["customer"]);
        var passwords = new MemoryPasswords();
        passwords.Set(host.State.Base.Subject, StoredPassword);
        passwords.Set(Target, StoredPassword);
        await StartIdentityAsync(
            host,
            facts,
            configure: options =>
            {
                options.Impersonation.Enabled = true;
                configure?.Invoke(options);
            },
            more: services =>
            {
                services.AddSingleton<IPasswordCredentialStore>(passwords);
                services.AddSingleton<IImpersonationAuthorizer>(authorizer);
                more?.Invoke(services);
            },
            map: app =>
            {
                app.MapTasselliImpersonation();
                map?.Invoke(app);
            }
        );
        return facts;
    }

    // A passkey enrolled by the staff member from a primary session.
    private static async Task<PasskeyTests.SoftwareAuthenticator> StaffDeviceAsync(
        HttpFixture host,
        Caller? primary = null
    )
    {
        var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        await EnrollPasskeyAsync(
            primary ?? await Caller.LoginAsync(host, SessionProfile.Native),
            device
        );
        return device;
    }

    // A fresh staff passkey login that starts impersonating user-2.
    private static async Task<Caller> ImpersonatingAsync(
        HttpFixture host,
        SessionProfile profile,
        PasskeyTests.SoftwareAuthenticator device
    )
    {
        Caller caller = await Caller.PasskeyLoginAsync(host, profile, device);
        caller.Adopt(
            await ValueAsync(
                await caller.SendAsync(
                    Impersonation + caller.Path,
                    Start("user-2")
                )
            )
        );
        return caller;
    }

    private static Task OkAsync(Caller caller) =>
        OkAsync(caller, "/auth/session/me", get: true);

    private static async Task OkAsync(
        Caller caller,
        string path,
        bool get = false
    )
    {
        using HttpResponseMessage response = await caller.SendAsync(
            path,
            get ? null : new { }
        );
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private static async Task InvalidAsync(Caller caller)
    {
        using HttpResponseMessage response = await caller.SendAsync(
            "/auth/session/me"
        );
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    private static async Task<JsonElement> JsonOkAsync(
        HttpResponseMessage response
    )
    {
        using (response)
        {
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            return json.RootElement.Clone();
        }
    }

    // The status and, for a ResultEnvelope, the refused action; the flat
    // /auth/session body carries only the code.
    private static async Task<(HttpStatusCode, string?)> RefusalAsync(
        HttpResponseMessage response
    )
    {
        using (response)
        {
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            JsonElement root = json.RootElement;
            if (root.TryGetProperty("error", out JsonElement error))
            {
                Assert.Equal(
                    ImpersonationRefusedError.DefaultCode,
                    error.GetProperty("code").GetString()
                );
                return (
                    response.StatusCode,
                    error.GetProperty("action").GetString()
                );
            }
            Assert.Equal(
                ImpersonationRefusedError.DefaultCode,
                root.GetProperty("code").GetString()
            );
            return (response.StatusCode, null);
        }
    }

    private static async Task<int> AuditCountAsync(
        HttpFixture host,
        string code
    )
    {
        await using StrongAuthenticationTests.AuthenticationContext context =
            host.State.Base.Factory.CreateDbContext();
        string staff = AuthenticationRules.SubjectKey(host.State.Base.Subject);
        return await context
            .Set<AuthenticationAuditRecord>()
            .CountAsync(value =>
                value.EventCode == code && value.ActorKey == staff
            );
    }

    // The confirmation ports; any call counts and throws.
    private sealed class ConfirmationTarget
        : IOneTimeIntentStore,
            IAuthenticationAttemptLimiter,
            IEmailConfirmationMailer,
            IEmailConfirmationTarget
    {
        private int _calls;

        public int Calls => _calls;

        public Task AddAsync(
            OneTimeIntent intent,
            CancellationToken cancellationToken
        ) => Fail();

        public Task<OneTimeIntent?> FindAsync(
            Guid id,
            CancellationToken cancellationToken
        ) => Fail<OneTimeIntent?>();

        public Task<bool> TryConsumeAsync(
            Guid id,
            string tokenHash,
            string purpose,
            long credentialVersion,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => Fail<bool>();

        public Task<bool> TryFinishAsync(
            Guid id,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => Fail<bool>();

        public Task<int> PurgeAsync(
            DateTimeOffset expiredBefore,
            CancellationToken cancellationToken
        ) => Fail<int>();

        public Task<Result> TryAcquireAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => Fail<Result>();

        public Task ReleaseAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset acquiredAt,
            CancellationToken cancellationToken
        ) => Fail();

        public Task SendAsync(
            EmailConfirmationMessage message,
            CancellationToken cancellationToken
        ) => Fail();

        public Task<string?> PendingAddressAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => Fail<string?>();

        public Task ConfirmedAsync(
            AuthenticationSubject subject,
            string address,
            CancellationToken cancellationToken
        ) => Fail();

        private Task<bool> Fail() => Fail<bool>();

        private Task<T> Fail<T>()
        {
            Interlocked.Increment(ref _calls);
            throw new InvalidOperationException("Reached a confirmation port.");
        }
    }

    private sealed class Authorizer : IImpersonationAuthorizer
    {
        // Null denies.
        public TimeSpan? Lifetime { get; set; } = TimeSpan.FromHours(1);

        public List<ImpersonationRequest> Requests { get; } = [];

        public Task<ImpersonationGrant?> AuthorizeAsync(
            ImpersonationRequest request,
            CancellationToken cancellationToken
        )
        {
            Requests.Add(request);
            return Task.FromResult(
                Lifetime is { } lifetime
                    ? new ImpersonationGrant(lifetime)
                    : null
            );
        }
    }

    private sealed class ActorHook : IPostLoginHook
    {
        public List<AuthenticationSubject> Actors { get; } = [];

        public Task OnLoginAsync(
            PostLoginContext context,
            CancellationToken cancellationToken
        )
        {
            if (context.Actor is { } actor)
            {
                Actors.Add(actor);
            }
            return Task.CompletedTask;
        }
    }

    private sealed class RecordingPolicy : IIdentityPolicyProvider
    {
        public List<IdentityPolicyContext> Contexts { get; } = [];

        public ValueTask<PasswordPolicy> GetPasswordPolicyAsync(
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(new PasswordPolicy(12, 128));

        public ValueTask<MfaPolicy> GetMfaPolicyAsync(
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        )
        {
            Contexts.Add(context);
            return ValueTask.FromResult(new MfaPolicy());
        }
    }

    private sealed class FixedAuthority : IStrongAuthenticationAuthority
    {
        public AuthenticationActor Actor { get; set; } =
            new(
                new("cloud", TestUserIds.Of("user-2")),
                "binding",
                DateTimeOffset.UnixEpoch,
                AuthenticationAssurance.Primary,
                0
            );

        public Task<AuthenticationActor> GetActorAsync(
            CancellationToken cancellationToken
        ) => Task.FromResult(Actor);

        public Task<AuthenticationPolicy> AuthorizeAsync(
            AuthenticationActor actor,
            AuthenticationSubject? subject,
            AuthenticationOperation operation,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class TogglePolicy : IIdentityPolicyProvider
    {
        public bool Strict { get; set; }

        public ValueTask<PasswordPolicy> GetPasswordPolicyAsync(
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(new PasswordPolicy(12, 128));

        public ValueTask<MfaPolicy> GetMfaPolicyAsync(
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult(
                Strict
                    ? new MfaPolicy
                    {
                        Required = true,
                        AllowedFactors = StrongAuthenticationMethods.Totp,
                        RestrictSetupRequiredSessions = false,
                    }
                    : new MfaPolicy()
            );
    }
}

// The store contract of StartImpersonationAsync on SQLite and PostgreSQL.
public sealed partial class ImpersonationTests
{
    private static readonly AuthenticationSubject Staff = new(
        "cloud",
        TestUserIds.Of("staff-1")
    );

    [Fact]
    public Task StoreContractHoldsOnSqlite() => StoreContractAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task StoreContractHoldsOnPostgres() => StoreContractAsync(true);

    [Fact]
    public Task StaffRevokeOthersAndTargetRevocationEndItOnSqlite() =>
        RevocationsAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task StaffRevokeOthersAndTargetRevocationEndItOnPostgres() =>
        RevocationsAsync(true);

    [Fact]
    public Task AStaffPasswordChangeEndsItOnSqlite() =>
        PasswordChangeAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task AStaffPasswordChangeEndsItOnPostgres() =>
        PasswordChangeAsync(true);

    [Fact]
    public Task SubjectInvalidationEndsItOnSqlite() =>
        SubjectInvalidationAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task SubjectInvalidationEndsItOnPostgres() =>
        SubjectInvalidationAsync(true);

    private static async Task RevocationsAsync(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        EfStrongAuthenticationStore<StrongAuthenticationTests.AuthenticationContext> store =
            f.Base.Store;
        SessionClient client = f.NewClient();

        // Staff "revoke other sessions" from another device.
        SessionGrant staff = await LoginAsync(f, Staff, 10);
        SessionGrant other = await LoginAsync(f, Staff, 10);
        SessionGrant started = await store.StartImpersonationAsync(
            Start(f, staff.Session, client, NewRequest()),
            CancellationToken.None
        );
        AssertEnded(
            f,
            started,
            await store.RevokeOtherSessionsReportingAsync(
                other.Session,
                f.Base.Clock.GetUtcNow(),
                CancellationToken.None
            )
        );
        Assert.Null(await ReadAsync(f, started));
        Assert.Equal(2, await EndedAsync(f));
        // Repeated, it ends and reports nothing.
        Assert.Empty(
            await store.RevokeOtherSessionsReportingAsync(
                other.Session,
                f.Base.Clock.GetUtcNow(),
                CancellationToken.None
            )
        );
        Assert.Equal(2, await EndedAsync(f));

        // The target revokes it from one of its own sessions.
        SessionGrant own = await LoginAsync(f, f.Base.Subject, 10);
        staff = await LoginAsync(f, Staff, 10);
        started = await store.StartImpersonationAsync(
            Start(f, staff.Session, client, NewRequest()),
            CancellationToken.None
        );
        AssertEnded(
            f,
            started,
            await store.RevokeSessionReportingAsync(
                own.Session,
                started.Session.Id,
                f.Base.Clock.GetUtcNow(),
                false,
                CancellationToken.None
            )
        );
        Assert.Null(await ReadAsync(f, started));
        Assert.NotNull(await ReadAsync(f, own));
        Assert.Equal(4, await EndedAsync(f));

        // Staff revoke-all reports the impersonations the staff started.
        staff = await LoginAsync(f, Staff, 10);
        other = await LoginAsync(f, Staff, 10);
        started = await store.StartImpersonationAsync(
            Start(f, staff.Session, client, NewRequest()),
            CancellationToken.None
        );
        AssertEnded(
            f,
            started,
            await store.RevokeSessionReportingAsync(
                other.Session,
                other.Session.Id,
                f.Base.Clock.GetUtcNow(),
                true,
                CancellationToken.None
            )
        );
        Assert.Equal(6, await EndedAsync(f));
    }

    private static void AssertEnded(
        SessionFixture f,
        SessionGrant started,
        IReadOnlyList<EndedImpersonation> ended
    )
    {
        EndedImpersonation single = Assert.Single(ended);
        Assert.Equal(Staff, single.Staff);
        Assert.Equal(f.Base.Subject, single.Target);
        Assert.Equal(started.Session.Id, single.SessionId);
        Assert.Equal("support", single.ReasonCode);
    }

    private static async Task SubjectInvalidationAsync(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        EfStrongAuthenticationStore<StrongAuthenticationTests.AuthenticationContext> store =
            f.Base.Store;
        SessionClient client = f.NewClient();

        // The target's sessions are invalidated, for example by a staff reset.
        SessionGrant staff = await LoginAsync(f, Staff, 10);
        SessionGrant started = await store.StartImpersonationAsync(
            Start(f, staff.Session, client, NewRequest()),
            CancellationToken.None
        );
        var targetEvent = Guid.NewGuid();
        AssertEnded(
            f,
            started,
            await store.InvalidateSubjectReportingAsync(
                f.Base.Subject,
                targetEvent,
                f.Base.Clock.GetUtcNow(),
                "staff:42",
                CancellationToken.None
            )
        );
        Assert.Null(await ReadAsync(f, started));
        Assert.Equal(2, await EndedAsync(f));

        // The staff account's sessions are invalidated.
        staff = await LoginAsync(f, Staff, 10);
        started = await store.StartImpersonationAsync(
            Start(f, staff.Session, client, NewRequest()),
            CancellationToken.None
        );
        AssertEnded(
            f,
            started,
            await store.InvalidateSubjectReportingAsync(
                Staff,
                Guid.NewGuid(),
                f.Base.Clock.GetUtcNow(),
                null,
                CancellationToken.None
            )
        );
        Assert.Null(await ReadAsync(f, started));
        Assert.Equal(4, await EndedAsync(f));

        // A replayed event id changes and reports nothing, even with a live
        // impersonation of the subject.
        staff = await LoginAsync(f, Staff, 10);
        started = await store.StartImpersonationAsync(
            Start(f, staff.Session, client, NewRequest()),
            CancellationToken.None
        );
        Assert.Empty(
            await store.InvalidateSubjectReportingAsync(
                f.Base.Subject,
                targetEvent,
                f.Base.Clock.GetUtcNow(),
                "staff:42",
                CancellationToken.None
            )
        );
        Assert.NotNull(await ReadAsync(f, started));
        Assert.Equal(4, await EndedAsync(f));
    }

    private static string NewRequest() =>
        AuthenticationRules.Hash(InteractiveSessionService.NewRequestId());

    private static async Task<int> EndedAsync(SessionFixture f)
    {
        await using StrongAuthenticationTests.AuthenticationContext context =
            f.Base.Factory.CreateDbContext();
        string staffKey = AuthenticationRules.SubjectKey(Staff);
        return await context
            .Set<AuthenticationAuditRecord>()
            .CountAsync(value =>
                value.EventCode == "Authentication.ImpersonationEnded"
                && value.ActorKey == staffKey
            );
    }

    private static async Task StoreContractAsync(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        EfStrongAuthenticationStore<StrongAuthenticationTests.AuthenticationContext> store =
            f.Base.Store;
        AuthenticationSubject target = f.Base.Subject;
        SessionGrant own = await LoginAsync(f, target, 2);
        SessionGrant staff = await LoginAsync(f, Staff, 2);
        SessionClient client = f.NewClient();
        string request = AuthenticationRules.Hash(
            InteractiveSessionService.NewRequestId()
        );

        SessionGrant started = await store.StartImpersonationAsync(
            Start(f, staff.Session, client, request),
            CancellationToken.None
        );

        Assert.Equal(target, started.Session.Authentication.Subject);
        Assert.Equal(Staff, started.Session.Actor!.Subject);
        Assert.Equal(staff.Session.Id, started.Session.Actor.SessionId);
        Assert.Equal("support", started.Session.Actor.ReasonCode);
        Assert.False(started.Session.Persistent);
        Assert.Equal(
            TimeSpan.FromHours(1),
            started.Session.AbsoluteExpiresAt - started.Session.CreatedAt
        );
        // The staff session is revoked in the same transaction.
        Assert.Null(await ReadAsync(f, staff));
        SessionState? read = await ReadAsync(f, started);
        Assert.Equal(Staff, read!.Actor!.Subject);

        // A retry after a lost response replays, though the staff session
        // is revoked by now.
        SessionGrant replay = await store.StartImpersonationAsync(
            Start(f, staff.Session, client, request),
            CancellationToken.None
        );
        Assert.True(replay.Replayed);
        Assert.Equal(started.Session.Id, replay.Session.Id);
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            store.StartImpersonationAsync(
                Start(
                    f,
                    staff.Session,
                    client,
                    AuthenticationRules.Hash(
                        InteractiveSessionService.NewRequestId()
                    )
                ),
                CancellationToken.None
            )
        );

        // Not counted toward the target's cap of 2.
        Assert.NotNull(await LoginAsync(f, target, 2));
        Assert.NotNull(await ReadAsync(f, own));

        // Logout writes the ended rows with the staff actor key.
        await store.RevokeSessionAsync(
            read,
            read.Id,
            f.Base.Clock.GetUtcNow(),
            false,
            CancellationToken.None
        );
        await using (
            StrongAuthenticationTests.AuthenticationContext context =
                f.Base.Factory.CreateDbContext()
        )
        {
            string staffKey = AuthenticationRules.SubjectKey(Staff);
            string[] codes = await context
                .Set<AuthenticationAuditRecord>()
                .Where(value => value.ActorKey == staffKey)
                .Select(value => value.EventCode)
                .ToArrayAsync();
            Assert.Equal(
                2,
                codes.Count(code =>
                    code == "Authentication.ImpersonationStarted"
                )
            );
            Assert.Equal(
                2,
                codes.Count(code => code == "Authentication.ImpersonationEnded")
            );
            Assert.Contains("Authentication.SessionRevoked", codes);
        }

        // Staff revoke-all and a staff credential reset end it.
        staff = await LoginAsync(f, Staff, 10);
        started = await store.StartImpersonationAsync(
            Start(f, staff.Session, client, request),
            CancellationToken.None
        );
        await store.InvalidateSubjectAsync(
            Staff,
            Guid.NewGuid(),
            f.Base.Clock.GetUtcNow(),
            CancellationToken.None
        );
        Assert.Null(await ReadAsync(f, started));
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            store.RefreshSessionAsync(
                new(
                    AuthenticationRules.Hash(started.RefreshToken),
                    request,
                    "test-product",
                    f.Client(started),
                    new(
                        AuthenticationRules.Token(),
                        AuthenticationRules.Token(),
                        started.Binding
                    ),
                    f.Principals.Policy,
                    f.Base.Clock.GetUtcNow(),
                    TimeSpan.FromMinutes(5),
                    TimeSpan.FromDays(14),
                    TimeSpan.FromSeconds(30)
                ),
                CancellationToken.None
            )
        );
        staff = await LoginAsync(f, Staff, 10);
        started = await store.StartImpersonationAsync(
            Start(f, staff.Session, client, request),
            CancellationToken.None
        );
        Assert.NotNull(await ReadAsync(f, started));
        Assert.True(
            await f.Base.Service.ResetFactorsAsync(
                Staff,
                Guid.NewGuid(),
                FactorResetScope.Recovery,
                "operator-1"
            )
        );
        Assert.Null(await ReadAsync(f, started));
    }

    private static ImpersonationStart Start(
        SessionFixture f,
        SessionState staff,
        SessionClient client,
        string request
    ) =>
        new(
            staff with
            {
                Authentication = staff.Authentication with
                {
                    Assurance = AuthenticationAssurance.MultiFactor,
                },
            },
            f.Base.Subject,
            "test-product",
            client,
            request,
            new(
                AuthenticationRules.Token(),
                AuthenticationRules.Token(),
                client.Binding
            ),
            f.Principals.Policy,
            f.Base.Clock.GetUtcNow(),
            TimeSpan.FromMinutes(5),
            TimeSpan.FromHours(1),
            TimeSpan.FromSeconds(30)
        )
        {
            ReasonCode = "support",
        };

    // A session for subject through the store, with the given cap.
    private static async Task<SessionGrant> LoginAsync(
        SessionFixture f,
        AuthenticationSubject subject,
        int maximumSessions
    )
    {
        f.Base.Clock.Advance(TimeSpan.FromSeconds(1));
        SessionClient client = f.NewClient();
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            Subject = subject,
            AuthenticatedAt = f.Base.Clock.GetUtcNow(),
        };
        AuthenticationTicket proof =
            await f.Primary.CompletePrimaryLoginAsync();
        return await f.Base.Store.StartSessionAsync(
            new(
                subject,
                "test-product",
                client,
                AuthenticationRules.Hash(proof.Token),
                AuthenticationRules.Hash(
                    InteractiveSessionService.NewRequestId()
                ),
                new(
                    AuthenticationRules.Token(),
                    AuthenticationRules.Token(),
                    client.Binding
                ),
                f.Principals.Policy,
                f.Base.Clock.GetUtcNow(),
                TimeSpan.FromMinutes(5),
                TimeSpan.FromDays(14),
                TimeSpan.FromDays(30),
                TimeSpan.FromSeconds(30),
                maximumSessions
            ),
            CancellationToken.None
        );
    }

    private static Task<SessionState?> ReadAsync(
        SessionFixture f,
        SessionGrant grant
    ) =>
        f.Base.Store.ReadSessionAsync(
            AuthenticationRules.Hash(grant.AccessToken),
            false,
            "test-product",
            f.Client(grant),
            f.Base.Clock.GetUtcNow(),
            CancellationToken.None
        );
}
