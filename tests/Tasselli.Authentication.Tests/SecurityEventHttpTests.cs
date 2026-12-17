using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// The 11.2 events whose call sites sit behind HTTP routes and sessions.
public sealed partial class SessionHttpTests
{
    [Fact]
    public async Task ImpersonationStartAndExplicitEndAreReportedAndExpiryIsNot()
    {
        await using var host = new HttpFixture();
        var sink = new SecurityEventSink();
        await StartImpersonationAsync(host, new Authorizer(), more: services =>
            services.AddSingleton<ISecurityEventObserver>(sink)
        );
        // After commit: both audit rows exist when the observer runs.
        int auditAtStart = -1;
        int auditAtEnd = -1;
        sink.Probe = async securityEvent =>
        {
            if (securityEvent.Kind == SecurityEventKind.ImpersonationStarted)
            {
                auditAtStart = await AuditCountAsync(
                    host,
                    "Authentication.ImpersonationStarted"
                );
            }
            if (securityEvent.Kind == SecurityEventKind.ImpersonationEnded)
            {
                auditAtEnd = await AuditCountAsync(
                    host,
                    "Authentication.ImpersonationEnded"
                );
            }
        };
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        AuthenticationSubject staff = host.State.Base.Subject;
        // The passkey enrollment route reports through TasselliAssurance.
        SecurityEvent enrolled = Assert.Single(
            sink.Of(SecurityEventKind.FactorEnrolled)
        );
        Assert.Equal(StrongAuthenticationMethods.Passkey, enrolled.Method);
        Assert.Equal(staff, enrolled.Subject);

        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );

        SecurityEvent started = Assert.Single(
            sink.Of(SecurityEventKind.ImpersonationStarted)
        );
        Assert.Equal(Target, started.Subject);
        Assert.Equal(staff, started.Actor);
        Assert.Equal(AuthenticationRules.SubjectKey(staff), started.ActorKey);
        Assert.Equal(2, auditAtStart);

        using (HttpResponseMessage logout = await caller.LogoutAsync())
        {
            Assert.Equal(HttpStatusCode.NoContent, logout.StatusCode);
        }
        SecurityEvent ended = Assert.Single(
            sink.Of(SecurityEventKind.ImpersonationEnded)
        );
        Assert.Equal(Target, ended.Subject);
        Assert.Equal(staff, ended.Actor);
        Assert.Equal(2, auditAtEnd);

        // Expiry writes no row and reports nothing.
        caller = await ImpersonatingAsync(host, SessionProfile.Native, device);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(61));
        await InvalidAsync(caller);
        Assert.Equal(2, sink.Of(SecurityEventKind.ImpersonationStarted).Count);
        Assert.Single(sink.Of(SecurityEventKind.ImpersonationEnded));
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task UnlinkingIsReportedOnceAfterTheWriteAndNeverWhenRefused(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        var links = new UnlinkLinks(["corp", "other"]);
        var sink = new SecurityEventSink();
        bool linkedAtEvent = true;
        sink.Probe = _ =>
        {
            linkedAtEvent = links.Linked.Contains("corp");
            return Task.CompletedTask;
        };
        await StartIdentityAsync(
            host,
            Admitted(host),
            more: services =>
            {
                services.AddSingleton<ILoginProviderLinks>(links);
                services.AddSingleton<ISecurityEventObserver>(sink);
            },
            map: app => app.MapTasselliLoginProviders()
        );
        Caller caller = await Caller.LoginAsync(host, profile);

        using (
            HttpResponseMessage first = await caller.DeleteAsync(
                Identity + "/login-providers/corp"
            )
        )
        {
            Assert.Equal(HttpStatusCode.NoContent, first.StatusCode);
        }
        // The port refuses the last link: no event.
        Assert.Equal(
            "Authentication.LastLoginMethod",
            await EnvelopeAsync(
                await caller.DeleteAsync(Identity + "/login-providers/other"),
                HttpStatusCode.Conflict
            )
        );

        SecurityEvent unlinked = Assert.Single(sink.Events);
        Assert.Equal(SecurityEventKind.LoginProviderUnlinked, unlinked.Kind);
        Assert.Equal(host.State.Base.Subject, unlinked.Subject);
        Assert.Equal("corp", unlinked.ProviderId);
        Assert.False(linkedAtEvent);
    }

    [Fact]
    public async Task UnlinkingQueuesTheProviderGrantAfterTheEventAndAFailureChangesNothing()
    {
        await using var host = new HttpFixture();
        var links = new UnlinkLinks(["corp", "other"]);
        var grants = new RecordingGrantStore();
        await StartIdentityAsync(
            host,
            Admitted(host),
            more: services =>
            {
                services.AddSingleton<ILoginProviderLinks>(links);
                services.AddSingleton<IProviderGrantStore>(grants);
            },
            map: app => app.MapTasselliLoginProviders()
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Browser);

        using (
            HttpResponseMessage first = await caller.DeleteAsync(
                Identity + "/login-providers/corp"
            )
        )
        {
            Assert.Equal(HttpStatusCode.NoContent, first.StatusCode);
        }
        // The port refuses the last link: nothing is queued.
        Assert.Equal(
            "Authentication.LastLoginMethod",
            await EnvelopeAsync(
                await caller.DeleteAsync(Identity + "/login-providers/other"),
                HttpStatusCode.Conflict
            )
        );
        (AuthenticationSubject queued, string? providerId) = Assert.Single(
            grants.Queued
        );
        Assert.Equal(host.State.Base.Subject, queued);
        Assert.Equal("corp", providerId);

        // A store that fails never changes the answer: the unlink committed.
        links.Linked.Add("corp");
        grants.Failure = new InvalidOperationException("store down");
        using HttpResponseMessage failed = await caller.DeleteAsync(
            Identity + "/login-providers/corp"
        );
        Assert.Equal(HttpStatusCode.NoContent, failed.StatusCode);
        Assert.Equal(2, grants.Queued.Count);
    }

    [Fact]
    public async Task ARefreshTheAuthorizerRefusesReportsTheEndOnce()
    {
        await using var host = new HttpFixture();
        var authorizer = new Authorizer();
        var sink = new SecurityEventSink();
        await StartImpersonationAsync(host, authorizer, more: services =>
            services.AddSingleton<ISecurityEventObserver>(sink)
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(1));

        authorizer.Lifetime = null;
        using (HttpResponseMessage refresh = await caller.SendRefreshAsync())
        {
            Assert.Equal(HttpStatusCode.Unauthorized, refresh.StatusCode);
        }
        authorizer.Lifetime = TimeSpan.FromHours(1);
        await InvalidAsync(caller);

        SecurityEvent ended = Assert.Single(
            sink.Of(SecurityEventKind.ImpersonationEnded)
        );
        Assert.Equal(Target, ended.Subject);
        Assert.Equal(host.State.Base.Subject, ended.Actor);
    }

    [Fact]
    public async Task ADeactivatedStaffPrincipalReportsTheEndOnce()
    {
        await using var host = new HttpFixture();
        var sink = new SecurityEventSink();
        IdentityFactsSource facts = await StartImpersonationAsync(
            host,
            new Authorizer(),
            more: services =>
                services.AddSingleton<ISecurityEventObserver>(sink)
        );
        AuthenticationSubject staff = host.State.Base.Subject;
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );
        AuthenticationPrincipalFacts? principal = facts.Principals[staff];

        facts.Principals[staff] = null;
        await InvalidAsync(caller);
        facts.Principals[staff] = principal;
        await InvalidAsync(caller);

        SecurityEvent ended = Assert.Single(
            sink.Of(SecurityEventKind.ImpersonationEnded)
        );
        Assert.Equal(Target, ended.Subject);
        Assert.Equal(staff, ended.Actor);
    }
}
