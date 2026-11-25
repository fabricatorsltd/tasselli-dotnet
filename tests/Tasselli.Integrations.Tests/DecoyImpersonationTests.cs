using System.Net;
using System.Text.Json.Nodes;
using Fabricators.Application.Security.Detection;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;
using Fabricators.Authentication.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Fabricators.Integrations.Tests;

// The impersonation row of the attempt seam (design 5.3): a decoy target is
// refused after the principal reads and before the store starts anything.
// A partial of SessionHttpTests for its impersonation host; every method
// name starts with DecoyImpersonation.
public sealed partial class SessionHttpTests
{
    [Fact]
    public async Task DecoyImpersonationOverTheRouteStartsNoSession()
    {
        await using var host = new HttpFixture();
        var catalog = new FakeDecoyCatalog();
        DecoyEntry entry = catalog.AddAccount(Target, "decoy@example.com");
        var observer = new RecordingAttemptObserver();
        var events = new SecurityEventSink();
        var hook = new PostLoginHookTests.RecordingHook();
        var authorizer = new Authorizer();
        await StartImpersonationAsync(host, authorizer, more: services =>
        {
            services.AddSingleton<IDecoyCatalog>(catalog);
            services.AddSingleton<IAuthenticationAttemptObserver>(observer);
            services.AddSingleton<ISecurityEventObserver>(events);
            services.AddScoped<IPostLoginHook>(_ => hook);
        });
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller staff = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        int hooks = hook.Calls.Count;

        // A target the product denies, then the decoy the product allows:
        // the same 403 envelope, and the staff member stays signed in.
        authorizer.Lifetime = null;
        (HttpStatusCode Status, string Body) denied = await RefuseAsync(staff);
        Assert.Empty(observer.Attempts);
        authorizer.Lifetime = TimeSpan.FromHours(1);
        (HttpStatusCode Status, string Body) decoy = await RefuseAsync(staff);

        Assert.Equal(HttpStatusCode.Forbidden, denied.Status);
        Assert.Contains("Authentication.AccessDenied", denied.Body);
        Assert.Equal(denied, decoy);
        await OkAsync(staff);
        AuthenticationAttempt attempt = Assert.Single(observer.Attempts);
        Assert.Equal(AuthenticationAttemptMethod.Impersonation, attempt.Method);
        Assert.Equal(AuthenticationAttemptOutcome.Rejected, attempt.Outcome);
        Assert.Equal(Target, attempt.Subject);
        Assert.Equal(entry.Id, attempt.DecoyEntryId);
        Assert.Equal(
            AuthenticationRules.SubjectKey(host.State.Base.Subject),
            attempt.ActorKey
        );
        Assert.Equal(hooks, hook.Calls.Count);
        Assert.Empty(events.Of(SecurityEventKind.ImpersonationStarted));
        Assert.Equal(
            0,
            await AuditCountAsync(host, "Authentication.ImpersonationStarted")
        );
        await using StrongAuthenticationTests.AuthenticationContext context =
            host.State.Base.Factory.CreateDbContext();
        Assert.False(
            await context
                .Set<InteractiveSessionRecord>()
                .AnyAsync(row => row.ActorAccountKey != null)
        );
    }

    // At the service, a decoy target gets the error the route throws for a
    // target the product denies.
    [Fact]
    public async Task DecoyImpersonationAnswersAsADeniedTarget()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var catalog = new FakeDecoyCatalog();
        DecoyEntry entry = catalog.AddAccount(Target, "decoy@example.com");
        var observer = new RecordingAttemptObserver();
        var events = new SecurityEventSink();
        var principals = new TwoPrincipals(f.Base.Subject, Target);
        var sessions = new InteractiveSessionService(
            f.Base.Store,
            principals,
            Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            f.Base.Clock,
            [],
            new LoginFlowScope(),
            catalog,
            [observer],
            null,
            [events]
        );
        Assert.True(sessions.Decoys.Enabled);
        SessionGrant staff = await f.LoginAsync();
        var actor = new SessionIdentity(staff.Session, ["staff"]);

        StrongAuthenticationException decoy =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                sessions.StartImpersonationAsync(
                    actor,
                    Target,
                    "support",
                    InteractiveSessionService.NewRequestId(),
                    f.Client(staff),
                    new(TimeSpan.FromHours(1))
                )
            );

        StrongAuthenticationException denied =
            AuthenticationPolicyEvaluator.Denied();
        Assert.Equal(denied.Code, decoy.Code);
        AuthenticationAttempt attempt = Assert.Single(observer.Attempts);
        Assert.Equal(entry.Id, attempt.DecoyEntryId);
        Assert.Equal(
            AuthenticationRules.SubjectKey(f.Base.Subject),
            attempt.ActorKey
        );
        Assert.Empty(events.Events);
        // The staff session is untouched: the store was never asked.
        await using StrongAuthenticationTests.AuthenticationContext context =
            f.Base.Factory.CreateDbContext();
        InteractiveSessionRecord row = Assert.Single(
            await context.Set<InteractiveSessionRecord>().ToListAsync()
        );
        Assert.Equal(staff.Session.Id, row.Id);
        Assert.Null(row.RevokedUtcTicks);
    }

    private static async Task<(HttpStatusCode, string)> RefuseAsync(
        Caller staff
    )
    {
        using HttpResponseMessage response = await staff.SendAsync(
            Impersonation + "native",
            Start("user-2")
        );
        JsonObject json = JsonNode
            .Parse(await response.Content.ReadAsStringAsync())!
            .AsObject();
        json.Remove("traceId");
        return (response.StatusCode, json.ToJsonString());
    }

    private sealed class TwoPrincipals(
        AuthenticationSubject staff,
        AuthenticationSubject target
    ) : ISessionPrincipalSource
    {
        public Task<SessionPrincipal?> ResolveAsync(
            AuthenticationSubject requested,
            string applicationId,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                requested == staff || requested == target
                    ? new SessionPrincipal(
                        requested,
                        ["member"],
                        new(
                            AuthenticationAssurance.Primary,
                            StrongAuthenticationMethods.Primary,
                            TimeSpan.FromDays(30)
                        )
                    )
                    : null
            );
    }
}
