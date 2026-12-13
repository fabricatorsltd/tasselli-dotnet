using System.Reflection;
using System.Runtime.ExceptionServices;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

// The session service around the relaxations: who may revoke the other
// sessions, what is published, and the latest end a remembered factor puts on
// a session it admitted.
public sealed class SessionRelaxationSurvivorTests
{
    [Fact]
    public async Task RevokingOtherSessionsAsksForTheOthersPermissionOnly()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant caller = await f.LoginAsync();
        SessionGrant other = await f.LoginAsync();

        // Everything else allowed, the others not.
        f.Principals.Policy = f.Principals.Policy with
        {
            Revocation = new(
                AuthenticationAssurance.Primary,
                TimeSpan.FromMinutes(10),
                AllowIndividual: true,
                AllowOthers: false,
                AllowAll: true
            ),
        };
        StrongAuthenticationException denied =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Sessions.RevokeOtherSessionsAsync(
                    caller.AccessToken,
                    f.Client(caller)
                )
            );
        Assert.Equal("Authentication.RevocationDenied", denied.Code);
        await f.Sessions.AuthenticateAsync(other.AccessToken, f.Client(other));

        // Nothing else allowed, the others yes.
        f.Principals.Policy = f.Principals.Policy with
        {
            Revocation = new(
                AuthenticationAssurance.Primary,
                TimeSpan.FromMinutes(10),
                AllowIndividual: false,
                AllowOthers: true,
                AllowAll: false
            ),
        };
        await f.Sessions.RevokeOtherSessionsAsync(
            caller.AccessToken,
            f.Client(caller)
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(other.AccessToken, f.Client(other))
        );
    }

    [Fact]
    public async Task RevokingOtherSessionsPublishesTheEndKeepingTheCallersSession()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var ends = new SessionEnds();
        InteractiveSessionService sessions = new(
            f.Base.Store,
            f.Principals,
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
            sessionEnds: [ends]
        );
        SessionGrant caller = await f.LoginAsync();
        await f.LoginAsync();

        await sessions.RevokeOtherSessionsAsync(
            caller.AccessToken,
            f.Client(caller)
        );

        SessionEnd end = Assert.Single(ends.Ends);
        Assert.Equal(SessionEndReasons.RevokedOthers, end.Reason);
        Assert.Equal(f.Base.Subject, end.Subject);
        Assert.Null(end.SessionId);
        Assert.Equal(caller.Session.Id, end.KeepSessionId);
    }

    [Fact]
    public async Task ALimitInsideTheLifetimeShortensTheSessionToIt()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        DateTimeOffset limit = f.Base.Clock.GetUtcNow().AddHours(1);

        SessionGrant grant = await LoginAsync(f, f.Sessions, limit);

        Assert.Equal(limit, grant.Session.AbsoluteExpiresAt);
    }

    [Fact]
    public async Task ALimitBeyondTheLifetimeLeavesTheLifetimeAlone()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        DateTimeOffset now = f.Base.Clock.GetUtcNow();

        SessionGrant grant = await LoginAsync(f, f.Sessions, now.AddDays(365));

        Assert.Equal(now.AddDays(30), grant.Session.AbsoluteExpiresAt);
    }

    [Fact]
    public async Task ALimitAlreadyReachedStartsNoSession()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        DateTimeOffset now = f.Base.Clock.GetUtcNow();

        foreach (DateTimeOffset limit in new[] { now, now.AddSeconds(-1) })
        {
            StrongAuthenticationException error =
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    LoginAsync(f, f.Sessions, limit)
                );
            Assert.Equal("Authentication.InvalidSession", error.Code);
        }
    }

    [Fact]
    public async Task AStoreThatOutlastsTheLimitDoesNotYieldASession()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        InteractiveSessionService sessions = Inflated(f);
        DateTimeOffset limit = f.Base.Clock.GetUtcNow().AddHours(1);

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                LoginAsync(f, sessions, limit)
            );

        Assert.Equal("Authentication.InvalidSession", error.Code);
    }

    private static async Task<SessionGrant> LoginAsync(
        SessionFixture f,
        InteractiveSessionService sessions,
        DateTimeOffset limit
    )
    {
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);
        return await sessions.LoginWithInformationAsync(
            f.Base.Subject,
            proof.Token,
            InteractiveSessionService.NewRequestId(),
            client,
            null,
            new SessionLoginOptions { AbsoluteLimit = limit }
        );
    }

    private static InteractiveSessionService Inflated(SessionFixture f)
    {
        IInteractiveSessionStore store = DispatchProxy.Create<
            IInteractiveSessionStore,
            InflatingStore
        >();
        ((InflatingStore)(object)store).Inner = f.Base.Store;
        return new(
            store,
            f.Principals,
            Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            f.Base.Clock
        );
    }

    // A store that keeps every session a day longer than it was asked to.
    public class InflatingStore : DispatchProxy
    {
        public IInteractiveSessionStore Inner { get; set; } = null!;

        protected override object? Invoke(
            MethodInfo? targetMethod,
            object?[]? args
        )
        {
            ArgumentNullException.ThrowIfNull(targetMethod);
            object? result;
            try
            {
                result = targetMethod.Invoke(Inner, args);
            }
            catch (TargetInvocationException error)
            {
                ExceptionDispatchInfo.Capture(error.InnerException!).Throw();
                throw;
            }
            return
                targetMethod.Name
                == nameof(IInteractiveSessionStore.StartSessionAsync)
                ? Inflate((Task<SessionGrant>)result!)
                : result;
        }

        private static async Task<SessionGrant> Inflate(
            Task<SessionGrant> started
        )
        {
            SessionGrant grant = await started;
            return grant with
            {
                Session = grant.Session with
                {
                    AbsoluteExpiresAt =
                        grant.Session.AbsoluteExpiresAt + TimeSpan.FromDays(1),
                },
            };
        }
    }
}
