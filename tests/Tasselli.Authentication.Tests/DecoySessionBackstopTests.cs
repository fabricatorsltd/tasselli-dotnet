using System.Net;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The session backstop of InteractiveSessionService (design 5.3, plan items
// 1 and 2): a valid proof for a decoy subject ends in a revoked session and
// Authentication.InvalidSession; an invalid one is answered by the store as
// for any user id and only reported as a probe.
public sealed class DecoySessionBackstopTests
{
    private static readonly AuthenticationSubject Decoy = new(
        "cloud",
        TestUserIds.Of("user-2")
    );
    private static readonly AuthenticationSubject Real = new(
        "cloud",
        TestUserIds.Of("user-3")
    );

    [Fact]
    public async Task AValidDecoyProofIsRevokedAndAnsweredAsAnInvalidSession()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var catalog = new FakeDecoyCatalog();
        DecoyEntry entry = catalog.AddAccount(
            f.Base.Subject,
            "decoy@example.com"
        );
        var observer = new RecordingAttemptObserver();
        var hook = new PostLoginHookTests.RecordingHook();
        var events = new SecurityEventSink();
        InteractiveSessionService sessions = Service(
            f,
            f.Base.Store,
            catalog,
            observer,
            hook,
            events
        );
        Assert.True(sessions.Decoys.Enabled);
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                sessions.LoginWithInformationAsync(
                    f.Base.Subject,
                    proof.Token,
                    InteractiveSessionService.NewRequestId(),
                    client,
                    null
                )
            );

        Assert.Equal("Authentication.InvalidSession", error.Code);
        Assert.Empty(hook.Calls);
        Assert.Empty(events.Events);
        AuthenticationAttempt attempt = Assert.Single(observer.Attempts);
        Assert.Equal(AuthenticationAttemptMethod.SessionStart, attempt.Method);
        Assert.Equal(
            AuthenticationAttemptOutcome.ProofVerified,
            attempt.Outcome
        );
        Assert.True(attempt.Decoy);
        Assert.Equal(entry.Id, attempt.DecoyEntryId);
        Assert.Equal(f.Base.Subject, attempt.Subject);
        Assert.Equal(f.Base.Clock.GetUtcNow(), attempt.OccurredAt);
        InteractiveSessionRecord session = Assert.Single(
            await SessionRowsAsync(f)
        );
        Assert.NotNull(session.RevokedUtcTicks);
        Assert.Equal(1, await AuditAsync(f, "Authentication.SessionCreated"));
        Assert.Equal(1, await AuditAsync(f, "Authentication.SessionRevoked"));
    }

    [Fact]
    public async Task ARetryOfARefusedDecoyLoginStillEndsInAnInvalidSession()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var catalog = new FakeDecoyCatalog();
        catalog.AddAccount(f.Base.Subject, "decoy@example.com");
        var observer = new RecordingAttemptObserver();
        var hook = new PostLoginHookTests.RecordingHook();
        InteractiveSessionService sessions = Service(
            f,
            f.Base.Store,
            catalog,
            observer,
            hook,
            new SecurityEventSink()
        );
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);
        string requestId = InteractiveSessionService.NewRequestId();

        for (int i = 0; i < 2; i++)
        {
            StrongAuthenticationException error =
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    sessions.LoginWithInformationAsync(
                        f.Base.Subject,
                        proof.Token,
                        requestId,
                        client,
                        null
                    )
                );
            Assert.Equal("Authentication.InvalidSession", error.Code);
        }

        Assert.Empty(hook.Calls);
        // The SQLite store refuses the receipt of a revoked session itself,
        // so the retry is reported as a probe.
        Assert.Equal(
            [
                AuthenticationAttemptOutcome.ProofVerified,
                AuthenticationAttemptOutcome.Rejected,
            ],
            observer.Attempts.Select(attempt => attempt.Outcome)
        );
        Assert.All(await SessionRowsAsync(f), session =>
            Assert.NotNull(session.RevokedUtcTicks)
        );
    }

    [Fact]
    public async Task AStoreThatReplaysTheRevokedDecoySessionIsRefusedAgain()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var catalog = new FakeDecoyCatalog();
        DecoyEntry entry = catalog.AddAccount(
            f.Base.Subject,
            "decoy@example.com"
        );
        var observer = new RecordingAttemptObserver();
        var hook = new PostLoginHookTests.RecordingHook();
        var store = new ReplayingStore(f.Base.Store);
        InteractiveSessionService sessions = Service(
            f,
            store,
            catalog,
            observer,
            hook,
            new SecurityEventSink()
        );
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);
        string requestId = InteractiveSessionService.NewRequestId();

        for (int i = 0; i < 2; i++)
        {
            StrongAuthenticationException error =
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    sessions.LoginWithInformationAsync(
                        f.Base.Subject,
                        proof.Token,
                        requestId,
                        client,
                        null
                    )
                );
            Assert.Equal("Authentication.InvalidSession", error.Code);
        }

        Assert.Equal(2, store.Starts);
        Assert.True(store.Replayed);
        Assert.Empty(hook.Calls);
        Assert.Equal(2, observer.Attempts.Count);
        Assert.All(observer.Attempts, attempt =>
        {
            Assert.Equal(
                AuthenticationAttemptOutcome.ProofVerified,
                attempt.Outcome
            );
            Assert.Equal(entry.Id, attempt.DecoyEntryId);
        });
        InteractiveSessionRecord session = Assert.Single(
            await SessionRowsAsync(f)
        );
        Assert.NotNull(session.RevokedUtcTicks);
    }

    [Fact]
    public async Task ARealSubjectStillSignsInAndReportsNothing()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var catalog = new FakeDecoyCatalog();
        catalog.AddAccount(Decoy, "decoy@example.com");
        var observer = new RecordingAttemptObserver();
        var hook = new PostLoginHookTests.RecordingHook();
        InteractiveSessionService sessions = Service(
            f,
            f.Base.Store,
            catalog,
            observer,
            hook,
            new SecurityEventSink()
        );
        Assert.True(sessions.Decoys.Enabled);
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);

        SessionGrant grant = await sessions.LoginWithInformationAsync(
            f.Base.Subject,
            proof.Token,
            InteractiveSessionService.NewRequestId(),
            client,
            null
        );

        Assert.False(grant.Replayed);
        Assert.Single(hook.Calls);
        Assert.Empty(observer.Attempts);
        Assert.Null(Assert.Single(await SessionRowsAsync(f)).RevokedUtcTicks);
    }

    [Fact]
    public async Task AFailedRevokeStillRefusesTheDecoyLogin()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var catalog = new FakeDecoyCatalog();
        catalog.AddAccount(f.Base.Subject, "decoy@example.com");
        var observer = new RecordingAttemptObserver();
        var hook = new PostLoginHookTests.RecordingHook();
        var store = new ReplayingStore(f.Base.Store) { FailRevoke = true };
        InteractiveSessionService sessions = Service(
            f,
            store,
            catalog,
            observer,
            hook,
            new SecurityEventSink()
        );
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);
        using var cancellation = new CancellationTokenSource();

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                sessions.LoginWithInformationAsync(
                    f.Base.Subject,
                    proof.Token,
                    InteractiveSessionService.NewRequestId(),
                    client,
                    null,
                    cancellation.Token
                )
            );

        Assert.Equal("Authentication.InvalidSession", error.Code);
        CancellationToken revoke = Assert.Single(store.RevokeTokens);
        Assert.False(revoke.CanBeCanceled);
        Assert.Empty(hook.Calls);
        Assert.Equal(
            AuthenticationAttemptOutcome.ProofVerified,
            Assert.Single(observer.Attempts).Outcome
        );
    }

    [Fact]
    public async Task AFailedRevokeOfARefusedAdmissionIsCountedAndStillRefuses()
    {
        long failures = 0;
        using System.Diagnostics.Metrics.MeterListener listener =
            PostLoginHookTests.Listen(
                "tasselli.authentication.admission_revoke_failures",
                value => Interlocked.Add(ref failures, value)
            );
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var hook = new PostLoginHookTests.RecordingHook();
        var store = new ReplayingStore(f.Base.Store) { FailRevoke = true };
        InteractiveSessionService sessions = Service(
            f,
            store,
            new FakeDecoyCatalog(),
            new RecordingAttemptObserver(),
            hook,
            new SecurityEventSink()
        );
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                sessions.LoginWithInformationAsync(
                    f.Base.Subject,
                    proof.Token,
                    InteractiveSessionService.NewRequestId(),
                    client,
                    null,
                    new SessionLoginOptions
                    {
                        Admission = (_, _) =>
                            throw AuthenticationPolicyEvaluator.Denied(),
                    }
                )
            );

        Assert.Equal(AuthenticationPolicyEvaluator.Denied().Code, error.Code);
        Assert.Single(store.RevokeTokens);
        Assert.Equal(1, Interlocked.Read(ref failures));
        Assert.Empty(hook.Calls);
    }

    // POST /login with a garbage proof: the decoy user id (whose principal
    // resolves with empty roles) takes the store path and gets the answer
    // and writes a real user id gets; only a probe attempt is reported.
    [Fact]
    public async Task AGarbageProofForADecoyIsAnsweredAsForARealUserId()
    {
        var catalog = new FakeDecoyCatalog();
        DecoyEntry entry = catalog.AddAccount(Decoy, "decoy@example.com");
        var observer = new RecordingAttemptObserver();
        await using LoginHost host = await LoginHost.StartAsync(
            services: services =>
            {
                services.AddSingleton<IDecoyCatalog>(catalog);
                services.AddSingleton<IAuthenticationAttemptObserver>(observer);
            }
        );
        Assert.Empty(host.Facts.Principals[Decoy]!.Roles);
        await host.SeedAsync(Decoy);
        await host.SeedAsync(Real);
        using (IServiceScope scope = host.App.Services.CreateScope())
        {
            Assert.True(
                scope
                    .ServiceProvider.GetRequiredService<InteractiveSessionService>()
                    .Decoys.Enabled
            );
        }

        (HttpStatusCode Status, string Body, Dictionary<string, int> Writes) =
            await GarbageLoginAsync(host, Real);
        Assert.Empty(observer.Attempts);
        (
            HttpStatusCode Status,
            string Body,
            Dictionary<string, int> Writes
        ) decoy = await GarbageLoginAsync(host, Decoy);

        Assert.Equal(HttpStatusCode.Unauthorized, Status);
        Assert.Equal(Status, decoy.Status);
        Assert.Equal(Body, decoy.Body);
        Assert.Equal(Writes, decoy.Writes);
        AuthenticationAttempt attempt = Assert.Single(observer.Attempts);
        Assert.Equal(AuthenticationAttemptMethod.SessionStart, attempt.Method);
        Assert.Equal(AuthenticationAttemptOutcome.Rejected, attempt.Outcome);
        Assert.Equal(Decoy, attempt.Subject);
        Assert.Equal(entry.Id, attempt.DecoyEntryId);
        await using PasswordContext context = host.F.Factory.CreateDbContext();
        Assert.False(await context.Set<InteractiveSessionRecord>().AnyAsync());
    }

    private static async Task<(
        HttpStatusCode Status,
        string Body,
        Dictionary<string, int> Writes
    )> GarbageLoginAsync(LoginHost host, AuthenticationSubject subject)
    {
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);
        Dictionary<string, int> before = await AuditAsync(host);
        using HttpResponseMessage response = await client.PostAsync(
            "/auth/session/browser/login",
            new
            {
                userId = subject.UserId,
                proof = AuthenticationRules.Token(),
                requestId = InteractiveSessionService.NewRequestId(),
            }
        );
        string body = WithoutTrace(await response.Content.ReadAsStringAsync());
        Dictionary<string, int> after = await AuditAsync(host);
        return (
            response.StatusCode,
            body,
            after
                .Select(row =>
                    (
                        row.Key,
                        Count: row.Value - before.GetValueOrDefault(row.Key)
                    )
                )
                .Where(row => row.Count != 0)
                .ToDictionary(row => row.Key, row => row.Count)
        );
    }

    // The body without its per-request traceId.
    private static string WithoutTrace(string body)
    {
        JsonObject json = JsonNode.Parse(body)!.AsObject();
        json.Remove("traceId");
        return json.ToJsonString();
    }

    private static async Task<Dictionary<string, int>> AuditAsync(
        LoginHost host
    )
    {
        await using PasswordContext context = host.F.Factory.CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .GroupBy(row => row.EventCode)
            .Select(group => new { group.Key, Count = group.Count() })
            .ToDictionaryAsync(row => row.Key, row => row.Count);
    }

    private static InteractiveSessionService Service(
        SessionFixture f,
        IInteractiveSessionStore store,
        IDecoyCatalog catalog,
        IAuthenticationAttemptObserver observer,
        IPostLoginHook hook,
        ISecurityEventObserver events
    ) =>
        new(
            store,
            f.Principals,
            Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            f.Base.Clock,
            [hook],
            new LoginFlowScope(),
            catalog,
            [observer],
            null,
            [events]
        );

    private static async Task<List<InteractiveSessionRecord>> SessionRowsAsync(
        SessionFixture f
    )
    {
        await using StrongAuthenticationTests.AuthenticationContext context =
            f.Base.Factory.CreateDbContext();
        return await context.Set<InteractiveSessionRecord>().ToListAsync();
    }

    private static async Task<int> AuditAsync(SessionFixture f, string code)
    {
        await using StrongAuthenticationTests.AuthenticationContext context =
            f.Base.Factory.CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .CountAsync(row => row.EventCode == code);
    }

    // A product store that answers every retry with the grant of the first
    // start, even after that session was revoked.
    private sealed class ReplayingStore(IInteractiveSessionStore inner)
        : IInteractiveSessionStore
    {
        private SessionGrant? _first;

        public int Starts { get; private set; }

        public bool Replayed { get; private set; }

        public bool FailRevoke { get; init; }

        public List<CancellationToken> RevokeTokens { get; } = [];

        public Task InvalidateSubjectAsync(
            AuthenticationSubject subject,
            Guid eventId,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) =>
            inner.InvalidateSubjectAsync(
                subject,
                eventId,
                now,
                cancellationToken
            );

        public async Task<SessionGrant> StartSessionAsync(
            SessionStart request,
            CancellationToken cancellationToken
        )
        {
            Starts++;
            if (_first is { } first)
            {
                Replayed = true;
                return first with { Replayed = true };
            }
            _first = await inner.StartSessionAsync(request, cancellationToken);
            return _first;
        }

        public Task<SessionGrant?> RefreshSessionAsync(
            SessionRefresh request,
            CancellationToken cancellationToken
        ) => inner.RefreshSessionAsync(request, cancellationToken);

        public Task<SessionState?> ReadSessionAsync(
            string tokenHash,
            bool refresh,
            string applicationId,
            SessionClient client,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) =>
            inner.ReadSessionAsync(
                tokenHash,
                refresh,
                applicationId,
                client,
                now,
                cancellationToken
            );

        public Task RevokeSessionAsync(
            SessionState initiator,
            Guid targetSessionId,
            DateTimeOffset now,
            bool all,
            CancellationToken cancellationToken
        )
        {
            RevokeTokens.Add(cancellationToken);
            return FailRevoke
                ? throw new InvalidOperationException("Revoke failure.")
                : inner.RevokeSessionAsync(
                    initiator,
                    targetSessionId,
                    now,
                    all,
                    cancellationToken
                );
        }

        public Task<int> PruneSessionsAsync(
            DateTimeOffset now,
            int batchSize,
            CancellationToken cancellationToken
        ) => inner.PruneSessionsAsync(now, batchSize, cancellationToken);
    }
}
