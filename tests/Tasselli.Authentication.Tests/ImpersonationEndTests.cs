using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// Impersonation ends a store cascade reports, and the events that follow.
public sealed partial class ImpersonationTests
{
    [Fact]
    public async Task SessionCascadesReportEachEndOnceAfterTheCommit()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        EfStrongAuthenticationStore<StrongAuthenticationTests.AuthenticationContext> store =
            f.Base.Store;
        var sink = new SecurityEventSink();
        int auditAtEvent = -1;
        sink.Probe = async securityEvent =>
        {
            if (securityEvent.Kind == SecurityEventKind.ImpersonationEnded)
            {
                auditAtEvent = await EndedAsync(f);
            }
        };
        // A failing observer neither undoes the revoke nor hides the event.
        InteractiveSessionService sessions = Service(
            f,
            store,
            new SecurityEventSink
            {
                Failure = new InvalidOperationException("observer"),
            },
            sink
        );
        SessionClient client = f.NewClient();

        // Staff revoke-others from another device.
        SessionGrant staff = await LoginAsync(f, Staff, 10);
        SessionGrant other = await LoginAsync(f, Staff, 10);
        SessionGrant started = await store.StartImpersonationAsync(
            Start(f, staff.Session, client, NewRequest()),
            CancellationToken.None
        );
        await sessions.RevokeOtherSessionsAsync(
            other.AccessToken,
            f.Client(other)
        );
        Assert.Single(sink.Of(SecurityEventKind.ImpersonationEnded));
        Assert.Equal(2, auditAtEvent);
        Assert.Null(await ReadAsync(f, started));
        // Repeated, nothing ends and nothing is reported.
        await sessions.RevokeOtherSessionsAsync(
            other.AccessToken,
            f.Client(other)
        );
        Assert.Single(sink.Of(SecurityEventKind.ImpersonationEnded));

        // Staff revoke-all.
        staff = await LoginAsync(f, Staff, 10);
        started = await store.StartImpersonationAsync(
            Start(f, staff.Session, client, NewRequest()),
            CancellationToken.None
        );
        await sessions.RevokeAsync(
            other.AccessToken,
            f.Client(other),
            all: true
        );
        Assert.Equal(2, sink.Of(SecurityEventKind.ImpersonationEnded).Count);
        Assert.Equal(4, auditAtEvent);
        Assert.Null(await ReadAsync(f, started));

        // The target revokes it from one of its own sessions.
        SessionGrant own = await LoginAsync(f, f.Base.Subject, 10);
        staff = await LoginAsync(f, Staff, 10);
        started = await store.StartImpersonationAsync(
            Start(f, staff.Session, client, NewRequest()),
            CancellationToken.None
        );
        await sessions.RevokeAsync(
            own.AccessToken,
            f.Client(own),
            started.Session.Id
        );
        Assert.Equal(3, sink.Of(SecurityEventKind.ImpersonationEnded).Count);
        Assert.Equal(6, auditAtEvent);
        Assert.NotNull(await ReadAsync(f, own));

        // A subject invalidation through the service, then its replay.
        staff = await LoginAsync(f, Staff, 10);
        started = await store.StartImpersonationAsync(
            Start(f, staff.Session, client, NewRequest()),
            CancellationToken.None
        );
        var eventId = Guid.NewGuid();
        await sessions.InvalidateSubjectAsync(
            f.Base.Subject,
            eventId,
            "staff:42"
        );
        Assert.Equal(4, sink.Of(SecurityEventKind.ImpersonationEnded).Count);
        Assert.Equal(8, auditAtEvent);
        Assert.Null(await ReadAsync(f, started));
        await sessions.InvalidateSubjectAsync(
            f.Base.Subject,
            eventId,
            "staff:42"
        );
        Assert.Equal(4, sink.Of(SecurityEventKind.ImpersonationEnded).Count);

        Assert.All(sink.Of(SecurityEventKind.ImpersonationEnded), ended =>
        {
            Assert.Equal(f.Base.Subject, ended.Subject);
            Assert.Equal(Staff, ended.Actor);
            Assert.Equal(AuthenticationRules.SubjectKey(Staff), ended.ActorKey);
        });
    }

    [Fact]
    public async Task AStoreWithoutTheReportingMembersEndsImpersonationsWithoutEvents()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        EfStrongAuthenticationStore<StrongAuthenticationTests.AuthenticationContext> store =
            f.Base.Store;
        var sink = new SecurityEventSink();
        InteractiveSessionService sessions = Service(
            f,
            new LegacyStore(store),
            sink
        );
        SessionClient client = f.NewClient();

        SessionGrant staff = await LoginAsync(f, Staff, 10);
        SessionGrant other = await LoginAsync(f, Staff, 10);
        SessionGrant started = await store.StartImpersonationAsync(
            Start(f, staff.Session, client, NewRequest()),
            CancellationToken.None
        );
        await sessions.RevokeOtherSessionsAsync(
            other.AccessToken,
            f.Client(other)
        );
        Assert.Null(await ReadAsync(f, started));
        Assert.Equal(2, await EndedAsync(f));

        staff = await LoginAsync(f, Staff, 10);
        started = await store.StartImpersonationAsync(
            Start(f, staff.Session, client, NewRequest()),
            CancellationToken.None
        );
        await sessions.InvalidateSubjectAsync(Staff, Guid.NewGuid());
        Assert.Null(await ReadAsync(f, started));
        Assert.Equal(4, await EndedAsync(f));

        // The 0.26 behaviour: audit rows, no event.
        Assert.Empty(sink.Of(SecurityEventKind.ImpersonationEnded));
    }

    [Fact]
    public async Task StaffCredentialChangesReportTheImpersonationsTheyEnd()
    {
        var sink = new SecurityEventSink();
        await using var r = new ResetFixture(more: services =>
            services.AddSingleton<ISecurityEventObserver>(sink)
        );
        await r.InitializeAsync();
        PasswordFixture f = r.F;
        AuthenticationSubject staff = f.Subject;
        AuthenticationSubject target = new("cloud", TestUserIds.Of("user-2"));
        await f.SeedAsync();
        await f.SeedAsync(target);
        sink.Events.Clear();
        int auditAtEvent = -1;
        sink.Probe = async securityEvent =>
        {
            if (securityEvent.Kind == SecurityEventKind.ImpersonationEnded)
            {
                auditAtEvent = await f.AuditCountAsync(
                    "Authentication.ImpersonationEnded"
                );
            }
        };

        // A staff set with sessions preserved, after its own event.
        (SessionGrant started, SessionClient client) =
            await PasswordImpersonationAsync(f, staff, target);
        await f.Passwords.SetPasswordAsync(
            staff,
            "another long staff passphrase",
            "operator-1",
            FactorChangeSessionEffect.Preserve
        );
        Assert.Equal(
            [
                SecurityEventKind.PasswordSet,
                SecurityEventKind.ImpersonationEnded,
            ],
            sink.Events.Select(value => value.Kind)
        );
        Assert.Equal(2, auditAtEvent);
        Assert.Null(await ReadAsync(f, started, client));

        // A staff reset issued with session revocation.
        (started, client) = await PasswordImpersonationAsync(f, staff, target);
        await r.Reset.IssueForSubjectAsync(staff, "staff:42");
        Assert.Equal(2, sink.Of(SecurityEventKind.ImpersonationEnded).Count);
        Assert.Equal(4, auditAtEvent);
        Assert.Null(await ReadAsync(f, started, client));

        // Its completion, which changes the staff credential.
        (started, client) = await PasswordImpersonationAsync(f, staff, target);
        Assert.Equal(
            PasswordResetStatus.Completed,
            await r.Reset.CompleteAsync(
                Assert.Single(r.Mailer.Links).Token,
                "a brand new passphrase"
            )
        );
        Assert.Equal(3, sink.Of(SecurityEventKind.ImpersonationEnded).Count);
        Assert.Equal(6, auditAtEvent);
        Assert.Null(await ReadAsync(f, started, client));

        Assert.All(sink.Of(SecurityEventKind.ImpersonationEnded), ended =>
        {
            Assert.Equal(target, ended.Subject);
            Assert.Equal(staff, ended.Actor);
        });
    }

    [Fact]
    public Task AnExpiredImpersonationEndsWithoutAReportOnSqlite() =>
        ExpiredImpersonationAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task AnExpiredImpersonationEndsWithoutAReportOnPostgres() =>
        ExpiredImpersonationAsync(true);

    [Fact]
    public Task AnUndecryptableImpersonationDoesNotRollBackTheCascadeOnSqlite() =>
        UndecryptableImpersonationAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task AnUndecryptableImpersonationDoesNotRollBackTheCascadeOnPostgres() =>
        UndecryptableImpersonationAsync(true);

    private static async Task PasswordChangeAsync(bool postgres)
    {
        await using var f = new PasswordFixture(postgres);
        await f.InitializeAsync();
        await f.SeedAsync();
        AuthenticationSubject staff = new("cloud", TestUserIds.Of("staff-1"));
        string staffKey = AuthenticationRules.SubjectKey(staff);
        DateTimeOffset now = f.Clock.GetUtcNow();
        PasswordWriteReport report = await f.PasswordStore.WriteReportingAsync(
            new(staff, PasswordWriteKind.Set, "plain$first", now),
            CancellationToken.None
        );
        Assert.Equal(PasswordWriteStatus.Written, report.Status);
        Assert.Empty(report.EndedImpersonations);
        (SessionGrant started, SessionClient client) =
            await PasswordImpersonationAsync(f, staff, f.Subject);

        // A new staff password with sessions preserved still ends it.
        report = await f.PasswordStore.WriteReportingAsync(
            new(staff, PasswordWriteKind.Set, "plain$second", now),
            CancellationToken.None
        );
        Assert.Equal(PasswordWriteStatus.Written, report.Status);
        AssertEnded(staff, f.Subject, started, report);
        Assert.Null(await ReadAsync(f, started, client));
        Assert.Equal(2, await EndedAsync(f, staffKey));
        // Another write ends nothing more.
        Assert.Empty(
            (
                await f.PasswordStore.WriteReportingAsync(
                    new(staff, PasswordWriteKind.Set, "plain$third", now),
                    CancellationToken.None
                )
            ).EndedImpersonations
        );

        // The target's own revoke-others ends an impersonation of it.
        (started, client) = await PasswordImpersonationAsync(
            f,
            staff,
            f.Subject
        );
        report = await f.PasswordStore.WriteReportingAsync(
            new(f.Subject, PasswordWriteKind.Set, "plain$fourth", now)
            {
                SessionEffect = FactorChangeSessionEffect.RevokeOthers,
                KeepSessionId = Guid.NewGuid(),
                SelfService = true,
            },
            CancellationToken.None
        );
        AssertEnded(staff, f.Subject, started, report);
        Assert.Null(await ReadAsync(f, started, client));
        Assert.Equal(4, await EndedAsync(f, staffKey));
    }

    private static async Task ExpiredImpersonationAsync(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        EfStrongAuthenticationStore<StrongAuthenticationTests.AuthenticationContext> store =
            f.Base.Store;
        SessionClient client = f.NewClient();

        // Staff revoke-all past the one-hour impersonation lifetime revokes
        // and audits it but reports nothing.
        SessionGrant staff = await LoginAsync(f, Staff, 10);
        SessionGrant started = await store.StartImpersonationAsync(
            Start(f, staff.Session, client, NewRequest()),
            CancellationToken.None
        );
        SessionGrant other = await LoginAsync(f, Staff, 10);
        DateTimeOffset later = f.Base.Clock.GetUtcNow().AddHours(2);
        Assert.Empty(
            await store.RevokeSessionReportingAsync(
                other.Session,
                other.Session.Id,
                later,
                true,
                CancellationToken.None
            )
        );
        Assert.Equal(
            later.UtcTicks,
            (await SessionRowAsync(f, started.Session.Id)).RevokedUtcTicks
        );
        Assert.Equal(2, await EndedAsync(f));

        // A subject invalidation through the service raises no event.
        var sink = new SecurityEventSink();
        InteractiveSessionService sessions = Service(f, store, sink);
        staff = await LoginAsync(f, Staff, 10);
        started = await store.StartImpersonationAsync(
            Start(f, staff.Session, client, NewRequest()),
            CancellationToken.None
        );
        f.Base.Clock.Advance(TimeSpan.FromHours(2));
        await sessions.InvalidateSubjectAsync(Staff, Guid.NewGuid());
        Assert.NotNull(
            (await SessionRowAsync(f, started.Session.Id)).RevokedUtcTicks
        );
        Assert.Equal(4, await EndedAsync(f));
        Assert.Empty(sink.Of(SecurityEventKind.ImpersonationEnded));
    }

    private static async Task UndecryptableImpersonationAsync(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        EfStrongAuthenticationStore<StrongAuthenticationTests.AuthenticationContext> store =
            f.Base.Store;
        SessionClient client = f.NewClient();
        SessionGrant staff = await LoginAsync(f, Staff, 10);
        SessionGrant sealedAway = await store.StartImpersonationAsync(
            Start(f, staff.Session, client, NewRequest()),
            CancellationToken.None
        );
        staff = await LoginAsync(f, Staff, 10);
        SessionGrant started = await store.StartImpersonationAsync(
            Start(f, staff.Session, client, NewRequest()),
            CancellationToken.None
        );
        SessionGrant other = await LoginAsync(f, Staff, 10);

        // A tampered payload, as a row sealed with a lost key reads.
        InteractiveSessionRecord row = await SessionRowAsync(
            f,
            sealedAway.Session.Id
        );
        string payload = row.ProtectedAuthentication;
        int middle = payload.Length / 2;
        string tampered =
            payload[..middle]
            + (payload[middle] == 'A' ? 'B' : 'A')
            + payload[(middle + 1)..];
        await using (
            StrongAuthenticationTests.AuthenticationContext context =
                f.Base.Factory.CreateDbContext()
        )
        {
            await context
                .Set<InteractiveSessionRecord>()
                .Where(value => value.Id == row.Id)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        value => value.ProtectedAuthentication,
                        tampered
                    )
                );
        }
        await Assert.ThrowsAsync<CryptographicException>(() =>
            ReadAsync(f, sealedAway)
        );

        // The staff invalidation still commits: only the readable
        // impersonation is reported, every row is revoked and audited.
        DateTimeOffset now = f.Base.Clock.GetUtcNow();
        AssertEnded(
            f,
            started,
            await store.InvalidateSubjectReportingAsync(
                Staff,
                Guid.NewGuid(),
                now,
                null,
                CancellationToken.None
            )
        );
        Assert.Equal(
            now.UtcTicks,
            (await SessionRowAsync(f, sealedAway.Session.Id)).RevokedUtcTicks
        );
        Assert.Equal(
            now.UtcTicks,
            (await SessionRowAsync(f, other.Session.Id)).RevokedUtcTicks
        );
        Assert.Null(await ReadAsync(f, other));
        Assert.Equal(4, await EndedAsync(f));
    }

    private static async Task<InteractiveSessionRecord> SessionRowAsync(
        SessionFixture f,
        Guid id
    )
    {
        await using StrongAuthenticationTests.AuthenticationContext context =
            f.Base.Factory.CreateDbContext();
        return await context
            .Set<InteractiveSessionRecord>()
            .AsNoTracking()
            .SingleAsync(value => value.Id == id);
    }

    private static void AssertEnded(
        AuthenticationSubject staff,
        AuthenticationSubject target,
        SessionGrant started,
        PasswordWriteReport report
    )
    {
        EndedImpersonation single = Assert.Single(report.EndedImpersonations);
        Assert.Equal(staff, single.Staff);
        Assert.Equal(target, single.Target);
        Assert.Equal(started.Session.Id, single.SessionId);
        Assert.Equal("support", single.ReasonCode);
    }

    private static async Task<int> EndedAsync(
        PasswordFixture f,
        string staffKey
    )
    {
        await using PasswordContext read = f.Factory.CreateDbContext();
        return await read.Set<AuthenticationAuditRecord>()
            .CountAsync(value =>
                value.EventCode == "Authentication.ImpersonationEnded"
                && value.ActorKey == staffKey
            );
    }

    // A staff session row written directly (the password fixture has no
    // staff login), replaced by an impersonation of target.
    private static async Task<(
        SessionGrant,
        SessionClient
    )> PasswordImpersonationAsync(
        PasswordFixture f,
        AuthenticationSubject staff,
        AuthenticationSubject target
    )
    {
        string staffKey = AuthenticationRules.SubjectKey(staff);
        DateTimeOffset now = f.Clock.GetUtcNow();
        string binding = AuthenticationRules.Token();
        var staffSession = new SessionState(
            Guid.NewGuid(),
            "test-product",
            SessionProfile.Browser,
            "browser",
            AuthenticationRules.Hash(binding),
            new(
                staff,
                StrongAuthenticationMethods.Passkey,
                AuthenticationAssurance.PhishingResistant,
                now,
                0,
                0
            ),
            now,
            now.AddDays(1),
            now.AddDays(1),
            null
        );
        await using (PasswordContext context = f.Factory.CreateDbContext())
        {
            AuthenticationAccountRecord account = await context
                .Set<AuthenticationAccountRecord>()
                .SingleAsync(value => value.Key == staffKey);
            staffSession = staffSession with
            {
                Authentication = staffSession.Authentication with
                {
                    SecurityVersion = account.SecurityVersion,
                    SessionVersion = account.SessionVersion,
                },
            };
            context.Add(
                new InteractiveSessionRecord
                {
                    Id = staffSession.Id,
                    AccountKey = staffKey,
                    ApplicationId = "test-product",
                    ClientId = "browser",
                    BindingHash = staffSession.BindingHash,
                    SecurityVersion = account.SecurityVersion,
                    SessionVersion = account.SessionVersion,
                    CreatedUtcTicks = now.UtcTicks,
                    AbsoluteExpiresUtcTicks = now.AddDays(1).UtcTicks,
                    RefreshExpiresUtcTicks = now.AddDays(1).UtcTicks,
                }
            );
            await context.SaveChangesAsync();
        }
        var client = new SessionClient(
            SessionProfile.Browser,
            "browser",
            binding
        );
        SessionGrant started = await f.Store.StartImpersonationAsync(
            new(
                staffSession,
                target,
                "test-product",
                client,
                NewRequest(),
                new(
                    AuthenticationRules.Token(),
                    AuthenticationRules.Token(),
                    binding
                ),
                new(
                    AuthenticationAssurance.Primary,
                    StrongAuthenticationMethods.Passkey
                        | StrongAuthenticationMethods.Primary,
                    TimeSpan.FromDays(1)
                ),
                now,
                TimeSpan.FromMinutes(5),
                TimeSpan.FromHours(1),
                TimeSpan.FromSeconds(30)
            )
            {
                ReasonCode = "support",
            },
            CancellationToken.None
        );
        return (started, client);
    }

    private static Task<SessionState?> ReadAsync(
        PasswordFixture f,
        SessionGrant started,
        SessionClient client
    ) =>
        f.Store.ReadSessionAsync(
            AuthenticationRules.Hash(started.AccessToken),
            false,
            "test-product",
            client with
            {
                Binding = started.Binding,
            },
            f.Clock.GetUtcNow(),
            CancellationToken.None
        );

    private static InteractiveSessionService Service(
        SessionFixture f,
        IInteractiveSessionStore store,
        params ISecurityEventObserver[] observers
    ) =>
        new(
            store,
            new AnyPrincipals(f.Principals.Policy),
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
            null,
            observers
        );

    // Staff and targets alike resolve.
    private sealed class AnyPrincipals(SessionPolicy policy)
        : ISessionPrincipalSource
    {
        public Task<SessionPrincipal?> ResolveAsync(
            AuthenticationSubject requested,
            string applicationId,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult<SessionPrincipal?>(
                new(requested, ["member"], policy)
            );
    }

    // A third-party store written against 0.26: no reporting members.
    private sealed class LegacyStore(IInteractiveSessionStore inner)
        : IInteractiveSessionStore
    {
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

        public Task InvalidateSubjectAsync(
            AuthenticationSubject subject,
            Guid eventId,
            DateTimeOffset now,
            string actorKey,
            CancellationToken cancellationToken
        ) =>
            inner.InvalidateSubjectAsync(
                subject,
                eventId,
                now,
                actorKey,
                cancellationToken
            );

        public Task<SessionGrant> StartSessionAsync(
            SessionStart request,
            CancellationToken cancellationToken
        ) => inner.StartSessionAsync(request, cancellationToken);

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
        ) =>
            inner.RevokeSessionAsync(
                initiator,
                targetSessionId,
                now,
                all,
                cancellationToken
            );

        public Task RevokeOtherSessionsAsync(
            SessionState initiator,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => inner.RevokeOtherSessionsAsync(initiator, now, cancellationToken);

        public Task<int> PruneSessionsAsync(
            DateTimeOffset now,
            int batchSize,
            CancellationToken cancellationToken
        ) => inner.PruneSessionsAsync(now, batchSize, cancellationToken);
    }
}
