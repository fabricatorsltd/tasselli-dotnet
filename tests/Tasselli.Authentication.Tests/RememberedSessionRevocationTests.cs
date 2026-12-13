using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// What ending sessions does to the remembered factors of the subject, at the
// session store: the grants it takes, the ones it leaves, and the audit row
// it writes for them.
public sealed class RememberedSessionRevocationTests
{
    private const string Revoked = "Authentication.RememberedFactorRevoked";

    [Fact]
    public async Task InvalidatingASubjectRevokesOnlyItsLiveGrantsAndAuditsTheCount()
    {
        await using Setup s = await Setup.CreateAsync();
        DateTimeOffset now = s.Now;

        await s.Store.InvalidateSubjectAsync(
            s.F.Subject,
            Guid.NewGuid(),
            now,
            default
        );

        Assert.Equal(now, await s.RevokedAsync(s.Live));
        // Revoked earlier: its own instant stays and it is not counted.
        Assert.Equal(s.EarlierRevocation, await s.RevokedAsync(s.Earlier));
        // Expiring at this very instant, or long before it: not live.
        Assert.Null(await s.RevokedAsync(s.Boundary));
        Assert.Null(await s.RevokedAsync(s.Expired));
        // Another account's grant is none of its business.
        Assert.Null(await s.RevokedAsync(s.Other));
        Assert.Equal(["""{"count":"1"}"""], await s.ChangesAsync());
        // The audit row carries the client of the request.
        AccessContextEvent audit = Assert.Single(s.Observer.Events, item =>
            item.EventCode == Revoked
        );
        Assert.Same(s.Client, audit.Client);
    }

    [Fact]
    public async Task RevokingEverySessionRevokesTheGrantsAndMovesTheSessionVersion()
    {
        await using Setup s = await Setup.CreateAsync();
        AuthenticationAccount before = (
            await s.F.Store.ReadAsync(s.F.Subject, default)
        )!;

        await s.Store.RevokeSessionAsync(
            s.Grant.Session,
            s.Grant.Session.Id,
            s.Now,
            true,
            default
        );

        Assert.Equal(s.Now, await s.RevokedAsync(s.Live));
        Assert.Null(await s.RevokedAsync(s.Other));
        Assert.Equal(["""{"count":"1"}"""], await s.ChangesAsync());
        AuthenticationAccount after = (
            await s.F.Store.ReadAsync(s.F.Subject, default)
        )!;
        Assert.Equal(before.SessionVersion + 1, after.SessionVersion);
    }

    [Fact]
    public async Task RevokingOneSessionLeavesTheGrantsAlone()
    {
        await using Setup s = await Setup.CreateAsync();
        AuthenticationAccount before = (
            await s.F.Store.ReadAsync(s.F.Subject, default)
        )!;

        await s.Store.RevokeSessionAsync(
            s.Grant.Session,
            s.Grant.Session.Id,
            s.Now,
            false,
            default
        );

        Assert.Null(await s.RevokedAsync(s.Live));
        Assert.Empty(await s.ChangesAsync());
        AuthenticationAccount after = (
            await s.F.Store.ReadAsync(s.F.Subject, default)
        )!;
        Assert.Equal(before.SessionVersion, after.SessionVersion);
    }

    [Fact]
    public async Task RevokingTheOtherSessionsKeepsTheGrantsUnlessTheCallerAsksForThem()
    {
        await using Setup s = await Setup.CreateAsync();

        // The plain call, as a host that does not use the grants makes it.
        await s.Store.RevokeOtherSessionsAsync(s.Grant.Session, s.Now, default);

        Assert.Null(await s.RevokedAsync(s.Live));
        Assert.Empty(await s.ChangesAsync());

        // The call that names the device to keep: every other grant goes.
        string kept = AuthenticationRules.Hash("remembered-factor:kept");
        await s.AddAsync(s.F.Subject, "kept", s.Now.AddDays(1));
        await (
            (IRememberedFactorSessionStore)s.Store
        ).RevokeOtherSessionsKeepingAsync(
            s.Grant.Session,
            kept,
            s.Now,
            default
        );

        Assert.Equal(s.Now, await s.RevokedAsync(s.Live));
        Assert.Null(await s.RevokedByHashAsync(kept));
        Assert.Null(await s.RevokedAsync(s.Other));
        Assert.Equal(["""{"count":"1"}"""], await s.ChangesAsync());
    }

    private sealed class Setup : IAsyncDisposable
    {
        public AccessChainFixture<RememberedContext> F { get; } =
            new(options => new(options), false, false, null, null);

        public SessionLoginInformation Client { get; } =
            new("agent", "203.0.113.5");

        public ObservedEvents Observer { get; } = new();

        public EfStrongAuthenticationStore<RememberedContext> Store
        {
            get;
            private set;
        } = null!;

        public SessionGrant Grant { get; private set; } = null!;

        public DateTimeOffset Now { get; private set; }

        public DateTimeOffset EarlierRevocation => Now.AddHours(-1);

        public AuthenticationSubject OtherSubject { get; } =
            new("cloud", TestUserIds.Of("user-2"));

        public Guid Live { get; private set; }
        public Guid Earlier { get; private set; }
        public Guid Boundary { get; private set; }
        public Guid Expired { get; private set; }
        public Guid Other { get; private set; }

        public static async Task<Setup> CreateAsync()
        {
            var setup = new Setup();
            await setup.F.InitializeAsync();
            // The login creates the account the session store decodes.
            setup.Grant = await setup.F.LoginAsync();
            setup.Now = setup.F.Clock.GetUtcNow();
            setup.Store = new EfStrongAuthenticationStore<RememberedContext>(
                setup.F,
                setup.F.StateProtector,
                new FixedClient(setup.Client),
                Options.Create(setup.F.AccessOptions),
                [setup.Observer],
                setup.F.Clock,
                null,
                Options.Create(setup.F.ChainOptions)
            );
            DateTimeOffset now = setup.Now;
            setup.Live = await setup.AddAsync(
                setup.F.Subject,
                "live",
                now.AddDays(1)
            );
            setup.Earlier = await setup.AddAsync(
                setup.F.Subject,
                "earlier",
                now.AddDays(1),
                setup.EarlierRevocation
            );
            setup.Boundary = await setup.AddAsync(
                setup.F.Subject,
                "boundary",
                now
            );
            setup.Expired = await setup.AddAsync(
                setup.F.Subject,
                "expired",
                now.AddHours(-2)
            );
            setup.Other = await setup.AddAsync(
                setup.OtherSubject,
                "other",
                now.AddDays(1)
            );
            return setup;
        }

        public async Task<Guid> AddAsync(
            AuthenticationSubject subject,
            string name,
            DateTimeOffset expires,
            DateTimeOffset? revoked = null
        )
        {
            var row = new RememberedFactorRecord
            {
                Id = Guid.NewGuid(),
                Authority = subject.Authority,
                UserId = subject.UserId,
                AccountKey = AuthenticationRules.SubjectKey(subject),
                SecretHash = AuthenticationRules.Hash(
                    "remembered-factor:" + name
                ),
                ZoneId = "office",
                ZoneFingerprint = new string('f', 64),
                Method = (int)StrongAuthenticationMethods.Totp,
                FactorVerifiedUtcTicks = Now.AddDays(-1).UtcTicks,
                ExpiresUtcTicks = expires.UtcTicks,
                SecurityVersion = 1,
                CredentialVersion = 1,
                RevokedUtcTicks = revoked?.UtcTicks,
                CreatedUtcTicks = Now.AddDays(-1).UtcTicks,
            };
            await using RememberedContext context = F.CreateDbContext();
            context.Add(row);
            await context.SaveChangesAsync();
            return row.Id;
        }

        public async Task<DateTimeOffset?> RevokedAsync(Guid id)
        {
            await using RememberedContext context = F.CreateDbContext();
            long? ticks = await context
                .Set<RememberedFactorRecord>()
                .AsNoTracking()
                .Where(row => row.Id == id)
                .Select(row => row.RevokedUtcTicks)
                .SingleAsync();
            return ticks is { } value
                ? new DateTimeOffset(value, TimeSpan.Zero)
                : null;
        }

        public async Task<DateTimeOffset?> RevokedByHashAsync(string hash)
        {
            await using RememberedContext context = F.CreateDbContext();
            long? ticks = await context
                .Set<RememberedFactorRecord>()
                .AsNoTracking()
                .Where(row => row.SecretHash == hash)
                .Select(row => row.RevokedUtcTicks)
                .SingleAsync();
            return ticks is { } value
                ? new DateTimeOffset(value, TimeSpan.Zero)
                : null;
        }

        public async Task<List<string?>> ChangesAsync()
        {
            await using RememberedContext context = F.CreateDbContext();
            return await (
                from audit in context.Set<AuthenticationAuditRecord>()
                join detail in context.Set<AuthenticationAuditAccessRecord>()
                    on audit.Id equals detail.AuditId
                where audit.EventCode == Revoked
                select detail.Change
            ).ToListAsync();
        }

        public ValueTask DisposeAsync() => F.DisposeAsync();
    }

    private sealed class FixedClient(SessionLoginInformation client)
        : IAccessContextAccessor
    {
        public SessionLoginInformation? Current => client;

        public void AddClientReported(SessionLoginInformation information) { }
    }

    private sealed class ObservedEvents : IAccessContextObserver
    {
        public List<AccessContextEvent> Events { get; } = [];

        public Task OnAccessAsync(
            AccessContextEvent accessEvent,
            CancellationToken cancellationToken
        )
        {
            lock (Events)
            {
                Events.Add(accessEvent);
            }
            return Task.CompletedTask;
        }
    }
}
