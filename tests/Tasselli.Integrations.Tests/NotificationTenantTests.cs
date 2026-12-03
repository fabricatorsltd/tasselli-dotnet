using System.Collections.Concurrent;
using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Notifications;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Tenancy;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

// The notification store on two tenant databases (1 and 2) and an account
// database (0) of another context type (NT 5.2): the store guard for a
// context the router cannot place and for the account scope, the merged
// cursor across a tie and an exhausted store, and TenantDatabasePasses with
// the delivery row work hint over the notification databases: the hint
// passes only the publishing database, a failing database is skipped for
// FailureDelay, an idle one doubles its interval up to IdleInterval.
public sealed class NotificationTenantTests
{
    private static readonly TimeSpan Minute = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan Second = TimeSpan.FromSeconds(1);

    [Fact]
    public async Task TheStoreGuardRefusesAnUnplacedContextAndTheAccountScopeOnATenantDatabase()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            tenants: true
        );
        string path = Path.Combine(
            Path.GetTempPath(),
            "tasselli-notify-" + Guid.NewGuid().ToString("N") + ".db"
        );
        try
        {
            await using (
                var unplaced = new TenantStoreContext(
                    new DbContextOptionsBuilder<TenantStoreContext>()
                        .UseSqlite("Data Source=" + path + ";Pooling=False")
                        .Options
                )
            )
            {
                await unplaced.Database.EnsureCreatedAsync();
                Assert.Null(
                    await fixture.Router.IndexOfAsync(unplaced, default)
                );
                NotificationException error =
                    await Assert.ThrowsAsync<NotificationException>(() =>
                        fixture.Writer.PublishAsync(
                            Publication("a/1", "s-1"),
                            unplaced
                        )
                    );
                Assert.Equal(NotificationErrors.WrongStore, error.Code);
                Assert.Empty(unplaced.ChangeTracker.Entries());
            }

            EfNotificationWriter writer =
                fixture.Services.GetRequiredService<EfNotificationWriter>();
            await using (DbContext tenant = fixture.Open(1))
            {
                NotificationException error =
                    await Assert.ThrowsAsync<NotificationException>(() =>
                        writer.PublishCoreAsync(
                            Account("t-1"),
                            null,
                            tenant,
                            true,
                            default
                        )
                    );
                Assert.Equal(NotificationErrors.WrongStore, error.Code);
                Assert.Empty(tenant.ChangeTracker.Entries());
            }
            await using (DbContext account = fixture.Open(0))
            {
                Assert.IsType<AccountStoreContext>(account);
                await writer.PublishCoreAsync(
                    Account("t-1"),
                    null,
                    account,
                    true,
                    default
                );
                await account.SaveChangesAsync();
            }
            Assert.Equal(1, await fixture.CountAsync<NotificationRecord>(0));
            Assert.Equal(0, await fixture.CountAsync<NotificationRecord>(1));
            Assert.Equal(0, await fixture.CountAsync<NotificationRecord>(2));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public Task TheMergedCursorKeepsTiesAndOutlivesAnExhaustedStoreOnSqlite() =>
        TiesAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task TheMergedCursorKeepsTiesAndOutlivesAnExhaustedStoreOnTheTestServer() =>
        TiesAsync(server: true);

    [Fact]
    public Task TheWorkHintPassesOnlyThePublishingDatabaseOnSqlite() =>
        HintAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task TheWorkHintPassesOnlyThePublishingDatabaseOnTheTestServer() =>
        HintAsync(server: true);

    [Fact]
    public Task AFailingDatabaseIsSkippedForThirtySecondsOnSqlite() =>
        FailingAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task AFailingDatabaseIsSkippedForThirtySecondsOnTheTestServer() =>
        FailingAsync(server: true);

    [Fact]
    public async Task AnIdleDatabaseBacksOffToTheIdleIntervalAndAHintResetsIt()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            tenants: true
        );
        Harness harness = new(fixture, server: false);
        await harness.RunDueAsync();
        harness.Runs.Clear();

        // Default options: the first idle wait is twice the 1 second minimum,
        // then 4, 8, 16 and the 30 second ceiling.
        foreach (int seconds in new[] { 2, 4, 8, 16, 30, 30 })
        {
            harness.Clock.Advance(
                TimeSpan.FromSeconds(seconds) - Second / 1000
            );
            Assert.Empty(await harness.RunDueAsync());
            harness.Clock.Advance(Second / 1000);
            Assert.Equal([0, 1, 2], await harness.RunDueAsync());
        }

        await harness.PublishAsync(1, Publication("a/1", "p-1"));
        Assert.Equal([1], await harness.RunDueAsync());
        // The hinted pass found nothing to claim, so it doubles from the
        // minimum again while the others stay at the ceiling.
        harness.Clock.Advance(2 * Second);
        Assert.Equal([1], await harness.RunDueAsync());
        harness.Clock.Advance(30 * Second);
        Assert.Equal([0, 1, 2], await harness.RunDueAsync());
    }

    private static InboxPublication Account(string source) =>
        Publication(
            NotificationKeys.AccountScope,
            source,
            type: SecurityType
        ) with
        {
            PublisherApp = "tasselli",
            Params = default,
        };

    private static async Task TiesAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server,
            tenants: true
        );
        ITasselliInboxPublisher tasselli =
            fixture.Services.GetRequiredService<ITasselliInboxPublisher>();
        // Product rows at t1 to t4, account rows at t3 and t4: two ties
        // across the databases, and the account store runs out first.
        for (int index = 1; index <= 4; index++)
        {
            fixture.Clock.Advance(Minute);
            await fixture.PublishAsync(Publication("a/1", "p-" + index));
            if (index >= 3)
            {
                await tasselli.PublishTasselliAndSaveAsync(
                    Account("t-" + index),
                    default
                );
            }
        }
        ClaimsPrincipal reader = fixture.Access.Reader(
            "ada",
            "a/1",
            Subject(1)
        );

        var seen = new List<InboxItem>();
        string? after = null;
        int pages = 0;
        do
        {
            InboxPage page = await fixture.Inbox.ListAsync(
                reader,
                "a/1",
                after,
                1
            );
            seen.AddRange(page.Items);
            after = page.NextAfter;
            pages++;
        } while (after is not null && pages < 20);

        Assert.Equal(6, pages);
        Assert.Equal(6, seen.Select(item => item.Id).Distinct().Count());
        // A tie on the instant takes the scope's store first.
        Assert.Equal(
            [
                TicketType,
                SecurityType,
                TicketType,
                SecurityType,
                TicketType,
                TicketType,
            ],
            seen.Select(item => item.Type)
        );
        Assert.Equal(
            seen.Select(item => item.CreatedAt).OrderDescending(),
            seen.Select(item => item.CreatedAt)
        );
    }

    private static async Task HintAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server,
            tenants: true
        );
        Harness harness = new(fixture, server);
        Assert.Equal([0, 1, 2], await harness.RunDueAsync());
        Assert.All(harness.Runs, run => Assert.Equal(0, run.Pending));
        harness.Runs.Clear();

        // A save without the interceptor sends no hint: only polling finds it.
        await fixture.PublishAsync(Publication("a/1", "quiet"));
        Assert.Empty(await harness.RunDueAsync());

        await harness.PublishAsync(2, Publication("b/1", "p-1"));
        Assert.Equal([2], await harness.RunDueAsync());
        int tenant = await fixture.CountAsync<NotificationDeliveryRecord>(2);
        Assert.True(tenant > 0);
        Assert.Equal(tenant, Assert.Single(harness.Runs).Pending);
        harness.Runs.Clear();

        // The test attaches the hint to the account context type itself
        // (the dispatcher registration covers only its TContext); index 0.
        await harness.PublishAsync(0, Account("t-1"));
        Assert.Equal([0], await harness.RunDueAsync());
        Assert.Equal(
            await fixture.CountAsync<NotificationDeliveryRecord>(0),
            Assert.Single(harness.Runs).Pending
        );
        harness.Runs.Clear();

        // Polling reaches database 1 at its idle interval, with its own rows.
        harness.Clock.Advance(2 * Second);
        Assert.Equal([0, 1, 2], await harness.RunDueAsync());
        Assert.Equal(
            await fixture.CountAsync<NotificationDeliveryRecord>(1),
            harness.Runs.Single(run => run.Index == 1).Pending
        );
    }

    private static async Task FailingAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server,
            tenants: true
        );
        Harness harness = new(fixture, server);
        harness.Broken.Add(1);
        Assert.Equal([0, 1, 2], await harness.RunDueAsync());
        Assert.Equal([1], harness.Failed);

        // A hint never shortens the skip, and the other databases keep
        // their own schedule meanwhile.
        await harness.PublishAsync(1, Publication("a/1", "p-1"));
        harness.Runs.Clear();
        for (int second = 1; second < 30; second++)
        {
            harness.Clock.Advance(Second);
            await harness.RunDueAsync();
        }
        Assert.DoesNotContain(harness.Runs, run => run.Index == 1);
        Assert.Equal(3, harness.Runs.Count(run => run.Index == 2));
        Assert.Equal([1], harness.Failed);

        harness.Broken.Clear();
        harness.Clock.Advance(Second);
        Assert.Contains((short)1, await harness.RunDueAsync());
        Assert.Equal(
            await fixture.CountAsync<NotificationDeliveryRecord>(1),
            harness.Runs.Single(run => run.Index == 1).Pending
        );
    }

    // TenantDatabasePasses over the fixture's databases with the default
    // notification timing, a clock of its own and the delivery row work
    // hint. A pass opens its database through the router, as the dispatcher
    // does, records the pending deliveries it sees and claims nothing.
    private sealed class Harness
    {
        private readonly NotificationStoreFixture _fixture;
        private readonly bool _server;
        private readonly FaultyRouter _router;
        private readonly TenantDatabasePasses _passes;
        private readonly TenantDatabaseWorkHintInterceptor<NotificationDeliveryRecord> _hint;

        public NotificationStoreFixture.ManualClock Clock { get; } = new();

        public ConcurrentQueue<(short Index, int Pending)> Runs { get; } = [];

        public HashSet<short> Broken { get; } = [];

        public short[] Failed => [.. _router.Failed.Order()];

        public Harness(NotificationStoreFixture fixture, bool server)
        {
            _fixture = fixture;
            _server = server;
            _router = new(fixture.Router, Broken);
            _passes = new(
                _router,
                new(),
                async (database, cancellationToken) =>
                {
                    await using DbContext context = await _router.OpenAsync(
                        database,
                        TenantDatabaseAccess.Application,
                        cancellationToken
                    );
                    int pending = await context
                        .Set<NotificationDeliveryRecord>()
                        .CountAsync(
                            row =>
                                row.State == NotificationDeliveryState.Pending,
                            cancellationToken
                        );
                    Runs.Enqueue((database.Index, pending));
                    return false;
                },
                NullLogger.Instance,
                Clock
            );
            _hint = new(_router, _passes);
        }

        // Starts the due passes, waits for them, and answers their indexes.
        public async Task<short[]> RunDueAsync()
        {
            int failed = _router.Failed.Count;
            int before = Runs.Count;
            IReadOnlyList<Task> started = await _passes.StartDueAsync(default);
            await Task.WhenAll(started).WaitAsync(TimeSpan.FromSeconds(30));
            Assert.Equal(
                started.Count,
                Runs.Count - before + _router.Failed.Count - failed
            );
            return
            [
                .. Runs.Skip(before)
                    .Select(run => run.Index)
                    .Concat(_router.Failed.Skip(failed))
                    .Order(),
            ];
        }

        // Publishes through the writer on a context of that database's own
        // type that carries the work hint, then saves.
        public async Task PublishAsync(
            short index,
            InboxPublication publication
        )
        {
            string connection;
            bool account;
            await using (DbContext probe = _fixture.Open(index))
            {
                connection = probe.Database.GetConnectionString()!;
                account = probe is AccountStoreContext;
            }
            await using DbContext context = account
                ? new AccountStoreContext(
                    Options<AccountStoreContext>(connection)
                )
                : new TenantStoreContext(
                    Options<TenantStoreContext>(connection)
                );
            EfNotificationWriter writer =
                _fixture.Services.GetRequiredService<EfNotificationWriter>();
            await writer.PublishCoreAsync(
                publication,
                null,
                context,
                account,
                default
            );
            await context.SaveChangesAsync();
        }

        private DbContextOptions<T> Options<T>(string connection)
            where T : DbContext
        {
            var options = new DbContextOptionsBuilder<T>();
            if (_server)
            {
                TestServer.UseConnection(options, connection);
            }
            else
            {
                options.UseSqlite(connection);
            }
            options.AddInterceptors((IInterceptor)_hint);
            return options.Options;
        }
    }

    // The fixture's router whose OpenAsync throws for the broken indexes.
    private sealed class FaultyRouter(
        ITenantDatabaseRouter inner,
        HashSet<short> broken
    ) : ITenantDatabaseRouter
    {
        public ConcurrentQueue<short> Failed { get; } = [];

        public TenantDatabase AccountDatabase => inner.AccountDatabase;

        public ValueTask<TenantDatabase?> ForScopeAsync(
            string scope,
            CancellationToken cancellationToken
        ) => inner.ForScopeAsync(scope, cancellationToken);

        public ValueTask<TenantDatabase?> ForIndexAsync(
            short index,
            CancellationToken cancellationToken
        ) => inner.ForIndexAsync(index, cancellationToken);

        public IAsyncEnumerable<TenantDatabase> AllAsync(
            CancellationToken cancellationToken
        ) => inner.AllAsync(cancellationToken);

        public ValueTask<short?> IndexOfAsync(
            DbContext context,
            CancellationToken cancellationToken
        ) => inner.IndexOfAsync(context, cancellationToken);

        public ValueTask<DbContext> OpenAsync(
            TenantDatabase database,
            TenantDatabaseAccess access,
            CancellationToken cancellationToken
        )
        {
            if (broken.Contains(database.Index))
            {
                Failed.Enqueue(database.Index);
                throw new InvalidOperationException("Database outage.");
            }
            return inner.OpenAsync(database, access, cancellationToken);
        }
    }
}
