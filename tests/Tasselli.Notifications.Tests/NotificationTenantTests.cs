using System.Collections.Concurrent;
using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Notifications;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Tenancy;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

// The notification store on two tenant databases (1 and 2) and an account
// database (0) of another context type (NT 5.2): the store guard for a
// context the router cannot place and for the account scope, the merged
// cursor across a tie and an exhausted store, and the dispatcher over the
// databases: its work hint passes only the publishing database (the account
// context type through AddTasselliNotificationWorkHint), a failing database
// is skipped for 30 seconds, an idle one doubles its interval up to
// IdleInterval, and two nodes claim every delivery once on two PostgreSQL
// databases.
public sealed class NotificationTenantTests
{
    private static readonly TimeSpan Minute = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan Second = TimeSpan.FromSeconds(1);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EachTenantIsDispatchedInItsFrameAndASuspendedOneWaits(
        bool catalog
    )
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            tenants: true,
            catalog: catalog
        );
        FakeTenantRouter router = fixture.Router;
        var frames = new ConcurrentQueue<(string Scope, short? Frame)>();
        fixture.Channel.OnSend = notice =>
            frames.Enqueue((notice.Scope, router.Current));
        NotificationDispatcher dispatcher =
            fixture.Services.GetRequiredService<NotificationDispatcher>();
        await fixture.PublishAsync(Publication("a/1", "p-1"));
        await fixture.PublishAsync(Publication("b/1", "p-1"));
        await fixture.SuspendAsync(1);
        router.Openings.Clear();

        Assert.Equal(3, await StartAsync(dispatcher));
        Assert.Equal([("b/1", (short?)2)], frames);
        Assert.DoesNotContain((short)1, router.Opened);

        await fixture.ResumeAsync(1);
        dispatcher.Passes.Hint(1);
        await StartAsync(dispatcher);
        Assert.Equal([("b/1", (short?)2), ("a/1", (short?)1)], frames);
        Assert.Contains((short)1, router.Opened);
        Assert.All(router.Openings, opening =>
            Assert.True(opening.Index == 0 || opening.Frame == opening.Index)
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ATenantThatCannotBeUsedStopsNoOther(bool catalog)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            tenants: true,
            catalog: catalog
        );
        NotificationDispatcher dispatcher =
            fixture.Services.GetRequiredService<NotificationDispatcher>();
        await fixture.PublishAsync(Publication("a/1", "p-1"));
        await fixture.PublishAsync(Publication("b/1", "p-1"));
        await fixture.BreakAsync(1);

        Assert.Equal(3, await StartAsync(dispatcher));

        Assert.Equal("b/1", Assert.Single(fixture.Channel.Notices).Scope);
    }

    [Fact]
    public async Task ACatalogOutageKeepsTheListOfThePasses()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            tenants: true,
            catalog: true
        );
        CatalogTenants<TenantStoreContext> tenancy = fixture.Tenancy!;
        NotificationDispatcher dispatcher =
            fixture.Services.GetRequiredService<NotificationDispatcher>();
        Assert.Equal(3, await StartAsync(dispatcher));

        tenancy.Unreachable = true;
        // The passes read the list again, which fails.
        fixture.Clock.Advance(2 * Minute);
        await fixture.PublishAsync(Publication("a/1", "p-1"));
        await fixture.PublishAsync(Publication("b/1", "p-1"));

        Assert.Equal(3, await StartAsync(dispatcher));

        Assert.True(tenancy.Refused > 0);
        Assert.Equal(
            ["a/1", "b/1"],
            fixture.Channel.Notices.Select(notice => notice.Scope).Order()
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheStoreGuardRefusesAnUnplacedContextAndTheAccountScopeOnATenantDatabase(
        bool catalog
    )
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            tenants: true,
            catalog: catalog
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

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task TheMergedCursorKeepsTiesAndOutlivesAnExhaustedStoreOnSqlite(
        bool catalog
    ) => TiesAsync(server: false, catalog);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task TheMergedCursorKeepsTiesAndOutlivesAnExhaustedStoreOnTheTestServer() =>
        TiesAsync(server: true);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task TheWorkHintPassesOnlyThePublishingDatabaseOnSqlite(
        bool catalog
    ) => HintAsync(server: false, catalog);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task TheWorkHintPassesOnlyThePublishingDatabaseOnTheTestServer() =>
        HintAsync(server: true);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task TheWorkHintPassesOnlyThePublishingDatabaseOfTheCatalogOnTheTestServer() =>
        HintAsync(server: true, catalog: true);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task AFailingDatabaseIsSkippedForThirtySecondsOnSqlite(
        bool catalog
    ) => FailingAsync(server: false, catalog);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task AFailingDatabaseIsSkippedForThirtySecondsOnTheTestServer() =>
        FailingAsync(server: true);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnIdleDatabaseBacksOffToTheIdleIntervalAndAHintResetsIt(
        bool catalog
    )
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            tenants: true,
            catalog: catalog
        );
        using IHost host = fixture.Build();
        NotificationDispatcher dispatcher =
            host.Services.GetRequiredService<NotificationDispatcher>();
        Assert.Equal(3, await StartAsync(dispatcher));

        // Default options: the first idle wait is twice PollInterval, then
        // 4, 8, 16 and the 30 second IdleInterval.
        foreach (int seconds in new[] { 2, 4, 8, 16, 30, 30 })
        {
            fixture.Clock.Advance(
                TimeSpan.FromSeconds(seconds) - TimeSpan.FromMilliseconds(1)
            );
            Assert.Equal(0, await StartAsync(dispatcher));
            fixture.Clock.Advance(TimeSpan.FromMilliseconds(1));
            Assert.Equal(3, await StartAsync(dispatcher));
        }

        await PublishHintedAsync(fixture, host, false, 1, "a/1", "p-1");
        Assert.Equal(1, await StartAsync(dispatcher));
        Assert.Equal("a/1", Assert.Single(fixture.Channel.Notices).Scope);
        // The pass that sent it reruns at once, finds nothing and doubles
        // from PollInterval again while the others stay at the ceiling.
        Assert.Equal(1, await StartAsync(dispatcher));
        fixture.Clock.Advance(2 * Second);
        Assert.Equal(1, await StartAsync(dispatcher));
        fixture.Clock.Advance(30 * Second);
        Assert.Equal(3, await StartAsync(dispatcher));
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task TwoNodesClaimEveryDeliveryOnceOnTwoDatabasesOnTheTestServer()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server: true,
            tenants: true
        );
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        for (int number = 1; number <= 12; number++)
        {
            await fixture.PublishAsync(Publication("a/1", "a-" + number));
            await fixture.PublishAsync(Publication("b/1", "b-" + number));
        }
        using IHost other = fixture.Build();
        NotificationDispatcher[] nodes =
        [
            fixture.Services.GetRequiredService<NotificationDispatcher>(),
            other.Services.GetRequiredService<NotificationDispatcher>(),
        ];

        // Both nodes pass both tenant databases at the same time.
        await Task.WhenAll(
                from node in nodes
                from index in new short[] { 1, 2, 1, 2 }
                select Task.Run(() => DrainAsync(node, new(index)))
            )
            .WaitAsync(TimeSpan.FromMinutes(2));

        Assert.Equal(
            12,
            fixture.Channel.Notices.Count(notice => notice.Scope == "a/1")
        );
        Assert.Equal(
            12,
            fixture.Channel.Notices.Count(notice => notice.Scope == "b/1")
        );
        Assert.Equal(24, fixture.Channel.Notices.Count);
        Assert.Equal(24, fixture.Outbox.Keys.Count);
        Assert.All(fixture.Outbox.Keys.Values, count => Assert.Equal(1, count));
        foreach (short index in new short[] { 1, 2 })
        {
            await using DbContext context = fixture.Open(index);
            NotificationDeliveryRecord[] deliveries = await context
                .Set<NotificationDeliveryRecord>()
                .AsNoTracking()
                .ToArrayAsync();
            Assert.Equal(24, deliveries.Length);
            Assert.All(deliveries, row =>
                Assert.Equal(NotificationDeliveryState.Done, row.State)
            );
            Assert.Equal(
                12,
                await context.Set<NotificationRecipientRecord>().CountAsync()
            );
        }
        Assert.Equal(
            0,
            await fixture.CountAsync<NotificationDeliveryRecord>(0)
        );
        Assert.Equal(0, await fixture.CountAsync<NotificationRecord>(0));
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

    private static async Task TiesAsync(bool server, bool catalog = false)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server,
            tenants: true,
            catalog: catalog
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

    private static async Task HintAsync(bool server, bool catalog = false)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server,
            tenants: true,
            catalog: catalog
        );
        string account = Connection(fixture, 0);
        using IHost host = fixture.Build(extra: services =>
        {
            services.AddDbContext<AccountStoreContext>(options =>
                Use(options, server, account)
            );
            services.AddTasselliNotificationWorkHint<AccountStoreContext>();
        });
        NotificationDispatcher dispatcher =
            host.Services.GetRequiredService<NotificationDispatcher>();
        Assert.Equal(3, await StartAsync(dispatcher));

        // A save without the hint is found only by polling.
        await fixture.PublishAsync(Publication("a/1", "quiet"));
        Assert.Equal(0, await StartAsync(dispatcher));

        await PublishHintedAsync(fixture, host, server, 2, "b/1", "p-1");
        Assert.Equal(1, await StartAsync(dispatcher));
        Assert.Equal("b/1", Assert.Single(fixture.Channel.Notices).Scope);

        // The account database has its own context type.
        using (IServiceScope scope = host.Services.CreateScope())
        {
            AccountStoreContext context =
                scope.ServiceProvider.GetRequiredService<AccountStoreContext>();
            await scope
                .ServiceProvider.GetRequiredService<EfNotificationWriter>()
                .PublishCoreAsync(Account("t-1"), null, context, true, default);
            await context.SaveChangesAsync();
        }
        // The account database, hinted, and database 2, rerun after its work.
        Assert.Equal(2, await StartAsync(dispatcher));
        Assert.Contains(fixture.Channel.Notices, notice =>
            notice.Scope == NotificationKeys.AccountScope
        );
        Assert.DoesNotContain(fixture.Channel.Notices, notice =>
            notice.Scope == "a/1"
        );

        fixture.Clock.Advance(2 * Second);
        await StartAsync(dispatcher);
        Assert.Contains(fixture.Channel.Notices, notice =>
            notice.Scope == "a/1"
        );
    }

    private static async Task FailingAsync(bool server, bool catalog = false)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server,
            tenants: true,
            catalog: catalog
        );
        var router = new FakeTenantRouter(fixture.Router);
        using IHost host = fixture.Build(extra: services =>
            services.AddSingleton<ITenantDatabaseRouter>(router)
        );
        NotificationDispatcher dispatcher =
            host.Services.GetRequiredService<NotificationDispatcher>();
        await fixture.PublishAsync(Publication("a/1", "p-1"));
        await fixture.PublishAsync(Publication("b/1", "p-1"));
        router.Broken.Add(1);

        Assert.Equal(3, await StartAsync(dispatcher));
        Assert.Equal([(short)1], router.Failed);
        Assert.Equal("b/1", Assert.Single(fixture.Channel.Notices).Scope);

        // A hint never shortens the skip, and the other databases keep
        // their own schedule meanwhile.
        await PublishHintedAsync(fixture, host, server, 1, "a/1", "p-2");
        await PublishHintedAsync(fixture, host, server, 2, "b/1", "p-2");
        for (int second = 1; second < 30; second++)
        {
            fixture.Clock.Advance(Second);
            await StartAsync(dispatcher);
        }
        Assert.Equal([(short)1], router.Failed);
        Assert.Equal(
            ["b/1", "b/1"],
            fixture.Channel.Notices.Select(notice => notice.Scope)
        );

        router.Broken.Clear();
        fixture.Clock.Advance(Second);
        await StartAsync(dispatcher);
        Assert.Equal(
            2,
            fixture.Channel.Notices.Count(notice => notice.Scope == "a/1")
        );
    }

    // Starts the due passes of the dispatcher, waits for them and answers
    // how many started.
    private static async Task<int> StartAsync(NotificationDispatcher dispatcher)
    {
        IReadOnlyList<Task> started = await dispatcher.Passes.StartDueAsync(
            default
        );
        await Task.WhenAll(started).WaitAsync(TimeSpan.FromSeconds(30));
        return started.Count;
    }

    private static async Task DrainAsync(
        NotificationDispatcher dispatcher,
        TenantDatabase database
    )
    {
        for (int round = 0; round < 1000; round++)
        {
            if (!await dispatcher.PassAsync(database, default))
            {
                return;
            }
        }
        throw new InvalidOperationException("The dispatcher never went idle.");
    }

    // Publishes on a tenant context built by hand with the registered
    // NotificationWorkHintForwarder, as the dispatcher docs describe.
    private static async Task PublishHintedAsync(
        NotificationStoreFixture fixture,
        IHost host,
        bool server,
        short index,
        string scope,
        string source
    )
    {
        var options = new DbContextOptionsBuilder<TenantStoreContext>();
        Use(options, server, Connection(fixture, index));
        options.AddInterceptors(
            host.Services.GetRequiredService<NotificationWorkHintForwarder>()
        );
        await using var context = new TenantStoreContext(options.Options);
        await fixture.Writer.PublishAsync(Publication(scope, source), context);
        await context.SaveChangesAsync();
    }

    private static string Connection(
        NotificationStoreFixture fixture,
        short index
    )
    {
        using DbContext probe = fixture.Open(index);
        return probe.Database.GetConnectionString()!;
    }

    private static void Use(
        DbContextOptionsBuilder options,
        bool server,
        string connection
    )
    {
        if (server)
        {
            TestServer.UseConnection(options, connection);
        }
        else
        {
            options.UseSqlite(connection);
        }
    }
}
