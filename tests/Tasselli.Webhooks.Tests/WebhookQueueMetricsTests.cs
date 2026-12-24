using System.Collections.Concurrent;
using System.Data;
using System.Data.Common;
using System.Diagnostics.Metrics;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Tenancy;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class WebhookQueueMetricsTests
{
    private const string Deliveries = "tasselli.webhooks.queue.deliveries";
    private const string OldestDue =
        "tasselli.webhooks.queue.deliveries.oldest_age";
    private const string Messages = "tasselli.webhooks.queue.messages";
    private const string OldestMessage =
        "tasselli.webhooks.queue.messages.oldest_age";
    private const string Subscriptions = "tasselli.webhooks.subscriptions";
    private const string Samples = "tasselli.webhooks.queue.samples";

    private static readonly TimeSpan Guard = TimeSpan.FromMinutes(1);

    [Fact]
    public Task AnEmptyQueueReportsEveryStateAsZero() => EmptyAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAnEmptyQueueReportsEveryStateAsZero() => EmptyAsync(true);

    [Fact]
    public Task EachDeliveryCountsUnderWhatItWaitsFor() => StatesAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerEachDeliveryCountsUnderWhatItWaitsFor() =>
        StatesAsync(true);

    [Fact]
    public Task APausedSubscriptionDoesNotLookLikeAStuckQueue() =>
        PausedAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAPausedSubscriptionDoesNotLookLikeAStuckQueue() =>
        PausedAsync(true);

    [Fact]
    public Task MessagesNotFannedOutCountWithTheAgeOfTheOldest() =>
        MessagesAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerMessagesNotFannedOutCountWithTheAgeOfTheOldest() =>
        MessagesAsync(true);

    [Fact]
    public Task SubscriptionsCountByStateAndReason() =>
        SubscriptionsAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerSubscriptionsCountByStateAndReason() =>
        SubscriptionsAsync(true);

    [Fact]
    public Task ACountStopsAtTheLimitAndTheSampleSaysSo() => LimitAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerACountStopsAtTheLimitAndTheSampleSaysSo() =>
        LimitAsync(true);

    [Fact]
    public async Task HeldDeliveriesDoNotHideADueOneBehindTheLimit()
    {
        await using WebhookStoreFixture fixture = await CreateAsync(
            configure: options => options.CountLimit = 100
        );
        Guid paused = await fixture.SubscribeAsync("dead");
        Guid healthy = await fixture.SubscribeAsync("well");
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            await context
                .Set<WebhookSubscriptionRecord>()
                .Where(row => row.Id == paused)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.PausedUntilUtcTicks,
                        (long?)(now + 1)
                    )
                );
        }
        await AddAsync(
            fixture,
            [
                .. Enumerable
                    .Range(1, 120)
                    .Select(_ => Row(paused, now - TimeSpan.TicksPerHour)),
                Row(healthy, now - TimeSpan.TicksPerMinute),
            ]
        );
        using var gauges = new Gauges(Sampler(fixture.Services));
        await gauges.SampleAsync();
        Dictionary<string, double> read = gauges.Read();
        Assert.Equal(1, read[Deliveries + " state=due"]);
        Assert.Equal(99, read[Deliveries + " state=later"]);
        Assert.Equal(60, read[OldestDue]);
        Assert.Equal(["outcome=limited"], gauges.Outcomes);
    }

    [Fact]
    public async Task AStaleSampleReportsNothing()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        var router = new FakeTenantRouter(fixture.Router);
        using IHost host = Build(fixture, router);
        using var gauges = new Gauges(Sampler(host.Services));
        await gauges.SampleAsync();
        router.Broken.Add(0);
        fixture.Clock.Advance(TimeSpan.FromMinutes(2));
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                gauges.SampleAsync()
            );
        Assert.Equal("The database is down.", error.Message);
        // One failure keeps the last sample, up to three intervals.
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        Assert.Equal(0, gauges.Read()[Messages]);
        fixture.Clock.Advance(TimeSpan.FromTicks(1));
        Assert.Empty(gauges.Read());
        router.Broken.Clear();
        await gauges.SampleAsync();
        Assert.Equal(0, gauges.Read()[Messages]);
        Assert.Equal(["outcome=complete", "outcome=complete"], gauges.Outcomes);
    }

    [Fact]
    public async Task ShutdownIsNotAFailedSample()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        using var gauges = new Gauges(Sampler(fixture.Services));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            gauges.SampleAsync(cancellationToken: new CancellationToken(true))
        );
        Assert.Empty(gauges.Outcomes);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DatabasesAddUpAndAFailingOneLeavesTheOthers(bool catalog)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(
            databases: 2,
            catalog: catalog
        );
        Guid first = await fixture.SubscribeAsync();
        Guid second = await fixture.SubscribeAsync("b/x", database: 1);
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        await AddAsync(fixture, Row(first, now - TimeSpan.TicksPerMinute));
        await AddAsync(
            fixture,
            1,
            Row(second, now - TimeSpan.TicksPerHour),
            Row(second, now)
        );
        var router = new FakeTenantRouter(fixture.Router);
        using IHost host = Build(fixture, router);
        using var gauges = new Gauges(Sampler(host.Services));
        await gauges.SampleAsync();
        await gauges.SampleAsync(1);
        Dictionary<string, double> read = gauges.Read();
        Assert.Equal(3, read[Deliveries + " state=due"]);
        Assert.Equal(3600, read[OldestDue]);
        Assert.Equal(2, read[Subscriptions + " state=enabled"]);
        router.Broken.Add(1);
        fixture.Clock.Advance(TimeSpan.FromMinutes(4));
        await gauges.SampleAsync();
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            gauges.SampleAsync(1)
        );
        read = gauges.Read();
        Assert.Equal(1, read[Deliveries + " state=due"]);
        Assert.Equal(300, read[OldestDue]);
    }

    [Fact]
    public async Task ADatabaseWithoutTheTablesIsSkipped()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        var router = new FakeTenantRouter(fixture.Router)
        {
            Open = (_, _, _) =>
                ValueTask.FromResult<DbContext>(
                    new EmptyContext(
                        new DbContextOptionsBuilder<EmptyContext>()
                            .UseSqlite("Data Source=:memory:")
                            .Options
                    )
                ),
        };
        using IHost host = Build(fixture, router);
        using var gauges = new Gauges(Sampler(host.Services));
        await gauges.SampleAsync();
        Assert.Empty(gauges.Read());
        Assert.Empty(gauges.Outcomes);
    }

    [Fact]
    public async Task ReadingTheGaugesSendsNoCommand()
    {
        var log = new CommandLog();
        await using WebhookStoreFixture fixture = await CreateAsync(
            interceptors: [log]
        );
        using var gauges = new Gauges(Sampler(fixture.Services));
        log.Commands.Clear();
        gauges.Read();
        Assert.Empty(log.Commands);
        await gauges.SampleAsync();
        Assert.NotEmpty(log.Commands);
        log.Commands.Clear();
        Assert.NotEmpty(gauges.Read());
        Assert.Empty(log.Commands);
    }

    [Fact]
    public async Task NoTagCarriesTenantData()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        await fixture.SubscribeAsync("secret-tenant");
        await fixture.PublishAsync("secret-tenant");
        await fixture.Worker().FanOutAsync(default);
        using var gauges = new Gauges(Sampler(fixture.Services));
        await gauges.SampleAsync();
        var allowed = new HashSet<string>(StringComparer.Ordinal)
        {
            "state=due",
            "state=later",
            "state=leased",
            "state=enabled",
            "state=unverified",
            "state=disabled",
            "reason=person",
            "reason=failing",
            "reason=gone",
            "reason=host",
            "reason=rejected",
        };
        Assert.All(
            gauges.Read().Keys.SelectMany(key => key.Split(' ').Skip(1)),
            tag => Assert.Contains(tag, allowed)
        );
        Assert.Equal(["outcome=complete"], gauges.Outcomes);
    }

    // Every statement on the queue tables is a search of the state index in
    // its own order: no scan, no lookup by another index and no sort, however
    // many ended rows the tables hold.
    [Fact]
    public async Task TheQueueIsReadThroughTheStateIndexes()
    {
        var log = new CommandLog();
        await using WebhookStoreFixture fixture = await CreateAsync(
            interceptors: [log]
        );
        Guid subscription = await fixture.SubscribeAsync();
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        await AddAsync(
            fixture,
            Row(subscription, now),
            Row(subscription, now, lease: now)
        );
        await fixture.PublishAsync();
        using var gauges = new Gauges(Sampler(fixture.Services));
        log.Commands.Clear();
        await gauges.SampleAsync();
        (string Text, (string Name, object? Value)[] Parameters)[] commands =
        [
            .. log.Commands,
        ];
        Assert.Equal(14, commands.Length);
        await using WebhookStoreFixture.WebhookContext context = fixture.Open();
        await context.Database.OpenConnectionAsync();
        foreach (
            (string text, (string Name, object? Value)[] parameters) in commands
        )
        {
            List<string> plan = await ExplainAsync(context, text, parameters);
            string all = text + "\n" + string.Join('\n', plan);
            if (text.Contains("GROUP BY", StringComparison.Ordinal))
            {
                continue;
            }
            Assert.True(
                plan.Any(line =>
                    line.Contains(
                        "INDEX IX_webhook_deliveries_State_DueUtcTicks (State=?",
                        StringComparison.Ordinal
                    )
                    || line.Contains(
                        "INDEX IX_webhook_messages_State_CreatedUtcTicks (State=?",
                        StringComparison.Ordinal
                    )
                ),
                all
            );
            Assert.DoesNotContain("TEMP B-TREE", all, StringComparison.Ordinal);
            Assert.DoesNotContain(
                "SCAN w\n",
                all + "\n",
                StringComparison.Ordinal
            );
            if (
                text.Contains("webhook_subscriptions", StringComparison.Ordinal)
            )
            {
                Assert.Contains(
                    "INDEX sqlite_autoindex_webhook_subscriptions_1 (Id=?)",
                    all,
                    StringComparison.Ordinal
                );
            }
        }
    }

    // The due rows and the live leases that fill the caps are ranges of the
    // state index, and the full scopes and subscriptions are read once, not for
    // each due row.
    [Fact]
    public async Task TheScopesOfAClaimAreReadThroughTheStateIndexes()
    {
        var log = new CommandLog();
        await using WebhookStoreFixture fixture = await CreateAsync(
            interceptors: [log]
        );
        Guid subscription = await fixture.SubscribeAsync();
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        await AddAsync(fixture, Row(subscription, now));
        log.Commands.Clear();
        Assert.Single(await fixture.Worker().ClaimAsync(default));
        (string text, (string Name, object? Value)[] parameters) =
            log.Commands.First();
        await using WebhookStoreFixture.WebhookContext context = fixture.Open();
        await context.Database.OpenConnectionAsync();

        List<string> plan = await ExplainAsync(context, text, parameters);

        string all = text + "\n" + string.Join('\n', plan);
        // Pending and expired rows, then the leases of the two sets.
        Assert.True(
            plan.Count(line =>
                line.Contains(
                    "INDEX IX_webhook_deliveries_State_DueUtcTicks (State=?",
                    StringComparison.Ordinal
                )
            ) == 4,
            all
        );
        Assert.Equal(
            2,
            plan.Count(line =>
                line.StartsWith("LIST SUBQUERY", StringComparison.Ordinal)
            )
        );
    }

    // What the servers would be sent, without one: every query translates and
    // every count is cut at the limit.
    [Theory]
    [InlineData("postgres", "LIMIT ")]
    [InlineData("sqlserver", "TOP(")]
    public async Task EveryCountIsLimitedOnEveryServer(
        string provider,
        string limit
    )
    {
        var server = new FakeServer();
        var builder =
            new DbContextOptionsBuilder<WebhookStoreFixture.WebhookContext>();
        _ =
            provider == "postgres"
                ? builder.UseNpgsql("Host=postgres.invalid")
                : builder.UseSqlServer("Server=sqlserver.invalid");
        builder.AddInterceptors(server);
        await using WebhookStoreFixture fixture = await CreateAsync();
        var router = new FakeTenantRouter(fixture.Router)
        {
            Open = (_, _, _) =>
                ValueTask.FromResult<DbContext>(
                    new WebhookStoreFixture.WebhookContext(builder.Options, 0)
                ),
        };
        using IHost host = Build(fixture, router);
        using var gauges = new Gauges(Sampler(host.Services));
        await gauges.SampleAsync();
        Assert.Equal(15, server.Texts.Count);
        Assert.All(server.Texts, text =>
            Assert.Contains(limit, text, StringComparison.Ordinal)
        );
        Assert.Equal(2, gauges.Read()[Deliveries + " state=due"]);
    }

    // The dispatcher's claim, which reads the same deliveries, translates too.
    [Theory]
    [InlineData("postgres")]
    [InlineData("sqlserver")]
    public async Task AClaimTranslatesOnEveryServer(string provider)
    {
        int reads = 0;
        var server = new FakeServer
        {
            Answer = _ =>
                Interlocked.Increment(ref reads) switch
                {
                    // The messages to fan out: none.
                    1 => new DataTable(),
                    // The scopes, the deliveries in flight, the subscriptions
                    // of the scope and the rows of its subscription.
                    2 => Table("tenant"),
                    3 => new DataTable(),
                    4 => Table(Guid.NewGuid(), 1L, 0L),
                    5 => Table(Guid.NewGuid()),
                    _ => new DataTable(),
                },
        };
        var builder =
            new DbContextOptionsBuilder<WebhookStoreFixture.WebhookContext>();
        _ =
            provider == "postgres"
                ? builder.UseNpgsql("Host=postgres.invalid")
                : builder.UseSqlServer("Server=sqlserver.invalid");
        builder.AddInterceptors(server);
        await using WebhookStoreFixture fixture = await CreateAsync();
        var router = new FakeTenantRouter(fixture.Router)
        {
            Open = (_, _, _) =>
                ValueTask.FromResult<DbContext>(
                    new WebhookStoreFixture.WebhookContext(builder.Options, 0)
                ),
        };
        using IHost host = Build(fixture, router);

        await host
            .Services.GetRequiredService<WebhookDispatcher>()
            .PassAsync(new TenantDatabase(0), default);

        // The claim itself, after its four reads.
        Assert.Contains(
            "UPDATE",
            server.Texts.ElementAt(5),
            StringComparison.Ordinal
        );

        static DataTable Table(params object[] values)
        {
            var table = new DataTable();
            foreach (object value in values)
            {
                table.Columns.Add(null, value.GetType());
            }
            table.Rows.Add(values);
            return table;
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ARunningHostSamplesWithoutTheStoreAndSurvivesAFailure(
        bool opensNoFrame
    )
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        var router = new FakeTenantRouter(fixture.Router);
        ConcurrentBag<short> down = opensNoFrame
            ? router.Unavailable
            : router.Broken;
        down.Add(0);
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        builder.Services.AddLogging();
        builder.Services.AddSingleton<ITenantDatabaseRouter>(router);
        builder.Services.AddSingleton<TimeProvider>(new FastClock());
        builder.Services.AddTasselliWebhookQueueMetrics(options =>
            options.Interval = TimeSpan.FromHours(1)
        );
        using IHost host = builder.Build();
        using var gauges = new Gauges(Sampler(host.Services));
        await host.StartAsync();
        await UntilAsync(() => gauges.Outcomes.Contains("outcome=failed"));
        Assert.Empty(gauges.Read());
        down.Clear();
        await UntilAsync(() => gauges.Outcomes.Contains("outcome=complete"));
        await host.StopAsync();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ADatabaseThatAcceptsNoDispatchIsNotSampled(bool catalog)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(
            databases: 2,
            catalog: catalog
        );
        FakeTenantRouter router = fixture.Router;
        await fixture.SuspendAsync(1);
        router.Openings.Clear();
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        builder.Services.AddLogging();
        builder.Services.AddSingleton<ITenantDatabaseRouter>(router);
        builder.Services.AddSingleton<TimeProvider>(new FastClock());
        builder.Services.AddTasselliWebhookQueueMetrics(options =>
            options.Interval = TimeSpan.FromMinutes(10)
        );
        using IHost host = builder.Build();
        await host.StartAsync();
        await UntilAsync(() => router.Opened.Count(index => index == 0) > 1);
        Assert.DoesNotContain((short)1, router.Opened);
        await fixture.ResumeAsync(1);
        await UntilAsync(() => router.Opened.Contains((short)1));
        await host.StopAsync();
    }

    [Fact]
    public async Task AProcessThatDoesNotDispatchCanReportTheQueue()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        using IHost host = fixture.BuildHost(
            store: options => options.Dispatch = false,
            extra: services => services.AddTasselliWebhookQueueMetrics()
        );
        await fixture.PublishAsync();
        using var gauges = new Gauges(Sampler(host.Services));
        await gauges.SampleAsync();
        Assert.Equal(1, gauges.Read()[Messages]);
    }

    [Fact]
    public async Task TheGaugesEndWithTheHost()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        IHost host = Build(fixture, fixture.Router);
        using var gauges = new Gauges(Sampler(host.Services));
        await gauges.SampleAsync();
        Assert.NotEmpty(gauges.Read());
        host.Dispose();
        Assert.Empty(gauges.Read());
    }

    [Fact]
    public async Task AHostThatDoesNotRegisterThemHasNoSampler()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        Assert.Null(fixture.Services.GetService<WebhookQueueSampler>());
        Assert.DoesNotContain(
            fixture.Services.GetServices<IHostedService>(),
            service => service is WebhookQueueSampler
        );
    }

    [Theory]
    [InlineData(9, 10_000)]
    [InlineData(3601, 10_000)]
    [InlineData(0, 10_000)]
    [InlineData(-60, 10_000)]
    [InlineData(60, 99)]
    [InlineData(60, 1_000_001)]
    public async Task StartRefusesOptionsOutOfRange(int seconds, int limit)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        using IHost host = fixture.BuildHost(extra: services =>
            services.AddTasselliWebhookQueueMetrics(options =>
            {
                options.Interval = TimeSpan.FromSeconds(seconds);
                options.CountLimit = limit;
            })
        );
        await Assert.ThrowsAsync<OptionsValidationException>(() =>
            host.StartAsync()
        );
    }

    [Theory]
    [InlineData(10, 100)]
    [InlineData(3600, 1_000_000)]
    public void TheEndsOfTheRangesAreValid(int seconds, int limit) =>
        Assert.True(
            new WebhookQueueMetricsOptions
            {
                Interval = TimeSpan.FromSeconds(seconds),
                CountLimit = limit,
            }.IsValid()
        );

    private static async Task EmptyAsync(bool server)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(server);
        using var gauges = new Gauges(Sampler(fixture.Services));
        Assert.Empty(gauges.Read());
        await gauges.SampleAsync();
        Assert.Equal(
            new Dictionary<string, double>
            {
                [Deliveries + " state=due"] = 0,
                [Deliveries + " state=later"] = 0,
                [Deliveries + " state=leased"] = 0,
                [OldestDue] = 0,
                [Messages] = 0,
                [OldestMessage] = 0,
                [Subscriptions + " state=enabled"] = 0,
                [Subscriptions + " state=unverified"] = 0,
                [Subscriptions + " state=disabled reason=person"] = 0,
                [Subscriptions + " state=disabled reason=failing"] = 0,
                [Subscriptions + " state=disabled reason=gone"] = 0,
                [Subscriptions + " state=disabled reason=host"] = 0,
                [Subscriptions + " state=disabled reason=rejected"] = 0,
            },
            gauges.Read()
        );
        Assert.Equal(["outcome=complete"], gauges.Outcomes);
    }

    private static async Task StatesAsync(bool server)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(server);
        Guid subscription = await fixture.SubscribeAsync();
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        long minute = TimeSpan.TicksPerMinute;
        await AddAsync(
            fixture,
            // Due: one for 3 minutes, one right now, and one whose
            // dispatcher died, due for 7 minutes.
            Row(subscription, now - 3 * minute),
            Row(subscription, now),
            Row(subscription, now - 7 * minute, lease: now),
            // Waits for a retry.
            Row(subscription, now + 1),
            Row(subscription, now + 5 * minute),
            Row(subscription, now + 9 * minute),
            // In flight, due long before.
            Row(subscription, now - 60 * minute, lease: now + 1),
            // Ended, long ago.
            Row(subscription, 1, state: WebhookDeliveryState.Delivered),
            Row(subscription, 1, state: WebhookDeliveryState.Failed)
        );
        using var gauges = new Gauges(Sampler(fixture.Services));
        await gauges.SampleAsync();
        Dictionary<string, double> read = gauges.Read();
        Assert.Equal(3, read[Deliveries + " state=due"]);
        Assert.Equal(3, read[Deliveries + " state=later"]);
        Assert.Equal(1, read[Deliveries + " state=leased"]);
        Assert.Equal(420, read[OldestDue]);
    }

    private static async Task PausedAsync(bool server)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(server);
        Guid paused = await fixture.SubscribeAsync("dead");
        Guid disabled = await fixture.SubscribeAsync(
            "off",
            state: WebhookSubscriptionState.Disabled
        );
        Guid healthy = await fixture.SubscribeAsync("well");
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        long minute = TimeSpan.TicksPerMinute;
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            await context
                .Set<WebhookSubscriptionRecord>()
                .Where(row => row.Id == paused)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.PausedUntilUtcTicks,
                        (long?)(now + 60 * minute)
                    )
                );
        }
        // A message published during the pause is due at once, and no
        // dispatcher claims its delivery before the pause ends.
        await fixture.PublishAsync("dead");
        await fixture.Worker().FanOutAsync(default);
        fixture.Clock.Advance(TimeSpan.FromMinutes(50));
        now = fixture.Clock.GetUtcNow().UtcTicks;
        await AddAsync(
            fixture,
            Row(paused, now - 40 * minute, lease: now - minute),
            Row(disabled, now - 30 * minute),
            Row(healthy, now - 2 * minute)
        );
        using var gauges = new Gauges(Sampler(fixture.Services));
        await gauges.SampleAsync();
        Dictionary<string, double> read = gauges.Read();
        Assert.Equal(1, read[Deliveries + " state=due"]);
        Assert.Equal(3, read[Deliveries + " state=later"]);
        Assert.Equal(0, read[Deliveries + " state=leased"]);
        Assert.Equal(120, read[OldestDue]);
        // The gauge agrees with the dispatcher.
        Assert.Single(await fixture.Worker().ClaimAsync(default));
        // The pause is over: its deliveries are due since it ended, so the
        // oldest is the one another dispatcher took and left.
        fixture.Clock.Advance(TimeSpan.FromMinutes(10));
        await gauges.SampleAsync();
        read = gauges.Read();
        Assert.Equal(3, read[Deliveries + " state=due"]);
        Assert.Equal(1, read[Deliveries + " state=later"]);
        Assert.Equal(720, read[OldestDue]);
        fixture.Clock.Advance(TimeSpan.FromMinutes(20));
        await fixture.ReadAsync(context =>
            context
                .Set<WebhookDeliveryRecord>()
                .Where(row => row.SubscriptionId == healthy)
                .ExecuteDeleteAsync()
        );
        await gauges.SampleAsync();
        Assert.Equal(1200, gauges.Read()[OldestDue]);
    }

    private static async Task MessagesAsync(bool server)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(server);
        await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        fixture.Clock.Advance(TimeSpan.FromMinutes(4));
        await fixture.PublishAsync();
        await fixture.PublishAsync();
        string first = await fixture.ReadAsync(context =>
            context
                .Set<WebhookMessageRecord>()
                .OrderBy(row => row.CreatedUtcTicks)
                .Select(row => row.Id)
                .FirstAsync()
        );
        // A dispatcher that fans a message out, or that died doing it.
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            await context
                .Set<WebhookMessageRecord>()
                .Where(row => row.Id == first)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.State,
                        WebhookMessageState.FanningOut
                    )
                );
        }
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        using var gauges = new Gauges(Sampler(fixture.Services));
        await gauges.SampleAsync();
        Dictionary<string, double> read = gauges.Read();
        Assert.Equal(3, read[Messages]);
        Assert.Equal(300, read[OldestMessage]);
        Assert.Equal(0, read[Deliveries + " state=due"]);
        await fixture.Worker().FanOutAsync(default);
        await gauges.SampleAsync();
        read = gauges.Read();
        Assert.Equal(1, read[Messages]);
        Assert.Equal(2, read[Deliveries + " state=due"]);
        Assert.Equal(60, read[OldestDue]);
    }

    private static async Task SubscriptionsAsync(bool server)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(server);
        await fixture.SubscribeAsync("a");
        await fixture.SubscribeAsync("b");
        await fixture.SubscribeAsync(
            "a",
            state: WebhookSubscriptionState.Unverified
        );
        foreach (
            WebhookDisableReason reason in Enum.GetValues<WebhookDisableReason>()
        )
        {
            // One Person, two Failing, and so on.
            for (int count = 0; count <= (int)reason; count++)
            {
                Guid id = await fixture.SubscribeAsync(
                    "c",
                    state: WebhookSubscriptionState.Disabled
                );
                await using WebhookStoreFixture.WebhookContext context =
                    fixture.Open();
                await context
                    .Set<WebhookSubscriptionRecord>()
                    .Where(row => row.Id == id)
                    .ExecuteUpdateAsync(update =>
                        update.SetProperty(
                            row => row.DisabledReason,
                            (WebhookDisableReason?)reason
                        )
                    );
            }
        }
        using var gauges = new Gauges(Sampler(fixture.Services));
        await gauges.SampleAsync();
        Dictionary<string, double> read = gauges.Read();
        Assert.Equal(2, read[Subscriptions + " state=enabled"]);
        Assert.Equal(1, read[Subscriptions + " state=unverified"]);
        Assert.Equal(1, read[Subscriptions + " state=disabled reason=person"]);
        Assert.Equal(2, read[Subscriptions + " state=disabled reason=failing"]);
        Assert.Equal(3, read[Subscriptions + " state=disabled reason=gone"]);
        Assert.Equal(4, read[Subscriptions + " state=disabled reason=host"]);
        Assert.Equal(
            5,
            read[Subscriptions + " state=disabled reason=rejected"]
        );
    }

    private static async Task LimitAsync(bool server)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(
            server,
            options => options.CountLimit = 100
        );
        Guid subscription = await fixture.SubscribeAsync();
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        await AddAsync(
            fixture,
            [
                .. Enumerable
                    .Range(1, 130)
                    .Select(minutes =>
                        Row(
                            subscription,
                            now - minutes * TimeSpan.TicksPerMinute
                        )
                    ),
                .. Enumerable
                    .Range(1, 99)
                    .Select(minutes =>
                        Row(
                            subscription,
                            now + minutes * TimeSpan.TicksPerMinute
                        )
                    ),
            ]
        );
        using var gauges = new Gauges(Sampler(fixture.Services));
        await gauges.SampleAsync();
        Dictionary<string, double> read = gauges.Read();
        Assert.Equal(100, read[Deliveries + " state=due"]);
        Assert.Equal(99, read[Deliveries + " state=later"]);
        // The limit never touches the age.
        Assert.Equal(130 * 60, read[OldestDue]);
        Assert.Equal(["outcome=limited"], gauges.Outcomes);
    }

    private static Task<WebhookStoreFixture> CreateAsync(
        bool server = false,
        Action<WebhookQueueMetricsOptions>? configure = null,
        int databases = 1,
        IInterceptor[]? interceptors = null,
        bool catalog = false
    ) =>
        WebhookStoreFixture.CreateAsync(
            server,
            databases,
            extra: services =>
                services.AddTasselliWebhookQueueMetrics(configure),
            interceptors: interceptors,
            catalog: catalog
        );

    // Another process over the same database, with its own router.
    // The plan of a command the context sent, on its open connection.
    private static async Task<List<string>> ExplainAsync(
        DbContext context,
        string text,
        (string Name, object? Value)[] parameters
    )
    {
        await using DbCommand explain = context
            .Database.GetDbConnection()
            .CreateCommand();
#pragma warning disable CA2100 // The text EF Core sent a moment ago.
        explain.CommandText = "EXPLAIN QUERY PLAN " + text;
#pragma warning restore CA2100
        foreach ((string name, object? value) in parameters)
        {
            DbParameter parameter = explain.CreateParameter();
            parameter.ParameterName = name;
            parameter.Value = value;
            explain.Parameters.Add(parameter);
        }
        var plan = new List<string>();
        await using DbDataReader reader = await explain.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            plan.Add(reader.GetString(3));
        }
        return plan;
    }

    private static IHost Build(
        WebhookStoreFixture fixture,
        ITenantDatabaseRouter router
    ) =>
        fixture.BuildHost(extra: services =>
        {
            services.AddSingleton(router);
            services.AddTasselliWebhookQueueMetrics();
        });

    private static WebhookQueueSampler Sampler(IServiceProvider services) =>
        services.GetRequiredService<WebhookQueueSampler>();

    private static WebhookDeliveryRecord Row(
        Guid subscription,
        long due,
        long? lease = null,
        WebhookDeliveryState? state = null
    ) =>
        new()
        {
            Id = Guid.NewGuid(),
            MessageId = Guid.NewGuid().ToString("N"),
            SubscriptionId = subscription,
            Scope = "tenant",
            State = state
                ?? (
                    lease is null
                        ? WebhookDeliveryState.Pending
                        : WebhookDeliveryState.Leased
                ),
            CreatedUtcTicks = due,
            DueUtcTicks = due,
            AgeFromUtcTicks = due,
            LeaseExpiresUtcTicks = lease,
        };

    private static Task AddAsync(
        WebhookStoreFixture fixture,
        params WebhookDeliveryRecord[] rows
    ) => AddAsync(fixture, 0, rows);

    private static async Task AddAsync(
        WebhookStoreFixture fixture,
        short database,
        params WebhookDeliveryRecord[] rows
    )
    {
        await using WebhookStoreFixture.WebhookContext context = fixture.Open(
            database
        );
        context.AddRange(rows);
        await context.SaveChangesAsync();
    }

    private static async Task UntilAsync(Func<bool> condition)
    {
        using var guard = new CancellationTokenSource(Guard);
        while (!condition())
        {
            await Task.Delay(20, guard.Token);
        }
    }

    // Reads the instruments of one sampler; other tests share the meter name.
    private sealed class Gauges : IDisposable
    {
        private readonly MeterListener _listener = new();
        private readonly Dictionary<string, double> _read = [];
        private readonly ConcurrentQueue<string> _outcomes = new();
        private readonly WebhookQueueSampler _sampler;

        public string[] Outcomes => [.. _outcomes];

        public Gauges(WebhookQueueSampler sampler)
        {
            _sampler = sampler;
            _listener.InstrumentPublished = (instrument, listener) =>
            {
                if (ReferenceEquals(instrument.Meter, sampler.Meter))
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            };
            _listener.SetMeasurementEventCallback<long>(
                (instrument, value, tags, _) => Add(instrument, value, tags)
            );
            _listener.SetMeasurementEventCallback<double>(
                (instrument, value, tags, _) => Add(instrument, value, tags)
            );
            _listener.Start();
        }

        public async Task SampleAsync(
            short database = 0,
            CancellationToken cancellationToken = default
        ) =>
            Assert.False(
                await _sampler.SampleAsync(new(database), cancellationToken)
            );

        // A series reported twice fails here.
        public Dictionary<string, double> Read()
        {
            _read.Clear();
            _listener.RecordObservableInstruments();
            return new(_read);
        }

        public void Dispose() => _listener.Dispose();

        private void Add(
            Instrument instrument,
            double value,
            ReadOnlySpan<KeyValuePair<string, object?>> tags
        )
        {
            var texts = new List<string>();
            foreach (KeyValuePair<string, object?> tag in tags)
            {
                texts.Add(tag.Key + "=" + tag.Value);
            }
            if (instrument.Name == Samples)
            {
                _outcomes.Enqueue(string.Join(' ', texts));
                return;
            }
            _read.Add(string.Join(' ', texts.Prepend(instrument.Name)), value);
        }
    }

    private sealed class EmptyContext(DbContextOptions<EmptyContext> options)
        : DbContext(options);

    // Time that runs 600 times faster, so an hour lasts six seconds.
    private sealed class FastClock : TimeProvider
    {
        private readonly DateTimeOffset _start = System.GetUtcNow();

        public override DateTimeOffset GetUtcNow() =>
            _start + (System.GetUtcNow() - _start) * 600;

        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        ) =>
            base.CreateTimer(
                callback,
                state,
                dueTime > TimeSpan.Zero ? dueTime / 600 : dueTime,
                period
            );
    }

    private sealed class CommandLog : DbCommandInterceptor
    {
        public ConcurrentQueue<(
            string Text,
            (string Name, object? Value)[] Parameters
        )> Commands { get; } = new();

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            Commands.Enqueue(
                (
                    command.CommandText,
                    [
                        .. command
                            .Parameters.Cast<DbParameter>()
                            .Select(item => (item.ParameterName, item.Value)),
                    ]
                )
            );
            return ValueTask.FromResult(result);
        }
    }

    // Answers every query with one row and opens no connection.
    private sealed class FakeServer
        : DbCommandInterceptor,
            IDbConnectionInterceptor
    {
        public ConcurrentQueue<string> Texts { get; } = new();

        // The answer to a read; a gauge's without it.
        public Func<string, DataTable>? Answer { get; init; }

        public ValueTask<InterceptionResult> ConnectionOpeningAsync(
            DbConnection connection,
            ConnectionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default
        ) => ValueTask.FromResult(InterceptionResult.Suppress());

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            string text = command.CommandText;
            Texts.Enqueue(text);
            if (Answer is { } answer)
            {
                return ValueTask.FromResult(
                    InterceptionResult<DbDataReader>.SuppressWithResult(
                        answer(text).CreateDataReader()
                    )
                );
            }
            using var table = new DataTable();
            if (text.Contains("GROUP BY", StringComparison.Ordinal))
            {
                table.Columns.Add("State", typeof(int));
                table.Columns.Add("DisabledReason", typeof(int));
                table.Columns.Add("Count", typeof(int));
                table.Rows.Add(0, DBNull.Value, 1);
            }
            else if (
                text.Contains("COUNT(", StringComparison.OrdinalIgnoreCase)
            )
            {
                table.Columns.Add("Value", typeof(int));
                table.Rows.Add(1);
            }
            else
            {
                table.Columns.Add("Value", typeof(long));
                table.Rows.Add(1L);
            }
            return ValueTask.FromResult(
                InterceptionResult<DbDataReader>.SuppressWithResult(
                    table.CreateDataReader()
                )
            );
        }

        public override ValueTask<
            InterceptionResult<int>
        > NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            Texts.Enqueue(command.CommandText);
            return ValueTask.FromResult(
                InterceptionResult<int>.SuppressWithResult(1)
            );
        }
    }
}
