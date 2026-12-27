using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Scoping;
using Tasselli.Application.Usage;
using Tasselli.Infrastructure.Usage;
using Tasselli.Integrations.Tests;
using static Tasselli.Search.Tests.UsageHarness;

namespace Tasselli.Search.Tests;

// What only a database store can show: concurrent writers, the DDL, the
// parameter counts and a failing database.
public sealed class UsageStoreTests
{
    private static readonly string Subject = UsageKeys.SubjectKey(
        UsageHarness.Subject(1)
    );
    private static readonly string ScopeKey = UsageKeys.ScopeKey(
        UsageHarness.Scope()
    );
    private static readonly string TenantKey = UsageKeys.TenantKey("t-42");

    [Fact]
    public Task ABusyDatabaseAnswersUnavailableOnSqlite() =>
        BusyAsync(StoreKind.Sqlite);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ABusyDatabaseAnswersUnavailableOnTheTestServer() =>
        BusyAsync(StoreKind.Server);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ConcurrentWritesOfOneKeyFromTwoStoresLeaveOneRowAndAtMostOneLostCount()
    {
        await using UsageDatabase database = await UsageDatabase.CreateAsync(
            true
        );
        EfUsageStore<UsageContext> first = database.Store();
        EfUsageStore<UsageContext> second = database.Store();

        for (int round = 0; round < 20; round++)
        {
            string id = "k" + round;
            bool[] inserts = await Task.WhenAll(
                Task.Run(() =>
                    first.InsertAsync(Subject, ScopeKey, TenantKey, Row(id))
                ),
                Task.Run(() =>
                    second.InsertAsync(Subject, ScopeKey, TenantKey, Row(id))
                )
            );
            Assert.Equal([false, true], inserts.Order());

            // Two conditional updates on the counted instant: one wins.
            UsageCount count = new(2, 2, 1_209_600, 99);
            bool[] updates = await Task.WhenAll(
                Task.Run(() =>
                    first.UpdateAsync(
                        Subject,
                        ScopeKey,
                        new(UsageKind.Page, id),
                        1,
                        count,
                        99
                    )
                ),
                Task.Run(() =>
                    second.UpdateAsync(
                        Subject,
                        ScopeKey,
                        new(UsageKind.Page, id),
                        1,
                        count,
                        99
                    )
                )
            );
            Assert.Equal([false, true], updates.Order());
        }
        Assert.Equal(
            20,
            (
                await first.ListAsync(
                    Subject,
                    ScopeKey,
                    null,
                    UsageOrder.Rank,
                    0,
                    100
                )
            ).Count
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ConcurrentInsertsAtTheCapEndAtTheCapOnceTrimmed()
    {
        await using UsageDatabase database = await UsageDatabase.CreateAsync(
            true
        );
        EfUsageStore<UsageContext>[] stores =
        [
            database.Store(),
            database.Store(),
            database.Store(),
            database.Store(),
        ];

        await Task.WhenAll(
            stores.Select(
                (store, index) =>
                    Task.Run(async () =>
                    {
                        for (int row = 0; row < 30; row++)
                        {
                            await store.InsertAsync(
                                Subject,
                                ScopeKey,
                                TenantKey,
                                Row(
                                    "s" + index + "-" + row,
                                    row + 1,
                                    row + index
                                )
                            );
                            await store.TrimAsync(Subject, ScopeKey, 50);
                        }
                    })
            )
        );
        // The cap is approximate under concurrent inserts; one more trim
        // settles it.
        while (await stores[0].TrimAsync(Subject, ScopeKey, 50) > 0) { }

        Assert.Equal(
            50,
            (
                await stores[0]
                    .ListAsync(Subject, ScopeKey, null, UsageOrder.Rank, 0, 200)
            ).Count
        );
    }

    [Fact]
    public Task OneTrimEndsAtTheCapInMemory() =>
        TrimToTheCapAsync(new MemoryUsageStore());

    [Fact]
    public async Task OneTrimEndsAtTheCapOnSqlite()
    {
        await using UsageDatabase database = await UsageDatabase.CreateAsync(
            false
        );
        await TrimToTheCapAsync(database.Store());
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task OneTrimEndsAtTheCapOnTheTestServer()
    {
        await using UsageDatabase database = await UsageDatabase.CreateAsync(
            true
        );
        await TrimToTheCapAsync(database.Store());
    }

    // SQL Server picks a deadlock victim between two trims of one scope, and
    // the default execution strategy wraps its error.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ATrimTheDatabaseRefusesIsLeftToTheNextInsert(bool wrapped)
    {
        await using UsageDatabase database = await UsageDatabase.CreateAsync(
            false
        );
        EfUsageStore<UsageContext> store = database.Store();
        for (int row = 0; row < 3; row++)
        {
            await store.InsertAsync(
                Subject,
                ScopeKey,
                TenantKey,
                Row("s" + row, row + 1, row)
            );
        }
        var refused = new UsageDatabase.FaultInjector.Busy();
        database.Faults.Deletes = wrapped
            ? new InvalidOperationException("transient", refused)
            : refused;

        Assert.Equal(0, await store.TrimAsync(Subject, ScopeKey, 2));

        database.Faults.Deletes = null;
        // The reads before the delete can be the victim too.
        database.Faults.On = true;
        Assert.Equal(0, await store.TrimAsync(Subject, ScopeKey, 2));

        database.Faults.On = false;
        Assert.Equal(1, await store.TrimAsync(Subject, ScopeKey, 2));
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task TwoConcurrentSweepsDeleteEachRowOnce()
    {
        await using UsageDatabase database = await UsageDatabase.CreateAsync(
            true
        );
        EfUsageStore<UsageContext> first = database.Store();
        EfUsageStore<UsageContext> second = database.Store();
        for (int index = 0; index < 120; index++)
        {
            await first.InsertAsync(
                UsageKeys.SubjectKey(UsageHarness.Subject(index + 1)),
                ScopeKey,
                TenantKey,
                Row("p", 10)
            );
        }

        UsageSweepResult[] results = await Task.WhenAll(
            Task.Run(() =>
                first.SweepAsync(DateTimeOffset.FromUnixTimeSeconds(1), 10)
            ),
            Task.Run(() =>
                second.SweepAsync(new DateTimeOffset(10 + 1, TimeSpan.Zero), 10)
            )
        );

        Assert.Equal(120, results.Sum(result => result.Expired));
        await using UsageContext context = database.Open();
        Assert.Equal(0, await context.Set<UsageEntryRecord>().CountAsync());
    }

    [Fact]
    public Task TenantRemovalWalksPastOneBatchOfSubjectsOnSqlite() =>
        TenantRemovalAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task TenantRemovalWalksPastOneBatchOfSubjectsOnTheTestServer() =>
        TenantRemovalAsync(true);

    [Fact]
    public Task TheSweepKeepsEveryStatementUnderTheSqlServerParameterLimitOnSqlite() =>
        SweepParametersAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task TheSweepKeepsEveryStatementUnderTheSqlServerParameterLimitOnTheTestServer() =>
        SweepParametersAsync(true);

    [Fact]
    public async Task TheDdlHasNoFilteredIndexAndTheKeyIsUnderTheSqlServerLimit()
    {
        await using UsageDatabase database = await UsageDatabase.CreateAsync(
            false
        );
        await using UsageContext context = database.Open();
        string script = context.Database.GenerateCreateScript();

        string[] indexes =
        [
            .. script
                .Split(';')
                .Where(statement =>
                    statement.Contains(
                        "CREATE INDEX",
                        StringComparison.OrdinalIgnoreCase
                    )
                    || statement.Contains(
                        "CREATE UNIQUE INDEX",
                        StringComparison.OrdinalIgnoreCase
                    )
                ),
        ];
        Assert.Equal(6, indexes.Length);
        Assert.All(indexes, statement =>
            Assert.DoesNotContain(
                "WHERE",
                statement,
                StringComparison.OrdinalIgnoreCase
            )
        );
        Assert.Contains("usage_entries", script, StringComparison.Ordinal);
        Assert.Contains("usage_opt_outs", script, StringComparison.Ordinal);
        // 64 + 64 + 4 + 64 bytes of ASCII in the primary key, on the hex
        // item key and not the item id.
        Assert.Contains(
            "\"ItemKey\" TEXT NOT NULL",
            script,
            StringComparison.Ordinal
        );
        Assert.Matches(
            "PRIMARY KEY \\(\"SubjectKey\", \"ScopeKey\", \"Kind\", \"ItemKey\"\\)",
            script
        );
    }

    [Fact]
    public async Task AContextThatDoesNotMapTheTablesFailsTheStart()
    {
        ServiceCollection services = new();
        services.AddLogging();
        services.AddDbContextFactory<Unmapped>(options =>
            options.UseSqlite("Data Source=:memory:")
        );
        services.AddSingleton<IUsageItemResolver, ScriptedResolver>();
        services.AddTasselliUsage();
        services.AddTasselliUsageStore<Unmapped>();
        await using ServiceProvider provider = services.BuildServiceProvider();

        await Assert.ThrowsAsync<Microsoft.Extensions.Options.OptionsValidationException>(
            async () =>
            {
                foreach (
                    Microsoft.Extensions.Hosting.IHostedLifecycleService service in provider
                        .GetServices<Microsoft.Extensions.Hosting.IHostedService>()
                        .OfType<Microsoft.Extensions.Hosting.IHostedLifecycleService>()
                )
                {
                    await service.StartingAsync(default);
                }
                _ = provider
                    .GetRequiredService<Microsoft.Extensions.Options.IOptions<UsageOptions>>()
                    .Value;
            }
        );
    }

    [Fact]
    public async Task TheStartFailsWithoutAStoreOrAResolverAndAnInvalidOptionValue()
    {
        foreach (
            Action<IServiceCollection> setup in new Action<IServiceCollection>[]
            {
                services =>
                    services.AddSingleton<
                        IUsageItemResolver,
                        ScriptedResolver
                    >(),
                services => services.AddTasselliUsageMemoryStore(),
            }
        )
        {
            ServiceCollection services = new();
            services.AddLogging();
            services.AddTasselliUsage();
            setup(services);
            await using ServiceProvider provider =
                services.BuildServiceProvider();
            Microsoft.Extensions.Hosting.IHostedLifecycleService check =
                provider
                    .GetServices<Microsoft.Extensions.Hosting.IHostedService>()
                    .OfType<Microsoft.Extensions.Hosting.IHostedLifecycleService>()
                    .Single();

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                check.StartingAsync(default)
            );
        }

        foreach (
            Action<UsageOptions> change in new Action<UsageOptions>[]
            {
                o => o.HalfLife = TimeSpan.FromMinutes(59),
                o => o.CoalesceWindow = TimeSpan.FromSeconds(29),
                o => o.Retention = TimeSpan.FromDays(731),
                o => o.MaximumEntriesPerScope = 49,
                o => o.MaximumEventsPerBatch = 33,
                o => o.MaximumReadLimit = 51,
                o => o.MaximumScore = 9,
                o => o.KindWeights[UsageKind.Page] = 0.05,
                o => o.ResolverTimeout = TimeSpan.FromMilliseconds(99),
                o => o.WriteTimeout = TimeSpan.FromMilliseconds(999),
                o => o.ErasureRerunAfter = TimeSpan.FromSeconds(29),
                o => o.SweepInterval = TimeSpan.FromSeconds(59),
                // WriteTimeout plus 15 seconds must stay below the window.
                o =>
                {
                    o.WriteTimeout = TimeSpan.FromSeconds(10);
                    o.CoalesceWindow = TimeSpan.FromSeconds(30);
                    o.CoalesceWindow = TimeSpan.FromSeconds(25);
                },
            }
        )
        {
            UsageOptions options = new();
            change(options);
            Assert.False(options.IsValid());
        }
        Assert.True(new UsageOptions().IsValid());
    }

    [Fact]
    public void ANegativeTimeDeltaNeverRaisesAScore()
    {
        UsageRow row = new(
            UsageKind.Page,
            "a",
            4,
            1,
            1_209_600,
            1_000_000_000_000,
            1_000_000_000_000
        );

        UsageCount skewed = UsageFrecency.Count(
            row,
            row.CountedUtcTicks - TimeSpan.FromHours(1).Ticks,
            1,
            TimeSpan.FromDays(14),
            10_000
        );

        Assert.Equal(5.0, skewed.Score, 9);
    }

    [Fact]
    public void TheScoreIsCappedAtTheMaximum()
    {
        UsageRow row = new(UsageKind.Page, "a", 9.9, 1, 1_209_600, 100, 100);

        UsageCount capped = UsageFrecency.Count(
            row,
            100,
            10,
            TimeSpan.FromDays(14),
            10
        );

        Assert.Equal(10.0, capped.Score);
        Assert.Equal(
            Math.Log2(10) + UsageFrecency.Days(100) / 14.0,
            capped.Rank,
            9
        );
    }

    // More rows over the cap than one statement deletes.
    private static async Task TrimToTheCapAsync(IUsageStore store)
    {
        for (int row = 0; row < 80; row++)
        {
            await store.InsertAsync(
                Subject,
                ScopeKey,
                TenantKey,
                Row("t" + row, row + 1, row)
            );
        }

        Assert.Equal(75, await store.TrimAsync(Subject, ScopeKey, 5));

        IReadOnlyList<UsageRow> kept = await store.ListAsync(
            Subject,
            ScopeKey,
            null,
            UsageOrder.Rank,
            0,
            200
        );
        Assert.Equal(
            ["t79", "t78", "t77", "t76", "t75"],
            kept.Select(row => row.ItemId)
        );
        Assert.Equal(0, await store.TrimAsync(Subject, ScopeKey, 5));
    }

    private static UsageRow Row(string id, long counted = 1, double rank = 1) =>
        new(UsageKind.Page, id, 1, rank, 1_209_600, counted, counted);

    private static async Task BusyAsync(StoreKind kind)
    {
        await using UsageHarness h = await CreateAsync(kind);
        WorkScope scope = Scope();
        h.Resolver.Show(Page("a"));
        await h.RecordAsync(Caller(), scope, Page("a"));
        h.Database!.Faults.On = true;

        foreach (
            Func<Task> call in new Func<Task>[]
            {
                () => h.RecordAsync(Caller(), scope, Page("b")),
                () => h.FrequentAsync(Caller(), scope),
                () => h.RecentAsync(Caller(), scope),
                () =>
                    h.With(memory => memory.ForgetScopeAsync(Caller(), scope)),
                () =>
                    h.With(memory =>
                        memory.IsEnabledAsync(UsageHarness.Subject(1))
                    ),
                () => h.With(memory => memory.SetEnabledAsync(Caller(), false)),
            }
        )
        {
            UsageException error = await Assert.ThrowsAsync<UsageException>(
                call
            );
            Assert.Equal(UsageErrors.Unavailable, error.Code);
            Assert.IsType<Tasselli.Kernel.Common.UsageUnavailableError>(
                error.ClientError
            );
        }
        Assert.DoesNotContain(
            "database is locked",
            h.Logs.All,
            StringComparison.Ordinal
        );
        h.Database.Faults.On = false;
        Assert.Single(await h.RowsAsync(1, scope));
    }

    // 1,040 subjects take three batches; another tenant's rows stay.
    private static async Task TenantRemovalAsync(bool server)
    {
        await using UsageDatabase database = await UsageDatabase.CreateAsync(
            server
        );
        EfUsageStore<UsageContext> store = database.Store();
        string other = UsageKeys.TenantKey("t-99");
        for (int index = 0; index < 1_040; index++)
        {
            await store.InsertAsync(
                UsageKeys.SubjectKey(UsageHarness.Subject(index + 1)),
                ScopeKey,
                TenantKey,
                Row("p", 10)
            );
        }
        await store.InsertAsync(Subject, ScopeKey, other, Row("q", 10));
        database.Faults.Measure = true;

        int removed = await store.RemoveTenantAsync("t-42");

        Assert.Equal(1_040, removed);
        Assert.Equal(0, await store.RemoveTenantAsync("t-42"));
        await using UsageContext context = database.Open();
        UsageEntryRecord left = Assert.Single(
            await context.Set<UsageEntryRecord>().ToListAsync()
        );
        Assert.Equal(other, left.TenantKey);
        Assert.InRange(database.Faults.MostParameters, 1, 1_100);
    }

    private static async Task SweepParametersAsync(bool server)
    {
        await using UsageDatabase database = await UsageDatabase.CreateAsync(
            server
        );
        EfUsageStore<UsageContext> store = database.Store();
        for (int index = 0; index < 520; index++)
        {
            await store.InsertAsync(
                UsageKeys.SubjectKey(UsageHarness.Subject(index + 1)),
                ScopeKey,
                TenantKey,
                Row("p", 10)
            );
        }
        // A read of a full 32-key batch.
        await store.ReadAsync(
            Subject,
            ScopeKey,
            [
                .. Enumerable
                    .Range(0, 32)
                    .Select(n => new UsageKey(UsageKind.Page, "p" + n)),
            ]
        );
        database.Faults.Measure = true;

        UsageSweepResult result = await store.SweepAsync(
            new DateTimeOffset(100, TimeSpan.Zero),
            10
        );
        await store.RebuildRanksAsync(100, 10);
        await store.RemoveTenantAsync("t-42");
        // The pad of an IN list rounds up, so 500 ids stay near 500.
        int most = database.Faults.MostParameters;
        Assert.Equal(520, result.Expired);
        Assert.InRange(most, 1, 1_100);
    }

    private sealed class Unmapped(DbContextOptions<Unmapped> options)
        : DbContext(options);
}
