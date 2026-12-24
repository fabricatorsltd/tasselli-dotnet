using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Tasselli.Integrations.Tests;
using Tasselli.Tenancy;
using Xunit;

namespace Tasselli.Tests;

public sealed class TenantDatabaseHealthCheckTests
{
    private static readonly TimeSpan Guard = TimeSpan.FromMinutes(1);

    // A run of the check ends at minute 48 of the timeout of an hour.
    private static readonly TimeSpan RunLimit = TimeSpan.FromMinutes(48);

    [Fact]
    public async Task Reachable_databases_are_healthy_and_the_check_is_ready()
    {
        FakeTenantRouter router = Router();
        var tags = new List<string>();

        HealthReportEntry entry = await CheckAsync(router, tags: tags);

        Assert.Equal(HealthStatus.Healthy, entry.Status);
        Assert.Empty(entry.Data);
        Assert.Equal(["ready"], tags);
        Assert.Equal<short>([0, 1, 2], [.. router.Opened.Order()]);
        Assert.All(router.Openings, opening =>
            Assert.Equal(TenantDatabaseAccess.Application, opening.Access)
        );
    }

    [Fact]
    public async Task The_list_of_the_check_is_the_snapshot()
    {
        FakeTenantRouter router = Router();

        HealthReportEntry entry = await CheckAsync(router);

        Assert.Equal(HealthStatus.Healthy, entry.Status);
        Assert.Equal<short>([0, 1, 2], [.. router.Opened.Order()]);
        Assert.Equal(0, router.Listings);
    }

    [Fact]
    public async Task A_tenant_database_that_is_down_only_degrades()
    {
        FakeTenantRouter router = Router(down: [2], throwing: [1]);

        HealthReportEntry entry = await CheckAsync(router);

        Assert.Equal(HealthStatus.Degraded, entry.Status);
        Assert.Equal(
            ["database:1", "database:2"],
            entry.Data.Keys.Order(StringComparer.Ordinal)
        );
        Assert.Equal(
            nameof(InvalidOperationException),
            entry.Data["database:1"]
        );
        Assert.Equal("unreachable", entry.Data["database:2"]);
        Assert.DoesNotContain(
            "secret",
            entry.Description,
            StringComparison.Ordinal
        );
        Assert.Null(entry.Exception);
    }

    [Theory]
    [InlineData(null, HealthStatus.Unhealthy)]
    [InlineData(HealthStatus.Degraded, HealthStatus.Degraded)]
    public async Task An_account_database_that_is_down_gives_the_failure_status(
        HealthStatus? configured,
        HealthStatus expected
    )
    {
        HealthReportEntry entry = await CheckAsync(
            Router(down: [0]),
            failureStatus: configured
        );

        Assert.Equal(expected, entry.Status);
        Assert.Equal("The account database is unreachable.", entry.Description);
    }

    [Fact]
    public async Task Account_only_opens_no_tenant_database()
    {
        FakeTenantRouter router = Router(down: [1, 2], listFails: true);

        HealthReportEntry entry = await CheckAsync(router, accountOnly: true);

        Assert.Equal(HealthStatus.Healthy, entry.Status);
        Assert.Equal<short>([0], router.Opened);
    }

    [Fact]
    public async Task A_router_that_cannot_list_is_unhealthy_without_its_message()
    {
        HealthReportEntry entry = await CheckAsync(Router(listFails: true));

        Assert.Equal(HealthStatus.Unhealthy, entry.Status);
        Assert.Contains(
            nameof(InvalidOperationException),
            entry.Description,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            "secret",
            entry.Description,
            StringComparison.Ordinal
        );
        Assert.Null(entry.Exception);
    }

    [Fact]
    public async Task A_tenant_database_that_never_answers_only_degrades()
    {
        // Database 2 stands for a driver that ignores the cancellation.
        var stuck = new TaskCompletionSource();
        HealthReportEntry entry = await HangingAsync(
            Router(hanging: [1], stuck: stuck.Task),
            openings: 3
        );
        stuck.SetResult();

        Assert.Equal(HealthStatus.Degraded, entry.Status);
        Assert.Equal("timeout", entry.Data["database:1"]);
        Assert.Equal("timeout", entry.Data["database:2"]);
    }

    [Fact]
    public async Task An_account_database_that_never_answers_is_unhealthy()
    {
        FakeTenantRouter router = Router(hanging: [0]);

        HealthReportEntry entry = await HangingAsync(router, openings: 1);

        Assert.Equal(HealthStatus.Unhealthy, entry.Status);
        Assert.Equal("timeout", entry.Data["database:0"]);
        Assert.Equal<short>([0], router.Opened);
    }

    [Fact]
    public async Task Databases_the_run_cannot_reach_are_not_unreachable()
    {
        // The answer it got before the end of the run stays.
        FakeTenantRouter router = Fleet(10);
        router.Broken.Add(1);

        HealthReportEntry entry = await HangingAsync(router, openings: 5);

        Assert.Equal(HealthStatus.Degraded, entry.Status);
        Assert.Equal(5, entry.Data["not-checked"]);
        Assert.Equal(4, entry.Data.Values.Count(value => value is "timeout"));
        Assert.Equal(
            nameof(InvalidOperationException),
            entry.Data["database:1"]
        );
    }

    [Fact]
    public async Task A_fleet_too_large_for_one_run_stays_healthy()
    {
        // Every tenant database that opens takes two minutes of the run.
        var clock = new StepClock();
        FakeTenantRouter router = Fleet(200, () =>
            clock.Advance(TimeSpan.FromMinutes(2))
        );

        HealthReportEntry entry = await CheckAsync(router, clock: clock);

        // The last ones start before minute 36, up to four at once, and none so
        // late that the end of the run cuts it off.
        Assert.Equal(HealthStatus.Healthy, entry.Status);
        Assert.Equal(["not-checked"], entry.Data.Keys);
        Assert.InRange((int)entry.Data["not-checked"], 179, 182);
    }

    [Fact]
    public async Task Each_run_goes_on_after_the_databases_of_the_last_one()
    {
        FakeTenantRouter router = Fleet(10);
        var clock = new StepClock();
        await using ServiceProvider provider = Services(router, clock: clock);
        HealthCheckService checks =
            provider.GetRequiredService<HealthCheckService>();

        // Four databases hang until the end of each run.
        var runs = new List<short[]>();
        for (int run = 0; run < 3; run++)
        {
            int before = router.Openings.Count;
            Task<HealthReport> check = checks.CheckHealthAsync();
            await EndRunAsync(router, before + 5, clock);
            HealthReport report = await check.WaitAsync(Guard);
            Assert.Equal(
                6,
                report.Entries["tasselli-databases"].Data["not-checked"]
            );
            runs.Add([
                .. router
                    .Opened.Skip(before)
                    .Where(index => index != 0)
                    .Order(),
            ]);
        }

        Assert.Equal<short>([1, 2, 3, 4], runs[0]);
        Assert.Equal<short>([5, 6, 7, 8], runs[1]);
        Assert.Equal<short>([1, 2, 9, 10], runs[2]);
    }

    // Two probes at once start the same databases, and the next one goes on
    // after them, not after twice as many.
    [Fact]
    public async Task Runs_at_the_same_time_skip_no_database()
    {
        FakeTenantRouter router = Fleet(8);
        var clock = new StepClock();
        await using ServiceProvider provider = Services(router, clock: clock);
        HealthCheckService checks =
            provider.GetRequiredService<HealthCheckService>();

        Task both = Task.WhenAll(
            checks.CheckHealthAsync(),
            checks.CheckHealthAsync()
        );
        await EndRunAsync(router, 10, clock);
        await both.WaitAsync(Guard);
        int before = router.Openings.Count;
        Task next = checks.CheckHealthAsync();
        await EndRunAsync(router, before + 5, clock);
        await next.WaitAsync(Guard);

        Assert.Equal<short>(
            [1, 1, 2, 2, 3, 3, 4, 4],
            router.Opened.Take(before).Where(index => index != 0).Order()
        );
        Assert.Equal<short>(
            [5, 6, 7, 8],
            router.Opened.Skip(before).Where(index => index != 0).Order()
        );
    }

    // The account database and so many tenants, which call opening and answer,
    // or never answer without one.
    private static FakeTenantRouter Fleet(
        int tenants,
        Action? opening = null
    ) =>
        new([.. Enumerable.Range(0, tenants + 1).Select(index => (short)index)])
        {
            Open = async (database, _, cancellationToken) =>
            {
                if (database.Index != 0 && opening is null)
                {
                    await Task.Delay(Timeout.Infinite, cancellationToken);
                }
                else if (database.Index != 0)
                {
                    opening!();
                }
                return new EmptyContext(
                    new DbContextOptionsBuilder<EmptyContext>()
                        .UseSqlite("Data Source=:memory:")
                        .Options
                );
            },
        };

    [Fact]
    public async Task The_single_database_router_is_checked()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddDbContextFactory<EmptyContext>(options =>
            options.UseSqlite("Data Source=:memory:")
        );
        services.AddTasselliSingleTenantDatabase<EmptyContext>();
        services
            .AddHealthChecks()
            .AddTasselliDatabases(timeout: TimeSpan.FromMinutes(1));
        await using ServiceProvider provider = services.BuildServiceProvider(
            validateScopes: true
        );

        HealthReport report = await provider
            .GetRequiredService<HealthCheckService>()
            .CheckHealthAsync();

        Assert.Equal(HealthStatus.Healthy, report.Status);
    }

    // Runs one check and ends it once so many databases were opened, the ones
    // that hang among them.
    private static async Task<HealthReportEntry> HangingAsync(
        FakeTenantRouter router,
        int openings
    )
    {
        var clock = new StepClock();
        Task<HealthReportEntry> check = CheckAsync(router, clock: clock);
        await EndRunAsync(router, openings, clock);
        return await check;
    }

    private static async Task EndRunAsync(
        FakeTenantRouter router,
        int openings,
        StepClock clock
    )
    {
        using var guard = new CancellationTokenSource(Guard);
        while (router.Openings.Count < openings)
        {
            await Task.Delay(5, guard.Token);
        }
        clock.Advance(RunLimit);
    }

    private static async Task<HealthReportEntry> CheckAsync(
        FakeTenantRouter router,
        bool accountOnly = false,
        HealthStatus? failureStatus = null,
        TimeProvider? clock = null,
        List<string>? tags = null
    )
    {
        await using ServiceProvider provider = Services(
            router,
            accountOnly,
            failureStatus,
            clock
        );
        HealthReport report = await provider
            .GetRequiredService<HealthCheckService>()
            .CheckHealthAsync()
            .WaitAsync(Guard);
        HealthReportEntry entry = report.Entries["tasselli-databases"];
        tags?.AddRange(entry.Tags);
        return entry;
    }

    private static ServiceProvider Services(
        FakeTenantRouter router,
        bool accountOnly = false,
        HealthStatus? failureStatus = null,
        TimeProvider? clock = null
    )
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<ITenantDatabaseRouter>(router);
        if (clock is not null)
        {
            services.AddSingleton(clock);
        }
        services
            .AddHealthChecks()
            .AddTasselliDatabases(
                accountOnly: accountOnly,
                failureStatus: failureStatus,
                timeout: TimeSpan.FromHours(1)
            );
        return services.BuildServiceProvider(validateScopes: true);
    }

    private sealed class EmptyContext(DbContextOptions<EmptyContext> options)
        : DbContext(options);

    // Databases 0 to 2.
    private static FakeTenantRouter Router(
        short[]? down = null,
        short[]? throwing = null,
        short[]? hanging = null,
        Task? stuck = null,
        bool listFails = false
    ) =>
        new(0, 1, 2)
        {
            Knows = _ => throw new NotSupportedException(),
            List = listFails
                ? _ => throw new InvalidOperationException("secret")
                : null,
            Open = async (database, _, cancellationToken) =>
            {
                if (hanging?.Contains(database.Index) == true)
                {
                    await Task.Delay(Timeout.Infinite, cancellationToken);
                }
                if (database.Index == 2 && stuck is not null)
                {
                    await stuck;
                }
                if (throwing?.Contains(database.Index) == true)
                {
                    throw new InvalidOperationException("secret");
                }
                string source =
                    down?.Contains(database.Index) == true
                        ? Path.Combine(
                            Path.GetTempPath(),
                            Guid.NewGuid().ToString("N"),
                            "missing.db"
                        )
                        : ":memory:";
                return new EmptyContext(
                    new DbContextOptionsBuilder<EmptyContext>()
                        .UseSqlite(
                            new SqliteConnectionStringBuilder
                            {
                                DataSource = source,
                            }.ConnectionString
                        )
                        .Options
                );
            },
        };
}
