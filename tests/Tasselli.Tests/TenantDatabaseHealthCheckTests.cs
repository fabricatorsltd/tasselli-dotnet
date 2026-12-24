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
        // The first check pays for the start of EF Core, not the timed one.
        await CheckAsync(Router());

        // Database 2 stands for a driver that ignores the cancellation.
        var stuck = new TaskCompletionSource();
        HealthReportEntry entry = await CheckAsync(
            Router(hanging: [1], stuck: stuck.Task),
            timeout: TimeSpan.FromSeconds(5)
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

        HealthReportEntry entry = await CheckAsync(
            router,
            timeout: TimeSpan.FromMilliseconds(500)
        );

        Assert.Equal(HealthStatus.Unhealthy, entry.Status);
        Assert.Equal("timeout", entry.Data["database:0"]);
        Assert.Equal<short>([0], router.Opened);
    }

    [Fact]
    public async Task Databases_the_run_cannot_reach_are_not_unreachable()
    {
        await CheckAsync(Router());

        HealthReportEntry entry = await CheckAsync(
            Fleet(10, Timeout.InfiniteTimeSpan),
            timeout: TimeSpan.FromSeconds(2)
        );

        Assert.Equal(HealthStatus.Degraded, entry.Status);
        Assert.Equal(6, entry.Data["not-checked"]);
        Assert.Equal(4, entry.Data.Values.Count(value => value is "timeout"));
    }

    [Fact]
    public async Task A_fleet_too_large_for_one_run_stays_healthy()
    {
        await CheckAsync(Router());

        // None is started so late that the end of the run cuts it off.
        HealthReportEntry entry = await CheckAsync(
            Fleet(200, TimeSpan.FromMilliseconds(300)),
            timeout: TimeSpan.FromSeconds(5)
        );

        Assert.Equal(HealthStatus.Healthy, entry.Status);
        Assert.Equal(["not-checked"], entry.Data.Keys);
        Assert.InRange((int)entry.Data["not-checked"], 1, 199);
    }

    [Fact]
    public async Task Each_run_goes_on_after_the_databases_of_the_last_one()
    {
        await CheckAsync(Router());
        FakeTenantRouter router = Fleet(10, Timeout.InfiniteTimeSpan);
        await using ServiceProvider provider = Services(
            router,
            timeout: TimeSpan.FromSeconds(3)
        );
        HealthCheckService checks =
            provider.GetRequiredService<HealthCheckService>();

        // Four databases hang until the end of each run.
        var runs = new List<short[]>();
        for (int run = 0; run < 3; run++)
        {
            int before = router.Openings.Count;
            HealthReport report = await checks
                .CheckHealthAsync()
                .WaitAsync(TimeSpan.FromMinutes(2));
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
        await CheckAsync(Router());
        FakeTenantRouter router = Fleet(8, Timeout.InfiniteTimeSpan);
        await using ServiceProvider provider = Services(
            router,
            timeout: TimeSpan.FromSeconds(3)
        );
        HealthCheckService checks =
            provider.GetRequiredService<HealthCheckService>();

        await Task.WhenAll(checks.CheckHealthAsync(), checks.CheckHealthAsync())
            .WaitAsync(TimeSpan.FromMinutes(2));
        int before = router.Openings.Count;
        await checks.CheckHealthAsync().WaitAsync(TimeSpan.FromMinutes(2));

        Assert.Equal<short>(
            [1, 1, 2, 2, 3, 3, 4, 4],
            router.Opened.Take(before).Where(index => index != 0).Order()
        );
        Assert.Equal<short>(
            [5, 6, 7, 8],
            router.Opened.Skip(before).Where(index => index != 0).Order()
        );
    }

    // The account database and so many tenants, each one slow to open.
    private static FakeTenantRouter Fleet(int tenants, TimeSpan delay) =>
        new([.. Enumerable.Range(0, tenants + 1).Select(index => (short)index)])
        {
            Open = async (database, _, cancellationToken) =>
            {
                if (database.Index != 0)
                {
                    await Task.Delay(delay, cancellationToken);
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

    private static async Task<HealthReportEntry> CheckAsync(
        FakeTenantRouter router,
        bool accountOnly = false,
        HealthStatus? failureStatus = null,
        TimeSpan? timeout = null,
        List<string>? tags = null
    )
    {
        await using ServiceProvider provider = Services(
            router,
            accountOnly,
            failureStatus,
            timeout
        );
        HealthReport report = await provider
            .GetRequiredService<HealthCheckService>()
            .CheckHealthAsync()
            .WaitAsync(TimeSpan.FromMinutes(2));
        HealthReportEntry entry = report.Entries["tasselli-databases"];
        tags?.AddRange(entry.Tags);
        return entry;
    }

    private static ServiceProvider Services(
        FakeTenantRouter router,
        bool accountOnly = false,
        HealthStatus? failureStatus = null,
        TimeSpan? timeout = null
    )
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<ITenantDatabaseRouter>(router);
        services
            .AddHealthChecks()
            .AddTasselliDatabases(
                accountOnly: accountOnly,
                failureStatus: failureStatus,
                timeout: timeout ?? TimeSpan.FromMinutes(1)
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
