using System.Runtime.CompilerServices;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Tasselli.Tenancy;
using Xunit;

namespace Tasselli.Tests;

public sealed class TenantDatabaseHealthCheckTests
{
    [Fact]
    public async Task Reachable_databases_are_healthy_and_the_check_is_ready()
    {
        var router = new Router();
        var tags = new List<string>();

        HealthReportEntry entry = await CheckAsync(router, tags: tags);

        Assert.Equal(HealthStatus.Healthy, entry.Status);
        Assert.Empty(entry.Data);
        Assert.Equal(["ready"], tags);
        Assert.Equal<short>([0, 1, 2], [.. router.Opened.Order()]);
        Assert.All(router.Access, access =>
            Assert.Equal(TenantDatabaseAccess.Application, access)
        );
    }

    [Fact]
    public async Task A_tenant_database_that_is_down_only_degrades()
    {
        var router = new Router { Down = [2], Throwing = [1] };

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
            new Router { Down = [0] },
            failureStatus: configured
        );

        Assert.Equal(expected, entry.Status);
        Assert.Equal("The account database is unreachable.", entry.Description);
    }

    [Fact]
    public async Task Account_only_opens_no_tenant_database()
    {
        var router = new Router { Down = [1, 2], ListFails = true };

        HealthReportEntry entry = await CheckAsync(router, accountOnly: true);

        Assert.Equal(HealthStatus.Healthy, entry.Status);
        Assert.Equal<short>([0], router.Opened);
    }

    [Fact]
    public async Task A_router_that_cannot_list_is_unhealthy_without_its_message()
    {
        HealthReportEntry entry = await CheckAsync(
            new Router { ListFails = true }
        );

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
        await CheckAsync(new Router());

        // Database 2 stands for a driver that ignores the cancellation.
        var stuck = new TaskCompletionSource();
        HealthReportEntry entry = await CheckAsync(
            new Router { Hanging = [1], Stuck = stuck.Task },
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
        var router = new Router { Hanging = [0] };

        HealthReportEntry entry = await CheckAsync(
            router,
            timeout: TimeSpan.FromMilliseconds(500)
        );

        Assert.Equal(HealthStatus.Unhealthy, entry.Status);
        Assert.Equal("timeout", entry.Data["database:0"]);
        Assert.Equal<short>([0], router.Opened);
    }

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
        Router router,
        bool accountOnly = false,
        HealthStatus? failureStatus = null,
        TimeSpan? timeout = null,
        List<string>? tags = null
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
        await using ServiceProvider provider = services.BuildServiceProvider(
            validateScopes: true
        );
        HealthReport report = await provider
            .GetRequiredService<HealthCheckService>()
            .CheckHealthAsync()
            .WaitAsync(TimeSpan.FromMinutes(2));
        HealthReportEntry entry = report.Entries["tasselli-databases"];
        tags?.AddRange(entry.Tags);
        return entry;
    }

    private sealed class EmptyContext(DbContextOptions<EmptyContext> options)
        : DbContext(options);

    private sealed class Router : ITenantDatabaseRouter
    {
        private readonly Lock _gate = new();

        public short[] Down { get; init; } = [];

        public short[] Throwing { get; init; } = [];

        public short[] Hanging { get; init; } = [];

        public Task Stuck { get; init; } = Task.CompletedTask;

        public bool ListFails { get; init; }

        public List<short> Opened { get; } = [];

        public List<TenantDatabaseAccess> Access { get; } = [];

        public TenantDatabase AccountDatabase { get; } = new(0);

        public ValueTask<TenantDatabase?> ForScopeAsync(
            string scope,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public ValueTask<TenantDatabase?> ForIndexAsync(
            short index,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public async IAsyncEnumerable<TenantDatabase> AllAsync(
            [EnumeratorCancellation] CancellationToken cancellationToken
        )
        {
            await Task.CompletedTask;
            if (ListFails)
            {
                throw new InvalidOperationException("secret");
            }
            for (short index = 0; index < 3; index++)
            {
                yield return new TenantDatabase(index);
            }
        }

        public ValueTask<short?> IndexOfAsync(
            DbContext context,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public async ValueTask<DbContext> OpenAsync(
            TenantDatabase database,
            TenantDatabaseAccess access,
            CancellationToken cancellationToken
        )
        {
            lock (_gate)
            {
                Opened.Add(database.Index);
                Access.Add(access);
            }
            if (Hanging.Contains(database.Index))
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }
            if (database.Index == 2)
            {
                await Stuck;
            }
            if (Throwing.Contains(database.Index))
            {
                throw new InvalidOperationException("secret");
            }
            string source = Down.Contains(database.Index)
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
        }
    }
}
