using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Tenancy;
using Tasselli.Tenancy.Catalog;

namespace Tasselli.Integrations.Tests;

// The health check over the catalog router (RFC 0017, Health checks).
public sealed class CatalogHealthCheckTests
{
    private static readonly TimeSpan Stale = TimeSpan.FromMinutes(6);

    [Fact]
    public Task A_probe_checks_every_listed_tenant_and_reads_no_catalog() =>
        ListedAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_probe_checks_every_listed_tenant_and_reads_no_catalog_on_the_test_server() =>
        ListedAsync(server: true);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_catalog_that_cannot_be_read_degrades_and_then_fails(
        bool accountOnly
    )
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        var catalog = new CatalogLogin(fixture);
        IHost host = await catalog.StartAsync();
        catalog.Fail();
        Assert.False(await host.Catalog().TryReadAsync());
        int tenants = fixture.Tenants.Opened;

        HealthReportEntry young = await CheckAsync(host, accountOnly);

        Assert.Equal(HealthStatus.Degraded, young.Status);
        Assert.Equal("unread", young.Data["catalog"]);
        Assert.Single(young.Data);
        Assert.Equal(accountOnly, fixture.Tenants.Opened == tenants);

        fixture.Clock.Advance(Stale);
        HealthReportEntry old = await CheckAsync(host, accountOnly);

        Assert.Equal(HealthStatus.Unhealthy, old.Status);
        Assert.DoesNotContain(
            "secret",
            old.Description,
            StringComparison.Ordinal
        );

        catalog.Gate.Before = null;
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        Assert.True(await host.Catalog().TryReadAsync());
        HealthReportEntry back = await CheckAsync(host, accountOnly);

        Assert.Equal(HealthStatus.Healthy, back.Status);
        Assert.Empty(back.Data);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task An_account_database_that_is_down_is_unhealthy(
        bool accountOnly
    )
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        IHost host = await fixture.StartAsync();
        File.Delete(
            new SqliteConnectionStringBuilder(
                fixture.AccountConnection
            ).DataSource
        );

        HealthReportEntry entry = await CheckAsync(host, accountOnly);

        Assert.Equal(HealthStatus.Unhealthy, entry.Status);
        Assert.Equal("unreachable", entry.Data["database:0"]);
    }

    [Fact]
    public async Task Every_fault_is_named_by_index_and_only_degrades()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync();
        short identity = await fixture.AddAsync("identity", identity: row =>
            row.InstanceId = Guid.NewGuid()
        );
        short schema = await fixture.AddAsync("schema");
        short unreachable = await fixture.AddAsync("unreachable");
        short credential = await fixture.AddAsync("credential");
        short good = await fixture.AddAsync("good", identity: row =>
            row.SchemaVersion = 2
        );
        foreach (string tenant in new[] { "identity", "unreachable" })
        {
            await using TenantDb database = fixture.PlainTenant(tenant);
            await database
                .Set<TenantIdentityRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.SchemaVersion, 2)
                );
        }
        await fixture.ReplaceAsync("unreachable", fixture.Unreachable());
        await fixture.ChangeAsync(async account =>
            (
                await account
                    .Set<TenantApplicationConnectionRecord>()
                    .SingleAsync(row => row.Index == credential)
            ).Sealed = "not sealed"
        );
        IHost host = await fixture.StartAsync(options =>
            options.RequiredSchemaVersion = 2
        );

        HealthReportEntry entry = await CheckAsync(host);

        Assert.Equal(HealthStatus.Degraded, entry.Status);
        Assert.Equal(
            new Dictionary<string, object>
            {
                [$"database:{identity}"] = "identity",
                [$"database:{schema}"] = "schema",
                [$"database:{unreachable}"] = "unreachable",
                [$"database:{credential}"] = "credential",
            }.OrderBy(pair => pair.Key, StringComparer.Ordinal),
            entry.Data.OrderBy(pair => pair.Key, StringComparer.Ordinal)
        );
        Assert.DoesNotContain($"database:{good}", entry.Data.Keys);
        Assert.Equal("Unreachable tenant databases: 4.", entry.Description);
        Assert.Null(entry.Exception);
    }

    [Fact]
    public async Task A_tenant_database_that_never_answers_is_a_timeout()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync();
        short hanging = await fixture.AddAsync("hanging");
        IHost host = await fixture.StartAsync();
        // Only the limit of the run can end it.
        host
            .Services.GetRequiredService<TenantDatabases<TenantDb>>()
            .CheckLimit = TimeSpan.FromHours(1);
        var clock = new StepClock();
        fixture.Tenants.Before = (_, cancellationToken) =>
        {
            // The run ends while the database is still opening.
            clock.Advance(TimeSpan.FromHours(1));
            return Task.Delay(Timeout.Infinite, cancellationToken);
        };

        HealthReportEntry entry = await CheckAsync(host, clock: clock);

        Assert.Equal(HealthStatus.Degraded, entry.Status);
        KeyValuePair<string, object> fault = Assert.Single(entry.Data);
        Assert.Equal($"database:{hanging}", fault.Key);
        Assert.Equal("timeout", fault.Value);
    }

    [Fact]
    public async Task Every_tenant_database_down_keeps_the_instance_in_rotation()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a",
            "b"
        );
        IHost host = await fixture.StartAsync();
        fixture.Tenants.Before = (_, _) => throw new IOException("secret");

        HealthReportEntry entry = await CheckAsync(host);

        Assert.Equal(HealthStatus.Degraded, entry.Status);
        Assert.Equal(["unreachable", "unreachable"], entry.Data.Values);
    }

    private static async Task ListedAsync(bool server)
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            server,
            "a",
            "b"
        );
        await fixture.AddAsync("c", TenantState.Suspended);
        await fixture.AddAsync("d", TenantState.Retired);
        var catalog = new CatalogLogin(fixture);
        IHost host = await catalog.StartAsync();
        int reads = catalog.Gate.Opened;
        int tenants = fixture.Tenants.Opened;

        HealthReportEntry entry = await CheckAsync(host);

        Assert.Equal(HealthStatus.Healthy, entry.Status);
        Assert.Empty(entry.Data);
        Assert.Equal(reads, catalog.Gate.Opened);
        // The suspended one is connected to as well, the retired one is not.
        Assert.True(fixture.Tenants.Opened >= tenants + 3);
        Assert.DoesNotContain(fixture.Logs, line =>
            line.Level >= LogLevel.Error
        );
    }

    private static async Task<HealthReportEntry> CheckAsync(
        IHost host,
        bool accountOnly = false,
        TimeProvider? clock = null
    )
    {
        var check = new TenantDatabaseHealthCheck(
            host.Router(),
            accountOnly,
            new(),
            clock ?? TimeProvider.System
        );
        var context = new HealthCheckContext
        {
            Registration = new(
                "tasselli-databases",
                check,
                null,
                null,
                TimeSpan.FromHours(1)
            ),
        };
        HealthCheckResult result = await check
            .CheckHealthAsync(context)
            .WaitAsync(TimeSpan.FromMinutes(1));
        return new(
            result.Status,
            result.Description,
            TimeSpan.Zero,
            result.Exception,
            result.Data
        );
    }

    // The catalog through a login of its own, so that it can fail while the
    // account database answers.
    private sealed class CatalogLogin(CatalogFixture fixture)
    {
        public ConnectionGate Gate { get; } = new();

        public void Fail() =>
            Gate.Before = (_, _) =>
                throw new IOException("Host=db;Password=secret");

        public Task<IHost> StartAsync() =>
            fixture.StartAsync(options =>
                options.CatalogContextFactory = _ => new Factory(fixture, Gate)
            );

        private sealed class Factory(
            CatalogFixture fixture,
            ConnectionGate gate
        ) : IDbContextFactory<AccountDb>
        {
            public AccountDb CreateDbContext()
            {
                var options = new DbContextOptionsBuilder<AccountDb>();
                fixture.Use(options, fixture.AccountConnection);
                return new(options.AddInterceptors(gate).Options);
            }
        }
    }
}
