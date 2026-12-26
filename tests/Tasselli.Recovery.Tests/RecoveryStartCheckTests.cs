using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Secrets;
using Tasselli.Recovery;
using Tasselli.Recovery.EntityFrameworkCore;
using Tasselli.Security.DataProtection;
using Tasselli.Tenancy;
using Tasselli.Tenancy.Catalog;
using Tasselli.Tenancy.Rows;

namespace Tasselli.Integrations.Tests;

// A real host over the database: it starts or it does not, and nothing of it
// ran when it does not.
public sealed class RecoveryStartCheckTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task No_service_starts_before_the_check(bool concurrently)
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync(generation: 0);
        using var worker = new Worker();
        IHost Build()
        {
            HostApplicationBuilder builder = Builder();
            // Registered first, so its StartAsync is the first one too.
            builder.Services.AddSingleton<IHostedService>(worker);
            builder.Services.Configure<HostOptions>(options =>
                options.ServicesStartConcurrently = concurrently
            );
            Add(builder, fixture.Services([]));
            return builder.Build();
        }
        using (IHost behind = Build())
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                behind.StartAsync()
            );
            await behind.StopAsync();
        }
        Assert.Equal(0, worker.Started);

        await fixture.Process([]).RunAsync(RecoveryFixture.Request());
        using IHost ready = Build();
        await ready.StartAsync();
        await ready.StopAsync();

        Assert.Equal(1, worker.Started);
    }

    [Fact]
    public Task The_first_processes_add_one_row() => First(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Postgres_the_first_processes_add_one_row() => First(true);

    // Both read no row, and the other one was faster.
    [Fact]
    public async Task A_process_that_is_second_checks_the_row_of_the_first()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        fixture.Commands.Writing = () =>
        {
            using RecoveryDb context = fixture.Open();
            context.Add(
                new RecoveryStateRecord { Environment = "test", Steps = "{}" }
            );
            context.SaveChanges();
        };

        await Assert.ThrowsAsync<InvalidOperationException>(
            fixture.Process([], options => options.Generation = 0).StartAsync
        );

        Assert.Equal("test", (await fixture.RowAsync())!.Environment);
    }

    [Fact]
    public async Task A_database_without_the_row_needs_the_recovery_above_the_generation_0()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();

        await Assert.ThrowsAsync<InvalidOperationException>(
            fixture.Process([]).StartAsync
        );

        Assert.Null(await fixture.RowAsync());
    }

    [Theory]
    [InlineData("lower", false)]
    [InlineData("equal", true)]
    [InlineData("higher", true)]
    [InlineData("another environment", false)]
    [InlineData("in progress", false)]
    [InlineData("missing step", false)]
    [InlineData("missing step of a store without its table", true)]
    [InlineData("no history", false)]
    [InlineData("says it has no history", true)]
    [InlineData("several databases", false)]
    [InlineData("one database", true)]
    [InlineData("two names", false)]
    [InlineData("no table", false)]
    [InlineData("no generation", false)]
    [InlineData("no environment", false)]
    public async Task The_host_starts_only_on_a_database_that_is_ready(
        string row,
        bool starts
    )
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync(
            row == "another environment" ? "test" : "production",
            row switch
            {
                "lower" => 0,
                "higher" => 2,
                _ => 1,
            },
            state =>
            {
                state.RunId = row == "in progress" ? Guid.NewGuid() : null;
                state.RestorePointUtcTicks = row.StartsWith(
                    "missing",
                    StringComparison.Ordinal
                )
                    ? RecoveryFixture.RestorePoint.UtcTicks
                    : null;
            }
        );
        if (row == "no table")
        {
            await using RecoveryDb context = fixture.Open();
            await context.Database.ExecuteSqlRawAsync(
                "DROP TABLE recovery_state"
            );
        }
        IServiceCollection services = fixture.Services(
            row == "two names"
                ? [new FakeStep("step"), new FakeStep("step")]
                :
                [
                    new FakeStep("step")
                    {
                        Applies =
                            row != "missing step of a store without its table",
                    },
                ],
            options =>
            {
                options.WithoutHistory = row == "says it has no history";
                options.Generation = row == "no generation" ? null : 1;
                options.Environment =
                    row == "no environment" ? "" : options.Environment;
            }
        );
        if (row is "no history" or "says it has no history")
        {
            services.RemoveAll<IRecoveryHistory>();
        }
        if (row == "several databases")
        {
            services.AddSingleton<ITenantDatabaseRouter>(
                new FakeTenantRouter(0)
            );
        }
        if (row == "one database")
        {
            services.AddTasselliSingleTenantDatabase<RecoveryDb>();
        }
        HostApplicationBuilder builder = Builder();
        using var worker = new Worker();
        builder.Services.AddSingleton<IHostedService>(worker);
        Add(builder, services);
        using IHost host = builder.Build();

        Exception? error = await Record.ExceptionAsync(() => host.StartAsync());
        await host.StopAsync();

        Assert.Equal(starts, error is null);
        Assert.Equal(starts ? 1 : 0, worker.Started);
        if (row is "no generation" or "no environment")
        {
            Assert.IsType<OptionsValidationException>(error);
        }
    }

    [Fact]
    public async Task A_higher_generation_leaves_a_warning()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync(generation: 2);
        var logger = new CountingLogger<RecoveryStartCheck>();
        IServiceCollection services = fixture.Services([]);
        services.AddSingleton<ILogger<RecoveryStartCheck>>(logger);

        await fixture.Build(services).StartAsync();

        Assert.Equal(1, logger.Warnings);
    }

    [Fact]
    public async Task A_database_that_does_not_answer_stops_the_start_and_the_run()
    {
        await using ServiceProvider process = new ServiceCollection()
            .AddLogging()
            .AddDbContextFactory<RecoveryDb>(options =>
                options.UseSqlite("Data Source=/none/none.db")
            )
            .AddTasselliRecovery<RecoveryDb>(options =>
            {
                options.Environment = "production";
                options.Generation = 0;
                options.WithoutHistory = true;
            })
            .BuildServiceProvider();

        await Assert.ThrowsAsync<InvalidOperationException>(process.StartAsync);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            process.RunAsync(RecoveryFixture.Request())
        );
    }

    [Fact]
    public async Task A_context_without_the_mapping_names_the_call_that_is_missing()
    {
        await using ServiceProvider process = new ServiceCollection()
            .AddLogging()
            .AddDbContextFactory<EmptyDb>(options =>
                options.UseSqlite("Data Source=/none/none.db")
            )
            .AddTasselliRecovery<EmptyDb>(options =>
            {
                options.Environment = "production";
                options.Generation = 0;
                options.WithoutHistory = true;
            })
            .BuildServiceProvider();

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(
                process.StartAsync
            );

        Assert.Contains("ApplyTasselliRecovery", error.Message);
    }

    // Its catalog has no tenant yet and lists the account database alone.
    [Fact]
    public async Task A_host_with_a_database_for_each_tenant_is_refused_before_its_first_tenant()
    {
        await using ServiceProvider process = new ServiceCollection()
            .AddLogging()
            .AddSingleton<ISecretProtector>(
                new DataProtectionSecretProtector(
                    new Microsoft.AspNetCore.DataProtection.EphemeralDataProtectionProvider()
                )
            )
            .AddDbContextFactory<AccountRecoveryDb>(options =>
                options.UseSqlite("Data Source=/none/none.db")
            )
            .AddTasselliTenantDatabases<AccountRecoveryDb, EmptyDb>(
                (options, connection) => options.UseSqlite(connection)
            )
            .AddTasselliRecovery<AccountRecoveryDb>(options =>
            {
                options.Environment = "production";
                options.Generation = 0;
                options.WithoutHistory = true;
            })
            .BuildServiceProvider();

        Exception[] errors =
        [
            await Assert.ThrowsAsync<InvalidOperationException>(
                process.StartAsync
            ),
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                process.RunAsync(RecoveryFixture.Request())
            ),
        ];

        Assert.All(errors, error =>
            Assert.StartsWith(
                "The recovery works on one database",
                error.Message
            )
        );
    }

    [Fact]
    public async Task A_host_with_the_rows_of_many_tenants_starts_and_recovers()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        HostApplicationBuilder builder = Builder();
        Add(
            builder,
            fixture
                .Services([], options => options.Generation = 0)
                .AddTasselliTenantRows<RecoveryDb>()
        );
        using (IHost host = builder.Build())
        {
            await host.StartAsync();
            await host.StopAsync();
        }
        ServiceProvider restored = fixture.Build(
            fixture.Services([]).AddTasselliTenantRows<RecoveryDb>()
        );

        RecoveryReport report = await restored.RunAsync(
            RecoveryFixture.Request()
        );

        Assert.True(report.Succeeded);
        await restored.StartAsync();
    }

    private static async Task First(bool server)
    {
        await using RecoveryFixture fixture = await RecoveryFixture.CreateAsync(
            server
        );
        ServiceProvider[] processes =
        [
            .. Enumerable
                .Range(0, 4)
                .Select(_ =>
                    fixture.Process([], options => options.Generation = 0)
                ),
        ];

        await Task.WhenAll(processes.Select(process => process.StartAsync()));

        RecoveryStateRecord row = (await fixture.RowAsync())!;
        Assert.Equal("production", row.Environment);
        Assert.Equal(0, row.Generation);
        Assert.Null(row.RestorePointUtcTicks);
        // A process of another environment finds the row of the first.
        await Assert.ThrowsAsync<InvalidOperationException>(
            fixture
                .Process([], options =>
                {
                    options.Environment = "test";
                    options.Generation = 0;
                })
                .StartAsync
        );
    }

    private static HostApplicationBuilder Builder() =>
        new(new HostApplicationBuilderSettings { DisableDefaults = true });

    private static void Add(
        HostApplicationBuilder builder,
        IServiceCollection services
    )
    {
        foreach (ServiceDescriptor service in services)
        {
            builder.Services.Add(service);
        }
    }

    private sealed class Worker : BackgroundService
    {
        private int _started;

        public int Started => Volatile.Read(ref _started);

        public override Task StartAsync(CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _started);
            return base.StartAsync(cancellationToken);
        }

        protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
            Task.CompletedTask;
    }

    private sealed class AccountRecoveryDb(
        DbContextOptions<AccountRecoveryDb> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyTasselliTenantCatalog();
            modelBuilder.ApplyTasselliRecovery();
        }
    }
}
