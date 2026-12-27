using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Tasselli.Tenancy;
using Xunit;

namespace Tasselli.Tests;

public sealed class DbContextHealthCheckTests
{
    private const string Reachable = "Data Source=:memory:";
    private const string Missing =
        "Data Source=/tasselli-missing/secret.db;Mode=ReadOnly";
    private static readonly TimeSpan Guard = TimeSpan.FromMinutes(1);

    [Theory]
    [InlineData("scoped")]
    [InlineData("factory")]
    [InlineData("pooled factory")]
    public async Task A_database_that_answers_is_healthy_and_ready(
        string registration
    )
    {
        HealthCheckRegistration? seen = null;

        HealthReportEntry entry = await CheckAsync(
            services => Add(services, registration, Reachable),
            seen: check => seen = check
        );

        Assert.Equal(HealthStatus.Healthy, entry.Status);
        Assert.Equal("tasselli-database:ModuleContext", seen!.Name);
        Assert.Equal(["ready"], seen.Tags);
        Assert.Equal(TimeSpan.FromSeconds(5), seen.Timeout);
    }

    [Theory]
    [InlineData(null, HealthStatus.Unhealthy)]
    [InlineData(HealthStatus.Degraded, HealthStatus.Degraded)]
    public async Task A_database_that_does_not_answer_gives_the_failure_status(
        HealthStatus? configured,
        HealthStatus expected
    )
    {
        HealthReportEntry entry = await CheckAsync(
            services => Add(services, "scoped", Missing),
            configured
        );

        Assert.Equal(expected, entry.Status);
        Assert.Equal(
            "The database is unreachable (no connection).",
            entry.Description
        );
        Assert.Null(entry.Exception);
    }

    [Fact]
    public async Task An_error_is_reported_without_its_message()
    {
        HealthReportEntry entry = await CheckAsync(services =>
            services.AddScoped<ModuleContext>(_ =>
                throw new InvalidOperationException("secret")
            )
        );

        Assert.Equal(HealthStatus.Unhealthy, entry.Status);
        Assert.Equal(
            "The database is unreachable (InvalidOperationException).",
            entry.Description
        );
        Assert.Null(entry.Exception);
    }

    // The driver does not look at the cancellation.
    [Fact]
    public async Task A_database_that_hangs_ends_with_the_timeout()
    {
        var hanging = new Hanging();
        try
        {
            HealthReportEntry entry = await CheckAsync(
                services =>
                    services.AddSingleton<IDbContextFactory<ModuleContext>>(
                        hanging
                    ),
                timeout: TimeSpan.FromMilliseconds(50)
            );

            Assert.Equal(HealthStatus.Unhealthy, entry.Status);
        }
        finally
        {
            hanging.Release.SetResult();
        }
    }

    private static void Add(
        IServiceCollection services,
        string registration,
        string connection
    )
    {
        switch (registration)
        {
            case "scoped":
                services.AddDbContext<ModuleContext>(options =>
                    options.UseSqlite(connection)
                );
                break;
            case "factory":
                services.AddDbContextFactory<ModuleContext>(options =>
                    options.UseSqlite(connection)
                );
                break;
            default:
                services.AddPooledDbContextFactory<ModuleContext>(options =>
                    options.UseSqlite(connection)
                );
                break;
        }
    }

    private static async Task<HealthReportEntry> CheckAsync(
        Action<IServiceCollection> database,
        HealthStatus? failureStatus = null,
        TimeSpan? timeout = null,
        Action<HealthCheckRegistration>? seen = null
    )
    {
        var services = new ServiceCollection();
        services.AddLogging();
        database(services);
        services
            .AddHealthChecks()
            .AddTasselliDbContext<ModuleContext>(
                failureStatus: failureStatus,
                timeout: timeout
            );
        await using ServiceProvider provider = services.BuildServiceProvider(
            validateScopes: true
        );
        HealthReport report = await provider
            .GetRequiredService<HealthCheckService>()
            .CheckHealthAsync(check =>
            {
                seen?.Invoke(check);
                return true;
            })
            .WaitAsync(Guard);
        return Assert.Single(report.Entries).Value;
    }

    private sealed class ModuleContext(DbContextOptions<ModuleContext> options)
        : DbContext(options);

    private sealed class Hanging : IDbContextFactory<ModuleContext>
    {
        public TaskCompletionSource Release { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public ModuleContext CreateDbContext() =>
            throw new NotSupportedException();

        public async Task<ModuleContext> CreateDbContextAsync(
            CancellationToken cancellationToken = default
        )
        {
            await Release.Task;
            throw new InvalidOperationException();
        }
    }
}
