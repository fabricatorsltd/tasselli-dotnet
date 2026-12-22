using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using Microsoft.Data.SqlClient;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Npgsql;
using Tasselli.Infrastructure.Persistence;

namespace Tasselli.Integrations.Tests;

public sealed class ConnectionLimitCheckTests
{
    private const string Host = "Host=postgres.invalid;Database=app";

    [Theory]
    [InlineData("Host=x", 100)]
    [InlineData("Host=x;Maximum Pool Size=20", 20)]
    [InlineData("Host=x;MaxPoolSize=20", 20)]
    [InlineData("Host=x;Pooling=false", null)]
    public void ReadsTheNpgsqlPoolLimit(string text, int? expected)
    {
        using var connection = new NpgsqlConnection(text);
        Assert.Equal(expected, ConnectionLimitCheck.PoolLimit(connection));
    }

    [Theory]
    [InlineData("Server=x", 100)]
    [InlineData("Server=x;Max Pool Size=20", 20)]
    [InlineData("Server=x;Pooling=false", null)]
    public void ReadsTheSqlClientPoolLimit(string text, int? expected)
    {
        using var connection = new SqlConnection(text);
        Assert.Equal(expected, ConnectionLimitCheck.PoolLimit(connection));
    }

    [Fact]
    public void SqliteHasNoPoolLimit()
    {
        using var connection = new SqliteConnection("Data Source=:memory:");
        Assert.Null(ConnectionLimitCheck.PoolLimit(connection));
    }

    [Theory]
    [InlineData(50, false)]
    [InlineData(49, true)]
    public async Task CountsInstancesAndTheReserve(int limit, bool warns)
    {
        List<Entry> log = await CheckAsync(
            options =>
            {
                options.Instances = 2;
                options.ReservedConnections = 10;
                options.ServerConnectionLimit = limit;
            },
            Host + ";Maximum Pool Size=20;Password=hidden-value"
        );

        Assert.Equal(warns, log.Any(entry => entry.Level == LogLevel.Warning));
        if (warns)
        {
            string text = Assert.Single(log).Text;
            Assert.Contains(
                "need 50 connections",
                text,
                StringComparison.Ordinal
            );
            Assert.DoesNotContain(
                "hidden-value",
                text,
                StringComparison.Ordinal
            );
        }
    }

    [Theory]
    // The same connection string shares one pool, another account has its own.
    [InlineData("Username=app", false)]
    [InlineData("Username=sealer", true)]
    public async Task CountsOnePoolForEachConnectionString(
        string account,
        bool warns
    )
    {
        List<Entry> log = await CheckAsync(
            options =>
            {
                options.ReservedConnections = 0;
                options.ServerConnectionLimit = 30;
            },
            Host + ";Maximum Pool Size=20;Username=app",
            Host + ";Maximum Pool Size=20;" + account
        );

        Assert.Equal(warns, log.Any(entry => entry.Level == LogLevel.Warning));
    }

    [Fact]
    public async Task ComparesEachServerAlone()
    {
        List<Entry> log = await CheckAsync(
            options =>
            {
                options.ReservedConnections = 0;
                options.ServerConnectionLimit = 30;
            },
            "Host=one.invalid;Maximum Pool Size=20",
            "Host=two.invalid;Maximum Pool Size=20"
        );

        Assert.Empty(log);
    }

    [Fact]
    public async Task ListsOfHostsAreSeparateServersWithTheirNames()
    {
        List<Entry> log = await CheckAsync(
            options =>
            {
                options.ReservedConnections = 0;
                options.ServerConnectionLimit = 19;
            },
            "Host=a.invalid,b.invalid;Maximum Pool Size=20",
            "Host=c.invalid,d.invalid;Maximum Pool Size=20"
        );

        Assert.Equal(2, log.Count);
        Assert.Contains(
            "20 connections on a.invalid,b.invalid",
            log[0].Text,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "20 connections on c.invalid,d.invalid",
            log[1].Text,
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData("Maximum Pool Size=20", 20)]
    [InlineData("Server=x", null)]
    public void ReadsABuilderThatAnswersText(string text, int? expected)
    {
        using var connection = new TextConnection(text);
        Assert.Equal(expected, ConnectionLimitCheck.PoolLimit(connection));
    }

    [Fact]
    public async Task UsesTheRegisteredFactoryAndGoesOnAfterAFailingOne()
    {
        var log = new List<Entry>();
        var services = new ServiceCollection();
        services.AddSingleton<ILogger<ConnectionLimitCheck>>(
            new ListLogger(log)
        );
        services.AddDbContextFactory<AppContext>(options =>
            options.UseNpgsql(Host + ";Maximum Pool Size=20")
        );
        services.AddTasselliConnectionLimitCheck<UnregisteredContext>();
        services.AddTasselliConnectionLimitCheck<AppContext>(options =>
            options.ServerConnectionLimit = 20
        );
        await using ServiceProvider provider = services.BuildServiceProvider(
            validateScopes: true
        );

        await CheckAsync(provider);

        Assert.Equal(2, log.Count);
        Assert.Contains(
            nameof(UnregisteredContext),
            log[0].Text,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "need 30 connections",
            log[1].Text,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AnotherProviderNeedsTheLimitFromTheHost()
    {
        var log = new List<Entry>();
        ServiceProvider services = Services(log, null, options =>
            options.UseSqlServer("Server=sql.invalid")
        );
        await using (services)
        {
            await CheckAsync(services);
        }

        Entry entry = Assert.Single(log);
        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.Contains(
            "ServerConnectionLimit",
            entry.Text,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AnUnreachableServerDoesNotStopTheHost()
    {
        var log = new List<Entry>();
        ServiceProvider services = Services(log, null, options =>
            options.UseNpgsql("Host=127.0.0.1;Port=1;Timeout=2")
        );
        await using (services)
        {
            var service = (BackgroundService)
                Assert.Single(services.GetServices<IHostedService>());
            await service.StartAsync(CancellationToken.None);
            await service.ExecuteTask!.WaitAsync(TimeSpan.FromSeconds(60));
        }

        Entry entry = Assert.Single(log);
        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.Contains(
            "could not be checked",
            entry.Text,
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData(0, 0, null)]
    [InlineData(1, -1, null)]
    [InlineData(1, 0, 0)]
    public void RefusesInvalidOptions(int instances, int reserved, int? limit)
    {
        using ServiceProvider services = Services(
            [],
            options =>
            {
                options.Instances = instances;
                options.ReservedConnections = reserved;
                options.ServerConnectionLimit = limit;
            },
            options => options.UseNpgsql(Host)
        );

        Assert.Throws<OptionsValidationException>(() =>
            services
                .GetRequiredService<IOptions<ConnectionLimitOptions>>()
                .Value
        );
    }

    [PostgresFact]
    [Trait("Category", "Postgres")]
    public async Task ReadsTheLimitOfAPostgreSqlServer()
    {
        if (TestServer.UsesSqlServer)
        {
            return;
        }
        int limit;
        await using (var connection = new NpgsqlConnection(TestServer.Postgres))
        {
            await connection.OpenAsync();
            await using NpgsqlCommand command = connection.CreateCommand();
            command.CommandText =
                "select sum(case name when 'max_connections' then setting::int else -setting::int end)::int from pg_settings where name in ('max_connections', 'superuser_reserved_connections', 'reserved_connections')";
            limit = (int)(await command.ExecuteScalarAsync())!;
        }
        foreach (
            (int pool, bool warns) in new[]
            {
                (limit, false),
                (limit + 1, true),
            }
        )
        {
            string text = new NpgsqlConnectionStringBuilder(TestServer.Postgres)
            {
                MaxPoolSize = pool,
            }.ConnectionString;
            await using var source = NpgsqlDataSource.Create(text);
            foreach (
                Action<DbContextOptionsBuilder> use in new Action<DbContextOptionsBuilder>[]
                {
                    options => options.UseNpgsql(text),
                    options => options.UseNpgsql(source),
                    options =>
                        options.UseNpgsql(text, npgsql =>
                            npgsql.EnableRetryOnFailure()
                        ),
                }
            )
            {
                var log = new List<Entry>();
                await using ServiceProvider services = Services(
                    log,
                    options => options.ReservedConnections = 0,
                    use
                );
                await CheckAsync(services);
                Assert.Equal(warns ? 1 : 0, log.Count);
                Assert.All(log, entry =>
                    Assert.Contains(
                        $"accepts {limit}.",
                        entry.Text,
                        StringComparison.Ordinal
                    )
                );
            }
        }
    }

    [PostgresFact]
    [Trait("Category", "Postgres")]
    public async Task ReadsTheLimitThroughADataSourceOfTheContainer()
    {
        if (TestServer.UsesSqlServer)
        {
            return;
        }
        var log = new List<Entry>();
        var services = new ServiceCollection();
        services.AddSingleton<ILogger<ConnectionLimitCheck>>(
            new ListLogger(log)
        );
        services.AddSingleton(_ =>
            NpgsqlDataSource.Create(TestServer.Postgres!)
        );
        services.AddDbContextFactory<AppContext>(options =>
            options.UseNpgsql()
        );
        services.AddTasselliConnectionLimitCheck<AppContext>(options =>
            options.Instances = 1000
        );
        await using ServiceProvider provider = services.BuildServiceProvider(
            validateScopes: true
        );

        await CheckAsync(provider);

        Assert.Contains(
            "the server accepts",
            Assert.Single(log).Text,
            StringComparison.Ordinal
        );
    }

    private static async Task<List<Entry>> CheckAsync(
        Action<ConnectionLimitOptions> configure,
        params string[] connections
    )
    {
        var log = new List<Entry>();
        ServiceProvider services = Services(
            log,
            configure,
            [
                .. connections.Select<string, Action<DbContextOptionsBuilder>>(
                    text => options => options.UseNpgsql(text)
                ),
            ]
        );
        await using (services)
        {
            await CheckAsync(services);
        }
        return log;
    }

    private static Task CheckAsync(ServiceProvider services) =>
        Assert
            .IsType<ConnectionLimitCheck>(
                Assert.Single(services.GetServices<IHostedService>())
            )
            .CheckAsync(CancellationToken.None);

    private static ServiceProvider Services(
        List<Entry> log,
        Action<ConnectionLimitOptions>? configure,
        params Action<DbContextOptionsBuilder>[] contexts
    )
    {
        var services = new ServiceCollection();
        services.AddSingleton<ILogger<ConnectionLimitCheck>>(
            new ListLogger(log)
        );
        foreach (Action<DbContextOptionsBuilder> use in contexts)
        {
            services.AddTasselliConnectionLimitCheck(
                configure,
                _ => new Factory(use)
            );
        }
        return services.BuildServiceProvider();
    }

    private sealed class AppContext(DbContextOptions<AppContext> options)
        : DbContext(options);

    private sealed class UnregisteredContext(
        DbContextOptions<UnregisteredContext> options
    ) : DbContext(options);

    // A provider whose builder keeps every value as text and has no default.
    private sealed class TextConnection(string text) : DbConnection
    {
        [AllowNull]
        public override string ConnectionString { get; set; } = text;

        public override string Database => "";

        public override string DataSource => "";

        public override string ServerVersion => "";

        public override ConnectionState State => ConnectionState.Closed;

        protected override DbProviderFactory DbProviderFactory { get; } =
            new TextFactory();

        public override void ChangeDatabase(string databaseName) { }

        public override void Close() { }

        public override void Open() { }

        protected override DbTransaction BeginDbTransaction(
            IsolationLevel isolationLevel
        ) => throw new NotSupportedException();

        protected override DbCommand CreateDbCommand() =>
            throw new NotSupportedException();
    }

    private sealed class TextFactory : DbProviderFactory
    {
        public override DbConnectionStringBuilder CreateConnectionStringBuilder() =>
            [];
    }

    private sealed class Factory(Action<DbContextOptionsBuilder> use)
        : IDbContextFactory<AppContext>
    {
        public AppContext CreateDbContext()
        {
            var options = new DbContextOptionsBuilder<AppContext>();
            use(options);
            return new AppContext(options.Options);
        }
    }

    private sealed record Entry(LogLevel Level, string Text);

    private sealed class ListLogger(List<Entry> log)
        : ILogger<ConnectionLimitCheck>
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        ) => log.Add(new Entry(logLevel, formatter(state, exception)));
    }
}
