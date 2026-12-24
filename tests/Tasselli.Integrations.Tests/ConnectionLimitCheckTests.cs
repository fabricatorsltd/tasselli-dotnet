using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text;
using System.Threading.Channels;
using Microsoft.Data.SqlClient;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Npgsql;
using Tasselli.Infrastructure.Persistence;
using Tasselli.Tenancy;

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
            "Server=c.invalid,d.invalid;Maximum Pool Size=20"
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

    [Fact]
    public async Task ServerNamesIgnoreTheCase()
    {
        List<Entry> log = await CheckAsync(
            options =>
            {
                options.ReservedConnections = 0;
                options.ServerConnectionLimit = 39;
            },
            "Host=one.invalid;Maximum Pool Size=20",
            "Host=ONE.invalid;Maximum Pool Size=20;Username=other"
        );

        Assert.Contains(
            "need 40 connections",
            Assert.Single(log).Text,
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

    [Theory]
    [InlineData(59, false)]
    [InlineData(60, true)]
    [InlineData(1440, true)]
    [InlineData(1441, false)]
    public void RefusesAnIntervalOutOfRange(int unit, bool valid)
    {
        // Seconds below one minute, minutes above.
        TimeSpan interval =
            unit <= 60
                ? TimeSpan.FromSeconds(unit)
                : TimeSpan.FromMinutes(unit);
        Assert.Equal(
            valid,
            new ConnectionLimitOptions { Interval = interval }.IsValid()
        );
    }

    [Fact]
    public async Task ComparesTheTenantDatabasesWithTheirOwnServer()
    {
        var log = new List<Entry>();
        await using ServiceProvider services = Tenants(
            log,
            new TenantRouter(
                Tenant("one", "a"),
                Tenant("one", "b"),
                Tenant("one", "c"),
                Tenant("two", "d")
            ),
            options =>
            {
                options.Instances = 2;
                options.ServerConnectionLimit = 129;
            }
        );

        await CheckAsync(services);

        Entry entry = Assert.Single(log);
        Assert.Equal(LogLevel.Warning, entry.Level);
        foreach (
            string part in new[]
            {
                "3 tenant databases",
                "one.invalid",
                "130 connections",
                "2 instances x 60 per instance, plus 10 reserved",
                "accepts 129",
                "maximum pool size",
                "ServerConnectionLimit",
            }
        )
        {
            Assert.Contains(part, entry.Text, StringComparison.Ordinal);
        }
        foreach (string part in new[] { "hidden", "tenant-", "app-user" })
        {
            Assert.DoesNotContain(part, entry.Text, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData(40, false)]
    [InlineData(39, true)]
    public async Task ASharedConnectionStringCountsOnce(int limit, bool warns)
    {
        // The registered context and two tenants share one pool.
        string shared = Tenant("one", "shared");
        var log = new List<Entry>();
        await using ServiceProvider services = Tenants(
            log,
            new TenantRouter(shared, shared, Tenant("one", "own")),
            options =>
            {
                options.ReservedConnections = 0;
                options.ServerConnectionLimit = limit;
            },
            extra: services =>
                services.AddTasselliConnectionLimitCheck(
                    contextFactory: _ => new Factory(options =>
                        options.UseNpgsql(shared)
                    )
                )
        );

        await CheckAsync(services);

        Assert.Equal(warns ? 1 : 0, log.Count);
        Assert.All(log, entry =>
            Assert.Contains(
                "3 tenant databases",
                entry.Text,
                StringComparison.Ordinal
            )
        );
    }

    [Theory]
    [InlineData(null, 20)]
    [InlineData(TenantDatabaseAccess.Sealer, 40)]
    [InlineData(TenantDatabaseAccess.Retention, 40)]
    public async Task CountsTheRolesTheFeaturesDeclare(
        TenantDatabaseAccess? declared,
        int needed
    )
    {
        var log = new List<Entry>();
        var router = new TenantRouter(Tenant("one", "a"))
        {
            Open = (_, access, text, _) =>
                ValueTask.FromResult<DbContext>(
                    Context(text + ";Application Name=" + access)
                ),
        };
        await using ServiceProvider services = Tenants(
            log,
            router,
            options =>
            {
                options.ReservedConnections = 0;
                options.ServerConnectionLimit = 1;
            },
            extra: services =>
            {
                if (declared is { } access)
                {
                    services.RequireTenantDatabaseAccess(access);
                }
            }
        );

        await CheckAsync(services);

        Assert.Contains(
            $"need {needed} connections",
            Assert.Single(log).Text,
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData(typeof(InvalidOperationException))]
    [InlineData(typeof(NotSupportedException))]
    [InlineData(typeof(ObjectDisposedException))]
    public async Task ADeclaredRoleThatDoesNotOpenIsReported(Type error)
    {
        var log = new List<Entry>();
        var router = new TenantRouter(Tenant("one", "a"), Tenant("one", "b"))
        {
            Open = (database, access, text, _) =>
                access == TenantDatabaseAccess.Application
                || database.Index == 0
                    ? ValueTask.FromResult<DbContext>(Context(text))
                    : throw (Exception)
                        Activator.CreateInstance(error, "hidden")!,
        };
        await using ServiceProvider services = Tenants(
            log,
            router,
            options => options.ServerConnectionLimit = 50,
            extra: services =>
                services.RequireTenantDatabaseAccess(
                    TenantDatabaseAccess.Sealer
                )
        );

        await CheckAsync(services);

        Entry entry = Assert.Single(log);
        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.Contains(
            $"1 of 2 tenant databases, because the router did not open them ({error.Name})",
            entry.Text,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task StuckAndFailingDatabasesDoNotStopTheOthers()
    {
        using var release = new ManualResetEventSlim();
        var late = new TaskCompletionSource();
        var disposed = new TaskCompletionSource();
        using var stuck = new CountdownEvent(4);
        var log = new List<Entry>();
        var clock = new StepClock();
        // Four databases that ignore the token hold every slot of the walk.
        var router = new TenantRouter(
            Tenant("one", "blocked"),
            Tenant("one", "late"),
            Tenant("one", "late"),
            Tenant("one", "late"),
            Tenant("one", "failing"),
            Tenant("one", "a"),
            Tenant("one", "b")
        )
        {
            Open = async (database, _, text, _) =>
            {
                switch (database.Index)
                {
                    case 0:
                        stuck.Signal();
                        release.Wait(
                            TimeSpan.FromMinutes(2),
                            CancellationToken.None
                        );
                        break;
                    case < 4:
                        stuck.Signal();
                        await late.Task;
                        break;
                    case 4:
                        throw new KeyNotFoundException("tenant-failing");
                }
                return Context(
                    text,
                    database.Index == 1 ? disposed.SetResult : null
                );
            },
        };
        await using ServiceProvider services = Tenants(
            log,
            router,
            options =>
            {
                options.ReservedConnections = 0;
                options.ServerConnectionLimit = 39;
            },
            clock
        );

        Task check = Registered(services).CheckAsync(CancellationToken.None);
        Assert.True(await Task.Run(() => stuck.Wait(TimeSpan.FromMinutes(1))));
        for (int count = 0; count < 4; count++)
        {
            (await clock.NextAsync(ConnectionLimitCheck.OpenTimeout))();
        }
        await check.WaitAsync(TimeSpan.FromMinutes(1));

        Assert.Equal(2, log.Count);
        Assert.Contains(
            "5 of 7 tenant databases, because the router did not open them (KeyNotFoundException, timeout)",
            log[0].Text,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "2 tenant databases",
            log[1].Text,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "need 40 connections",
            log[1].Text,
            StringComparison.Ordinal
        );
        // A context that arrives too late is still disposed.
        release.Set();
        late.SetResult();
        await disposed.Task.WaitAsync(TimeSpan.FromMinutes(1));
    }

    [Fact]
    public async Task ADatabaseThatIsStillOpeningIsNotOpenedAgain()
    {
        var reached = new TaskCompletionSource();
        var late = new TaskCompletionSource();
        var disposed = new TaskCompletionSource();
        int opens = 0;
        var log = new List<Entry>();
        var clock = new StepClock();
        var router = new TenantRouter(Tenant("one", "a"))
        {
            Open = async (_, _, text, _) =>
            {
                Interlocked.Increment(ref opens);
                reached.TrySetResult();
                await late.Task;
                return Context(text, () => disposed.TrySetResult());
            },
        };
        await using ServiceProvider services = Tenants(
            log,
            router,
            options => options.ServerConnectionLimit = 1,
            clock
        );

        Task check = Registered(services).CheckAsync(CancellationToken.None);
        await reached.Task.WaitAsync(TimeSpan.FromMinutes(1));
        (await clock.NextAsync(ConnectionLimitCheck.OpenTimeout))();
        await check.WaitAsync(TimeSpan.FromMinutes(1));
        await CheckAsync(services).WaitAsync(TimeSpan.FromMinutes(1));

        Assert.Equal(1, opens);
        Assert.Contains(
            "1 of 1 tenant databases, because the router did not open them (timeout)",
            Assert.Single(log).Text,
            StringComparison.Ordinal
        );

        late.SetResult();
        await disposed.Task.WaitAsync(TimeSpan.FromMinutes(1));
        // The open ends just after it has disposed its context.
        for (int count = 0; count < 600 && log.Count == 1; count++)
        {
            await CheckAsync(services).WaitAsync(TimeSpan.FromMinutes(1));
            await Task.Delay(100);
        }
        Assert.Equal(2, opens);
        Assert.Contains(
            "need 30 connections",
            log[1].Text,
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheWholeWalkIsBounded(bool listing)
    {
        var never = new TaskCompletionSource();
        var reached = new TaskCompletionSource();
        var log = new List<Entry>();
        var clock = new StepClock();
        var router = new TenantRouter([
            .. Enumerable.Repeat(Tenant("one", "a"), 9),
        ])
        {
            List = async () =>
            {
                if (listing)
                {
                    reached.TrySetResult();
                    await never.Task;
                }
            },
            Open = async (_, _, text, _) =>
            {
                reached.TrySetResult();
                await never.Task;
                return Context(text);
            },
        };
        await using ServiceProvider services = Tenants(
            log,
            router,
            options =>
            {
                options.ReservedConnections = 0;
                options.ServerConnectionLimit = 19;
            },
            clock,
            services =>
                services.AddTasselliConnectionLimitCheck(
                    contextFactory: _ => new Factory(options =>
                        options.UseNpgsql(Tenant("one", "account"))
                    )
                )
        );

        Task check = Registered(services).CheckAsync(CancellationToken.None);
        await reached.Task.WaitAsync(TimeSpan.FromMinutes(1));
        (await clock.NextAsync(ConnectionLimitCheck.WalkTimeout))();
        await check.WaitAsync(TimeSpan.FromMinutes(1));

        // The registered context is still compared.
        Assert.Equal(2, log.Count);
        Assert.Contains(
            listing
                ? "limit of the tenant databases could not be checked (timeout)"
                : "9 of 9 tenant databases, because the router did not open them (timeout)",
            log[0].Text,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "need 20 connections",
            log[1].Text,
            StringComparison.Ordinal
        );
        never.SetResult();
    }

    [Fact]
    public async Task AFailingListDoesNotStopTheCheck()
    {
        var log = new List<Entry>();
        var router = new TenantRouter
        {
            List = () => throw new KeyNotFoundException("tenant-catalog"),
        };
        await using ServiceProvider services = Tenants(log, router, _ => { });

        await CheckAsync(services);

        Assert.Equal(
            "The connection limit of the tenant databases could not be checked (KeyNotFoundException).",
            Assert.Single(log).Text
        );
    }

    [Fact]
    public async Task TenantsWithoutAPoolAreReportedOnce()
    {
        var log = new List<Entry>();
        var router = new TenantRouter("one", "two", "three")
        {
            Open = (_, _, text, _) =>
                ValueTask.FromResult<DbContext>(
                    new AppContext(
                        new DbContextOptionsBuilder<AppContext>()
                            .UseSqlite("Data Source=" + text)
                            .Options
                    )
                ),
        };
        await using ServiceProvider services = Tenants(log, router, _ => { });

        await CheckAsync(services);

        Entry entry = Assert.Single(log);
        Assert.Equal(LogLevel.Information, entry.Level);
        Assert.Contains(
            "Sqlite contexts of 3 of 3 tenant databases",
            entry.Text,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task WithoutTheTenantRegistrationTheRouterIsNotUsed()
    {
        var log = new List<Entry>();
        var router = new TenantRouter(Tenant("one", "a"), Tenant("one", "b"));
        var services = new ServiceCollection();
        services.AddSingleton<ILogger<ConnectionLimitCheck>>(
            new ListLogger(log)
        );
        services.AddSingleton<ITenantDatabaseRouter>(router);
        services.AddTasselliConnectionLimitCheck(
            options =>
            {
                options.ReservedConnections = 0;
                options.ServerConnectionLimit = 20;
            },
            _ => new Factory(options =>
                options.UseNpgsql(Tenant("one", "account"))
            )
        );
        await using ServiceProvider provider = services.BuildServiceProvider();

        await CheckAsync(provider);

        Assert.Empty(log);
        Assert.Equal(0, router.Listings);
    }

    [Fact]
    public void TheTenantRegistrationNeedsARouter()
    {
        var services = new ServiceCollection();
        services.AddTasselliTenantConnectionLimitCheck();
        using ServiceProvider provider = services.BuildServiceProvider();

        OptionsValidationException error =
            Assert.Throws<OptionsValidationException>(() =>
                provider
                    .GetRequiredService<IOptions<ConnectionLimitOptions>>()
                    .Value
            );
        Assert.Contains(
            nameof(ITenantDatabaseRouter),
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ARepeatedCheckLogsOnlyWhatChanged()
    {
        var log = new List<Entry>();
        var clock = new StepClock();
        var router = new TenantRouter(Tenant("one", "a"), Tenant("one", "b"));
        var interval = TimeSpan.FromMinutes(10);
        await using ServiceProvider services = Tenants(
            log,
            router,
            options =>
            {
                options.Interval = interval;
                options.ReservedConnections = 0;
                options.ServerConnectionLimit = 39;
            },
            clock
        );
        var service = (BackgroundService)
            Assert.Single(services.GetServices<IHostedService>());
        await service.StartAsync(CancellationToken.None);

        // The wait starts when the check has ended.
        Action next = await clock.NextAsync(interval);
        Assert.Single(log);
        next();
        next = await clock.NextAsync(interval);
        Assert.Single(log);

        router.Connections.Add(Tenant("one", "c"));
        next();
        next = await clock.NextAsync(interval);
        Assert.Equal(2, log.Count);
        Assert.Contains(
            "3 tenant databases",
            log[1].Text,
            StringComparison.Ordinal
        );

        // Below the limit and above it again is a change too.
        string[] kept = [.. router.Connections];
        router.Connections.RemoveRange(1, 2);
        next();
        next = await clock.NextAsync(interval);
        Assert.Equal(2, log.Count);
        router.Connections.AddRange(kept[1..]);
        next();
        await clock.NextAsync(interval);
        Assert.Equal(3, log.Count);

        await service.StopAsync(CancellationToken.None);
        Assert.True(service.ExecuteTask!.IsCompletedSuccessfully);
    }

    [Fact]
    public async Task ARepeatedFailureIsLoggedOnce()
    {
        var log = new List<Entry>();
        var router = new TenantRouter("one", "two")
        {
            Open = (_, _, _, _) => throw new KeyNotFoundException(),
        };
        await using ServiceProvider services = Tenants(
            log,
            router,
            _ => { },
            extra: services =>
                services.AddTasselliConnectionLimitCheck<UnregisteredContext>()
        );

        await CheckAsync(services);
        Assert.Equal(2, log.Count);
        await CheckAsync(services);
        Assert.Equal(2, log.Count);
    }

    [Fact]
    public async Task ReadsTheLimitThroughAnotherTenantWhenOneIsGone()
    {
        await using var server = new FakeServer(Answer.Drop);
        var log = new List<Entry>();
        // The options hold no connection string: the router sets it later.
        var router = new TenantRouter(
            server.Connect("a"),
            server.Connect("a"),
            server.Connect("b"),
            server.Connect("c"),
            server.Connect("d")
        )
        {
            Open = (_, _, text, _) =>
            {
                var context = new AppContext(
                    new DbContextOptionsBuilder<AppContext>()
                        .UseNpgsql()
                        .Options
                );
                context.Database.SetConnectionString(text);
                return ValueTask.FromResult<DbContext>(context);
            },
        };
        await using ServiceProvider services = Tenants(log, router, _ => { });

        await CheckAsync(services).WaitAsync(TimeSpan.FromMinutes(1));

        // One attempt for each of three databases, then the check gives up.
        Assert.Equal(["a", "b", "c"], server.Databases);
        Assert.Contains(
            "could not be checked",
            Assert.Single(log).Text,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AServerThatNeverAnswersIsBounded()
    {
        await using var server = new FakeServer(Answer.Nothing);
        var log = new List<Entry>();
        var clock = new StepClock();
        await using ServiceProvider services = Tenants(
            log,
            new TenantRouter(server.Connect("a") + ";Timeout=0"),
            _ => { },
            clock
        );

        Task check = Registered(services).CheckAsync(CancellationToken.None);
        await server.Reached.WaitAsync(TimeSpan.FromMinutes(1));
        (await clock.NextAsync(ConnectionLimitCheck.LimitTimeout))();
        await check.WaitAsync(TimeSpan.FromMinutes(1));

        Assert.Contains(
            "could not be checked (timeout)",
            Assert.Single(log).Text,
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ARegisteredContextThatHangsDoesNotHoldUpTheTenants(
        bool server
    )
    {
        await using var silent = new FakeServer(Answer.Nothing);
        await using var answering = new FakeServer(Answer.Limit);
        var never = new TaskCompletionSource();
        var log = new List<Entry>();
        var clock = new StepClock();
        await using ServiceProvider services = Tenants(
            log,
            new TenantRouter(answering.Connect("a")),
            options => options.Instances = 1000,
            clock,
            services =>
                services.AddTasselliConnectionLimitCheck(
                    contextFactory: _ => new Factory(
                        options =>
                            options.UseNpgsql(
                                silent.Connect("app") + ";Timeout=0"
                            ),
                        server ? null : never.Task
                    )
                )
        );

        Task check = Registered(services).CheckAsync(CancellationToken.None);
        if (server)
        {
            // The tenants are compared while the other server hangs.
            for (int count = 0; count < 600 && log.Count == 0; count++)
            {
                await Task.Delay(100);
            }
            Assert.Contains(
                "1 tenant databases",
                Assert.Single(log).Text,
                StringComparison.Ordinal
            );
            (await clock.NextAsync(ConnectionLimitCheck.LimitTimeout))();
            (await clock.NextAsync(ConnectionLimitCheck.LimitTimeout))();
        }
        else
        {
            (await clock.NextAsync(ConnectionLimitCheck.OpenTimeout))();
        }
        await check.WaitAsync(TimeSpan.FromMinutes(1));

        Assert.Equal(2, log.Count);
        Assert.Contains(
            "could not be checked (timeout)",
            log[server ? 1 : 0].Text,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "1 tenant databases",
            log[server ? 0 : 1].Text,
            StringComparison.Ordinal
        );
        never.SetResult();
    }

    [Fact]
    public async Task ReadsTheLimitsOfAFewServersSideBySide()
    {
        await using var one = new FakeServer(Answer.Nothing);
        await using var two = new FakeServer(Answer.Nothing);
        await using var three = new FakeServer(Answer.Nothing);
        var log = new List<Entry>();
        var clock = new StepClock();
        await using ServiceProvider services = Tenants(
            log,
            new TenantRouter(
                one.Connect("a") + ";Timeout=0",
                two.Connect("b") + ";Timeout=0",
                three.Connect("c") + ";Timeout=0"
            ),
            _ => { },
            clock
        );

        Task check = Registered(services).CheckAsync(CancellationToken.None);
        await Task.WhenAll(one.Reached, two.Reached, three.Reached)
            .WaitAsync(TimeSpan.FromMinutes(1));
        for (int count = 0; count < 3; count++)
        {
            (await clock.NextAsync(ConnectionLimitCheck.LimitTimeout))();
        }
        await check.WaitAsync(TimeSpan.FromMinutes(1));

        Assert.Equal(3, log.Count);
    }

    [Fact]
    public async Task ReadsTheLimitThroughARegisteredContextThatIsAlreadyOpen()
    {
        await using var server = new FakeServer(Answer.Limit);
        var log = new List<Entry>();
        var services = new ServiceCollection();
        services.AddSingleton<ILogger<ConnectionLimitCheck>>(
            new ListLogger(log)
        );
        services.AddTasselliConnectionLimitCheck(
            options => options.Instances = 1000,
            _ => new Factory(
                options => options.UseNpgsql(server.Connect("a")),
                open: true
            )
        );
        await using ServiceProvider provider = services.BuildServiceProvider();

        await CheckAsync(provider);

        Assert.Contains(
            "the server accepts 100",
            Assert.Single(log).Text,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ReadsTheLimitThroughATenantContextThatIsAlreadyOpen()
    {
        await using var server = new FakeServer(Answer.Limit);
        // The connection string hides the password once the connection opened.
        var factory = new Factory(
            options => options.UseNpgsql(server.Connect("a")),
            open: true
        );
        var log = new List<Entry>();
        await using ServiceProvider services = Tenants(
            log,
            new TenantRouter(server.Connect("a"))
            {
                Open = async (_, _, _, token) =>
                    await factory.CreateDbContextAsync(token),
            },
            options => options.Instances = 1000
        );

        await CheckAsync(services);

        Assert.Contains(
            "the server accepts 100",
            Assert.Single(log).Text,
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ReadsTheLimitWithTheConnectionStringOfTheRouter(bool open)
    {
        await using var server = new FakeServer(Answer.Limit);
        var log = new List<Entry>();
        // The options differ only by the password that they do not have.
        string text = server.Connect("a");
        string options = new NpgsqlConnectionStringBuilder(text)
        {
            Password = null,
        }.ConnectionString;
        var router = new TenantRouter(text)
        {
            Open = async (_, _, _, token) =>
            {
                AppContext context = new(
                    new DbContextOptionsBuilder<AppContext>()
                        .UseNpgsql(options)
                        .Options
                );
                context.Database.SetConnectionString(text);
                if (open)
                {
                    await context.Database.OpenConnectionAsync(token);
                }
                return context;
            },
        };
        await using ServiceProvider services = Tenants(log, router, options =>
            options.Instances = 1000
        );

        await CheckAsync(services);

        Assert.Contains(
            "the server accepts 100",
            Assert.Single(log).Text,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ReadsTheLimitOfTheServerThatTheRouterSetOnTheConnection()
    {
        await using var template = new FakeServer(Answer.Limit);
        await using var tenant = new FakeServer(Answer.Limit);
        var log = new List<Entry>();
        string text = tenant.Connect("a");
        var router = new TenantRouter(text)
        {
            Open = (_, _, _, _) =>
            {
                AppContext context = new(
                    new DbContextOptionsBuilder<AppContext>()
                        .UseNpgsql(template.Connect("template"))
                        .Options
                );
                context.Database.GetDbConnection().ConnectionString = text;
                return ValueTask.FromResult<DbContext>(context);
            },
        };
        await using ServiceProvider services = Tenants(log, router, options =>
            options.Instances = 1000
        );

        await CheckAsync(services);

        Assert.Empty(template.Databases);
        Assert.Equal("a", Assert.Single(tenant.Databases));
        Assert.Contains(
            "the server accepts 100",
            Assert.Single(log).Text,
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task NoLogNamesATenantOrItsUser(bool refused)
    {
        await using var server = new FakeServer(
            refused ? Answer.Refusal : Answer.Drop
        );
        using var logs = new AllLogs();
        await using ServiceProvider services = WithEfLogs(logs, services =>
        {
            services.AddSingleton<ITenantDatabaseRouter>(
                provider => new TenantRouter(server.Connect("tenant-a"))
                {
                    Open = (_, _, text, _) =>
                    {
                        AppContext context = provider
                            .GetRequiredService<IDbContextFactory<AppContext>>()
                            .CreateDbContext();
                        context.Database.SetConnectionString(text);
                        return ValueTask.FromResult<DbContext>(context);
                    },
                }
            );
            services.AddTasselliTenantConnectionLimitCheck();
        });

        await CheckAsync(services);
        await CheckAsync(services);

        // The log of the check alone, and once for the two checks.
        (string category, string text) = Assert.Single(logs.Lines);
        Assert.Equal(typeof(ConnectionLimitCheck).FullName, category);
        Assert.Contains("127.0.0.1", text, StringComparison.Ordinal);
        Assert.DoesNotContain("tenant-a", text, StringComparison.Ordinal);
        Assert.DoesNotContain("app-user", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AHostWithoutTenantDatabasesKeepsTheEfLogs()
    {
        await using var server = new FakeServer(Answer.Refusal);
        using var logs = new AllLogs();
        await using ServiceProvider services = WithEfLogs(
            logs,
            services => services.AddTasselliConnectionLimitCheck<AppContext>(),
            server.Connect("app")
        );

        await CheckAsync(services);

        Assert.Contains(logs.Lines, line =>
            line.Category == "Microsoft.EntityFrameworkCore.Database.Connection"
        );
    }

    [PostgresFact]
    [Trait("Category", "Postgres")]
    public async Task ReadsTheLimitOfATenantServerWhenItsFirstDatabaseIsGone()
    {
        if (TestServer.UsesSqlServer)
        {
            return;
        }
        var log = new List<Entry>();
        string gone = new NpgsqlConnectionStringBuilder(TestServer.Postgres)
        {
            Database = "gone_" + Guid.NewGuid().ToString("N"),
        }.ConnectionString;
        await using ServiceProvider services = Tenants(
            log,
            new TenantRouter(gone, TestServer.Postgres!),
            options => options.Instances = 1000
        );

        await CheckAsync(services);

        Assert.Contains(
            "2 tenant databases",
            Assert.Single(log).Text,
            StringComparison.Ordinal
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
        Registered(services).CheckAsync(CancellationToken.None);

    private static ConnectionLimitCheck Registered(ServiceProvider services) =>
        Assert.IsType<ConnectionLimitCheck>(
            Assert.Single(services.GetServices<IHostedService>())
        );

    private static ServiceProvider WithEfLogs(
        AllLogs logs,
        Action<IServiceCollection> register,
        string? connection = null
    )
    {
        var services = new ServiceCollection();
        services.AddLogging(builder => builder.AddProvider(logs));
        services.AddDbContextFactory<AppContext>(options =>
            options.UseNpgsql(connection)
        );
        register(services);
        return services.BuildServiceProvider();
    }

    private static string Tenant(string server, string name) =>
        $"Host={server}.invalid;Database=tenant-{name};Username=app-user;Password=hidden;Maximum Pool Size=20";

    private static TenantContext Context(
        string connection,
        Action? disposed = null
    ) =>
        new(
            new DbContextOptionsBuilder<TenantContext>()
                .UseNpgsql(connection)
                .Options,
            disposed
        );

    private static ServiceProvider Tenants(
        List<Entry> log,
        TenantRouter router,
        Action<ConnectionLimitOptions> configure,
        TimeProvider? clock = null,
        Action<IServiceCollection>? extra = null
    )
    {
        var services = new ServiceCollection();
        services.AddSingleton<ILogger<ConnectionLimitCheck>>(
            new ListLogger(log)
        );
        if (clock is not null)
        {
            services.AddSingleton(clock);
        }
        services.AddSingleton<ITenantDatabaseRouter>(router);
        services.AddTasselliTenantConnectionLimitCheck(configure);
        extra?.Invoke(services);
        // The start check of the declared roles is not under test.
        foreach (
            ServiceDescriptor other in services
                .Where(descriptor =>
                    descriptor.ServiceType == typeof(IHostedService)
                    && descriptor.ImplementationType
                        != typeof(ConnectionLimitCheck)
                )
                .ToArray()
        )
        {
            services.Remove(other);
        }
        return services.BuildServiceProvider(validateScopes: true);
    }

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

    private sealed class TenantContext(
        DbContextOptions<TenantContext> options,
        Action? disposed
    ) : DbContext(options)
    {
        public override async ValueTask DisposeAsync()
        {
            await base.DisposeAsync();
            disposed?.Invoke();
        }
    }

    // One database for each connection string, with its position as the index.
    private sealed class TenantRouter(params string[] connections)
        : ITenantDatabaseRouter
    {
        public List<string> Connections { get; } = [.. connections];

        public Func<Task> List { get; init; } = () => Task.CompletedTask;

        public Func<
            TenantDatabase,
            TenantDatabaseAccess,
            string,
            CancellationToken,
            ValueTask<DbContext>
        > Open { get; init; } =
            (_, _, text, _) => ValueTask.FromResult<DbContext>(Context(text));

        public int Listings { get; private set; }

        public TenantDatabase AccountDatabase => new(0);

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
            Listings++;
            await List();
            for (short index = 0; index < Connections.Count; index++)
            {
                yield return new TenantDatabase(index);
            }
        }

        public ValueTask<short?> IndexOfAsync(
            DbContext context,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public ValueTask<DbContext> OpenAsync(
            TenantDatabase database,
            TenantDatabaseAccess access,
            CancellationToken cancellationToken
        ) =>
            Open(
                database,
                access,
                Connections[database.Index],
                cancellationToken
            );
    }

    // Its timers end only when a test ends them.
    private sealed class StepClock : TimeProvider
    {
        private readonly Channel<(TimeSpan Due, Action End)> _timers =
            Channel.CreateUnbounded<(TimeSpan, Action)>();

        // Ends the next timer of this length, in the order they were started.
        public async Task<Action> NextAsync(TimeSpan due)
        {
            using var guard = new CancellationTokenSource(
                TimeSpan.FromMinutes(1)
            );
            while (true)
            {
                (TimeSpan length, Action end) = await _timers.Reader.ReadAsync(
                    guard.Token
                );
                if (length == due)
                {
                    return end;
                }
            }
        }

        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        )
        {
            ITimer timer = base.CreateTimer(
                callback,
                state,
                Timeout.InfiniteTimeSpan,
                Timeout.InfiniteTimeSpan
            );
            _timers.Writer.TryWrite((dueTime, () => callback(state)));
            return timer;
        }
    }

    private enum Answer
    {
        Drop,
        Nothing,
        Refusal,
        Limit,
    }

    // Reads the database name of each PostgreSQL connection, then drops the
    // connection, leaves it without an answer, refuses its user, or asks for
    // the password and answers every query with a limit of 100 connections.
    private sealed class FakeServer : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly TaskCompletionSource _reached = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        private readonly List<TcpClient> _open = [];
        private readonly Answer _answer;
        private readonly Task _serving;

        public List<string> Databases { get; } = [];

        public Task Reached => _reached.Task;

        public FakeServer(Answer answer)
        {
            _answer = answer;
            _listener.Start();
            _serving = ServeAsync();
        }

        public string Connect(string database) =>
            new NpgsqlConnectionStringBuilder
            {
                Host = "127.0.0.1",
                Port = ((IPEndPoint)_listener.LocalEndpoint).Port,
                Database = database,
                Username = "app-user",
                Password = "hidden",
                SslMode = SslMode.Disable,
                GssEncryptionMode = GssEncryptionMode.Disable,
                NoResetOnClose = true,
            }.ConnectionString + ";Server Compatibility Mode=NoTypeLoading";

        public async ValueTask DisposeAsync()
        {
            _listener.Stop();
            await _serving;
            _open.ForEach(client => client.Dispose());
        }

        private async Task ServeAsync()
        {
            while (true)
            {
                TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync();
                }
                catch (Exception error)
                    when (error is SocketException or ObjectDisposedException)
                {
                    return;
                }
                NetworkStream stream = client.GetStream();
                byte[] length = new byte[4];
                await stream.ReadExactlyAsync(length);
                byte[] startup = new byte[
                    BinaryPrimitives.ReadInt32BigEndian(length) - 4
                ];
                await stream.ReadExactlyAsync(startup);
                // The protocol version, then names and values that end in 0.
                string[] values = Encoding
                    .UTF8.GetString(startup.AsSpan(4))
                    .Split('\0');
                Databases.Add(values[Array.IndexOf(values, "database") + 1]);
                _open.Add(client);
                if (_answer == Answer.Refusal)
                {
                    await stream.WriteAsync(
                        Message(
                            'E',
                            "SFATAL\0VFATAL\0C28P01\0Mpassword authentication failed for user \"app-user\"\0\0"
                        )
                    );
                }
                if (_answer is Answer.Drop or Answer.Refusal)
                {
                    client.Dispose();
                }
                if (_answer == Answer.Limit)
                {
                    _ = AnswerAsync(_open.Count - 1);
                }
                _reached.TrySetResult();
            }
        }

        // Ends with the connection.
        private async Task AnswerAsync(int connection)
        {
            NetworkStream stream = _open[connection].GetStream();
            // A clear text password, then the parameters Npgsql needs.
            await stream.WriteAsync(Message('R', "\0\0\0\u0003"));
            byte[] header = new byte[5];
            while (true)
            {
                await stream.ReadExactlyAsync(header);
                byte[] body = new byte[
                    BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(1)) - 4
                ];
                await stream.ReadExactlyAsync(body);
                if (header[0] == 'p')
                {
                    await stream.WriteAsync(
                        (byte[])
                            [
                                .. Message('R', "\0\0\0\0"),
                                .. Message('S', "server_version\017.0\0"),
                                .. Message('S', "client_encoding\0UTF8\0"),
                                .. Message('K', "\0\0\0\u0001\0\0\0\u0002"),
                                .. Message('Z', "I"),
                            ]
                    );
                }
                else if (header[0] == 'S')
                {
                    // Two text columns and one row.
                    const string column =
                        "\0\0\0\0\0\0\0\0\0\0\u0019\u00ff\u00ff\u00ff\u00ff\u00ff\u00ff\0\u0001";
                    await stream.WriteAsync(
                        (byte[])
                            [
                                .. Message('1', ""),
                                .. Message('2', ""),
                                .. Message(
                                    'T',
                                    $"\0\u0002name{column}setting{column}"
                                ),
                                .. Message(
                                    'D',
                                    "\0\u0002\0\0\0\u000fmax_connections\0\0\0\u0003100"
                                ),
                                .. Message('C', "SELECT 1\0"),
                                .. Message('Z', "I"),
                            ]
                    );
                }
            }
        }

        private static byte[] Message(char type, string body)
        {
            byte[] message = Encoding.Latin1.GetBytes($"{type}\0\0\0\0{body}");
            BinaryPrimitives.WriteInt32BigEndian(
                message.AsSpan(1),
                message.Length - 1
            );
            return message;
        }
    }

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

    private sealed class Factory(
        Action<DbContextOptionsBuilder> use,
        Task? before = null,
        bool open = false
    ) : IDbContextFactory<AppContext>
    {
        // Ignores the token, as the factory of a host can.
        public async Task<AppContext> CreateDbContextAsync(
            CancellationToken cancellationToken = default
        )
        {
            await (before ?? Task.CompletedTask);
            return CreateDbContext();
        }

        public AppContext CreateDbContext()
        {
            var options = new DbContextOptionsBuilder<AppContext>();
            use(options);
            var context = new AppContext(options.Options);
            if (open)
            {
                context.Database.OpenConnection();
            }
            return context;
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
        )
        {
            // The check compares a few servers at the same time.
            lock (log)
            {
                log.Add(new Entry(logLevel, formatter(state, exception)));
            }
        }
    }

    // Every category from Information, with the exception as a console prints it.
    private sealed class AllLogs : ILoggerProvider
    {
        public ConcurrentQueue<(string Category, string Text)> Lines { get; } =
        [];

        public ILogger CreateLogger(string categoryName) =>
            new Logger(this, categoryName);

        public void Dispose() { }

        private sealed class Logger(AllLogs owner, string category) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state)
                where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) =>
                logLevel >= LogLevel.Information;

            public void Log<TState>(
                LogLevel logLevel,
                EventId eventId,
                TState state,
                Exception? exception,
                Func<TState, Exception?, string> formatter
            ) =>
                owner.Lines.Enqueue(
                    (category, formatter(state, exception) + exception)
                );
        }
    }
}
