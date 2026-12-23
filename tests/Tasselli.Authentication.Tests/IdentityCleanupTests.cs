using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Reflection;
using System.Threading.Channels;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The meter is process wide, so these tests run alone.
[Collection(AccessMetricsCollection.Name)]
public sealed class IdentityCleanupTests
{
    private static readonly DateTimeOffset Now = new ManualClock().Now;
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(30);

    [Fact]
    public async Task ARunDeletesWhatEachStoreNoLongerNeeds()
    {
        await using CleanupDatabase database =
            await CleanupDatabase.CreateAsync();
        await database.SeedAsync();
        var clock = new ManualClock();
        await using ServiceProvider provider = database.Provider(clock);
        IdentityCleanupWork work =
            provider.GetRequiredService<IdentityCleanupWork>();

        // Everything expires now: only a limit is over at its expiry.
        await work.CleanOnceAsync(default);
        Assert.Equal((1, 1, 1, 1, 0), await database.CountAsync());

        clock.Now = Now.AddTicks(1);
        await work.CleanOnceAsync(default);
        Assert.Equal((0, 1, 0, 0, 0), await database.CountAsync());

        // A one-time intent stays for a day after its expiry.
        clock.Now = Now.AddDays(1);
        await work.CleanOnceAsync(default);
        Assert.Equal((0, 1, 0, 0, 0), await database.CountAsync());
        clock.Now = Now.AddDays(1).AddTicks(1);
        await work.CleanOnceAsync(default);
        Assert.Equal((0, 0, 0, 0, 0), await database.CountAsync());
    }

    [Fact]
    public async Task TwoNodesCleanAtOnceWithoutAFailure()
    {
        await using CleanupDatabase database =
            await CleanupDatabase.CreateAsync();
        for (int i = 0; i < 20; i++)
        {
            await database.SeedAsync();
        }
        var clock = new ManualClock { Now = Now.AddDays(2) };
        var failed = new ConcurrentQueue<string?>();
        using MeterListener listener = Listen(failed);
        await using ServiceProvider first = database.Provider(clock);
        await using ServiceProvider second = database.Provider(clock);

        await Task.WhenAll(
            new[] { first, second }.Select(node =>
                Task.Run(() =>
                    node.GetRequiredService<IdentityCleanupWork>()
                        .CleanOnceAsync(default)
                )
            )
        );

        Assert.Empty(failed);
        Assert.Equal((0, 0, 0, 0, 0), await database.CountAsync());
    }

    [Fact]
    public async Task ARunCallsOnlyTheRegisteredStores()
    {
        var calls = new ConcurrentQueue<DateTimeOffset>();
        var failed = new ConcurrentQueue<string?>();
        using MeterListener listener = Listen(failed);
        var log = new WarningLog();
        await using ServiceProvider provider = Provider(
            new ManualClock(),
            log,
            services =>
                services.AddScoped(_ =>
                    Store<IOneTimeIntentStore>(
                        (cutoff, _) =>
                        {
                            calls.Enqueue(cutoff);
                            return Task.FromResult(0);
                        }
                    )
                )
        );

        await provider
            .GetRequiredService<IdentityCleanupWork>()
            .CleanOnceAsync(default);

        Assert.Equal([Now.AddDays(-1)], calls);
        Assert.Empty(failed);
        Assert.Empty(log.Warnings);
    }

    [Fact]
    public async Task AFailingStoreIsCountedAndTheOthersStillRun()
    {
        int cleaned = 0;
        var failed = new ConcurrentQueue<string?>();
        using MeterListener listener = Listen(failed);
        var log = new WarningLog();
        await using ServiceProvider provider = Provider(
            new ManualClock(),
            log,
            services =>
            {
                // The first cannot be resolved, the second cancels itself.
                services.AddScoped<ILoginContinuationStore>(_ =>
                    throw new InvalidOperationException("Host=secret")
                );
                services.AddScoped(_ =>
                    Store<IOneTimeIntentStore>(
                        (_, _) => throw new OperationCanceledException()
                    )
                );
                services.AddScoped<IActionLimiter>(_ => new PurgedLimiter(() =>
                    cleaned++
                ));
            }
        );
        IdentityCleanupWork work =
            provider.GetRequiredService<IdentityCleanupWork>();

        await work.CleanOnceAsync(default);

        Assert.Equal(1, cleaned);
        Assert.Equal(["login_continuations", "one_time_intents"], failed);
        Assert.Equal(2, log.Warnings.Count);
        Assert.DoesNotContain(log.Warnings, text => text.Contains("secret"));

        await work.CleanOnceAsync(default);
        Assert.Equal(2, cleaned);
    }

    [Fact]
    public async Task AStoreOfTheHostWithoutAPurgeIsReportedOnce()
    {
        var failed = new ConcurrentQueue<string?>();
        using MeterListener listener = Listen(failed);
        var log = new WarningLog();
        await using ServiceProvider provider = Provider(
            new ManualClock(),
            log,
            services =>
                services.AddScoped(_ =>
                    Store<IOidcLoginIntentStore>(
                        (_, _) => throw new NotSupportedException()
                    )
                )
        );
        IdentityCleanupWork work =
            provider.GetRequiredService<IdentityCleanupWork>();

        await work.CleanOnceAsync(default);
        await work.CleanOnceAsync(default);

        Assert.Contains("oidc_login_intents", Assert.Single(log.Warnings));
        Assert.Empty(failed);
    }

    [Fact]
    public async Task TheServiceRunsAfterEachIntervalAndGoesOnAfterAFailure()
    {
        var clock = new TimerClock();
        var runs = Channel.CreateUnbounded<int>();
        int count = 0;
        await using ServiceProvider provider = Provider(
            clock,
            new WarningLog(),
            services =>
                services.AddScoped(_ =>
                    Store<ILoginContinuationStore>(
                        (_, _) =>
                        {
                            runs.Writer.TryWrite(++count);
                            return count == 1
                                ? Task.FromException<int>(
                                    new TimeoutException()
                                )
                                : Task.FromResult(0);
                        }
                    )
                ),
            options => options.Interval = TimeSpan.FromMinutes(4)
        );
        IHostedService service = Assert.Single(
            provider.GetServices<IHostedService>()
        );

        await service.StartAsync(default);
        for (int run = 1; run <= 3; run++)
        {
            FakeTimer timer = await clock
                .Timers.Reader.ReadAsync()
                .AsTask()
                .WaitAsync(Guard);
            Assert.InRange(
                timer.Due,
                TimeSpan.FromMinutes(4),
                TimeSpan.FromMinutes(5)
            );
            // Nothing runs before the interval ends.
            Assert.False(runs.Reader.TryRead(out _));
            timer.Fire();
            Assert.Equal(
                run,
                await runs.Reader.ReadAsync().AsTask().WaitAsync(Guard)
            );
        }
        await service.StopAsync(default).WaitAsync(Guard);
        Assert.Equal(3, count);
    }

    [Fact]
    public async Task AStopDuringARunEndsItWithoutAFailure()
    {
        var clock = new TimerClock();
        var started = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        int later = 0;
        var failed = new ConcurrentQueue<string?>();
        using MeterListener listener = Listen(failed);
        var log = new WarningLog();
        await using ServiceProvider provider = Provider(clock, log, services =>
        {
            services.AddScoped(_ =>
                Store<ILoginContinuationStore>(
                    async (_, token) =>
                    {
                        started.SetResult();
                        await Task.Delay(Timeout.Infinite, token);
                        return 0;
                    }
                )
            );
            services.AddScoped<IActionLimiter>(_ => new PurgedLimiter(() =>
                later++
            ));
        });
        var service = (BackgroundService)
            Assert.Single(provider.GetServices<IHostedService>());
        await service.StartAsync(default);
        (
            await clock.Timers.Reader.ReadAsync().AsTask().WaitAsync(Guard)
        ).Fire();
        await started.Task.WaitAsync(Guard);

        await service.StopAsync(default).WaitAsync(Guard);

        Assert.True(service.ExecuteTask!.IsCompletedSuccessfully);
        Assert.Equal(0, later);
        Assert.Empty(failed);
        Assert.Empty(log.Warnings);
    }

    [Fact]
    public async Task AOneTimeIntentStaysForTheConfiguredRetention()
    {
        var calls = new ConcurrentQueue<DateTimeOffset>();
        await using ServiceProvider provider = Provider(
            new ManualClock(),
            new WarningLog(),
            services =>
                services.AddScoped(_ =>
                    Store<IOneTimeIntentStore>(
                        (cutoff, _) =>
                        {
                            calls.Enqueue(cutoff);
                            return Task.FromResult(0);
                        }
                    )
                ),
            options => options.OneTimeIntentRetention = TimeSpan.FromDays(90)
        );

        await provider
            .GetRequiredService<IdentityCleanupWork>()
            .CleanOnceAsync(default);

        Assert.Equal([Now.AddDays(-90)], calls);
    }

    [Theory]
    [InlineData(23, false)]
    [InlineData(24, true)]
    [InlineData(365 * 24, true)]
    [InlineData(365 * 24 + 1, false)]
    public void TheRetentionIsBounded(int hours, bool valid)
    {
        var options = new IdentityCleanupOptions
        {
            OneTimeIntentRetention = TimeSpan.FromHours(hours),
        };

        Assert.Equal(valid, options.IsValid());
    }

    [Theory]
    [InlineData(59, false)]
    [InlineData(60, true)]
    [InlineData(86400, true)]
    [InlineData(86401, false)]
    public void TheIntervalIsBounded(int seconds, bool valid)
    {
        using ServiceProvider provider = new ServiceCollection()
            .AddTasselliIdentityCleanup(options =>
                options.Interval = TimeSpan.FromSeconds(seconds)
            )
            .BuildServiceProvider();
        IOptions<IdentityCleanupOptions> options = provider.GetRequiredService<
            IOptions<IdentityCleanupOptions>
        >();

        if (valid)
        {
            Assert.Equal(seconds, options.Value.Interval.TotalSeconds);
        }
        else
        {
            Assert.Throws<OptionsValidationException>(() => options.Value);
        }
    }

    [Fact]
    public void ASecondCallRegistersNoSecondServiceAndTheDefaultIsValid()
    {
        IServiceCollection services = new ServiceCollection()
            .AddTasselliIdentityCleanup()
            .AddTasselliIdentityCleanup();
        using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Single(services, service =>
            service.ServiceType == typeof(IHostedService)
        );
        Assert.Equal(
            TimeSpan.FromMinutes(15),
            provider
                .GetRequiredService<IOptions<IdentityCleanupOptions>>()
                .Value.Interval
        );
    }

    [Fact]
    public async Task AHostWithoutAStoreFailsAtStart()
    {
        await using ServiceProvider provider = Provider(
            new ManualClock(),
            new WarningLog(),
            _ => { }
        );

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            Assert
                .Single(provider.GetServices<IHostedService>())
                .StartAsync(default)
        );
    }

    private static ServiceProvider Provider(
        TimeProvider clock,
        WarningLog log,
        Action<IServiceCollection> stores,
        Action<IdentityCleanupOptions>? configure = null
    )
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<ILogger<IdentityCleanupWork>>(log);
        services.AddSingleton(clock);
        stores(services);
        services.AddTasselliIdentityCleanup(configure);
        return services.BuildServiceProvider(validateScopes: true);
    }

    private static T Store<T>(
        Func<DateTimeOffset, CancellationToken, Task<int>> purge
    )
        where T : class
    {
        T store = DispatchProxy.Create<T, PurgeOnly>();
        ((PurgeOnly)(object)store).Purge = purge;
        return store;
    }

    private static MeterListener Listen(ConcurrentQueue<string?> failed)
    {
        var listener = new MeterListener
        {
            InstrumentPublished = (instrument, listener) =>
            {
                if (instrument.Name == "tasselli.identity_cleanup.failures")
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<long>(
            (_, _, tags, _) =>
            {
                KeyValuePair<string, object?> tag = Assert.Single(
                    tags.ToArray()
                );
                Assert.Equal("store", tag.Key);
                failed.Enqueue(tag.Value as string);
            }
        );
        listener.Start();
        return listener;
    }

    // A store that answers PurgeAsync only.
    public class PurgeOnly : DispatchProxy
    {
        public Func<
            DateTimeOffset,
            CancellationToken,
            Task<int>
        > Purge { get; set; } = null!;

        protected override object? Invoke(
            MethodInfo? targetMethod,
            object?[]? args
        )
        {
            Assert.Equal("PurgeAsync", targetMethod!.Name);
            return Purge(
                (DateTimeOffset)args![0]!,
                (CancellationToken)args[1]!
            );
        }
    }

    private sealed class PurgedLimiter(Action purged)
        : IActionLimiter,
            IExpiredRowPurge
    {
        public Task<Tasselli.Kernel.Common.Result> TryAcquireAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<int> PurgeExpiredAsync(
            DateTimeOffset now,
            CancellationToken cancellationToken
        )
        {
            purged();
            return Task.FromResult(0);
        }
    }

    private sealed class WarningLog : ILogger<IdentityCleanupWork>
    {
        public ConcurrentQueue<string> Warnings { get; } = new();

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
            if (logLevel >= LogLevel.Warning)
            {
                Warnings.Enqueue(formatter(state, exception) + exception);
            }
        }
    }

    // Each wait of the service is a timer the test fires.
    private sealed class TimerClock : TimeProvider
    {
        public Channel<FakeTimer> Timers { get; } =
            Channel.CreateUnbounded<FakeTimer>();

        public override DateTimeOffset GetUtcNow() => Now;

        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        )
        {
            var timer = new FakeTimer(callback, state, dueTime);
            Timers.Writer.TryWrite(timer);
            return timer;
        }
    }

    private sealed class FakeTimer(
        TimerCallback callback,
        object? state,
        TimeSpan due
    ) : ITimer
    {
        public TimeSpan Due { get; } = due;

        public void Fire() => callback(state);

        public bool Change(TimeSpan dueTime, TimeSpan period) => true;

        public void Dispose() { }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    // The five stores on one SQLite database, registered as a host does.
    private sealed class CleanupDatabase : IAsyncDisposable
    {
        private readonly string _path = Path.Combine(
            Path.GetTempPath(),
            "tasselli-cleanup-" + Guid.NewGuid().ToString("N") + ".db"
        );

        public static async Task<CleanupDatabase> CreateAsync()
        {
            var database = new CleanupDatabase();
            await using CleanupContext context = database.Context();
            await context.Database.EnsureCreatedAsync();
            return database;
        }

        public ServiceProvider Provider(TimeProvider clock) =>
            IdentityCleanupTests.Provider(clock, new WarningLog(), services =>
            {
                services.AddDbContextFactory<CleanupContext>(Configure);
                services.AddSingleton<IAuthenticationStateProtector>(
                    new DataProtectionAuthenticationStateProtector(
                        new EphemeralDataProtectionProvider()
                    )
                );
                services.AddTasselliLoginContinuationStore<CleanupContext>();
                services.AddTasselliOneTimeIntentStore<CleanupContext>();
                services.AddTasselliOidcLoginIntentStore<CleanupContext>();
                services.AddTasselliExternalLoginIntentStore<CleanupContext>();
                services.AddTasselliActionLimiter<CleanupContext>(options =>
                    options.PartitionKey = [.. new byte[32]]
                );
            });

        // One row in each table, all expiring now.
        public async Task SeedAsync()
        {
            long expires = Now.UtcTicks;
            await using CleanupContext context = Context();
            string key = Guid.NewGuid().ToString("N");
            context.Add(
                new LoginContinuationRecord
                {
                    Id = Guid.NewGuid(),
                    TokenHash = key,
                    AccountKey = key,
                    BindingHash = key,
                    ProtectedPayload = "x",
                    ExpiresUtcTicks = expires,
                }
            );
            context.Add(
                new OneTimeIntentRecord
                {
                    Id = Guid.NewGuid(),
                    Purpose = "recovery",
                    Authority = "cloud",
                    UserId = key,
                    TokenHash = key,
                    ExpiresUtcTicks = expires,
                }
            );
            context.Add(
                new OidcLoginIntentRecord
                {
                    Id = key,
                    ProviderId = "p",
                    BrowserBindingHash = key,
                    ExpiresUtcTicks = expires,
                    Context = "{}",
                }
            );
            context.Add(
                new ExternalLoginIntentRecord
                {
                    Id = key,
                    ProviderId = "p",
                    BrowserBindingHash = key,
                    ExpiresUtcTicks = expires,
                    Context = "{}",
                }
            );
            context.Add(
                new ActionLimitRecord
                {
                    KeyHash = key,
                    Name = "a",
                    WindowTicks = 1,
                    ExpiresUtcTicks = expires,
                }
            );
            await context.SaveChangesAsync();
        }

        public async Task<(
            int Continuations,
            int Intents,
            int Oidc,
            int External,
            int Limits
        )> CountAsync()
        {
            await using CleanupContext context = Context();
            return (
                await context.Set<LoginContinuationRecord>().CountAsync(),
                await context.Set<OneTimeIntentRecord>().CountAsync(),
                await context.Set<OidcLoginIntentRecord>().CountAsync(),
                await context.Set<ExternalLoginIntentRecord>().CountAsync(),
                await context.Set<ActionLimitRecord>().CountAsync()
            );
        }

        public ValueTask DisposeAsync()
        {
            File.Delete(_path);
            return ValueTask.CompletedTask;
        }

        // The continuations have no account row here.
        private void Configure(DbContextOptionsBuilder options) =>
            options.UseSqlite(
                "Data Source="
                    + _path
                    + ";Pooling=False;Default Timeout=30;Foreign Keys=False"
            );

        private CleanupContext Context()
        {
            var options = new DbContextOptionsBuilder<CleanupContext>();
            Configure(options);
            return new(options.Options);
        }
    }

    private sealed class CleanupContext(
        DbContextOptions<CleanupContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new AuthenticationAccountConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new LoginContinuationConfiguration()
            );
            modelBuilder.ApplyConfiguration(new OneTimeIntentConfiguration());
            modelBuilder.ApplyConfiguration(new OidcLoginIntentConfiguration());
            modelBuilder.ApplyConfiguration(
                new ExternalLoginIntentConfiguration()
            );
            modelBuilder.ApplyConfiguration(new ActionLimitConfiguration());
        }
    }
}
