using System.Reflection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class SessionPruningTests
{
    [Fact]
    public Task ARunDrainsIdleSessionsInBatchesAndKeepsALiveOne() =>
        DrainAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresARunDrainsIdleSessionsInBatchesAndKeepsALiveOne() =>
        DrainAsync(true);

    // Sessions refreshed for a month: their used tokens go one batch at a time
    // before them, and a session that is alive keeps its own.
    [Fact]
    public Task ALongSessionIsPrunedInBatches() =>
        LongSessionsAsync(false, 2, 2500);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerALongSessionIsPrunedInBatches() =>
        LongSessionsAsync(true, 4, 8600);

    [Fact]
    public async Task ARunStopsAtItsBatchLimitAndTheNextGoesOn()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        for (int login = 0; login < 3; login++)
        {
            await f.LoginAsync();
        }
        f.Base.Clock.Advance(TimeSpan.FromDays(365));
        await using ServiceProvider provider = Provider(f, options =>
        {
            options.BatchSize = 1;
            options.MaximumBatches = 1;
        });

        await Pruner(provider).PruneOnceAsync(default);
        Assert.Equal(2, await SessionsAsync(f));
        await Pruner(provider).PruneOnceAsync(default);
        Assert.Equal(1, await SessionsAsync(f));
    }

    [Fact]
    public async Task ASessionWhoseTokensAreGoneEndsAtItsAbsoluteExpiry()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();
        await using (
            StrongAuthenticationTests.AuthenticationContext db =
                f.Base.Factory.CreateDbContext()
        )
        {
            await db.Set<InteractiveSessionTokenRecord>().ExecuteDeleteAsync();
        }

        await f.Base.Store.PruneSessionsAsync(
            grant.Session.AbsoluteExpiresAt,
            1000,
            default
        );

        Assert.Equal(0, await SessionsAsync(f));
    }

    [Theory]
    [InlineData(59, 500, 100)]
    [InlineData(86401, 500, 100)]
    [InlineData(900, 0, 100)]
    [InlineData(900, 1001, 100)]
    [InlineData(900, 500, 0)]
    [InlineData(900, 500, 1001)]
    public void ASettingOutOfRangeIsRefused(int seconds, int batch, int batches)
    {
        using ServiceProvider provider = new ServiceCollection()
            .AddTasselliSessionPruning(options =>
            {
                options.Interval = TimeSpan.FromSeconds(seconds);
                options.BatchSize = batch;
                options.MaximumBatches = batches;
            })
            .BuildServiceProvider();

        Assert.Throws<OptionsValidationException>(() =>
            provider.GetRequiredService<IOptions<SessionPruningOptions>>().Value
        );
    }

    [Fact]
    public void ASecondCallRegistersNoSecondPruner() =>
        Assert.Single(
            new ServiceCollection()
                .AddTasselliSessionPruning()
                .AddTasselliSessionPruning(),
            service => service.ServiceType == typeof(IHostedService)
        );

    [Fact]
    public async Task TheServiceGoesOnAfterAFailureAndStopsAtOnce()
    {
        IInteractiveSessionStore store = DispatchProxy.Create<
            IInteractiveSessionStore,
            FailingOnce
        >();
        var calls = (FailingOnce)(object)store;
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(new QuickTimers());
        services.AddScoped(_ => store);
        services.AddTasselliSessionPruning();
        await using ServiceProvider provider = services.BuildServiceProvider();
        IHostedService pruner = Assert.Single(
            provider.GetServices<IHostedService>()
        );

        await pruner.StartAsync(default);
        await calls.Third.Task.WaitAsync(TimeSpan.FromSeconds(20));
        await pruner.StopAsync(default).WaitAsync(TimeSpan.FromSeconds(20));

        int stopped = calls.Count;
        await Task.Delay(50);
        Assert.Equal(stopped, calls.Count);
    }

    [Fact]
    public async Task AHostWithoutASessionStoreFailsAtStart()
    {
        await using ServiceProvider provider = new ServiceCollection()
            .AddLogging()
            .AddTasselliSessionPruning()
            .BuildServiceProvider();

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            Assert
                .Single(provider.GetServices<IHostedService>())
                .StartAsync(default)
        );
    }

    private static async Task DrainAsync(bool server)
    {
        await using var f = new SessionFixture(server);
        await f.InitializeAsync();
        SessionGrant idle = await f.LoginAsync();
        await f.LoginAsync();
        SessionGrant live = await f.LoginAsync();
        DateTimeOffset end = idle.Session.RefreshExpiresAt;
        Assert.True(end < idle.Session.AbsoluteExpiresAt);
        // A refresh halfway through moves the idle window of one session.
        f.Base.Clock.Advance((end - f.Base.Clock.GetUtcNow()) / 2);
        live = await f.Sessions.RefreshAsync(
            live.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(live)
        );
        f.Base.Clock.Advance(end - f.Base.Clock.GetUtcNow());
        await using ServiceProvider provider = Provider(f, options =>
            options.BatchSize = 1
        );

        Assert.True(await Pruner(provider).PruneOnceAsync(default) > 2);

        Assert.Equal(1, await SessionsAsync(f));
        await f.Sessions.RefreshAsync(
            live.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(live)
        );
        Assert.Equal(0, await Pruner(provider).PruneOnceAsync(default));
    }

    private static ServiceProvider Provider(
        SessionFixture f,
        Action<SessionPruningOptions> configure
    )
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(f.Base.Clock);
        services.AddScoped<IInteractiveSessionStore>(_ => f.Base.Store);
        services.AddTasselliSessionPruning(configure);
        return services.BuildServiceProvider();
    }

    private static SessionPruningWork Pruner(IServiceProvider provider)
    {
        Assert.Single(provider.GetServices<IHostedService>());
        return provider.GetRequiredService<SessionPruningWork>();
    }

    private static async Task LongSessionsAsync(
        bool server,
        int sessions,
        int used
    )
    {
        const int batch = 1000;
        await using var f = new SessionFixture(server);
        await f.InitializeAsync();
        for (int login = 0; login < sessions; login++)
        {
            await AddUsedAsync(f, await f.LoginAsync(), used);
        }
        f.Base.Clock.Advance(TimeSpan.FromDays(15));
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            AuthenticatedAt = f.Base.Clock.GetUtcNow(),
        };
        SessionGrant live = await f.LoginAsync();
        await AddUsedAsync(f, live, 10);
        DateTimeOffset now = f.Base.Clock.GetUtcNow();
        int left = await TokensAsync(f);
        int passes = 0;
        int deleted;
        do
        {
            deleted = await f.Base.Store.PruneSessionsAsync(
                now,
                batch,
                default
            );
            int rows = await TokensAsync(f);
            // Used tokens, expired ones, and the few a session still has.
            Assert.InRange(left - rows, 0, 2 * batch);
            left = rows;
            passes++;
        } while (deleted >= batch);

        Assert.InRange(passes, sessions * used / (2 * batch), 100);
        Assert.Equal(1, await SessionsAsync(f));
        await using StrongAuthenticationTests.AuthenticationContext db =
            f.Base.Factory.CreateDbContext();
        Assert.Equal(
            10,
            await db.Set<InteractiveSessionTokenRecord>()
                .CountAsync(row =>
                    row.SessionId == live.Session.Id && row.UsedUtcTicks != null
                )
        );
        Assert.False(
            await db.Set<InteractiveSessionTokenRecord>()
                .AnyAsync(row => row.SessionId != live.Session.Id)
        );
    }

    // As a refresh leaves them: kept to the absolute end of the session.
    private static async Task AddUsedAsync(
        SessionFixture f,
        SessionGrant grant,
        int count
    )
    {
        await using StrongAuthenticationTests.AuthenticationContext db =
            f.Base.Factory.CreateDbContext();
        db.AddRange(
            Enumerable
                .Range(0, count)
                .Select(_ => new InteractiveSessionTokenRecord
                {
                    Hash = AuthenticationRules.Hash(
                        AuthenticationRules.Token()
                    ),
                    SessionId = grant.Session.Id,
                    Kind = 1,
                    CreatedUtcTicks = grant.Session.CreatedAt.UtcTicks,
                    UsedUtcTicks = grant.Session.CreatedAt.UtcTicks,
                    ExpiresUtcTicks = grant.Session.AbsoluteExpiresAt.UtcTicks,
                })
        );
        await db.SaveChangesAsync();
    }

    private static async Task<int> TokensAsync(SessionFixture f)
    {
        await using StrongAuthenticationTests.AuthenticationContext db =
            f.Base.Factory.CreateDbContext();
        return await db.Set<InteractiveSessionTokenRecord>().CountAsync();
    }

    private static async Task<int> SessionsAsync(SessionFixture f)
    {
        await using StrongAuthenticationTests.AuthenticationContext db =
            f.Base.Factory.CreateDbContext();
        return await db.Set<InteractiveSessionRecord>().CountAsync();
    }

    public class FailingOnce : DispatchProxy
    {
        private int _count;

        public int Count => Volatile.Read(ref _count);

        public TaskCompletionSource Third { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override object? Invoke(
            MethodInfo? targetMethod,
            object?[]? args
        )
        {
            Assert.Equal(
                nameof(IInteractiveSessionStore.PruneSessionsAsync),
                targetMethod!.Name
            );
            int count = Interlocked.Increment(ref _count);
            if (count == 3)
            {
                Third.TrySetResult();
            }
            return count == 1
                ? Task.FromException<int>(new TimeoutException())
                : Task.FromResult(0);
        }
    }

    // Every wait of the service lasts a millisecond.
    private sealed class QuickTimers : TimeProvider
    {
        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        ) =>
            System.CreateTimer(
                callback,
                state,
                dueTime == Timeout.InfiniteTimeSpan
                    ? dueTime
                    : TimeSpan.FromMilliseconds(1),
                period
            );
    }
}
