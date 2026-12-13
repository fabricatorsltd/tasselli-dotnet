using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// The hosted service of the access work on its own: what its rounds log,
// and how it stops and is disposed.
public sealed class AccessHostedServiceTests
{
    private const string Unreferable =
        "Rule rule-1 of tenant tenant-1 names a host zone that is gone or not marked TenantReferable, so the tenant answers 503 Authentication.AccessPolicyUnavailable until the rule or the zone is fixed.";

    [Fact]
    public async Task TheFirstRoundLogsAnUnreferableRuleAndAFailedRead()
    {
        using var logs = new AccessLogSink();
        var store = new FakeHostedStore
        {
            Unreferable = [("tenant-1", "rule-1")],
        };
        await using (var host = new AccessGateHost())
        {
            await host.StartAsync(AccessGateHost.Socket(), services =>
            {
                services.AddSingleton<ILoggerProvider>(logs);
                services.AddSingleton<IAccessHostedStore>(store);
            });
            Assert.True(
                await UntilAsync(() =>
                    logs.Entries.Contains((LogLevel.Warning, Unreferable))
                )
            );
        }

        using var failed = new AccessLogSink();
        var down = new FakeHostedStore { FailReferences = true };
        await using var other = new AccessGateHost();
        await other.StartAsync(AccessGateHost.Socket(), services =>
        {
            services.AddSingleton<ILoggerProvider>(failed);
            services.AddSingleton<IAccessHostedStore>(down);
        });
        Assert.True(
            await UntilAsync(() =>
                failed.Entries.Contains(
                    (
                        LogLevel.Error,
                        "The access hosted work failed at references (InvalidOperationException); it is tried again at the next tick."
                    )
                )
            )
        );
    }

    [Fact]
    public async Task WithoutLoggingTheServiceStartsAndReadsTheReferencesOnce()
    {
        using var metrics = new AccessMetrics();
        // An access store without the hosted store, and nothing to log to.
        await using (ServiceProvider bare = Bare(null))
        {
            IHostedService service = Hosted(bare);
            await service.StartAsync(default);
            await service.StopAsync(default);
        }

        var store = new FakeHostedStore
        {
            Unreferable = [("tenant-1", "rule-1")],
        };
        await using ServiceProvider provider = Bare(store);
        IHostedService hosted = Hosted(provider);
        await hosted.StartAsync(default);
        Assert.True(await UntilAsync(() => store.PermanentReads == 1));
        await hosted.StopAsync(default);
        // The unreferable rule has no one to report it to, and is no failure.
        Assert.DoesNotContain(
            ("tasselli.access.audit.errors", "operation=references"),
            metrics.Seen
        );
    }

    [Fact]
    public async Task OnlyTheFirstStopWritesTheRowsAtTheHostsTime()
    {
        var store = new FakeHostedStore();
        await using var host = new AccessGateHost();
        await StartBlockedAsync(host, store);
        IHostedService service = Hosted(host.Services);
        await host.ProbeAsync("203.0.113.9");

        await service.StopAsync(default);
        (RefusedHour hour, DateTimeOffset at) = Assert.Single(store.Rows);
        // The hour and the write are both on the host's clock, which stands
        // at the start of an hour.
        Assert.Equal(host.Clock.GetUtcNow(), hour.Start);
        Assert.Equal(host.Clock.GetUtcNow(), at);
        // Stopped is stopped: a later refusal is not written by a second
        // stop.
        await host.ProbeAsync("203.0.113.9");
        await service.StopAsync(default);
        Assert.Single(store.Rows);

        // A second dispose does nothing.
        ((IDisposable)service).Dispose();
        ((IDisposable)service).Dispose();
    }

    [Fact]
    public async Task ADisposedServiceIsAlreadyStopped()
    {
        var store = new FakeHostedStore();
        await using var host = new AccessGateHost();
        await StartBlockedAsync(host, store);
        IHostedService service = Hosted(host.Services);
        await host.ProbeAsync("203.0.113.9");

        ((IDisposable)service).Dispose();
        await service.StopAsync(default);

        Assert.Empty(store.Rows);
    }

    [Fact]
    public async Task DisposeCancelsTheRoundThatIsRunning()
    {
        var hold = new TaskCompletionSource();
        var store = new FakeHostedStore { HoldMaintenance = hold.Task };
        await using var host = new AccessGateHost();
        await host.StartAsync(AccessGateHost.Socket(), services =>
            services.AddSingleton<IAccessHostedStore>(store)
        );
        // The first round waits at the references read.
        Assert.True(await UntilAsync(() => store.Holds == 1));

        ((IDisposable)Hosted(host.Services)).Dispose();
        hold.SetResult();

        Assert.False(await UntilAsync(() => store.ReferenceReads > 0, 500));
    }

    // The service once its first round is over.
    [Fact]
    public async Task TheServicePassesTheRegisteredPurgeOfRememberedFactorsToTheWork()
    {
        var store = new FakeHostedStore();
        var purge = new FakeRememberedPurge();
        await using ServiceProvider provider = Bare(store, services =>
            services.AddSingleton<IRememberedFactorPurge>(purge)
        );
        IHostedService hosted = Hosted(provider);

        await hosted.StartAsync(default);

        Assert.True(await UntilAsync(() => purge.PurgedAt.Count == 1));
        await hosted.StopAsync(default);
    }

    private static async Task StartBlockedAsync(
        AccessGateHost host,
        FakeHostedStore store
    )
    {
        await host.StartAsync(
            AccessGateHost.Socket(options =>
                options.StandingBlocks = [
                    new StandingBlock("abuse", "Abuse", ["203.0.113.0/24"]),
                ]
            ),
            services => services.AddSingleton<IAccessHostedStore>(store)
        );
        Assert.True(await UntilAsync(() => store.PermanentReads == 1));
        await Task.Delay(100);
    }

    private static ServiceProvider Bare(
        FakeHostedStore? store,
        Action<IServiceCollection>? configure = null
    )
    {
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(
            new TestClock(
                new DateTimeOffset(2026, 12, 12, 10, 0, 0, TimeSpan.Zero)
            )
        );
        services.AddTasselliAccess(options =>
            options.AddressSource = ClientAddressSource.SocketPeer
        );
        // Registered, never resolved by the hosted service.
        services.AddSingleton<IAccessPolicyStore>(_ =>
            throw new NotSupportedException()
        );
        if (store is not null)
        {
            services.AddSingleton<IAccessHostedStore>(store);
        }
        configure?.Invoke(services);
        return services.BuildServiceProvider();
    }

    private static IHostedService Hosted(IServiceProvider services) =>
        services
            .GetServices<IHostedService>()
            .Single(service => service.GetType().Name == "AccessHostedService");

    private static async Task<bool> UntilAsync(
        Func<bool> condition,
        int milliseconds = 10_000
    )
    {
        DateTime until = DateTime.UtcNow.AddMilliseconds(milliseconds);
        while (!condition())
        {
            if (DateTime.UtcNow > until)
            {
                return false;
            }
            await Task.Delay(20);
        }
        return true;
    }
}
