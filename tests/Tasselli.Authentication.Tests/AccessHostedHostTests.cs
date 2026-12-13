using System.Collections.Concurrent;
using System.Globalization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.Detection;
using Tasselli.Authentication.Access;

namespace Tasselli.Integrations.Tests;

// The gate feeding the hourly counts and the signals, and the hosted service
// that writes them when the host stops.
public sealed class AccessHostedHostTests
{
    [Fact]
    public async Task AddTasselliAccessRegistersTheHostedServiceOnceNextToTheRefresh()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(AccessGateHost.Socket());

        string[] names =
        [
            .. host
                .Services.GetServices<IHostedService>()
                .Select(service => service.GetType().Name),
        ];

        Assert.Single(names, name => name == "AccessHostedService");
        Assert.Single(names, name => name == "AccessBlockRefreshService");
    }

    [Fact]
    public async Task ABlockedRequestIsSignalledOnceAndWrittenWhenTheHostStops()
    {
        var store = new FakeHostedStore();
        var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(options =>
                options.StandingBlocks = [
                    new StandingBlock("abuse", "Abuse", ["203.0.113.0/24"]),
                ]
            ),
            services => services.AddSingleton<IAccessHostedStore>(store)
        );

        await host.ProbeAsync("203.0.113.9");
        await host.ProbeAsync("203.0.113.10");
        await host.ProbeAsync("198.51.100.9");
        // The first tick wrote the standing snapshot, with its signal.
        (StandingSnapshot snapshot, _) = Assert.Single(store.Standing);
        Assert.Equal(1, snapshot.Count);
        Assert.Equal(
            ["tasselli.access.block.hit", "tasselli.access.block.standing"],
            host.SignalRules().Order(StringComparer.Ordinal)
        );
        SecuritySignal hit = Assert.Single(host.Signals, signal =>
            signal.Rule == "tasselli.access.block.hit"
        );
        Assert.Equal("b:standing", hit.PlacementKey);
        Assert.Equal(SecuritySeverity.Low, hit.Severity);
        Assert.Null(hit.SourcePartition);
        Assert.Empty(store.Rows);

        await host.DisposeAsync();

        (RefusedHour hour, _) = Assert.Single(store.Rows);
        Assert.Equal("standing", hour.BlockId);
        // Each probe asks two points, the refresh lookup and Anonymous.
        Assert.Equal(4, hour.Hits);
        Assert.Empty(hour.Sources);
    }

    [Fact]
    public async Task AHostCountryDenialIsCountedAndSignalledByCountry()
    {
        var store = new FakeHostedStore { CapturesSources = true };
        var host = new AccessGateHost();
        host.Resolver.Country = "RU";
        await host.StartAsync(
            AccessGateHost.Socket(options =>
                options.Countries = new CountryConditions(["RU"], [])
            ),
            services => services.AddSingleton<IAccessHostedStore>(store)
        );

        await host.ProbeAsync("203.0.113.9");
        await host.ProbeAsync("203.0.113.9");
        await host.DisposeAsync();

        RefusedHour hour = Assert.Single(store.Rows).Hour;
        Assert.Equal("RU", hour.Country);
        Assert.Null(hour.BlockId);
        Assert.Equal(2, hour.Hits);
        // The partition is the one of the connection, as the limits use.
        RefusedSource source = Assert.Single(hour.Sources);
        Assert.Equal("ip:203.0.113.9", source.Partition);
        Assert.Equal(2, source.Hits);
        SecuritySignal signal = Assert.Single(host.Signals, s =>
            s.Rule == "tasselli.access.country.denied"
        );
        Assert.Equal("country:RU:host", signal.PlacementKey);
        Assert.Equal(SecuritySeverity.Low, signal.Severity);
    }

    [Fact]
    public async Task ABlockMatchedByTheSocketPeerOfARequestWithoutAnAddressIsCounted()
    {
        var store = new FakeHostedStore();
        var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Bff(options =>
                options.StandingBlocks = [
                    new StandingBlock("abuse", "Abuse", ["203.0.113.0/24"]),
                ]
            ),
            services => services.AddSingleton<IAccessHostedStore>(store)
        );

        AccessGateHost.ProbeResult result = await host.ProbeAsync(
            "203.0.113.9",
            ("X-Bff-Secret", AccessGateHost.Secret),
            ("X-Bff-Client-IP", "198.51.100.7")
        );
        await host.DisposeAsync();

        Assert.Null(result.Text("address"));
        RefusedHour hour = Assert.Single(store.Rows).Hour;
        Assert.Equal("standing", hour.BlockId);
        Assert.Equal(2, hour.Hits);
    }

    [Fact]
    public async Task TheDominantAddressRuleOfTheHostLeavesOutItsBffPeers()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(AccessGateHost.Bff());
        AccessAddressWatch watch =
            host.Services.GetRequiredService<AccessAddressWatch>();

        for (int subject = 0; subject < 30; subject++)
        {
            watch.ObserveSubject(
                System.Net.IPAddress.Parse("10.1.0.5"),
                null,
                "s" + subject
            );
        }
        host.Clock.Advance(TimeSpan.FromMinutes(11));
        watch.Tick(host.Clock.GetUtcNow());

        Assert.DoesNotContain(host.Signals, signal =>
            signal.Rule == "tasselli.access.address.dominant"
        );
    }

    [Fact]
    public async Task OnlyRequestsThroughABffPeerCountTowardTheUnknownAddressRule()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(AccessGateHost.Bff());
        AccessAddressWatch watch =
            host.Services.GetRequiredService<AccessAddressWatch>();

        // Direct native clients have no address under BffAuthenticated and
        // never raise the rule.
        for (int request = 0; request < 25; request++)
        {
            using HttpResponseMessage direct = await host.SendAsync(
                "203.0.113.5"
            );
        }
        host.Clock.Advance(TimeSpan.FromMinutes(11));
        watch.Tick(host.Clock.GetUtcNow());
        Assert.DoesNotContain(host.Signals, signal =>
            signal.Rule == "tasselli.access.address.unknown"
        );

        // A BFF that forwards no visitor address does.
        for (int request = 0; request < 25; request++)
        {
            using HttpResponseMessage bff = await host.SendAsync(
                "10.1.0.5",
                ("X-Bff-Secret", AccessGateHost.Secret)
            );
        }
        host.Clock.Advance(TimeSpan.FromMinutes(11));
        watch.Tick(host.Clock.GetUtcNow());
        SecuritySignal signal = Assert.Single(host.Signals, s =>
            s.Rule == "tasselli.access.address.unknown"
        );
        Assert.Equal(SecuritySeverity.High, signal.Severity);
    }

    [Fact]
    public async Task AllowedAndUnavailableRequestsLeaveNoRowAndAHostWithoutAStoreStartsClean()
    {
        var store = new FakeHostedStore();
        var host = new AccessGateHost();
        await host.StartAsync(AccessGateHost.Socket(), services =>
            services.AddSingleton<IAccessHostedStore>(store)
        );
        await host.ProbeAsync("198.51.100.9");
        await host.DisposeAsync();
        Assert.Empty(store.Rows);

        await using var without = new AccessGateHost();
        await without.StartAsync(AccessGateHost.Socket());
        await without.ProbeAsync("198.51.100.9");
        Assert.Empty(without.Errors);
    }

    [Fact]
    public async Task AStoreThatHangsDelaysNeitherTheStartNorTheStop()
    {
        var hold = new TaskCompletionSource();
        var store = new FakeHostedStore { HoldMaintenance = hold.Task };
        var host = new AccessGateHost();

        Task start = host.StartAsync(AccessGateHost.Socket(), services =>
            services.AddSingleton<IAccessHostedStore>(store)
        );
        Assert.Same(
            start,
            await Task.WhenAny(start, Task.Delay(TimeSpan.FromSeconds(10)))
        );
        await start;
        Assert.Single(store.Standing);

        // The first tick waits on the store; the stop cancels it.
        Task stop = host.DisposeAsync().AsTask();
        Assert.Same(
            stop,
            await Task.WhenAny(stop, Task.Delay(TimeSpan.FromSeconds(10)))
        );
        await stop;
        hold.SetResult();
    }

    [Fact]
    public async Task AnAccessStoreWithoutTheHostedStoreIsReportedOnce()
    {
        using var warnings = new WarningSink();
        await using var host = new AccessGateHost();
        await host.StartAsync(AccessGateHost.Socket(), services =>
            services.AddSingleton<ILoggerProvider>(warnings)
        );

        Assert.Single(warnings.Messages, message =>
            message.Contains(
                "without the hosted store",
                StringComparison.Ordinal
            )
        );

        // With the hosted store there is nothing to report.
        using var clean = new WarningSink();
        await using var full = new AccessGateHost();
        await full.StartAsync(AccessGateHost.Socket(), services =>
        {
            services.AddSingleton<ILoggerProvider>(clean);
            services.AddSingleton<IAccessHostedStore>(new FakeHostedStore());
        });
        Assert.DoesNotContain(clean.Messages, message =>
            message.Contains(
                "without the hosted store",
                StringComparison.Ordinal
            )
        );
    }

    [Fact]
    public async Task StartLogsTheStandingBlockCountAndWarnsAboveTheLimit()
    {
        using var small = new AccessLogSink();
        await using (var host = new AccessGateHost())
        {
            await host.StartAsync(
                AccessGateHost.Socket(options =>
                    options.StandingBlocks = [
                        new StandingBlock("abuse", "Abuse", ["203.0.113.0/24"]),
                    ]
                ),
                services => services.AddSingleton<ILoggerProvider>(small)
            );
        }
        (LogLevel level, string message) = Assert.Single(small.Entries, entry =>
            entry.Message.Contains(
                "standing access blocks",
                StringComparison.Ordinal
            )
        );
        Assert.Equal(LogLevel.Information, level);
        Assert.Matches(
            "^Built 1 standing access blocks in [0-9]+ ms\\.$",
            message
        );

        using var large = new AccessLogSink();
        await using var big = new AccessGateHost();
        await big.StartAsync(
            AccessGateHost.Socket(options =>
                options.StandingBlocks = [
                    .. Enumerable
                        .Range(0, 100_001)
                        .Select(n => new StandingBlock(
                            "s" + n.ToString(CultureInfo.InvariantCulture),
                            "Abuse",
                            [
                                string.Create(
                                    CultureInfo.InvariantCulture,
                                    $"11.{n >> 16}.{(n >> 8) & 255}.{n & 255}"
                                ),
                            ]
                        )),
                ]
            ),
            services => services.AddSingleton<ILoggerProvider>(large)
        );
        Assert.Contains(large.Entries, entry =>
            entry.Level == LogLevel.Information
            && entry.Message.StartsWith(
                "Built 100001 standing access blocks in ",
                StringComparison.Ordinal
            )
        );
        Assert.Contains(large.Entries, entry =>
            entry.Level == LogLevel.Warning
            && entry.Message.StartsWith(
                "100001 standing access blocks are configured, more than 100000",
                StringComparison.Ordinal
            )
        );
    }

    [Fact]
    public async Task AStoreThatFailsAtStopNeverBreaksTheShutdown()
    {
        var store = new FakeHostedStore { FailRows = true };
        var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(options =>
                options.StandingBlocks = [
                    new StandingBlock("abuse", "Abuse", ["203.0.113.0/24"]),
                ]
            ),
            services => services.AddSingleton<IAccessHostedStore>(store)
        );
        await host.ProbeAsync("203.0.113.9");

        await host.DisposeAsync();

        Assert.Empty(store.Rows);
    }
}

// Keeps the warnings of the access category.
internal sealed class WarningSink : ILoggerProvider
{
    public ConcurrentQueue<string> Messages { get; } = new();

    public ILogger CreateLogger(string categoryName) =>
        new Sink(categoryName, Messages);

    public void Dispose() { }

    private sealed class Sink(string category, ConcurrentQueue<string> queue)
        : ILogger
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
            if (
                logLevel == LogLevel.Warning
                && category == "Tasselli.Authentication.Access"
            )
            {
                queue.Enqueue(formatter(state, exception));
            }
        }
    }
}

// Keeps every entry of the access category with its level.
internal sealed class AccessLogSink : ILoggerProvider
{
    public ConcurrentQueue<(LogLevel Level, string Message)> Entries { get; } =
        new();

    public ILogger CreateLogger(string categoryName) =>
        new Sink(categoryName, Entries);

    public void Dispose() { }

    private sealed class Sink(
        string category,
        ConcurrentQueue<(LogLevel, string)> queue
    ) : ILogger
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
            if (category == "Tasselli.Authentication.Access")
            {
                queue.Enqueue((logLevel, formatter(state, exception)));
            }
        }
    }
}
