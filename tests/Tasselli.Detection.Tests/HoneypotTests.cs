using System.Collections.Concurrent;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Routing.Patterns;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Authentication;
using Tasselli.Detection.AspNetCore;
using Tasselli.Detection.AspNetCore.Honeypots;
using Tasselli.Detection.Drill;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// The honeypot middleware: in-memory counting, one queued budget acquisition
// per flagged source, nothing spent without a trusted address, and a
// pass-through not-found answer.
public sealed class HoneypotTests
{
    private const string Address = "192.0.2.45";

    private const string WindowError =
        "Window must be positive and AggregateWindow between zero and 24 hours.";

    [Fact]
    public async Task NothingIsWrittenBelowTheThreshold()
    {
        await using Host host = await Host.StartAsync(trusted: true);
        await host.GetAsync("/.env");
        await host.GetAsync("/.env");

        Assert.Empty(host.Signals.Signals);
        Assert.Empty(host.Limiter.Calls);
    }

    [Fact]
    public async Task OneAcquisitionIsQueuedPastTheThreshold()
    {
        await using Host host = await Host.StartAsync(trusted: true);
        for (int i = 0; i < 6; i++)
        {
            await host.GetAsync("/.env");
        }

        IReadOnlyList<ActionLimitKey> keys = await host.Limiter.NextAsync();
        Assert.Equal(
            host.Keys.For("ip:" + Address).Select(k => k.Name),
            keys.Select(k => k.Name)
        );
        SecuritySignal signal = Assert.Single(host.Signals.Signals);
        Assert.Equal(SecurityRules.HoneypotHits, signal.Rule);
        Assert.Equal(SecuritySeverity.Low, signal.Severity);
        Assert.Equal("ip:" + Address, signal.SourcePartition);

        // The window passes: the source is flagged and spends once more.
        host.Clock.Advance(TimeSpan.FromMinutes(11));
        for (int i = 0; i < 3; i++)
        {
            await host.GetAsync("/.env");
        }
        await host.Limiter.NextAsync(2);
        Assert.Equal(2, host.Limiter.Calls.Count);
        Assert.Single(host.Signals.Signals);
    }

    [Fact]
    public async Task NothingIsSpentWithoutATrustedAddress()
    {
        await using Host host = await Host.StartAsync(trusted: false);
        for (int i = 0; i < 5; i++)
        {
            await host.GetAsync("/.env");
        }

        SecuritySignal signal = Assert.Single(host.Signals.Signals);
        Assert.Equal(SecurityRules.HoneypotHits, signal.Rule);
        Assert.Null(signal.SourcePartition);
        await Task.Delay(100);
        Assert.Empty(host.Limiter.Calls);
    }

    [Fact]
    public async Task IgnoredSourcesAreNotCounted()
    {
        await using Host host = await Host.StartAsync(
            trusted: true,
            configure: o => o.IgnoredSources = ["ip:" + Address]
        );
        for (int i = 0; i < 5; i++)
        {
            await host.GetAsync("/.env");
        }

        Assert.Empty(host.Signals.Signals);
        Assert.Empty(host.Limiter.Calls);
    }

    [Fact]
    public async Task PathsMatchExactlyOrByPrefixIgnoringCase()
    {
        await using Host host = await Host.StartAsync(
            trusted: false,
            configure: o =>
            {
                o.Paths = ["/wp-admin*", "/.ENV"];
                o.Threshold = 4;
            }
        );
        await host.GetAsync("/WP-Admin/setup.php");
        await host.GetAsync("/.env");
        await host.GetAsync("/.env/");
        await host.GetAsync("/.env/other");
        await host.GetAsync("/about");
        Assert.Empty(host.Signals.Signals);

        await host.GetAsync("/wp-admin");
        SecuritySignal signal = Assert.Single(host.Signals.Signals);
        Assert.Equal(SecurityRules.HoneypotHits, signal.Rule);
    }

    [Fact]
    public async Task TheNotFoundAnswerIsTheHostsOwn()
    {
        await using Host plain = await Host.StartAsync(
            trusted: false,
            honeypots: false
        );
        await using Host guarded = await Host.StartAsync(trusted: false);

        HttpResponseMessage expected = await plain.GetAsync("/.env");
        HttpResponseMessage actual = await guarded.GetAsync("/.env");

        Assert.Equal(HttpStatusCode.NotFound, actual.StatusCode);
        Assert.Equal(expected.StatusCode, actual.StatusCode);
        Assert.Equal(
            await expected.Content.ReadAsStringAsync(),
            await actual.Content.ReadAsStringAsync()
        );
        Assert.Equal(
            expected.Headers.Select(h => h.Key).Order(),
            actual.Headers.Select(h => h.Key).Order()
        );
    }

    [Fact]
    public async Task CatchAllAndFallbackEndpointsAreIgnored()
    {
        await using Host host = await Host.StartAsync(
            trusted: false,
            map: app =>
            {
                app.MapGet("/{**slug}", (string slug) => "spa");
                app.MapFallback(() => "fallback");
                app.MapGet("/about", () => "about");
            }
        );

        HttpResponseMessage response = await host.GetAsync("/.env");
        Assert.Equal("spa", await response.Content.ReadAsStringAsync());
    }

    [Theory]
    [InlineData("/.env")]
    [InlineData("/wp-admin")]
    [InlineData("/wp-admin/{id}")]
    public async Task AMappedEndpointOnAHoneypotPathFailsAtStartup(
        string pattern
    )
    {
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                Host.StartAsync(
                    trusted: false,
                    configure: o => o.Paths = ["/.env", "/wp-admin*"],
                    map: app => app.MapGet(pattern, () => "mapped")
                )
            );
        Assert.Contains("honeypot", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task MemoryStaysBoundedUnderManySources()
    {
        var signals = new RecordingSignalWriter();
        var options = new HoneypotOptions
        {
            TrustedClientAddress = true,
            MaxTrackedSources = 100,
        };
        using var monitor = new HoneypotMonitor(
            options,
            DetectionTestTime.Clock(),
            signals,
            null,
            NullLogger.Instance
        );
        for (int i = 0; i < 5_000; i++)
        {
            monitor.Record("/.env", $"ip:198.51.100.{i % 250}-{i}");
        }

        Assert.True(monitor.TrackedSources <= 100);
        Assert.Empty(signals.Signals);
    }

    [Fact]
    public async Task NoAwaitedIoRunsOnTheRequestThread()
    {
        await using Host host = await Host.StartAsync(
            trusted: true,
            blockLimiter: true
        );
        for (int i = 0; i < 6; i++)
        {
            using HttpResponseMessage response = await host.GetAsync("/.env")
                .WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        }

        await host.Limiter.NextAsync();
        Assert.Single(host.Limiter.Calls);
    }

    [Fact]
    public async Task ConcurrentHitsFromOneSourceSpendOnce()
    {
        await using Host host = await Host.StartAsync(trusted: true);
        await Task.WhenAll(
            Enumerable
                .Range(0, 60)
                .Select(async _ =>
                {
                    using HttpResponseMessage response = await host.GetAsync(
                        "/.env"
                    );
                })
        );

        await host.Limiter.NextAsync();
        await Task.Delay(200);
        Assert.Single(host.Limiter.Calls);
        Assert.Single(host.Signals.Signals);
    }

    [Fact]
    public async Task AConflictFoundAfterStartupFailsEveryRequest()
    {
        await using Host host = await Host.StartAsync(
            trusted: true,
            mapAfter: app => app.MapGet("/.env", () => "mapped")
        );

        for (int i = 0; i < 5; i++)
        {
            using HttpResponseMessage response = await host.GetAsync("/.env");
            Assert.Equal(
                HttpStatusCode.InternalServerError,
                response.StatusCode
            );
        }
        using HttpResponseMessage other = await host.GetAsync("/about");
        Assert.Equal(HttpStatusCode.InternalServerError, other.StatusCode);
        Assert.Empty(host.Signals.Signals);
        await Task.Delay(100);
        Assert.Empty(host.Limiter.Calls);
    }

    [Theory]
    [InlineData("/{tenant}/{**rest}")]
    [InlineData("/{id:int}")]
    public async Task ParameterAndConstrainedEndpointsDoNotConflict(
        string pattern
    )
    {
        await using Host host = await Host.StartAsync(
            trusted: false,
            map: app => app.MapGet(pattern, () => "mapped")
        );

        using HttpResponseMessage response = await host.GetAsync("/.env");
        Assert.NotEqual(
            HttpStatusCode.InternalServerError,
            response.StatusCode
        );
    }

    [Fact]
    public async Task AnUnconstrainedParameterOnAHoneypotPathFailsAtStartup()
    {
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            Host.StartAsync(
                trusted: false,
                configure: o => o.Paths = ["/.env"],
                map: app => app.MapGet("/{file}", (string file) => "mapped")
            )
        );
    }

    [Fact]
    public async Task AnOptionalConstrainedParameterLeftOutStillConflicts()
    {
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            Host.StartAsync(
                trusted: false,
                configure: o => o.Paths = ["/.env"],
                map: app => app.MapGet("/.env/{v:int?}", (int? v) => "mapped")
            )
        );
    }

    [Fact]
    public async Task TheLeastRecentlyUsedSourceIsEvicted()
    {
        var signals = new RecordingSignalWriter();
        using var monitor = new HoneypotMonitor(
            new HoneypotOptions
            {
                TrustedClientAddress = true,
                MaxTrackedSources = 2,
                Threshold = 3,
            },
            DetectionTestTime.Clock(),
            signals,
            null,
            NullLogger.Instance
        );
        monitor.Record("/.env", "ip:a");
        monitor.Record("/.env", "ip:b");
        monitor.Record("/.env", "ip:a");
        monitor.Record("/.env", "ip:c");
        monitor.Record("/.env", "ip:a");
        monitor.Record("/.env", "ip:b");
        monitor.Record("/.env", "ip:b");

        SecuritySignal signal = Assert.Single(signals.Signals);
        Assert.Equal("ip:a", signal.SourcePartition);
        await Task.CompletedTask;
    }

    [Fact]
    public async Task AFullQueueDropsAJobAndTheNextHitTriesAgain()
    {
        var limiter = new RecordingLimiter(block: true);
        var services = new ServiceCollection();
        services.AddSingleton<IAuthenticationAttemptLimiter>(limiter);
        services.AddSingleton(
            new LoginNetworkKeys(
                Options.Create(new PasswordCredentialOptions()),
                Options.Create(new TasselliIdentityOptions())
            )
        );
        await using ServiceProvider provider = services.BuildServiceProvider();
        using var monitor = new HoneypotMonitor(
            new HoneypotOptions
            {
                TrustedClientAddress = true,
                MaxTrackedSources = 5_000,
                Threshold = 1,
            },
            DetectionTestTime.Clock(),
            new RecordingSignalWriter(),
            provider.GetRequiredService<IServiceScopeFactory>(),
            NullLogger.Instance
        );
        // The worker takes the first job and blocks; 1,024 more fill the queue.
        monitor.Record("/.env", "ip:first");
        await limiter.NextAsync();
        for (int i = 0; i < 1_024; i++)
        {
            monitor.Record("/.env", $"ip:fill-{i}");
        }
        monitor.Record("/.env", "ip:late");
        Assert.Equal(1, monitor.DroppedJobs);

        limiter.Release.SetResult();
        await limiter.NextAsync(1_025);
        monitor.Record("/.env", "ip:late");
        await limiter.NextAsync(1_026);
        Assert.Equal(1, monitor.DroppedJobs);
    }

    [Theory]
    [InlineData(0, 10_000, 10, 60, "Threshold must be between 1 and 1000.")]
    [InlineData(1_001, 10_000, 10, 60, "Threshold must be between 1 and 1000.")]
    [InlineData(3, 0, 10, 60, "MaxTrackedSources must be at least 1.")]
    [InlineData(3, 10_000, 0, 60, WindowError)]
    [InlineData(3, 10_000, 10, 0, WindowError)]
    [InlineData(3, 10_000, 10, 24 * 60 + 1, WindowError)]
    public async Task InvalidOptionsAreRejected(
        int threshold,
        int maxTrackedSources,
        int windowMinutes,
        int aggregateMinutes,
        string expected
    )
    {
        ArgumentException error = await Assert.ThrowsAsync<ArgumentException>(
            () =>
                Host.StartAsync(trusted: false, configure: o =>
                {
                    o.Threshold = threshold;
                    o.MaxTrackedSources = maxTrackedSources;
                    o.Window = TimeSpan.FromMinutes(windowMinutes);
                    o.AggregateWindow = TimeSpan.FromMinutes(aggregateMinutes);
                })
        );
        Assert.Equal("options", error.ParamName);
        Assert.Equal(expected + " (Parameter 'options')", error.Message);
    }

    [Theory]
    [InlineData(1, 10_000, 60)]
    [InlineData(1_000, 10_000, 60)]
    [InlineData(3, 1, 60)]
    [InlineData(3, 10_000, 24 * 60)]
    public async Task TheBoundsOfEachOptionAreAccepted(
        int threshold,
        int maxTrackedSources,
        int aggregateMinutes
    )
    {
        await using Host host = await Host.StartAsync(
            trusted: false,
            configure: o =>
            {
                o.Threshold = threshold;
                o.MaxTrackedSources = maxTrackedSources;
                o.AggregateWindow = TimeSpan.FromMinutes(aggregateMinutes);
            }
        );

        using HttpResponseMessage response = await host.GetAsync("/.env");
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task ATrustedAddressWithoutLoginNetworkKeysFailsAtStartup()
    {
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                Host.StartAsync(trusted: true, services: s =>
                    s.RemoveAll<LoginNetworkKeys>()
                )
            );
        Assert.Equal(
            "Spending login budgets (TrustedClientAddress) requires AddTasselliIdentity, which registers LoginNetworkKeys.",
            error.Message
        );
    }

    [Fact]
    public async Task NoPathsLeaveTheDrillProbeDetached()
    {
        var probe = new DrillHoneypotProbe();
        await using Host host = await Host.StartAsync(
            trusted: true,
            configure: o => o.Paths = [],
            services: s => s.AddSingleton(probe)
        );

        Assert.Null(probe.Current);
        Assert.Equal(
            HttpStatusCode.NotFound,
            (await host.GetAsync("/.env")).StatusCode
        );
    }

    [Theory]
    [InlineData("/admin*", "/admin/drill")]
    [InlineData("/admin*|/.env", "/.env")]
    public async Task TheDrillProbeGetsAPathTheMiddlewareMatches(
        string paths,
        string expected
    )
    {
        var probe = new DrillHoneypotProbe();
        await using Host host = await Host.StartAsync(
            trusted: true,
            configure: o =>
            {
                o.Paths = [.. paths.Split('|')];
                o.Threshold = 7;
            },
            services: s => s.AddSingleton(probe)
        );

        HoneypotInfo info = Assert.IsType<HoneypotInfo>(probe.Current);
        Assert.Equal(new HoneypotInfo(true, 7, expected), info);
    }

    [Fact]
    public void AnAnonymousPartitionCountsTowardTheGlobalAggregate()
    {
        var signals = new RecordingSignalWriter();
        using var monitor = new HoneypotMonitor(
            new HoneypotOptions { TrustedClientAddress = true, Threshold = 2 },
            DetectionTestTime.Clock(),
            signals,
            null,
            NullLogger.Instance
        );
        monitor.Record("/.env", "anonymous");
        monitor.Record("/.env", null);

        SecuritySignal signal = Assert.Single(signals.Signals);
        Assert.Null(signal.SourcePartition);
        Assert.Equal(0, monitor.TrackedSources);
    }

    [Fact]
    public async Task ADroppedJobWarnsOncePerWindow()
    {
        var limiter = new RecordingLimiter(block: true);
        await using ServiceProvider provider = LimiterServices(limiter);
        TestClock clock = DetectionTestTime.Clock();
        var logger = new CountingLogger<HoneypotMonitor>();
        var options = new HoneypotOptions
        {
            TrustedClientAddress = true,
            MaxTrackedSources = 5_000,
            Threshold = 1,
            Window = TimeSpan.FromMinutes(10),
        };
        using var monitor = new HoneypotMonitor(
            options,
            clock,
            new RecordingSignalWriter(),
            provider.GetRequiredService<IServiceScopeFactory>(),
            logger
        );
        monitor.Record("/.env", "ip:first");
        await limiter.NextAsync();
        for (int i = 0; i < 1_024; i++)
        {
            monitor.Record("/.env", $"ip:fill-{i}");
        }

        monitor.Record("/.env", "ip:late-1");
        monitor.Record("/.env", "ip:late-2");
        Assert.Equal(2, monitor.DroppedJobs);
        Assert.Equal(1, logger.Warnings);
        clock.Advance(options.Window - TimeSpan.FromTicks(1));
        monitor.Record("/.env", "ip:late-3");
        Assert.Equal(1, logger.Warnings);
        clock.Advance(TimeSpan.FromTicks(1));
        monitor.Record("/.env", "ip:late-4");
        Assert.Equal(4, monitor.DroppedJobs);
        Assert.Equal(2, logger.Warnings);
        limiter.Release.SetResult();
    }

    [Fact]
    public void ALongDetailIsCutBetweenCharacters()
    {
        var signals = new RecordingSignalWriter();
        using var monitor = new HoneypotMonitor(
            new HoneypotOptions
            {
                Threshold = 3,
                Window = TimeSpan.FromMinutes(10),
            },
            DetectionTestTime.Clock(),
            signals,
            null,
            NullLogger.Instance
        );
        string face = char.ConvertFromUtf32(0x1F600);
        string path = "/abc" + string.Concat(Enumerable.Repeat(face, 120));
        for (int i = 0; i < 3; i++)
        {
            monitor.Record(path, null);
        }

        // "path=/abc" is 9 bytes and each face 4, so 97 faces fit in 400.
        Assert.Equal(
            "path=/abc" + string.Concat(Enumerable.Repeat(face, 97)),
            Assert.Single(signals.Signals).Detail
        );
    }

    [Fact]
    public void ADetailOfExactlyFourHundredBytesIsKeptWhole()
    {
        var signals = new RecordingSignalWriter();
        using var monitor = new HoneypotMonitor(
            new HoneypotOptions
            {
                Threshold = 3,
                Window = TimeSpan.FromMinutes(10),
            },
            DetectionTestTime.Clock(),
            signals,
            null,
            NullLogger.Instance
        );
        // "path=" is 5 bytes and " hits=3 window=600s" 19.
        string path = "/" + new string('a', 375);
        for (int i = 0; i < 3; i++)
        {
            monitor.Record(path, null);
        }

        string detail = Assert.Single(signals.Signals).Detail!;
        Assert.Equal(400, detail.Length);
        Assert.Equal("path=" + path + " hits=3 window=600s", detail);
    }

    [Fact]
    public void HitsSpanningExactlyTheWindowReachTheThreshold()
    {
        var signals = new RecordingSignalWriter();
        TestClock clock = DetectionTestTime.Clock();
        var options = new HoneypotOptions
        {
            TrustedClientAddress = true,
            Threshold = 3,
            Window = TimeSpan.FromMinutes(10),
        };
        using var monitor = new HoneypotMonitor(
            options,
            clock,
            signals,
            null,
            NullLogger.Instance
        );

        monitor.Record("/.env", "ip:exact");
        monitor.Record("/.env", "ip:late");
        clock.Advance(TimeSpan.FromMinutes(5));
        monitor.Record("/.env", "ip:exact");
        monitor.Record("/.env", "ip:late");
        clock.Advance(TimeSpan.FromMinutes(5));
        monitor.Record("/.env", "ip:exact");
        clock.Advance(TimeSpan.FromTicks(1));
        monitor.Record("/.env", "ip:late");

        Assert.Equal(
            "ip:exact",
            Assert.Single(signals.Signals).SourcePartition
        );
    }

    [Fact]
    public void AFlaggedSourceSignalsAgainExactlyOneAggregateWindowLater()
    {
        var signals = new RecordingSignalWriter();
        TestClock clock = DetectionTestTime.Clock();
        var options = new HoneypotOptions
        {
            TrustedClientAddress = true,
            Threshold = 1,
            AggregateWindow = TimeSpan.FromHours(1),
        };
        using var monitor = new HoneypotMonitor(
            options,
            clock,
            signals,
            null,
            NullLogger.Instance
        );

        monitor.Record("/.env", "ip:a");
        clock.Advance(options.AggregateWindow - TimeSpan.FromTicks(1));
        monitor.Record("/.env", "ip:a");
        Assert.Single(signals.Signals);
        clock.Advance(TimeSpan.FromTicks(1));
        monitor.Record("/.env", "ip:a");

        Assert.Equal(2, signals.Signals.Count);
    }

    [Fact]
    public async Task AFlaggedSourceSpendsAgainExactlyOneWindowLater()
    {
        var limiter = new RecordingLimiter();
        await using ServiceProvider provider = LimiterServices(limiter);
        TestClock clock = DetectionTestTime.Clock();
        var options = new HoneypotOptions
        {
            TrustedClientAddress = true,
            Threshold = 1,
            Window = TimeSpan.FromMinutes(10),
        };
        using var monitor = new HoneypotMonitor(
            options,
            clock,
            new RecordingSignalWriter(),
            provider.GetRequiredService<IServiceScopeFactory>(),
            NullLogger.Instance
        );

        monitor.Record("/.env", "ip:a");
        await limiter.NextAsync();
        clock.Advance(options.Window - TimeSpan.FromTicks(1));
        monitor.Record("/.env", "ip:a");
        await Task.Delay(100);
        Assert.Single(limiter.Calls);
        clock.Advance(TimeSpan.FromTicks(1));
        monitor.Record("/.env", "ip:a");

        await limiter.NextAsync(2);
        Assert.Equal(2, limiter.Calls.Count);
    }

    [Fact]
    public async Task QueuedJobsAreNotSpentOnceTheMonitorStops()
    {
        var limiter = new RecordingLimiter(block: true);
        await using ServiceProvider provider = LimiterServices(limiter);
        var monitor = new HoneypotMonitor(
            new HoneypotOptions { TrustedClientAddress = true, Threshold = 1 },
            DetectionTestTime.Clock(),
            new RecordingSignalWriter(),
            provider.GetRequiredService<IServiceScopeFactory>(),
            NullLogger.Instance
        );
        monitor.Record("/.env", "ip:first");
        await limiter.NextAsync();
        monitor.Record("/.env", "ip:second");
        monitor.Record("/.env", "ip:third");

        monitor.Dispose();

        Assert.Single(limiter.Calls);
    }

    [Fact]
    public async Task TheSummaryCountsTheHitsOfEachAggregateWindow()
    {
        var signals = new RecordingSignalWriter();
        using var monitor = new HoneypotMonitor(
            new HoneypotOptions { AggregateWindow = TimeSpan.FromSeconds(1) },
            DetectionTestTime.Clock(),
            signals,
            null,
            NullLogger.Instance
        );
        monitor.Record("/.env", null);
        monitor.Record("/.env", null);

        DateTime limit = DateTime.UtcNow.AddSeconds(10);
        while (signals.Signals.IsEmpty && DateTime.UtcNow < limit)
        {
            await Task.Delay(20);
        }
        SecuritySignal summary = Assert.Single(signals.Signals);
        Assert.Equal(SecurityRules.HoneypotSummary, summary.Rule);
        Assert.Null(summary.SourcePartition);
        Assert.Equal("hits=2 flagged=0 window=1s", summary.Detail);
    }

    [Fact]
    public void PathsStartWithASlashAndNoneLeavesThemEmpty()
    {
        Assert.True(new HoneypotPaths(default).IsEmpty);
        Assert.True(new HoneypotPaths([]).IsEmpty);
        Assert.False(new HoneypotPaths(["/.env"]).IsEmpty);
        Assert.False(new HoneypotPaths(["/wp-admin*"]).IsEmpty);

        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            new HoneypotPaths([".env"])
        );
        Assert.Equal("paths", error.ParamName);
    }

    [Fact]
    public void AConstraintThatThrowsCountsAsNotMatching()
    {
        var paths = new HoneypotPaths(["/.env", "/wp-admin*"]);

        Assert.Throws<InvalidOperationException>(() =>
            paths.EnsureNoMappedEndpoint([Source(new RouteValueDictionary())])
        );
        Assert.Null(
            Record.Exception(() =>
                paths.EnsureNoMappedEndpoint([
                    Source(
                        new RouteValueDictionary
                        {
                            ["file"] = new ThrowingConstraint(),
                        }
                    ),
                ])
            )
        );
    }

    [Theory]
    [InlineData("/", "//")]
    [InlineData("/", "///")]
    [InlineData("/.env", "//.env")]
    [InlineData("/.env", "/.env//")]
    [InlineData("/wp-admin/*", "//wp-admin/x")]
    [InlineData("/wp-admin/*", "/wp-admin//x")]
    [InlineData("/a//b", "/a/b")]
    [InlineData("/a//b", "/a///b/")]
    [InlineData("/.env", "/.env%2F")]
    [InlineData("/.env", "/%2F.env")]
    [InlineData("/.env", "/%2f.env%2f%2F")]
    [InlineData("/wp-admin/*", "/wp-admin%2Fsetup.php")]
    [InlineData("/a//b", "/a%2F%2Fb")]
    public void RepeatedOrEncodedSlashesCountAsOne(string configured, string request)
    {
        var paths = new HoneypotPaths([configured]);

        Assert.Equal(configured, paths.Match(new PathString(request)));
    }

    [Theory]
    [InlineData("/", "/x")]
    [InlineData("/", "")]
    [InlineData("/.env", "/.env/x")]
    [InlineData("/wp-admin/*", "/wp-adminx")]
    [InlineData("/.env", "/.env%2")]
    [InlineData("/.env", "/.env%252F")]
    public void CollapsedSlashesMatchNothingElse(
        string configured,
        string request
    )
    {
        var paths = new HoneypotPaths([configured]);

        Assert.Null(paths.Match(new PathString(request)));
    }

    [Fact]
    public void AConfiguredPathWithRepeatedSlashesConflictsWithItsMappedEndpoint()
    {
        var paths = new HoneypotPaths(["/api//x"]);

        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() =>
                paths.EnsureNoMappedEndpoint([
                    new DefaultEndpointDataSource(
                        new RouteEndpoint(
                            _ => Task.CompletedTask,
                            RoutePatternFactory.Parse("/api/x"),
                            0,
                            EndpointMetadataCollection.Empty,
                            "x"
                        )
                    ),
                ])
            );
        Assert.Contains("'/api//x'", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ARequestWithRepeatedSlashesIsAHit()
    {
        await using Host host = await Host.StartAsync(
            trusted: false,
            configure: o =>
            {
                o.Paths = ["/wp-admin*", "/.env"];
                o.Threshold = 2;
            }
        );
        await host.GetAbsoluteAsync("http://localhost//.env");
        Assert.Empty(host.Signals.Signals);

        await host.GetAbsoluteAsync("http://localhost//wp-admin//setup.php");
        SecuritySignal signal = Assert.Single(host.Signals.Signals);
        Assert.Equal(SecurityRules.HoneypotHits, signal.Rule);
    }

    private static ServiceProvider LimiterServices(RecordingLimiter limiter)
    {
        var services = new ServiceCollection();
        services.AddSingleton<IAuthenticationAttemptLimiter>(limiter);
        services.AddSingleton(
            new LoginNetworkKeys(
                Options.Create(new PasswordCredentialOptions()),
                Options.Create(new TasselliIdentityOptions())
            )
        );
        return services.BuildServiceProvider();
    }

    private static DefaultEndpointDataSource Source(
        RouteValueDictionary policies
    ) =>
        new(
            new RouteEndpoint(
                _ => Task.CompletedTask,
                RoutePatternFactory.Parse("/{file}", null, policies),
                0,
                EndpointMetadataCollection.Empty,
                "file"
            )
        );

    private sealed class Host : IAsyncDisposable
    {
        private readonly WebApplication _app;
        private readonly HttpClient _client;

        public RecordingSignalWriter Signals { get; }

        public RecordingLimiter Limiter { get; }

        public TestClock Clock { get; }

        public LoginNetworkKeys Keys { get; }

        private Host(
            WebApplication app,
            RecordingSignalWriter signals,
            RecordingLimiter limiter,
            TestClock clock,
            LoginNetworkKeys keys
        )
        {
            _app = app;
            _client = app.GetTestClient();
            Signals = signals;
            Limiter = limiter;
            Clock = clock;
            Keys = keys;
        }

        public static async Task<Host> StartAsync(
            bool trusted,
            Action<HoneypotOptions>? configure = null,
            Action<WebApplication>? map = null,
            bool honeypots = true,
            Action<WebApplication>? mapAfter = null,
            bool blockLimiter = false,
            Action<IServiceCollection>? services = null
        )
        {
            WebApplicationBuilder builder = WebApplication.CreateBuilder();
            builder.WebHost.UseTestServer();
            var signals = new RecordingSignalWriter();
            var limiter = new RecordingLimiter(blockLimiter);
            TestClock clock = DetectionTestTime.Clock();
            var keys = new LoginNetworkKeys(
                Options.Create(new PasswordCredentialOptions()),
                Options.Create(new TasselliIdentityOptions())
            );
            builder.Services.AddSingleton<ISecuritySignalWriter>(signals);
            builder.Services.AddSingleton<IAuthenticationAttemptLimiter>(
                limiter
            );
            builder.Services.AddSingleton(keys);
            builder.Services.AddSingleton<TimeProvider>(clock);
            services?.Invoke(builder.Services);
            WebApplication app = builder.Build();
            app.Use(
                (context, next) =>
                {
                    context.Connection.RemoteIpAddress = IPAddress.Parse(
                        Address
                    );
                    return next(context);
                }
            );
            app.Use(
                async (context, next) =>
                {
                    try
                    {
                        await next(context);
                    }
                    catch (InvalidOperationException)
                    {
                        context.Response.StatusCode = 500;
                    }
                }
            );
            map?.Invoke(app);
            if (honeypots)
            {
                app.UseTasselliHoneypots(options =>
                {
                    options.TrustedClientAddress = trusted;
                    configure?.Invoke(options);
                });
            }
            mapAfter?.Invoke(app);
            await app.StartAsync();
            return new Host(app, signals, limiter, clock, keys);
        }

        public Task<HttpResponseMessage> GetAsync(string path) =>
            _client.GetAsync(new Uri(path, UriKind.Relative));

        // A relative "//x" would name the host x; an absolute URI keeps the
        // repeated slashes in the request path.
        public Task<HttpResponseMessage> GetAbsoluteAsync(string uri) =>
            _client.GetAsync(new Uri(uri, UriKind.Absolute));

        public async ValueTask DisposeAsync()
        {
            _client.Dispose();
            await _app.DisposeAsync();
        }
    }

    private sealed class RecordingLimiter(bool block = false)
        : IAuthenticationAttemptLimiter
    {
        public ConcurrentQueue<IReadOnlyList<ActionLimitKey>> Calls { get; } =
            new();

        public TaskCompletionSource Release { get; } = new();

        public async Task<Result> TryAcquireAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset now,
            CancellationToken cancellationToken
        )
        {
            Calls.Enqueue(keys);
            if (block)
            {
                await Release.Task.WaitAsync(cancellationToken);
            }
            return Result.Success();
        }

        public Task ReleaseAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset acquiredAt,
            CancellationToken cancellationToken
        ) => Task.CompletedTask;

        // Waits until count acquisitions were made and returns the last keys.
        public async Task<IReadOnlyList<ActionLimitKey>> NextAsync(
            int count = 1
        )
        {
            DateTime limit = DateTime.UtcNow.AddSeconds(10);
            while (Calls.Count < count && DateTime.UtcNow < limit)
            {
                await Task.Delay(10);
            }
            Assert.True(Calls.Count >= count);
            return Calls.Last();
        }
    }

    private sealed class ThrowingConstraint : IRouteConstraint
    {
        public bool Match(
            HttpContext? httpContext,
            IRouter? route,
            string routeKey,
            RouteValueDictionary values,
            RouteDirection routeDirection
        ) => throw new FormatException("Constraint failure.");
    }
}
