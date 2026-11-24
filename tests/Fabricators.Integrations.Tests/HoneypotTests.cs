using System.Collections.Concurrent;
using System.Net;
using Fabricators.Application.Security.ActionLimits;
using Fabricators.Application.Security.Detection;
using Fabricators.Application.Security.Passwords;
using Fabricators.Authentication;
using Fabricators.Detection.AspNetCore;
using Fabricators.Detection.AspNetCore.Honeypots;
using Fabricators.Kernel.Common;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Fabricators.Integrations.Tests;

// The honeypot middleware: in-memory counting, one queued budget acquisition
// per flagged source, nothing spent without a trusted address, and a
// pass-through not-found answer.
public sealed class HoneypotTests
{
    private const string Address = "192.0.2.45";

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
                app.MapGet("/{**slug}", () => "spa");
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

    private sealed class Host : IAsyncDisposable
    {
        private readonly WebApplication _app;
        private readonly HttpClient _client;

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

        public RecordingSignalWriter Signals { get; }

        public RecordingLimiter Limiter { get; }

        public TestClock Clock { get; }

        public LoginNetworkKeys Keys { get; }

        public static async Task<Host> StartAsync(
            bool trusted,
            Action<HoneypotOptions>? configure = null,
            Action<WebApplication>? map = null,
            bool honeypots = true
        )
        {
            WebApplicationBuilder builder = WebApplication.CreateBuilder();
            builder.WebHost.UseTestServer();
            var signals = new RecordingSignalWriter();
            var limiter = new RecordingLimiter();
            TestClock clock = DetectionTestTime.Clock();
            var keys = new LoginNetworkKeys(
                Options.Create(new PasswordCredentialOptions()),
                Options.Create(new FoundationIdentityOptions())
            );
            builder.Services.AddSingleton<ISecuritySignalWriter>(signals);
            builder.Services.AddSingleton<IAuthenticationAttemptLimiter>(
                limiter
            );
            builder.Services.AddSingleton(keys);
            builder.Services.AddSingleton<TimeProvider>(clock);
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
            map?.Invoke(app);
            if (honeypots)
            {
                app.UseFoundationHoneypots(options =>
                {
                    options.TrustedClientAddress = trusted;
                    configure?.Invoke(options);
                });
            }
            await app.StartAsync();
            return new Host(app, signals, limiter, clock, keys);
        }

        public Task<HttpResponseMessage> GetAsync(string path) =>
            _client.GetAsync(new Uri(path, UriKind.Relative));

        public async ValueTask DisposeAsync()
        {
            _client.Dispose();
            await _app.DisposeAsync();
        }
    }

    private sealed class RecordingLimiter : IAuthenticationAttemptLimiter
    {
        public ConcurrentQueue<IReadOnlyList<ActionLimitKey>> Calls { get; } =
            new();

        public Task<Result> TryAcquireAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset now,
            CancellationToken cancellationToken
        )
        {
            Calls.Enqueue(keys);
            return Task.FromResult(Result.Success());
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
}
