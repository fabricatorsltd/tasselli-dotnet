using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Kernel.AspNetCore;
using Xunit;

namespace Tasselli.Tests;

public sealed class DeclaredRateLimitTests
{
    [Fact]
    public async Task AForgottenLimiterIsLoggedOncePerPolicy()
    {
        await using Host host = await Host.StartAsync(_ => { });

        await host.SendAsync("/one", 3);
        await host.SendAsync("/two", 2);

        Assert.Equal(2, host.Warnings.Count);
        Assert.Contains("policy first ", host.Warnings[0]);
        Assert.Contains("policy second ", host.Warnings[1]);
        Assert.All(host.Warnings, text =>
            Assert.Contains("Call UseRateLimiter", text)
        );
    }

    [Fact]
    public async Task ALimiterBeforeRoutingIsLoggedAfterAMinute()
    {
        await using Host host = await Host.StartAsync(app =>
        {
            app.UseRateLimiter();
            app.UseRouting();
        });

        Assert.Equal(HttpStatusCode.OK, await host.SendAsync("/one", 5));
        Assert.Empty(host.Warnings);
        host.Clock.Advance(TimeSpan.FromMinutes(2));
        await host.SendAsync("/one", 2);

        Assert.Single(host.Warnings);
    }

    [Fact]
    public async Task ALimiterInItsPlaceIsNeverLogged()
    {
        await using Host host = await Host.StartAsync(app =>
        {
            app.UseRouting();
            app.UseRateLimiter();
        });

        await host.SendAsync("/one", 1);
        host.Clock.Advance(TimeSpan.FromMinutes(2));
        Assert.Equal(HttpStatusCode.OK, await host.SendAsync("/one", 1));
        host.Clock.Advance(TimeSpan.FromMinutes(2));
        Assert.Equal(
            HttpStatusCode.TooManyRequests,
            await host.SendAsync("/one", 1)
        );
        await host.SendAsync("/two", 2);

        Assert.Empty(host.Warnings);
    }

    [Fact]
    public async Task ARouteWithItsLimitSwitchedOffIsNotLogged()
    {
        await using Host host = await Host.StartAsync(_ => { });

        await host.SendAsync("/off", 2);

        Assert.Empty(host.Warnings);
    }

    private sealed class Host : IAsyncDisposable, ILoggerProvider, ILogger
    {
        private readonly Lock _gate = new();
        private WebApplication? _app;

        public List<string> Warnings { get; } = [];

        public ManualClock Clock { get; } = new();

        public static async Task<Host> StartAsync(Action<WebApplication> use)
        {
            var host = new Host();
            WebApplicationBuilder builder = WebApplication.CreateBuilder();
            builder.WebHost.UseTestServer();
            builder.Logging.AddProvider(host);
            builder.Services.AddSingleton<TimeProvider>(host.Clock);
            builder.Services.AddRateLimiter(options =>
            {
                options.RejectionStatusCode =
                    StatusCodes.Status429TooManyRequests;
                foreach (string name in (string[])["first", "second"])
                {
                    options.AddFixedWindowLimiter(name, limit =>
                    {
                        limit.PermitLimit = 2;
                        limit.Window = TimeSpan.FromHours(1);
                    });
                }
            });
            WebApplication app = builder.Build();
            use(app);
            RouteGroupBuilder group = app.MapGroup("");
            group.RequireDeclaredRateLimit("first");
            group.MapGet("/one", () => "one");
            group.MapGet("/off", () => "off").DisableRateLimiting();
            app.MapGet("/two", () => "two").RequireDeclaredRateLimit("second");
            await app.StartAsync();
            host._app = app;
            return host;
        }

        public async Task<HttpStatusCode> SendAsync(string path, int times)
        {
            using HttpClient client = _app!.GetTestClient();
            HttpStatusCode last = default;
            for (int index = 0; index < times; index++)
            {
                using HttpResponseMessage response = await client.GetAsync(
                    path
                );
                last = response.StatusCode;
            }
            return last;
        }

        public ILogger CreateLogger(string categoryName) =>
            categoryName == DeclaredRateLimit.LoggerName
                ? this
                : Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;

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
            lock (_gate)
            {
                Warnings.Add(formatter(state, exception));
            }
        }

        public void Dispose() { }

        public async ValueTask DisposeAsync()
        {
            if (_app is not null)
            {
                await _app.DisposeAsync();
            }
        }
    }

    private sealed class ManualClock : TimeProvider
    {
        private long _ticks = 1;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => Volatile.Read(ref _ticks);

        public void Advance(TimeSpan by) =>
            Interlocked.Add(ref _ticks, by.Ticks);
    }
}
