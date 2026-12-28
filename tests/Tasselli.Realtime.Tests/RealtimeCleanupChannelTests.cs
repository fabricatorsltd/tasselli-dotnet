using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Realtime.SignalR;

namespace Tasselli.Integrations.Tests;

public sealed class RealtimeCleanupChannelTests
{
    [Fact]
    public async Task ACleanupChannelNeverCountsAsDistributed()
    {
        Sink logs = new();
        using RealtimeSessionSweep required = Sweep(
            logs,
            required: true,
            new Cleanup()
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            required.StartAsync(default)
        );

        using RealtimeSessionSweep warned = Sweep(
            logs,
            required: false,
            new Cleanup()
        );
        await warned.StartAsync(default);
        Assert.Equal(1, logs.Warnings);
    }

    [Fact]
    public async Task ADistributedChannelBesideACleanupOneStillStarts()
    {
        Sink logs = new();
        using RealtimeSessionSweep sweep = Sweep(
            logs,
            required: true,
            new Cleanup(),
            new Distributed()
        );
        await sweep.StartAsync(default);
        Assert.Equal(0, logs.Warnings);
    }

    private static RealtimeSessionSweep Sweep(
        Sink logs,
        bool required,
        params ISessionEndChannel[] extra
    )
    {
        IOptions<TasselliRealtimeOptions> options = Options.Create(
            new TasselliRealtimeOptions
            {
                ReauthenticationInterval = null,
                RequireDistributedChannel = required,
            }
        );
        RealtimeConnectionRegistry registry = new(
            options,
            Options.Create(new HubOptions()),
            TimeProvider.System
        );
        using ServiceProvider services =
            new ServiceCollection().BuildServiceProvider();
        return new RealtimeSessionSweep(
            registry,
            new RealtimeCredentialConnections(),
            new RealtimeSessionChecks(
                services.GetRequiredService<IServiceScopeFactory>(),
                options,
                TimeProvider.System
            ),
            [new LocalSessionEndChannel(registry), .. extra],
            options,
            logs
        );
    }

    private sealed class Cleanup : ISessionEndCleanup
    {
        public Task PublishAsync(
            SessionEnd end,
            CancellationToken cancellationToken
        ) => Task.CompletedTask;
    }

    private sealed class Distributed : ISessionEndChannel
    {
        public Task PublishAsync(
            SessionEnd end,
            CancellationToken cancellationToken
        ) => Task.CompletedTask;
    }

    private sealed class Sink : ILogger<RealtimeSessionSweep>
    {
        public int Warnings { get; private set; }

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
            if (logLevel == LogLevel.Warning)
            {
                Warnings++;
            }
        }
    }
}
