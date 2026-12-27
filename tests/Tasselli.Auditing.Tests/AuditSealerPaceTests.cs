using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// How long the hosted sealers wait between two passes over their targets.
public sealed partial class AuditChainTests
{
    [Fact]
    public Task AnIdleSealerSlowsDownToFiveSecondsAndWorkOrAFailureResetsIt() =>
        PacesAsync(new AuditSealerOptions(), 1, [2, 4, 5, 5]);

    [Fact]
    public Task AnIdleIntervalEqualToThePollKeepsTheConstantPace() =>
        PacesAsync(
            new AuditSealerOptions { IdleInterval = TimeSpan.FromSeconds(1) },
            1,
            [1, 1, 1]
        );

    [Fact]
    public Task APollLongerThanTheDefaultCeilingKeepsItsPace() =>
        PacesAsync(
            new AuditSealerOptions { PollInterval = TimeSpan.FromSeconds(9) },
            9,
            [9, 9]
        );

    [Theory]
    [InlineData(60, new[] { 4, 5, 5 })]
    [InlineData(3, new[] { 3, 3 })]
    [InlineData(2, new[] { 2, 2 })]
    public async Task TheTargetsOfTheTenantSealerSlowDownToFiveSeconds(
        int idleInterval,
        int[] idle
    )
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            1
        );
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        var clock = new StepClock(tenants.Clock);
        var source = new ScanCountingSource(f.Source);
        using var hosted = new AuditTenantSealer(
            tenants.Router,
            [new AuditSealingTarget(source)],
            [],
            Microsoft.Extensions.Options.Options.Create(
                new AuditTenantSealerOptions
                {
                    PrefixedPartitionsOnly = true,
                    IdleInterval = TimeSpan.FromSeconds(idleInterval),
                }
            ),
            tenants.Signer,
            [],
            clock,
            NullLogger<AuditTenantSealer>.Instance
        );
        await PaceAsync(hosted, f, clock, source, 2, idle);
    }

    [Fact]
    public async Task ASealerWithoutAnAnchorSaysSoWhenItStarts()
    {
        await using var f = new AuditFixture();
        var log = new FirstLine<AuditSealer>();
        using var hosted = new AuditSealer(
            [],
            [],
            Microsoft.Extensions.Options.Options.Create(
                new AuditSealerOptions()
            ),
            f.Signer,
            [],
            f.Clock,
            log
        );
        await hosted.StartAsync(default);
        try
        {
            Assert.StartsWith(
                "No IAuditCheckpointAnchor",
                await log.Line.WaitAsync(TimeSpan.FromSeconds(20)),
                StringComparison.Ordinal
            );
        }
        finally
        {
            await hosted.StopAsync(default);
        }

        var anchored = new FirstLine<AuditSealer>();
        SealingTargets.LogAnchors(anchored, true);
        Assert.False(anchored.Line.IsCompleted);
    }

    // The binder reads a property it has no value for and writes it back.
    [Fact]
    public void ABoundPollLongerThanTheDefaultCeilingIsValid()
    {
        var options = new AuditSealerOptions();
        new ConfigurationBuilder()
            .AddInMemoryCollection(
                new Dictionary<string, string?>
                {
                    ["PollInterval"] = "00:00:30",
                }
            )
            .Build()
            .Bind(options);
        Assert.Equal(TimeSpan.FromSeconds(30), options.IdleInterval);
        Assert.True(options.IsValid());
    }

    // A later Configure still moves the default after the binder wrote it back.
    [Fact]
    public void APollRaisedAfterTheBinderStillMovesTheDefaultCeiling()
    {
        var options = new AuditSealerOptions();
        new ConfigurationBuilder()
            .AddInMemoryCollection(
                new Dictionary<string, string?> { ["BatchSize"] = "10" }
            )
            .Build()
            .Bind(options);
        options.PollInterval = TimeSpan.FromSeconds(30);
        Assert.Equal(TimeSpan.FromSeconds(30), options.IdleInterval);
        Assert.True(options.IsValid());
    }

    private static async Task PacesAsync(
        AuditSealerOptions options,
        int poll,
        int[] idle
    )
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        var clock = new StepClock(f.Clock);
        var source = new ScanCountingSource(f.Source);
        using var hosted = new AuditSealer(
            [new AuditSealingTarget(source)],
            [],
            Microsoft.Extensions.Options.Options.Create(options),
            f.Signer,
            [],
            clock,
            NullLogger<AuditSealer>.Instance
        );
        await PaceAsync(hosted, f, clock, source, poll, idle);
    }

    private static async Task PaceAsync(
        BackgroundService hosted,
        AuditFixture f,
        StepClock clock,
        ScanCountingSource source,
        int poll,
        int[] idle
    )
    {
        using var timeout = new CancellationTokenSource(
            TimeSpan.FromSeconds(20)
        );
        await hosted.StartAsync(default);
        try
        {
            await IdleAsync(first: true);

            // A steady pass has listed its chains before the next step changes
            // what one would find. A sealed entry brings the poll interval back.
            await f.AddBatchesAsync("a");
            await PassAsync(poll);
            while (await UnsealedAsync(f) != 0)
            {
                await Task.Delay(5, timeout.Token);
            }
            await IdleAsync(first: false);

            // So does a pass that fails, which is not an idle one.
            source.Fails = true;
            await PassAsync(poll);
            await PassAsync(poll);
            source.Fails = false;
            await IdleAsync(first: false);
        }
        finally
        {
            // The clock never fires again: the stop does not wait for it.
            await hosted.StopAsync(timeout.Token);
        }
        Assert.True(hosted.ExecuteTask!.IsCompletedSuccessfully);

        async Task IdleAsync(bool first)
        {
            foreach (int seconds in idle)
            {
                await PassAsync(seconds, first);
                first = false;
            }
        }

        // One pass, then the period it leaves; the first runs at the start.
        async Task PassAsync(int seconds, bool start = false)
        {
            int passes = start ? 0 : source.Listed;
            if (!start)
            {
                clock.Fire();
            }
            while (
                source.Listed == passes
                || clock.Period != TimeSpan.FromSeconds(seconds)
            )
            {
                await Task.Delay(5, timeout.Token);
            }
        }
    }

    private static async Task<int> UnsealedAsync(AuditFixture f)
    {
        await using AuditTestContext db = f.CreateDbContext();
        return await db.Set<AuditPendingRecord>().CountAsync();
    }

    // Holds the periodic timer until Fire; one-shot timers run as usual.
    private sealed class StepClock(TimeProvider inner) : TimeProvider
    {
        private Action? _fire;

        public TimeSpan Period { get; private set; }

        public override DateTimeOffset GetUtcNow() => inner.GetUtcNow();

        public void Fire() => _fire!();

        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        )
        {
            if (period == Timeout.InfiniteTimeSpan)
            {
                return base.CreateTimer(callback, state, dueTime, period);
            }
            _fire = () => callback(state);
            var timer = new StepTimer(this);
            timer.Change(dueTime, period);
            return timer;
        }

        private sealed class StepTimer(StepClock clock) : ITimer
        {
            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                clock.Period = period;
                return true;
            }

            public void Dispose() { }

            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }
}

internal sealed class FirstLine<T> : ILogger<T>
{
    private readonly TaskCompletionSource<string> _line = new(
        TaskCreationOptions.RunContinuationsAsynchronously
    );

    public Task<string> Line => _line.Task;

    public IDisposable? BeginScope<TState>(TState state)
        where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(
        LogLevel logLevel,
        EventId eventId,
        TState state,
        Exception? exception,
        Func<TState, Exception?, string> formatter
    ) => _line.TrySetResult(formatter(state, exception));
}
