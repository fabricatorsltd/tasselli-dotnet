using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Push.EntityFrameworkCore;

namespace Tasselli.Push.Tests;

public sealed class PushLimiterTests
{
    private static readonly TimeSpan Hour = TimeSpan.FromHours(1);
    private static readonly TimeSpan Day = TimeSpan.FromDays(1);
    private static readonly LogSink Logs = new();
    private static readonly ILoggerFactory Loggers = LoggerFactory.Create(
        logging => logging.AddProvider(Logs)
    );

    private readonly PushClock _clock = new();

    [Fact]
    public async Task A_handle_has_ten_an_hour_and_forty_a_day()
    {
        InMemoryPushLimiter limiter = Limiter(new());

        for (int hour = 0; hour < 4; hour++)
        {
            for (int i = 0; i < 10; i++)
            {
                Assert.Null(await TakeAsync(limiter, "h", "p"));
            }
            Assert.Equal(
                hour < 3 ? Hour : Day - 3 * Hour,
                await TakeAsync(limiter, "h", "p")
            );
            _clock.Advance(Hour);
        }
        Assert.Equal(Day - 4 * Hour, await TakeAsync(limiter, "h", "p"));
        _clock.Advance(Day - 4 * Hour);
        Assert.Null(await TakeAsync(limiter, "h", "p"));
    }

    [Fact]
    public async Task A_refused_push_counts_against_nothing()
    {
        InMemoryPushLimiter limiter = Limiter(
            new() { HandleLimits = [new(1, Hour)], PhoneLimits = [new(2, Day)] }
        );

        Assert.Null(await TakeAsync(limiter, "a", "p"));
        Assert.Equal(Hour, await TakeAsync(limiter, "a", "p"));
        Assert.Null(await TakeAsync(limiter, "b", "p"));
        Assert.Equal(Day, await TakeAsync(limiter, "c", "p"));
        // The handle c was not counted when the phone refused it.
        Assert.Null(await TakeAsync(limiter, "c", "q"));
    }

    [Fact]
    public async Task A_burst_of_one_group_does_not_delay_another()
    {
        InMemoryPushLimiter limiter = Limiter(
            new() { PhoneLimits = [new(1, Day)], GroupLimits = [new(2, Hour)] }
        );

        Assert.Null(await TakeAsync(limiter, "a", "p", "one"));
        Assert.Equal(Day, await TakeAsync(limiter, "b", "p", "one"));
        Assert.Null(await TakeAsync(limiter, "b", "q", "one"));
        Assert.Equal(Hour, await TakeAsync(limiter, "c", "r", "one"));
        Assert.Null(await TakeAsync(limiter, "d", "p", "two"));
        Assert.Null(await TakeAsync(limiter, "e", "p"));
    }

    [Fact]
    public async Task Memory_stays_bounded_and_forgets_what_ends_soonest()
    {
        InMemoryPushLimiter limiter = Limiter(
            new()
            {
                HandleLimits = [new(1, Hour)],
                PhoneLimits = [new(100, Day)],
                LimiterWindows = 3,
            }
        );

        for (int i = 0; i < 50; i++)
        {
            Assert.Null(await TakeAsync(limiter, "h" + i, "p"));
            _clock.Advance(TimeSpan.FromSeconds(1));
        }
        Assert.Equal(3, limiter.Windows);
        Assert.Single(Logs.Entries, x => x.Level == LogLevel.Warning);
        Assert.NotNull(await TakeAsync(limiter, "h49", "p"));
        Assert.Null(await TakeAsync(limiter, "h0", "p"));
        _clock.Advance(Day);
        Assert.Null(await TakeAsync(limiter, "h", "p"));
        Assert.Equal(2, limiter.Windows);
    }

    private static ValueTask<TimeSpan?> TakeAsync(
        InMemoryPushLimiter limiter,
        string handle,
        string phone,
        string? group = null
    ) => limiter.TryTakeAsync(new(handle, phone, group));

    private InMemoryPushLimiter Limiter(PushPhoneOptions options) =>
        new(
            Options.Create(options),
            _clock,
            Loggers.CreateLogger<InMemoryPushLimiter>()
        );
}
