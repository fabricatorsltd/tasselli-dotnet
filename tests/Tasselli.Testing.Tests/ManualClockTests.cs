namespace Tasselli.Testing.Tests;

public sealed class ManualClockTests
{
    [Fact]
    public void Clock_stands_still_until_the_test_moves_it()
    {
        var start = new DateTimeOffset(2026, 3, 1, 8, 0, 0, TimeSpan.Zero);
        var clock = new ManualClock(start);

        Assert.Equal(start, clock.GetUtcNow());
        Assert.Equal(start, clock.GetUtcNow());

        clock.Advance(TimeSpan.FromMinutes(5));
        Assert.Equal(start.AddMinutes(5), clock.GetUtcNow());

        clock.Advance(TimeSpan.FromMinutes(-10));
        Assert.Equal(start.AddMinutes(-5), clock.GetUtcNow());

        clock.Now = start.AddDays(1);
        Assert.Equal(start.AddDays(1), clock.GetUtcNow());
    }

    [Fact]
    public void Default_clock_starts_at_the_documented_instant() =>
        Assert.Equal(
            new DateTimeOffset(2026, 11, 18, 12, 0, 0, TimeSpan.Zero),
            new ManualClock().Now
        );

    [Fact]
    public void Clock_answers_in_utc_whatever_offset_it_was_given()
    {
        var local = new DateTimeOffset(
            2026,
            3,
            1,
            8,
            0,
            0,
            TimeSpan.FromHours(2)
        );
        var clock = new ManualClock(local);

        Assert.Equal(TimeSpan.Zero, clock.GetUtcNow().Offset);
        Assert.Equal(local.UtcDateTime, clock.GetUtcNow().UtcDateTime);

        clock.Now = local.AddHours(1);
        Assert.Equal(TimeSpan.Zero, clock.Now.Offset);
        Assert.Equal(local.UtcDateTime.AddHours(1), clock.Now.UtcDateTime);
    }

    [Fact]
    public void Parallel_advances_all_count()
    {
        var clock = new ManualClock();
        DateTimeOffset start = clock.Now;

        Parallel.For(0, 10_000, _ => clock.Advance(TimeSpan.FromSeconds(1)));

        Assert.Equal(start.AddSeconds(10_000), clock.Now);
    }
}
