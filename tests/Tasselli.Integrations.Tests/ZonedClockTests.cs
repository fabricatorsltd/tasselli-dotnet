using Microsoft.Extensions.DependencyInjection;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;
using TransitionTime = System.TimeZoneInfo.TransitionTime;

namespace Tasselli.Integrations.Tests;

[Trait("Platform", "true")]
public sealed class ZonedClockTests
{
    // Havana-style rules: 00:00 jumps to 01:00 on the second Sunday of March,
    // 01:00 falls back to 00:00 on the first Sunday of November.
    private static readonly TimeZoneInfo Havana = Zone(
        "Test/Havana",
        TimeSpan.FromHours(-5),
        TransitionTime.CreateFloatingDateRule(
            new DateTime(1, 1, 1, 0, 0, 0),
            3,
            2,
            DayOfWeek.Sunday
        ),
        TransitionTime.CreateFloatingDateRule(
            new DateTime(1, 1, 1, 1, 0, 0),
            11,
            1,
            DayOfWeek.Sunday
        )
    );

    // Southern rules: 23:30 jumps past midnight to 00:30 on the first Saturday
    // of September; 24:00 falls back to 23:00 on the first Sunday of April.
    private static readonly TimeZoneInfo Southern = Zone(
        "Test/Southern",
        TimeSpan.FromHours(-4),
        TransitionTime.CreateFloatingDateRule(
            new DateTime(1, 1, 1, 23, 30, 0),
            9,
            1,
            DayOfWeek.Saturday
        ),
        TransitionTime.CreateFloatingDateRule(
            new DateTime(1, 1, 1, 0, 0, 0),
            4,
            1,
            DayOfWeek.Sunday
        )
    );

    [Fact]
    public void SkippedMidnightStartsAtTheFirstValidInstant()
    {
        var clock = new ZonedClock(TimeProvider.System, Havana);
        var skipped = new DateOnly(2026, 3, 8);
        Assert.True(
            Havana.IsInvalidTime(skipped.ToDateTime(TimeOnly.MinValue))
        );
        DateTimeOffset start = clock.StartOfDay(skipped);
        Assert.Equal(Utc(2026, 3, 8, 5, 0), start);
        Assert.Equal(TimeSpan.FromHours(-4), start.Offset);
        Assert.Equal(new DateTime(2026, 3, 8, 1, 0, 0), start.DateTime);
        Assert.Equal(start, clock.EndOfDay(skipped.AddDays(-1)));
        Assert.Equal(
            TimeSpan.FromHours(24),
            start - clock.StartOfDay(skipped.AddDays(-1))
        );
        Assert.Equal(TimeSpan.FromHours(23), clock.EndOfDay(skipped) - start);
    }

    [Fact]
    public void RepeatedMidnightStartsAtTheEarliestInstant()
    {
        var clock = new ZonedClock(TimeProvider.System, Havana);
        var repeated = new DateOnly(2026, 11, 1);
        Assert.True(
            Havana.IsAmbiguousTime(repeated.ToDateTime(TimeOnly.MinValue))
        );
        DateTimeOffset start = clock.StartOfDay(repeated);
        Assert.Equal(Utc(2026, 11, 1, 4, 0), start);
        Assert.Equal(TimeSpan.FromHours(-4), start.Offset);
        Assert.Equal(start, clock.EndOfDay(repeated.AddDays(-1)));
        Assert.Equal(TimeSpan.FromHours(25), clock.EndOfDay(repeated) - start);
    }

    [Fact]
    public void GapAcrossMidnightAndMidnightFallBackStayExclusive()
    {
        var clock = new ZonedClock(TimeProvider.System, Southern);
        var skipped = new DateOnly(2026, 9, 6);
        DateTimeOffset start = clock.StartOfDay(skipped);
        Assert.Equal(Utc(2026, 9, 6, 3, 30), start);
        Assert.Equal(new DateTime(2026, 9, 6, 0, 30, 0), start.DateTime);
        Assert.Equal(
            new DateTime(2026, 9, 5, 23, 29, 59).AddTicks(9_999_999),
            TimeZoneInfo.ConvertTime(start.AddTicks(-1), Southern).DateTime
        );
        Assert.Equal(start, clock.EndOfDay(skipped.AddDays(-1)));
        Assert.Equal(
            TimeSpan.FromHours(23.5),
            start - clock.StartOfDay(skipped.AddDays(-1))
        );

        var fallBack = new DateOnly(2026, 4, 5);
        Assert.Equal(Utc(2026, 4, 5, 4, 0), clock.StartOfDay(fallBack));
        Assert.Equal(
            TimeSpan.FromHours(25),
            clock.EndOfDay(fallBack.AddDays(-1))
                - clock.StartOfDay(fallBack.AddDays(-1))
        );
    }

    [Fact]
    public void TodayFollowsTheInjectedClockInTheZone()
    {
        var time = new FixedClock { Now = Utc(2026, 3, 8, 4, 59) };
        var clock = new ZonedClock(time, Havana);
        Assert.Equal(new DateOnly(2026, 3, 7), clock.Today);
        time.Now = Utc(2026, 3, 8, 5, 0);
        Assert.Equal(new DateOnly(2026, 3, 8), clock.Today);
        Assert.Throws<ArgumentNullException>(() => new ZonedClock(time, null!));
    }

    [Fact]
    public void DateOnlyBoundsThrowAClearArgumentError()
    {
        var clock = new ZonedClock(TimeProvider.System, Havana);
        Assert.Equal(
            "date",
            Assert
                .Throws<ArgumentOutOfRangeException>(() =>
                    clock.StartOfDay(DateOnly.MinValue)
                )
                .ParamName
        );
        Assert.Equal(
            "date",
            Assert
                .Throws<ArgumentOutOfRangeException>(() =>
                    clock.EndOfDay(DateOnly.MaxValue)
                )
                .ParamName
        );
    }

    [Fact]
    public void RegistrationBindsOneSingletonBusinessZone()
    {
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(
            new FixedClock { Now = Utc(2026, 6, 30, 22, 30) }
        );
        services.AddTasselliZonedClock("Europe/Rome");
        using ServiceProvider provider = services.BuildServiceProvider();
        IZonedClock clock = provider.GetRequiredService<IZonedClock>();
        using IServiceScope scope = provider.CreateScope();
        Assert.Same(
            clock,
            scope.ServiceProvider.GetRequiredService<IZonedClock>()
        );
        Assert.Equal(
            TimeZoneInfo.FindSystemTimeZoneById("Europe/Rome"),
            clock.TimeZone
        );
        Assert.Equal(new DateOnly(2026, 7, 1), clock.Today);
        Assert.Equal(
            Utc(2026, 6, 30, 22, 0),
            clock.StartOfDay(new DateOnly(2026, 7, 1))
        );
    }

    [Fact]
    public void RegistrationFailsFastOnAnUnknownZoneOrASecondCall()
    {
        var services = new ServiceCollection();
        Assert.Throws<TimeZoneNotFoundException>(() =>
            services.AddTasselliZonedClock("Test/Unknown")
        );
        Assert.Empty(services);
        services.AddTasselliZonedClock("Europe/Rome");
        Assert.Throws<InvalidOperationException>(() =>
            services.AddTasselliZonedClock("UTC")
        );
    }

    [Fact]
    public void PresentationNeverRegistersARequestZoneClock()
    {
        var services = new ServiceCollection();
        services.AddTasselliPresentation(options =>
        {
            options.DefaultTimeZone = "Europe/Rome";
            options.SupportedTimeZones = ["Europe/Rome"];
        });
        using ServiceProvider provider = services.BuildServiceProvider();
        using IServiceScope scope = provider.CreateScope();
        Assert.Null(scope.ServiceProvider.GetService<IZonedClock>());
    }

    private static TimeZoneInfo Zone(
        string id,
        TimeSpan offset,
        TransitionTime start,
        TransitionTime end
    ) =>
        TimeZoneInfo.CreateCustomTimeZone(
            id,
            offset,
            id,
            id,
            id + " daylight",
            [
                TimeZoneInfo.AdjustmentRule.CreateAdjustmentRule(
                    new DateTime(2000, 1, 1),
                    new DateTime(2099, 12, 31),
                    TimeSpan.FromHours(1),
                    start,
                    end
                ),
            ]
        );

    private static DateTimeOffset Utc(
        int year,
        int month,
        int day,
        int hour,
        int minute
    ) => new(year, month, day, hour, minute, 0, TimeSpan.Zero);

    private sealed class FixedClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; }

        public override DateTimeOffset GetUtcNow() => Now;
    }
}
