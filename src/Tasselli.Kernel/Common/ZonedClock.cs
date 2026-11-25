namespace Fabricators.Kernel.Common;

/// <summary>Calendar days in one time zone, built on an injected clock.</summary>
public interface IZonedClock
{
    TimeZoneInfo TimeZone { get; }

    /// <summary>The current date in <see cref="TimeZone"/>.</summary>
    DateOnly Today { get; }

    /// <summary>
    /// First instant of the date. A skipped midnight yields the first valid
    /// instant; a repeated midnight yields the earliest one. Throws for
    /// DateOnly.MinValue.
    /// </summary>
    DateTimeOffset StartOfDay(DateOnly date);

    /// <summary>
    /// Exclusive end: EndOfDay(d) == StartOfDay(d + 1), so a fall-back that
    /// crosses midnight assigns the repeated tail to d + 1. Throws for
    /// DateOnly.MaxValue.
    /// </summary>
    DateTimeOffset EndOfDay(DateOnly date);
}

public sealed class ZonedClock(TimeProvider clock, TimeZoneInfo zone)
    : IZonedClock
{
    private readonly TimeProvider _clock = clock
        ?? throw new ArgumentNullException(nameof(clock));

    public TimeZoneInfo TimeZone { get; } =
        zone ?? throw new ArgumentNullException(nameof(zone));

    public DateOnly Today =>
        DateOnly.FromDateTime(
            TimeZoneInfo.ConvertTime(_clock.GetUtcNow(), TimeZone).DateTime
        );

    public DateTimeOffset StartOfDay(DateOnly date)
    {
        if (date == DateOnly.MinValue)
        {
            throw new ArgumentOutOfRangeException(
                nameof(date),
                "DateOnly.MinValue has no zoned start."
            );
        }
        var midnight = date.ToDateTime(TimeOnly.MinValue);
        if (TimeZone.IsAmbiguousTime(midnight))
        {
            TimeSpan offset = TimeZone.GetAmbiguousTimeOffsets(midnight).Max();
            return new DateTimeOffset(midnight, offset);
        }
        if (!TimeZone.IsInvalidTime(midnight))
        {
            return new DateTimeOffset(
                midnight,
                TimeZone.GetUtcOffset(midnight)
            );
        }
        // Skipped midnight: search the first UTC tick whose local date is
        // the requested one. .NET caps UTC offsets at 14 hours.
        long low = midnight.Ticks - TimeSpan.TicksPerHour * 15;
        long high = midnight.Ticks + TimeSpan.TicksPerHour * 15;
        while (low < high)
        {
            long middle = low + (high - low) / 2;
            DateTimeOffset local = TimeZoneInfo.ConvertTime(
                new DateTimeOffset(middle, TimeSpan.Zero),
                TimeZone
            );
            if (DateOnly.FromDateTime(local.DateTime) >= date)
            {
                high = middle;
            }
            else
            {
                low = middle + 1;
            }
        }
        return TimeZoneInfo.ConvertTime(
            new DateTimeOffset(low, TimeSpan.Zero),
            TimeZone
        );
    }

    public DateTimeOffset EndOfDay(DateOnly date) =>
        date == DateOnly.MaxValue
            ? throw new ArgumentOutOfRangeException(
                nameof(date),
                "DateOnly.MaxValue has no zoned end."
            )
            : StartOfDay(date.AddDays(1));
}
