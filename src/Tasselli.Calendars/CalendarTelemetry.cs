using System.Diagnostics.Metrics;
using Tasselli.Application.Calendars;

namespace Tasselli.Calendars;

// Tags are enum names; none carries a calendar, an event, a connection or a
// database.
internal static class CalendarTelemetry
{
    private static readonly Meter Meter = CalendarMeter.Meter;

    private static readonly Counter<long> Calls = Meter.CreateCounter<long>(
        "tasselli.calendars.calls",
        description: "Calendar reading calls for a known connection."
    );

    private static readonly Counter<long> Events = Meter.CreateCounter<long>(
        "tasselli.calendars.events",
        description: "Events returned by the windows read."
    );

    private static readonly Counter<long> Failures = Meter.CreateCounter<long>(
        "tasselli.calendars.failures",
        description: "Calendar reading calls that failed, by CalendarFailure name."
    );

    private static readonly Counter<long> Writes = Meter.CreateCounter<long>(
        "tasselli.calendars.publish_calls",
        description: "Calendar publishing calls for a known connection."
    );

    private static readonly Counter<long> WriteFailures =
        Meter.CreateCounter<long>(
            "tasselli.calendars.publish_failures",
            description: "Calendar publishing calls that failed, by CalendarFailure name."
        );

    public static void Called(
        CalendarProvider provider,
        CalendarCapability capability
    ) => (IsPublishing(capability) ? Writes : Calls).Add(1, Tag(provider));

    public static void Read(CalendarProvider provider, int count) =>
        Events.Add(count, Tag(provider));

    public static void Failed(
        CalendarProvider provider,
        CalendarCapability capability,
        CalendarFailure failure
    ) =>
        (IsPublishing(capability) ? WriteFailures : Failures).Add(
            1,
            Tag(provider),
            new KeyValuePair<string, object?>("failure", failure.ToString())
        );

    private static bool IsPublishing(CalendarCapability capability) =>
        capability == CalendarCapability.Publish;

    private static KeyValuePair<string, object?> Tag(
        CalendarProvider provider
    ) => new("provider", provider.ToString());
}
