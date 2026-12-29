using System.Diagnostics.Metrics;

namespace Tasselli.Application.Calendars;

// Shared by the packages of the readers, of the consent and of its storage.
internal static class CalendarMeter
{
    public static readonly Meter Meter = new("Tasselli.Calendars");
}
