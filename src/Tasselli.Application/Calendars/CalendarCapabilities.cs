namespace Tasselli.Application.Calendars;

// What a consent covers, in one place for the request, the scopes, the stored
// grant and what is asked of it later.
internal static class CalendarCapabilities
{
    internal const CalendarCapability Consented =
        CalendarCapability.Read | CalendarCapability.ListCalendars;

    // A person chooses calendars from their names, so both go together.
    internal static bool AreSupported(CalendarCapability capabilities) =>
        capabilities == Consented;

    // To ask an authority about calendars that nobody reads at the moment. One
    // that looks at the capability returns nothing for one that the host has
    // turned off.
    internal static IEnumerable<CalendarCapability> Each(
        CalendarCapability consented
    ) =>
        new[]
        {
            CalendarCapability.Read,
            CalendarCapability.ListCalendars,
        }.Where(capability => consented.HasFlag(capability));
}
