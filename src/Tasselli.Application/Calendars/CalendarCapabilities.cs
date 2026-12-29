namespace Tasselli.Application.Calendars;

// What a consent covers, in one place for the request, the scopes, the stored
// grant and what is asked of it later.
internal static class CalendarCapabilities
{
    // A person chooses calendars from their names, so both go together.
    internal const CalendarCapability Reading =
        CalendarCapability.Read | CalendarCapability.ListCalendars;

    internal static bool AreSupported(CalendarCapability capabilities) =>
        capabilities
            is Reading
                or CalendarCapability.Publish
                or (Reading | CalendarCapability.Publish);

    // To ask an authority about calendars that nobody uses at the moment. One
    // that looks at the capability returns nothing for one that the host has
    // turned off.
    internal static IEnumerable<CalendarCapability> Each(
        CalendarCapability consented
    ) =>
        new[]
        {
            CalendarCapability.Read,
            CalendarCapability.ListCalendars,
            CalendarCapability.Publish,
        }.Where(capability => consented.HasFlag(capability));
}
