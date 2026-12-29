using Tasselli.Application.Calendars;

namespace Tasselli.Calendars.Google;

/// <summary>The addresses and the reasons that reading and writing share.</summary>
internal static class GoogleCalendarApi
{
    public const string Root = "https://www.googleapis.com/calendar/v3/";

    /// <summary>Escaping leaves points, and these two would change the path.</summary>
    public static bool IsPathId(string id) => id is not ("." or "..");

    public static string Calendar(string id) =>
        Root + "calendars/" + Uri.EscapeDataString(id);

    public static CalendarFailure? Meaning(int status, string reason) =>
        (status, reason) switch
        {
            (
                403,
                "rateLimitExceeded"
                    or "userRateLimitExceeded"
                    or "quotaExceeded"
            ) => CalendarFailure.Throttled,
            (403, "insufficientPermissions") =>
                CalendarFailure.AuthenticationRequired,
            _ => null,
        };
}
