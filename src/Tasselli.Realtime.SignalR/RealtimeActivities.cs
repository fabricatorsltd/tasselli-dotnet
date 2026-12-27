using System.Diagnostics;

namespace Tasselli.Realtime.SignalR;

// Spans of the connection lifecycle and the session checks, on the
// "Tasselli.Realtime" source. Tags are outcomes and counts; never a
// connection, session or subject key, address or header. The periodic sweep
// has no span of its own: each check it makes has one.
internal static class RealtimeActivities
{
    public static readonly ActivitySource Source = new("Tasselli.Realtime");

    public const string Connect = "tasselli.realtime.connect";
    public const string Check = "tasselli.realtime.session_check";
    public const string SessionEnd = "tasselli.realtime.session_end";

    public static string Name(SessionCheck check) =>
        check switch
        {
            SessionCheck.Live => "live",
            SessionCheck.Ended => "ended",
            _ => "unknown",
        };

    public static string Name(RegistrationOutcome outcome) =>
        outcome switch
        {
            RegistrationOutcome.Admitted => "admitted",
            RegistrationOutcome.Revoked => "revoked",
            RegistrationOutcome.Recheck => "recheck",
            RegistrationOutcome.RecheckRaised => "recheck_raised",
            RegistrationOutcome.LimitReached => "limit_reached",
            _ => "unknown",
        };

    // For an exception filter: marks the span failed and lets the exception
    // go on unchanged. No description and no exception event.
    public static bool Fail(Activity? activity, Exception error)
    {
        if (activity is null)
        {
            return false;
        }
        activity.SetStatus(ActivityStatusCode.Error);
        activity.SetTag("error.type", error.GetType().Name);
        return false;
    }
}
