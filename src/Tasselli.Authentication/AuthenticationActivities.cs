using System.Diagnostics;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication;

// Spans of the login, refresh, step-up and erasure flows, on the
// "Tasselli.Authentication" source. Tags are an allowlist: outcomes, enum
// names and Tasselli error codes. Never a subject, session, account, login,
// address, token, tenant or decoy marker.
internal static class AuthenticationActivities
{
    public static readonly ActivitySource Source = new(
        "Tasselli.Authentication"
    );

    public const string Login = "tasselli.authentication.login";
    public const string Refresh = "tasselli.authentication.refresh";
    public const string StepUp = "tasselli.authentication.step_up";
    public const string Erasure = "tasselli.authentication.erasure";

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
        if (
            error is StrongAuthenticationException { Code: var code }
            && code.StartsWith("Authentication.", StringComparison.Ordinal)
            && code.Length <= 64
        )
        {
            activity.SetTag("tasselli.error.code", code);
        }
        return false;
    }
}
