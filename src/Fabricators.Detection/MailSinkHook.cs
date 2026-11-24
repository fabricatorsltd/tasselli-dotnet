namespace Fabricators.Detection;

// The mail sink's services, added by AddMailSink after the name was
// registered; empty until the mail sink lands.
internal static class MailSinkHook
{
    public static void Add(
        SecurityAlertsBuilder builder,
        string name,
        Action<MailSinkOptions> configure
    ) { }
}
