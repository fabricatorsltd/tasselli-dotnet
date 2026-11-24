namespace Fabricators.Detection;

// The mail sink's services, added by AddMailSink; empty until the mail sink
// lands.
internal static class MailSinkRegistration
{
    public static void Add(
        SecurityAlertsBuilder builder,
        string name,
        Action<MailSinkOptions> configure
    ) { }
}
