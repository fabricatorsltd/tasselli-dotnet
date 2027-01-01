using System.Diagnostics;

namespace Tasselli.Infrastructure.Notifications;

// Spans of the notification flows, on the "Tasselli.Notifications" source.
// Tags are catalog type names, counts and outcomes; never a recipient,
// scope, address, link, text or parameter. Background passes start a span
// only once they found work, so an idle database leaves none.
internal static class NotificationActivities
{
    public static readonly ActivitySource Source = new(
        "Tasselli.Notifications"
    );

    public const string Publish = "tasselli.notifications.publish";
    public const string RealtimeDelivery =
        "tasselli.notifications.realtime_delivery";
    public const string MailFanOut = "tasselli.notifications.mail_fan_out";
    public const string PushFanOut = "tasselli.notifications.push_fan_out";
    public const string PushDelivery = "tasselli.notifications.push_delivery";
    public const string PushRemoval = "tasselli.notifications.push_removal";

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
