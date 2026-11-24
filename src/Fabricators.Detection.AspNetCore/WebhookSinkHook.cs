namespace Fabricators.Detection.AspNetCore;

// The webhook sink's services, added by AddWebhookSink after the name was
// registered; empty until the webhook sink lands.
internal static class WebhookSinkHook
{
    public static void Add(
        SecurityAlertsBuilder builder,
        string name,
        Action<WebhookSinkOptions> configure
    ) { }
}
