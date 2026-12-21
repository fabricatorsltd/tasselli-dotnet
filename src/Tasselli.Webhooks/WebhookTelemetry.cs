using System.Diagnostics.Metrics;

namespace Tasselli.Webhooks;

// Every instrument of the "Tasselli.Webhooks" meter. Tags never carry a scope,
// URL, host, subscription id or message id.
internal static class WebhookTelemetry
{
    // A value without a name of its own: a missing case, which a test finds.
    public const string Unknown = "unknown";

    public static readonly Meter Meter = new("Tasselli.Webhooks");

    public static readonly Counter<long> Published = Meter.CreateCounter<long>(
        "tasselli.webhooks.published",
        description: "Webhook events published, by outcome: stored or duplicate."
    );

    public static readonly Counter<long> Attempts = Meter.CreateCounter<long>(
        "tasselli.webhooks.attempts",
        description: "Delivery attempts, by class: delivered, gone, status, timeout or unreachable."
    );

    public static readonly Counter<long> Completed = Meter.CreateCounter<long>(
        "tasselli.webhooks.deliveries.completed",
        description: "Deliveries that ended, by reason: delivered, expired, disabled, url-changed, attempted, unreadable, refused, unconfirmed or collapsed."
    );

    public static readonly Counter<long> Disabled = Meter.CreateCounter<long>(
        "tasselli.webhooks.subscriptions.disabled",
        description: "Subscriptions disabled, by reason: person, failing, gone, host or rejected."
    );

    public static readonly Counter<long> Gate = Meter.CreateCounter<long>(
        "tasselli.webhooks.gate",
        description: "Delivery gate checks, by decision: send, skip, disable or failed."
    );

    public static readonly Counter<long> ReceiverRequests =
        Meter.CreateCounter<long>(
            "tasselli.webhooks.receiver.requests",
            description: "Inbound webhook requests, by outcome: processed, duplicate, in-progress, invalid, stale, too-large, unknown-keys or store-failed."
        );

    public static readonly Histogram<double> AttemptDuration =
        Meter.CreateHistogram<double>(
            "tasselli.webhooks.attempt.duration",
            "s",
            "Duration of delivery attempts that reached a receiver or timed out."
        );

    public static void Count(Counter<long> counter, string tag, string value) =>
        counter.Add(1, new KeyValuePair<string, object?>(tag, value));

    public static string Name(WebhookAttemptClass attemptClass) =>
        attemptClass switch
        {
            WebhookAttemptClass.Delivered => "delivered",
            WebhookAttemptClass.Gone => "gone",
            WebhookAttemptClass.Status => "status",
            WebhookAttemptClass.Timeout => "timeout",
            WebhookAttemptClass.Unreachable => "unreachable",
            _ => Unknown,
        };

    public static string Name(WebhookSubscriptionState state) =>
        state switch
        {
            WebhookSubscriptionState.Enabled => "enabled",
            WebhookSubscriptionState.Disabled => "disabled",
            WebhookSubscriptionState.Unverified => "unverified",
            _ => Unknown,
        };

    public static string Name(WebhookDisableReason reason) =>
        reason switch
        {
            WebhookDisableReason.Person => "person",
            WebhookDisableReason.Failing => "failing",
            WebhookDisableReason.Gone => "gone",
            WebhookDisableReason.Host => "host",
            WebhookDisableReason.Rejected => "rejected",
            _ => Unknown,
        };

    public static string Name(WebhookDeliveryEndReason? reason) =>
        reason switch
        {
            null => "delivered",
            WebhookDeliveryEndReason.Expired => "expired",
            WebhookDeliveryEndReason.Disabled => "disabled",
            WebhookDeliveryEndReason.UrlChanged => "url-changed",
            WebhookDeliveryEndReason.Attempted => "attempted",
            WebhookDeliveryEndReason.Unreadable => "unreadable",
            WebhookDeliveryEndReason.Refused => "refused",
            WebhookDeliveryEndReason.Unconfirmed => "unconfirmed",
            WebhookDeliveryEndReason.Collapsed => "collapsed",
            _ => Unknown,
        };
}
