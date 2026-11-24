namespace Fabricators.Detection.AspNetCore;

/// <summary>Registers the webhook alert sink.</summary>
public static class WebhookRegistration
{
    /// <summary>Adds a sink named name that posts signed alerts to an HTTPS endpoint through a named HttpClient.</summary>
    public static SecurityAlertsBuilder AddWebhookSink(
        this SecurityAlertsBuilder builder,
        string name,
        Action<WebhookSinkOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentNullException.ThrowIfNull(configure);
        throw new NotImplementedException();
    }
}
