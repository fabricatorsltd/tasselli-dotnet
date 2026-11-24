namespace Fabricators.Detection.AspNetCore;

/// <summary>Registers the webhook alert sink.</summary>
public static class WebhookSinkRegistration
{
    /// <summary>
    /// Adds a sink named name (1 to 64 characters of [a-z0-9._-], unique per
    /// host) that posts signed alerts to an HTTPS endpoint through its own
    /// HttpClient, not one from IHttpClientFactory.
    /// </summary>
    public static SecurityAlertsBuilder AddWebhookSink(
        this SecurityAlertsBuilder builder,
        string name,
        Action<WebhookSinkOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(configure);
        builder.RegisterSinkName(name);
        WebhookSinkHook.Add(builder, name, configure);
        return builder;
    }
}
