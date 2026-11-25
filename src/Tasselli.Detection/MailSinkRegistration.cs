namespace Fabricators.Detection;

/// <summary>Registers the mail alert sink.</summary>
public static class MailSinkRegistration
{
    /// <summary>
    /// Adds a sink named name (1 to 64 characters of [a-z0-9._-], unique per
    /// host) that sends alerts through the host's IMailTransport, never
    /// through the mail outbox.
    /// </summary>
    public static SecurityAlertsBuilder AddMailSink(
        this SecurityAlertsBuilder builder,
        string name,
        Action<MailSinkOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(configure);
        builder.RegisterSinkName(name);
        MailSinkHook.Add(builder, name, configure);
        return builder;
    }
}
