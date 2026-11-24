using System.Collections.Immutable;

namespace Fabricators.Detection;

/// <summary>Mail alert sink settings. ToString is redacted.</summary>
public sealed class MailSinkOptions
{
    /// <summary>Alert recipients; at least one.</summary>
    public ImmutableArray<string> Recipients { get; set; } = [];

    /// <summary>The sender address, as OutgoingMail requires.</summary>
    public string Sender { get; set; } = "";

    /// <summary>Mails per hour; past it, one digest per hour.</summary>
    public int MaxMailsPerHour { get; set; } = 10;

    /// <summary>Includes the source address in the mail. Default false.</summary>
    public bool IncludeSourceAddress { get; set; }

    /// <summary>The packaged template culture, en or it.</summary>
    public string Culture { get; set; } = "en";

    /// <summary>Redacted.</summary>
    public override string ToString() => "[mail sink options]";
}

/// <summary>Adds the mail alert sink.</summary>
public static class MailSinkExtensions
{
    /// <summary>
    /// Adds a sink named name that sends alerts through the host's
    /// IMailTransport, never through the mail outbox.
    /// </summary>
    public static SecurityAlertsBuilder AddMailSink(
        this SecurityAlertsBuilder builder,
        string name,
        Action<MailSinkOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentNullException.ThrowIfNull(configure);
        MailSinkRegistration.Add(builder, name, configure);
        return builder;
    }
}
