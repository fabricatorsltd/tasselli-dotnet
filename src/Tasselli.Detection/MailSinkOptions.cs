using System.Collections.Immutable;

namespace Tasselli.Detection;

/// <summary>Mail alert sink settings. ToString is redacted.</summary>
public sealed class MailSinkOptions
{
    /// <summary>Alert recipients; at least one.</summary>
    public ImmutableArray<string> Recipients { get; set; } = [];

    /// <summary>
    /// The sender address, as OutgoingMail requires; its domain is at most 180
    /// ASCII letters, digits, dots and hyphens.
    /// </summary>
    public string Sender { get; set; } = "";

    /// <summary>
    /// Mails per hour and node; past it, one digest per hour. Critical alerts
    /// have a count of their own with the same limit, so lower ones never hold
    /// them back. The counts are kept in memory on each node, so N nodes send
    /// up to N times the limit of each.
    /// </summary>
    public int MaxMailsPerHour { get; set; } = 10;

    /// <summary>Includes the source address in the mail. Default false.</summary>
    public bool IncludeSourceAddress { get; set; }

    /// <summary>The packaged template culture, en or it.</summary>
    public string Culture { get; set; } = "en";

    /// <summary>Redacted.</summary>
    public override string ToString() => "[mail sink options]";
}
