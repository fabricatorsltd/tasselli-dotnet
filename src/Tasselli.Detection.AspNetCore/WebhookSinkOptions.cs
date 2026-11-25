using System.Collections.Immutable;

namespace Fabricators.Detection.AspNetCore;

/// <summary>Webhook alert sink settings (Standard Webhooks signing). ToString is redacted.</summary>
public sealed class WebhookSinkOptions
{
    /// <summary>The HTTPS endpoint.</summary>
    public Uri? Endpoint { get; set; }

    /// <summary>1 to 3 signing secrets, each "whsec_" and the base64 of at least 32 bytes; one signature per secret.</summary>
    public ImmutableArray<string> Secrets { get; set; } = [];

    /// <summary>The request timeout.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>Includes the source address in the payload.</summary>
    public bool IncludeSourceAddress { get; set; } = true;

    /// <summary>Redacted.</summary>
    public override string ToString() => "[webhook sink options]";
}
