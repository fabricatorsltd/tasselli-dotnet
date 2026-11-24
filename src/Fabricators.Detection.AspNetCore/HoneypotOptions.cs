using System.Collections.Immutable;

namespace Fabricators.Detection.AspNetCore;

/// <summary>Honeypot route settings. ToString is redacted.</summary>
public sealed class HoneypotOptions
{
    /// <summary>Exact paths or prefixes ending in "*", case-insensitive; none may match a mapped endpoint.</summary>
    public ImmutableArray<string> Paths { get; set; } =
    [
        "/.env",
        "/.git/config",
        "/.git/HEAD",
        "/wp-admin*",
        "/wp-login.php",
        "/xmlrpc.php",
        "/phpmyadmin*",
        "/.aws/credentials",
        "/server-status",
        "/actuator/env",
    ];

    /// <summary>
    /// The client address is the real client's (no untrusted proxy in
    /// front). Default false: one global aggregate and no login budgets spent.
    /// </summary>
    public bool TrustedClientAddress { get; set; }

    /// <summary>Sources tracked per node.</summary>
    public int MaxTrackedSources { get; set; } = 10_000;

    /// <summary>The sliding window of the per-source threshold.</summary>
    public TimeSpan Window { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>Hits per source within Window before budgets are spent.</summary>
    public int Threshold { get; set; } = 3;

    /// <summary>The window of honeypot.hits per source and of the global summary.</summary>
    public TimeSpan AggregateWindow { get; set; } = TimeSpan.FromHours(1);

    /// <summary>Network partitions never counted.</summary>
    public ImmutableArray<string> IgnoredSources { get; set; } = [];

    /// <summary>Redacted.</summary>
    public override string ToString() => "[honeypot options]";
}
