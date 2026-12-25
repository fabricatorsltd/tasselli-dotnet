using System.Collections.Immutable;
using System.Net;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Kernel.Net;

namespace Tasselli.Webhooks;

/// <summary>A destination a delivery or a new subscription URL is about to reach.</summary>
/// <param name="Scope">The tenant scope.</param>
/// <param name="SubscriptionId">The subscription, or null while a new one is checked.</param>
/// <param name="Url">The URL.</param>
public sealed record WebhookDestination(
    string Scope,
    Guid? SubscriptionId,
    Uri Url
)
{
    /// <summary>Redacted: the URL may carry a token.</summary>
    public override string ToString() => "[webhook destination]";
}

/// <summary>Trusted host configuration of outbound webhooks. Validated at start.</summary>
public sealed class WebhookOptions
{
    /// <summary>The authority of the secret protection scopes; default "webhooks".</summary>
    public string ProtectionAuthority { get; set; } = "webhooks";

    /// <summary>Only https URLs; default true.</summary>
    public bool RequireHttps { get; set; } = true;

    /// <summary>The ports a URL may name; default 443 and 8443; empty accepts every port.</summary>
    public ImmutableArray<int> AllowedPorts { get; set; } = [443, 8443];

    /// <summary>Restricts destinations to what the callback admits, for sandboxes and isolated networks.</summary>
    public Func<
        WebhookDestination,
        CancellationToken,
        ValueTask<bool>
    >? AllowedDestinations { get; set; }

    /// <summary>Private ranges reachable; outside Development only together with AllowedDestinations.</summary>
    public bool AllowPrivateNetwork { get; set; }

    /// <summary>Further networks refused at the URL check and at every delivery, such as the host's own egress address; empty by default. IPv4 networks match IPv4-mapped IPv6 addresses.</summary>
    public ImmutableArray<IPNetwork> DeniedNetworks { get; set; } = [];

    /// <summary>Answers true for an address to refuse at the URL check and at every delivery; null by default. True or an exception refuses it.</summary>
    public Func<IPAddress, bool>? DenyAddress { get; set; }

    /// <summary>Resolves the host name of a new or changed URL and checks its addresses; default true. False skips only that, for a process without DNS that manages subscriptions: the other rules of the URL check stay, and every delivery still resolves the name and refuses its addresses as before.</summary>
    public bool ResolveNamesAtUrlCheck { get; set; } = true;

    /// <summary>The timeout of one delivery request; 1 to 30 seconds, default 15.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(15);

    /// <summary>The largest data object of an event; 1 KiB to 1 MiB, default 64 KiB.</summary>
    public int MaximumDataBytes { get; set; } = 65_536;

    /// <summary>The most subscriptions of one scope; 1 to 100, default 20.</summary>
    public int MaximumSubscriptionsPerScope { get; set; } = 20;

    /// <summary>Deliveries sent at the same time by one node and database; 2 to 64, default 8.</summary>
    public int Parallelism { get; set; } = 8;

    /// <summary>Deliveries of one scope in flight; 1 to Parallelism - 1, default 4.</summary>
    public int PerScopeInFlight { get; set; } = 4;

    /// <summary>Deliveries of one group of scopes in flight, over every node; PerScopeInFlight to Parallelism - 1; null, the default, sets no cap. Nodes that claim at the same moment can pass it for a short while. IWebhookScopeGroups puts a scope in its group, and every dispatched database maps ApplyTasselliWebhookGroups first: without the table its passes fail and nothing is sent there. Read by the process that dispatches.</summary>
    public int? PerGroupInFlight { get; set; }

    /// <summary>Deliveries of one subscription in flight; 1 to PerScopeInFlight, default 2.</summary>
    public int PerSubscriptionInFlight { get; set; } = 2;

    /// <summary>How long a delivery is retried; 1 hour to 7 days, default 72 hours.</summary>
    public TimeSpan MaximumAge { get; set; } = TimeSpan.FromHours(72);

    /// <summary>The ceiling of the delay after the first attempt; 1 second to 5 minutes, default 10 seconds.</summary>
    public TimeSpan FirstBackoff { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>The longest delay between attempts, unless a Retry-After answer asks for more, up to 1 hour; FirstBackoff to 24 hours, default 2 hours.</summary>
    public TimeSpan MaximumBackoff { get; set; } = TimeSpan.FromHours(2);

    /// <summary>How long a subscription fails before the observer is told; 1 minute to DisableAfter, default 24 hours.</summary>
    public TimeSpan WarnAfter { get; set; } = TimeSpan.FromHours(24);

    /// <summary>How long a subscription fails before it is disabled; above WarnAfter, 1 hour to 30 days, default 5 days.</summary>
    public TimeSpan DisableAfter { get; set; } = TimeSpan.FromDays(5);

    /// <summary>How long messages are kept; 1 to 90 days, at least MaximumAge, default 14 days.</summary>
    public TimeSpan Retention { get; set; } = TimeSpan.FromDays(14);

    /// <summary>How long an older secret still signs after a rotation; 0 to 7 days, default 24 hours.</summary>
    public TimeSpan SecretOverlap { get; set; } = TimeSpan.FromHours(24);

    /// <summary>Stores the first 256 bytes of each response, sealed, except the response to a challenge; default false.</summary>
    public bool StoreResponseExcerpt { get; set; }

    /// <summary>Answers true for a non-2xx status that disables the subscription at once, with Rejected, or Gone for a 410; null by default. Never asked for a test message, a challenge, a timeout or an unreachable endpoint. An exception counts as false.</summary>
    public Func<int, bool>? DisableOnStatus { get; set; }

    /// <summary>A new subscription, and one whose URL changes, receives no events until its endpoint echoes a challenge; default false. Read by the process that manages subscriptions and maps the routes. Every process that manages subscriptions must use the same value: an enable or a URL change through one with it off needs no proof. Subscriptions that are already enabled stay enabled.</summary>
    public bool VerifyEndpoints { get; set; }

    /// <summary>Redacted.</summary>
    public override string ToString() => "[webhook options]";
}

// Checks the options at start. The private network rule needs the host
// environment: outside Development it needs a destination callback too.
internal sealed class WebhookOptionsValidator(IHostEnvironment environment)
    : IValidateOptions<WebhookOptions>
{
    public ValidateOptionsResult Validate(string? name, WebhookOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        List<string> failures = [];
        Check(
            WebhookKeys.IsText(options.ProtectionAuthority, 128),
            "ProtectionAuthority has 1 to 128 characters.",
            failures
        );
        Check(
            !options.AllowedPorts.IsDefault
                && options.AllowedPorts.All(port => port is >= 1 and <= 65535),
            "AllowedPorts holds ports from 1 to 65535.",
            failures
        );
        Check(
            GuardedHttpClientFactory.DeniedNetworksValid(
                options.DeniedNetworks
            ),
            "DeniedNetworks holds networks, IPv4 ones in IPv4 form, and no default entry or 0.0.0.0/0; refuse IPv4 with DenyAddress.",
            failures
        );
        Check(
            options.Timeout >= TimeSpan.FromSeconds(1)
                && options.Timeout <= TimeSpan.FromSeconds(30),
            "Timeout is 1 to 30 seconds.",
            failures
        );
        Check(
            options.MaximumDataBytes is >= 1024 and <= 1_048_576,
            "MaximumDataBytes is 1 KiB to 1 MiB.",
            failures
        );
        Check(
            options.MaximumSubscriptionsPerScope is >= 1 and <= 100,
            "MaximumSubscriptionsPerScope is 1 to 100.",
            failures
        );
        Check(
            options.Parallelism is >= 2 and <= 64,
            "Parallelism is 2 to 64.",
            failures
        );
        Check(
            options.PerScopeInFlight >= 1
                && options.PerScopeInFlight < options.Parallelism,
            "PerScopeInFlight is 1 to Parallelism - 1.",
            failures
        );
        Check(
            options.PerGroupInFlight is not { } group
                || group >= options.PerScopeInFlight
                    && group < options.Parallelism,
            "PerGroupInFlight is PerScopeInFlight to Parallelism - 1.",
            failures
        );
        Check(
            options.PerSubscriptionInFlight >= 1
                && options.PerSubscriptionInFlight <= options.PerScopeInFlight,
            "PerSubscriptionInFlight is 1 to PerScopeInFlight.",
            failures
        );
        Check(
            options.MaximumAge >= TimeSpan.FromHours(1)
                && options.MaximumAge <= TimeSpan.FromDays(7),
            "MaximumAge is 1 hour to 7 days.",
            failures
        );
        Check(
            options.FirstBackoff >= TimeSpan.FromSeconds(1)
                && options.FirstBackoff <= TimeSpan.FromMinutes(5),
            "FirstBackoff is 1 second to 5 minutes.",
            failures
        );
        Check(
            options.MaximumBackoff >= options.FirstBackoff
                && options.MaximumBackoff <= TimeSpan.FromHours(24),
            "MaximumBackoff is FirstBackoff to 24 hours.",
            failures
        );
        Check(
            options.DisableAfter >= TimeSpan.FromHours(1)
                && options.DisableAfter <= TimeSpan.FromDays(30)
                && options.DisableAfter > options.WarnAfter,
            "DisableAfter is 1 hour to 30 days and above WarnAfter.",
            failures
        );
        Check(
            options.WarnAfter >= TimeSpan.FromMinutes(1),
            "WarnAfter is at least 1 minute.",
            failures
        );
        Check(
            options.Retention >= TimeSpan.FromDays(1)
                && options.Retention <= TimeSpan.FromDays(90)
                && options.Retention >= options.MaximumAge,
            "Retention is 1 to 90 days and at least MaximumAge.",
            failures
        );
        Check(
            options.SecretOverlap >= TimeSpan.Zero
                && options.SecretOverlap <= TimeSpan.FromDays(7),
            "SecretOverlap is 0 to 7 days.",
            failures
        );
        Check(
            !options.AllowPrivateNetwork
                || environment.IsDevelopment()
                || options.AllowedDestinations is not null,
            "AllowPrivateNetwork outside Development needs AllowedDestinations: list the exact endpoints instead of opening private ranges.",
            failures
        );
        return failures.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }

    private static void Check(
        bool condition,
        string message,
        List<string> failures
    )
    {
        if (!condition)
        {
            failures.Add(message);
        }
    }
}
