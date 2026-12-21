using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Tasselli.Kernel.Webhooks;

namespace Tasselli.Webhooks.AspNetCore;

/// <summary>The configuration of one named webhook receiver. Validated at start.</summary>
public sealed class WebhookReceiverOptions
{
    // The Standard Webhooks minimum, also for static Hmac secrets.
    internal const int MinimumHmacSecretBytes = 24;

    /// <summary>How requests are verified; default Standard.</summary>
    public WebhookScheme Scheme { get; set; } = WebhookScheme.Standard;

    /// <summary>1 to 3 secrets shared by every request, kept under the empty partition: whsec_ secrets for Standard, text of at least 24 UTF-8 bytes used as its bytes for Hmac. Set these or SecretsAsync.</summary>
    public ImmutableArray<string> Secrets { get; set; } = [];

    /// <summary>Finds the keys and the partition of one request, such as a tenant's secrets by a route value; null answers 401. Set this or Secrets. It runs after the body is read and before the signature is checked: find the tenant from the route, the host or a header, never from the unverified body. The partition is not signed: return the canonical id the lookup found, never the raw route value, and one key set per partition. A partition outside its grammar answers 401 as unknown keys. The keys are only checked to be 1 to 3 non-empty arrays; use keys of at least 24 bytes.</summary>
    public Func<
        HttpContext,
        CancellationToken,
        ValueTask<WebhookReceiverKeys?>
    >? SecretsAsync { get; set; }

    /// <summary>How far a signed timestamp may be from now, in either direction; 1 second to 1 hour, default 5 minutes.</summary>
    public TimeSpan Tolerance { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>How long a processed message id is remembered; at least twice Tolerance plus 1 minute and at most 30 days, default 24 hours. For a scheme that signs no timestamp it is the whole replay protection: set it to the sender's longest retry age plus a margin.</summary>
    public TimeSpan ReplayWindow { get; set; } = TimeSpan.FromHours(24);

    /// <summary>How long a message being processed holds its receipt; 30 seconds to 1 hour, default 5 minutes. Keep it at least the endpoint's request timeout.</summary>
    public TimeSpan ProcessingLease { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>The largest body; 1 KiB to 4 MiB, default 256 KiB.</summary>
    public int MaximumBodyBytes { get; set; } = 262_144;

    /// <summary>Redacted.</summary>
    public override string ToString() => "[webhook receiver options]";

    // The keys of the static secrets, or null when SecretsAsync is set or a
    // secret is refused.
    internal WebhookReceiverKeys? StaticKeys() => StaticKeys([]);

    // Keys receives what is decoded, zeroed when the answer is null. Internal
    // for the test that reads them back.
    internal WebhookReceiverKeys? StaticKeys(List<byte[]> keys)
    {
        if (SecretsAsync is not null || Secrets.IsDefaultOrEmpty)
        {
            return null;
        }
        foreach (string secret in Secrets)
        {
            if (Scheme.HmacSettings is null)
            {
                if (
                    !StandardWebhookSigner.TryParseSecret(
                        secret,
                        out byte[] key
                    )
                )
                {
                    Clear(keys);
                    return null;
                }
                keys.Add(key);
            }
            else
            {
                if (
                    string.IsNullOrWhiteSpace(secret)
                    || Encoding.UTF8.GetByteCount(secret)
                        < MinimumHmacSecretBytes
                )
                {
                    Clear(keys);
                    return null;
                }
                keys.Add(Encoding.UTF8.GetBytes(secret));
            }
        }
        var result = new WebhookReceiverKeys("", keys);
        if (!result.IsValid())
        {
            Clear(keys);
            return null;
        }
        return result;
    }

    internal static void Clear(IReadOnlyList<byte[]> keys)
    {
        foreach (byte[] key in keys)
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }
}

// Checks every named receiver at start.
internal sealed class WebhookReceiverOptionsValidator
    : IValidateOptions<WebhookReceiverOptions>
{
    public ValidateOptionsResult Validate(
        string? name,
        WebhookReceiverOptions options
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        List<string> failures = [];
        if (options.Scheme is null)
        {
            failures.Add("Scheme is set.");
        }
        else if (options.Scheme.HmacSettings is { } hmac)
        {
            failures.AddRange(hmac.Problems());
        }
        bool hasStatic = !options.Secrets.IsDefaultOrEmpty;
        if (hasStatic == options.SecretsAsync is not null)
        {
            failures.Add("Set Secrets or SecretsAsync, not both.");
        }
        else if (
            hasStatic
            && options.Scheme is not null
            && !HasStaticKeys(options)
        )
        {
            failures.Add(
                "Secrets holds 1 to 3 secrets: whsec_ secrets of 24 to 64 bytes for Standard, text of at least 24 UTF-8 bytes for Hmac."
            );
        }
        Check(
            options.Tolerance >= TimeSpan.FromSeconds(1)
                && options.Tolerance <= TimeSpan.FromHours(1),
            "Tolerance is 1 second to 1 hour.",
            failures
        );
        Check(
            options.ReplayWindow
                >= options.Tolerance * 2 + TimeSpan.FromMinutes(1)
                && options.ReplayWindow <= TimeSpan.FromDays(30),
            "ReplayWindow is at least twice Tolerance plus 1 minute and at most 30 days.",
            failures
        );
        Check(
            options.ProcessingLease >= TimeSpan.FromSeconds(30)
                && options.ProcessingLease <= TimeSpan.FromHours(1),
            "ProcessingLease is 30 seconds to 1 hour.",
            failures
        );
        Check(
            options.MaximumBodyBytes is >= 1024 and <= 4_194_304,
            "MaximumBodyBytes is 1 KiB to 4 MiB.",
            failures
        );
        return failures.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }

    // The receiver parses its own keys, so these are cleared.
    private static bool HasStaticKeys(WebhookReceiverOptions options)
    {
        if (options.StaticKeys() is not { } parsed)
        {
            return false;
        }
        WebhookReceiverOptions.Clear(parsed.Keys);
        return true;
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
