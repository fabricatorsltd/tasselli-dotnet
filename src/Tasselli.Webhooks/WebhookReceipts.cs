using System.Collections.Concurrent;

namespace Tasselli.Webhooks;

/// <summary>The receipt of one inbound message: the receiver, the partition its keys came with, and the message id or the SHA-256 of the body.</summary>
/// <param name="Receiver">The receiver name: 1 to 64 of a-z, 0-9, '.', '_' and '-'.</param>
/// <param name="Partition">The partition: 0 to 200 ASCII letters, digits, '.', '_', ':', '/' or '-'.</param>
/// <param name="Id">The message id: 1 to 256 printable ASCII characters.</param>
public sealed record WebhookReceiptKey(
    string Receiver,
    string Partition,
    string Id
)
{
    /// <summary>Whether every part follows its grammar.</summary>
    /// <returns>True when the key can be stored.</returns>
    public bool IsValid() =>
        WebhookReceiverText.IsName(Receiver)
        && WebhookReceiverText.IsPartition(Partition)
        && WebhookReceiverText.IsId(Id);

    /// <summary>Redacted: the partition and the id stay out of logs.</summary>
    public override string ToString() => "[webhook receipt key]";
}

/// <summary>What a claim found.</summary>
public enum WebhookReceiptOutcome
{
    /// <summary>No receipt, an expired lease or an expired receipt: the caller holds the lease and runs the handler.</summary>
    Claimed = 0,

    /// <summary>Another request holds a live lease.</summary>
    InProgress = 1,

    /// <summary>The message was processed within the replay window.</summary>
    Processed = 2,
}

/// <summary>The answer of IWebhookReceiptStore.ClaimAsync.</summary>
/// <param name="Outcome">What the claim found.</param>
/// <param name="LeaseToken">The lease token of a Claimed outcome, which CompleteAsync and ReleaseAsync take; empty otherwise.</param>
public sealed record WebhookReceiptClaim(
    WebhookReceiptOutcome Outcome,
    Guid LeaseToken
)
{
    /// <summary>Another request holds a live lease.</summary>
    public static WebhookReceiptClaim InProgress { get; } =
        new(WebhookReceiptOutcome.InProgress, Guid.Empty);

    /// <summary>The message was processed within the replay window.</summary>
    public static WebhookReceiptClaim Processed { get; } =
        new(WebhookReceiptOutcome.Processed, Guid.Empty);

    /// <summary>The caller holds the lease with this token.</summary>
    /// <param name="leaseToken">The new lease token.</param>
    /// <returns>The claim.</returns>
    public static WebhookReceiptClaim Claimed(Guid leaseToken) =>
        new(WebhookReceiptOutcome.Claimed, leaseToken);
}

/// <summary>
/// Records which inbound messages were processed. A claim inserts a receipt that is being processed under a new
/// lease, reclaims one whose lease or replay window ended, or reports a live lease or a processed message.
/// Complete and release are conditioned on the lease token, so a request whose lease was reclaimed changes
/// nothing. A store that throws makes the receiver answer 503 without running the handler.
/// </summary>
public interface IWebhookReceiptStore
{
    /// <summary>Claims the receipt of a message for lease.</summary>
    /// <param name="key">The receipt key.</param>
    /// <param name="lease">How long the claim holds the receipt.</param>
    /// <param name="cancellationToken">Cancels the claim.</param>
    /// <returns>What the claim found.</returns>
    Task<WebhookReceiptClaim> ClaimAsync(
        WebhookReceiptKey key,
        TimeSpan lease,
        CancellationToken cancellationToken
    );

    /// <summary>Marks a claimed receipt processed until expires; does nothing when the lease token no longer holds it.</summary>
    /// <param name="key">The receipt key.</param>
    /// <param name="leaseToken">The token of the claim.</param>
    /// <param name="expires">The end of the replay window.</param>
    /// <param name="cancellationToken">Cancels the update.</param>
    /// <returns>A task.</returns>
    Task CompleteAsync(
        WebhookReceiptKey key,
        Guid leaseToken,
        DateTimeOffset expires,
        CancellationToken cancellationToken
    );

    /// <summary>Deletes a claimed receipt, so the sender's retry runs again; does nothing when the lease token no longer holds it.</summary>
    /// <param name="key">The receipt key.</param>
    /// <param name="leaseToken">The token of the claim.</param>
    /// <param name="cancellationToken">Cancels the delete.</param>
    /// <returns>A task.</returns>
    Task ReleaseAsync(
        WebhookReceiptKey key,
        Guid leaseToken,
        CancellationToken cancellationToken
    );
}

// Receipts in memory, for tests and development on one instance. The start
// refuses it outside the Development environment.
internal sealed class MemoryWebhookReceiptStore(TimeProvider clock)
    : IWebhookReceiptStore
{
    private readonly ConcurrentDictionary<WebhookReceiptKey, Entry> _entries =
        new();

    public Task<WebhookReceiptClaim> ClaimAsync(
        WebhookReceiptKey key,
        TimeSpan lease,
        CancellationToken cancellationToken
    )
    {
        Check(key);
        DateTimeOffset now = clock.GetUtcNow();
        var token = Guid.NewGuid();
        var claimed = new Entry(false, token, now + lease);
        while (true)
        {
            if (_entries.TryAdd(key, claimed))
            {
                return Task.FromResult(WebhookReceiptClaim.Claimed(token));
            }
            if (!_entries.TryGetValue(key, out Entry? current))
            {
                continue;
            }
            if (current.Until > now)
            {
                return Task.FromResult(
                    current.Processed
                        ? WebhookReceiptClaim.Processed
                        : WebhookReceiptClaim.InProgress
                );
            }
            if (_entries.TryUpdate(key, claimed, current))
            {
                return Task.FromResult(WebhookReceiptClaim.Claimed(token));
            }
        }
    }

    public Task CompleteAsync(
        WebhookReceiptKey key,
        Guid leaseToken,
        DateTimeOffset expires,
        CancellationToken cancellationToken
    )
    {
        Check(key);
        if (
            _entries.TryGetValue(key, out Entry? current)
            && !current.Processed
            && current.Token == leaseToken
        )
        {
            _entries.TryUpdate(
                key,
                new Entry(true, leaseToken, expires),
                current
            );
        }
        return Task.CompletedTask;
    }

    public Task ReleaseAsync(
        WebhookReceiptKey key,
        Guid leaseToken,
        CancellationToken cancellationToken
    )
    {
        Check(key);
        if (
            _entries.TryGetValue(key, out Entry? current)
            && !current.Processed
            && current.Token == leaseToken
        )
        {
            _entries.TryRemove(
                new KeyValuePair<WebhookReceiptKey, Entry>(key, current)
            );
        }
        return Task.CompletedTask;
    }

    private static void Check(WebhookReceiptKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (!key.IsValid())
        {
            throw new ArgumentException(
                "Invalid webhook receipt key.",
                nameof(key)
            );
        }
    }

    // Until is the lease end while processing, the window end once processed.
    private sealed record Entry(
        bool Processed,
        Guid Token,
        DateTimeOffset Until
    );
}
