namespace Fabricators.Application.Security;

/// <summary>A newly generated key. Plaintext must be displayed once and discarded.</summary>
public sealed class GeneratedApiKey(string plaintext, string prefix)
{
    public string Plaintext { get; } = plaintext;

    public string Prefix { get; } = prefix;

    public override string ToString() => $"GeneratedApiKey {{ Prefix = {Prefix}, Plaintext = [REDACTED] }}";
}

/// <summary>Metadata and one-time plaintext returned after successful issuance.</summary>
public sealed class IssuedApiKey(
    string id,
    string consumerId,
    string plaintext,
    string prefix,
    DateTimeOffset createdUtc,
    DateTimeOffset expiresUtc,
    bool snapshotSynchronized)
{
    public string Id { get; } = id;

    public string ConsumerId { get; } = consumerId;

    public string Plaintext { get; } = plaintext;

    public string Prefix { get; } = prefix;

    public DateTimeOffset CreatedUtc { get; } = createdUtc;

    public DateTimeOffset ExpiresUtc { get; } = expiresUtc;

    /// <summary>
    /// True when the issuing process refreshed its authentication snapshot.
    /// False means the key is safely persisted but may not authenticate until
    /// the next periodic refresh.
    /// </summary>
    public bool SnapshotSynchronized { get; } = snapshotSynchronized;

    public override string ToString() =>
        $"IssuedApiKey {{ Id = {Id}, ConsumerId = {ConsumerId}, Prefix = {Prefix}, Plaintext = [REDACTED], CreatedUtc = {CreatedUtc:O}, ExpiresUtc = {ExpiresUtc:O}, SnapshotSynchronized = {SnapshotSynchronized} }}";
}
