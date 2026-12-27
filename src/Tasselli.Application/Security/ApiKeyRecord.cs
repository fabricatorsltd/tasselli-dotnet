using System.Text.Json.Serialization;

namespace Tasselli.Application.Security;

/// <summary>Persisted API-key metadata. The plaintext key is never stored.</summary>
public sealed class ApiKeyRecord
{
    private ApiKeyRecord()
    {
    }

    public ApiKeyRecord(
        string id,
        string consumerId,
        string keyHash,
        string prefix,
        DateTimeOffset createdUtc,
        DateTimeOffset expiresUtc)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(id);
        ArgumentException.ThrowIfNullOrWhiteSpace(consumerId);
        ArgumentException.ThrowIfNullOrWhiteSpace(keyHash);
        ArgumentException.ThrowIfNullOrWhiteSpace(prefix);
        if (id.Length > 32)
        {
            throw new ArgumentException("Key id cannot exceed 32 characters.", nameof(id));
        }

        if (consumerId.Length > 128)
        {
            throw new ArgumentException("Consumer id cannot exceed 128 characters.", nameof(consumerId));
        }

        if (keyHash.Length != 64
            || keyHash.Any(static value => value is not (>= '0' and <= '9') and not (>= 'a' and <= 'f')))
        {
            throw new ArgumentException("Key hash must be a lowercase SHA-256 hex digest.", nameof(keyHash));
        }

        if (prefix.Length > 32)
        {
            throw new ArgumentException("Key prefix cannot exceed 32 characters.", nameof(prefix));
        }

        if (expiresUtc <= createdUtc)
        {
            throw new ArgumentOutOfRangeException(nameof(expiresUtc), "Expiry must be after creation.");
        }

        Id = id;
        ConsumerId = consumerId;
        KeyHash = keyHash;
        Prefix = prefix;
        CreatedUtc = createdUtc;
        ExpiresUtc = expiresUtc;
    }

    public string Id { get; private set; } = string.Empty;

    public string ConsumerId { get; private set; } = string.Empty;

    [JsonIgnore]
    public string KeyHash { get; private set; } = string.Empty;

    public string Prefix { get; private set; } = string.Empty;

    public DateTimeOffset CreatedUtc { get; private set; }

    public DateTimeOffset ExpiresUtc { get; private set; }

    public DateTimeOffset? RevokedUtc { get; private set; }

    public DateTimeOffset? LastUsedUtc { get; private set; }

    public void Revoke(DateTimeOffset revokedUtc)
    {
        // The clock of the node that revokes can be behind the one that created
        // the key.
        RevokedUtc = revokedUtc < CreatedUtc ? CreatedUtc : revokedUtc;
    }

    public void RecordUsage(DateTimeOffset usedUtc)
    {
        if (LastUsedUtc is null || usedUtc > LastUsedUtc)
        {
            LastUsedUtc = usedUtc;
        }
    }
}
