using System.Collections.Immutable;
using Tasselli.Application.Security.Credentials;
using Tasselli.Application.Security.Detection;

namespace Tasselli.Detection;

// Sealing and tags under the detection key.
internal interface IDetectionCrypto
{
    long Bucket(DateTimeOffset instant);

    // 64 lowercase hex characters.
    string Tag(string purpose, string value, long bucket);

    // Tag with a slot field; never equal to the slotless Tag.
    string SlotTag(string purpose, string value, long bucket, int slot);

    // For rows without a subject; same format as Tag.
    string RandomTag();

    string MarkerKey(string purpose, ReadOnlySpan<string> parts, long bucket);

    // table is a DetectionTableNames value, the plain name without schema.
    byte[] Seal(string table, Guid id, ReadOnlySpan<byte> paddedPlaintext);

    // Throws CryptographicException on any tamper.
    byte[] Unseal(string table, Guid id, ReadOnlySpan<byte> sealedValue);
}

// Signal plaintext, padded to exactly 1,024 bytes.
internal interface ISignalPlaintextCodec
{
    byte[] Encode(SecuritySignal signal);

    SecuritySignal Decode(ReadOnlySpan<byte> plaintext);
}

// Alert plaintext, padded to exactly 4,096 bytes.
internal interface IAlertPlaintextCodec
{
    byte[] Encode(SecurityAlert alert);

    SecurityAlert Decode(ReadOnlySpan<byte> plaintext);
}

// Registry shard encryption under the decoy key.
internal interface IDecoyRegistryCipher
{
    string CurrentKeyId { get; }

    // HMAC(shard key, placement) mod 64.
    int ShardOf(string placementKey);

    // Padded to the registry bucket.
    byte[] Encrypt(
        int shardId,
        string keyId,
        long version,
        ReadOnlySpan<byte> canonicalJson
    );

    // Tries Key, then RetiredKeys, by key id.
    byte[] Decrypt(
        int shardId,
        string keyId,
        long version,
        ReadOnlySpan<byte> ciphertext
    );
}

// Decoy values derived from the decoy key.
internal interface IDecoyValueGenerator
{
    byte[] Seed(string placementKey, string kind, int generation, int index);

    // 24 characters.
    string RandomPassword();

    // Packaged wordlist plus rules.
    string CrackablePassword(ReadOnlySpan<byte> seed);

    // The fpat_ and fmcs_ formats CredentialService issues.
    (string Selector, string Secret) Credential(CredentialKind kind);
}

// The 64 registry shard rows.
internal interface IDecoyRegistryStore
{
    Task EnsureShardsAsync(CancellationToken cancellationToken);

    // 64 values, one query.
    Task<ImmutableArray<long>> ReadVersionsAsync(
        CancellationToken cancellationToken
    );

    Task<ImmutableArray<RegistryShard>> ReadShardsAsync(
        IReadOnlyCollection<int> shardIds,
        CancellationToken cancellationToken
    );

    // Compare and swap on Version.
    Task<bool> TryUpdateAsync(
        RegistryShard shard,
        long expectedVersion,
        CancellationToken cancellationToken
    );
}

internal sealed record RegistryShard(
    int ShardId,
    string KeyId,
    byte[] Ciphertext,
    long Version
)
{
    public override string ToString() => "[registry shard]";
}
