using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text.Json;
using Tasselli.Application.Security.Detection;
using Tasselli.Authentication;

namespace Tasselli.Detection.Crypto;

// Registry shard encryption under the decoy key. Subkeys, HKDF-SHA256 with
// an empty salt as in DetectionCrypto:
//   registry "fab-decoy/1/registry"  AES-256-GCM of shard plaintexts
//   shard    "fab-decoy/1/shard"     HMAC-SHA256 placement to shard
//   key id   "fab-decoy/1/key-id"    the first 16 bytes, lowercase hex
// A shard plaintext is a 4-byte big-endian length, the canonical JSON of
// its entries (RegistryPlaintext) and random padding up to the smallest
// bucket of 4 KiB, 16 KiB, 64 KiB, 256 KiB, 1 MiB or 4 MiB that holds it;
// the stored value is nonce(12) || ciphertext || tag(16), at most 4 MiB +
// 28 bytes. The associated data is the CryptoFields of "fab-decoy/1",
// int32 ShardId, KeyId and int64 Version, where Version is the value the
// row will carry once written (the expected version plus one), so a
// ciphertext cannot be replayed into another shard, key or version.
// ShardOf uses the current key: a rekey moves placements between shards,
// so RekeyAsync rebuilds the shards from the full entry list. Dispose
// zeroes the subkeys.
internal sealed class DecoyRegistryCipher : IDecoyRegistryCipher, IDisposable
{
    // Frozen pre-rename format labels: never change them.
    public const string RegistryLabel = "fab-decoy/1/registry";
    public const string ShardLabel = "fab-decoy/1/shard";
    public const string KeyIdLabel = "fab-decoy/1/key-id";
    public const int ShardCount = 64;
    public const int MaximumPlaintextBytes = 4 * 1024 * 1024;

    public static readonly ImmutableArray<int> Buckets =
    [
        4 * 1024,
        16 * 1024,
        64 * 1024,
        256 * 1024,
        1024 * 1024,
        MaximumPlaintextBytes,
    ];

    // Frozen pre-rename format label: never change it.
    private const string AadLabel = "fab-decoy/1";

    private readonly Dictionary<string, byte[]> _keys = new(
        StringComparer.Ordinal
    );
    private readonly byte[] _shard;
    private readonly KeyLease _lease = new();

    public string CurrentKeyId { get; }

    public DecoyRegistryCipher(
        ImmutableArray<byte> key,
        ImmutableArray<ImmutableArray<byte>> retiredKeys
    )
    {
        Require(key);
        CurrentKeyId = KeyIdOf(key.AsSpan());
        _keys[CurrentKeyId] = CryptoFields.Subkey(key.AsSpan(), RegistryLabel);
        _shard = CryptoFields.Subkey(key.AsSpan(), ShardLabel);
        foreach (
            ImmutableArray<byte> retired in retiredKeys.IsDefault
                ? []
                : retiredKeys
        )
        {
            Require(retired);
            _keys.TryAdd(
                KeyIdOf(retired.AsSpan()),
                CryptoFields.Subkey(retired.AsSpan(), RegistryLabel)
            );
        }
    }

    public int ShardOf(string placementKey)
    {
        ArgumentNullException.ThrowIfNull(placementKey);
        _lease.Enter(this);
        try
        {
            var fields = new CryptoFields();
            fields.Add(placementKey);
            Span<byte> mac = stackalloc byte[32];
            HMACSHA256.HashData(_shard, fields.Written, mac);
            return (int)(
                BinaryPrimitives.ReadUInt64BigEndian(mac) % ShardCount
            );
        }
        finally
        {
            _lease.Exit();
        }
    }

    // Always under the current key; keyId must be CurrentKeyId.
    public byte[] Encrypt(
        int shardId,
        string keyId,
        long version,
        ReadOnlySpan<byte> canonicalJson
    )
    {
        _lease.Enter(this);
        try
        {
            if (
                shardId is < 0 or >= ShardCount
                || !string.Equals(keyId, CurrentKeyId, StringComparison.Ordinal)
            )
            {
                throw new ArgumentException("The shard or key id is invalid.");
            }
            int bucket = BucketOf(canonicalJson.Length);
            byte[] plaintext = new byte[bucket];
            try
            {
                BinaryPrimitives.WriteInt32BigEndian(
                    plaintext,
                    canonicalJson.Length
                );
                canonicalJson.CopyTo(plaintext.AsSpan(4));
                RandomNumberGenerator.Fill(
                    plaintext.AsSpan(4 + canonicalJson.Length)
                );
                byte[] sealedValue = new byte[
                    DetectionCrypto.Overhead + bucket
                ];
                Span<byte> nonce = sealedValue.AsSpan(
                    0,
                    DetectionCrypto.NonceBytes
                );
                RandomNumberGenerator.Fill(nonce);
                using var aes = new AesGcm(
                    _keys[keyId],
                    DetectionCrypto.TagBytes
                );
                aes.Encrypt(
                    nonce,
                    plaintext,
                    sealedValue.AsSpan(DetectionCrypto.NonceBytes, bucket),
                    sealedValue.AsSpan(DetectionCrypto.NonceBytes + bucket),
                    Aad(shardId, keyId, version)
                );
                return sealedValue;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
        finally
        {
            _lease.Exit();
        }
    }

    // Any key known by id: the current one or a retired one.
    public byte[] Decrypt(
        int shardId,
        string keyId,
        long version,
        ReadOnlySpan<byte> ciphertext
    )
    {
        _lease.Enter(this);
        try
        {
            int bucket = ciphertext.Length - DetectionCrypto.Overhead;
            if (
                shardId is < 0 or >= ShardCount
                || keyId is null
                || !_keys.TryGetValue(keyId, out byte[]? key)
                || !Buckets.Contains(bucket)
            )
            {
                throw new CryptographicException(
                    "The registry shard is rejected."
                );
            }
            byte[] plaintext = new byte[bucket];
            try
            {
                using var aes = new AesGcm(key, DetectionCrypto.TagBytes);
                aes.Decrypt(
                    ciphertext[..DetectionCrypto.NonceBytes],
                    ciphertext.Slice(DetectionCrypto.NonceBytes, bucket),
                    ciphertext[(DetectionCrypto.NonceBytes + bucket)..],
                    plaintext,
                    Aad(shardId, keyId, version)
                );
                int length = BinaryPrimitives.ReadInt32BigEndian(plaintext);
                if (length < 0 || length > bucket - 4)
                {
                    throw new CryptographicException(
                        "The registry shard is rejected."
                    );
                }
                return plaintext.AsSpan(4, length).ToArray();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
        finally
        {
            _lease.Exit();
        }
    }

    public void Dispose()
    {
        if (!_lease.Close())
        {
            return;
        }
        CryptographicOperations.ZeroMemory(_shard);
        foreach (byte[] key in _keys.Values)
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    // The smallest bucket holding the length prefix and the JSON.
    public static int BucketOf(int jsonBytes)
    {
        foreach (int bucket in Buckets)
        {
            if (jsonBytes <= bucket - 4)
            {
                return bucket;
            }
        }
        throw new ArgumentException("The registry shard exceeds 4 MiB.");
    }

    private static void Require(ImmutableArray<byte> key)
    {
        if (key.IsDefault || key.Length < DecoyOptions.MinimumKeyBytes)
        {
            throw new InvalidOperationException(DetectionErrors.KeyMissing);
        }
    }

    private static string KeyIdOf(ReadOnlySpan<byte> key)
    {
        byte[] derived = CryptoFields.Subkey(key, KeyIdLabel);
        string id = Convert.ToHexStringLower(derived.AsSpan(0, 16));
        CryptographicOperations.ZeroMemory(derived);
        return id;
    }

    private static ReadOnlySpan<byte> Aad(
        int shardId,
        string keyId,
        long version
    )
    {
        var fields = new CryptoFields();
        fields.Add(AadLabel).Add(shardId).Add(keyId).Add(version);
        return fields.Written;
    }
}

// The canonical JSON of a shard's entries: a UTF-8 array without
// whitespace, entries ordered by Id (RFC byte order), properties in
// ordinal order, absent values left out (null strings, false, None).
// CreatedAt is UTC ticks. Readers ignore unknown properties so a later
// format can add fields.
internal static class RegistryPlaintext
{
    public static byte[] Encode(IEnumerable<DecoyEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        DecoyEntry[] sorted = [.. entries];
        Array.Sort(sorted, (a, b) => CompareIds(a.Id, b.Id));
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartArray();
            foreach (DecoyEntry entry in sorted)
            {
                Write(writer, entry);
            }
            writer.WriteEndArray();
        }
        return stream.ToArray();
    }

    public static ImmutableArray<DecoyEntry> Decode(ReadOnlySpan<byte> json)
    {
        try
        {
            var reader = new Utf8JsonReader(json);
            using var document = JsonDocument.ParseValue(ref reader);
            if (document.RootElement.ValueKind != JsonValueKind.Array)
            {
                throw Malformed();
            }
            ImmutableArray<DecoyEntry>.Builder entries =
                ImmutableArray.CreateBuilder<DecoyEntry>(
                    document.RootElement.GetArrayLength()
                );
            foreach (
                JsonElement element in document.RootElement.EnumerateArray()
            )
            {
                entries.Add(Read(element));
            }
            return entries.MoveToImmutable();
        }
        catch (Exception exception)
            when (exception
                    is JsonException
                        or ArgumentException
                        or InvalidOperationException
                        or FormatException
                        or KeyNotFoundException
            )
        {
            throw Malformed();
        }
    }

    private static void Write(Utf8JsonWriter writer, DecoyEntry entry)
    {
        writer.WriteStartObject();
        writer.WriteNumber("createdAt", entry.CreatedAt.UtcTicks);
        Optional(writer, "credentialSelector", entry.CredentialSelector);
        if (entry.Drill)
        {
            writer.WriteBoolean("drill", true);
        }
        if (entry.Environment != DecoyEnvironmentUse.None)
        {
            writer.WriteNumber("environment", (int)entry.Environment);
        }
        if (entry.EnvironmentRetired)
        {
            writer.WriteBoolean("environmentRetired", true);
        }
        writer.WriteNumber("generation", entry.Generation);
        writer.WriteString("id", entry.Id.ToString("D"));
        writer.WriteNumber("kind", (int)entry.Kind);
        Optional(writer, "label", entry.Label);
        Optional(writer, "login", entry.Login);
        writer.WriteString("placementKey", entry.PlacementKey);
        Optional(writer, "plantedSecret", entry.PlantedSecret);
        Optional(writer, "recordKey", entry.RecordKey);
        Optional(writer, "userId", entry.UserId?.ToString("D"));
        writer.WriteEndObject();
    }

    private static void Optional(
        Utf8JsonWriter writer,
        string name,
        string? value
    )
    {
        if (value is not null)
        {
            writer.WriteString(name, value);
        }
    }

    private static DecoyEntry Read(JsonElement element)
    {
        var kind = (DecoyKind)element.GetProperty("kind").GetInt32();
        if (!Enum.IsDefined(kind))
        {
            throw Malformed();
        }
        return new DecoyEntry(
            Guid.ParseExact(element.GetProperty("id").GetString()!, "D"),
            kind,
            element.GetProperty("placementKey").GetString()
                ?? throw Malformed(),
            element.GetProperty("generation").GetInt32(),
            PlaintextReader.Utc(element.GetProperty("createdAt").GetInt64())
        )
        {
            UserId = UserId(Text(element, "userId")),
            Login = Text(element, "login"),
            CredentialSelector = Text(element, "credentialSelector"),
            PlantedSecret = Text(element, "plantedSecret"),
            RecordKey = Text(element, "recordKey"),
            Label = Text(element, "label"),
            Drill =
                element.TryGetProperty("drill", out JsonElement drill)
                && drill.GetBoolean(),
            Environment = element.TryGetProperty(
                "environment",
                out JsonElement environment
            )
                ? Use(environment.GetInt32())
                : DecoyEnvironmentUse.None,
            EnvironmentRetired =
                element.TryGetProperty(
                    "environmentRetired",
                    out JsonElement retired
                ) && retired.GetBoolean(),
        };
    }

    private static DecoyEnvironmentUse Use(int value)
    {
        var use = (DecoyEnvironmentUse)value;
        return Enum.IsDefined(use) ? use : throw Malformed();
    }

    private static string? Text(JsonElement element, string name) =>
        element.TryGetProperty(name, out JsonElement value)
            ? value.GetString() ?? throw Malformed()
            : null;

    // A decoy written before 0.29 may carry a user id that is no Guid; it
    // reads as an account without one, which no subject lookup matches.
    private static Guid? UserId(string? text) =>
        TasselliUserIds.TryParse(text, out Guid userId) ? userId : null;

    private static int CompareIds(Guid a, Guid b)
    {
        Span<byte> left = stackalloc byte[16];
        Span<byte> right = stackalloc byte[16];
        a.TryWriteBytes(left, bigEndian: true, out _);
        b.TryWriteBytes(right, bigEndian: true, out _);
        return left.SequenceCompareTo(right);
    }

    private static FormatException Malformed() =>
        new("The registry plaintext is malformed.");
}
