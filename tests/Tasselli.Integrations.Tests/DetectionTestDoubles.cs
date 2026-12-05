using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tasselli.Application.Security.Detection;
using Tasselli.Detection;

namespace Tasselli.Integrations.Tests;

// Shared doubles of the detection tests: test crypto and codecs that keep
// the real layout and padded sizes (sealed = 12-byte nonce || plaintext ||
// 16-byte tag) without the real keys.

// Deterministic test crypto under a fixed key: HMAC tags, and a sealed
// layout of nonce || plaintext || HMAC tag, so tampering is detected and
// sizes match the real AES-GCM output.
internal sealed class PlainDetectionCrypto(TimeSpan? bucketSize = null)
    : IDetectionCrypto
{
    public const int NonceBytes = 12;
    public const int TagBytes = 16;

    private static readonly byte[] Key =
    [
        .. Enumerable.Range(1, 32).Select(i => (byte)i),
    ];

    private readonly long _bucketTicks = (
        bucketSize ?? TimeSpan.FromHours(1)
    ).Ticks;

    public long Bucket(DateTimeOffset instant) =>
        instant.UtcTicks / _bucketTicks * _bucketTicks;

    public string Tag(string purpose, string value, long bucket) =>
        Convert.ToHexStringLower(
            HMACSHA256.HashData(
                Key,
                Encoding.UTF8.GetBytes(purpose + "\0" + value + "\0" + bucket)
            )
        );

    public string SlotTag(
        string purpose,
        string value,
        long bucket,
        int slot
    ) =>
        Convert.ToHexStringLower(
            HMACSHA256.HashData(
                Key,
                Encoding.UTF8.GetBytes(
                    purpose + "\0" + value + "\0" + bucket + "\0" + slot
                )
            )
        );

    public string RandomTag() =>
        Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));

    public string MarkerKey(
        string purpose,
        ReadOnlySpan<string> parts,
        long bucket
    ) => Tag(purpose, string.Join('\0', parts.ToArray()), bucket);

    public byte[] Seal(
        string table,
        Guid id,
        ReadOnlySpan<byte> paddedPlaintext
    )
    {
        byte[] sealedValue = new byte[
            NonceBytes + paddedPlaintext.Length + TagBytes
        ];
        RandomNumberGenerator.Fill(sealedValue.AsSpan(0, NonceBytes));
        paddedPlaintext.CopyTo(sealedValue.AsSpan(NonceBytes));
        Mac(
                table,
                id,
                sealedValue.AsSpan(0, NonceBytes + paddedPlaintext.Length)
            )
            .CopyTo(sealedValue.AsSpan(NonceBytes + paddedPlaintext.Length));
        return sealedValue;
    }

    public byte[] Unseal(string table, Guid id, ReadOnlySpan<byte> sealedValue)
    {
        if (sealedValue.Length < NonceBytes + TagBytes)
        {
            throw new CryptographicException("Sealed value too short.");
        }
        int body = sealedValue.Length - TagBytes;
        if (
            !CryptographicOperations.FixedTimeEquals(
                Mac(table, id, sealedValue[..body]),
                sealedValue[body..]
            )
        )
        {
            throw new CryptographicException("Sealed value tampered.");
        }
        return sealedValue[NonceBytes..body].ToArray();
    }

    private static byte[] Mac(string table, Guid id, ReadOnlySpan<byte> body)
    {
        byte[] aad = Encoding.UTF8.GetBytes(table + "\0" + id.ToString("N"));
        byte[] input = [.. aad, .. body];
        return HMACSHA256.HashData(Key, input)[..TagBytes];
    }
}

// Test codecs: a 4-byte length and UTF-8 JSON, zero padded to the real sizes.
internal sealed class PlainSignalCodec : ISignalPlaintextCodec
{
    public const int Size = 1024;

    public byte[] Encode(SecuritySignal signal) =>
        PlainCodec.Encode(signal, Size);

    public SecuritySignal Decode(ReadOnlySpan<byte> plaintext) =>
        PlainCodec.Decode<SecuritySignal>(plaintext, Size);
}

internal sealed class PlainAlertCodec : IAlertPlaintextCodec
{
    public const int Size = 4096;

    public byte[] Encode(SecurityAlert alert) => PlainCodec.Encode(alert, Size);

    public SecurityAlert Decode(ReadOnlySpan<byte> plaintext) =>
        PlainCodec.Decode<SecurityAlert>(plaintext, Size);
}

internal static class PlainCodec
{
    public static byte[] Encode<T>(T value, int size)
    {
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(value);
        if (json.Length > size - 4)
        {
            throw new ArgumentException("Value too large for its size class.");
        }
        byte[] padded = new byte[size];
        BinaryPrimitives.WriteInt32BigEndian(padded, json.Length);
        json.CopyTo(padded, 4);
        return padded;
    }

    public static T Decode<T>(ReadOnlySpan<byte> plaintext, int size)
    {
        if (plaintext.Length != size)
        {
            throw new ArgumentException("Wrong plaintext size.");
        }
        int length = BinaryPrimitives.ReadInt32BigEndian(plaintext);
        return JsonSerializer.Deserialize<T>(plaintext.Slice(4, length))!;
    }
}

// The fixed start of detection tests, on an exact hour.
internal static class DetectionTestTime
{
    public static readonly DateTimeOffset Start = new(
        2026,
        11,
        24,
        10,
        0,
        0,
        TimeSpan.Zero
    );

    public static TestClock Clock() => new(Start);

    public static ImmutableArray<byte> Key(byte seed) =>
        [.. Enumerable.Range(0, 32).Select(i => (byte)(seed + i))];
}
