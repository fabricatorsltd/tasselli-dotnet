using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing;

/// <summary>
/// Canonical byte encoding of every hashed or signed structure (format 1).
/// The prefix is the raw ASCII text "fab-audit/1/" plus the structure name,
/// with no length. Strings: 4-byte big-endian UTF-8 length, then the bytes;
/// null is the length 0xFFFFFFFF with no bytes. int: 4 bytes big-endian;
/// long and ticks: 8 bytes big-endian. Guid: 16 bytes in RFC 9562
/// big-endian order. Nullable fixed-width values: 0x00 for null, or 0x01
/// then the value. Hashes: the raw 32 bytes, never hex. Doubles: IEEE 754
/// binary64 big-endian. Every string in every structure, chain ids
/// included, follows the string rule.
/// </summary>
public sealed class AuditCanonicalWriter
{
    // Frozen pre-rename format label: never change it.
    public const string Prefix = "fab-audit/1/";

    private readonly ArrayBufferWriter<byte> _buffer = new(256);

    public ReadOnlySpan<byte> WrittenSpan => _buffer.WrittenSpan;

    public AuditCanonicalWriter(string structure)
    {
        ArgumentException.ThrowIfNullOrEmpty(structure);
        if (!structure.All(char.IsAscii))
        {
            throw new ArgumentException(
                "Structure names are ASCII.",
                nameof(structure)
            );
        }
        Encoding.ASCII.GetBytes(Prefix + structure, _buffer);
    }

    public AuditCanonicalWriter Text(string? value)
    {
        if (value is null)
        {
            BinaryPrimitives.WriteUInt32BigEndian(
                _buffer.GetSpan(4),
                uint.MaxValue
            );
            _buffer.Advance(4);
            return this;
        }
        RequireValid(value);
        int length = Encoding.UTF8.GetByteCount(value);
        BinaryPrimitives.WriteInt32BigEndian(_buffer.GetSpan(4), length);
        _buffer.Advance(4);
        Encoding.UTF8.GetBytes(value, _buffer);
        return this;
    }

    public AuditCanonicalWriter Number32(int value)
    {
        BinaryPrimitives.WriteInt32BigEndian(_buffer.GetSpan(4), value);
        _buffer.Advance(4);
        return this;
    }

    public AuditCanonicalWriter Number64(long value)
    {
        BinaryPrimitives.WriteInt64BigEndian(_buffer.GetSpan(8), value);
        _buffer.Advance(8);
        return this;
    }

    public AuditCanonicalWriter Uuid(Guid value)
    {
        if (!value.TryWriteBytes(_buffer.GetSpan(16), true, out _))
        {
            throw new InvalidOperationException("Guid write failed.");
        }
        _buffer.Advance(16);
        return this;
    }

    public AuditCanonicalWriter NullableUuid(Guid? value) =>
        value is { } present ? Present().Uuid(present) : Absent();

    public AuditCanonicalWriter NullableNumber32(int? value) =>
        value is { } present ? Present().Number32(present) : Absent();

    public AuditCanonicalWriter NullableNumber64(long? value) =>
        value is { } present ? Present().Number64(present) : Absent();

    public AuditCanonicalWriter Binary64(double value)
    {
        BinaryPrimitives.WriteDoubleBigEndian(_buffer.GetSpan(8), value);
        _buffer.Advance(8);
        return this;
    }

    /// <summary>A lowercase hex SHA-256, written as its raw 32 bytes.</summary>
    public AuditCanonicalWriter Hash(string hex)
    {
        Span<byte> target = _buffer.GetSpan(32);
        if (
            hex is not { Length: 64 }
            || Convert.FromHexString(hex, target[..32], out _, out int written)
                != OperationStatus.Done
            || written != 32
        )
        {
            throw new AuditException(AuditErrorCodes.InvalidValue);
        }
        _buffer.Advance(32);
        return this;
    }

    /// <summary>0x00 for null, or 0x01 then the raw 32 bytes of the hash.</summary>
    public AuditCanonicalWriter NullableHash(string? hex) =>
        hex is null ? Absent() : Present().Hash(hex);

    /// <summary>
    /// The tag byte, then the raw 32 bytes of the hash. Tags 0x00 and 0x01
    /// are the presence markers of nullable values and are refused, so a
    /// tagged hash never reads as a NullableHash.
    /// </summary>
    public AuditCanonicalWriter TaggedHash(byte tag, string hex)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(tag, (byte)2);
        _buffer.GetSpan(1)[0] = tag;
        _buffer.Advance(1);
        return Hash(hex);
    }

    public byte[] ToArray() => _buffer.WrittenSpan.ToArray();

    /// <summary>Lowercase hex SHA-256 of the encoding.</summary>
    public string Sha256() => AuditHashes.Hex(SHA256.HashData(WrittenSpan));

    /// <summary>
    /// Well-formed UTF-16 without U+0000 (PostgreSQL text rejects NUL), so
    /// every provider stores and returns the exact value.
    /// </summary>
    public static bool IsValid(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        // Most text has no surrogate, so nothing is left to pair.
        ReadOnlySpan<char> text = value;
        if (text.Contains('\0'))
        {
            return false;
        }
        if (!text.ContainsAnyInRange('\ud800', '\udfff'))
        {
            return true;
        }
        for (int index = 0; index < value.Length; index++)
        {
            char item = value[index];
            if (char.IsLowSurrogate(item))
            {
                return false;
            }
            if (char.IsHighSurrogate(item))
            {
                if (
                    index + 1 >= value.Length
                    || !char.IsLowSurrogate(value[index + 1])
                )
                {
                    return false;
                }
                index++;
            }
        }
        return true;
    }

    public static void RequireValid(string? value)
    {
        if (value is not null && !IsValid(value))
        {
            throw new AuditException(AuditErrorCodes.InvalidValue);
        }
    }

    private AuditCanonicalWriter Present()
    {
        _buffer.GetSpan(1)[0] = 1;
        _buffer.Advance(1);
        return this;
    }

    private AuditCanonicalWriter Absent()
    {
        _buffer.GetSpan(1)[0] = 0;
        _buffer.Advance(1);
        return this;
    }
}

/// <summary>Chain and checkpoint hashes (format 1); lowercase hex SHA-256.</summary>
public static class AuditHashes
{
    private static readonly SearchValues<char> LowerHex = SearchValues.Create(
        "0123456789abcdef"
    );

    /// <summary>H(0) = SHA-256(prefix "genesis" || string ChainId).</summary>
    public static string Genesis(string chainId)
    {
        using var hasher = new AuditCanonicalHasher(
            "genesis",
            stackalloc byte[AuditCanonicalHasher.BufferSize]
        );
        hasher.Text(chainId);
        return hasher.Sha256();
    }

    /// <summary>
    /// H(n) = SHA-256(prefix "link" || string ChainId || int64 n || raw
    /// H(n-1) || raw ContentHash(n) || int32 Status(n)). The status is bound,
    /// so a ContentMismatch seal cannot be turned into Sealed.
    /// </summary>
    public static string Link(
        string chainId,
        long sequence,
        string previousHash,
        string contentHash,
        AuditSealStatus status
    )
    {
        using var hasher = new AuditCanonicalHasher(
            "link",
            stackalloc byte[AuditCanonicalHasher.BufferSize]
        );
        hasher.Text(chainId);
        hasher.Number64(sequence);
        hasher.Hash(previousHash);
        hasher.Hash(contentHash);
        hasher.Number32((int)status);
        return hasher.Sha256();
    }

    /// <summary>
    /// Signed checkpoint bytes: prefix "checkpoint" || string ChainId ||
    /// int64 Sequence || raw ChainHash || int64 CreatedUtcTicks || string
    /// KeyId || string Algorithm.
    /// </summary>
    public static byte[] CheckpointPayload(
        string chainId,
        long sequence,
        string chainHash,
        long createdUtcTicks,
        string keyId,
        string algorithm
    ) =>
        new AuditCanonicalWriter("checkpoint")
            .Text(chainId)
            .Number64(sequence)
            .Hash(chainHash)
            .Number64(createdUtcTicks)
            .Text(keyId)
            .Text(algorithm)
            .ToArray();

    /// <summary>
    /// Signed retirement bytes: prefix "retirement" || string ChainId ||
    /// int64 ThroughSequence || raw ThroughChainHash || uuid CheckpointId ||
    /// int64 CheckpointCreatedUtcTicks || int64 RetiredUtcTicks || uuid
    /// AccessEventId || int64 EntriesRetired || string KeyId || string
    /// Algorithm. The own prefix keeps a checkpoint signature from ever
    /// verifying as a retirement.
    /// </summary>
    public static byte[] RetirementPayload(
        string chainId,
        long throughSequence,
        string throughChainHash,
        Guid checkpointId,
        long checkpointCreatedUtcTicks,
        long retiredUtcTicks,
        Guid accessEventId,
        long entriesRetired,
        string keyId,
        string algorithm
    ) =>
        new AuditCanonicalWriter("retirement")
            .Text(chainId)
            .Number64(throughSequence)
            .Hash(throughChainHash)
            .Uuid(checkpointId)
            .Number64(checkpointCreatedUtcTicks)
            .Number64(retiredUtcTicks)
            .Uuid(accessEventId)
            .Number64(entriesRetired)
            .Text(keyId)
            .Text(algorithm)
            .ToArray();

    public static string Hex(ReadOnlySpan<byte> bytes) =>
        Convert.ToHexStringLower(bytes);

    public static bool IsHash(string? value) =>
        value is { Length: 64 } && !value.AsSpan().ContainsAnyExcept(LowerHex);
}
