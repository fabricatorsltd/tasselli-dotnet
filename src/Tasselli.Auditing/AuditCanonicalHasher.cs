using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Unicode;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing;

// The SHA-256 of a structure without its bytes in memory: the encoding of
// AuditCanonicalWriter, field by field, through a buffer the caller keeps on
// its stack. A structure that fits the buffer is hashed in one call.
internal ref struct AuditCanonicalHasher
{
    public const int BufferSize = 512;

    private readonly Span<byte> _buffer;
    private IncrementalHash? _hash;
    private int _written;

    public AuditCanonicalHasher(string structure, Span<byte> buffer)
    {
        _buffer = buffer;
        _written = Encoding.ASCII.GetBytes(AuditCanonicalWriter.Prefix, buffer);
        _written += Encoding.ASCII.GetBytes(structure, buffer[_written..]);
    }

    public void Text(string? value)
    {
        if (value is null)
        {
            BinaryPrimitives.WriteUInt32BigEndian(Take(4), uint.MaxValue);
            return;
        }
        AuditCanonicalWriter.RequireValid(value);
        BinaryPrimitives.WriteInt32BigEndian(
            Take(4),
            Encoding.UTF8.GetByteCount(value)
        );
        ReadOnlySpan<char> rest = value;
        while (!rest.IsEmpty)
        {
            // Stops before a character that does not fit, never inside a
            // surrogate pair.
            OperationStatus status = Utf8.FromUtf16(
                rest,
                _buffer[_written..],
                out int read,
                out int written,
                replaceInvalidSequences: false
            );
            rest = rest[read..];
            _written += written;
            if (status == OperationStatus.DestinationTooSmall)
            {
                Flush();
            }
            else if (status != OperationStatus.Done)
            {
                throw new AuditException(AuditErrorCodes.InvalidValue);
            }
        }
    }

    public void Number32(int value) =>
        BinaryPrimitives.WriteInt32BigEndian(Take(4), value);

    public void Number64(long value) =>
        BinaryPrimitives.WriteInt64BigEndian(Take(8), value);

    public void Uuid(Guid value)
    {
        if (!value.TryWriteBytes(Take(16), true, out _))
        {
            throw new InvalidOperationException("Guid write failed.");
        }
    }

    public void NullableUuid(Guid? value)
    {
        Take(1)[0] = value is null ? (byte)0 : (byte)1;
        if (value is { } present)
        {
            Uuid(present);
        }
    }

    public void NullableNumber64(long? value)
    {
        Take(1)[0] = value is null ? (byte)0 : (byte)1;
        if (value is { } present)
        {
            Number64(present);
        }
    }

    // A lowercase hex SHA-256, written as its raw 32 bytes.
    public void Hash(string hex)
    {
        if (
            hex is not { Length: 64 }
            || Convert.FromHexString(hex, Take(32), out _, out int written)
                != OperationStatus.Done
            || written != 32
        )
        {
            throw new AuditException(AuditErrorCodes.InvalidValue);
        }
    }

    public void NullableHash(string? hex)
    {
        Take(1)[0] = hex is null ? (byte)0 : (byte)1;
        if (hex is not null)
        {
            Hash(hex);
        }
    }

    // See AuditCanonicalWriter.TaggedHash.
    public void TaggedHash(byte tag, string hex)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(tag, (byte)2);
        Take(1)[0] = tag;
        Hash(hex);
    }

    // Lowercase hex SHA-256 of everything written.
    public string Sha256()
    {
        Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
        if (_hash is null)
        {
            SHA256.HashData(_buffer[.._written], digest);
        }
        else
        {
            Flush();
            _hash.GetHashAndReset(digest);
        }
        return AuditHashes.Hex(digest);
    }

    public readonly void Dispose() => _hash?.Dispose();

    private Span<byte> Take(int bytes)
    {
        if (_buffer.Length - _written < bytes)
        {
            Flush();
        }
        Span<byte> taken = _buffer.Slice(_written, bytes);
        _written += bytes;
        return taken;
    }

    private void Flush()
    {
        _hash ??= IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        _hash.AppendData(_buffer[.._written]);
        _written = 0;
    }
}
