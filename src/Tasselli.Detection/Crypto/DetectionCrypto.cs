using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using Tasselli.Application.Security.Detection;

namespace Tasselli.Detection.Crypto;

// Seals signal and delivery bodies and keys every clear tag under the
// detection key. Subkeys are HKDF-SHA256 of the key with an empty salt and
// one label per purpose; the key itself is not kept:
//   seal  "fab-detect/1/seal"   AES-256-GCM of signal and delivery bodies
//   tag   "fab-detect/1/tag"    HMAC-SHA256 row tags
//   dedup "fab-detect/1/dedup"  HMAC-SHA256 dedup and cap marker keys
// MAC inputs and associated data are Fields (below):
//   Tag       = hex(HMAC(tag, purpose, value, int64 bucket))
//   SlotTag   = hex(HMAC(tag, purpose, value, int64 bucket, int32 slot))
//   MarkerKey = hex(HMAC(dedup, purpose, int32 count, part..., int64 bucket))
//   sealed    = nonce(12) || AES-GCM(seal, nonce, plaintext, AAD) || tag(16)
//   AAD       = Fields(table, id)
// Each seal draws a fresh random nonce; an AesGcm instance is not safe to
// share between threads, so one is created per call. Only the signal (1,024
// bytes) and delivery (4,096 bytes) size classes are sealed, so a sealed
// value's length never varies within a table. The bucket size is a whole
// number of minutes that divides an hour, so buckets align with the hourly
// rule windows. Dispose zeroes the subkeys.
internal sealed class DetectionCrypto : IDetectionCrypto, IDisposable
{
    // Frozen pre-rename format labels: never change them.
    public const string SealLabel = "fab-detect/1/seal";
    public const string TagLabel = "fab-detect/1/tag";
    public const string DedupLabel = "fab-detect/1/dedup";
    public const int NonceBytes = 12;
    public const int TagBytes = 16;
    public const int Overhead = NonceBytes + TagBytes;
    public const int SignalPlaintextBytes = 1024;
    public const int DeliveryPlaintextBytes = 4096;

    private readonly byte[] _seal;
    private readonly byte[] _tag;
    private readonly byte[] _dedup;
    private readonly long _bucketTicks;
    private readonly KeyLease _lease = new();

    public DetectionCrypto(ImmutableArray<byte> key, TimeSpan bucketSize)
    {
        if (key.IsDefault || key.Length < DetectionOptions.MinimumKeyBytes)
        {
            throw new InvalidOperationException(DetectionErrors.KeyMissing);
        }
        if (
            bucketSize < TimeSpan.FromMinutes(5)
            || bucketSize > TimeSpan.FromHours(1)
            || bucketSize.Ticks % TimeSpan.TicksPerMinute != 0
            || TimeSpan.TicksPerHour % bucketSize.Ticks != 0
        )
        {
            throw new ArgumentOutOfRangeException(nameof(bucketSize));
        }
        _bucketTicks = bucketSize.Ticks;
        _seal = CryptoFields.Subkey(key.AsSpan(), SealLabel);
        _tag = CryptoFields.Subkey(key.AsSpan(), TagLabel);
        _dedup = CryptoFields.Subkey(key.AsSpan(), DedupLabel);
    }

    public long Bucket(DateTimeOffset instant) =>
        instant.UtcTicks - instant.UtcTicks % _bucketTicks;

    public string Tag(string purpose, string value, long bucket)
    {
        ArgumentNullException.ThrowIfNull(purpose);
        ArgumentNullException.ThrowIfNull(value);
        _lease.Enter(this);
        try
        {
            var fields = new CryptoFields();
            fields.Add(purpose).Add(value).Add(bucket);
            return Convert.ToHexStringLower(
                HMACSHA256.HashData(_tag, fields.Written)
            );
        }
        finally
        {
            _lease.Exit();
        }
    }

    // One field more than Tag, so a slot tag never equals a slotless one.
    public string SlotTag(string purpose, string value, long bucket, int slot)
    {
        ArgumentNullException.ThrowIfNull(purpose);
        ArgumentNullException.ThrowIfNull(value);
        ArgumentOutOfRangeException.ThrowIfNegative(slot);
        _lease.Enter(this);
        try
        {
            var fields = new CryptoFields();
            fields.Add(purpose).Add(value).Add(bucket).Add(slot);
            return Convert.ToHexStringLower(
                HMACSHA256.HashData(_tag, fields.Written)
            );
        }
        finally
        {
            _lease.Exit();
        }
    }

    public string RandomTag() =>
        Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));

    // A null part is its own field value, distinct from an empty string.
    public string MarkerKey(
        string purpose,
        ReadOnlySpan<string> parts,
        long bucket
    )
    {
        ArgumentNullException.ThrowIfNull(purpose);
        _lease.Enter(this);
        try
        {
            var fields = new CryptoFields();
            fields.Add(purpose).Add(parts.Length);
            foreach (string part in parts)
            {
                fields.Add(part);
            }
            fields.Add(bucket);
            return Convert.ToHexStringLower(
                HMACSHA256.HashData(_dedup, fields.Written)
            );
        }
        finally
        {
            _lease.Exit();
        }
    }

    public byte[] Seal(
        string table,
        Guid id,
        ReadOnlySpan<byte> paddedPlaintext
    )
    {
        Span<byte> nonce = stackalloc byte[NonceBytes];
        RandomNumberGenerator.Fill(nonce);
        return Seal(table, id, paddedPlaintext, nonce);
    }

    public byte[] Unseal(string table, Guid id, ReadOnlySpan<byte> sealedValue)
    {
        _lease.Enter(this);
        try
        {
            int size = PlaintextBytes(table);
            if (sealedValue.Length != Overhead + size)
            {
                throw new CryptographicException(
                    "The sealed value is rejected."
                );
            }
            byte[] plaintext = new byte[size];
            using var aes = new AesGcm(_seal, TagBytes);
            aes.Decrypt(
                sealedValue[..NonceBytes],
                sealedValue.Slice(NonceBytes, size),
                sealedValue[(NonceBytes + size)..],
                plaintext,
                Aad(table, id)
            );
            return plaintext;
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
        CryptographicOperations.ZeroMemory(_seal);
        CryptographicOperations.ZeroMemory(_tag);
        CryptographicOperations.ZeroMemory(_dedup);
    }

    // A fixed nonce, for known-answer vectors only.
    internal byte[] Seal(
        string table,
        Guid id,
        ReadOnlySpan<byte> paddedPlaintext,
        ReadOnlySpan<byte> nonce
    )
    {
        _lease.Enter(this);
        try
        {
            int size = PlaintextBytes(table);
            if (paddedPlaintext.Length != size || nonce.Length != NonceBytes)
            {
                throw new ArgumentException(
                    "The plaintext is not the size class of its table."
                );
            }
            byte[] sealedValue = new byte[Overhead + size];
            nonce.CopyTo(sealedValue);
            using var aes = new AesGcm(_seal, TagBytes);
            aes.Encrypt(
                nonce,
                paddedPlaintext,
                sealedValue.AsSpan(NonceBytes, size),
                sealedValue.AsSpan(NonceBytes + size),
                Aad(table, id)
            );
            return sealedValue;
        }
        finally
        {
            _lease.Exit();
        }
    }

    private static int PlaintextBytes(string table) =>
        table switch
        {
            DetectionTableNames.Signals => SignalPlaintextBytes,
            DetectionTableNames.Deliveries => DeliveryPlaintextBytes,
            _ => throw new ArgumentException("The table is not sealed."),
        };

    private static ReadOnlySpan<byte> Aad(string table, Guid id)
    {
        var fields = new CryptoFields();
        fields.Add(table).Add(id);
        return fields.Written;
    }
}

// The field encoding of every MAC input and associated data in this
// folder: each field is a 4-byte big-endian length and its bytes. Strings
// are strict UTF-8 (a lone surrogate is refused, never replaced), integers
// big-endian, a Guid its 16 bytes in RFC order, and a null string the
// length 0xFFFFFFFF with no bytes.
internal sealed class CryptoFields
{
    public static readonly UTF8Encoding StrictUtf8 = new(false, true);

    private readonly ArrayBufferWriter<byte> _buffer = new(128);

    public ReadOnlySpan<byte> Written => _buffer.WrittenSpan;

    public CryptoFields Add(ReadOnlySpan<byte> value)
    {
        Span<byte> target = _buffer.GetSpan(4 + value.Length);
        BinaryPrimitives.WriteInt32BigEndian(target, value.Length);
        value.CopyTo(target[4..]);
        _buffer.Advance(4 + value.Length);
        return this;
    }

    public CryptoFields Add(string? value)
    {
        if (value is null)
        {
            BinaryPrimitives.WriteInt32BigEndian(_buffer.GetSpan(4), -1);
            _buffer.Advance(4);
            return this;
        }
        return Add(Utf8(value));
    }

    public CryptoFields Add(int value)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(bytes, value);
        return Add(bytes);
    }

    public CryptoFields Add(long value)
    {
        Span<byte> bytes = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(bytes, value);
        return Add(bytes);
    }

    public CryptoFields Add(Guid value)
    {
        Span<byte> bytes = stackalloc byte[16];
        value.TryWriteBytes(bytes, bigEndian: true, out _);
        return Add(bytes);
    }

    // Strict UTF-8 whose failure names no character.
    public static byte[] Utf8(string value)
    {
        try
        {
            return StrictUtf8.GetBytes(value);
        }
        catch (EncoderFallbackException)
        {
            throw new ArgumentException("A text field is not valid UTF-16.");
        }
    }

    // HKDF-SHA256 with an empty salt (RFC 5869: a zero-filled salt).
    public static byte[] Subkey(ReadOnlySpan<byte> key, string label)
    {
        byte[] subkey = new byte[32];
        HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            key,
            subkey,
            [],
            Encoding.ASCII.GetBytes(label)
        );
        return subkey;
    }
}

// Counts the operations that read a subkey, so Dispose waits for them
// before zeroing it and no operation ever runs on a zeroed key. The sign
// bit marks disposal; Enter then throws ObjectDisposedException. The hot
// path is one compare-exchange and one decrement.
internal sealed class KeyLease
{
    private int _state;

    public void Enter(object owner)
    {
        while (true)
        {
            int state = Volatile.Read(ref _state);
            ObjectDisposedException.ThrowIf(state < 0, owner);
            if (
                Interlocked.CompareExchange(ref _state, state + 1, state)
                == state
            )
            {
                return;
            }
        }
    }

    public void Exit() => Interlocked.Decrement(ref _state);

    // True for the one caller that closes the lease, once every operation
    // in flight has left; false when it was already closed.
    public bool Close()
    {
        while (true)
        {
            int state = Volatile.Read(ref _state);
            if (state < 0)
            {
                return false;
            }
            if (
                Interlocked.CompareExchange(
                    ref _state,
                    state | int.MinValue,
                    state
                ) == state
            )
            {
                break;
            }
        }
        var spin = new SpinWait();
        while (Volatile.Read(ref _state) != int.MinValue)
        {
            spin.SpinOnce();
        }
        return true;
    }
}
