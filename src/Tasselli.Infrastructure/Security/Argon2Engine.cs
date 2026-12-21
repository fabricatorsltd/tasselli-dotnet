using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Tasselli.Infrastructure.Security;

/// <summary>
/// Argon2 through libsodium. The first use loads the library and checks it. A
/// fault always throws and never reads as a wrong password (RFC 0016).
/// </summary>
internal sealed class Argon2Engine(IArgon2Native native)
{
    // The same values on Linux, macOS and Windows.
    private const int OutOfMemory = 12;
    private const int InvalidArgument = 22;
    private const int TooLarge = 27;

    private const int CheckMemory = 256;
    private const int CheckTime = 2;

    private readonly Lock _loading = new();
    private volatile bool _ready;
    private Failure? _failure;

    /// <summary>One engine per process, so the library is checked once.</summary>
    public static Argon2Engine Shared { get; } = new(new SodiumArgon2());

    /// <summary>Test hook: the password and hash buffers of a call, after they were cleared.</summary>
    internal Action<byte[], byte[]>? Cleared { get; set; }

    /// <summary>A new argon2id string with a salt libsodium draws.</summary>
    public string Hash(string password, int time, int memory)
    {
        EnsureReady();
        byte[] input = Bytes(password);
        byte[] encoded = new byte[SodiumArgon2.EncodedLength];
        try
        {
            return
                native.Encode(encoded, input, time, memory, out int error) == 0
                ? Encoding.ASCII.GetString(
                    encoded.AsSpan(0, encoded.AsSpan().IndexOf((byte)0))
                )
                : throw Fault(error);
        }
        finally
        {
            Clear(input, encoded);
        }
    }

    public bool Verify(string password, Argon2StoredHash stored)
    {
        EnsureReady();
        byte[] input = Bytes(password);
        byte[] computed = stored.IsDirect
            ? GC.AllocateArray<byte>(stored.Hash.Length, pinned: true)
            : [];
        try
        {
            return stored.IsDirect
                ? Direct(
                    computed,
                    input,
                    stored.Salt,
                    stored.IsArgon2id,
                    stored.Time,
                    stored.Memory,
                    stored.Hash
                )
                : Encoded(stored.Encode(), input);
        }
        finally
        {
            Clear(input, computed);
        }
    }

    // Pinned, so the collector leaves no copy behind.
    private static byte[] Bytes(string password)
    {
        byte[] bytes = GC.AllocateArray<byte>(
            Encoding.UTF8.GetByteCount(password),
            pinned: true
        );
        Encoding.UTF8.GetBytes(password, bytes);
        return bytes;
    }

    private void Clear(byte[] password, byte[] hash)
    {
        CryptographicOperations.ZeroMemory(password);
        CryptographicOperations.ZeroMemory(hash);
        Cleared?.Invoke(password, hash);
    }

    private bool Direct(
        Span<byte> computed,
        ReadOnlySpan<byte> password,
        ReadOnlySpan<byte> salt,
        bool argon2id,
        int time,
        int memory,
        ReadOnlySpan<byte> expected
    ) =>
        native.Derive(
            computed,
            password,
            salt,
            argon2id,
            time,
            memory,
            out int error
        ) == 0
            ? CryptographicOperations.FixedTimeEquals(computed, expected)
            : throw Fault(error);

    // Only EINVAL is a wrong password here.
    private bool Encoded(
        ReadOnlySpan<byte> encoded,
        ReadOnlySpan<byte> password
    ) =>
        native.Verify(encoded, password, (ulong)password.Length, out int error)
            == 0
        || (error == InvalidArgument ? false : throw Fault(error));

    private void EnsureReady()
    {
        if (_ready)
        {
            return;
        }
        lock (_loading)
        {
            if (_ready)
            {
                return;
            }
            _failure ??= Check();
            if (_failure is { } failure)
            {
                throw new InvalidOperationException(
                    failure.Message,
                    failure.Cause
                );
            }
            _ready = true;
        }
    }

    // A failure returned here cannot heal in this process and is kept. Anything
    // thrown is not, so the next use checks again: a short memory shortage must
    // not refuse every password until a restart.
    private Failure? Check()
    {
        try
        {
            if (native.Initialize(out int error) < 0)
            {
                throw Fault(error);
            }
            string? version = native.Version();
            return !Version.TryParse(
                    version?.Split('-')[0],
                    out Version? number
                )
                || number < SodiumArgon2.MinimumVersion
                    ? new(
                        $"Argon2idPasswordHasher needs libsodium {SodiumArgon2.MinimumVersion} or later and found {version ?? "no version"} on {RuntimeInformation.RuntimeIdentifier}. Deploy the file of the libsodium package Tasselli references. To run without libsodium, register your own IPasswordHasher instead of Argon2idPasswordHasher.",
                        null
                    )
                : KnownHashes() ? null
                : new(
                    $"libsodium {version} gave a wrong answer to a known Argon2 hash on {RuntimeInformation.RuntimeIdentifier}, so Argon2idPasswordHasher does not use it. Deploy the file of the libsodium package Tasselli references. To run without libsodium, register your own IPasswordHasher instead of Argon2idPasswordHasher.",
                    null
                );
        }
        catch (Exception exception)
            when (exception
                    is DllNotFoundException
                        or EntryPointNotFoundException
                        or BadImageFormatException
            )
        {
            return new(
                $"Argon2idPasswordHasher could not load the native library libsodium on {RuntimeInformation.RuntimeIdentifier}. The libsodium package has no file for this platform, or the file or one of its dependencies is missing from the deployment. On Windows, install the Microsoft Visual C++ Redistributable. To run without libsodium, register your own IPasswordHasher instead of Argon2idPasswordHasher.",
                exception
            );
        }
    }

    // The first is checked with Isopoh, since the reference vectors have 8-byte
    // salts; the other two are vectors of the Argon2 reference code.
    private bool KnownHashes()
    {
        ReadOnlySpan<byte> password = "password"u8;
        ReadOnlySpan<byte> wrong = "passwore"u8;
        ReadOnlySpan<byte> salt = "0123456789abcdef"u8;
        ReadOnlySpan<byte> expected =
        [
            0xaf,
            0x68,
            0x30,
            0x3f,
            0x33,
            0x06,
            0x18,
            0xef,
            0xe3,
            0x8c,
            0x86,
            0x91,
            0xde,
            0x40,
            0x66,
            0xaf,
            0xf5,
            0x9f,
            0x8e,
            0x07,
            0x5c,
            0x48,
            0x60,
            0x9c,
            0x0d,
            0xf5,
            0xf2,
            0x57,
            0x41,
            0x9e,
            0x08,
            0x09,
        ];
        Span<byte> computed = stackalloc byte[32];
        return Direct(
                computed,
                password,
                salt,
                true,
                CheckTime,
                CheckMemory,
                expected
            )
            && !Direct(
                computed,
                wrong,
                salt,
                true,
                CheckTime,
                CheckMemory,
                expected
            )
            && KnownString(
                "$argon2id$v=19$m=256,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4\0"u8,
                password,
                wrong
            )
            && KnownString(
                "$argon2i$v=19$m=256,t=2,p=1$c29tZXNhbHQ$iekCn0Y3spW+sCcFanM2xBT63UP2sghkUoHLIUpWRS8\0"u8,
                password,
                wrong
            );
    }

    // libsodium refuses a length of 2^32 with EFBIG before it reads the
    // password. Together with the EINVAL of the wrong password that proves, on
    // this machine, that a fault does not read as a wrong password.
    private bool KnownString(
        ReadOnlySpan<byte> encoded,
        ReadOnlySpan<byte> password,
        ReadOnlySpan<byte> wrong
    ) =>
        Encoded(encoded, password)
        && !Encoded(encoded, wrong)
        && native.Verify(encoded, password, 1UL << 32, out int error) != 0
        && (error == TooLarge ? true : throw Fault(error));

    // Neither the password nor the hash.
#pragma warning disable CA2201 // Callers already handle OutOfMemoryException from the managed hasher.
    private static Exception Fault(int error) =>
        error == OutOfMemory
            ? new OutOfMemoryException(
                "libsodium could not allocate the work memory of Argon2."
            )
            : new InvalidOperationException(
                $"libsodium could not compute Argon2 (errno {error})."
            );
#pragma warning restore CA2201

    private sealed record Failure(string Message, Exception? Cause);
}
