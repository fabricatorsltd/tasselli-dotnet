using System.Security.Cryptography;
using System.Text;
using Isopoh.Cryptography.Argon2;
using Isopoh.Cryptography.SecureArray;
using Tasselli.Application.Security;

namespace Tasselli.Infrastructure.Security;

/// <summary>
/// Argon2id password hasher, OWASP's first choice, at OWASP's minimum
/// recommended parameters: m=19456 (19 MiB), t=2, p=1, a 16-byte salt drawn per
/// call and a 32-byte digest.
///
/// Stored format is the PHC string the Argon2 reference defines, which the
/// library encodes and decodes for us:
///
///   $argon2id$v=19$m=19456,t=2,p=1$&lt;base64 salt&gt;$&lt;base64 hash&gt;
///
/// The parameters are part of the stored value on purpose. A format such as
/// <c>base64(salt):base64(hash)</c> records nothing about how the digest
/// was produced, and that makes
/// <see cref="PasswordVerification.SuccessRehashNeeded"/> undecidable: a verifier
/// cannot tell a digest made under today's cost from one made under a weaker cost
/// it is supposed to replace, so cost can never be raised on a running system
/// without a reset mail. Recording them turns that into a comparison. The two
/// formats do not interoperate, so a product carrying such stored hashes needs a
/// legacy verification branch before it can adopt this one.
/// </summary>
public sealed class Argon2idPasswordHasher : IPasswordHasher
{
    private const int SaltLength = 16;
    private const int HashLength = 32;
    private const int MemoryCost = 19456;
    private const int TimeCost = 2;
    private const int Parallelism = 1;
    private const int MinimumMemoryCost = 4096;
    private const int MaximumStoredLength = 512;

    public string Hash(string password)
    {
        ArgumentNullException.ThrowIfNull(password);

        byte[] bytes = Encoding.UTF8.GetBytes(password);
        try
        {
            return Argon2.Hash(new Argon2Config
            {
                Type = Argon2Type.HybridAddressing,
                Version = Argon2Version.Nineteen,
                Password = bytes,
                Salt = RandomNumberGenerator.GetBytes(SaltLength),
                MemoryCost = MemoryCost,
                TimeCost = TimeCost,
                Lanes = Parallelism,
                Threads = Parallelism,
                HashLength = HashLength,
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public PasswordVerification Verify(string password, string expectedHash)
    {
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(expectedHash);

        Argon2Config stored = new();
        SecureArray<byte>? decoded = null;
        try
        {
            // Decoded first, and only for its parameters: a stored value this
            // hasher cannot read is a failure and never a silent success.
            if (!stored.DecodeString(expectedHash, out decoded) || decoded is null)
            {
                return PasswordVerification.Failed;
            }

            if (!Argon2.Verify(expectedHash, password))
            {
                return PasswordVerification.Failed;
            }
        }
        catch (Exception exception) when (exception is FormatException
            or ArgumentException
            or IndexOutOfRangeException
            or ArgumentOutOfRangeException)
        {
            // A malformed or truncated stored value. Denying is the fail-closed
            // answer, and the outcome enum has nowhere else to put it. Resource
            // failures out of the memory-hard KDF are deliberately not caught
            // here: those are operational faults, not a wrong password.
            return PasswordVerification.Failed;
        }
        finally
        {
            decoded?.Dispose();
        }

        return NeedsRehash(stored)
            ? PasswordVerification.SuccessRehashNeeded
            : PasswordVerification.Success;
    }

    /// <summary>
    /// Accepts argon2id and argon2i at version 19 within cost ceilings of four
    /// times the current memory, t up to 4 and p up to 4, so an imported value
    /// cannot make one verification arbitrarily expensive. Values weaker than
    /// the current parameters are supported and report a rehash on success.
    /// </summary>
    public bool IsSupportedHash(string storedHash)
    {
        ArgumentNullException.ThrowIfNull(storedHash);
        if (storedHash.Length > MaximumStoredLength)
        {
            return false;
        }

        Argon2Config stored = new();
        SecureArray<byte>? decoded = null;
        try
        {
            return stored.DecodeString(storedHash, out decoded)
                && decoded is not null
                && stored.Type
                    is Argon2Type.HybridAddressing
                        or Argon2Type.DataIndependentAddressing
                && stored.Version == Argon2Version.Nineteen
                && stored.MemoryCost is >= MinimumMemoryCost and <= MemoryCost * 4
                && stored.TimeCost is >= 1 and <= 4
                && stored.Lanes is >= 1 and <= 4
                && stored.HashLength is >= 16 and <= 64
                && stored.Salt is { Length: >= 8 };
        }
        catch (Exception exception) when (exception is FormatException
            or ArgumentException
            or IndexOutOfRangeException
            or ArgumentOutOfRangeException)
        {
            return false;
        }
        finally
        {
            decoded?.Dispose();
        }
    }

    /// <summary>
    /// Rehash when the stored digest is weaker than what this hasher now
    /// produces, never when it is stronger: raising cost must not be undone by
    /// the next successful login on a hash somebody already upgraded. A different
    /// algorithm or Argon2 version is also a rehash, because "weaker" is not
    /// comparable across them. Parallelism is absent on purpose: p=1 is the floor
    /// this hasher uses, so a stored value can only match it or exceed it.
    /// </summary>
    private static bool NeedsRehash(Argon2Config stored) =>
        stored.Type != Argon2Type.HybridAddressing
        || stored.Version != Argon2Version.Nineteen
        || stored.MemoryCost < MemoryCost
        || stored.TimeCost < TimeCost
        || stored.HashLength < HashLength
        || stored.Salt is null
        || stored.Salt.Length < SaltLength;
}
