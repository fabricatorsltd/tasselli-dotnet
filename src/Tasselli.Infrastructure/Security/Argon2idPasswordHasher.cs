using Tasselli.Application.Security;

namespace Tasselli.Infrastructure.Security;

/// <summary>
/// Argon2id password hasher, OWASP's first choice, at OWASP's minimum
/// recommended parameters: m=19456 (19 MiB), t=2, p=1, a 16-byte salt drawn per
/// call and a 32-byte digest. The native library libsodium computes it. The
/// first call loads the library and checks it.
///
/// Stored format is the PHC string the Argon2 reference defines:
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

    private readonly Argon2Engine _engine;

    public Argon2idPasswordHasher()
        : this(Argon2Engine.Shared) { }

    internal Argon2idPasswordHasher(Argon2Engine engine) => _engine = engine;

    /// <exception cref="InvalidOperationException">libsodium cannot be used.</exception>
    /// <exception cref="OutOfMemoryException">libsodium cannot get its work memory.</exception>
    public string Hash(string password)
    {
        ArgumentNullException.ThrowIfNull(password);

        return _engine.Hash(password, TimeCost, MemoryCost);
    }

    /// <summary>
    /// Failed for a wrong password and for every value IsSupportedHash refuses.
    /// A fault of the library throws and is never reported as a wrong password.
    /// </summary>
    /// <exception cref="InvalidOperationException">libsodium cannot be used.</exception>
    /// <exception cref="OutOfMemoryException">libsodium cannot get its work memory.</exception>
    public PasswordVerification Verify(string password, string expectedHash)
    {
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(expectedHash);

        // A stored value this hasher cannot read is a failure and never a
        // silent success, and it does not reach native code.
        return Argon2StoredHash.Parse(expectedHash) is not { } stored
            || !_engine.Verify(password, stored)
                ? PasswordVerification.Failed
            : NeedsRehash(stored) ? PasswordVerification.SuccessRehashNeeded
            : PasswordVerification.Success;
    }

    /// <summary>
    /// Accepts argon2id and argon2i at version 19 within cost ceilings of four
    /// times the current memory, t up to 4 and p up to 4, so an imported value
    /// cannot make one verification arbitrarily expensive. Values weaker than
    /// the current parameters are supported and report a rehash on success. A
    /// string with a <c>data=</c> parameter is not supported.
    /// </summary>
    public bool IsSupportedHash(string storedHash)
    {
        ArgumentNullException.ThrowIfNull(storedHash);

        return Argon2StoredHash.Parse(storedHash) is not null;
    }

    /// <summary>
    /// Rehash when the stored digest is weaker than what this hasher now
    /// produces, never when it is stronger: raising cost must not be undone by
    /// the next successful login on a hash somebody already upgraded. A different
    /// algorithm is also a rehash, because "weaker" is not comparable across
    /// them. Parallelism is absent on purpose: p=1 is the floor this hasher uses,
    /// so a stored value can only match it or exceed it.
    /// </summary>
    private static bool NeedsRehash(Argon2StoredHash stored) =>
        !stored.IsArgon2id
        || stored.Memory < MemoryCost
        || stored.Time < TimeCost
        || stored.Hash.Length < HashLength
        || stored.Salt.Length < SaltLength;
}
