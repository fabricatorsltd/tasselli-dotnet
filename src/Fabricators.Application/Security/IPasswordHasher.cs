namespace Fabricators.Application.Security;

/// <summary>
/// Hashes and verifies human passwords. Deliberately not shaped like
/// <see cref="IApiKeyHasher"/>: an API key is fixed-entropy CSPRNG output behind
/// a fast digest that never needs re-hashing, while a password is a low-entropy
/// secret behind a tunable KDF whose cost is raised over the life of the system.
/// That is why <see cref="Verify"/> reports
/// <see cref="PasswordVerification.SuccessRehashNeeded"/> where the API-key
/// hasher returns a bool, and why the two must never be substituted.
/// </summary>
public interface IPasswordHasher
{
    /// <summary>Hashes with the implementation's current parameters, salted per call.</summary>
    string Hash(string password);

    PasswordVerification Verify(string password, string expectedHash);

    /// <summary>
    /// True when <see cref="Verify"/> can check this stored value within the
    /// hasher's cost ceilings. Weaker supported values verify and report a
    /// rehash. Password services require an implementation and probe it at start.
    /// </summary>
    bool IsSupportedHash(string storedHash) =>
        throw new NotSupportedException(
            "The hasher must implement stored-hash validation."
        );
}
