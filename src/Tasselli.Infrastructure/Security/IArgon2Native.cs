namespace Tasselli.Infrastructure.Security;

/// <summary>
/// The libsodium calls Argon2Engine makes, so tests can script their faults.
/// Every method returns what libsodium returns, and <c>error</c> is the C errno
/// read right after the call.
/// </summary>
internal interface IArgon2Native
{
    /// <summary>sodium_init; negative on a fault.</summary>
    int Initialize(out int error);

    string? Version();

    /// <summary>crypto_pwhash_str_alg with argon2id: a NUL-terminated string in <paramref name="encoded"/>.</summary>
    int Encode(
        Span<byte> encoded,
        ReadOnlySpan<byte> password,
        int time,
        int memory,
        out int error
    );

    /// <summary>crypto_pwhash: p=1 and a 16-byte salt.</summary>
    int Derive(
        Span<byte> hash,
        ReadOnlySpan<byte> password,
        ReadOnlySpan<byte> salt,
        bool argon2id,
        int time,
        int memory,
        out int error
    );

    /// <summary>
    /// crypto_pwhash_str_verify. <paramref name="encoded"/> ends with a NUL, and
    /// <paramref name="passwordLength"/> is passed as it is.
    /// </summary>
    int Verify(
        ReadOnlySpan<byte> encoded,
        ReadOnlySpan<byte> password,
        ulong passwordLength,
        out int error
    );
}
