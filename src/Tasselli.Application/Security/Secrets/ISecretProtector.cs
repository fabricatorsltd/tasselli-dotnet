using System.Collections.Immutable;

namespace Tasselli.Application.Security.Secrets;

/// <summary>Trusted, stable, case-sensitive purpose segments; not an authorization grant.</summary>
public sealed record SecretProtectionScope(
    string Authority,
    ImmutableArray<string> Purposes
)
{
    public override string ToString() => "[secret protection scope]";
}

/// <summary>Protects persisted secrets without owning their records or access policy.</summary>
public interface ISecretProtector
{
    string Protect(SecretProtectionScope scope, string plaintext);

    /// <summary>Rejects tampered, wrong-scope or unknown-key data; never returns plaintext fallback.</summary>
    string Unprotect(SecretProtectionScope scope, string ciphertext);
}

/// <summary>
/// Protects bounded binary payloads under the same purpose chain as
/// ISecretProtector. The caller supplies the plaintext bound, which can never
/// exceed MaximumPlaintextBytes.
/// </summary>
public interface IBinarySecretProtector
{
    const int MaximumPlaintextBytes = 16 * 1024 * 1024;

    byte[] Protect(
        SecretProtectionScope scope,
        ReadOnlySpan<byte> plaintext,
        int maximumPlaintextBytes
    );

    /// <summary>Rejects tampered, wrong-scope, unknown-key or oversized data.</summary>
    byte[] Unprotect(
        SecretProtectionScope scope,
        byte[] ciphertext,
        int maximumPlaintextBytes
    );
}

/// <summary>
/// Reads text protected by a host before it used Tasselli, under a raw purpose
/// on the host's allowlist. It never protects and refuses purposes that start
/// with "foundation." or "tasselli.".
/// </summary>
public interface ILegacySecretReader
{
    string Unprotect(
        string rawPurpose,
        string ciphertext,
        int maximumPlaintextCharacters
    );
}
