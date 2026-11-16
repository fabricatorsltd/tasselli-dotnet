using System.Collections.Immutable;

namespace Fabricators.Application.Security.Secrets;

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
