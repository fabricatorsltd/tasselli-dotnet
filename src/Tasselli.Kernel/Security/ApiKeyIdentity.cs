namespace Tasselli.Kernel.Security;

/// <summary>The authenticated machine consumer represented by an API key.</summary>
public sealed record ApiKeyIdentity(
    string ConsumerId,
    string ConsumerName,
    string KeyId,
    IReadOnlyList<string> Scopes
)
{
    /// <summary>When the key ends; null when it does not, or when the resolver does not say.</summary>
    public DateTimeOffset? ExpiresAt { get; init; }
}
