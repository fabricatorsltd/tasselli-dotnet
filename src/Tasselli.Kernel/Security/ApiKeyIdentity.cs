namespace Fabricators.Kernel.Security;

/// <summary>The authenticated machine consumer represented by an API key.</summary>
public sealed record ApiKeyIdentity(
    string ConsumerId,
    string ConsumerName,
    string KeyId,
    IReadOnlyList<string> Scopes);
