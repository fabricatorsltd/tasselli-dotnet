namespace Fabricators.Kernel.Security;

/// <summary>
/// Resolves a presented API key from an in-memory snapshot. Resolution is
/// synchronous by contract: implementations must never perform network or
/// database I/O on the request path.
/// </summary>
public interface IApiKeyResolver
{
    ApiKeyIdentity? Resolve(string presentedKey);
}
