using System.Text.Json.Serialization;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

/// <summary>
/// Since 0.36.0: revokes the tokens of a provider that has no RFC 7009
/// endpoint, such as a GitHub driver. Register it as a keyed service, keyed by
/// the fixed provider id or the runtime driver id. Trusted startup code; an
/// exception is an Unavailable outcome.
/// </summary>
public interface IProviderTokenRevocationAdapter
{
    Task<ProviderTokenRevocationResult> RevokeAsync(
        ProviderTokenRevocationContext context,
        CancellationToken cancellationToken
    );
}

/// <summary>Server-only; never expose it to client JSON or logs.</summary>
public sealed class ProviderTokenRevocationContext
{
    private readonly Func<CancellationToken, Task<string>> _secret;

    public ProviderTokenRevocationRequest Request { get; }

    /// <summary>The current definition of a runtime provider; null for a fixed provider.</summary>
    [JsonIgnore]
    public ExternalProviderDefinition? Definition { get; }

    /// <summary>
    /// Pinned to the driver's RevocationOrigins, and to its RevocationEndpoints
    /// when it lists any. Throws InvalidOperationException for a fixed provider
    /// and for a driver with no revocation origin: the adapter owns its
    /// destination then.
    /// </summary>
    [JsonIgnore]
    public HttpClient Client =>
        Pinned
        ?? throw new InvalidOperationException(
            "This provider has no pinned revocation client."
        );

    private HttpClient? Pinned { get; }

    internal ProviderTokenRevocationContext(
        ProviderTokenRevocationRequest request,
        ExternalProviderDefinition? definition,
        HttpClient? client,
        Func<CancellationToken, Task<string>> secret
    )
    {
        Request = request;
        Definition = definition;
        Pinned = client;
        _secret = secret;
    }

    /// <summary>The secret of the request's OAuth client, from the secret source of the provider; throws when none is available.</summary>
    public Task<string> ClientSecretAsync(
        CancellationToken cancellationToken
    ) => _secret(cancellationToken);

    public override string ToString() => "[provider token revocation context]";
}
