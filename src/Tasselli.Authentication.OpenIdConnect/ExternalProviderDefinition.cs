using System.Collections.Immutable;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

/// <summary>Versioned runtime data from an authorized product configuration source; contains no secret.</summary>
public sealed record ExternalProviderDefinition(
    ExternalProviderKey Key,
    string DriverId,
    string ClientNamespace,
    string Revision,
    string ClientId,
    Uri Issuer
)
{
    public bool Enabled { get; init; } = true;
    public ImmutableArray<string> Scopes { get; init; }
    public Uri? MetadataAddress { get; init; }
    public Uri? AuthorizationEndpoint { get; init; }
    public Uri? TokenEndpoint { get; init; }
    public Uri? UserInfoEndpoint { get; init; }

    /// <summary>OAuth 2 definitions only; must equal an entry of the driver's RevocationEndpoints.</summary>
    public Uri? RevocationEndpoint { get; init; }
    public bool UsePkce { get; init; } = true;
    public bool UseFormPost { get; init; }

    /// <summary>
    /// The provider answers on its own address, ExternalLoginBridge.CallbackPathFor(Key).
    /// Register that one with the provider and remove the shared one.
    /// </summary>
    public bool UseOwnCallback { get; init; }

    public bool SupportsReauthentication { get; init; }

    /// <summary>
    /// The provider documents prompt=select_account, which shows the account chooser. A
    /// link then asks for it. A provider that does not know the value may answer with an
    /// error.
    /// </summary>
    public bool SupportsAccountChoice { get; init; }

    public ImmutableArray<string> ValidAlgorithms { get; init; } = ["RS256"];

    public override string ToString() => "[external provider definition]";
}

public interface IExternalProviderSource
{
    /// <summary>
    /// Resolve the current configuration for an already admitted server-owned scope. It may be
    /// a disabled definition: sign-in refuses it, a connection test and a token revocation
    /// accept it.
    /// </summary>
    Task<ExternalProviderDefinition?> GetAsync(
        ExternalProviderKey key,
        CancellationToken cancellationToken
    );
}

public interface IExternalProviderSecretSource
{
    /// <summary>Resolve a credential for this exact tenant/client/revision; never use cross-revision fallback.</summary>
    Task<string> GetAsync(
        ExternalProviderBinding provider,
        CancellationToken cancellationToken
    );
}

/// <summary>Optional startup source. Runtime products implement IExternalProviderSource instead.</summary>
public sealed class StaticExternalProviderSource : IExternalProviderSource
{
    private readonly Dictionary<
        ExternalProviderKey,
        ExternalProviderDefinition
    > _providers;

    public StaticExternalProviderSource(
        params ExternalProviderDefinition[] providers
    )
    {
        ArgumentNullException.ThrowIfNull(providers);
        _providers = providers.ToDictionary(value => value.Key);
    }

    public Task<ExternalProviderDefinition?> GetAsync(
        ExternalProviderKey key,
        CancellationToken cancellationToken
    ) => Task.FromResult(_providers.GetValueOrDefault(key));
}
