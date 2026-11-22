using System.Collections.Immutable;
using Fabricators.Application.Security.StrongAuthentication;

namespace Fabricators.Application.Security.OpenIdConnect;

/// <summary>External providers configured for reauthentication; AddFoundationOidc registers the providers with SupportsReauthentication.</summary>
public interface IReauthenticationProviderCatalog
{
    ImmutableArray<string> ProviderIds { get; }
}

/// <summary>Product port: the external providers a subject has linked.</summary>
public interface IExternalAccountLinks
{
    Task<ImmutableArray<string>> ListLinkedProvidersAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    );
}
