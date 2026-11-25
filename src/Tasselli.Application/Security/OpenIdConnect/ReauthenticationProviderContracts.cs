using System.Collections.Immutable;
using Fabricators.Application.Security.Passwords;
using Fabricators.Application.Security.StrongAuthentication;

namespace Fabricators.Application.Security.OpenIdConnect;

/// <summary>External providers configured for reauthentication; AddFoundationOidc registers the providers with SupportsReauthentication.</summary>
public interface IReauthenticationProviderCatalog
{
    ImmutableArray<string> ProviderIds { get; }
}

/// <summary>Product port: the external providers a subject has linked.</summary>
[Obsolete("Use ILoginProviderLinks; removed in 0.28.")]
public interface IExternalAccountLinks
{
    Task<ImmutableArray<string>> ListLinkedProvidersAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    );
}

/// <summary>
/// Product port: the external login providers a subject has linked. Replaces IExternalAccountLinks; when both are
/// registered Foundation uses this one.
/// </summary>
public interface ILoginProviderLinks
{
    Task<ImmutableArray<string>> ListLinkedProvidersAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Maps a validated external identity to a subject by provider, issuer and subject (never by email). May
    /// provision. Null: not linked. Blocked: AccountResolution with Status Blocked.
    /// </summary>
    Task<AccountResolution?> ResolveAsync(
        OidcExternalIdentity identity,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "The links port must implement ResolveAsync for Foundation OIDC login."
        );

    /// <summary>
    /// Removes the link to providerId. The port refuses atomically, in its own transaction, and returns false when
    /// keepAtLeastOne is set and this is the subject's last link.
    /// True only when a link was removed.
    /// </summary>
    Task<bool> UnlinkAsync(
        AuthenticationSubject subject,
        string providerId,
        bool keepAtLeastOne,
        string actorKey,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "The links port must implement UnlinkAsync for the unlink route."
        );
}
