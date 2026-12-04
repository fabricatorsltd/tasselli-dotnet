using System.Collections.Immutable;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Security.OpenIdConnect;

/// <summary>External providers configured for reauthentication; AddTasselliOidc registers the providers with SupportsReauthentication.</summary>
public interface IReauthenticationProviderCatalog
{
    ImmutableArray<string> ProviderIds { get; }

    /// <summary>Since 0.33.2: the ReauthenticationMaximumSessionAge of each provider with the RecentSession freshness, checked at start against StepUpMaximumAge.</summary>
    ImmutableDictionary<string, TimeSpan> RecentSessionMaximumAges => [];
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
/// registered Tasselli uses this one.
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
            "The links port must implement ResolveAsync for Tasselli OIDC login."
        );

    /// <summary>
    /// The link of subject to providerId as stored: the issuer and the provider's stable subject, never looked up by
    /// email. Null when the subject has no link to providerId, or more than one. The built-in provider
    /// reauthentication binds the provider's answer to this link.
    /// </summary>
    Task<LoginProviderLink?> FindLinkAsync(
        AuthenticationSubject subject,
        string providerId,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "The links port must implement FindLinkAsync for provider reauthentication."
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

/// <summary>A stored login provider link: the exact issuer and the provider's stable subject (sub).</summary>
public sealed record LoginProviderLink(string Issuer, string ExternalSubject)
{
    public override string ToString() => "[login provider link]";
}
