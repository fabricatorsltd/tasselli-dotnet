using System.Collections.Immutable;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Security.OpenIdConnect;

/// <summary>
/// Since 0.36.0: which provider tokens a provider hands to the host's
/// IProviderTokenSink after a completed login or link.
/// </summary>
public enum ProviderTokenRetention
{
    /// <summary>The default: tokens are discarded.</summary>
    None = 0,

    /// <summary>Only what revocation needs: the refresh token, or the access token when there is none and it does not expire.</summary>
    Revocation = 1,

    /// <summary>Both tokens, the access token's expiry and the granted scopes.</summary>
    ApiAccess = 2,
}

/// <summary>The external account provider tokens belong to; the key of ILoginProviderLinks.</summary>
public sealed record ProviderAccountKey(
    string ProviderId,
    string Issuer,
    string Subject
)
{
    /// <summary>Runtime providers only: the account namespace whose LinkProviderId is ProviderId.</summary>
    public ExternalAccountNamespace? ExternalAccount { get; init; }

    public static ProviderAccountKey Of(OidcExternalIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        return new(identity.ProviderId, identity.Issuer, identity.Subject)
        {
            ExternalAccount = identity.ExternalAccount,
        };
    }

    public static ProviderAccountKey Of(
        ExternalLoginIdentity identity,
        ExternalLoginProtocol protocol,
        ExternalProviderBinding provider
    )
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(provider);
        var account = ExternalAccountNamespace.Of(protocol, provider);
        return new(account.LinkProviderId, identity.Issuer, identity.Subject)
        {
            ExternalAccount = account,
        };
    }

    public override string ToString() => "[provider account key]";
}

public enum ProviderTokenType
{
    RefreshToken = 1,
    AccessToken = 2,
}

public enum ProviderTokenOrigin
{
    Redirect = 1,
    NativeCode = 2,
}

/// <summary>Provider tokens of one completed login or link. ToString is redacted, and the tokens are methods, not properties, so no serializer or log destructuring reads them.</summary>
public sealed class ProviderTokens
{
    private readonly string? _refreshToken;
    private readonly string? _accessToken;

    public ProviderAccountKey Account { get; }

    /// <summary>The client id the tokens were issued to.</summary>
    public string OAuthClientId { get; }

    /// <summary>Login or Link; the sinks never run for a reauthentication.</summary>
    public OidcLoginPurpose Purpose { get; }

    /// <summary>OidcLoginContext.ContextId of the completed login.</summary>
    public string ContextId { get; }

    public ProviderTokenOrigin Origin { get; }
    public DateTimeOffset ReceivedAt { get; }

    /// <summary>The local subject, when the completion named it through ProviderTokenSubject in this request.</summary>
    public AuthenticationSubject? Subject { get; }

    /// <summary>ApiAccess only.</summary>
    public DateTimeOffset? AccessTokenExpiresAt { get; }

    /// <summary>ApiAccess only: the granted scopes, else the requested ones.</summary>
    public ImmutableArray<string> Scopes { get; }

    internal ProviderTokens(
        ProviderAccountKey account,
        string oauthClientId,
        OidcLoginPurpose purpose,
        string contextId,
        ProviderTokenOrigin origin,
        DateTimeOffset receivedAt,
        AuthenticationSubject? subject,
        string? refreshToken,
        string? accessToken,
        DateTimeOffset? accessTokenExpiresAt,
        ImmutableArray<string> scopes
    )
    {
        Account = account;
        OAuthClientId = oauthClientId;
        Purpose = purpose;
        ContextId = contextId;
        Origin = origin;
        ReceivedAt = receivedAt;
        Subject = subject;
        _refreshToken = refreshToken;
        _accessToken = accessToken;
        AccessTokenExpiresAt = accessTokenExpiresAt;
        Scopes = scopes.IsDefault ? [] : scopes;
    }

    /// <summary>The refresh token, when the provider issued one.</summary>
    public string? RevealRefreshToken() => _refreshToken;

    /// <summary>With ApiAccess, or with Revocation when the provider issued no refresh token and the access token does not expire.</summary>
    public string? RevealAccessToken() => _accessToken;

    public override string ToString() => "[provider tokens]";
}

/// <summary>
/// Scoped, one per request. A completion names the local subject its login or
/// link resolved to; the bridge reads it when it builds ProviderTokens.
/// Tasselli identity sets it on its linked path; a product completion that
/// links an account sets it itself.
/// </summary>
public sealed class ProviderTokenSubject
{
    private readonly Lock _gate = new();
    private AuthenticationSubject? _subject;
    private bool _conflict;

    // Null once two different subjects were named: the tokens of this
    // request then belong to neither.
    internal AuthenticationSubject? Subject
    {
        get
        {
            lock (_gate)
            {
                return _conflict ? null : _subject;
            }
        }
    }

    /// <summary>Once per request: the same value again is accepted; a different one throws, and the tokens of the request then name no subject.</summary>
    public void Set(AuthenticationSubject subject)
    {
        if (!TrySet(subject))
        {
            throw new InvalidOperationException(
                "The provider token subject is already set to another subject."
            );
        }
    }

    // False when another subject was named in this request; from then on
    // the request names none.
    internal bool TrySet(AuthenticationSubject subject)
    {
        ArgumentNullException.ThrowIfNull(subject);
        lock (_gate)
        {
            if (_conflict || _subject is not null && _subject != subject)
            {
                _conflict = true;
                return false;
            }
            _subject = subject;
            return true;
        }
    }

    public override string ToString() => "[provider token subject]";
}

/// <summary>
/// Called once per completed login or link of a provider with retention. Runs
/// in the request, after the completion returned; an exception is counted and
/// never fails the login. Store tokens encrypted; never log them or return
/// them to a client.
/// </summary>
public interface IProviderTokenSink
{
    Task AcceptAsync(
        ProviderTokens tokens,
        CancellationToken cancellationToken
    );
}
