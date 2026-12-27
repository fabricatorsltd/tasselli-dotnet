using System.Collections.Immutable;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

public sealed record OidcProvider(
    string Id,
    OidcProviderProfile Profile,
    string ClientId,
    Uri PublicOrigin,
    string? MicrosoftTenantId = null
)
{
    /// <summary>
    /// Exact authorization scopes; replaces the defaults and must include openid.
    /// Defaults to openid email profile for Google and Microsoft, which send the
    /// name claim (and Google the picture claim) only with profile, and to
    /// openid email for Apple.
    /// The default follows the profile given to the constructor, not one changed
    /// later with a with expression. Configure native SDK consent separately with
    /// the provider-supported scopes.
    /// </summary>
    public ImmutableArray<string> Scopes { get; init; } =
        Profile is OidcProviderProfile.Google or OidcProviderProfile.Microsoft
            ? ["openid", "email", "profile"]
            : ["openid", "email"];

    /// <summary>Opt in only after verifying this provider returns a signed auth_time that passes ReauthenticationFreshness.</summary>
    public bool SupportsReauthentication { get; init; }

    /// <summary>
    /// FreshLogin (default) requires a provider authentication
    /// after the reauthentication began and asks for prompt=login and
    /// max_age=0. RecentSession accepts a provider session that authenticated
    /// within ReauthenticationMaximumSessionAge, for providers that cannot
    /// force a fresh login: a weaker guarantee. Requires SupportsReauthentication.
    /// </summary>
    public OidcReauthenticationFreshness ReauthenticationFreshness { get; init; }

    /// <summary>Required with RecentSession and only then, 1 minute to 1 day. AddTasselliIdentityOidcReauthentication with the default catalog also fails start above StepUpMaximumAge; the callback always applies the lower of the two.</summary>
    public TimeSpan? ReauthenticationMaximumSessionAge { get; init; }

    /// <summary>Explicit native client/audience/nonce profiles; disabled by default.</summary>
    public ImmutableArray<OidcNativeClient> NativeClients { get; init; } = [];

    /// <summary>
    /// Which provider tokens the registered IProviderTokenSinks
    /// receive after a completed login or link. None (default) discards them.
    /// Any other value needs at least one IProviderTokenSink. A Google
    /// provider with retention asks for offline access.
    /// </summary>
    public ProviderTokenRetention TokenRetention { get; init; }

    /// <summary>Microsoft has no per-grant revocation, so Revocation retention on a Microsoft provider is refused at start unless this is set.</summary>
    public bool AllowUnrevocableRetention { get; init; }

    /// <summary>Google only, and only with retention. Adds prompt=consent to the sign-in request, which shows Google's consent screen at every login so that Google issues a refresh token again.</summary>
    public bool ForceRefreshToken { get; init; }

    /// <summary>Public BFF prefix, already removed from Request.Path by the proxy.</summary>
    public string PublicPathBase { get; init; } = "";

    /// <summary>Additional explicitly admitted browser/BFF origins using the same callback prefix.</summary>
    public ImmutableArray<Uri> AdditionalPublicOrigins { get; init; } = [];

    public const string MicrosoftConsumerTenant =
        "9188040d-6c67-4c5b-b112-36a304b66dad";

    /// <summary>Whether the provider can be asked to show the account chooser: Google and Microsoft document it, Apple does not.</summary>
    public bool SupportsAccountChoice =>
        Profile is OidcProviderProfile.Google or OidcProviderProfile.Microsoft;

    public string Scheme => "tasselli.oidc." + Id;
    public string CallbackPath => "/auth/oidc/callback/" + Id;
    public Uri PublicCallbackUri =>
        new(PublicOrigin, PublicPathBase + CallbackPath);

    public string Authority =>
        Profile switch
        {
            OidcProviderProfile.Google => "https://accounts.google.com",
            OidcProviderProfile.Apple => "https://appleid.apple.com",
            OidcProviderProfile.Microsoft =>
                $"https://login.microsoftonline.com/{MicrosoftTenantId}/v2.0",
            _ => throw new InvalidOperationException("Invalid OIDC profile."),
        };

    public override string ToString() => "[OIDC provider]";

    internal void Validate()
    {
        if (
            string.IsNullOrEmpty(Id)
            || Id.Length > 64
            || Id.Any(character =>
                character
                    is not (>= 'a' and <= 'z')
                        and not (>= '0' and <= '9')
                        and not '-'
            )
            || string.IsNullOrWhiteSpace(ClientId)
            || ClientId.Length > 256
            || ClientId.Any(char.IsControl)
            || PublicOrigin is null
            || !PublicOrigin.IsAbsoluteUri
            || PublicOrigin.Scheme != Uri.UriSchemeHttps
            || PublicOrigin.AbsolutePath != "/"
            || PublicOrigin.UserInfo.Length != 0
            || PublicOrigin.Query.Length != 0
            || PublicOrigin.Fragment.Length != 0
            || !Enum.IsDefined(Profile)
            || !OidcBffOptions.ValidPathBase(PublicPathBase)
            || !OidcBffOptions.ValidOrigins(
                PublicOrigin,
                AdditionalPublicOrigins
            )
            || Scopes.IsDefaultOrEmpty
            || Scopes.Length > 64
            || !Scopes.Contains("openid", StringComparer.Ordinal)
            || Scopes.Any(scope => !ValidScope(scope))
            || Scopes.Distinct(StringComparer.Ordinal).Count() != Scopes.Length
            || Scopes.Sum(scope => scope.Length) + Scopes.Length - 1 > 8192
            || NativeClients.IsDefault
            || NativeClients.Length > 32
            || NativeClients.Any(client => client is null)
            || NativeClients.Select(client => client.Id).Distinct().Count()
                != NativeClients.Length
            || Profile == OidcProviderProfile.Microsoft
                && !IsTenantId(MicrosoftTenantId)
            || Profile != OidcProviderProfile.Microsoft
                && MicrosoftTenantId is not null
            || !Enum.IsDefined(TokenRetention)
            || ForceRefreshToken
                && (
                    Profile != OidcProviderProfile.Google
                    || TokenRetention == ProviderTokenRetention.None
                )
            || Profile == OidcProviderProfile.Microsoft
                && TokenRetention == ProviderTokenRetention.Revocation
                && !AllowUnrevocableRetention
            || !Enum.IsDefined(ReauthenticationFreshness)
            || (
                ReauthenticationFreshness
                == OidcReauthenticationFreshness.RecentSession
                    ? !SupportsReauthentication
                        || ReauthenticationMaximumSessionAge is not { } age
                        || age < TimeSpan.FromMinutes(1)
                        || age > TimeSpan.FromDays(1)
                    : ReauthenticationMaximumSessionAge is not null
            )
        )
        {
            throw new ArgumentException("Invalid OIDC provider configuration.");
        }
        foreach (OidcNativeClient client in NativeClients)
        {
            client.Validate();
            if (client.CodeRedemptionClientId is { } clientId)
            {
                RequireRedemption(clientId);
            }
        }
    }

    internal static bool ValidScope(string? value) =>
        !string.IsNullOrEmpty(value)
        && value.Length <= 256
        && value.All(character =>
            character is '!' or >= '#' and <= '[' or >= ']' and <= '~'
        );

    // A code is redeemed only where it can be: not without retention, not for
    // Microsoft (a public client's code is bound to the app's PKCE verifier),
    // and for Google only with the web client id, which Google's native SDKs
    // name as the server client id of the code.
    private void RequireRedemption(string clientId)
    {
        if (TokenRetention == ProviderTokenRetention.None)
        {
            throw new ArgumentException(
                "CodeRedemptionClientId needs a provider with TokenRetention."
            );
        }
        if (Profile == OidcProviderProfile.Microsoft)
        {
            throw new ArgumentException(
                "CodeRedemptionClientId is not supported for Microsoft providers."
            );
        }
        if (
            Profile == OidcProviderProfile.Google
            && !string.Equals(clientId, ClientId, StringComparison.Ordinal)
        )
        {
            throw new ArgumentException(
                "CodeRedemptionClientId of a Google provider must equal its ClientId, the web client id."
            );
        }
    }

    private static bool IsTenantId(string? value) =>
        value is "common" or "organizations" or "consumers"
        || Guid.TryParseExact(value, "D", out Guid tenant)
            && tenant != Guid.Empty
            && tenant.ToString("D") == value;
}
