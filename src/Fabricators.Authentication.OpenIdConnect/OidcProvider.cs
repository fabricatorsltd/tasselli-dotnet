using Fabricators.Application.Security.OpenIdConnect;

namespace Fabricators.Authentication.OpenIdConnect;

public sealed record OidcProvider(
    string Id,
    OidcProviderProfile Profile,
    string ClientId,
    Uri PublicOrigin,
    string? MicrosoftTenantId = null
)
{
    /// <summary>Opt in only after verifying this provider returns fresh signed auth_time.</summary>
    public bool SupportsReauthentication { get; init; }

    public const string MicrosoftConsumerTenant =
        "9188040d-6c67-4c5b-b112-36a304b66dad";

    public string Scheme => "foundation.oidc." + Id;
    public string CallbackPath => "/auth/oidc/callback/" + Id;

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
            || Profile == OidcProviderProfile.Microsoft
                && !IsTenantId(MicrosoftTenantId)
            || Profile != OidcProviderProfile.Microsoft
                && MicrosoftTenantId is not null
        )
        {
            throw new ArgumentException("Invalid OIDC provider configuration.");
        }
    }

    private static bool IsTenantId(string? value) =>
        Guid.TryParseExact(value, "D", out Guid tenant)
        && tenant != Guid.Empty
        && tenant.ToString("D") == value;
}
