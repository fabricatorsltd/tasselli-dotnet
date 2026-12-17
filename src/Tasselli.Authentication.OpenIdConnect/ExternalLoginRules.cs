using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

internal static class ExternalLoginRules
{
    internal static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    internal static bool Text(string? value, int maximum) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= maximum
        && !value.Any(char.IsControl);

    internal static bool LocalPath(string? value) =>
        Text(value, 512)
        && value![0] == '/'
        && !value.StartsWith("//", StringComparison.Ordinal)
        && !value.Any(c => c is '\\' or '%' or '?' or '#');

    internal static bool Https(Uri? uri) =>
        uri is { IsAbsoluteUri: true }
        && uri.Scheme == Uri.UriSchemeHttps
        && uri.UserInfo.Length == 0
        && uri.Fragment.Length == 0
        && uri.OriginalString.Length <= 2048;

    internal static bool Allowed(Uri? uri, ImmutableArray<Uri> origins) =>
        Https(uri)
        && origins.Any(origin =>
            origin.GetLeftPart(UriPartial.Authority)
            == uri!.GetLeftPart(UriPartial.Authority)
        );

    internal static bool Endpoint(Uri? uri, ImmutableArray<Uri> endpoints) =>
        Https(uri)
        && endpoints.Any(endpoint => endpoint.AbsoluteUri == uri!.AbsoluteUri);

    internal static string Hash(string value) =>
        Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(value))
        );

    internal static string Secret() =>
        Convert
            .ToBase64String(RandomNumberGenerator.GetBytes(32))
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

    internal static bool IsSecret(string? value) =>
        value is { Length: 43 }
        && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    internal static InvalidOperationException Rejected() =>
        new("Authentication.ExternalRejected");

    internal static ExternalProviderBinding Bind(
        ExternalProviderDefinition value,
        ExternalProviderDriver driver
    ) =>
        new(
            value.Key,
            value.DriverId,
            value.ClientNamespace,
            value.Revision,
            Hash(
                JsonSerializer.Serialize(value)
                    + "\n"
                    + JsonSerializer.Serialize(driver)
            )
        );

    internal static void ValidateKey(ExternalProviderKey key)
    {
        if (
            key is null
            || key.TenantId is null
            || key.TenantId.Length > 128
            || key.TenantId.Any(char.IsControl)
            || !Text(key.ProviderId, 64)
        )
        {
            throw Rejected();
        }
    }

    internal static void Validate(
        ExternalProviderDefinition value,
        ExternalProviderDriver driver
    )
    {
        ValidateKey(value.Key);
        if (
            !value.Enabled
            || !value.UsePkce && !driver.AllowPkceDisabled
            || value.SupportsReauthentication
                && !driver.SupportsReauthentication
            || value.DriverId != driver.Id
            || !Text(value.ClientNamespace, 128)
            || !Text(value.Revision, 128)
            || !Text(value.ClientId, 256)
            || !Https(value.Issuer)
            || value.Issuer.Query.Length != 0
            || value.Scopes.IsDefault
            || value.Scopes.Length > 64
            || value.Scopes.Any(s =>
                string.IsNullOrEmpty(s)
                || s.Length > 256
                || !s.All(c =>
                    c is '!' or >= '#' and <= '[' or >= ']' and <= '~'
                )
            )
            || value.Scopes.Distinct(StringComparer.Ordinal).Count()
                != value.Scopes.Length
            || value.Scopes.Sum(s => s.Length + 1) > 8192
            || value.ValidAlgorithms.IsDefaultOrEmpty
            || value.ValidAlgorithms.Length > 8
            || value.ValidAlgorithms.Any(a =>
                a
                    is not (
                        "RS256"
                        or "RS384"
                        or "RS512"
                        or "ES256"
                        or "ES384"
                        or "ES512"
                        or "PS256"
                        or "PS384"
                        or "PS512"
                    )
            )
        )
        {
            throw Rejected();
        }

        if (driver.Protocol == ExternalLoginProtocol.OpenIdConnect)
        {
            if (
                !Allowed(value.MetadataAddress, driver.MetadataOrigins)
                || !value.Scopes.Contains("openid", StringComparer.Ordinal)
                || value.AuthorizationEndpoint is not null
                || value.TokenEndpoint is not null
                || value.UserInfoEndpoint is not null
                || value.RevocationEndpoint is not null
            )
            {
                throw Rejected();
            }
        }
        else if (
            !Endpoint(
                value.AuthorizationEndpoint,
                driver.AuthorizationEndpoints
            )
            || !Endpoint(value.TokenEndpoint, driver.TokenEndpoints)
            || !Endpoint(value.UserInfoEndpoint, driver.UserInfoEndpoints)
            || value.RevocationEndpoint is not null
                && !Endpoint(
                    value.RevocationEndpoint,
                    driver.RevocationEndpoints
                )
            || value.MetadataAddress is not null
            || value.SupportsReauthentication
            || value.UseFormPost
        )
        {
            throw Rejected();
        }
    }
}
