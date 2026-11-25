using System.IdentityModel.Tokens.Jwt;
using Fabricators.Application.Security.OpenIdConnect;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.Validators;

namespace Fabricators.Authentication.OpenIdConnect;

internal static class MicrosoftOidcValidation
{
    private const string MicrosoftIssuerHost =
        "https://login.microsoftonline.com/";

    internal static void Configure(
        TokenValidationParameters parameters,
        OidcProvider provider
    )
    {
        ArgumentNullException.ThrowIfNull(parameters);
        ArgumentNullException.ThrowIfNull(provider);
        if (
            provider.Profile != OidcProviderProfile.Microsoft
            || !IsMultiTenant(provider.MicrosoftTenantId)
        )
        {
            return;
        }

        var validator = AadIssuerValidator.GetAadIssuerValidator(
            provider.Authority
        );
        parameters.ValidIssuer = MicrosoftIssuerHost + "{tenantid}/v2.0";
        parameters.ValidIssuers = null;
        parameters.IssuerValidator = (issuer, token, validation) =>
            Validate(provider, validator, issuer, token, validation);
        parameters.EnableAadSigningKeyIssuerValidation();
        IssuerSigningKeyValidatorUsingConfiguration officialKeyValidator =
            parameters.IssuerSigningKeyValidatorUsingConfiguration
            ?? throw new InvalidOperationException(
                "Microsoft key issuer validation is unavailable."
            );
        parameters.IssuerSigningKeyValidatorUsingConfiguration = (
            key,
            token,
            validation,
            configuration
        ) =>
            key is not null
            && officialKeyValidator(key, token, validation, configuration)
            && MatchesKeyIssuer(key, token, configuration);
    }

    internal static void ValidateTenantIssuer(
        OidcProvider provider,
        string issuer,
        string tenantId
    )
    {
        if (
            !CanonicalTenantId(tenantId)
            || !string.Equals(
                issuer,
                MicrosoftIssuerHost + tenantId + "/v2.0",
                StringComparison.Ordinal
            )
            || provider.MicrosoftTenantId == "organizations"
                && tenantId == OidcProvider.MicrosoftConsumerTenant
            || provider.MicrosoftTenantId == "consumers"
                && tenantId != OidcProvider.MicrosoftConsumerTenant
        )
        {
            throw new SecurityTokenInvalidIssuerException(
                "Authentication.ExternalRejected"
            );
        }
    }

    internal static string TenantId(SecurityToken token)
    {
        IEnumerable<System.Security.Claims.Claim> claims = token switch
        {
            JsonWebToken json => json.Claims,
            JwtSecurityToken jwt => jwt.Claims,
            _ => [],
        };
        string[] tenants =
        [
            .. claims
                .Where(claim => claim.Type == "tid")
                .Select(claim => claim.Value),
        ];
        if (tenants.Length != 1)
        {
            throw new SecurityTokenInvalidIssuerException(
                "Authentication.ExternalRejected"
            );
        }

        return tenants[0];
    }

    private static string Validate(
        OidcProvider provider,
        AadIssuerValidator validator,
        string issuer,
        SecurityToken token,
        TokenValidationParameters parameters
    )
    {
        string validated = validator.Validate(issuer, token, parameters);
        string tenantId = TenantId(token);
        ValidateTenantIssuer(provider, validated, tenantId);

        return validated;
    }

    private static bool MatchesKeyIssuer(
        SecurityKey signingKey,
        SecurityToken token,
        BaseConfiguration configuration
    )
    {
        IEnumerable<JsonWebKey> keys = configuration
            is OpenIdConnectConfiguration { JsonWebKeySet: { } keySet }
            ? keySet.Keys
            : configuration.SigningKeys.OfType<JsonWebKey>();
        JsonWebKey[] matches =
        [
            .. keys.Where(key =>
                string.Equals(
                    key.KeyId,
                    signingKey.KeyId,
                    StringComparison.Ordinal
                )
            ),
        ];
        if (
            matches.Length != 1
            || !matches[0]
                .AdditionalData.TryGetValue("issuer", out object? rawIssuer)
            || rawIssuer is not string keyIssuer
        )
        {
            return false;
        }

        string tenantId = TenantId(token);
        string expected = MicrosoftIssuerHost + tenantId + "/v2.0";
        return string.Equals(
            keyIssuer.Replace("{tenantid}", tenantId, StringComparison.Ordinal),
            expected,
            StringComparison.Ordinal
        );
    }

    private static bool IsMultiTenant(string? tenant) =>
        tenant is "common" or "organizations" or "consumers";

    private static bool CanonicalTenantId(string value) =>
        Guid.TryParseExact(value, "D", out Guid tenant)
        && tenant != Guid.Empty
        && tenant.ToString("D") == value;
}
