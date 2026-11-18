using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using Fabricators.Application.Security.OpenIdConnect;
using Fabricators.Authentication.OpenIdConnect;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace Fabricators.Integrations.Tests;

public sealed class MicrosoftOidcValidationTests
{
    [Theory]
    [InlineData("common", "2f453bd6-e97e-4835-9b56-65e1bdd059d0")]
    [InlineData("organizations", "2f453bd6-e97e-4835-9b56-65e1bdd059d0")]
    [InlineData("consumers", OidcProvider.MicrosoftConsumerTenant)]
    public void MultiTenantProfilesRequireTheCanonicalTenantIssuer(
        string tenantMode,
        string tenantId
    )
    {
        OidcProvider provider = Microsoft(tenantMode);
        MicrosoftOidcValidation.ValidateTenantIssuer(
            provider,
            "https://login.microsoftonline.com/" + tenantId + "/v2.0",
            tenantId
        );
    }

    [Theory]
    [InlineData(
        "common",
        "https://wrong.example.test/2f453bd6-e97e-4835-9b56-65e1bdd059d0/v2.0",
        "2f453bd6-e97e-4835-9b56-65e1bdd059d0"
    )]
    [InlineData(
        "common",
        "https://login.microsoftonline.com/not-a-tenant/v2.0",
        "not-a-tenant"
    )]
    [InlineData(
        "organizations",
        "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0",
        "9188040d-6c67-4c5b-b112-36a304b66dad"
    )]
    [InlineData(
        "consumers",
        "https://login.microsoftonline.com/2f453bd6-e97e-4835-9b56-65e1bdd059d0/v2.0",
        "2f453bd6-e97e-4835-9b56-65e1bdd059d0"
    )]
    public void MultiTenantProfilesRejectUntrustedIssuerOrTenant(
        string tenantMode,
        string issuer,
        string tenantId
    )
    {
        Assert.Throws<SecurityTokenInvalidIssuerException>(() =>
            MicrosoftOidcValidation.ValidateTenantIssuer(
                Microsoft(tenantMode),
                issuer,
                tenantId
            )
        );
    }

    [Fact]
    public void MultiTenantProfileRejectsDuplicateTenantClaims()
    {
        var token = new JwtSecurityToken(
            claims:
            [
                new Claim("tid", "2f453bd6-e97e-4835-9b56-65e1bdd059d0"),
                new Claim("tid", "9188040d-6c67-4c5b-b112-36a304b66dad"),
            ]
        );

        Assert.Throws<SecurityTokenInvalidIssuerException>(() =>
            MicrosoftOidcValidation.TenantId(token)
        );
    }

    [Theory]
    [InlineData("common")]
    [InlineData("organizations")]
    [InlineData("consumers")]
    public void MultiTenantProfilesInstallOfficialIssuerAndKeyValidation(
        string tenantMode
    )
    {
        var parameters = new TokenValidationParameters
        {
            ValidIssuer = "placeholder",
        };

        MicrosoftOidcValidation.Configure(parameters, Microsoft(tenantMode));

        Assert.Equal(
            "https://login.microsoftonline.com/{tenantid}/v2.0",
            parameters.ValidIssuer
        );
        Assert.Null(parameters.ValidIssuers);
        Assert.NotNull(parameters.IssuerValidator);
        Assert.NotNull(parameters.IssuerSigningKeyValidatorUsingConfiguration);
    }

    [Fact]
    public void SingleTenantProfileRetainsExactIssuerValidation()
    {
        var parameters = new TokenValidationParameters
        {
            ValidIssuer = "placeholder",
        };

        MicrosoftOidcValidation.Configure(
            parameters,
            Microsoft("2f453bd6-e97e-4835-9b56-65e1bdd059d0")
        );

        Assert.Equal("placeholder", parameters.ValidIssuer);
        Assert.Null(parameters.IssuerValidator);
        Assert.Null(parameters.IssuerSigningKeyValidatorUsingConfiguration);
    }

    [Theory]
    [InlineData("common", "2f453bd6-e97e-4835-9b56-65e1bdd059d0", true)]
    [InlineData("organizations", OidcProvider.MicrosoftConsumerTenant, false)]
    [InlineData("consumers", "2f453bd6-e97e-4835-9b56-65e1bdd059d0", false)]
    public async Task SignedTokensRequireTheMicrosoftTenantAndKeyIssuerChain(
        string tenantMode,
        string tenantId,
        bool expectedValid
    )
    {
        using var signing = RSA.Create(2048);
        string issuer =
            "https://login.microsoftonline.com/" + tenantId + "/v2.0";
        var signingKey = new RsaSecurityKey(signing) { KeyId = "test-key" };
        JsonWebKey publicKey = JsonWebKeyConverter.ConvertFromRSASecurityKey(
            new RsaSecurityKey(signing.ExportParameters(false))
            {
                KeyId = "test-key",
            }
        );
        publicKey.AdditionalData["issuer"] =
            "https://login.microsoftonline.com/{tenantid}/v2.0";
        var configuration = new OpenIdConnectConfiguration
        {
            Issuer = "https://login.microsoftonline.com/{tenantid}/v2.0",
            JsonWebKeySet = new JsonWebKeySet { Keys = { publicKey } },
            SigningKeys =
            {
                new RsaSecurityKey(signing.ExportParameters(false))
                {
                    KeyId = "test-key",
                },
            },
        };
        var parameters = new TokenValidationParameters
        {
            ValidateAudience = true,
            ValidAudience = "client",
            ValidateLifetime = true,
            RequireExpirationTime = true,
            RequireSignedTokens = true,
            ConfigurationManager =
                new StaticConfigurationManager<OpenIdConnectConfiguration>(
                    configuration
                ),
        };
        MicrosoftOidcValidation.Configure(parameters, Microsoft(tenantMode));
        string token = new JsonWebTokenHandler().CreateToken(
            new SecurityTokenDescriptor
            {
                Audience = "client",
                Issuer = issuer,
                Claims = new Dictionary<string, object> { ["tid"] = tenantId },
                Expires = DateTime.UtcNow.AddMinutes(5),
                SigningCredentials = new SigningCredentials(
                    signingKey,
                    SecurityAlgorithms.RsaSha256
                ),
            }
        );

        TokenValidationResult result =
            await new JsonWebTokenHandler().ValidateTokenAsync(
                token,
                parameters
            );

        Assert.Equal(expectedValid, result.IsValid);
    }

    [Fact]
    public async Task SignedCommonTokenRejectsAKeyForAnotherIssuer()
    {
        const string tenantId = "2f453bd6-e97e-4835-9b56-65e1bdd059d0";
        using var signing = RSA.Create(2048);
        var signingKey = new RsaSecurityKey(signing) { KeyId = "test-key" };
        JsonWebKey publicKey = JsonWebKeyConverter.ConvertFromRSASecurityKey(
            new RsaSecurityKey(signing.ExportParameters(false))
            {
                KeyId = "test-key",
            }
        );
        publicKey.AdditionalData["issuer"] =
            "https://login.microsoftonline.com/another-tenant/v2.0";
        var configuration = new OpenIdConnectConfiguration
        {
            Issuer = "https://login.microsoftonline.com/{tenantid}/v2.0",
            JsonWebKeySet = new JsonWebKeySet { Keys = { publicKey } },
            SigningKeys =
            {
                new RsaSecurityKey(signing.ExportParameters(false))
                {
                    KeyId = "test-key",
                },
            },
        };
        var parameters = new TokenValidationParameters
        {
            ValidateAudience = true,
            ValidAudience = "client",
            ValidateLifetime = true,
            RequireExpirationTime = true,
            RequireSignedTokens = true,
            ConfigurationManager =
                new StaticConfigurationManager<OpenIdConnectConfiguration>(
                    configuration
                ),
        };
        MicrosoftOidcValidation.Configure(parameters, Microsoft("common"));
        string token = new JsonWebTokenHandler().CreateToken(
            new SecurityTokenDescriptor
            {
                Audience = "client",
                Issuer =
                    "https://login.microsoftonline.com/" + tenantId + "/v2.0",
                Claims = new Dictionary<string, object> { ["tid"] = tenantId },
                Expires = DateTime.UtcNow.AddMinutes(5),
                SigningCredentials = new SigningCredentials(
                    signingKey,
                    SecurityAlgorithms.RsaSha256
                ),
            }
        );

        TokenValidationResult result =
            await new JsonWebTokenHandler().ValidateTokenAsync(
                token,
                parameters
            );

        Assert.False(result.IsValid);
    }

    private static OidcProvider Microsoft(string tenantMode) =>
        new(
            "microsoft",
            OidcProviderProfile.Microsoft,
            "client",
            new Uri("https://app.example.test"),
            tenantMode
        );
}
