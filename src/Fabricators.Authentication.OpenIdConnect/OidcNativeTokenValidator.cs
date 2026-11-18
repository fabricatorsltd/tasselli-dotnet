using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Fabricators.Application.Security.OpenIdConnect;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace Fabricators.Authentication.OpenIdConnect;

internal sealed class OidcNativeTokenValidator(
    IOptionsMonitor<OpenIdConnectOptions> options,
    TimeProvider clock
)
{
    public async Task<(ClaimsPrincipal Principal, string Issuer)> ValidateAsync(
        OidcProvider provider,
        OidcNativeClient client,
        OidcNativeTokenExchange exchange,
        CancellationToken cancellationToken
    )
    {
        OpenIdConnectOptions configured = options.Get(provider.Scheme);
        var handler = new JsonWebTokenHandler
        {
            MapInboundClaims = false,
            MaximumTokenSizeInBytes = 16_384,
        };
        TokenValidationParameters validation =
            configured.TokenValidationParameters.Clone();
        validation.RequireSignedTokens = true;
        validation.RequireExpirationTime = true;
        validation.ValidateIssuer = true;
        validation.ValidateAudience = true;
        validation.ValidAudience = null;
        validation.ValidAudiences = client.ValidAudiences;
        validation.ValidAlgorithms = [SecurityAlgorithms.RsaSha256];
        validation.ValidateLifetime = true;
        validation.ClockSkew = TimeSpan.FromSeconds(30);
        validation.LifetimeValidator = (notBefore, expires, _, _) =>
        {
            DateTime now = clock.GetUtcNow().UtcDateTime;
            return expires is { } end
                && end > now - TimeSpan.FromSeconds(30)
                && (
                    notBefore is not { } start
                    || start <= now + TimeSpan.FromSeconds(30) && start < end
                );
        };
        if (configured.ConfigurationManager is BaseConfigurationManager manager)
        {
            // IdentityModel handles cached discovery, signing-key rollover and LKG.
            validation.ConfigurationManager = manager;
        }
        else
        {
            OpenIdConnectConfiguration configuration =
                await configured.ConfigurationManager!.GetConfigurationAsync(
                    cancellationToken
                );
            validation.IssuerSigningKeys = configuration.SigningKeys;
        }
        cancellationToken.ThrowIfCancellationRequested();
        TokenValidationResult result = await handler.ValidateTokenAsync(
            exchange.IdToken,
            validation
        );
        cancellationToken.ThrowIfCancellationRequested();
        if (!result.IsValid || result.SecurityToken is not JsonWebToken token)
        {
            throw new InvalidOperationException(
                "Authentication.ExternalRejected"
            );
        }
        var principal = new ClaimsPrincipal(result.ClaimsIdentity);
        ValidatePayload(token);
        string[] audiences = [.. token.Audiences];
        string? party = Single(principal, "azp");
        string? nonce = Single(principal, "nonce");
        string expected = OidcLoginBridge.ProviderNonce(
            exchange.Nonce,
            client.NonceMode
        );
        IEnumerable<string> parties =
            client.ValidAuthorizedParties.Length == 0
                ? client.ValidAudiences
                : client.ValidAuthorizedParties;
        if (
            audiences.Length == 0
            || audiences.Distinct(StringComparer.Ordinal).Count()
                != audiences.Length
            || audiences.Any(audience =>
                !client.ValidAudiences.Contains(audience)
            )
            || (
                audiences.Length > 1 || client.ValidAuthorizedParties.Length > 0
            ) && party is null
            || party is not null
                && !parties.Contains(party, StringComparer.Ordinal)
            || nonce is null
            || !CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(nonce),
                Encoding.UTF8.GetBytes(expected)
            )
            || !long.TryParse(
                Single(principal, "iat"),
                System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture,
                out long issuedAt
            )
            || issuedAt < 0
            || issuedAt > clock.GetUtcNow().AddSeconds(30).ToUnixTimeSeconds()
        )
        {
            throw new InvalidOperationException(
                "Authentication.ExternalRejected"
            );
        }
        return (principal, token.Issuer);
    }

    private static void ValidatePayload(JsonWebToken token)
    {
        using var payload = JsonDocument.Parse(
            Base64UrlEncoder.DecodeBytes(token.EncodedPayload)
        );
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonProperty property in payload.RootElement.EnumerateObject())
        {
            if (
                !names.Add(property.Name)
                || property.Name is "exp" or "iat" or "nbf"
                    && (
                        property.Value.ValueKind != JsonValueKind.Number
                        || !property.Value.TryGetInt64(out _)
                    )
                || property.Name is "nonce" or "sub" or "iss" or "azp"
                    && property.Value.ValueKind != JsonValueKind.String
            )
            {
                throw new InvalidOperationException(
                    "Authentication.ExternalRejected"
                );
            }
        }
    }

    private static string? Single(ClaimsPrincipal principal, string type)
    {
        Claim[] claims = [.. principal.FindAll(type)];
        return claims.Length switch
        {
            0 => null,
            1 => claims[0].Value,
            _ => throw new InvalidOperationException(
                "Authentication.ExternalRejected"
            ),
        };
    }
}
