using System.Collections.Immutable;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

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
        (ClaimsPrincipal principal, JsonWebToken token) = await ReadAsync(
            provider,
            client.ValidAudiences,
            exchange.IdToken,
            cancellationToken
        );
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
            || !IssuedAtValid(principal)
        )
        {
            throw new InvalidOperationException(
                "Authentication.ExternalRejected"
            );
        }
        return (principal, token.Issuer);
    }

    // Since 0.36.0: the ID token of a redeemed authorization code. The
    // audience is the one trusted client id, the nonce must be the expected
    // one (and must be there when the provider is known to repeat it), and an
    // azp, when present, is the client id as well.
    public async Task<(
        ClaimsPrincipal Principal,
        string Issuer
    )> ValidateRedeemedAsync(
        OidcProvider provider,
        string clientId,
        string idToken,
        string expectedNonce,
        bool nonceRequired,
        CancellationToken cancellationToken
    )
    {
        (ClaimsPrincipal principal, JsonWebToken token) = await ReadAsync(
            provider,
            [clientId],
            idToken,
            cancellationToken
        );
        string[] audiences = [.. token.Audiences];
        string? party = Single(principal, "azp");
        string? nonce = Single(principal, "nonce");
        if (
            audiences.Length != 1
            || !string.Equals(audiences[0], clientId, StringComparison.Ordinal)
            || party is not null
                && !string.Equals(party, clientId, StringComparison.Ordinal)
            || nonce is null && nonceRequired
            || nonce is not null
                && !CryptographicOperations.FixedTimeEquals(
                    Encoding.UTF8.GetBytes(nonce),
                    Encoding.UTF8.GetBytes(expectedNonce)
                )
            || !IssuedAtValid(principal)
        )
        {
            throw new InvalidOperationException(
                "Authentication.ExternalRejected"
            );
        }
        return (principal, token.Issuer);
    }

    private bool IssuedAtValid(ClaimsPrincipal principal) =>
        long.TryParse(
            Single(principal, "iat"),
            System.Globalization.NumberStyles.None,
            System.Globalization.CultureInfo.InvariantCulture,
            out long issuedAt
        )
        && issuedAt >= 0
        && issuedAt <= clock.GetUtcNow().AddSeconds(30).ToUnixTimeSeconds();

    private async Task<(
        ClaimsPrincipal Principal,
        JsonWebToken Token
    )> ReadAsync(
        OidcProvider provider,
        ImmutableArray<string> validAudiences,
        string idToken,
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
        validation.ValidAudiences = validAudiences;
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
            idToken,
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
        OidcTokenRules.ValidatePayload(
            token.EncodedPayload,
            integerTimes: true
        );
        return (principal, token);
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
