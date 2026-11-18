using System.IdentityModel.Tokens.Jwt;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;

namespace Fabricators.Authentication.OpenIdConnect;

internal static class OidcTokenRules
{
    /// <summary>
    /// The handler does not require a signature on code-flow ID tokens. Require
    /// a signature segment, which the handler then verifies, an allowed
    /// algorithm and azp for several audiences.
    /// </summary>
    internal static void ValidateCodeFlow(
        JwtSecurityToken token,
        IEnumerable<string> algorithms,
        string clientId
    )
    {
        ValidatePayload(token.RawPayload, integerTimes: false);
        if (
            string.IsNullOrEmpty(token.RawSignature)
            || !algorithms.Contains(token.Header.Alg, StringComparer.Ordinal)
            || token.Audiences.Count() > 1
                && !string.Equals(
                    token.Payload.Azp,
                    clientId,
                    StringComparison.Ordinal
                )
        )
        {
            throw Rejected();
        }
    }

    /// <summary>RFC 7519 allows fractional NumericDate; native keeps integers.</summary>
    internal static void ValidatePayload(
        string encodedPayload,
        bool integerTimes
    )
    {
        using var payload = JsonDocument.Parse(
            Base64UrlEncoder.DecodeBytes(encodedPayload)
        );
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonProperty property in payload.RootElement.EnumerateObject())
        {
            if (
                !names.Add(property.Name)
                || property.Name is "exp" or "iat" or "nbf"
                    && (
                        property.Value.ValueKind != JsonValueKind.Number
                        || integerTimes && !property.Value.TryGetInt64(out _)
                    )
                || property.Name is "nonce" or "sub" or "iss" or "azp"
                    && property.Value.ValueKind != JsonValueKind.String
            )
            {
                throw Rejected();
            }
        }
    }

    private static InvalidOperationException Rejected() =>
        new("Authentication.ExternalRejected");
}
