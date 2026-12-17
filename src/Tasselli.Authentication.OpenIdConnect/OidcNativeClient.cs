using System.Collections.Immutable;

namespace Tasselli.Authentication.OpenIdConnect;

public enum OidcNonceMode
{
    Raw,
    Sha256Hex,
}

/// <summary>Trusted client profile, selected before issuing a native challenge.</summary>
public sealed record OidcNativeClient(
    string Id,
    ImmutableArray<string> ValidAudiences
)
{
    public OidcNonceMode NonceMode { get; init; }

    /// <summary>Defaults to the audience list when empty; never inferred from a token.</summary>
    public ImmutableArray<string> ValidAuthorizedParties { get; init; } = [];

    /// <summary>Since 0.36.0: the OAuth client id that redeems OidcNativeTokenExchange.AuthorizationCode, such as an Apple bundle id, or a Google provider's ClientId (the web client id). Trusted configuration, never read from a request or a token. Null (default): codes are not redeemed. Must be one of ValidAudiences; Apple and Google providers with token retention only.</summary>
    public string? CodeRedemptionClientId { get; init; }

    internal void Validate()
    {
        if (
            !Bounded(Id)
            || !Enum.IsDefined(NonceMode)
            || !ValidList(ValidAudiences, allowEmpty: false)
            || !ValidList(ValidAuthorizedParties, allowEmpty: true)
            || CodeRedemptionClientId is not null
                && (
                    !Bounded(CodeRedemptionClientId)
                    || !ValidAudiences.Contains(
                        CodeRedemptionClientId,
                        StringComparer.Ordinal
                    )
                )
        )
        {
            throw new ArgumentException("Invalid native OIDC client profile.");
        }
    }

    private static bool ValidList(
        ImmutableArray<string> values,
        bool allowEmpty
    ) =>
        !values.IsDefault
        && values.Length <= 32
        && (allowEmpty || values.Length > 0)
        && values.All(Bounded)
        && values.Distinct(StringComparer.Ordinal).Count() == values.Length;

    private static bool Bounded(string? value) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= 256
        && !value.Any(char.IsControl);
}
