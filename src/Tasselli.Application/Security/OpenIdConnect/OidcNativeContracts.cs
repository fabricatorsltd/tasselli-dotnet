namespace Tasselli.Application.Security.OpenIdConnect;

/// <summary>
/// Server-issued raw nonce. Pass it to the native SDK using its configured nonce
/// convention, then return the original nonce with the token through the BFF.
/// Never log these values or put them in a URL.
/// </summary>
public sealed record OidcNativeChallenge(
    string Id,
    string Nonce,
    DateTimeOffset ExpiresAt
)
{
    public override string ToString() => "[native OIDC challenge]";
}

public sealed record OidcNativeTokenExchange(
    string ChallengeId,
    string Nonce,
    string IdToken
)
{
    /// <summary>Since 0.36.0: optional single-use authorization code from the platform SDK, redeemed when the native client has a CodeRedemptionClientId and its provider keeps tokens. Never logged.</summary>
    public string? AuthorizationCode { get; init; }

    public override string ToString() => "[native OIDC token exchange]";
}
