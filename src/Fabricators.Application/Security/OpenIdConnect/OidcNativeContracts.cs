namespace Fabricators.Application.Security.OpenIdConnect;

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
    public override string ToString() => "[native OIDC token exchange]";
}
