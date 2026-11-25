namespace Fabricators.Application.Security;

/// <summary>A signed access token and the instant it stops being accepted.</summary>
public sealed class IssuedAccessToken(string token, DateTimeOffset expiresUtc)
{
    public string Token { get; } = token;

    public DateTimeOffset ExpiresUtc { get; } = expiresUtc;

    public override string ToString() =>
        $"IssuedAccessToken {{ Token = [REDACTED], ExpiresUtc = {ExpiresUtc:O} }}";
}
