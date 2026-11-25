namespace Fabricators.Application.Security;

/// <summary>A newly minted refresh token. The plaintext must be returned to the client once and never persisted; store its hash.</summary>
public sealed class GeneratedRefreshToken(string plaintext)
{
    public string Plaintext { get; } = plaintext;

    public override string ToString() => "GeneratedRefreshToken { Plaintext = [REDACTED] }";
}
