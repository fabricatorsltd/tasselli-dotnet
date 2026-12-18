namespace Tasselli.Application.Security.OpenIdConnect;

/// <summary>One provider token to revoke, with the account and OAuth client it was issued to. ToString is redacted, and the token is a method, not a property, so no serializer or log destructuring reads it.</summary>
public sealed class ProviderTokenRevocationRequest
{
    private readonly string _token;

    public ProviderAccountKey Account { get; }
    public string OAuthClientId { get; }

    public ProviderTokenType Type { get; }

    public ProviderTokenRevocationRequest(
        ProviderAccountKey account,
        string oauthClientId,
        string token,
        ProviderTokenType type
    )
    {
        ArgumentNullException.ThrowIfNull(account);
        if (
            !Bounded(oauthClientId, 256)
            || !Bounded(token, 16_384)
            || !Enum.IsDefined(type)
        )
        {
            throw new ArgumentException(
                "Invalid provider token revocation request."
            );
        }
        Account = account;
        OAuthClientId = oauthClientId;
        _token = token;
        Type = type;
    }

    /// <summary>The token to revoke.</summary>
    public string RevealToken() => _token;

    public override string ToString() => "[provider token revocation request]";

    private static bool Bounded(string? value, int maximum) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= maximum
        && !value.Any(char.IsControl);
}

public enum ProviderTokenRevocationOutcome
{
    /// <summary>The provider accepted the request.</summary>
    Revoked = 1,

    /// <summary>The provider answered invalid_token: expired, revoked or unknown.</summary>
    AlreadyInvalid = 2,

    /// <summary>The provider cannot revoke by design, or the token's client can no longer authenticate.</summary>
    Unsupported = 3,

    /// <summary>The provider refused the request: client authentication or a malformed request.</summary>
    Rejected = 4,

    /// <summary>Network failure, timeout, 5xx, 429, an unavailable secret, a provider this host does not configure, or an account key that does not match its provider: retry later.</summary>
    Unavailable = 5,
}

public sealed record ProviderTokenRevocationResult(
    ProviderTokenRevocationOutcome Outcome
)
{
    /// <summary>The OAuth error code of the response, [a-z0-9_.-] and at most 64 characters; never the description.</summary>
    public string? ProviderError { get; init; }

    /// <summary>From Retry-After on 429 and 503, at most one day.</summary>
    public TimeSpan? RetryAfter { get; init; }
}

/// <summary>
/// The one revocation call for every provider Tasselli signs in with. Never
/// throws for a provider answer: network, secret and provider failures are
/// outcomes. Throws ArgumentException for a null or out-of-bounds request and
/// OperationCanceledException for cancellation.
/// </summary>
public interface IProviderTokenRevocation
{
    Task<ProviderTokenRevocationResult> RevokeAsync(
        ProviderTokenRevocationRequest request,
        CancellationToken cancellationToken
    );
}
