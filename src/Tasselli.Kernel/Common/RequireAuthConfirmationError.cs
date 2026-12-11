namespace Tasselli.Kernel.Common;

/// <summary>
/// Wire contract for a product-owned step-up challenge. Superseded by
/// RequireTasselliActionConfirmation in Tasselli.Authentication.AspNetCore,
/// which enforces the confirmation and answers ActionConfirmationRequiredError.
/// The client retries the same request with the carried <see cref="ActionToken"/> in the
/// <c>X-Auth-Confirmation</c> header; the BE binds the token to user + method +
/// path + body-hash so it can't be reused across requests.
/// </summary>
[Obsolete(
    "Use ActionConfirmationRequiredError and RequireTasselliActionConfirmation. Removed in 0.36.0."
)]
public sealed record RequireAuthConfirmationError : Error
{
    public const string DefaultCode = "Auth.ConfirmationRequired";

    public RequireAuthConfirmationError(
        string actionToken,
        int expiresInSeconds,
        ConfirmationMode mode = ConfirmationMode.Simple
    )
        : base(
            DefaultCode,
            "Action requires explicit confirmation.",
            ErrorType.RequireAuthConfirmation
        )
    {
        ActionToken = actionToken;
        ExpiresInSeconds = expiresInSeconds;
        Mode = mode switch
        {
            ConfirmationMode.Password => "password",
            _ => "simple",
        };
    }

    public string ActionToken { get; }

    public int ExpiresInSeconds { get; }

    public string Mode { get; }
}
