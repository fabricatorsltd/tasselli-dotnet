using Microsoft.AspNetCore.Authentication;
using Tasselli.Kernel.Common;

namespace Tasselli.Kernel.AspNetCore;

/// <summary>
/// The answer of <see cref="ApiKeyAuthenticationOptions.EvaluateAdmissionAsync"/> about a request whose key matched.
/// The default value is <see cref="Refused"/>.
/// </summary>
public readonly record struct ApiKeyAdmission
{
    private static readonly TimeSpan DefaultRetryAfter = TimeSpan.FromSeconds(
        30
    );
    private static readonly TimeSpan MaxRetryAfter = TimeSpan.FromHours(1);

    /// <summary>The request goes on, authenticated by the key.</summary>
    public static ApiKeyAdmission Admitted { get; } = new(true, null);

    /// <summary>The key is not accepted: the request fails as an unknown key does, with 401.</summary>
    public static ApiKeyAdmission Refused => default;

    internal bool IsAdmitted { get; }

    // Set only by Unavailable.
    internal int? RetryAfterSeconds { get; }

    private ApiKeyAdmission(bool admitted, int? retryAfterSeconds)
    {
        IsAdmitted = admitted;
        RetryAfterSeconds = retryAfterSeconds;
    }

    /// <summary>
    /// The check could not be made, so the request is not authenticated and its challenge answers 503 with
    /// Retry-After. The delay is rounded up to whole seconds and kept between one second and one hour; null
    /// means 30 seconds.
    /// </summary>
    public static ApiKeyAdmission Unavailable(TimeSpan? retryAfter = null) =>
        new(
            false,
            (int)
                Math.Ceiling(
                    Math.Clamp(
                        (retryAfter ?? DefaultRetryAfter).TotalSeconds,
                        1,
                        MaxRetryAfter.TotalSeconds
                    )
                )
        );
}

// No result rather than a failure: nothing is known against the key, so code
// that counts AuthenticateResult.Failure must not see an outage. Also kept as
// a request feature, which tells the denial handler to look for it.
internal sealed class ApiKeyUnavailableResult : AuthenticateResult
{
    public RetryAfterError Error { get; }

    public ApiKeyUnavailableResult(int retryAfterSeconds)
    {
        None = true;
        Error = new RetryAfterError(
            "Authentication.ApiKeyCheckUnavailable",
            "The API key could not be checked; try again later.",
            retryAfterSeconds
        );
    }
}
