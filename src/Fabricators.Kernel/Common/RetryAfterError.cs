namespace Fabricators.Kernel.Common;

/// <summary>
/// A refusal the caller may retry after <see cref="RetryAfterSeconds"/>, for example an external provider's rate
/// limit. <c>ToApiResult</c> answers it with 429 and a <c>Retry-After</c> header.
/// </summary>
public sealed record RetryAfterError : Error
{
    public RetryAfterError(string code, string description, int retryAfterSeconds)
        : base(code, description, ErrorType.Failure)
    {
        RetryAfterSeconds = Math.Max(1, retryAfterSeconds);
    }

    /// <summary>Seconds until a retry can succeed, at least 1.</summary>
    public int RetryAfterSeconds { get; }
}
