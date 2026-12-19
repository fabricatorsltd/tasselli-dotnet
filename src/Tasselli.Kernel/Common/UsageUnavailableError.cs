namespace Tasselli.Kernel.Common;

/// <summary>
/// Usage memory could not be answered: the scope source or the usage store failed or timed out. The status is 503;
/// the client retries.
/// </summary>
public sealed record UsageUnavailableError : Error
{
    /// <summary>The error code, Usage.Unavailable.</summary>
    public const string DefaultCode = "Usage.Unavailable";

    public UsageUnavailableError()
        : base(
            DefaultCode,
            "Usage memory is unavailable; try again later.",
            ErrorType.Failure
        ) { }
}
