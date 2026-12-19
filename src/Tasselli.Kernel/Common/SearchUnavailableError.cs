namespace Tasselli.Kernel.Common;

/// <summary>
/// Search could not be answered, so no provider ran: the scope source, the permission binder, a permission check or
/// the provider availability failed or timed out. The status is 503; the client retries.
/// </summary>
public sealed record SearchUnavailableError : Error
{
    /// <summary>The error code, Search.Unavailable.</summary>
    public const string DefaultCode = "Search.Unavailable";

    public SearchUnavailableError()
        : base(
            DefaultCode,
            "Search is unavailable; try again later.",
            ErrorType.Failure
        ) { }
}
