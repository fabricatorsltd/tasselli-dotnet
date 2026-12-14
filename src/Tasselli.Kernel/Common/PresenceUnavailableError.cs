namespace Tasselli.Kernel.Common;

/// <summary>
/// Presence could not be answered, so nothing was written: the scope source, the authorizer or the presence store
/// failed or timed out. The status is 503; the client retries.
/// </summary>
public sealed record PresenceUnavailableError : Error
{
    /// <summary>The error code, Presence.Unavailable.</summary>
    public const string DefaultCode = "Presence.Unavailable";

    public PresenceUnavailableError()
        : base(
            DefaultCode,
            "Presence is unavailable; try again later.",
            ErrorType.Failure
        ) { }
}
