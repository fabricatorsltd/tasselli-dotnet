namespace Tasselli.Kernel.Common;

/// <summary>
/// A factor removal refused because the proof came from a factor enrolled recently through a weaker proof, or from a
/// recovery code set issued recently: a 409 that says when the removal becomes possible.
/// </summary>
public sealed record RecentFactorCooldownError : Error
{
    public const string DefaultCode = "Authentication.RecentFactorCooldown";

    public RecentFactorCooldownError(DateTimeOffset availableAt)
        : base(
            DefaultCode,
            "A recently enrolled factor cannot remove this factor yet.",
            ErrorType.Conflict
        )
    {
        AvailableAt = availableAt;
    }

    /// <summary>When the cooldown ends and the removal can be asked again.</summary>
    public DateTimeOffset AvailableAt { get; }
}
