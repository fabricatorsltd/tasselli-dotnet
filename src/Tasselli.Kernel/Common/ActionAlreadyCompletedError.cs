namespace Tasselli.Kernel.Common;

/// <summary>
/// The confirmed action already ran. A 409 that carries the confirmation id and the instant it was consumed, so a
/// client that lost the answer can treat the action as done.
/// </summary>
public sealed record ActionAlreadyCompletedError : Error
{
    public const string DefaultCode = "Authentication.ActionAlreadyCompleted";

    public ActionAlreadyCompletedError(
        string confirmationId,
        DateTimeOffset consumedAt
    )
        : base(
            DefaultCode,
            "This action was already completed.",
            ErrorType.Conflict
        )
    {
        ConfirmationId = confirmationId;
        ConsumedAt = consumedAt;
    }

    /// <summary>The identifier of the consumed confirmation.</summary>
    public string ConfirmationId { get; }

    /// <summary>When the confirmation was consumed.</summary>
    public DateTimeOffset ConsumedAt { get; }
}
