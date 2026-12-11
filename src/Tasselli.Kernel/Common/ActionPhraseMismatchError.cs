namespace Tasselli.Kernel.Common;

/// <summary>
/// The typed phrase does not match the one the challenge asked for. A 400 that carries the attempts left before the
/// challenge locks.
/// </summary>
public sealed record ActionPhraseMismatchError : Error
{
    public const string DefaultCode = "Authentication.ActionPhraseMismatch";

    public ActionPhraseMismatchError(int attemptsLeft)
        : base(DefaultCode, "The phrase does not match.", ErrorType.Failure)
    {
        AttemptsLeft = attemptsLeft;
    }

    /// <summary>The phrase mismatches left before the challenge locks.</summary>
    public int AttemptsLeft { get; }
}
