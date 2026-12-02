namespace Tasselli.Application.Notifications;

/// <summary>Why a pattern is malformed.</summary>
public enum InboxPatternError
{
    TooLong,
    UnterminatedQuote,
    UnmatchedBrace,
    InvalidName,
    InvalidArgument,
    UnsupportedArgumentType,
    InvalidBranch,
    DuplicateBranch,
    MissingOther,
}

/// <summary>
/// A malformed pattern. The message names the reason and the position, never
/// the pattern text.
/// </summary>
public sealed class InboxPatternException(InboxPatternError error, int position)
    : FormatException(
        "Malformed notification message pattern: "
            + error
            + " at "
            + position
            + "."
    )
{
    public InboxPatternError Error { get; } = error;

    /// <summary>Zero-based UTF-16 index in the pattern.</summary>
    public int Position { get; } = position;
}
