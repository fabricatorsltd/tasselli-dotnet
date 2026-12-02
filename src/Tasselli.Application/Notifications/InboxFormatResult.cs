namespace Tasselli.Application.Notifications;

/// <summary>Why a message could not be formatted. Never carries a value.</summary>
public enum InboxFormatError
{
    /// <summary>The pattern names a parameter the caller did not pass.</summary>
    MissingParameter,

    /// <summary>A plural argument was not an integer, or a value was unset.</summary>
    WrongValueKind,

    /// <summary>An integer is beyond +/- (2^53 - 1).</summary>
    UnsafeInteger,

    /// <summary>The pattern has a plural argument and the locale has no rule.</summary>
    MissingPluralRule,
}

/// <summary>
/// The outcome of formatting. A failure is a content problem, so the caller
/// moves to its next candidate text instead of failing a publish.
/// </summary>
public sealed record InboxFormatResult
{
    public bool Succeeded => Error is null;

    /// <summary>The formatted text; null on failure.</summary>
    public string? Text { get; }

    public InboxFormatError? Error { get; }

    /// <summary>The parameter name a failure is about, never its value.</summary>
    public string? Parameter { get; }

    private InboxFormatResult(
        string? text,
        InboxFormatError? error,
        string? parameter
    )
    {
        Text = text;
        Error = error;
        Parameter = parameter;
    }

    public static InboxFormatResult Success(string text) =>
        new(text, null, null);

    public static InboxFormatResult Failure(
        InboxFormatError error,
        string? parameter = null
    ) => new(null, error, parameter);
}
