namespace Tasselli.Application.Notifications;

/// <summary>
/// Output limits of one formatted string. The length counts UTF-16 code units
/// and includes the three characters of the closing "...".
/// </summary>
public sealed record InboxFormatLimits(int MaximumLength, bool AllowNewlines)
{
    /// <summary>One line, at most 160 characters.</summary>
    public static InboxFormatLimits Title { get; } = new(160, false);

    /// <summary>Newlines kept, at most 1000 characters.</summary>
    public static InboxFormatLimits Text { get; } = new(1000, true);
}
