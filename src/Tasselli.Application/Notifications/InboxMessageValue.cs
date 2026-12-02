namespace Tasselli.Application.Notifications;

/// <summary>
/// A message parameter: text, or an integer within +/- (2^53 - 1). Other kinds
/// are not accepted, so a caller converts before formatting.
/// </summary>
public readonly record struct InboxMessageValue
{
    /// <summary>The largest integer a message accepts.</summary>
    public const long MaximumInteger = 9_007_199_254_740_991;

    /// <summary>True for an integer, false for text or an unset value.</summary>
    public bool IsInteger { get; }

    public string? Text { get; }

    public long Number { get; }

    private InboxMessageValue(string? text, long number, bool isInteger)
    {
        Text = text;
        Number = number;
        IsInteger = isInteger;
    }

    public static InboxMessageValue FromText(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return new InboxMessageValue(value, 0, false);
    }

    public static InboxMessageValue FromInteger(long value) =>
        new(null, value, true);
}
