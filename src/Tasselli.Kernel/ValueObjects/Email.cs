using System.Text.RegularExpressions;
using Tasselli.Kernel.Common;

namespace Tasselli.Kernel.ValueObjects;

public sealed partial class Email : IEquatable<Email>
{
    /// <summary>
    /// Longest accepted address (RFC 5321 path limit). Checked before the pattern so an
    /// oversized input never reaches the matcher.
    /// </summary>
    public const int MaxLength = 320;

    public string Value { get; }

    private Email(string value)
    {
        Value = value;
    }

    public static Result<Email> Create(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return Result<Email>.ValidationFailure(
                Error.Failure("email.empty", "Email cannot be empty.")
            );
        }

        if (value.Length > MaxLength)
        {
            return Result<Email>.ValidationFailure(
                Error.Failure("email.too_long", "Email is too long.")
            );
        }

        if (!EmailPattern().IsMatch(value) || InvisibleText.IsIn(value))
        {
            return Result<Email>.ValidationFailure(
                Error.Failure("email.invalid_format", "Invalid email format.")
            );
        }

        return Result.Success(new Email(value));
    }

    // The backtracking engine is quadratic on inputs like "@@@...@" (40k chars took 4.6 s).
    // The non-backtracking engine matches in linear time.
    // \z, not $: "$" also matches before a final newline. \s misses the control characters
    // (Cc), and InvisibleText.IsIn refuses the invisible ones, which take two units at times; the
    // rest, comments, quotes and a second @ included, would let a mail program read another or a
    // second address.
    [GeneratedRegex(
        @"\A[^\s\p{Cc}<>,;():""\\@]+@[^\s\p{Cc}<>,;():""\\@]+\.[^\s\p{Cc}<>,;():""\\@]{2,}\z",
        RegexOptions.NonBacktracking
    )]
    private static partial Regex EmailPattern();

    public override bool Equals(object? obj) =>
        obj is Email other && Value == other.Value;

    public bool Equals(Email? other) => Value == other?.Value;

    public override int GetHashCode() => Value.GetHashCode();

    public override string ToString() => Value;
}
