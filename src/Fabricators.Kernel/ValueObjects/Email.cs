using System.Text.RegularExpressions;
using Fabricators.Kernel.Common;

namespace Fabricators.Kernel.ValueObjects;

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
            return Result<Email>.ValidationFailure(Error.Failure("email.empty", "Email cannot be empty."));
        }

        if (value.Length > MaxLength)
        {
            return Result<Email>.ValidationFailure(Error.Failure("email.too_long", "Email is too long."));
        }

        if (!EmailPattern().IsMatch(value))
        {
            return Result<Email>.ValidationFailure(Error.Failure("email.invalid_format", "Invalid email format."));
        }

        return Result.Success(new Email(value));
    }

    // The backtracking engine is quadratic on inputs like "@@@...@" (40k chars took 4.6 s).
    // The non-backtracking engine matches in linear time.
    [GeneratedRegex(@"^\S+@\S+\.\S{2,}$", RegexOptions.NonBacktracking)]
    private static partial Regex EmailPattern();

    public override bool Equals(object? obj) =>
        obj is Email other && Value == other.Value;

    public bool Equals(Email? other) => Value == other?.Value;

    public override int GetHashCode() => Value.GetHashCode();

    public override string ToString() => Value;
}
