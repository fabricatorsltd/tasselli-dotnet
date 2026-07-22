using System.Text.RegularExpressions;
using Fabricators.Kernel.Common;

namespace Fabricators.Kernel.ValueObjects;

public sealed class Email : IEquatable<Email>
{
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

        if (!Regex.IsMatch(value, @"^\S+@\S+\.\S{2,}$"))
        {
            return Result<Email>.ValidationFailure(Error.Failure("email.invalid_format", "Invalid email format."));
        }

        return Result.Success(new Email(value));
    }

    public override bool Equals(object? obj) =>
        obj is Email other && Value == other.Value;

    public bool Equals(Email? other) => Value == other?.Value;

    public override int GetHashCode() => Value.GetHashCode();

    public override string ToString() => Value;
}
