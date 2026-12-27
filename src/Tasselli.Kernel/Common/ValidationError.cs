using System.Text.Json.Serialization;

namespace Tasselli.Kernel.Common;

public sealed record ValidationError : Error
{
    public ValidationError(Error[] errors)
        : base(
            "Validation.General",
            "One or more validation errors occurred",
            ErrorType.Validation)
    {
        Errors = errors;
    }

    /// <summary>A validation error with a code of its own instead of Validation.General.</summary>
    [JsonConstructor]
    public ValidationError(string code, string description, Error[] errors)
        : base(code, description, ErrorType.Validation)
    {
        Errors = errors;
    }

    public Error[] Errors { get; }

    public static ValidationError FromResults(IEnumerable<Result> results) =>
        new(results.Where(r => r.IsFailure).Select(r => r.Error).ToArray());
}
