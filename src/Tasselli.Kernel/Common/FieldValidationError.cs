namespace Fabricators.Kernel.Common;

/// <summary>
/// One field's refusal, usually inside a <see cref="ValidationError"/>. It names the request field it belongs to
/// (and the length limit when the value is too long), so a form can show every error under its field.
/// </summary>
public sealed record FieldValidationError : Error
{
    public FieldValidationError(string code, string description, string field, int? max = null)
        : base(code, description, ErrorType.Validation)
    {
        Field = field;
        Max = max;
    }

    /// <summary>The request field the error belongs to, e.g. <c>vatNumber</c> or <c>postalCode</c>.</summary>
    public string Field { get; }

    /// <summary>The longest value the field accepts, set on a "too long" error only.</summary>
    public int? Max { get; }
}
