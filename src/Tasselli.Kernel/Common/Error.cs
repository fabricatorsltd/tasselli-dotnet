using System.Text.Json.Serialization;

namespace Tasselli.Kernel.Common;

// Tell STJ to serialize the runtime type when an Error is nested inside an
// envelope. Without this, derived members on subtypes (ValidationError.Errors,
// RetryAfterError.RetryAfterSeconds) get dropped because the declared
// type is Error. No `TypeDiscriminator` value: clients don't get a synthetic
// `$type` field; they branch on `error.type` (the ErrorType enum).
//
// Only the kernel's own subtypes are listed here. Product error subtypes are
// registered at runtime through ErrorPolymorphism.Register so a product never
// has to edit this package to add one (ADR-003).
[JsonDerivedType(typeof(ValidationError))]
[JsonDerivedType(typeof(FieldValidationError))]
[JsonDerivedType(typeof(RetryAfterError))]
[JsonDerivedType(typeof(LimitExceededError))]
[JsonDerivedType(typeof(ImpersonationRefusedError))]
[JsonDerivedType(typeof(ActionConfirmationRequiredError))]
[JsonDerivedType(typeof(ActionPhraseMismatchError))]
[JsonDerivedType(typeof(ActionAlreadyCompletedError))]
[JsonDerivedType(typeof(AccessPolicyUnavailableError))]
[JsonDerivedType(typeof(PresenceUnavailableError))]
[JsonDerivedType(typeof(SearchUnavailableError))]
[JsonDerivedType(typeof(UsageUnavailableError))]
[JsonDerivedType(typeof(MfaSetupRequiredError))]
[JsonDerivedType(typeof(AccountChangeProofRequiredError))]
[JsonDerivedType(typeof(RecentFactorCooldownError))]
[JsonDerivedType(typeof(PreconditionRequiredError))]
[JsonDerivedType(typeof(PreconditionFailedError))]
public record Error
{
    public static readonly Error None = new(
        string.Empty,
        string.Empty,
        ErrorType.Failure
    );
    public static readonly Error NullValue = new(
        "General.Null",
        "Null value was provided",
        ErrorType.Failure
    );

    public Error(string code, string description, ErrorType type)
    {
        Code = code;
        Description = description;
        Type = type;
    }

    public string Code { get; }

    public string Description { get; }

    public ErrorType Type { get; }

    /// <summary>
    /// This error is used to indicate an error in the execution.
    /// The description should contain an explanation of the error.
    /// It usually means that a possible expected error occurred.
    /// </summary>
    /// <param name="code"></param>
    /// <param name="description"></param>
    /// <returns></returns>
    public static Error Failure(string code, string description) =>
        new(code, description, ErrorType.Failure);

    /// <summary>
    /// This error is used to indicate a validation error.
    /// Some provided data is not respecting the requirements.
    /// </summary>
    /// <param name="code"></param>
    /// <param name="description"></param>
    /// <returns></returns>
    public static Error Validation(string code, string description) =>
        new(code, description, ErrorType.Validation);

    /// <summary>
    /// This error is used to indicate that the requested resource was not found.
    /// </summary>
    /// <param name="code"></param>
    /// <param name="description"></param>
    /// <returns></returns>
    public static Error NotFound(string code, string description) =>
        new(code, description, ErrorType.NotFound);

    /// <summary>
    /// This error is used to indicate that something really bad happened.
    /// It usually means an unexpected internal error.
    /// </summary>
    /// <param name="code"></param>
    /// <param name="description"></param>
    /// <returns></returns>
    public static Error Problem(string code, string description) =>
        new(code, description, ErrorType.Problem);

    /// <summary>
    /// This error is used to indicate a conflict with the current state of the resource.
    /// It may be a duplicate data or an invalid state.
    /// </summary>
    /// <param name="code"></param>
    /// <param name="description"></param>
    /// <returns></returns>
    public static Error Conflict(string code, string description) =>
        new(code, description, ErrorType.Conflict);

    public static Error Forbidden(string code, string description) =>
        new(code, description, ErrorType.Forbidden);

    public static Error Unauthorized(string code, string description) =>
        new(code, description, ErrorType.Unauthorized);
}
