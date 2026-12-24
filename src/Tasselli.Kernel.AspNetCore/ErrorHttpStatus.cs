using Microsoft.AspNetCore.Http;
using Tasselli.Kernel.Common;

namespace Tasselli.Kernel.AspNetCore;

/// <summary>
/// Resolves the HTTP status code for an <see cref="Error"/>. A generic default
/// table covers the base <see cref="ErrorType"/> categories; a product adds or
/// overrides statuses for its own error codes through <see cref="Configure"/>
/// without editing this package. The override is consulted first and keyed on
/// the error (typically its <see cref="Error.Code"/>); returning <c>null</c>
/// falls through to the default table (ADR-003).
/// </summary>
public static class ErrorHttpStatus
{
    private static Func<Error, int?>? _override;

    /// <summary>
    /// Install the product override once at startup. It runs before the default
    /// table and returns a status code, or <c>null</c> to fall through.
    /// </summary>
    public static void Configure(Func<Error, int?> resolver)
    {
        ArgumentNullException.ThrowIfNull(resolver);
        _override = resolver;
    }

    /// <summary>Clear the override. Intended for test isolation.</summary>
    public static void Reset() => _override = null;

    /// <summary>Resolve the HTTP status code for <paramref name="error"/>.</summary>
    public static int Resolve(Error error)
    {
        ArgumentNullException.ThrowIfNull(error);
        return _override?.Invoke(error) ?? Default(error);
    }

    private static int Default(Error error) => error switch
    {
        ValidationError => StatusCodes.Status422UnprocessableEntity,
        // TenantUnavailableException: an outage to retry, not a limit.
        RetryAfterError { Code: "Tenancy.Unavailable" } => StatusCodes.Status503ServiceUnavailable,
        RetryAfterError => StatusCodes.Status429TooManyRequests,
        AccessPolicyUnavailableError => StatusCodes.Status503ServiceUnavailable,
        PresenceUnavailableError => StatusCodes.Status503ServiceUnavailable,
        SearchUnavailableError => StatusCodes.Status503ServiceUnavailable,
        UsageUnavailableError => StatusCodes.Status503ServiceUnavailable,
        PreconditionRequiredError => StatusCodes.Status428PreconditionRequired,
        PreconditionFailedError => StatusCodes.Status412PreconditionFailed,
        _ => error.Type switch
        {
            ErrorType.Validation => StatusCodes.Status422UnprocessableEntity,
            ErrorType.NotFound => StatusCodes.Status404NotFound,
            ErrorType.Conflict => StatusCodes.Status409Conflict,
            ErrorType.RequireAuthConfirmation => StatusCodes.Status403Forbidden,
            ErrorType.Forbidden => StatusCodes.Status403Forbidden,
            ErrorType.Unauthorized => StatusCodes.Status401Unauthorized,
            _ => StatusCodes.Status400BadRequest,
        },
    };
}
