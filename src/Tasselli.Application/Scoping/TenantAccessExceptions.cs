using Tasselli.Kernel.Common;

namespace Tasselli.Application.Scoping;

/// <summary>
/// A tenant that is missing or cannot be used. UseTasselliExceptionHandler
/// answers TenantUnknownException with 403 Authentication.AccessDenied,
/// TenantSuspendedException with 403 Tenancy.Suspended and
/// TenantUnavailableException with 503 Tenancy.Unavailable and Retry-After.
/// TenantRequiredException is a mistake in the code and stays a 500.
/// </summary>
public abstract class TenantAccessException : Exception, IRetryAfterException
{
    /// <summary>The error to return to the caller; null when the exception is a mistake in the code.</summary>
    public virtual Error? ClientError => null;

    /// <summary>Set by TenantUnavailableException only.</summary>
    public virtual int? RetryAfterSeconds => null;

    private protected TenantAccessException(
        string message,
        Exception? innerException = null
    )
        : base(message, innerException) { }
}

/// <summary>
/// Work that needs a tenant ran outside one: it never entered a tenant, or it
/// was still running after its tenant ended. There is no default tenant to
/// fall back to.
/// </summary>
public sealed class TenantRequiredException : TenantAccessException
{
    /// <summary>The exception of work that has no tenant.</summary>
    public TenantRequiredException()
        : base(
            "No tenant is in scope. Enter one with RequireTasselliTenant, RunInTasselliTenantAsync or ITenantScope.RunAsync."
        ) { }
}

/// <summary>
/// The tenant does not exist or was retired. The answer is the 403 of a person
/// who is not a member, so a caller that tries ids learns nothing.
/// </summary>
public sealed class TenantUnknownException : TenantAccessException
{
    /// <inheritdoc />
    public override Error? ClientError =>
        Error.Forbidden(
            "Authentication.AccessDenied",
            "The request is not allowed."
        );

    /// <summary>The exception of a tenant that does not exist or was retired.</summary>
    public TenantUnknownException()
        : base("The tenant is unknown.") { }
}

/// <summary>The tenant is suspended. In a request only its members learn it.</summary>
public sealed class TenantSuspendedException : TenantAccessException
{
    /// <inheritdoc />
    public override Error? ClientError =>
        Error.Forbidden("Tenancy.Suspended", "The tenant is suspended.");

    /// <summary>The exception of a suspended tenant.</summary>
    public TenantSuspendedException()
        : base("The tenant is suspended.") { }
}

/// <summary>
/// The tenant cannot be used now, for example because a source of the host did
/// not answer whether the person may use it. The caller may retry.
/// </summary>
public sealed class TenantUnavailableException : TenantAccessException
{
    /// <inheritdoc />
    public override Error? ClientError =>
        new RetryAfterError(
            "Tenancy.Unavailable",
            "The tenant is unavailable; try again later.",
            RetryAfterSeconds!.Value
        );

    /// <inheritdoc />
    public override int? RetryAfterSeconds => 5;

    /// <summary>The exception of a tenant that cannot be used now.</summary>
    public TenantUnavailableException()
        : this(null) { }

    /// <summary>The same exception, with the exception that caused it as InnerException.</summary>
    public TenantUnavailableException(Exception? innerException)
        : base("The tenant is unavailable.", innerException) { }
}
