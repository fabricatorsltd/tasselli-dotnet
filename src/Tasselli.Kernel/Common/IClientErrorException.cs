namespace Fabricators.Kernel.Common;

/// <summary>
/// An exception that may carry an error safe to return to the caller. UseFoundationExceptionHandler answers a non-null
/// ClientError with its status and code instead of a 500.
/// </summary>
public interface IClientErrorException
{
    /// <summary>The error to return, or null to treat the exception as unexpected.</summary>
    Error? ClientError { get; }
}
