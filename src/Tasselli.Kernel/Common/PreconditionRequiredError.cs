namespace Tasselli.Kernel.Common;

/// <summary>
/// A conditional write arrived without the If-Match header the endpoint requires, so nothing was written. The status
/// is 428; the client reads the resource and sends its ETag.
/// </summary>
public sealed record PreconditionRequiredError : Error
{
    /// <summary>The error code, Precondition.Required.</summary>
    public const string DefaultCode = "Precondition.Required";

    public PreconditionRequiredError()
        : base(
            DefaultCode,
            "This write needs an If-Match header.",
            ErrorType.Failure
        ) { }
}
