namespace Tasselli.Kernel.Common;

/// <summary>
/// The If-Match header of a write matches no current version of the resource, so nothing was written. The status is
/// 412; the client reads the resource again before it retries.
/// </summary>
public sealed record PreconditionFailedError : Error
{
    /// <summary>The error code, Precondition.Failed.</summary>
    public const string DefaultCode = "Precondition.Failed";

    public PreconditionFailedError()
        : base(
            DefaultCode,
            "The resource has changed; read it again before writing.",
            ErrorType.Failure
        ) { }
}
