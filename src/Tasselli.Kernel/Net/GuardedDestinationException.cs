namespace Tasselli.Kernel.Net;

/// <summary>
/// Every refusal of a guarded client. The message is the same for all; Reason is for the caller's code and
/// logs, never for a tenant, or the client tells which internal names and addresses exist.
/// </summary>
public sealed class GuardedDestinationException : HttpRequestException
{
    /// <summary>Why the request was refused.</summary>
    public GuardedRefusal Reason { get; }

    internal GuardedDestinationException(GuardedRefusal reason)
        : base("The outbound request was refused.") => Reason = reason;
}
