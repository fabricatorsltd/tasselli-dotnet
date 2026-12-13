namespace Tasselli.Kernel.Common;

/// <summary>
/// The access policy could not be evaluated, so the request is refused and nothing is revoked: the tenant zone store
/// or a zone source cannot be read, a country resolution failed, or the gate feature is missing. The status is 503;
/// the client retries.
/// </summary>
public sealed record AccessPolicyUnavailableError : Error
{
    /// <summary>The error code, Authentication.AccessPolicyUnavailable.</summary>
    public const string DefaultCode = "Authentication.AccessPolicyUnavailable";

    public AccessPolicyUnavailableError()
        : base(
            DefaultCode,
            "The access policy is unavailable; try again later.",
            ErrorType.Failure
        ) { }
}
