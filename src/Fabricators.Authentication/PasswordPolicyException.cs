using Fabricators.Application.Security.StrongAuthentication;

namespace Fabricators.Authentication;

/// <summary>
/// Authentication.PasswordPolicy with the check that refused the candidate, so
/// the Foundation routes can give the reason. ClientError is the same
/// Error.Validation as for the plain code; the candidate is never carried.
/// </summary>
public sealed class PasswordPolicyException(
    PasswordPolicyResult result,
    int maximumLength
) : StrongAuthenticationException("Authentication.PasswordPolicy")
{
    public PasswordPolicyResult Result { get; } = result;

    /// <summary>The maximum length the candidate was measured against.</summary>
    public int MaximumLength { get; } = maximumLength;
}
