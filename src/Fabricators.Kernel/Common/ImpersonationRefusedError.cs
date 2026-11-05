namespace Fabricators.Kernel.Common;

/// <summary>
/// An action refused because the caller is impersonating the subject user. A 409 that names the refused action and
/// whether the subject could have done it: <c>true</c> when every check of the subject's own request passed,
/// <c>null</c> when nothing could be checked.
/// </summary>
public sealed record ImpersonationRefusedError : Error
{
    public const string DefaultCode = "Impersonation.ActorRefused";

    public ImpersonationRefusedError(string action, bool? subjectAllowed)
        : base(DefaultCode, "Not available while impersonating: the user has to do this from their own account.", ErrorType.Conflict)
    {
        Action = action;
        SubjectAllowed = subjectAllowed;
    }

    /// <summary>The product-defined name of the refused action.</summary>
    public string Action { get; }

    /// <summary>True when the subject could do it; null when it could not be checked.</summary>
    public bool? SubjectAllowed { get; }
}
