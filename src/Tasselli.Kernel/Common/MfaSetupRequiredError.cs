namespace Tasselli.Kernel.Common;

/// <summary>
/// A second factor must be set up, and the only factor the subject could use is a device key that belongs to another
/// native client. A 403 that says so with <c>factorElsewhere: true</c>, so a client can send the person to the app
/// instead of offering an enrollment that cannot succeed here. Every other refusal with this code stays a plain error.
/// </summary>
public sealed record MfaSetupRequiredError : Error
{
    public const string DefaultCode = "Authentication.MfaSetupRequired";

    public MfaSetupRequiredError(bool factorElsewhere)
        : base(
            DefaultCode,
            "A second factor must be set up.",
            ErrorType.Forbidden
        )
    {
        FactorElsewhere = factorElsewhere;
    }

    /// <summary>True when the subject's factor is a device key of another client; names no client, device or key.</summary>
    public bool FactorElsewhere { get; }
}
