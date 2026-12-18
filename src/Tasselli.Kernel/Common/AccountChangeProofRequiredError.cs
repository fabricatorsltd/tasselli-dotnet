namespace Tasselli.Kernel.Common;

/// <summary>
/// An account change refused until the person proves a factor for it: a 401 that names the level the proof must reach
/// and the step-up methods that can give one on this client, so a client knows which step-up to begin with the
/// accountChange purpose.
/// </summary>
public sealed record AccountChangeProofRequiredError : Error
{
    public const string DefaultCode =
        "Authentication.AccountChangeProofRequired";

    public AccountChangeProofRequiredError(
        string level,
        IReadOnlyList<string> methods
    )
        : base(
            DefaultCode,
            "Confirm it is you to change your account.",
            ErrorType.Unauthorized
        )
    {
        Level = level;
        Methods = methods;
    }

    /// <summary>The level the proof must reach as a camel-case string.</summary>
    public string Level { get; }

    /// <summary>The step-up methods that can reach the level on this client.</summary>
    public IReadOnlyList<string> Methods { get; }
}
