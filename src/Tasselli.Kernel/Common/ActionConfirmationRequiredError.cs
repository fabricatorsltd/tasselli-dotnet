namespace Tasselli.Kernel.Common;

/// <summary>
/// A write refused until the person confirms it, returned as a 403 with a challenge: what is being confirmed, the
/// phrase to type and the fresh authentication to prove, when the action asks for them. Reuses
/// <see cref="ErrorType.RequireAuthConfirmation"/>.
/// </summary>
public sealed record ActionConfirmationRequiredError : Error
{
    public const string DefaultCode =
        "Authentication.ActionConfirmationRequired";

    public ActionConfirmationRequiredError(
        string challengeId,
        string action,
        string reason,
        ActionConfirmationResource resource,
        int count,
        ActionConfirmationPhrase? phrase,
        ActionConfirmationAssurance? assurance,
        IReadOnlyList<string> methods,
        int attemptsLeft,
        DateTimeOffset expiresAt
    )
        : base(
            DefaultCode,
            "This action needs confirmation.",
            ErrorType.RequireAuthConfirmation
        )
    {
        ChallengeId = challengeId;
        Action = action;
        Reason = reason;
        Resource = resource;
        Count = count;
        Phrase = phrase;
        Assurance = assurance;
        Methods = methods;
        AttemptsLeft = attemptsLeft;
        ExpiresAt = expiresAt;
    }

    /// <summary>The identifier of the challenge, sent back to the verification endpoint.</summary>
    public string ChallengeId { get; }

    /// <summary>The product-defined name of the action to confirm.</summary>
    public string Action { get; }

    /// <summary>Why the challenge was issued: required, expired, changed or stale.</summary>
    public string Reason { get; }

    /// <summary>The first resource the action applies to.</summary>
    public ActionConfirmationResource Resource { get; }

    /// <summary>The number of resources the action applies to.</summary>
    public int Count { get; }

    /// <summary>The phrase to type; null when the action asks for none.</summary>
    public ActionConfirmationPhrase? Phrase { get; }

    /// <summary>The fresh authentication to prove; null when the action asks for none.</summary>
    public ActionConfirmationAssurance? Assurance { get; }

    /// <summary>The step-up methods that meet the assurance for this account.</summary>
    public IReadOnlyList<string> Methods { get; }

    /// <summary>The phrase mismatches left before the challenge locks.</summary>
    public int AttemptsLeft { get; }

    /// <summary>When the challenge stops being accepted.</summary>
    public DateTimeOffset ExpiresAt { get; }
}

/// <summary>The resource named by an action confirmation challenge.</summary>
public sealed record ActionConfirmationResource
{
    public ActionConfirmationResource(string kind, string displayName)
    {
        Kind = kind;
        DisplayName = displayName;
    }

    /// <summary>The product-defined kind of the resource.</summary>
    public string Kind { get; }

    /// <summary>The name shown to the person.</summary>
    public string DisplayName { get; }
}

/// <summary>The phrase a person types to confirm an action.</summary>
public sealed record ActionConfirmationPhrase
{
    public ActionConfirmationPhrase(string text, bool caseSensitive)
    {
        Text = text;
        CaseSensitive = caseSensitive;
    }

    /// <summary>The phrase to type.</summary>
    public string Text { get; }

    /// <summary>True when the comparison respects case.</summary>
    public bool CaseSensitive { get; }
}

/// <summary>The fresh authentication an action asks for.</summary>
public sealed record ActionConfirmationAssurance
{
    public ActionConfirmationAssurance(string level, int maximumAgeSeconds)
    {
        Level = level;
        MaximumAgeSeconds = maximumAgeSeconds;
    }

    /// <summary>The required level as a camel-case string.</summary>
    public string Level { get; }

    /// <summary>The oldest accepted authentication, in seconds.</summary>
    public int MaximumAgeSeconds { get; }
}
