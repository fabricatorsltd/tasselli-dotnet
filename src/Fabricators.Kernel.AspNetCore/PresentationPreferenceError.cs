namespace Fabricators.Kernel.AspNetCore;

public enum PresentationPreferenceErrorKind
{
    Malformed,
    Unsupported,
}

/// <summary>Safe error metadata; never contains the rejected header value.</summary>
public sealed record PresentationPreferenceError(
    PresentationPreferenceErrorKind Kind,
    string HeaderName
);

internal sealed class InvalidPresentationPreferenceException(
    PresentationPreferenceError error
) : ArgumentException("Invalid presentation preferences.")
{
    public PresentationPreferenceError Error { get; } = error;
}
