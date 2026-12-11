using System.Collections.Immutable;

namespace Tasselli.Authentication.ActionConfirmation;

/// <summary>One resource an action touches: a kind of 1 to 64 of [a-z0-9.-] and an id of 1 to 128 characters.</summary>
public sealed record ActionTarget(string Kind, string Id);

/// <summary>What the product says an action does: 1 to 100 targets and a typed payload of the significant inputs.</summary>
public sealed record ActionRequest(
    ImmutableArray<ActionTarget> Targets,
    ActionPayload Payload
);

/// <summary>The current state of one target: a concurrency version of 1 to 64 characters and a display name of 1 to 200 characters of plain text.</summary>
public sealed record ActionTargetState(string Version, string DisplayName);

/// <summary>The resolved state of an action, one entry per target in the order of the request.</summary>
public sealed record ActionState(ImmutableArray<ActionTargetState> Targets)
{
    /// <summary>The admitted tenant, at most 128 characters; null when the product has none.</summary>
    public string? TenantId { get; init; }

    /// <summary>The phrase the person must type, 1 to 200 characters of plain text; set only for a custom phrase.</summary>
    public string? Phrase { get; init; }
}

// Records returned by product delegates are validated by the caller through
// these methods, never at construction: a record can be built with "with" or
// default(ImmutableArray) and must still be checked before it is hashed.
internal static class ActionRules
{
    internal const int MaximumTargets = 100;

    internal static bool IsValid(ActionRequest? request) =>
        request is { Payload: not null }
        && !request.Targets.IsDefault
        && request.Targets.Length is >= 1 and <= MaximumTargets
        && request.Targets.All(IsValid);

    internal static bool IsValid(ActionTarget? target) =>
        target is not null
        && IsKind(target.Kind)
        && IsText(target.Id, 128, plain: false);

    internal static bool IsValid(ActionState? state, int targetCount) =>
        state is not null
        && !state.Targets.IsDefault
        && state.Targets.Length == targetCount
        && state.Targets.All(IsValid)
        && (state.TenantId is null || IsText(state.TenantId, 128, plain: false))
        && (state.Phrase is null || IsText(state.Phrase, 200, plain: true));

    internal static bool IsValid(ActionTargetState? target) =>
        target is not null
        && IsText(target.Version, 64, plain: false)
        && IsText(target.DisplayName, 200, plain: true);

    internal static bool IsKind(string? value) =>
        value is { Length: >= 1 and <= 64 }
        && value.All(c =>
            c is >= 'a' and <= 'z' or >= '0' and <= '9' or '.' or '-'
        );

    // 1 to maximum characters of valid UTF-16. Plain text also refuses
    // control characters and text that is only whitespace.
    internal static bool IsText(string? value, int maximum, bool plain) =>
        value is not null
        && value.Length >= 1
        && value.Length <= maximum
        && CanonicalJson.IsValidUtf16(value)
        && (
            !plain
            || !string.IsNullOrWhiteSpace(value) && !value.Any(char.IsControl)
        );
}
