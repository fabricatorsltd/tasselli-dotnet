using Tasselli.Application.Notifications;

namespace Tasselli.Workflows;

/// <summary>The limits of a workflow.</summary>
public static class WorkflowLimits
{
    /// <summary>The workflows of one kind in one scope, unless the host raises it.</summary>
    public const int DefaultWorkflows = 64;

    /// <summary>The most workflows of one kind in one scope that a host can allow.</summary>
    public const int MaximumWorkflows = 512;

    /// <summary>The longest key of a state, a transition or a field.</summary>
    public const int MaximumKeyLength = 64;

    /// <summary>The largest definition, in UTF-8 bytes.</summary>
    public const int MaximumBytes = 256 * 1024;

    /// <summary>The most languages of a workflow.</summary>
    public const int MaximumLanguages = 16;

    /// <summary>The most states of a workflow, without the retired ones.</summary>
    public const int MaximumStates = 64;

    /// <summary>The most transitions of a workflow.</summary>
    public const int MaximumTransitions = 256;

    /// <summary>The most entries that say who may make a transition, and the most that say who may pass its conditions.</summary>
    public const int MaximumWho = 20;

    /// <summary>The most conditions of a transition.</summary>
    public const int MaximumConditions = 20;

    /// <summary>How deep the groups of conditions go.</summary>
    public const int MaximumLevels = 3;

    /// <summary>The most options one condition names.</summary>
    public const int MaximumOptions = 256;

    /// <summary>The most things that happen after a transition.</summary>
    public const int MaximumEffects = 10;

    /// <summary>The most recipients of one notification.</summary>
    public const int MaximumRecipients = 20;

    /// <summary>The longest name of a state or transition, and the longest title.</summary>
    public const int MaximumTitleLength = NotificationKeys.MaximumTitleLength;

    /// <summary>The longest text and the longest message.</summary>
    public const int MaximumTextLength = NotificationKeys.MaximumTextLength;

    /// <summary>The longest reason of a person who passes conditions, without the white space around it.</summary>
    public const int MaximumReasonLength = 1000;
}

internal static class WorkflowKeys
{
    // Of a stored draft, so that it can be read and written again whatever it holds. A valid one needs about half.
    public const int MaximumDepth = 32;

    public const string CustomPrefix = "custom.";
    public const string MoveFrom = "move.from";
    public const string MoveTo = "move.to";
    public const string Yes = "yes";
    public const string No = "no";

    private static readonly System.Buffers.SearchValues<char> Characters =
        System.Buffers.SearchValues.Create(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        );

    public static bool IsKey(string? value) =>
        value is { Length: > 0 and <= WorkflowLimits.MaximumKeyLength }
        && !value.AsSpan().ContainsAnyExcept(Characters);
}
