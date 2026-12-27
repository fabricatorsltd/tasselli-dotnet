namespace Tasselli.Workflows;

/// <summary>What a state means to the code, whatever its name.</summary>
public enum WorkflowCategory
{
    /// <summary>Nobody works on it yet.</summary>
    ToDo = 0,

    /// <summary>Someone works on it, or it waits for something.</summary>
    InProgress = 1,

    /// <summary>It is finished.</summary>
    Done = 2,
}

/// <summary>A state of a workflow, with its name in one language.</summary>
/// <param name="Key">The key, which the entity stores.</param>
/// <param name="Label">The name shown.</param>
/// <param name="Category">What it means.</param>
/// <param name="Marks">The marks of the kind that the administrator put on it.</param>
/// <param name="Retired">Whether nothing enters it any more.</param>
public sealed record WorkflowState(
    string Key,
    string Label,
    WorkflowCategory Category,
    IReadOnlyList<string> Marks,
    bool Retired
);
