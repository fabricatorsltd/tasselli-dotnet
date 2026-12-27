namespace Tasselli.Workflows;

/// <summary>What a field holds, and so which operators a condition on it can use.</summary>
public enum WorkflowFieldType
{
    /// <summary>A text.</summary>
    Text = 0,

    /// <summary>An integer or a decimal.</summary>
    Number = 1,

    /// <summary>A yes or a no.</summary>
    YesNo = 2,

    /// <summary>A day without a time.</summary>
    Date = 3,

    /// <summary>A point in time.</summary>
    Instant = 4,

    /// <summary>One of the options.</summary>
    Choice = 5,

    /// <summary>Some of the options.</summary>
    Choices = 6,

    /// <summary>One or more persons.</summary>
    Person = 7,

    /// <summary>A mail address.</summary>
    Address = 8,
}

/// <summary>Something an administrator can choose.</summary>
/// <param name="Key">The key that a definition stores; it never changes.</param>
/// <param name="Label">The name shown.</param>
public sealed record WorkflowOption(string Key, WorkflowText Label);

/// <summary>A field that conditions and texts can read.</summary>
/// <param name="Key">1 to 64 letters, digits, '-' or '_'; it never changes.</param>
/// <param name="Label">The name shown.</param>
/// <param name="Type">What it holds.</param>
public sealed record WorkflowField(
    string Key,
    WorkflowText Label,
    WorkflowFieldType Type
)
{
    /// <summary>The options of a Choice or Choices; for a YesNo, the words for the keys "yes" and "no" in a text.</summary>
    public IReadOnlyList<WorkflowOption> Options { get; init; } = [];

    /// <summary>Keeps the value out of every text.</summary>
    public bool ConditionsOnly { get; init; }
}
