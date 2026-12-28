namespace Tasselli.Workflows;

/// <summary>What the editor can offer for a kind in a scope, and what a definition may name.</summary>
/// <param name="Key">The key of the kind, such as "ticket".</param>
public sealed record WorkflowKindInfo(string Key)
{
    /// <summary>The languages the host accepts; empty accepts every language.</summary>
    public IReadOnlyList<string> Languages { get; init; } = [];

    /// <summary>The variants that can have a workflow of their own.</summary>
    public IReadOnlyList<WorkflowOption> Variants { get; init; } = [];

    /// <summary>The fields, the custom ones under "custom.".</summary>
    public IReadOnlyList<WorkflowFieldInfo> Fields { get; init; } = [];

    /// <summary>The permissions a transition may ask for.</summary>
    public IReadOnlyList<string> Permissions { get; init; } = [];

    /// <summary>The roles and teams of the scope.</summary>
    public IReadOnlyList<WorkflowOption> Roles { get; init; } = [];

    /// <summary>The marks a state may have.</summary>
    public IReadOnlyList<WorkflowDeclaration> Marks { get; init; } = [];

    /// <summary>The triggers the code reports.</summary>
    public IReadOnlyList<WorkflowDeclaration> Triggers { get; init; } = [];

    /// <summary>The actions of the host.</summary>
    public IReadOnlyList<WorkflowActionInfo> Actions { get; init; } = [];

    /// <summary>The webhook types a transition may publish.</summary>
    public IReadOnlyList<string> Webhooks { get; init; } = [];

    /// <summary>Whether a transition can notify.</summary>
    public bool Notifications { get; init; }

    /// <summary>Whether a transition can send mail to a field of type Address.</summary>
    public bool Mail { get; init; }

    /// <summary>Whether something can happen at the start; not when the database generates the key of the entity.</summary>
    public bool StartEffects { get; init; }

    /// <summary>Whether conditions can be passed with a reason: the host has the audit trail, and it can keep the reason.</summary>
    public bool Overrides { get; init; }

    /// <summary>The most workflows of the kind in the scope.</summary>
    public int MaximumWorkflows { get; init; } =
        WorkflowLimits.DefaultWorkflows;
}

/// <summary>A mark or a trigger that the code declares.</summary>
/// <param name="Key">The key.</param>
/// <param name="Description">What it means.</param>
public sealed record WorkflowDeclaration(string Key, string Description);

/// <summary>A field as the editor sees it.</summary>
/// <param name="Key">The key a definition names, with "custom." for a custom field.</param>
/// <param name="Label">The name shown.</param>
/// <param name="Type">What it holds.</param>
public sealed record WorkflowFieldInfo(
    string Key,
    WorkflowText Label,
    WorkflowFieldType Type
)
{
    /// <summary>The options, for a Choice or Choices.</summary>
    public IReadOnlyList<WorkflowOption> Options { get; init; } = [];

    /// <summary>The operators a condition can use.</summary>
    public IReadOnlyList<string> Operators { get; init; } = [];

    /// <summary>Whether a text may show the value.</summary>
    public bool Texts { get; init; }

    internal static WorkflowFieldInfo From(WorkflowField field, bool custom)
    {
        ArgumentNullException.ThrowIfNull(field);
        if (!WorkflowKeys.IsKey(field.Key))
        {
            throw new InvalidOperationException(
                "The key of a workflow field has 1 to 64 letters, digits, '-' or '_'."
            );
        }
        // A rule on persons reads what was loaded, and a mail goes only to an address the host declared. A custom
        // field can promise neither.
        if (
            custom
            && field.Type
                is WorkflowFieldType.Person
                    or WorkflowFieldType.Address
        )
        {
            throw new InvalidOperationException(
                "The custom field '"
                    + field.Key
                    + "' cannot hold a person or an address."
            );
        }
        bool words =
            field.Type != WorkflowFieldType.YesNo
            || field.Options.Any(option => option.Key == WorkflowKeys.Yes)
                && field.Options.Any(option => option.Key == WorkflowKeys.No);
        return new WorkflowFieldInfo(
            custom ? WorkflowKeys.CustomPrefix + field.Key : field.Key,
            field.Label,
            field.Type
        )
        {
            Options = field.Options,
            Operators = WorkflowOperators.Names(field.Type),
            Texts =
                !field.ConditionsOnly
                && field.Type != WorkflowFieldType.Person
                && words,
        };
    }
}

/// <summary>An action of the host.</summary>
/// <param name="Key">The key.</param>
/// <param name="Description">What it does.</param>
/// <param name="Permission">The permission it asks for at every move, or null.</param>
public sealed record WorkflowActionInfo(
    string Key,
    string Description,
    string? Permission
)
{
    /// <summary>What the administrator chooses.</summary>
    public IReadOnlyList<WorkflowParameterInfo> Parameters { get; init; } = [];
}

/// <summary>A choice that an action needs.</summary>
/// <param name="Key">The key.</param>
/// <param name="Label">The name shown.</param>
/// <param name="Options">The options.</param>
public sealed record WorkflowParameterInfo(
    string Key,
    WorkflowText Label,
    IReadOnlyList<WorkflowOption> Options
);
