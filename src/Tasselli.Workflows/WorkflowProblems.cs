namespace Tasselli.Workflows;

/// <summary>One problem of a definition. A draft with problems can be saved, not published.</summary>
/// <param name="Code">One of WorkflowProblems.</param>
/// <param name="Path">The JSON path of the place, such as "$.transitions[0].when.all[1].value".</param>
/// <param name="Description">What is wrong, in English, for a developer; an editor shows a text of its own for the code.</param>
public sealed record WorkflowProblem(
    string Code,
    string Path,
    string Description
)
{
    /// <summary>The limit that was passed, with TooLong, TooMany, TooDeep and TooLarge.</summary>
    public int? Max { get; init; }
}

/// <summary>Codes of the problems of a definition.</summary>
public static class WorkflowProblems
{
    /// <summary>The JSON cannot be read there: another form than expected, or a member that is unknown or given twice. Nothing after it was checked.</summary>
    public const string Malformed = "Workflows.Problem.Malformed";

    /// <summary>The definition has too many bytes.</summary>
    public const string TooLarge = "Workflows.Problem.TooLarge";

    /// <summary>Something required is missing or empty.</summary>
    public const string Missing = "Workflows.Problem.Missing";

    /// <summary>A key has a character or a length that is not allowed.</summary>
    public const string InvalidKey = "Workflows.Problem.InvalidKey";

    /// <summary>The same key is given twice. For states and languages, upper and lower case are the same.</summary>
    public const string Duplicate = "Workflows.Problem.Duplicate";

    /// <summary>An entry has none of its possible members, or more than one.</summary>
    public const string InvalidEntry = "Workflows.Problem.InvalidEntry";

    /// <summary>A list has too many entries.</summary>
    public const string TooMany = "Workflows.Problem.TooMany";

    /// <summary>The groups of conditions go too deep.</summary>
    public const string TooDeep = "Workflows.Problem.TooDeep";

    /// <summary>A text is too long.</summary>
    public const string TooLong = "Workflows.Problem.TooLong";

    /// <summary>A text has a character that would be left out, such as a tab or one that turns the direction of the text.</summary>
    public const string InvalidText = "Workflows.Problem.InvalidText";

    /// <summary>A brace in a text neither forms a placeholder such as {subject} nor is doubled.</summary>
    public const string InvalidPlaceholder =
        "Workflows.Problem.InvalidPlaceholder";

    /// <summary>The host does not accept the language, or the definition does not list it.</summary>
    public const string UnknownLanguage = "Workflows.Problem.UnknownLanguage";

    /// <summary>A category other than to-do, in-progress and done.</summary>
    public const string UnknownCategory = "Workflows.Problem.UnknownCategory";

    /// <summary>The kind does not declare the mark.</summary>
    public const string UnknownMark = "Workflows.Problem.UnknownMark";

    /// <summary>No state has this key.</summary>
    public const string UnknownState = "Workflows.Problem.UnknownState";

    /// <summary>A transition leads to one of the states it starts from.</summary>
    public const string SameState = "Workflows.Problem.SameState";

    /// <summary>The start leads to a retired state.</summary>
    public const string RetiredState = "Workflows.Problem.RetiredState";

    /// <summary>A published state is missing: it can be retired, not removed.</summary>
    public const string RemovedState = "Workflows.Problem.RemovedState";

    /// <summary>A transition has neither who nor trigger, so nothing can make it.</summary>
    public const string NobodyCan = "Workflows.Problem.NobodyCan";

    /// <summary>Conditions can be passed with a reason, and the host has no audit trail to keep it: AddTasselliAuditTrail is missing, or the audit protects or excludes the state and there is no ISecretProtector.</summary>
    public const string AuditRequired = "Workflows.Problem.AuditRequired";

    /// <summary>The kind does not declare the permission.</summary>
    public const string UnknownPermission =
        "Workflows.Problem.UnknownPermission";

    /// <summary>The host has no such role.</summary>
    public const string UnknownRole = "Workflows.Problem.UnknownRole";

    /// <summary>The kind does not declare the trigger.</summary>
    public const string UnknownTrigger = "Workflows.Problem.UnknownTrigger";

    /// <summary>The kind has no such field.</summary>
    public const string UnknownField = "Workflows.Problem.UnknownField";

    /// <summary>The field cannot be used in this place: a person or an address is needed, or its value may not be in a text.</summary>
    public const string WrongField = "Workflows.Problem.WrongField";

    /// <summary>The operator does not exist, or not for this type of field.</summary>
    public const string UnknownOperator = "Workflows.Problem.UnknownOperator";

    /// <summary>The value does not fit the operator and the field.</summary>
    public const string InvalidValue = "Workflows.Problem.InvalidValue";

    /// <summary>The field or the parameter has no such option.</summary>
    public const string UnknownOption = "Workflows.Problem.UnknownOption";

    /// <summary>The kind does not offer this effect, or not in this place.</summary>
    public const string NotOffered = "Workflows.Problem.NotOffered";

    /// <summary>The kind does not declare the action.</summary>
    public const string UnknownAction = "Workflows.Problem.UnknownAction";

    /// <summary>The action has no such parameter.</summary>
    public const string UnknownParameter = "Workflows.Problem.UnknownParameter";
}

// Collects problems; creates nothing while there is none.
internal sealed class WorkflowProblemList
{
    private const int Maximum = 100;

    private List<WorkflowProblem>? _problems;

    public int Count => _problems?.Count ?? 0;

    public IReadOnlyList<WorkflowProblem> Items => _problems ?? [];

    public void Add(
        string code,
        string path,
        string description,
        int? max = null
    )
    {
        _problems ??= [];
        if (_problems.Count < Maximum)
        {
            _problems.Add(new(code, path, description) { Max = max });
        }
    }
}
