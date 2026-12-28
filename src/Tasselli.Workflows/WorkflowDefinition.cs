namespace Tasselli.Workflows;

// A definition that was read once and is then only asked. It knows nothing of the kind, whose fields and options can
// change while the definition stays the same.
internal sealed class WorkflowDefinition
{
    private readonly Dictionary<string, WorkflowStateNode> _states = new(
        StringComparer.Ordinal
    );
    private readonly Dictionary<string, WorkflowTransition> _transitions = new(
        StringComparer.Ordinal
    );

    public IReadOnlyList<string> Languages { get; }

    public IReadOnlyList<string> LanguagePaths { get; }

    // The state of a new entity.
    public string Start { get; }

    public IReadOnlyList<WorkflowEffect> StartEffects { get; }

    public IReadOnlyList<string> StartEffectFields { get; }

    // In the order of the administrator, the retired ones too.
    public IReadOnlyList<WorkflowStateNode> States { get; }

    public IReadOnlyList<WorkflowTransition> Transitions { get; }

    public WorkflowDefinition(
        IReadOnlyList<string> languages,
        IReadOnlyList<string> languagePaths,
        string start,
        IReadOnlyList<WorkflowEffect> startEffects,
        IReadOnlyList<WorkflowStateNode> states,
        IReadOnlyList<WorkflowTransition> transitions
    )
    {
        Languages = languages;
        LanguagePaths = languagePaths;
        Start = start;
        StartEffects = startEffects;
        StartEffectFields = WorkflowEffect.ReadFields(startEffects);
        States = states;
        Transitions = transitions;
        foreach (WorkflowStateNode state in states)
        {
            _states.TryAdd(state.Key, state);
        }
        foreach (WorkflowTransition transition in transitions)
        {
            _transitions.TryAdd(transition.Key, transition);
        }
    }

    // Reads a stored version. One that cannot be read, such as one written by a later release, refuses every move.
    public static WorkflowDefinition Load(string json) =>
        WorkflowReader.Read(json, new WorkflowProblemList())
        ?? throw new WorkflowException(WorkflowErrors.Broken);

    public WorkflowStateNode? State(string? key) =>
        key is not null
        && _states.TryGetValue(key, out WorkflowStateNode? state)
            ? state
            : null;

    public WorkflowTransition? Transition(string key) =>
        _transitions.TryGetValue(key, out WorkflowTransition? transition)
            ? transition
            : null;

    // Whether the transition leaves this state for one that can be entered. Nothing leaves a state the workflow lacks.
    public bool Leads(WorkflowTransition transition, string state) =>
        _states.ContainsKey(state)
        && transition.StartsFrom(state)
        && State(transition.To) is { Retired: false };
}

internal sealed record WorkflowStateNode(
    string Key,
    WorkflowText Label,
    WorkflowCategory Category,
    IReadOnlyList<string> Marks,
    IReadOnlyList<string> MarkPaths,
    bool Retired,
    string Path
)
{
    public WorkflowState ToState(string? language) =>
        new(Key, Label.In(language), Category, Marks, Retired);
}

internal sealed class WorkflowTransition
{
    public required string Path { get; init; }

    public required string Key { get; init; }

    public required WorkflowText Label { get; init; }

    // Null for every state but the destination.
    public required IReadOnlySet<string>? From { get; init; }

    public required string To { get; init; }

    public required IReadOnlyList<WorkflowWho> Who { get; init; }

    public required string? Trigger { get; init; }

    public required WorkflowRule? When { get; init; }

    // Who may pass the conditions with a reason; empty when nobody may.
    public required IReadOnlyList<WorkflowWho> Override { get; init; }

    public required WorkflowText? Message { get; init; }

    public required IReadOnlyList<WorkflowEffect> Effects { get; init; }

    // What has to be read for who, for the override, for when, and for the recipients and texts of the effects, each
    // field once.
    public required IReadOnlyList<string> WhoFields { get; init; }

    public required IReadOnlyList<string> OverrideFields { get; init; }

    public required IReadOnlyList<string> ConditionFields { get; init; }

    public required IReadOnlyList<string> EffectFields { get; init; }

    public bool StartsFrom(string state) =>
        state != To && (From is null || From.Contains(state));
}

internal enum WorkflowWhoKind
{
    Everyone,
    Person,
    Permission,
    Role,
}

// The authority is what the audit says admitted the move.
internal sealed record WorkflowWho(
    WorkflowWhoKind Kind,
    string Key,
    string Authority,
    string Path
);

internal abstract record WorkflowRule;

internal sealed record WorkflowGroup(
    bool All,
    IReadOnlyList<WorkflowRule> Rules,
    string Path
) : WorkflowRule;

internal sealed record WorkflowCondition(
    string Field,
    WorkflowOperator Operator,
    WorkflowOperand Operand,
    string Path
) : WorkflowRule;

internal abstract record WorkflowEffect(string Path)
{
    public static IReadOnlyList<string> ReadFields(
        IReadOnlyList<WorkflowEffect> effects
    ) =>
        [
            .. effects
                .SelectMany<WorkflowEffect, string>(effect =>
                    effect switch
                    {
                        WorkflowNotify notify =>
                        [
                            .. notify
                                .To.Where(recipient => !recipient.IsRole)
                                .Select(recipient => recipient.Key),
                            .. notify.Title.Fields,
                            .. notify.Text.Fields,
                        ],
                        WorkflowMail mail =>
                        [
                            mail.To,
                            .. mail.Title.Fields,
                            .. mail.Text.Fields,
                        ],
                        _ => [],
                    }
                )
                .Distinct(StringComparer.Ordinal),
        ];
}

internal sealed record WorkflowNotify(
    IReadOnlyList<WorkflowRecipient> To,
    WorkflowTemplate Title,
    WorkflowTemplate Text,
    string Path
) : WorkflowEffect(Path);

// A person field, or a role.
internal sealed record WorkflowRecipient(bool IsRole, string Key, string Path);

internal sealed record WorkflowMail(
    string To,
    WorkflowTemplate Title,
    WorkflowTemplate Text,
    string Path
) : WorkflowEffect(Path);

internal sealed record WorkflowWebhook(string Type, string Path)
    : WorkflowEffect(Path);

internal sealed record WorkflowActionCall(
    string Key,
    IReadOnlyDictionary<string, string> Parameters,
    string Path
) : WorkflowEffect(Path);
