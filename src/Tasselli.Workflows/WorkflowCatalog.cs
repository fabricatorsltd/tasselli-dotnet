using System.Collections.Frozen;

namespace Tasselli.Workflows;

// What a scope adds to a kind. For what the code declares it brings the options and nothing else: the type of a field,
// whether a text may show it and the permission of an action stay as declared.
internal sealed record WorkflowScopeInfo
{
    public IReadOnlyList<WorkflowField> CustomFields { get; init; } = [];

    // By the key of the field.
    public IReadOnlyDictionary<
        string,
        IReadOnlyList<WorkflowOption>
    > FieldOptions { get; init; } =
        FrozenDictionary<string, IReadOnlyList<WorkflowOption>>.Empty;

    public IReadOnlyDictionary<
        (string Action, string Parameter),
        IReadOnlyList<WorkflowOption>
    > ParameterOptions { get; init; } =
        FrozenDictionary<(string, string), IReadOnlyList<WorkflowOption>>.Empty;

    public IReadOnlyList<WorkflowOption> Variants { get; init; } = [];

    // For the editor. A move needs none: a role that was deleted is held by nobody.
    public IReadOnlyList<WorkflowOption> Roles { get; init; } = [];
}

// What a definition may name, for the check of a draft and again at each move.
internal sealed class WorkflowCatalog
{
    private readonly WorkflowKindInfo _kind;
    private readonly WorkflowScopeInfo? _scope;
    private readonly FrozenDictionary<string, WorkflowFieldInfo> _fields;
    private readonly FrozenDictionary<string, WorkflowActionInfo> _actions;
    private readonly FrozenSet<string> _permissions;
    private readonly FrozenSet<string> _marks;
    private readonly FrozenSet<string> _triggers;
    private readonly FrozenSet<string> _webhooks;
    private readonly Dictionary<string, WorkflowFieldInfo>? _scopeFields;
    private readonly Dictionary<string, WorkflowActionInfo>? _scopeActions;
    private readonly FrozenDictionary<string, WorkflowOptionIndex> _options;
    private readonly FrozenDictionary<
        (string Action, string Parameter),
        WorkflowOptionIndex
    > _parameters;
    private readonly Dictionary<string, WorkflowOptionIndex>? _scopeOptions;
    private readonly Dictionary<
        (string Action, string Parameter),
        WorkflowOptionIndex
    >? _scopeParameters;

    public string Kind => _kind.Key;

    public bool Notifications => _kind.Notifications;

    public bool Mail => _kind.Mail;

    public bool StartEffects => _kind.StartEffects;

    public bool Overrides => _kind.Overrides;

    // What the code declares, the same for every scope: kept for the life of the process.
    public WorkflowCatalog(WorkflowKindInfo kind)
    {
        ArgumentNullException.ThrowIfNull(kind);
        _kind = kind;
        _fields = kind.Fields.ToFrozenDictionary(
            field => field.Key,
            StringComparer.Ordinal
        );
        _actions = kind.Actions.ToFrozenDictionary(
            action => action.Key,
            StringComparer.Ordinal
        );
        _permissions = kind.Permissions.ToFrozenSet(StringComparer.Ordinal);
        _marks = kind
            .Marks.Select(mark => mark.Key)
            .ToFrozenSet(StringComparer.Ordinal);
        _triggers = kind
            .Triggers.Select(trigger => trigger.Key)
            .ToFrozenSet(StringComparer.Ordinal);
        _webhooks = kind.Webhooks.ToFrozenSet(StringComparer.Ordinal);
        _options = kind
            .Fields.Where(field => field.Options.Count > 0)
            .ToFrozenDictionary(
                field => field.Key,
                field => new WorkflowOptionIndex(field.Options, field.Key),
                StringComparer.Ordinal
            );
        _parameters = kind
            .Actions.SelectMany(action =>
                action.Parameters.Select(item => (action.Key, item))
            )
            .ToFrozenDictionary(
                pair => (pair.Key, pair.item.Key),
                pair => new WorkflowOptionIndex(
                    pair.item.Options,
                    pair.item.Key
                )
            );
    }

    private WorkflowCatalog(WorkflowCatalog declared, WorkflowScopeInfo scope)
    {
        _kind = declared._kind;
        _fields = declared._fields;
        _actions = declared._actions;
        _permissions = declared._permissions;
        _marks = declared._marks;
        _triggers = declared._triggers;
        _webhooks = declared._webhooks;
        _options = declared._options;
        _parameters = declared._parameters;
        _scope = scope;
        if (scope.FieldOptions.Count + scope.CustomFields.Count > 0)
        {
            _scopeFields = new(StringComparer.Ordinal);
            _scopeOptions = new(StringComparer.Ordinal);
        }
        foreach (
            (
                string key,
                IReadOnlyList<WorkflowOption> options
            ) in scope.FieldOptions
        )
        {
            WorkflowFieldInfo field = _fields.GetValueOrDefault(key)
                ?? throw Undeclared(key);
            _scopeFields!.Add(key, field with { Options = options });
            _scopeOptions!.Add(key, new WorkflowOptionIndex(options, key));
        }
        foreach (WorkflowField custom in scope.CustomFields)
        {
            var field = WorkflowFieldInfo.From(custom, custom: true);
            if (!_scopeFields!.TryAdd(field.Key, field))
            {
                throw new InvalidOperationException(
                    "The workflow field '" + field.Key + "' is given twice."
                );
            }
            _scopeOptions!.Add(
                field.Key,
                new WorkflowOptionIndex(field.Options, field.Key)
            );
        }
        if (scope.ParameterOptions.Count > 0)
        {
            _scopeActions = ReadActions(scope);
            _scopeParameters = scope.ParameterOptions.ToDictionary(
                pair => pair.Key,
                pair => new WorkflowOptionIndex(pair.Value, pair.Key.Parameter)
            );
        }
    }

    public WorkflowCatalog In(WorkflowScopeInfo scope) => new(this, scope);

    public WorkflowKindInfo ToInfo() =>
        _scope is null
            ? _kind
            : _kind with
            {
                Fields =
                [
                    .. _kind.Fields.Select(field => Field(field.Key)!),
                    .. _scope.CustomFields.Select(field =>
                        Field(WorkflowKeys.CustomPrefix + field.Key)!
                    ),
                ],
                Actions = [.. _kind.Actions.Select(item => Action(item.Key)!)],
                Variants = _scope.Variants,
                Roles = _scope.Roles,
            };

    public WorkflowFieldInfo? Field(string key) =>
        _scopeFields is not null
        && _scopeFields.TryGetValue(key, out WorkflowFieldInfo? field)
            ? field
            : _fields.GetValueOrDefault(key);

    public WorkflowActionInfo? Action(string key) =>
        _scopeActions is not null
        && _scopeActions.TryGetValue(key, out WorkflowActionInfo? action)
            ? action
            : _actions.GetValueOrDefault(key);

    public WorkflowOptionIndex Options(string field) =>
        _scopeOptions is not null
        && _scopeOptions.TryGetValue(field, out WorkflowOptionIndex? options)
            ? options
            : _options.GetValueOrDefault(field, WorkflowOptionIndex.None);

    public WorkflowOptionIndex Options(string action, string parameter) =>
        _scopeParameters is not null
        && _scopeParameters.TryGetValue(
            (action, parameter),
            out WorkflowOptionIndex? options
        )
            ? options
            : _parameters.GetValueOrDefault(
                (action, parameter),
                WorkflowOptionIndex.None
            );

    public bool HasPermission(string id) => _permissions.Contains(id);

    public bool HasMark(string key) => _marks.Contains(key);

    public bool HasTrigger(string key) => _triggers.Contains(key);

    public bool HasWebhook(string type) => _webhooks.Contains(type);

    public bool HasLanguage(string language) =>
        _kind.Languages.Count == 0
        || _kind.Languages.Contains(language, StringComparer.OrdinalIgnoreCase);

    private Dictionary<string, WorkflowActionInfo> ReadActions(
        WorkflowScopeInfo scope
    )
    {
        var actions = new Dictionary<string, WorkflowActionInfo>(
            StringComparer.Ordinal
        );
        foreach (
            (
                (string key, string parameter),
                IReadOnlyList<WorkflowOption> options
            ) in scope.ParameterOptions
        )
        {
            WorkflowActionInfo action = actions.GetValueOrDefault(key)
                ?? _actions.GetValueOrDefault(key)
                ?? throw Undeclared(key);
            if (!action.Parameters.Any(item => item.Key == parameter))
            {
                throw Undeclared(parameter);
            }
            actions[key] = action with
            {
                Parameters =
                [
                    .. action.Parameters.Select(item =>
                        item.Key == parameter
                            ? item with
                            {
                                Options = options,
                            }
                            : item
                    ),
                ],
            };
        }
        return actions;
    }

    private static InvalidOperationException Undeclared(string key) =>
        new("Options are given for '" + key + "', which is not declared.");
}
