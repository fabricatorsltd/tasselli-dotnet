using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;

namespace Tasselli.Workflows;

// JSON paths in the form that System.Text.Json gives them.
internal static class WorkflowPath
{
    public static string At(string path, int index) =>
        string.Create(CultureInfo.InvariantCulture, $"{path}[{index}]");

    public static string Member(string path, string name) =>
        WorkflowKeys.IsKey(name)
            ? path + "." + name
            : path + "['" + name + "']";
}

// Reads the JSON and checks what needs no knowledge of the kind. It goes on after a problem, so that an editor can show
// all of them; what it could not read is left out of the definition.
internal sealed class WorkflowReader
{
    private const string LanguagesPath = "$.languages";

    private readonly WorkflowProblemList _problems;
    private readonly List<string> _languages = [];
    private readonly List<string> _languagePaths = [];
    private readonly List<WorkflowStateNode> _states = [];
    private readonly Dictionary<string, WorkflowStateNode> _statesByKey = new(
        StringComparer.Ordinal
    );

    private int _statesGiven;

    private WorkflowReader(WorkflowProblemList problems) =>
        _problems = problems;

    // Null when there is a problem.
    public static WorkflowDefinition? Read(
        string json,
        WorkflowProblemList problems
    )
    {
        int before = problems.Count;
        WorkflowDefinition? definition = ReadParts(json, problems);
        return problems.Count == before ? definition : null;
    }

    // The parts that could be read, also when others have problems; null when the JSON itself cannot be read, or has
    // too many states to go on.
    public static WorkflowDefinition? ReadParts(
        string json,
        WorkflowProblemList problems
    )
    {
        ArgumentNullException.ThrowIfNull(json);
        if (Encoding.UTF8.GetByteCount(json) > WorkflowLimits.MaximumBytes)
        {
            problems.Add(
                WorkflowProblems.TooLarge,
                "$",
                "The definition is too large.",
                WorkflowLimits.MaximumBytes
            );
            return null;
        }
        WorkflowDocument? document;
        try
        {
            document = JsonSerializer.Deserialize(
                json,
                WorkflowJson.Default.WorkflowDocument
            );
        }
        catch (JsonException exception)
        {
            // The message of the exception names types of this package.
            problems.Add(
                WorkflowProblems.Malformed,
                exception.Path ?? "$",
                "This part has another form than expected, or is unknown or given twice."
            );
            return null;
        }
        if (document is null)
        {
            problems.Add(
                WorkflowProblems.Missing,
                "$",
                "The definition is empty."
            );
            return null;
        }
        return new WorkflowReader(problems).Read(document);
    }

    private WorkflowDefinition? Read(WorkflowDocument document)
    {
        ReadLanguages(document.Languages);
        if (!ReadStates(document.States))
        {
            return null;
        }
        string start = "";
        if (Required(document.Start?.To, "$.start.to"))
        {
            start = document.Start!.To!;
            if (FindState(start, "$.start.to") is { Retired: true })
            {
                _problems.Add(
                    WorkflowProblems.RetiredState,
                    "$.start.to",
                    "Nothing enters the retired state '" + start + "'."
                );
            }
        }
        IReadOnlyList<WorkflowEffect> effects = ReadEffects(
            document.Start?.Then,
            "$.start.then"
        );
        return new WorkflowDefinition(
            _languages,
            _languagePaths,
            start,
            effects,
            _states,
            ReadTransitions(document.Transitions)
        );
    }

    private void ReadLanguages(List<string?>? languages)
    {
        if (
            !NotEmpty(languages, LanguagesPath)
            || !Within(
                languages,
                WorkflowLimits.MaximumLanguages,
                LanguagesPath
            )
        )
        {
            return;
        }
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int index = 0; index < languages!.Count; index++)
        {
            string path = WorkflowPath.At(LanguagesPath, index);
            string? language = languages[index];
            if (!Required(language, path))
            {
                continue;
            }
            if (!MailTemplateLocales.IsLocale(language))
            {
                _problems.Add(
                    WorkflowProblems.UnknownLanguage,
                    path,
                    "This is not a language."
                );
            }
            else if (!seen.Add(language!))
            {
                AddDuplicate(path);
            }
            else
            {
                _languages.Add(language!);
                _languagePaths.Add(path);
            }
        }
    }

    private bool ReadStates(List<StatePart?>? states)
    {
        const string Path = "$.states";
        if (!NotEmpty(states, Path))
        {
            return true;
        }
        if (
            states.Count(state => state?.Retired != true)
            > WorkflowLimits.MaximumStates
        )
        {
            AddTooMany(Path, WorkflowLimits.MaximumStates);
            return false;
        }
        // The database may compare the state of an entity without looking at upper and lower case.
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int index = 0; index < states.Count; index++)
        {
            string path = WorkflowPath.At(Path, index);
            if (!Required(states[index], path, out StatePart? state))
            {
                continue;
            }
            WorkflowText? label = ReadText(
                state.Label,
                path + ".label",
                WorkflowLimits.MaximumTitleLength,
                lines: false
            );
            WorkflowCategory category = ReadCategory(
                state.Category,
                path + ".category"
            );
            (List<string> marks, List<string> markPaths) = ReadMarks(
                state.Marks,
                path + ".marks"
            );
            if (ReadKey(state.Key, path + ".key", seen))
            {
                var node = new WorkflowStateNode(
                    state.Key!,
                    label ?? state.Key!,
                    category,
                    marks,
                    markPaths,
                    state.Retired == true,
                    path
                );
                _states.Add(node);
                _statesByKey.Add(node.Key, node);
            }
        }
        _statesGiven = states.Count;
        return true;
    }

    private WorkflowCategory ReadCategory(string? category, string path)
    {
        switch (category)
        {
            case "to-do":
                return WorkflowCategory.ToDo;
            case "in-progress":
                return WorkflowCategory.InProgress;
            case "done":
                return WorkflowCategory.Done;
            default:
                if (Required(category, path))
                {
                    _problems.Add(
                        WorkflowProblems.UnknownCategory,
                        path,
                        "A category is to-do, in-progress or done."
                    );
                }
                return WorkflowCategory.ToDo;
        }
    }

    private (List<string> Keys, List<string> Paths) ReadMarks(
        List<string?>? marks,
        string path
    )
    {
        var paths = new List<string>(marks?.Count ?? 0);
        var read = new List<string>(marks?.Count ?? 0);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (int index = 0; index < marks?.Count; index++)
        {
            string itemPath = WorkflowPath.At(path, index);
            if (ReadKey(marks[index], itemPath, seen))
            {
                read.Add(marks[index]!);
                paths.Add(itemPath);
            }
        }
        return (read, paths);
    }

    private List<WorkflowTransition> ReadTransitions(
        List<TransitionPart?>? transitions
    )
    {
        const string Path = "$.transitions";
        var read = new List<WorkflowTransition>(transitions?.Count ?? 0);
        if (!Within(transitions, WorkflowLimits.MaximumTransitions, Path))
        {
            return read;
        }
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (int index = 0; index < transitions?.Count; index++)
        {
            string path = WorkflowPath.At(Path, index);
            if (Required(transitions[index], path, out TransitionPart? part))
            {
                read.Add(ReadTransition(part, path, seen));
            }
        }
        return read;
    }

    private WorkflowTransition ReadTransition(
        TransitionPart part,
        string path,
        HashSet<string> seen
    )
    {
        ReadKey(part.Key, path + ".key", seen);
        WorkflowText? label = ReadText(
            part.Label,
            path + ".label",
            WorkflowLimits.MaximumTitleLength,
            lines: false
        );
        if (Required(part.To, path + ".to"))
        {
            FindState(part.To!, path + ".to");
        }
        if (
            part.Who is not { Count: > 0 }
            && string.IsNullOrEmpty(part.Trigger)
        )
        {
            _problems.Add(
                WorkflowProblems.NobodyCan,
                path,
                "Nobody and no trigger can make this transition."
            );
        }
        if (part.Trigger is "")
        {
            AddMissing(path + ".trigger");
        }
        if (part.WhenIsNull)
        {
            AddMissing(path + ".when");
        }
        List<WorkflowWho> who = ReadWho(part.Who, path + ".who");
        List<WorkflowWho> pass = ReadOverride(part, path);
        WorkflowRule? when = ReadWhen(part.When, path + ".when");
        List<WorkflowEffect> effects = ReadEffects(part.Then, path + ".then");
        var conditionFields = new List<string>();
        CollectFields(when, conditionFields);
        return new WorkflowTransition
        {
            Path = path,
            Key = part.Key ?? "",
            Label = label ?? "",
            From = ReadFrom(part.From, part.To, path + ".from"),
            To = part.To ?? "",
            Who = who,
            Trigger = string.IsNullOrEmpty(part.Trigger) ? null : part.Trigger,
            When = when,
            Override = pass,
            Message = part.Message is null
                ? null
                : ReadText(
                    part.Message,
                    path + ".message",
                    WorkflowLimits.MaximumTextLength,
                    lines: true
                ),
            Effects = effects,
            WhoFields = PersonFields(who),
            OverrideFields = PersonFields(pass),
            ConditionFields = conditionFields,
            EffectFields = WorkflowEffect.ReadFields(effects),
        };
    }

    private HashSet<string>? ReadFrom(FromPart? from, string? to, string path)
    {
        if (from is { Keys: null })
        {
            return null;
        }
        var read = new HashSet<string>(StringComparer.Ordinal);
        // Each state once, so more entries than states are unknown or repeated ones.
        if (
            !NotEmpty(from?.Keys, path)
            || _statesGiven > 0 && !Within(from!.Keys, _statesGiven, path)
        )
        {
            return read;
        }
        for (int index = 0; index < from!.Keys!.Count; index++)
        {
            string itemPath = WorkflowPath.At(path, index);
            string? key = from.Keys[index];
            if (!Required(key, itemPath) || FindState(key!, itemPath) is null)
            {
                continue;
            }
            if (key == to)
            {
                _problems.Add(
                    WorkflowProblems.SameState,
                    itemPath,
                    "The transition leads to the state it starts from."
                );
            }
            else if (!read.Add(key!))
            {
                AddDuplicate(itemPath);
            }
        }
        return read;
    }

    // Without conditions there is nothing to pass, and without who nobody could.
    private List<WorkflowWho> ReadOverride(TransitionPart part, string path)
    {
        if (part.Override is not { } given)
        {
            return [];
        }
        // A null has its problem already.
        if (part.When is null && !part.WhenIsNull)
        {
            AddMissing(path + ".when");
        }
        NotEmpty(part.Who, path + ".who");
        string whoPath = path + ".override.who";
        return NotEmpty(given.Who, whoPath) ? ReadWho(given.Who, whoPath) : [];
    }

    private static List<string> PersonFields(List<WorkflowWho> who) =>
        [
            .. who.Where(item => item.Kind == WorkflowWhoKind.Person)
                .Select(item => item.Key)
                .Distinct(StringComparer.Ordinal),
        ];

    private List<WorkflowWho> ReadWho(List<WhoPart?>? entries, string path)
    {
        var read = new List<WorkflowWho>(entries?.Count ?? 0);
        if (!Within(entries, WorkflowLimits.MaximumWho, path))
        {
            return read;
        }
        for (int index = 0; index < entries?.Count; index++)
        {
            string itemPath = WorkflowPath.At(path, index);
            if (!Required(entries[index], itemPath, out WhoPart? entry))
            {
                continue;
            }
            WorkflowWho? who = entry switch
            {
                {
                    Permission: { Length: > 0 } key,
                    Role: null,
                    Person: null,
                    Everyone: null,
                } => new(
                    WorkflowWhoKind.Permission,
                    key,
                    "permission:" + key,
                    itemPath + ".permission"
                ),
                {
                    Permission: null,
                    Role: { Length: > 0 } key,
                    Person: null,
                    Everyone: null,
                } => new(
                    WorkflowWhoKind.Role,
                    key,
                    "role:" + key,
                    itemPath + ".role"
                ),
                {
                    Permission: null,
                    Role: null,
                    Person: { Length: > 0 } key,
                    Everyone: null,
                } => new(
                    WorkflowWhoKind.Person,
                    key,
                    "person:" + key,
                    itemPath + ".person"
                ),
                {
                    Permission: null,
                    Role: null,
                    Person: null,
                    Everyone: true,
                } => new(WorkflowWhoKind.Everyone, "", "everyone", itemPath),
                _ => null,
            };
            if (who is null)
            {
                AddInvalidEntry(
                    itemPath,
                    "An entry has a permission, a role, a person, or everyone as true."
                );
            }
            else
            {
                read.Add(who);
            }
        }
        return read;
    }

    private WorkflowRule? ReadWhen(RulePart? part, string path)
    {
        if (part is null)
        {
            return null;
        }
        if (part.All is null && part.Any is null)
        {
            AddInvalidEntry(path, "The conditions are a group: all or any.");
            return null;
        }
        int conditions = 0;
        WorkflowRule? rule = ReadRule(part, path, 1, ref conditions);
        if (conditions > WorkflowLimits.MaximumConditions)
        {
            AddTooMany(path, WorkflowLimits.MaximumConditions);
        }
        return rule;
    }

    private WorkflowRule? ReadRule(
        RulePart part,
        string path,
        int level,
        ref int conditions
    )
    {
        bool leaf =
            part.Field is not null
            || part.Is is not null
            || part.Value is not null;
        int forms =
            (part.All is null ? 0 : 1)
            + (part.Any is null ? 0 : 1)
            + (leaf ? 1 : 0);
        if (forms != 1)
        {
            AddInvalidEntry(
                path,
                "A condition has either all, or any, or a field with an operator."
            );
            return null;
        }
        if (leaf)
        {
            return ++conditions > WorkflowLimits.MaximumConditions
                ? null
                : ReadCondition(part, path);
        }
        if (level > WorkflowLimits.MaximumLevels)
        {
            _problems.Add(
                WorkflowProblems.TooDeep,
                path,
                "The groups go too deep.",
                WorkflowLimits.MaximumLevels
            );
            return null;
        }
        bool all = part.All is not null;
        List<RulePart?> items = part.All ?? part.Any!;
        string itemsPath = path + (all ? ".all" : ".any");
        if (!NotEmpty(items, itemsPath))
        {
            return null;
        }
        var rules = new List<WorkflowRule>(items.Count);
        for (
            int index = 0;
            index < items.Count
                && conditions <= WorkflowLimits.MaximumConditions;
            index++
        )
        {
            string itemPath = WorkflowPath.At(itemsPath, index);
            if (
                Required(items[index], itemPath, out RulePart? item)
                && ReadRule(item, itemPath, level + 1, ref conditions)
                    is { } rule
            )
            {
                rules.Add(rule);
            }
        }
        return new WorkflowGroup(all, rules, path);
    }

    private WorkflowCondition? ReadCondition(RulePart part, string path)
    {
        bool named = Required(part.Field, path + ".field");
        if (!Required(part.Is, path + ".is"))
        {
            return null;
        }
        if (WorkflowOperators.Find(part.Is!) is not { } operation)
        {
            _problems.Add(
                WorkflowProblems.UnknownOperator,
                path + ".is",
                "There is no such operator."
            );
            return null;
        }
        WorkflowOperand? operand = WorkflowOperand.None;
        string valuePath = path + ".value";
        if (!WorkflowOperators.TakesValue(operation))
        {
            if (part.Value is not null)
            {
                _problems.Add(
                    WorkflowProblems.InvalidValue,
                    valuePath,
                    "This operator takes no value."
                );
            }
        }
        else if (part.Value is not { } value)
        {
            AddMissing(valuePath);
            operand = null;
        }
        else if (
            value.ValueKind == JsonValueKind.Array
            && value.GetArrayLength() > WorkflowLimits.MaximumOptions
        )
        {
            AddTooMany(valuePath, WorkflowLimits.MaximumOptions);
            operand = null;
        }
        else
        {
            operand = WorkflowOperand.Read(value);
            if (operand is null)
            {
                _problems.Add(
                    WorkflowProblems.InvalidValue,
                    valuePath,
                    "The value is a text, a number or a list of options, and is not empty."
                );
            }
        }
        return named && operand is not null
            ? new WorkflowCondition(part.Field!, operation, operand, path)
            : null;
    }

    private static void CollectFields(WorkflowRule? rule, List<string> fields)
    {
        if (rule is WorkflowCondition condition)
        {
            if (!fields.Contains(condition.Field))
            {
                fields.Add(condition.Field);
            }
        }
        else if (rule is WorkflowGroup group)
        {
            foreach (WorkflowRule item in group.Rules)
            {
                CollectFields(item, fields);
            }
        }
    }

    private List<WorkflowEffect> ReadEffects(
        List<EffectPart?>? effects,
        string path
    )
    {
        var read = new List<WorkflowEffect>(effects?.Count ?? 0);
        if (!Within(effects, WorkflowLimits.MaximumEffects, path))
        {
            return read;
        }
        for (int index = 0; index < effects?.Count; index++)
        {
            string itemPath = WorkflowPath.At(path, index);
            if (
                Required(effects[index], itemPath, out EffectPart? part)
                && ReadEffect(part, itemPath) is { } effect
            )
            {
                read.Add(effect);
            }
        }
        return read;
    }

    private WorkflowEffect? ReadEffect(EffectPart part, string path)
    {
        switch (part)
        {
            case {
                Notify: { } notify,
                Mail: null,
                Webhook: null,
                Action: null,
                Parameters: null,
            }:
                return ReadNotify(notify, path);
            case {
                Notify: null,
                Mail: { } mail,
                Webhook: null,
                Action: null,
                Parameters: null,
            }:
                bool addressed = Required(mail.To, path + ".mail.to");
                WorkflowTemplate? title = ReadTitle(mail.Title, path + ".mail");
                WorkflowTemplate? text = ReadBody(mail.Text, path + ".mail");
                return addressed && title is not null && text is not null
                    ? new WorkflowMail(mail.To!, title, text, path)
                    : null;
            case {
                Notify: null,
                Mail: null,
                Webhook: { Length: > 0 } type,
                Action: null,
                Parameters: null,
            }:
                return new WorkflowWebhook(type, path);
            case {
                Notify: null,
                Mail: null,
                Webhook: null,
                Action: { Length: > 0 } action,
            }:
                return new WorkflowActionCall(
                    action,
                    ReadParameters(part.Parameters, path + ".parameters"),
                    path
                );
            default:
                AddInvalidEntry(
                    path,
                    "An effect has notify, mail, webhook, or action with its parameters."
                );
                return null;
        }
    }

    private WorkflowNotify? ReadNotify(NotifyPart part, string path)
    {
        string toPath = path + ".notify.to";
        var to = new List<WorkflowRecipient>(part.To?.Count ?? 0);
        if (
            NotEmpty(part.To, toPath)
            && Within(part.To, WorkflowLimits.MaximumRecipients, toPath)
        )
        {
            for (int index = 0; index < part.To!.Count; index++)
            {
                string itemPath = WorkflowPath.At(toPath, index);
                if (
                    !Required(
                        part.To[index],
                        itemPath,
                        out RecipientPart? recipient
                    )
                )
                {
                    continue;
                }
                if (recipient is { Person: { Length: > 0 } person, Role: null })
                {
                    to.Add(new(false, person, itemPath + ".person"));
                }
                else if (
                    recipient is { Person: null, Role: { Length: > 0 } role }
                )
                {
                    to.Add(new(true, role, itemPath + ".role"));
                }
                else
                {
                    AddInvalidEntry(
                        itemPath,
                        "A recipient is a person or a role."
                    );
                }
            }
        }
        WorkflowTemplate? title = ReadTitle(part.Title, path + ".notify");
        WorkflowTemplate? text = ReadBody(part.Text, path + ".notify");
        return title is not null && text is not null
            ? new WorkflowNotify(to, title, text, path)
            : null;
    }

    private Dictionary<string, string> ReadParameters(
        Dictionary<string, string?>? parameters,
        string path
    )
    {
        var read = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach ((string key, string? value) in parameters ?? [])
        {
            if (Required(value, WorkflowPath.Member(path, key)))
            {
                read.Add(key, value!);
            }
        }
        return read;
    }

    private WorkflowTemplate? ReadTitle(
        Dictionary<string, string?>? texts,
        string path
    ) =>
        ReadTemplate(
            texts,
            path + ".title",
            WorkflowLimits.MaximumTitleLength,
            lines: false
        );

    private WorkflowTemplate? ReadBody(
        Dictionary<string, string?>? texts,
        string path
    ) =>
        ReadTemplate(
            texts,
            path + ".text",
            WorkflowLimits.MaximumTextLength,
            lines: true
        );

    private WorkflowTemplate? ReadTemplate(
        Dictionary<string, string?>? texts,
        string path,
        int maximum,
        bool lines
    )
    {
        if (ReadText(texts, path, maximum, lines) is not { } text)
        {
            return null;
        }
        if (
            WorkflowTemplate.TryParse(
                text,
                path,
                out WorkflowTemplate? template,
                out string? language
            )
        )
        {
            return template;
        }
        _problems.Add(
            WorkflowProblems.InvalidPlaceholder,
            WorkflowPath.Member(path, language),
            "A brace starts or ends a placeholder such as {subject}; write it twice to show it."
        );
        return null;
    }

    // The first language of the workflow comes first, so that it stands in for the others.
    private WorkflowText? ReadText(
        Dictionary<string, string?>? texts,
        string path,
        int maximum,
        bool lines
    )
    {
        // Without languages everything here would be a problem, and the languages are one already.
        if (_languages.Count == 0)
        {
            return null;
        }
        if (texts is not { Count: > 0 })
        {
            AddMissing(path);
            return null;
        }
        var read = new List<KeyValuePair<string, string>>(texts.Count);
        foreach ((string language, string? text) in texts)
        {
            string itemPath = WorkflowPath.Member(path, language);
            if (!_languages.Contains(language))
            {
                _problems.Add(
                    WorkflowProblems.UnknownLanguage,
                    itemPath,
                    "The workflow does not list this language."
                );
            }
            else if (string.IsNullOrWhiteSpace(text))
            {
                AddMissing(itemPath);
            }
            else if (text.Length > maximum)
            {
                _problems.Add(
                    WorkflowProblems.TooLong,
                    itemPath,
                    "The text is too long.",
                    maximum
                );
            }
            else if (!IsClean(text, lines))
            {
                _problems.Add(
                    WorkflowProblems.InvalidText,
                    itemPath,
                    "The text has a character that would be left out, such as a tab."
                );
            }
            else if (language == _languages[0])
            {
                read.Insert(0, new(language, text));
            }
            else
            {
                read.Add(new(language, text));
            }
        }
        if (!texts.ContainsKey(_languages[0]))
        {
            AddMissing(WorkflowPath.Member(path, _languages[0]));
            return null;
        }
        return read.Count > 0 ? new WorkflowText(read) : null;
    }

    // A character that InboxText takes out would join two words, or change what the administrator read.
    private static bool IsClean(string text, bool lines) =>
        !text.AsSpan().ContainsAny('\u2028', '\u2029')
        && InboxText.CleanOutput(
            text,
            new InboxFormatLimits(text.Length, lines)
        ) == text;

    private WorkflowStateNode? FindState(string key, string path)
    {
        WorkflowStateNode? state = _statesByKey.GetValueOrDefault(key);
        if (state is null)
        {
            _problems.Add(
                WorkflowProblems.UnknownState,
                path,
                "The state '" + key + "' does not exist."
            );
        }
        return state;
    }

    private bool ReadKey(string? key, string path, HashSet<string> seen)
    {
        if (!Required(key, path))
        {
            return false;
        }
        if (!WorkflowKeys.IsKey(key))
        {
            _problems.Add(
                WorkflowProblems.InvalidKey,
                path,
                "A key has 1 to 64 letters, digits, '-' or '_'."
            );
            return false;
        }
        if (!seen.Add(key!))
        {
            AddDuplicate(path);
            return false;
        }
        return true;
    }

    private bool Required(string? value, string path)
    {
        if (!string.IsNullOrEmpty(value))
        {
            return true;
        }
        AddMissing(path);
        return false;
    }

    private bool Required<T>(
        T? value,
        string path,
        [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out T? present
    )
        where T : class
    {
        present = value;
        if (value is null)
        {
            AddMissing(path);
        }
        return value is not null;
    }

    private bool NotEmpty<T>([NotNullWhen(true)] List<T>? items, string path)
    {
        if (items is { Count: > 0 })
        {
            return true;
        }
        AddMissing(path);
        return false;
    }

    private bool Within<T>(List<T>? items, int maximum, string path)
    {
        if (items is null || items.Count <= maximum)
        {
            return true;
        }
        AddTooMany(path, maximum);
        return false;
    }

    private void AddMissing(string path) =>
        _problems.Add(
            WorkflowProblems.Missing,
            path,
            "This is missing or empty."
        );

    private void AddTooMany(string path, int maximum) =>
        _problems.Add(
            WorkflowProblems.TooMany,
            path,
            "There are too many entries.",
            maximum
        );

    private void AddDuplicate(string path) =>
        _problems.Add(WorkflowProblems.Duplicate, path, "This is given twice.");

    private void AddInvalidEntry(string path, string description) =>
        _problems.Add(WorkflowProblems.InvalidEntry, path, description);
}
