namespace Tasselli.Workflows;

// Whether what a definition names exists in the kind. A draft lists what does not; at a move the same check refuses
// the transition, so a condition is never skipped because it cannot be read.
internal sealed class WorkflowReferences(
    WorkflowCatalog catalog,
    WorkflowProblemList problems
)
{
    // Null at a move: a role that was deleted is held by nobody, and breaks nothing.
    private HashSet<string>? _roles;

    public void Check(WorkflowDefinition definition, HashSet<string> roles)
    {
        _roles = roles;
        for (int index = 0; index < definition.Languages.Count; index++)
        {
            string language = definition.Languages[index];
            if (!catalog.HasLanguage(language))
            {
                problems.Add(
                    WorkflowProblems.UnknownLanguage,
                    definition.LanguagePaths[index],
                    "The host does not accept the language '" + language + "'."
                );
            }
        }
        foreach (WorkflowStateNode state in definition.States)
        {
            for (int index = 0; index < state.Marks.Count; index++)
            {
                if (!catalog.HasMark(state.Marks[index]))
                {
                    problems.Add(
                        WorkflowProblems.UnknownMark,
                        state.MarkPaths[index],
                        "The mark '" + state.Marks[index] + "' is not declared."
                    );
                }
            }
        }
        CheckStart(definition);
        foreach (WorkflowTransition transition in definition.Transitions)
        {
            CheckWho(transition.Who);
            CheckRoles(transition.Who);
            if (
                transition.Trigger is { } trigger
                && !catalog.HasTrigger(trigger)
            )
            {
                problems.Add(
                    WorkflowProblems.UnknownTrigger,
                    transition.Path + ".trigger",
                    "The trigger '" + trigger + "' is not declared."
                );
            }
            CheckRest(transition);
            CheckWho(transition.Override);
            CheckRoles(transition.Override);
            // Not at a move: without the audit trail nobody passes, and whoever meets the conditions still moves.
            if (transition.Override.Count > 0 && !catalog.Overrides)
            {
                problems.Add(
                    WorkflowProblems.AuditRequired,
                    transition.Path + ".override",
                    "The host has no audit trail that can keep the reason."
                );
            }
        }
    }

    public void CheckStart(WorkflowDefinition definition)
    {
        if (definition.StartEffects.Count > 0 && !catalog.StartEffects)
        {
            problems.Add(
                WorkflowProblems.NotOffered,
                "$.start.then",
                "Nothing can happen at the start of this kind."
            );
        }
        CheckEffects(definition.StartEffects);
    }

    // What the start of a move needs, or an override. A role is not looked up: one that was deleted is held by nobody.
    public void CheckWho(IReadOnlyList<WorkflowWho> entries)
    {
        foreach (WorkflowWho who in entries)
        {
            if (
                who.Kind == WorkflowWhoKind.Permission
                && !catalog.HasPermission(who.Key)
            )
            {
                problems.Add(
                    WorkflowProblems.UnknownPermission,
                    who.Path,
                    "The permission '" + who.Key + "' is not declared."
                );
            }
            else if (who.Kind == WorkflowWhoKind.Person)
            {
                CheckType(who.Key, WorkflowFieldType.Person, who.Path);
            }
        }
    }

    // Its conditions and its effects.
    public void CheckRest(WorkflowTransition transition)
    {
        if (transition.When is { } rule)
        {
            CheckRule(rule);
        }
        CheckEffects(transition.Effects);
    }

    private void CheckRoles(IReadOnlyList<WorkflowWho> entries)
    {
        foreach (WorkflowWho who in entries)
        {
            if (who.Kind == WorkflowWhoKind.Role && !HasRole(who.Key))
            {
                AddRole(who.Key, who.Path);
            }
        }
    }

    private void CheckRule(WorkflowRule rule)
    {
        if (rule is WorkflowGroup group)
        {
            foreach (WorkflowRule item in group.Rules)
            {
                CheckRule(item);
            }
            return;
        }
        var condition = (WorkflowCondition)rule;
        if (
            FindField(condition.Field, condition.Path, ".field")
            is not { } field
        )
        {
            return;
        }
        if (!WorkflowOperators.Allows(field.Type, condition.Operator))
        {
            problems.Add(
                WorkflowProblems.UnknownOperator,
                condition.Path + ".is",
                "The field '" + field.Key + "' does not have this operator."
            );
            return;
        }
        if (
            !WorkflowOperators.Fits(
                field.Type,
                condition.Operator,
                condition.Operand
            )
        )
        {
            problems.Add(
                WorkflowProblems.InvalidValue,
                condition.Path + ".value",
                "The value does not fit the field '" + field.Key + "'."
            );
            return;
        }
        if (condition.Operand.Keys is not { } keys)
        {
            return;
        }
        WorkflowOptionIndex options = catalog.Options(field.Key);
        for (int index = 0; index < keys.Count; index++)
        {
            if (!options.Has(keys[index]))
            {
                problems.Add(
                    WorkflowProblems.UnknownOption,
                    WorkflowPath.At(condition.Path + ".value", index),
                    "The field '" + field.Key + "' does not have this option."
                );
            }
        }
    }

    private void CheckEffects(IReadOnlyList<WorkflowEffect> effects)
    {
        foreach (WorkflowEffect effect in effects)
        {
            switch (effect)
            {
                case WorkflowNotify notify:
                    CheckOffered(catalog.Notifications, effect, ".notify");
                    foreach (WorkflowRecipient recipient in notify.To)
                    {
                        if (!recipient.IsRole)
                        {
                            CheckType(
                                recipient.Key,
                                WorkflowFieldType.Person,
                                recipient.Path
                            );
                        }
                        else if (!HasRole(recipient.Key))
                        {
                            AddRole(recipient.Key, recipient.Path);
                        }
                    }
                    CheckText(notify.Title);
                    CheckText(notify.Text);
                    break;
                case WorkflowMail mail:
                    CheckOffered(catalog.Mail, effect, ".mail");
                    CheckType(
                        mail.To,
                        WorkflowFieldType.Address,
                        effect.Path,
                        ".mail.to"
                    );
                    CheckText(mail.Title);
                    CheckText(mail.Text);
                    break;
                case WorkflowWebhook webhook:
                    CheckOffered(
                        catalog.HasWebhook(webhook.Type),
                        effect,
                        ".webhook"
                    );
                    break;
                case WorkflowActionCall call:
                    CheckAction(call);
                    break;
                default:
                    throw new InvalidOperationException(
                        "Unknown workflow effect."
                    );
            }
        }
    }

    private void CheckAction(WorkflowActionCall call)
    {
        if (catalog.Action(call.Key) is not { } action)
        {
            problems.Add(
                WorkflowProblems.UnknownAction,
                call.Path + ".action",
                "The action '" + call.Key + "' is not declared."
            );
            return;
        }
        foreach (WorkflowParameterInfo parameter in action.Parameters)
        {
            if (!call.Parameters.TryGetValue(parameter.Key, out string? value))
            {
                problems.Add(
                    WorkflowProblems.Missing,
                    WorkflowPath.Member(
                        call.Path + ".parameters",
                        parameter.Key
                    ),
                    "The action '"
                        + call.Key
                        + "' needs the parameter '"
                        + parameter.Key
                        + "'."
                );
            }
            else if (!catalog.Options(call.Key, parameter.Key).Has(value))
            {
                problems.Add(
                    WorkflowProblems.UnknownOption,
                    WorkflowPath.Member(
                        call.Path + ".parameters",
                        parameter.Key
                    ),
                    "The parameter '"
                        + parameter.Key
                        + "' does not have this option."
                );
            }
        }
        foreach (string key in call.Parameters.Keys)
        {
            if (!action.Parameters.Any(parameter => parameter.Key == key))
            {
                problems.Add(
                    WorkflowProblems.UnknownParameter,
                    WorkflowPath.Member(call.Path + ".parameters", key),
                    "The action '"
                        + call.Key
                        + "' does not have the parameter '"
                        + key
                        + "'."
                );
            }
        }
    }

    private void CheckText(WorkflowTemplate template)
    {
        foreach (string key in template.Fields)
        {
            if (FindField(key, template.Path) is { Texts: false })
            {
                problems.Add(
                    WorkflowProblems.WrongField,
                    template.Path,
                    "The field '" + key + "' cannot be in a text."
                );
            }
        }
    }

    private void CheckType(
        string key,
        WorkflowFieldType type,
        string path,
        string member = ""
    )
    {
        if (FindField(key, path, member) is { } field && field.Type != type)
        {
            problems.Add(
                WorkflowProblems.WrongField,
                path + member,
                type == WorkflowFieldType.Person
                    ? "The field '" + key + "' does not hold a person."
                    : "The field '" + key + "' does not hold an address."
            );
        }
    }

    private void CheckOffered(
        bool offered,
        WorkflowEffect effect,
        string member
    )
    {
        if (!offered)
        {
            problems.Add(
                WorkflowProblems.NotOffered,
                effect.Path + member,
                "The kind does not offer this."
            );
        }
    }

    // The path is put together only for a problem: this runs at every move.
    private WorkflowFieldInfo? FindField(
        string key,
        string path,
        string member = ""
    )
    {
        WorkflowFieldInfo? field = catalog.Field(key);
        if (field is null)
        {
            problems.Add(
                WorkflowProblems.UnknownField,
                path + member,
                "The field '" + key + "' does not exist."
            );
        }
        return field;
    }

    private bool HasRole(string key) => _roles?.Contains(key) != false;

    private void AddRole(string key, string path) =>
        problems.Add(
            WorkflowProblems.UnknownRole,
            path,
            "The role '" + key + "' does not exist."
        );
}
