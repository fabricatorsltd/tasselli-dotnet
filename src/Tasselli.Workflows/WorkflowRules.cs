using Tasselli.Kernel.Security.Authorization;

namespace Tasselli.Workflows;

// Who the actor is for one entity. Each permission and role is asked once in a call, whatever the number of buttons.
internal sealed class WorkflowAdmission(
    WorkflowActor actor,
    PermissionResource entity,
    string scope,
    PermissionChecker permissions,
    IWorkflowRoles? roles
)
{
    private readonly Dictionary<string, bool> _permissions = new(
        StringComparer.Ordinal
    );
    private readonly Dictionary<string, bool> _roles = new(
        StringComparer.Ordinal
    );

    public WorkflowActor Actor => actor;

    // The first entry that admits the actor, or null. The persons were read before. An entry that names something the
    // kind no longer has admits nobody.
    public async ValueTask<WorkflowWho?> AdmitAsync(
        WorkflowTransition transition,
        WorkflowValues values,
        WorkflowCatalog catalog,
        CancellationToken cancellationToken
    )
    {
        if (actor.Actor.Kind == PermissionActorKind.None)
        {
            return null;
        }
        foreach (WorkflowWho who in transition.Who)
        {
            bool admitted = who.Kind switch
            {
                WorkflowWhoKind.Everyone => true,
                WorkflowWhoKind.Person => catalog.Field(who.Key)?.Type
                    == WorkflowFieldType.Person
                    && values.Loaded(who.Key) is { IsEmpty: false } people
                    && people.Reads(WorkflowFieldType.Person)
                    && actor.IsOneOf(people.AsPeople) == true,
                WorkflowWhoKind.Permission => catalog.HasPermission(who.Key)
                    && await HasPermissionAsync(who.Key, cancellationToken)
                        .ConfigureAwait(false),
                WorkflowWhoKind.Role => await HasRoleAsync(
                        who.Key,
                        cancellationToken
                    )
                    .ConfigureAwait(false),
                _ => false,
            };
            if (admitted)
            {
                return who;
            }
        }
        return null;
    }

    // The permission an action asks for in code, whatever who says.
    public async ValueTask<bool> MayRunAsync(
        IReadOnlyList<WorkflowEffect> effects,
        WorkflowCatalog catalog,
        CancellationToken cancellationToken
    )
    {
        foreach (WorkflowEffect effect in effects)
        {
            if (
                effect is WorkflowActionCall call
                && catalog.Action(call.Key)?.Permission is { } permission
                && !await HasPermissionAsync(permission, cancellationToken)
                    .ConfigureAwait(false)
            )
            {
                return false;
            }
        }
        return true;
    }

    private async ValueTask<bool> HasPermissionAsync(
        string permission,
        CancellationToken cancellationToken
    )
    {
        if (!_permissions.TryGetValue(permission, out bool granted))
        {
            granted = await permissions
                .IsGrantedAsync(
                    actor.Actor,
                    permission,
                    entity,
                    cancellationToken
                )
                .ConfigureAwait(false);
            _permissions.Add(permission, granted);
        }
        return granted;
    }

    private async ValueTask<bool> HasRoleAsync(
        string role,
        CancellationToken cancellationToken
    )
    {
        if (roles is null)
        {
            return false;
        }
        if (!_roles.TryGetValue(role, out bool held))
        {
            held = await roles
                .HasAsync(scope, actor.Actor, role, entity, cancellationToken)
                .ConfigureAwait(false);
            _roles.Add(role, held);
        }
        return held;
    }
}

// What was decided: everything that remains is to change the entity. Null transition and from at the start. The
// authority is what admitted it, for the audit.
internal sealed record WorkflowDecision(
    WorkflowTransition? Transition,
    WorkflowStateNode? From,
    WorkflowStateNode To,
    IReadOnlyList<WorkflowEffect> Effects,
    string Authority
);

// A button. The message is the one of the administrator, when a condition is not met.
internal sealed record WorkflowOffer(
    WorkflowTransition Transition,
    WorkflowStateNode To,
    bool Allowed,
    string? Message
);

// Decides the moves of one entity, in one call, without changing it. The state is the one that was loaded.
internal sealed class WorkflowRules(
    WorkflowDefinition definition,
    WorkflowCatalog catalog,
    WorkflowValues values,
    WorkflowAdmission admission,
    WorkflowMoment moment
)
{
    public async ValueTask<WorkflowDecision> StartAsync(
        CancellationToken cancellationToken
    )
    {
        var problems = new WorkflowProblemList();
        new WorkflowReferences(catalog, problems).CheckStart(definition);
        ThrowIfBroken(problems);
        if (
            !await admission
                .MayRunAsync(
                    definition.StartEffects,
                    catalog,
                    cancellationToken
                )
                .ConfigureAwait(false)
        )
        {
            throw new WorkflowException(WorkflowErrors.NotAllowed);
        }
        await ReadAsync(definition.StartEffectFields, cancellationToken)
            .ConfigureAwait(false);
        return new WorkflowDecision(
            null,
            null,
            definition.State(definition.Start)!,
            definition.StartEffects,
            "start"
        );
    }

    // Who comes first, so that an unknown and a forbidden transition get the same answer from every state.
    public async ValueTask<WorkflowDecision> MoveAsync(
        string state,
        string key,
        string? language,
        CancellationToken cancellationToken
    )
    {
        if (definition.Transition(key) is not { } transition)
        {
            throw new WorkflowException(WorkflowErrors.NotAllowed);
        }
        WorkflowWho who = await AdmitAsync(transition, cancellationToken)
            .ConfigureAwait(false)
            ?? throw new WorkflowException(WorkflowErrors.NotAllowed);
        if (!definition.Leads(transition, state))
        {
            throw new WorkflowException(WorkflowErrors.OtherState);
        }
        if (
            !await IsMetAsync(transition, cancellationToken)
                .ConfigureAwait(false)
        )
        {
            throw new WorkflowException(
                transition.Message?.In(language),
                WorkflowConditions.Unmet(
                    transition.When,
                    values,
                    admission.Actor,
                    moment
                )
            );
        }
        return await DecideAsync(
                transition,
                state,
                who.Authority,
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    // The first transition, in the order of the administrator, that answers with its conditions met. One that cannot be
    // checked stops the search: the next one may be wrong.
    public async ValueTask<WorkflowDecision?> TriggerAsync(
        string state,
        string trigger,
        CancellationToken cancellationToken
    )
    {
        if (!catalog.HasTrigger(trigger))
        {
            throw new InvalidOperationException(
                "The workflow kind '"
                    + catalog.Kind
                    + "' does not declare the trigger '"
                    + trigger
                    + "'."
            );
        }
        foreach (WorkflowTransition transition in definition.Transitions)
        {
            if (
                transition.Trigger != trigger
                || !definition.Leads(transition, state)
                || !await IsMetAsync(transition, cancellationToken)
                    .ConfigureAwait(false)
            )
            {
                continue;
            }
            if (
                !await admission
                    .MayRunAsync(transition.Effects, catalog, cancellationToken)
                    .ConfigureAwait(false)
            )
            {
                throw new WorkflowException(WorkflowErrors.NotAllowed);
            }
            return await DecideAsync(
                    transition,
                    state,
                    "trigger:" + trigger,
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        return null;
    }

    // The buttons of this actor. One whose conditions are not met is shown with its message; one that the actor may
    // never use is left out, and a broken one is shown as not allowed, without a message.
    public async ValueTask<IReadOnlyList<WorkflowOffer>> OffersAsync(
        string state,
        string? language,
        CancellationToken cancellationToken
    )
    {
        var offers = new List<WorkflowOffer>();
        foreach (WorkflowTransition transition in definition.Transitions)
        {
            if (
                transition.Who.Count == 0
                || !definition.Leads(transition, state)
            )
            {
                continue;
            }
            bool allowed = false;
            string? message = null;
            try
            {
                if (
                    await AdmitAsync(transition, cancellationToken)
                        .ConfigureAwait(false)
                    is null
                )
                {
                    continue;
                }
                allowed = await IsMetAsync(transition, cancellationToken)
                    .ConfigureAwait(false);
                message = allowed ? null : transition.Message?.In(language);
            }
            catch (WorkflowException exception)
                when (exception.Code == WorkflowErrors.Broken)
            {
                // The move says what is missing.
            }
            offers.Add(
                new WorkflowOffer(
                    transition,
                    definition.State(transition.To)!,
                    allowed,
                    message
                )
            );
        }
        return offers;
    }

    // The entries that can be checked decide first. Only someone they admit learns that another one is broken: for the
    // rest the answer is the one of a transition that does not exist.
    private async ValueTask<WorkflowWho?> AdmitAsync(
        WorkflowTransition transition,
        CancellationToken cancellationToken
    )
    {
        var problems = new WorkflowProblemList();
        new WorkflowReferences(catalog, problems).CheckWho(transition);
        IReadOnlyList<string> people =
            problems.Count == 0
                ? transition.WhoFields
                :
                [
                    .. transition.WhoFields.Where(field =>
                        catalog.Field(field)?.Type == WorkflowFieldType.Person
                    ),
                ];
        await values.LoadAsync(people, cancellationToken).ConfigureAwait(false);
        WorkflowWho? who = await admission
            .AdmitAsync(transition, values, catalog, cancellationToken)
            .ConfigureAwait(false);
        if (
            who is null
            || !await admission
                .MayRunAsync(transition.Effects, catalog, cancellationToken)
                .ConfigureAwait(false)
        )
        {
            return null;
        }
        ThrowIfBroken(problems);
        await ReadAsync(people, cancellationToken).ConfigureAwait(false);
        return who;
    }

    private async ValueTask<bool> IsMetAsync(
        WorkflowTransition transition,
        CancellationToken cancellationToken
    )
    {
        var problems = new WorkflowProblemList();
        new WorkflowReferences(catalog, problems).CheckRest(transition);
        ThrowIfBroken(problems);
        await ReadAsync(transition.ConditionFields, cancellationToken)
            .ConfigureAwait(false);
        return WorkflowConditions.Met(
            transition.When,
            values,
            admission.Actor,
            moment
        );
    }

    // The recipients and the values of the texts are read here, so that a failure still leaves the entity as it was.
    private async ValueTask<WorkflowDecision> DecideAsync(
        WorkflowTransition transition,
        string state,
        string authority,
        CancellationToken cancellationToken
    )
    {
        await ReadAsync(transition.EffectFields, cancellationToken)
            .ConfigureAwait(false);
        return new WorkflowDecision(
            transition,
            definition.State(state),
            definition.State(transition.To)!,
            transition.Effects,
            authority
        );
    }

    private async ValueTask ReadAsync(
        IReadOnlyList<string> fields,
        CancellationToken cancellationToken
    )
    {
        await values.LoadAsync(fields, cancellationToken).ConfigureAwait(false);
        foreach (string field in fields)
        {
            WorkflowFieldType type = catalog.Field(field)!.Type;
            if (
                !values.Current(field).Reads(type)
                || type == WorkflowFieldType.Person
                    && !values.Loaded(field).Reads(type)
            )
            {
                throw new WorkflowException(
                    WorkflowErrors.Broken,
                    "The field '" + field + "' cannot be read."
                );
            }
        }
    }

    private static void ThrowIfBroken(WorkflowProblemList problems)
    {
        if (problems.Count > 0)
        {
            throw new WorkflowException(
                WorkflowErrors.Broken,
                problems.Items[0].Description
            );
        }
    }
}
