using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Tasselli.Workflows.EntityFrameworkCore;

// Puts what the host gives for a scope, such as options and custom fields, in the catalog of a kind.
internal sealed class WorkflowScopes(
    IServiceProvider services,
    ILogger<WorkflowScopes> logger
)
{
    public IWorkflowCustomFields? CustomFields { get; } =
        services.GetService<IWorkflowCustomFields>();

    public IWorkflowRoles? Roles { get; } =
        services.GetService<IWorkflowRoles>();

    // Only what the call names is asked for. Roles are left out: one that was deleted is held by nobody.
    public async Task<WorkflowCatalog> ForAsync(
        WorkflowKindModel kind,
        string scope,
        string? variant,
        IReadOnlySet<string> fields,
        IEnumerable<WorkflowEffect> effects,
        CancellationToken cancellationToken
    )
    {
        var actions = effects
            .OfType<WorkflowActionCall>()
            .Select(call => call.Key)
            .ToHashSet(StringComparer.Ordinal);
        bool custom = fields.Any(field =>
            field.StartsWith(
                WorkflowKeys.CustomPrefix,
                StringComparison.Ordinal
            )
        );
        var info = new WorkflowScopeInfo
        {
            CustomFields = custom
                ? await CustomAsync(kind, scope, variant, cancellationToken)
                    .ConfigureAwait(false)
                : [],
            FieldOptions = await FieldOptionsAsync(
                    kind,
                    scope,
                    fields.Contains,
                    cancellationToken
                )
                .ConfigureAwait(false),
            ParameterOptions = await ParameterOptionsAsync(
                    kind,
                    scope,
                    actions.Contains,
                    cancellationToken
                )
                .ConfigureAwait(false),
        };
        return
            info.CustomFields.Count
                + info.FieldOptions.Count
                + info.ParameterOptions.Count
            > 0
            ? kind.Catalog.In(info)
            : kind.Catalog;
    }

    // Everything, for the editor and for the check of a definition before it is published.
    public async Task<WorkflowCatalog> WholeAsync(
        WorkflowKindModel kind,
        string scope,
        string? variant,
        CancellationToken cancellationToken
    ) =>
        kind.Catalog.In(
            new WorkflowScopeInfo
            {
                CustomFields = await CustomAsync(
                        kind,
                        scope,
                        variant,
                        cancellationToken
                    )
                    .ConfigureAwait(false),
                FieldOptions = await FieldOptionsAsync(
                        kind,
                        scope,
                        _ => true,
                        cancellationToken
                    )
                    .ConfigureAwait(false),
                ParameterOptions = await ParameterOptionsAsync(
                        kind,
                        scope,
                        _ => true,
                        cancellationToken
                    )
                    .ConfigureAwait(false),
                Variants =
                    kind.Variant is not null
                    && services.GetService<IWorkflowVariants>() is { } variants
                        ? await variants
                            .ListAsync(kind.Kind.Key, scope, cancellationToken)
                            .ConfigureAwait(false)
                        : [],
                Roles = Roles is null
                    ? []
                    : await Roles
                        .ListAsync(scope, cancellationToken)
                        .ConfigureAwait(false),
            }
        );

    private async Task<IReadOnlyList<WorkflowField>> CustomAsync(
        WorkflowKindModel kind,
        string scope,
        string? variant,
        CancellationToken cancellationToken
    )
    {
        if (CustomFields is null)
        {
            return [];
        }
        IReadOnlyList<WorkflowField> fields = await CustomFields
            .ListAsync(kind.Kind.Key, scope, variant, cancellationToken)
            .ConfigureAwait(false);
        // One such field does not stop every move of the scope. A definition that names it is broken.
        WorkflowField? refused = fields.FirstOrDefault(IsRefused);
        if (refused is null)
        {
            return fields;
        }
        if (kind.Kind.WarnsNow())
        {
            logger.LogWarning(
                "The custom field {Field} of the workflow kind {Kind} has the type {Type}, which only code can declare. Workflows leave out every custom field with a person or an address.",
                refused.Key,
                kind.Kind.Key,
                refused.Type
            );
        }
        return [.. fields.Where(field => !IsRefused(field))];
    }

    private static bool IsRefused(WorkflowField field) =>
        field.Type is WorkflowFieldType.Person or WorkflowFieldType.Address;

    private async Task<
        Dictionary<string, IReadOnlyList<WorkflowOption>>
    > FieldOptionsAsync(
        WorkflowKindModel kind,
        string scope,
        Func<string, bool> named,
        CancellationToken cancellationToken
    )
    {
        var options = new Dictionary<string, IReadOnlyList<WorkflowOption>>(
            StringComparer.Ordinal
        );
        foreach ((string key, WorkflowFieldSource field) in kind.Kind.Fields)
        {
            if (field.Options is { } source && named(key))
            {
                options.Add(
                    key,
                    await source(services, scope, cancellationToken)
                        .ConfigureAwait(false)
                );
            }
        }
        return options;
    }

    private async Task<
        Dictionary<
            (string Action, string Parameter),
            IReadOnlyList<WorkflowOption>
        >
    > ParameterOptionsAsync(
        WorkflowKindModel kind,
        string scope,
        Func<string, bool> named,
        CancellationToken cancellationToken
    )
    {
        var options =
            new Dictionary<
                (string Action, string Parameter),
                IReadOnlyList<WorkflowOption>
            >();
        foreach ((string key, WorkflowActionSource action) in kind.Kind.Actions)
        {
            if (!named(key))
            {
                continue;
            }
            foreach (
                (
                    string parameter,
                    WorkflowOptionSource source
                ) in action.Options
            )
            {
                options.Add(
                    (key, parameter),
                    await source(services, scope, cancellationToken)
                        .ConfigureAwait(false)
                );
            }
        }
        return options;
    }
}
