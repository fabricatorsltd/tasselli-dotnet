using System.Collections.Frozen;
using System.Reflection;
using System.Runtime.CompilerServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.ValueGeneration;
using Microsoft.Extensions.Options;

namespace Tasselli.Workflows.EntityFrameworkCore;

// The kinds as the models of the host map them. It reads the model only.
internal sealed class WorkflowModels(
    WorkflowKinds kinds,
    IWorkflowEffects effects,
    IOptions<WorkflowOptions> options
)
{
    private readonly ConditionalWeakTable<IModel, WorkflowModel> _models = [];

    // Throws while a kind that the model maps lacks its state or its tables.
    public WorkflowModel Of(DbContext context)
    {
        IModel model = context.Model;
        return _models.TryGetValue(model, out WorkflowModel? known)
            ? known
            : _models.GetValue(model, _ => Read(context));
    }

    private WorkflowModel Read(DbContext context)
    {
        var types = new Dictionary<IReadOnlyTypeBase, WorkflowKindModel>();
        foreach (WorkflowKind kind in kinds.All)
        {
            if (context.Model.FindEntityType(kind.EntityType) is not { } type)
            {
                continue;
            }
            WorkflowKindModel mapped = Read(context, kind, type);
            foreach (IEntityType derived in type.GetDerivedTypesInclusive())
            {
                types.Add(derived, mapped);
            }
        }
        if (
            types.Count > 0
            && (
                context.Model.FindEntityType(typeof(WorkflowRecord)) is null
                || context.Model.FindEntityType(typeof(WorkflowVersionRecord))
                    is null
            )
        )
        {
            throw new InvalidOperationException(
                context.GetType().Name
                    + " does not map the workflow tables: call ApplyTasselliWorkflows in OnModelCreating."
            );
        }
        return new WorkflowModel(types.ToFrozenDictionary());
    }

    private WorkflowKindModel Read(
        DbContext context,
        WorkflowKind kind,
        IEntityType type
    )
    {
        IKey key = type.FindPrimaryKey()
            ?? throw Unmapped(kind, "has no primary key");
        if (
            type.FindProperty(kind.State.Name)
                is not { IsConcurrencyToken: true, IsNullable: false } state
            || state.ClrType != typeof(string)
            || state.GetMaxLength() is not { } length
            || length > WorkflowLimits.MaximumKeyLength
        )
        {
            throw Unmapped(
                kind,
                "needs HasWorkflowState for " + kind.State.Name
            );
        }
        foreach (
            string column in kind
                .Fields.Values.OfType<WorkflowColumn>()
                .Select(field => field.Property)
        )
        {
            Find(kind, type, column);
        }
        return new WorkflowKindModel(
            kind,
            state,
            Find(kind, type, kind.Variant),
            Find(kind, type, kind.Since),
            key,
            // A version of the row, unlike the column of the tenant, changes with it.
            HasVersion: type.GetProperties()
                .Any(property =>
                    property.IsConcurrencyToken
                    && property != state
                    && property.GetAfterSaveBehavior()
                        != PropertySaveBehavior.Throw
                ),
            new WorkflowCatalog(
                effects.Offer(kind, type.Model) with
                {
                    Languages = [.. options.Value.Languages],
                    MaximumWorkflows = options.Value.MaximumWorkflows,
                    StartEffects = !key.Properties.Any(property =>
                        IsGenerated(context, property)
                    ),
                }
            )
        );
    }

    private static IProperty? Find(
        WorkflowKind kind,
        IEntityType type,
        PropertyInfo? property
    ) => property is null ? null : Find(kind, type, property.Name);

    private static IProperty Find(
        WorkflowKind kind,
        IEntityType type,
        string property
    ) =>
        type.FindProperty(property)
        ?? throw Unmapped(
            kind,
            "names " + property + ", which is not a column of the entity"
        );

    // Whether the key is known only after the insert.
    private static bool IsGenerated(DbContext context, IProperty property) =>
        property.ValueGenerated != ValueGenerated.Never
        && (
            !context
                .GetService<IValueGeneratorSelector>()
                .TrySelect(
                    property,
                    property.DeclaringType,
                    out ValueGenerator? generator
                )
            || generator is null
            || generator.GeneratesTemporaryValues
        );

    private static InvalidOperationException Unmapped(
        WorkflowKind kind,
        string reason
    ) =>
        new(
            "The workflow kind '"
                + kind.Key
                + "' of "
                + kind.EntityType.Name
                + " "
                + reason
                + "."
        );
}

internal sealed class WorkflowModel(
    FrozenDictionary<IReadOnlyTypeBase, WorkflowKindModel> types
)
{
    public bool IsEmpty => types.Count == 0;

    public IEnumerable<WorkflowKindModel> Kinds => types.Values.Distinct();

    public WorkflowKindModel? Find(IReadOnlyTypeBase? type) =>
        type is not null && types.TryGetValue(type, out WorkflowKindModel? kind)
            ? kind
            : null;
}

internal sealed record WorkflowKindModel(
    WorkflowKind Kind,
    IProperty State,
    IProperty? Variant,
    IProperty? Since,
    IKey Key,
    bool HasVersion,
    WorkflowCatalog Catalog
);
