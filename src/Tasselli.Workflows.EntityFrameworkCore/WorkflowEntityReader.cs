using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Workflows.EntityFrameworkCore;

// Reads the fields of one entity during one call.
internal sealed class WorkflowEntityReader(
    DbContext db,
    EntityEntry entry,
    WorkflowKind kind,
    WorkflowCatalog catalog,
    IWorkflowCustomFields? customFields
)
{
    // The entity as it was loaded, with its columns only: what a request changed is not in it, nor is a related entity.
    private readonly Lazy<object> _loaded = new(() =>
        entry.State == EntityState.Added
            ? entry.Entity
            : entry.OriginalValues.ToObject()
    );

    public async ValueTask ReadAsync(
        IReadOnlyList<string> fields,
        WorkflowValues values,
        CancellationToken cancellationToken
    )
    {
        HashSet<string>? custom = null;
        foreach (string field in fields)
        {
            if (
                !kind.Fields.TryGetValue(field, out WorkflowFieldSource? source)
            )
            {
                (custom ??= new(StringComparer.Ordinal)).Add(
                    field[WorkflowKeys.CustomPrefix.Length..]
                );
                continue;
            }
            switch (source)
            {
                case WorkflowPeople people:
                    await ReadAsync(field, people, values, cancellationToken)
                        .ConfigureAwait(false);
                    break;
                case WorkflowComputed computed:
                    values.Set(
                        field,
                        WorkflowValue.From(
                            Type(field),
                            await computed
                                .Read(entry.Entity, db, cancellationToken)
                                .ConfigureAwait(false)
                        )
                    );
                    break;
                default:
                    ReadColumn(field, source, values);
                    break;
            }
        }
        if (custom is not null)
        {
            await ReadCustomAsync(custom, values, cancellationToken)
                .ConfigureAwait(false);
        }
    }

    // What an action may have changed. The rest was read once, before the state changed.
    public void Refresh(IReadOnlyList<string> fields, WorkflowValues values)
    {
        foreach (string field in fields)
        {
            if (
                !kind.Fields.TryGetValue(field, out WorkflowFieldSource? source)
                || source is WorkflowPeople or WorkflowComputed
            )
            {
                continue;
            }
            ReadColumn(field, source, values);
            if (!values.Current(field).Reads(Type(field)))
            {
                throw new WorkflowException(
                    WorkflowErrors.Broken,
                    "The field '" + field + "' cannot be read."
                );
            }
        }
    }

    private void ReadColumn(
        string field,
        WorkflowFieldSource source,
        WorkflowValues values
    )
    {
        switch (source)
        {
            case WorkflowColumn column:
                values.Set(
                    field,
                    WorkflowValue.From(
                        Type(field),
                        entry.Property(column.Property).CurrentValue
                    )
                );
                break;
            case WorkflowPerson person:
                values.SetPeople(
                    field,
                    People(person.Read(_loaded.Value)),
                    People(person.Read(entry.Entity))
                );
                break;
            case WorkflowAddress address:
                values.Set(
                    field,
                    WorkflowValue.Address(address.Read(entry.Entity))
                );
                break;
            default:
                throw new InvalidOperationException(
                    "Unknown source of a workflow field."
                );
        }
    }

    // With a changed entity the rows are read for both: the team that a request just put in it is not the one that
    // was loaded.
    private async ValueTask ReadAsync(
        string field,
        WorkflowPeople people,
        WorkflowValues values,
        CancellationToken cancellationToken
    )
    {
        var loaded = WorkflowValue.People(
            await people
                .Read(_loaded.Value, db, cancellationToken)
                .ConfigureAwait(false)
        );
        values.SetPeople(
            field,
            loaded,
            entry.State == EntityState.Unchanged
                ? loaded
                : WorkflowValue.People(
                    await people
                        .Read(entry.Entity, db, cancellationToken)
                        .ConfigureAwait(false)
                )
        );
    }

    private async ValueTask ReadCustomAsync(
        HashSet<string> keys,
        WorkflowValues values,
        CancellationToken cancellationToken
    )
    {
        IReadOnlyDictionary<string, object?> read = await customFields!
            .ReadAsync(db, kind.Key, entry.Entity, keys, cancellationToken)
            .ConfigureAwait(false);
        foreach (string key in keys)
        {
            values.Set(
                WorkflowKeys.CustomPrefix + key,
                read.GetValueOrDefault(key) is { } value
                    ? WorkflowValue.From(
                        Type(WorkflowKeys.CustomPrefix + key),
                        value
                    )
                    : WorkflowValue.Empty
            );
        }
    }

    private WorkflowFieldType Type(string field) => catalog.Field(field)!.Type;

    private static WorkflowValue People(AuthenticationSubject? person) =>
        person is null ? WorkflowValue.Empty : WorkflowValue.People([person]);
}
