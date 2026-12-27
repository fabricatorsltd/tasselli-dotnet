using System.Runtime.CompilerServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Metadata;

namespace Tasselli.Workflows.EntityFrameworkCore;

// The moves that a context holds and has not saved, and whether it can still save. ChangeTracker.Clear() and
// the return of a pooled context tell nobody, so a row that is never saved is tracked beside the moves: when it is
// gone, so is everything the moves had added.
internal sealed class WorkflowTracking
{
    private static readonly ConditionalWeakTable<
        DbContext,
        WorkflowTracking
    > Contexts = [];

    private readonly Dictionary<object, WorkflowPending> _moves = new(
        ReferenceEqualityComparer.Instance
    );
    private WorkflowVersionRecord? _marker;
    private bool _blocked;
    private bool _saving;

    // While the effects of a move run, nothing is saved and nothing else moves.
    public bool Running { get; set; }

    public static WorkflowTracking Of(DbContext context)
    {
        WorkflowTracking known = Contexts.GetOrCreateValue(context);
        if (
            known._marker is { } marker
            && context.Entry(marker).State == EntityState.Detached
        )
        {
            known._marker = null;
            known._moves.Clear();
            known._blocked = false;
            known._saving = false;
            known.Running = false;
        }
        return known;
    }

    public void RequireUsable()
    {
        if (Running)
        {
            throw new InvalidOperationException(
                "An action of a workflow cannot save the context or move an entity."
            );
        }
        if (_blocked)
        {
            throw new InvalidOperationException(
                "A workflow move of this context failed, and what it had added is still there, so the context cannot save. Use a new context, or ChangeTracker.Clear() and read the entity again."
            );
        }
    }

    public IReadOnlySet<object> Moved() =>
        _moves.Keys.ToHashSet<object>(ReferenceEqualityComparer.Instance);

    public bool Holds(object entity) => _moves.ContainsKey(entity);

    public void Begin(DbContext context, object entity, WorkflowPending move)
    {
        _moves.Add(entity, move);
        Mark(context);
    }

    public void Block(DbContext context)
    {
        _blocked = true;
        Mark(context);
    }

    // What the save is about to write: every changed state was set by a move, and every move is still whole.
    public void Check(DbContext context, WorkflowModel model)
    {
        RequireUsable();
        // Finds the changes too, unless the host turned that off: EF Core does it only after the interceptors.
        List<EntityEntry> changed =
        [
            .. context
                .ChangeTracker.Entries()
                .Where(entry =>
                    entry.State is EntityState.Added or EntityState.Modified
                    && model.Find(entry.Metadata) is not null
                ),
        ];
        if (_moves.Count > 0)
        {
            CheckMoves(context);
        }
        foreach (EntityEntry entry in changed)
        {
            PropertyEntry state = entry.Property(
                model.Find(entry.Metadata)!.State
            );
            if (
                !_moves.ContainsKey(entry.Entity)
                && (
                    entry.State == EntityState.Added
                    || !Equals(state.OriginalValue, state.CurrentValue)
                )
            )
            {
                throw new InvalidOperationException(
                    "The state of a "
                        + entry.Metadata.DisplayName()
                        + " was set without its workflow. Use StartAsync, MoveAsync, TriggerAsync or PlaceAsync of IWorkflows. Nothing was saved."
                );
            }
        }
        foreach ((object entity, WorkflowPending move) in _moves)
        {
            move.Deleting = context.Entry(entity).State == EntityState.Deleted;
        }
        _saving = _moves.Count > 0;
    }

    public void Saved(DbContext context)
    {
        _saving = false;
        Forget(context);
    }

    public void Failed(DbContext context)
    {
        _saving = false;
        if (_moves.Count > 0)
        {
            Block(context);
        }
    }

    private void CheckMoves(DbContext context)
    {
        // The audit trail saves again before the end of a save is told here: by then the moves are stored.
        Forget(context);
        if (
            _saving && _moves.Count > 0
            || _moves.Any(move => !move.Value.IsWhole(context.Entry(move.Key)))
        )
        {
            Block(context);
            throw new InvalidOperationException(
                _saving
                    ? "An earlier save of a workflow move was stopped. Use a new context, or ChangeTracker.Clear() and read the entity again. Nothing was saved."
                    : "An entity was changed back or detached after its workflow move, and what the move had added is still there. Use a new context, or ChangeTracker.Clear() and read the entity again. Nothing was saved."
            );
        }
    }

    // Drops the moves that are stored: after SaveChanges(false) they stay until the host accepts them.
    private void Forget(DbContext context)
    {
        foreach (
            object entity in _moves
                .Where(move => move.Value.IsStored(context.Entry(move.Key)))
                .Select(move => move.Key)
                .ToList()
        )
        {
            _moves.Remove(entity);
        }
        if (_moves.Count == 0 && !_blocked && _marker is { } marker)
        {
            context.Entry(marker).State = EntityState.Detached;
            _marker = null;
        }
    }

    private void Mark(DbContext context)
    {
        _marker ??= new WorkflowVersionRecord { Id = Guid.NewGuid() };
        if (context.Entry(_marker).State == EntityState.Detached)
        {
            context.Attach(_marker);
        }
    }
}

// A state that a move set. From is null for a new entity.
internal sealed class WorkflowPending(IProperty state, string? from, string to)
{
    // Whether the running save deletes the entity, which is then tracked no more.
    public bool Deleting { get; set; }

    public bool IsWhole(EntityEntry entry)
    {
        // A deleted row is still compared with the state that was loaded.
        if (entry.State == EntityState.Detached)
        {
            return false;
        }
        PropertyEntry current = entry.Property(state);
        return Equals(current.CurrentValue, to)
            && (
                from is null
                    ? entry.State == EntityState.Added
                    : Equals(current.OriginalValue, from)
                        && (
                            current.IsModified
                            || entry.State == EntityState.Deleted
                        )
            );
    }

    public bool IsStored(EntityEntry entry)
    {
        if (entry.State is not (EntityState.Unchanged or EntityState.Modified))
        {
            return Deleting && entry.State == EntityState.Detached;
        }
        PropertyEntry current = entry.Property(state);
        return !current.IsModified
            && Equals(current.OriginalValue, to)
            && Equals(current.CurrentValue, to);
    }
}

// Refuses a changed state that no move set, and tells the tracking how a save ended.
internal sealed class WorkflowSaveInterceptor(WorkflowModels models)
    : SaveChangesInterceptor
{
    public override InterceptionResult<int> SavingChanges(
        DbContextEventData eventData,
        InterceptionResult<int> result
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        Check(eventData.Context);
        return result;
    }

    public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
        DbContextEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        Check(eventData.Context);
        return ValueTask.FromResult(result);
    }

    public override int SavedChanges(
        SaveChangesCompletedEventData eventData,
        int result
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        End(eventData.Context, saved: true);
        return result;
    }

    public override ValueTask<int> SavedChangesAsync(
        SaveChangesCompletedEventData eventData,
        int result,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        End(eventData.Context, saved: true);
        return ValueTask.FromResult(result);
    }

    public override void SaveChangesFailed(DbContextErrorEventData eventData)
    {
        ArgumentNullException.ThrowIfNull(eventData);
        End(eventData.Context, saved: false);
    }

    public override Task SaveChangesFailedAsync(
        DbContextErrorEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        End(eventData.Context, saved: false);
        return Task.CompletedTask;
    }

    public override void SaveChangesCanceled(DbContextEventData eventData)
    {
        ArgumentNullException.ThrowIfNull(eventData);
        End(eventData.Context, saved: false);
    }

    public override Task SaveChangesCanceledAsync(
        DbContextEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        End(eventData.Context, saved: false);
        return Task.CompletedTask;
    }

    // EF reports a concurrency failure here instead of SaveChangesFailed.
    public override InterceptionResult ThrowingConcurrencyException(
        ConcurrencyExceptionEventData eventData,
        InterceptionResult result
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        End(eventData.Context, saved: false);
        return result;
    }

    public override ValueTask<InterceptionResult> ThrowingConcurrencyExceptionAsync(
        ConcurrencyExceptionEventData eventData,
        InterceptionResult result,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        End(eventData.Context, saved: false);
        return ValueTask.FromResult(result);
    }

    private void Check(DbContext? context)
    {
        if (
            context is not null
            && models.Of(context) is { IsEmpty: false } model
        )
        {
            WorkflowTracking.Of(context).Check(context, model);
        }
    }

    private void End(DbContext? context, bool saved)
    {
        if (context is null || models.Of(context).IsEmpty)
        {
            return;
        }
        var tracking = WorkflowTracking.Of(context);
        if (saved)
        {
            tracking.Saved(context);
        }
        else
        {
            tracking.Failed(context);
        }
    }
}
