using System.Linq.Expressions;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Tasselli.Kernel.Security.Authorization;

namespace Tasselli.Workflows.EntityFrameworkCore;

/// <summary>
/// Reads and changes the state of an entity as its workflow says. Every
/// call takes the context that tracks the entity, and a move is saved with
/// whatever else that context holds. A refusal is a WorkflowException. When
/// a move fails after the state was set, or its save fails, the context
/// cannot save any more: use a new one, or ChangeTracker.Clear() and read
/// the entity again. Detaching every entry one by one also makes a refused
/// context save again: use Clear(). An entity is loaded by a query: one that
/// was attached from a request carries values that nobody read.
/// </summary>
public interface IWorkflows
{
    /// <summary>The state that was loaded, and the transitions from it that the actor may make. A null locale is the first language.</summary>
    Task<WorkflowView> ViewAsync<TEntity>(
        DbContext db,
        TEntity entity,
        PermissionActor actor,
        string? locale,
        CancellationToken cancellationToken
    )
        where TEntity : class;

    /// <summary>Gives a new entity its first state, after it was added to the context and before the first save.</summary>
    Task<WorkflowMove> StartAsync<TEntity>(
        DbContext db,
        TEntity entity,
        PermissionActor actor,
        CancellationToken cancellationToken
    )
        where TEntity : class;

    /// <summary>Makes a transition. The locale is the one of the message when a condition is not met.</summary>
    Task<WorkflowMove> MoveAsync<TEntity>(
        DbContext db,
        TEntity entity,
        string transition,
        PermissionActor actor,
        string? locale,
        CancellationToken cancellationToken
    )
        where TEntity : class;

    /// <summary>
    /// Makes a transition, also when its conditions are not met, if the actor
    /// is one of those who may pass them and gives a reason: 1 to
    /// WorkflowLimits.MaximumReasonLength characters, without the white space
    /// around it. A longer one gets Workflows.ReasonTooLong. From anybody else,
    /// and without a reason, the answer is Workflows.ConditionNotMet. The
    /// reason goes in the audit entry of the move, and is ignored when the
    /// conditions are met.
    /// </summary>
    Task<WorkflowMove> MoveAsync<TEntity>(
        DbContext db,
        TEntity entity,
        string transition,
        PermissionActor actor,
        string? locale,
        string? reason,
        CancellationToken cancellationToken
    )
        where TEntity : class;

    /// <summary>Makes the first transition that answers to the trigger. Null when none from this state does with its conditions met.</summary>
    Task<WorkflowMove?> TriggerAsync<TEntity>(
        DbContext db,
        TEntity entity,
        string trigger,
        PermissionActor actor,
        CancellationToken cancellationToken
    )
        where TEntity : class;

    /// <summary>
    /// Sets a state without a transition: an import, a changed variant, a
    /// repair. It checks no rule and has no effect but the state, so the host
    /// decides who may call it. The workflow has to hold the state, not retired.
    /// </summary>
    Task<WorkflowMove> PlaceAsync<TEntity>(
        DbContext db,
        TEntity entity,
        string state,
        PermissionActor actor,
        CancellationToken cancellationToken
    )
        where TEntity : class;

    /// <summary>
    /// SaveChangesAsync, with Workflows.Changed when an entity moved here was
    /// changed by someone else. In a serializable or snapshot transaction the
    /// database refuses the later save itself, as a DbUpdateException. When the
    /// answer of a commit is lost, a retrying strategy can report
    /// Workflows.Changed or a DbUpdateException for the caller's own move,
    /// which is stored once with its effects. A move is saved only where a
    /// failed save takes back every row. This and SaveChanges throw
    /// InvalidOperationException, before anything is written, in a transaction
    /// of the context with Database.AutoSavepointsEnabled off or without
    /// savepoints, as on SQL Server with MultipleActiveResultSets, in a
    /// TransactionScope, after Database.EnlistTransaction, and with
    /// AutoTransactionBehavior.Never and no transaction.
    /// </summary>
    Task SaveAsync(DbContext db, CancellationToken cancellationToken);

    /// <summary>The states of a workflow, in the order of the administrator and with the retired ones, for a board or a filter.</summary>
    Task<IReadOnlyList<WorkflowState>> StatesAsync<TEntity>(
        DbContext db,
        string scope,
        string? variant,
        string? locale,
        CancellationToken cancellationToken
    )
        where TEntity : class;

    /// <summary>
    /// A filter on variant and state only. The caller still filters by tenant.
    /// The names of the states given to the function are in the first language.
    /// An entity in a state that its workflow lacks matches no filter. The
    /// database compares the keys: where it ignores case, two variants that
    /// differ only in case are one for the filter.
    /// </summary>
    Task<Expression<Func<TEntity, bool>>> WhereAsync<TEntity>(
        DbContext db,
        string scope,
        Func<WorkflowState, bool> states,
        CancellationToken cancellationToken
    )
        where TEntity : class;
}

/// <summary>
/// Publishes workflows in the context and the open transaction of the caller,
/// so that they commit or roll back with its other changes. It does no
/// authorization, as IWorkflowManagement. It needs a transaction of
/// Database.BeginTransaction or Database.UseTransaction with savepoints:
/// otherwise, and in a TransactionScope or after Database.EnlistTransaction,
/// it throws InvalidOperationException before anything is read. Before it
/// writes, it saves the pending changes of the context, as IWorkflows.SaveAsync
/// does; they stay in the transaction also when the publication is then
/// refused. It never commits and never tries again. After a failure nothing of
/// the publication is left, and the caller rolls back. To try again it uses a
/// new context, or ChangeTracker.Clear() and makes its changes again: the old
/// one takes the rows that were rolled back for stored. The row of the workflow
/// stays locked until the transaction ends, and for the first version of a
/// variant the one of the workflow without variant too. Others see the version
/// after the commit.
/// </summary>
public interface IWorkflowWriter
{
    /// <summary>IWorkflowManagement.PublishAsync in the transaction of the caller. Workflows.DraftChanged when the revision is not the one read, or when another publication came first. Workflows.WrongStore when the context is not the database of the scope.</summary>
    Task<WorkflowVersion> PublishAsync(
        DbContext db,
        string scope,
        Guid id,
        int revision,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// IWorkflowManagement.SeedAsync in the transaction of the caller. When
    /// a version is already published it writes nothing, and leaves the pending
    /// changes to the caller. Workflows.Changed when another request seeded,
    /// published or changed the draft at the same time: roll back, and call it
    /// again in a new transaction and a new context. Workflows.WrongStore when the context is not
    /// the database of the scope.
    /// </summary>
    /// <returns>Whether this call published it.</returns>
    Task<bool> SeedAsync(
        DbContext db,
        string scope,
        string kind,
        string? variant,
        JsonElement definition,
        CancellationToken cancellationToken
    );
}

/// <summary>A move that was made, saved with the context.</summary>
/// <param name="Id">The id of the move.</param>
/// <param name="Kind">The kind of the entity.</param>
/// <param name="EntityKey">The primary key as text, a JSON array when it has several columns; empty while the database has not generated it.</param>
/// <param name="Scope">The scope.</param>
/// <param name="Version">The version of the workflow that decided.</param>
/// <param name="Transition">The transition; null for a start and a placement.</param>
/// <param name="From">The state before; null for a new entity.</param>
/// <param name="To">The state after.</param>
/// <param name="Actor">Who made it.</param>
/// <param name="At">When.</param>
/// <param name="Authority">What admitted it: "everyone", "person:", "permission:", "role:" or "trigger:" with the key, "start" or "place".</param>
public sealed record WorkflowMove(
    Guid Id,
    string Kind,
    string EntityKey,
    string Scope,
    int Version,
    string? Transition,
    string? From,
    string To,
    PermissionActor Actor,
    DateTimeOffset At,
    string Authority
)
{
    /// <summary>What the person wrote to pass the conditions; null when they were met. It is free text: do not log it, and send it only on purpose.</summary>
    public string? OverrideReason { get; init; }

    /// <summary>The conditions that the person passed; empty when they were met.</summary>
    public IReadOnlyList<WorkflowUnmetCondition> Unmet { get; init; } = [];

    /// <summary>The move without the reason, which a log must not get by accident.</summary>
    public override string ToString() =>
        $"WorkflowMove {{ Id = {Id}, Kind = {Kind}, EntityKey = {EntityKey}, Scope = {Scope}, Version = {Version}, Transition = {Transition}, From = {From}, To = {To}, Authority = {Authority} }}";
}

/// <summary>What the page of an entity shows.</summary>
/// <param name="State">The state. One that the workflow lacks has its key as name.</param>
/// <param name="Transitions">The buttons.</param>
public sealed record WorkflowView(
    WorkflowState State,
    IReadOnlyList<WorkflowTransitionView> Transitions
);

/// <summary>A button.</summary>
/// <param name="Key">The key of the transition.</param>
/// <param name="Label">The name shown.</param>
/// <param name="To">Where it leads.</param>
/// <param name="Allowed">Whether the conditions are met now.</param>
/// <param name="Message">The message of the administrator when they are not.</param>
public sealed record WorkflowTransitionView(
    string Key,
    string Label,
    WorkflowState To,
    bool Allowed,
    string? Message
)
{
    /// <summary>Whether this actor may make the transition all the same, with a reason: the conditions are not met, and Allowed is false.</summary>
    public bool CanOverride { get; init; }
}

/// <summary>Code of the host that a transition runs. AddTasselliWorkflows registers it as scoped, unless the host did before.</summary>
/// <typeparam name="TEntity">The entity of the kind.</typeparam>
public interface IWorkflowAction<TEntity>
    where TEntity : class
{
    /// <summary>Changes tracked entities and adds rows. It never saves, never calls another system and cannot start a move: a save or a move inside it throws.</summary>
    Task RunAsync(
        WorkflowActionContext<TEntity> context,
        CancellationToken cancellationToken
    );
}

/// <summary>What an action works on.</summary>
/// <typeparam name="TEntity">The entity of the kind.</typeparam>
/// <param name="Db">The context of the caller.</param>
/// <param name="Entity">The entity, already in its new state.</param>
/// <param name="Move">The move.</param>
/// <param name="Parameters">What the administrator chose, by key.</param>
public sealed record WorkflowActionContext<TEntity>(
    DbContext Db,
    TEntity Entity,
    WorkflowMove Move,
    IReadOnlyDictionary<string, string> Parameters
)
    where TEntity : class;

/// <summary>The fields that a customer added.</summary>
public interface IWorkflowCustomFields
{
    /// <summary>
    /// The custom fields of a kind; a definition names them with "custom."
    /// before the key. One of type Person or Address is left out and logged:
    /// only the code declares those.
    /// </summary>
    Task<IReadOnlyList<WorkflowField>> ListAsync(
        string kind,
        string scope,
        string? variant,
        CancellationToken cancellationToken
    );

    /// <summary>The values of the given keys. One that is not returned is empty.</summary>
    Task<IReadOnlyDictionary<string, object?>> ReadAsync(
        DbContext db,
        string kind,
        object entity,
        IReadOnlySet<string> keys,
        CancellationToken cancellationToken
    );
}
