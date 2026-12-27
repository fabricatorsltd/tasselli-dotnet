using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;

namespace Tasselli.Workflows.EntityFrameworkCore;

// What a transition can do beside the actions of the host, and what is recorded of a move. One implementation holds
// all of it: the notifications, the mails, the webhooks and the audit entry.
internal interface IWorkflowEffects
{
    // What the code declares, with the effects whose writer is registered. Asked once for each model.
    WorkflowKindInfo Offer(WorkflowKind kind);

    // Adds the rows of one effect that is no action. The columns of the entity were read again just before, so the
    // values hold what the earlier actions changed. An exception blocks the context.
    Task WriteAsync(
        WorkflowRun run,
        WorkflowEffect effect,
        CancellationToken cancellationToken
    );

    // After the state and every effect of a move, a start or a placement, and before the save. An exception blocks
    // the context.
    Task MovedAsync(WorkflowRun run, CancellationToken cancellationToken);
}

// A move while its effects are added to the context of the caller.
internal sealed record WorkflowRun(
    IServiceProvider Services,
    DbContext Db,
    EntityEntry Entry,
    WorkflowKind Kind,
    WorkflowMove Move,
    WorkflowDecision Decision,
    WorkflowDefinition Definition,
    WorkflowCatalog Catalog,
    WorkflowValues Values,
    WorkflowTextValues Texts
);

internal sealed class NoWorkflowEffects : IWorkflowEffects
{
    public WorkflowKindInfo Offer(WorkflowKind kind) => kind.Info;

    public Task WriteAsync(
        WorkflowRun run,
        WorkflowEffect effect,
        CancellationToken cancellationToken
    ) => throw new WorkflowException(WorkflowErrors.Broken);

    public Task MovedAsync(
        WorkflowRun run,
        CancellationToken cancellationToken
    ) => Task.CompletedTask;
}
