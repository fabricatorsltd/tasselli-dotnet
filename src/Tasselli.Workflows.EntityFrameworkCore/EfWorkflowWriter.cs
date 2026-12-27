using System.Runtime.ExceptionServices;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.Extensions.DependencyInjection;

namespace Tasselli.Workflows.EntityFrameworkCore;

// The publications in the context and the transaction of the caller. It never commits, never clears the context and
// never tries again: all of that is the caller's.
internal sealed partial class EfWorkflowManagement
{
    private const string Savepoint = "tasselli_workflow";

    public async Task<WorkflowVersion> PublishAsync(
        DbContext db,
        string scope,
        Guid id,
        int revision,
        CancellationToken cancellationToken
    )
    {
        await RequireCallerAsync(db, scope, cancellationToken)
            .ConfigureAwait(false);
        (
            Stored stored,
            WorkflowInForce? inForce,
            WorkflowVersion version,
            string json
        ) = await CheckedAsync(db, scope, id, revision, cancellationToken)
            .ConfigureAwait(false);
        await WriteAsync(
                db,
                () =>
                    AddVersionAsync(
                        db,
                        stored,
                        inForce,
                        version,
                        Guid.NewGuid(),
                        json,
                        seed: false,
                        cancellationToken
                    ),
                WorkflowErrors.DraftChanged,
                cancellationToken
            )
            .ConfigureAwait(false);
        return version;
    }

    public async Task<bool> SeedAsync(
        DbContext db,
        string scope,
        string kind,
        string? variant,
        JsonElement definition,
        CancellationToken cancellationToken
    )
    {
        string name = SeededVariant(variant);
        await RequireCallerAsync(db, scope, cancellationToken)
            .ConfigureAwait(false);
        WorkflowKindModel mapped = Seeded(db, kind, name);
        string hash = WorkflowRecord.Hash(scope, kind, name);
        Stored? found = await ByHashAsync(db, hash, cancellationToken)
            .ConfigureAwait(false);
        if (found is { Version: > 0 })
        {
            return false;
        }
        string json = TextOf(definition);
        WorkflowInForce? inForce = await ValidateAsync(
                db,
                mapped,
                scope,
                name,
                json,
                cancellationToken
            )
            .ConfigureAwait(false);
        var version = new WorkflowVersion(1, clock.GetUtcNow());
        if (found is not null)
        {
            // Somebody is drawing the first version. The draft stays, to be published after this one.
            await WriteAsync(
                    db,
                    () =>
                        AddVersionAsync(
                            db,
                            found,
                            inForce,
                            version,
                            Guid.NewGuid(),
                            json,
                            seed: true,
                            cancellationToken
                        ),
                    WorkflowErrors.Changed,
                    cancellationToken
                )
                .ConfigureAwait(false);
            return true;
        }
        await RequireRoomAsync(db, scope, kind, cancellationToken)
            .ConfigureAwait(false);
        await WriteAsync(
                db,
                async () =>
                {
                    try
                    {
                        return await AddWorkflowAsync(
                                db,
                                Stored.New(Guid.NewGuid(), scope, kind, name),
                                inForce,
                                version,
                                json,
                                cancellationToken
                            )
                            .ConfigureAwait(false);
                    }
                    catch (DbUpdateException failure)
                    {
                        // The unique key lets one of two seeds win. PostgreSQL answers nothing before the way back.
                        await BackAsync(db, failure).ConfigureAwait(false);
                        if (
                            await ByHashAsync(db, hash, cancellationToken)
                                .ConfigureAwait(false)
                            is not null
                        )
                        {
                            return false;
                        }
                        throw;
                    }
                },
                WorkflowErrors.Changed,
                cancellationToken
            )
            .ConfigureAwait(false);
        return true;
    }

    // Everything that can be refused before anything is read.
    private Task RequireCallerAsync(
        DbContext db,
        string scope,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(scope);
        // One of System.Transactions is not here either: EF Core makes no savepoint in it.
        if (db.Database.CurrentTransaction is not { SupportsSavepoints: true })
        {
            throw new InvalidOperationException(
                "IWorkflowWriter works in the transaction of the caller, and with savepoints: begin one with Database.BeginTransaction, or give one to Database.UseTransaction, with MultipleActiveResultSets off on SQL Server. A TransactionScope and Database.EnlistTransaction do not do. Nothing was saved."
            );
        }
        // Not from an action, and not in a context that cannot save.
        WorkflowTracking.Of(db).RequireUsable();
        return versions.RequireStoreAsync(db, scope, cancellationToken);
    }

    // The changes of the caller come first, in a save of their own: a failure is then theirs or ours, and going back
    // to the savepoint undoes no row that the context believes stored. The row of the workflow is changed outside
    // SaveChanges, so without the savepoint a caller that catches a failure and commits would leave a workflow whose
    // version does not exist.
    private async Task WriteAsync(
        DbContext db,
        Func<Task<bool>> write,
        string lost,
        CancellationToken cancellationToken
    )
    {
        await services
            .GetRequiredService<IWorkflows>()
            .SaveAsync(db, cancellationToken)
            .ConfigureAwait(false);
        await db
            .Database.CurrentTransaction!.CreateSavepointAsync(
                Savepoint,
                cancellationToken
            )
            .ConfigureAwait(false);
        var added = new List<EntityEntry>();
        void Added(object? sender, EntityTrackedEventArgs tracked)
        {
            if (tracked.Entry.State == EntityState.Added)
            {
                added.Add(tracked.Entry);
            }
        }
        db.ChangeTracker.Tracked += Added;
        try
        {
            if (!await write().ConfigureAwait(false))
            {
                throw new WorkflowException(lost);
            }
            // A caller that publishes many times would keep them all. SQL Server has no release, and EF Core sends none.
            await db
                .Database.CurrentTransaction!.ReleaseSavepointAsync(
                    Savepoint,
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (Exception failure)
        {
            // With the audit entry, or the next save of the caller would store them.
            foreach (
                EntityEntry entry in added.Where(entry =>
                    entry.State != EntityState.Detached
                )
            )
            {
                entry.State = EntityState.Detached;
            }
            await BackAsync(db, failure).ConfigureAwait(false);
            throw;
        }
        finally
        {
            db.ChangeTracker.Tracked -= Added;
        }
        // Up to 256 KiB, which the caller has no use for.
        foreach (
            EntityEntry entry in added.Where(entry =>
                entry.Entity is WorkflowRecord or WorkflowVersionRecord
            )
        )
        {
            entry.State = EntityState.Detached;
        }
    }

    // When the transaction itself is gone, as for the victim of a deadlock, the way back throws. The caller gets the
    // first failure, which its execution strategy may know.
    private static async Task BackAsync(DbContext db, Exception failure)
    {
        try
        {
            await (
                db.Database.CurrentTransaction
                ?? throw new InvalidOperationException(
                    "The transaction is over."
                )
            )
                .RollbackToSavepointAsync(Savepoint, CancellationToken.None)
                .ConfigureAwait(false);
        }
        catch (Exception)
        {
            ExceptionDispatchInfo.Throw(failure);
        }
    }
}
