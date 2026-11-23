using System.Data.Common;
using System.Runtime.CompilerServices;
using System.Transactions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Metadata;

namespace Fabricators.Auditing.EntityFrameworkCore;

/// <summary>
/// Remembers, per context lease, the audited entities whose original values
/// came from the database: loaded by a tracking query, or written by a save
/// of that context. An entity stops being known when it is detached or
/// tracked again by anything but a query (Attach, Update, Add), and a pooled
/// context starts empty on each lease. Any other modified audited entity is
/// disconnected. Inside an explicit or ambient (TransactionScope)
/// transaction, saved entities are unknown until it commits, so a transaction
/// disposed without commit leaves them unknown (and the next transaction
/// started drops them); a rollback forgets everything
/// the lease knew,
/// because the tracked values may now differ from the database. One shared
/// instance, because EF keys its internal service provider on singleton
/// interceptors.
/// </summary>
internal sealed class AuditLoadTracker
    : IMaterializationInterceptor,
        IDbTransactionInterceptor
{
    public static readonly AuditLoadTracker Instance = new();

    private static readonly ConditionalWeakTable<DbContext, Known> Loaded = [];

    private AuditLoadTracker() { }

    public object InitializedInstance(
        MaterializationInterceptionData materializationData,
        object entity
    )
    {
        if (
            materializationData.QueryTrackingBehavior
                == QueryTrackingBehavior.TrackAll
            && IsAudited(materializationData.EntityType)
        )
        {
            Remember(materializationData.Context, entity);
        }
        return entity;
    }

    public static void Remember(DbContext context, object entity)
    {
        Known known = For(context);
        lock (known.Gate)
        {
            known.Entities.Add(entity);
        }
    }

    /// <summary>Known now without a transaction; at commit inside one.</summary>
    public static void RememberSaved(
        DbContext context,
        IEnumerable<object> entities
    )
    {
        Known known = For(context);
        Transaction? ambient = Transaction.Current;
        object[] saved = [.. entities];
        lock (known.Gate)
        {
            if (context.Database.CurrentTransaction is null && ambient is null)
            {
                known.Entities.UnionWith(saved);
                return;
            }
            // Not known until the transaction commits: a transaction disposed
            // without commit leaves them unknown, whatever was known before.
            known.Entities.ExceptWith(saved);
            known.Committing.AddRange(saved);
            if (
                context.Database.CurrentTransaction is not null
                || ReferenceEquals(known.Ambient, ambient)
            )
            {
                return;
            }
            known.Ambient = ambient;
        }
        DbContextId lease = context.ContextId;
        // A distributed transaction may complete on another thread.
        ambient!.TransactionCompleted += (_, completed) =>
        {
            lock (known.Gate)
            {
                if (known.Lease != lease)
                {
                    return;
                }
                if (
                    completed.Transaction?.TransactionInformation.Status
                    == TransactionStatus.Committed
                )
                {
                    known.Entities.UnionWith(known.Committing);
                }
                else
                {
                    known.Entities.Clear();
                }
                known.Committing.Clear();
                known.Ambient = null;
            }
        };
    }

    // EF raises no event for a transaction disposed without commit: what an
    // earlier one saved is dropped when the next one starts or an external
    // one is used (UseTransaction), so its commit cannot mark rolled-back
    // values as known.
    public DbTransaction TransactionUsed(
        DbConnection connection,
        TransactionEventData eventData,
        DbTransaction result
    )
    {
        Abandoned(eventData?.Context);
        return result;
    }

    public ValueTask<DbTransaction> TransactionUsedAsync(
        DbConnection connection,
        TransactionEventData eventData,
        DbTransaction result,
        CancellationToken cancellationToken = default
    )
    {
        Abandoned(eventData?.Context);
        return ValueTask.FromResult(result);
    }

    public DbTransaction TransactionStarted(
        DbConnection connection,
        TransactionEndEventData eventData,
        DbTransaction result
    )
    {
        Abandoned(eventData?.Context);
        return result;
    }

    public ValueTask<DbTransaction> TransactionStartedAsync(
        DbConnection connection,
        TransactionEndEventData eventData,
        DbTransaction result,
        CancellationToken cancellationToken = default
    )
    {
        Abandoned(eventData?.Context);
        return ValueTask.FromResult(result);
    }

    public void TransactionCommitted(
        DbTransaction transaction,
        TransactionEndEventData eventData
    ) => Committed(eventData?.Context);

    public Task TransactionCommittedAsync(
        DbTransaction transaction,
        TransactionEndEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        Committed(eventData?.Context);
        return Task.CompletedTask;
    }

    public void TransactionRolledBack(
        DbTransaction transaction,
        TransactionEndEventData eventData
    ) => Forget(eventData?.Context);

    public Task TransactionRolledBackAsync(
        DbTransaction transaction,
        TransactionEndEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        Forget(eventData?.Context);
        return Task.CompletedTask;
    }

    public void RolledBackToSavepoint(
        DbTransaction transaction,
        TransactionEventData eventData
    ) => Forget(eventData?.Context);

    public Task RolledBackToSavepointAsync(
        DbTransaction transaction,
        TransactionEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        Forget(eventData?.Context);
        return Task.CompletedTask;
    }

    public static bool IsKnown(DbContext context, object entity)
    {
        if (!Loaded.TryGetValue(context, out Known? known))
        {
            return false;
        }
        lock (known.Gate)
        {
            return known.Lease == context.ContextId
                && known.Entities.Contains(entity);
        }
    }

    /// <summary>The type, or the owner its ownership chain leads to, is an audited record.</summary>
    public static bool IsAudited(IEntityType type)
    {
        IEntityType root = type;
        while (root.FindOwnership() is { } ownership)
        {
            root = ownership.PrincipalEntityType;
        }
        for (
            IEntityType? current = root;
            current is not null;
            current = current.BaseType
        )
        {
            if (
                current.FindAnnotation(AuditModelBuilderExtensions.Annotation)
                is not null
            )
            {
                return true;
            }
        }
        return false;
    }

    private static void Committed(DbContext? context)
    {
        if (
            context is not null
            && Loaded.TryGetValue(context, out Known? known)
            && known.Lease == context.ContextId
        )
        {
            lock (known.Gate)
            {
                known.Entities.UnionWith(known.Committing);
                known.Committing.Clear();
            }
        }
    }

    private static void Abandoned(DbContext? context)
    {
        if (
            context is not null
            && Loaded.TryGetValue(context, out Known? known)
        )
        {
            lock (known.Gate)
            {
                known.Committing.Clear();
            }
        }
    }

    private static void Forget(DbContext? context)
    {
        if (
            context is not null
            && Loaded.TryGetValue(context, out Known? known)
        )
        {
            lock (known.Gate)
            {
                known.Entities.Clear();
                known.Committing.Clear();
            }
        }
    }

    // A pooled context keeps its instance across leases: a new lease starts
    // empty, and the handlers are attached once per lease (a pool reset may
    // or may not have dropped them, so they are removed first).
    private static Known For(DbContext context)
    {
        Known known = Loaded.GetValue(context, _ => new());
        lock (known.Gate)
        {
            if (known.Lease == context.ContextId)
            {
                return known;
            }
            known.Entities.Clear();
            known.Committing.Clear();
            known.Ambient = null;
            known.Lease = context.ContextId;
        }
        ChangeTracker tracker = context.ChangeTracker;
        tracker.Tracked -= known.OnTracked;
        tracker.StateChanged -= known.OnStateChanged;
        tracker.Tracked += known.OnTracked;
        tracker.StateChanged += known.OnStateChanged;
        return known;
    }

    private sealed class Known
    {
        public object Gate { get; } = new();

        public HashSet<object> Entities { get; } =
            new(ReferenceEqualityComparer.Instance);

        public DbContextId? Lease { get; set; }

        // Saved inside a transaction that has not committed yet.
        public List<object> Committing { get; } = [];

        // The ambient TransactionScope transaction already watched.
        public Transaction? Ambient { get; set; }

        // Tracked again by Attach, Update or Add: its originals are whatever
        // the caller supplied.
        public void OnTracked(object? sender, EntityTrackedEventArgs e)
        {
            if (!e.FromQuery)
            {
                lock (Gate)
                {
                    Entities.Remove(e.Entry.Entity);
                }
            }
        }

        public void OnStateChanged(
            object? sender,
            EntityStateChangedEventArgs e
        )
        {
            if (e.NewState == EntityState.Detached)
            {
                lock (Gate)
                {
                    Entities.Remove(e.Entry.Entity);
                }
            }
        }
    }
}
