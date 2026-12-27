using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Update;
using Tasselli.Application.Scoping;

namespace Tasselli.Tenancy.Rows;

// Runs before the other save interceptors, so the audit trail reads new rows
// with their tenant. A row that the tracker does not know yet, such as a line
// added to the list of a loaded invoice, gets it as soon as somebody's change
// detection finds the row: a detection of its own would be one more per save.
internal sealed class TenantRowStamp : SaveChangesInterceptor
{
    internal static readonly TenantRowStamp Instance = new();

    private TenantRowStamp() { }

    public override InterceptionResult<int> SavingChanges(
        DbContextEventData eventData,
        InterceptionResult<int> result
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        Begin(eventData.Context);
        return result;
    }

    public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
        DbContextEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        Begin(eventData.Context);
        return ValueTask.FromResult(result);
    }

    // The end of a save is heard here and not in TenantRowCheck, because the
    // audit trail, which is between the two, saves again at this point.
    public override int SavedChanges(
        SaveChangesCompletedEventData eventData,
        int result
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        End(eventData.Context);
        return result;
    }

    public override ValueTask<int> SavedChangesAsync(
        SaveChangesCompletedEventData eventData,
        int result,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        End(eventData.Context);
        return ValueTask.FromResult(result);
    }

    public override void SaveChangesFailed(DbContextErrorEventData eventData)
    {
        ArgumentNullException.ThrowIfNull(eventData);
        End(eventData.Context);
    }

    public override Task SaveChangesFailedAsync(
        DbContextErrorEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        End(eventData.Context);
        return Task.CompletedTask;
    }

    public override void SaveChangesCanceled(DbContextEventData eventData)
    {
        ArgumentNullException.ThrowIfNull(eventData);
        End(eventData.Context);
    }

    public override Task SaveChangesCanceledAsync(
        DbContextEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        End(eventData.Context);
        return Task.CompletedTask;
    }

    // EF reports a concurrency failure here instead of SaveChangesFailed.
    public override InterceptionResult ThrowingConcurrencyException(
        ConcurrencyExceptionEventData eventData,
        InterceptionResult result
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        End(eventData.Context);
        return result;
    }

    public override ValueTask<InterceptionResult> ThrowingConcurrencyExceptionAsync(
        ConcurrencyExceptionEventData eventData,
        InterceptionResult result,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        End(eventData.Context);
        return ValueTask.FromResult(result);
    }

    /// <summary>Gives the new rows that the tracker knows the current tenant, unless they name one.</summary>
    internal static void StampNew(IUpdateAdapter tracked)
    {
        // Listed first: a tenant that is part of a key can change other rows.
        foreach (
            IUpdateEntry entry in tracked
                .Entries.Where(entry => entry.EntityState == EntityState.Added)
                .ToList()
        )
        {
            Stamp(entry.ToEntityEntry());
        }
    }

    internal static void OnTracked(
        object? sender,
        EntityTrackedEventArgs eventArgs
    )
    {
        if (eventArgs.Entry.State == EntityState.Added)
        {
            Stamp(eventArgs.Entry);
        }
    }

    private static void Stamp(EntityEntry entry)
    {
        if (
            TenantFrame.Current?.TenantId is { } tenantId
            && TenantRows.Column(entry.Metadata.GetRootType()) is { } column
        )
        {
            PropertyEntry tenant = entry.Property(column);
            if (TenantFilter.IsEmpty(tenant.CurrentValue))
            {
                tenant.CurrentValue = TenantFilter.Value(
                    tenant.Metadata,
                    tenantId
                );
            }
        }
    }

    private static void Begin(DbContext? context)
    {
        if (context is null)
        {
            return;
        }
        // Nothing is left of the save before, unless an interceptor stopped it.
        End(context);
        context.ChangeTracker.Tracked -= OnTracked;
        context.ChangeTracker.Tracked += OnTracked;
        StampNew(context.GetService<IUpdateAdapterFactory>().Create());
    }

    private static void End(DbContext? context)
    {
        if (
            context is not null
            && TenantContext.Of(context) is { DetectionIsOff: true } known
        )
        {
            known.DetectionIsOff = false;
            context.ChangeTracker.AutoDetectChangesEnabled = true;
        }
    }
}

// Runs after every other save interceptor, because each of them can still
// change rows, and looks at what EF Core is about to write.
internal sealed class TenantRowCheck : SaveChangesInterceptor
{
    internal static readonly TenantRowCheck Instance = new();

    private TenantRowCheck() { }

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

    private static void Check(DbContext? context)
    {
        if (context is null)
        {
            return;
        }
        ChangeTracker tracker = context.ChangeTracker;
        tracker.Tracked -= TenantRowStamp.OnTracked;
        // A host that detects changes itself saves what the tracker knows.
        bool detects = tracker.AutoDetectChangesEnabled;
        if (detects)
        {
            tracker.DetectChanges();
        }
        IUpdateAdapter tracked = context
            .GetService<IUpdateAdapterFactory>()
            .Create();
        TenantRowStamp.StampNew(tracked);

        // EF Core cascades a delete to the tracked rows that depend on it
        // when the save starts, which is later: with one, every row counts.
        bool cascades =
            tracker.DeleteOrphansTiming == CascadeTiming.OnSaveChanges
            || tracked.Entries.Any(entry =>
                entry.EntityState == EntityState.Deleted
            );
        var known = TenantContext.Of(context);
        foreach (IUpdateEntry entry in tracked.Entries)
        {
            if (
                (entry.EntityState != EntityState.Unchanged || cascades)
                && TenantRows.Column(TenantRows.Root(entry.EntityType))
                    is { } column
            )
            {
                Check(Owner(tracked, entry), column, known.OfSave());
            }
        }
        if (detects)
        {
            // EF Core would now detect the same changes a second time.
            tracker.AutoDetectChangesEnabled = false;
            known.DetectionIsOff = true;
        }
    }

    // An EF Core owned type has the tenant of its owner, which can be
    // unchanged when only the owned part changed.
    private static IUpdateEntry Owner(
        IUpdateAdapter tracked,
        IUpdateEntry entry
    )
    {
        while (entry.EntityType.FindOwnership() is { } ownership)
        {
            entry = tracked.FindPrincipal(entry, ownership)
                ?? throw new TenantRowException(
                    "The owner of a "
                        + entry.EntityType.DisplayName()
                        + " is not tracked, so its tenant is unknown. Nothing was saved."
                );
        }
        return entry;
    }

    private static void Check(IUpdateEntry row, string column, string? tenantId)
    {
        IProperty tenant = row.EntityType.FindProperty(column)!;
        object? current = row.GetCurrentValue(tenant);
        bool added = row.EntityState == EntityState.Added;
        if (!added)
        {
            // An orphan loses a tenant that is part of the relation before the
            // save deletes it. EF Core saves no other change to null.
            current ??= row.GetOriginalValue(tenant);
        }
        if (tenantId is null && added && !TenantFilter.IsAccepted(current))
        {
            throw new InvalidOperationException(
                "A new "
                    + row.EntityType.DisplayName()
                    + " in the work across tenants names its tenant, with an id that the column accepts. Nothing was saved."
            );
        }
        object? expected = tenantId is null
            ? current
            : TenantFilter.Value(tenant, tenantId);
        if (
            !Equals(current, expected)
            || !added && !Equals(row.GetOriginalValue(tenant), expected)
        )
        {
            throw new TenantRowException(
                "The "
                    + row.EntityType.DisplayName()
                    + " in this save belongs to another tenant, names none, or was moved to another one. Nothing was saved."
            );
        }
    }
}

// For a context that only reads: the filter without the check of its saves.
internal sealed class TenantRowRefusal : SaveChangesInterceptor
{
    internal static readonly TenantRowRefusal Instance = new();

    private TenantRowRefusal() { }

    public override InterceptionResult<int> SavingChanges(
        DbContextEventData eventData,
        InterceptionResult<int> result
    ) => throw Refused();

    public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
        DbContextEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    ) => throw Refused();

    private static TenantRowException Refused() =>
        new(
            "The context only reads: its options call UseTasselliReadOnlyTenantRows. Nothing was saved."
        );
}
