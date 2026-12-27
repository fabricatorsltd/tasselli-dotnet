using Microsoft.EntityFrameworkCore.Diagnostics;
using Tasselli.Workflows.EntityFrameworkCore;

namespace Tasselli.Workflows.Tests;

// Runs something once, between the read of a seed and its insert.
internal sealed class SeedGate : SaveChangesInterceptor
{
    public Func<Task>? Between { get; set; }

    public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(
        DbContextEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(eventData);
        if (
            Between is { } between
            && eventData.Context!.ChangeTracker.Entries<WorkflowRecord>().Any()
        )
        {
            Between = null;
            await between();
        }
        return result;
    }
}
