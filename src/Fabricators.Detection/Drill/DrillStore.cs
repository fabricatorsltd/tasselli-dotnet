using System.Collections.Immutable;

namespace Fabricators.Detection.Drill;

// The database side of the drill, implemented over the detection context by
// Fabricators.Detection.EntityFrameworkCore.
internal interface IDrillStore
{
    // Every delivery row of the run, with the rule of its alert.
    Task<ImmutableArray<DrillDelivery>> ListDeliveriesAsync(
        Guid runId,
        CancellationToken cancellationToken
    );

    // Deletes the signals, markers and deliveries of the run; returns the
    // rows deleted.
    Task<int> DeleteRunAsync(Guid runId, CancellationToken cancellationToken);

    // Deletes drill rows of any run older than the instant (the janitor for
    // crashed runs); returns the rows deleted.
    Task<int> DeleteStaleAsync(
        DateTimeOffset olderThan,
        CancellationToken cancellationToken
    );
}

internal sealed record DrillDelivery(
    Guid AlertId,
    string Rule,
    string Sink,
    AlertDeliveryState State,
    bool Update
)
{
    public override string ToString() => "[drill delivery]";
}
