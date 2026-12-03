using System.Diagnostics.Metrics;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing;

/// <summary>
/// IAuditScope over the async flow: a scope opened by a use case is seen by
/// every SaveChanges it awaits, whichever context or factory runs it, and
/// never by work started elsewhere.
/// </summary>
public sealed class AuditScope : IAuditScope
{
    private static readonly AsyncLocal<Frame?> Top = new();

    public AuditReason? CurrentReason => Top.Value?.State.Reason;

    public AuditScopeState? Current => Top.Value?.State;

    public IDisposable Begin(
        AuditReason? reason = null,
        string? authority = null,
        string? correlationId = null,
        bool crossPartition = false
    )
    {
        if (crossPartition && string.IsNullOrWhiteSpace(authority))
        {
            throw new ArgumentException(
                "A cross-partition scope needs the authority that admitted it.",
                nameof(authority)
            );
        }
        if (
            reason is not null
            && (
                string.IsNullOrWhiteSpace(reason.Code)
                || reason.Code.Length > AuditReason.MaximumCodeLength
                || reason.Text?.Length > AuditReason.MaximumTextLength
            )
        )
        {
            throw new AuditException(AuditErrorCodes.InvalidValue);
        }
        AuditScopeState? outer = Top.Value?.State;
        return Push(
            new AuditScopeState(
                reason ?? outer?.Reason,
                authority ?? outer?.Authority,
                correlationId ?? outer?.CorrelationId,
                crossPartition || outer?.CrossPartition == true
            )
            {
                Actor = outer?.Actor,
                Partition = outer?.Partition,
                PartitionAuthority = outer?.PartitionAuthority,
            }
        );
    }

    public IDisposable RunAs(AuditActor actor)
    {
        ArgumentNullException.ThrowIfNull(actor);
        AuditScopeState outer = Top.Value?.State
            ?? new AuditScopeState(null, null, null, false);
        return Push(outer with { Actor = actor });
    }

    public IDisposable BeginPartition(string partition, string authority)
    {
        if (!AuditChains.IsValidPartition(partition))
        {
            throw new AuditException(AuditErrorCodes.InvalidPartition);
        }
        if (string.IsNullOrWhiteSpace(authority) || authority.Length > 256)
        {
            throw new ArgumentException(
                "A partition scope needs the authority that admitted it.",
                nameof(authority)
            );
        }
        AuditScopeState outer = Top.Value?.State
            ?? new AuditScopeState(null, null, null, false);
        // A flow admitted into one company cannot switch to another; only a
        // cross-partition scope, opened under its own authority, may.
        if (
            outer.Partition is not null
            && outer.Partition != partition
            && !outer.CrossPartition
        )
        {
            throw new AuditException(AuditErrorCodes.InvalidPartition);
        }
        return Push(
            outer with
            {
                Partition = partition,
                PartitionAuthority = authority,
            }
        );
    }

    private static Frame Push(AuditScopeState state)
    {
        var frame = new Frame(state, Top.Value);
        Top.Value = frame;
        return frame;
    }

    private sealed class Frame(AuditScopeState state, Frame? parent)
        : IDisposable
    {
        public AuditScopeState State { get; } = state;

        public void Dispose()
        {
            // Only the innermost frame of this flow unwinds; a stale dispose
            // from another flow leaves this one intact.
            if (ReferenceEquals(Top.Value, this))
            {
                Top.Value = parent;
            }
        }
    }
}

/// <summary>Meter "Tasselli.Auditing".</summary>
internal static class AuditMetrics
{
    private static readonly Meter Telemetry = new("Tasselli.Auditing");

    public static readonly Counter<long> Entries =
        Telemetry.CreateCounter<long>("tasselli.audit.entries");

    public static readonly Histogram<double> SealLag =
        Telemetry.CreateHistogram<double>("tasselli.audit.seal_lag", "s");

    public static readonly Counter<long> OrphanEntries =
        Telemetry.CreateCounter<long>("tasselli.audit.orphan_entries");

    public static readonly Counter<long> PendingRejected =
        Telemetry.CreateCounter<long>("tasselli.audit.pending_rejected");

    public static readonly Counter<long> ContentMismatches =
        Telemetry.CreateCounter<long>("tasselli.audit.content_mismatches");

    public static readonly Counter<long> VerificationFailures =
        Telemetry.CreateCounter<long>("tasselli.audit.verification_failures");

    public static readonly Counter<long> CheckpointsSkipped =
        Telemetry.CreateCounter<long>(
            "tasselli.audit.checkpoints_skipped",
            description: "Due checkpoints not written because no signing key was valid."
        );

    public static readonly Counter<long> CheckpointsRefused =
        Telemetry.CreateCounter<long>(
            "tasselli.audit.checkpoints_refused",
            description: "Due checkpoints not written because the head does not follow from the last signed checkpoint."
        );

    public static readonly Counter<long> CaptureSkipped =
        Telemetry.CreateCounter<long>(
            "tasselli.audit.capture_skipped",
            description: "Entries not written because the capture policy disabled their partition and entity type."
        );

    public static readonly Counter<long> CaptureSwitchesIgnored =
        Telemetry.CreateCounter<long>(
            "tasselli.audit.capture_switches_ignored",
            description: "Capture switch entries the chain policy ignored: unreadable, dated ahead, altered, or off without bookkeeping."
        );

    public static readonly Counter<long> ObserverFailures =
        Telemetry.CreateCounter<long>("tasselli.audit.observer_failures");

    public static readonly Counter<long> RetirementsRefused =
        Telemetry.CreateCounter<long>(
            "tasselli.audit.retirements_refused",
            description: "Retention runs refused: the range did not verify, the Audit.Retired event was not sealed in time, or its seal time was too early."
        );

    public static readonly Counter<long> EntriesRetired =
        Telemetry.CreateCounter<long>("tasselli.audit.entries_retired");

    public static readonly Counter<long> ForeignChains =
        Telemetry.CreateCounter<long>(
            "tasselli.audit.foreign_chains",
            description: "Pending chains whose s{Index}. prefix names another tenant database; never sealed there."
        );

    public static readonly Counter<long> ClosedChainPending =
        Telemetry.CreateCounter<long>(
            "tasselli.audit.closed_chain_pending",
            description: "Closed legacy chains that have pending entries again; never sealed."
        );

    public static readonly Counter<long> ChainsClosed =
        Telemetry.CreateCounter<long>(
            "tasselli.audit.chains_closed",
            description: "Legacy unprefixed chains closed with their final checkpoint."
        );
}
