using System.Diagnostics.Metrics;
using Fabricators.Application.Auditing;

namespace Fabricators.Auditing;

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

/// <summary>Meter "Fabricators.Auditing".</summary>
internal static class AuditMetrics
{
    private static readonly Meter Telemetry = new("Fabricators.Auditing");

    public static readonly Counter<long> Entries =
        Telemetry.CreateCounter<long>("fabricators.audit.entries");

    public static readonly Histogram<double> SealLag =
        Telemetry.CreateHistogram<double>("fabricators.audit.seal_lag", "s");

    public static readonly Counter<long> OrphanEntries =
        Telemetry.CreateCounter<long>("fabricators.audit.orphan_entries");

    public static readonly Counter<long> PendingRejected =
        Telemetry.CreateCounter<long>("fabricators.audit.pending_rejected");

    public static readonly Counter<long> ContentMismatches =
        Telemetry.CreateCounter<long>("fabricators.audit.content_mismatches");

    public static readonly Counter<long> VerificationFailures =
        Telemetry.CreateCounter<long>(
            "fabricators.audit.verification_failures"
        );

    public static readonly Counter<long> CheckpointsSkipped =
        Telemetry.CreateCounter<long>(
            "fabricators.audit.checkpoints_skipped",
            description: "Due checkpoints not written because no signing key was valid."
        );

    public static readonly Counter<long> CheckpointsRefused =
        Telemetry.CreateCounter<long>(
            "fabricators.audit.checkpoints_refused",
            description: "Due checkpoints not written because the head does not follow from the last signed checkpoint."
        );

    public static readonly Counter<long> ObserverFailures =
        Telemetry.CreateCounter<long>("fabricators.audit.observer_failures");
}
