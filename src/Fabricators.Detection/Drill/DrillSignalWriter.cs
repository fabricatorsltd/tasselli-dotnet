using Fabricators.Application.Security.Detection;
using Fabricators.Detection.Signals;

namespace Fabricators.Detection.Drill;

// Wraps the host's ISecuritySignalWriter inside the drill gate. A signal
// written while a drill run is in scope (a verified drill request or an
// in-process step) is stamped Drill with the run id, so its alert, markers
// and deliveries carry the run and cleanup finds them. A signal written
// anywhere else loses any drill flag: an intruder who meets the drill decoy
// on a test host raises a real alert, never a drill one that cleanup would
// delete. A raw decoy signal gets the run id of the scope it is written in,
// here, never at drain.
internal sealed class DrillSignalWriter(ISecuritySignalWriter inner)
    : ISecuritySignalWriter,
        IRawSignalWriter
{
    public bool TryWrite(SecuritySignal signal)
    {
        ArgumentNullException.ThrowIfNull(signal);
        if (DrillRunScope.Current is { } run)
        {
            return inner.TryWrite(
                signal with
                {
                    Drill = true,
                    DrillRunId = run,
                }
            );
        }
        return inner.TryWrite(
            signal.Drill || signal.DrillRunId is not null
                ? signal with
                {
                    Drill = false,
                    DrillRunId = null,
                }
                : signal
        );
    }

    public bool TryWriteRaw(in RawSignal signal)
    {
        RawSignal stamped = signal with { DrillRunId = DrillRunScope.Current };
        return inner is IRawSignalWriter raw
            ? raw.TryWriteRaw(stamped)
            : inner.TryWrite(stamped.ToSignal(Guid.NewGuid()));
    }

    public override string ToString() => "[drill signal writer]";
}
