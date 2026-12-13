namespace Tasselli.Authentication.AspNetCore;

// The AccessEvaluated rows of refresh decisions that refuse nothing (a host
// or tenant factor a MultiFactor session meets, a host factor a SetupRequired
// session is left to meet): at most one per session and clock hour on this
// node (RFC 0002, Audit and detection). Refusals are never throttled.
// Bounded: past MaximumSessions in an hour every such decision is written, so
// a full map costs rows, never the record.
internal sealed class AccessEvaluatedThrottle(TimeProvider time)
{
    internal const int MaximumSessions = 100_000;

    private readonly Lock _gate = new();
    private readonly HashSet<Guid> _sessions = [];
    private long _hour = -1;

    // True when the session's row of this hour is still to be written; the
    // caller writes it, or releases the session when the write failed.
    internal bool TryTake(Guid sessionId)
    {
        long hour = time.GetUtcNow().UtcTicks / TimeSpan.TicksPerHour;
        lock (_gate)
        {
            if (hour != _hour)
            {
                _sessions.Clear();
                _hour = hour;
            }
            return _sessions.Count >= MaximumSessions
                || _sessions.Add(sessionId);
        }
    }

    internal void Release(Guid sessionId)
    {
        lock (_gate)
        {
            _sessions.Remove(sessionId);
        }
    }
}
