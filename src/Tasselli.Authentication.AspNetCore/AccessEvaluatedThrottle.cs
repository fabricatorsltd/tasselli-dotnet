using Tasselli.Authentication.Access;

namespace Tasselli.Authentication.AspNetCore;

// The AccessEvaluated rows of session decisions that refuse nothing (RFC
// 0002, Audit and detection): a factor outcome the session meets at refresh,
// at a step-up check or at a tenant entry is written at most once per point,
// session, tenant and outcome in a clock hour on this node, so a met row never
// hides a refusal. Refusals are never throttled. Bounded: past MaximumKeys in
// an hour every such decision is written, so a full map costs rows, never the
// record.
internal sealed class AccessEvaluatedThrottle(TimeProvider time)
{
    internal const int MaximumKeys = 100_000;

    private readonly Lock _gate = new();
    private readonly HashSet<Key> _seen = [];
    private long _hour = -1;

    // True when the row of this hour is still to be written; the caller
    // writes it, or releases the key when the write failed.
    internal bool TryTake(
        AccessPoint point,
        Guid sessionId,
        string? tenantId,
        AccessOutcome outcome
    )
    {
        long hour = time.GetUtcNow().UtcTicks / TimeSpan.TicksPerHour;
        lock (_gate)
        {
            if (hour != _hour)
            {
                _seen.Clear();
                _hour = hour;
            }
            return _seen.Count >= MaximumKeys
                || _seen.Add(new(point, sessionId, tenantId, outcome));
        }
    }

    internal void Release(
        AccessPoint point,
        Guid sessionId,
        string? tenantId,
        AccessOutcome outcome
    )
    {
        lock (_gate)
        {
            _seen.Remove(new(point, sessionId, tenantId, outcome));
        }
    }

    private readonly record struct Key(
        AccessPoint Point,
        Guid SessionId,
        string? TenantId,
        AccessOutcome Outcome
    );
}
