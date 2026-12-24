using Tasselli.Application.Security.Detection;

namespace Tasselli.Authentication;

// A signal counted by client network. The decoy keeps two planted credentials
// apart, the severity a wrong secret from the planted one.
internal readonly record struct SourceSignal(
    string? Source,
    string Rule,
    SecuritySeverity Severity,
    Guid? DecoyEntryId = null
);

// The signals each client network raised in the current clock hour, on this
// node; DeviceKeySignalState keeps those of a subject. Past MaximumClaims the
// networks not seen yet share one claim per signal until the hour ends: memory
// and stored signals stay bounded, and the first signal of a decoy is raised
// even then.
internal sealed class SourceSignalState
{
    internal const int MaximumClaims = 4096;

    // Never a partition, which starts with "ip:" or is "anonymous".
    private const string Shared = "*";

    private readonly Lock _gate = new();
    private readonly HashSet<SourceSignal> _claims = [];
    private long _hour;

    internal int Count
    {
        get
        {
            lock (_gate)
            {
                return _claims.Count;
            }
        }
    }

    // True at most once per signal and clock hour.
    internal bool TryClaim(SourceSignal signal, DateTimeOffset now)
    {
        long hour = now.ToUnixTimeSeconds() / 3600;
        lock (_gate)
        {
            if (hour != _hour)
            {
                _claims.Clear();
                _hour = hour;
            }
            return !_claims.Contains(signal)
                && _claims.Add(
                    _claims.Count < MaximumClaims
                        ? signal
                        : signal with
                        {
                            Source = Shared,
                        }
                );
        }
    }

    // Gives back a claim whose signal could not be queued.
    internal void Release(SourceSignal signal)
    {
        lock (_gate)
        {
            if (!_claims.Remove(signal))
            {
                _claims.Remove(signal with { Source = Shared });
            }
        }
    }
}
