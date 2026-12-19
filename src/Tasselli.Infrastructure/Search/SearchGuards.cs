using System.Collections.Concurrent;

namespace Tasselli.Infrastructure.Search;

// The bulkhead and breaker of every provider on this instance. They are sized
// from the options validated at start and keep that size for the life of the
// process. A call is abandoned when the caller gives up on it at its provider
// timeout or the deadline, and stops being abandoned when its task ends; the
// slot is released only then, never at the timeout.
internal sealed class SearchGuards(
    SearchOptionsSnapshot snapshot,
    TimeProvider clock
)
{
    private readonly ConcurrentDictionary<string, ProviderGuard> _guards = new(
        StringComparer.Ordinal
    );

    // Null when the call may go and slot is set; otherwise the skip reason,
    // "breaker" or "bulkhead". The breaker is checked first, so a breaker
    // skip never takes a slot.
    public string? TryEnter(string provider, out GuardSlot? slot)
    {
        ProviderGuard guard = _guards.GetOrAdd(provider, _ =>
        {
            Application.Search.SearchOptions start = snapshot.Start;
            return new ProviderGuard(
                start.MaximumConcurrentCalls,
                start.MaximumAbandonedCalls,
                start.BreakDuration
            );
        });
        return guard.TryEnter(clock.GetUtcNow(), out slot);
    }

    internal sealed class ProviderGuard(
        int maximumConcurrent,
        int maximumAbandoned,
        TimeSpan breakDuration
    )
    {
        private readonly Lock _lock = new();
        private int _running;
        private int _abandoned;
        private DateTimeOffset? _breakUntil;

        public int Running
        {
            get
            {
                lock (_lock)
                {
                    return _running;
                }
            }
        }

        public int Abandoned
        {
            get
            {
                lock (_lock)
                {
                    return _abandoned;
                }
            }
        }

        public string? TryEnter(DateTimeOffset now, out GuardSlot? slot)
        {
            slot = null;
            lock (_lock)
            {
                if (_breakUntil is { } until)
                {
                    if (now < until)
                    {
                        return "breaker";
                    }
                    if (_abandoned >= maximumAbandoned)
                    {
                        // Calls that never end keep the provider skipped,
                        // instead of a new batch every BreakDuration.
                        _breakUntil = now + breakDuration;
                        return "breaker";
                    }
                    _breakUntil = null;
                }
                else if (_abandoned >= maximumAbandoned)
                {
                    _breakUntil = now + breakDuration;
                    return "breaker";
                }
                if (_running >= maximumConcurrent)
                {
                    return "bulkhead";
                }
                _running++;
                slot = new GuardSlot(this);
                return null;
            }
        }

        internal bool Abandon(GuardSlot slot)
        {
            lock (_lock)
            {
                if (slot.Ended || slot.Abandoned)
                {
                    return false;
                }
                slot.Abandoned = true;
                _abandoned++;
                return true;
            }
        }

        internal void Exit(GuardSlot slot)
        {
            lock (_lock)
            {
                if (slot.Ended)
                {
                    return;
                }
                slot.Ended = true;
                if (slot.Abandoned)
                {
                    _abandoned--;
                }
                _running--;
            }
        }
    }

    // One call's hold on a bulkhead slot.
    internal sealed class GuardSlot(ProviderGuard owner)
    {
        internal bool Abandoned { get; set; }

        internal bool Ended { get; set; }

        // True when this call started to count as abandoned.
        public bool Abandon() => owner.Abandon(this);

        public void Exit() => owner.Exit(this);
    }
}
