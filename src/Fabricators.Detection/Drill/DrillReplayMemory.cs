using System.Collections.Concurrent;

namespace Fabricators.Detection.Drill;

// The (runId, nonce) pairs of tokens already accepted. A token is valid for
// plus or minus DrillTokenFormat.Window around its timestamp, so a pair is
// kept for twice the window and a minute: past that, the token itself is
// expired and a second use fails the window check. A pair is added only
// after the MAC passed, so an unauthenticated caller cannot fill the memory,
// and a full memory refuses (fails closed) instead of forgetting.
internal sealed class DrillReplayMemory(TimeProvider clock)
{
    internal static readonly TimeSpan Retention =
        DrillTokenFormat.Window
        + DrillTokenFormat.Window
        + TimeSpan.FromMinutes(1);

    internal const int Capacity = 100_000;
    private const int PruneEvery = 256;

    private readonly ConcurrentDictionary<
        (Guid Run, string Nonce),
        long
    > _seen = new();
    private int _calls;

    internal int Count => _seen.Count;

    // True the first time a pair is presented within the retention.
    public bool TryUse(Guid runId, string nonce)
    {
        ArgumentNullException.ThrowIfNull(nonce);
        long now = clock.GetUtcNow().UtcTicks;
        if (
            Interlocked.Increment(ref _calls) % PruneEvery == 0
            || _seen.Count >= Capacity
        )
        {
            Prune(now);
        }
        if (_seen.Count >= Capacity)
        {
            return false;
        }
        return _seen.TryAdd((runId, nonce), now + Retention.Ticks);
    }

    public override string ToString() => "[drill replay memory]";

    private void Prune(long now)
    {
        foreach (KeyValuePair<(Guid Run, string Nonce), long> pair in _seen)
        {
            if (pair.Value <= now)
            {
                _seen.TryRemove(pair);
            }
        }
    }
}
