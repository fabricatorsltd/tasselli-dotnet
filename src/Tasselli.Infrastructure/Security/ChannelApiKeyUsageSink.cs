using System.Collections.Concurrent;
using System.Threading.Channels;
using Fabricators.Application.Security;

namespace Fabricators.Infrastructure.Security;

/// <summary>
/// Bounded, non-blocking buffer for last-used observations. The request path
/// never waits for persistence; dropped observations are counted for health
/// reporting instead of being hidden.
/// </summary>
public sealed class ChannelApiKeyUsageSink : IApiKeyUsageSink
{
    private readonly Channel<string> _channel;
    private readonly ConcurrentDictionary<string, UsageState> _states = new(StringComparer.Ordinal);
    private long _droppedObservations;

    public ChannelApiKeyUsageSink(ApiKeyProviderOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        _channel = Channel.CreateBounded<string>(new BoundedChannelOptions(options.UsageChannelCapacity)
        {
            // Wait mode makes TryWrite return false when full. The request path
            // still never waits, and the dropped-observation counter stays honest.
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = true,
            SingleWriter = false,
        });
    }

    public long DroppedObservations => Interlocked.Read(ref _droppedObservations);

    public bool TryRecord(string keyId, DateTimeOffset usedUtc)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyId);
        UsageState state = _states.GetOrAdd(keyId, static _ => new UsageState());
        lock (state.Gate)
        {
            if (usedUtc > state.LatestUtc)
            {
                state.LatestUtc = usedUtc;
            }

            if (state.Queued)
            {
                return true;
            }

            if (_channel.Writer.TryWrite(keyId))
            {
                state.Queued = true;
                return true;
            }

            Interlocked.Increment(ref _droppedObservations);
            return false;
        }
    }

    public IReadOnlyDictionary<string, DateTimeOffset> Drain(int maximumCount)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maximumCount, 1);

        var latest = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);
        int drained = 0;
        while (drained < maximumCount && _channel.Reader.TryRead(out string? keyId))
        {
            UsageState state = _states[keyId];
            lock (state.Gate)
            {
                latest[keyId] = state.LatestUtc;
                state.Queued = false;
            }

            drained++;
        }

        return latest;
    }

    public void Requeue(IReadOnlyDictionary<string, DateTimeOffset> observations)
    {
        ArgumentNullException.ThrowIfNull(observations);
        foreach ((string keyId, DateTimeOffset usedUtc) in observations)
        {
            TryRecord(keyId, usedUtc);
        }
    }

    private sealed class UsageState
    {
        public object Gate { get; } = new();

        public DateTimeOffset LatestUtc { get; set; }

        public bool Queued { get; set; }
    }
}
