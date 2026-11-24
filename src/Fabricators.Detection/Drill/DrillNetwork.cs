using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;

namespace Fabricators.Detection.Drill;

// The source address of a drill run: one host of 198.51.100.0/24 (TEST-NET-2,
// never routed), stable for the run so the honeypot threshold trips and
// different for consecutive runs so honeypot.hits and the network limiters
// never fold two runs together. Hosts 1 to 253 are handed out in turn from a
// random start; a run keeps its address for Retention.
internal sealed class DrillNetwork(TimeProvider clock)
{
    internal static readonly TimeSpan Retention = TimeSpan.FromMinutes(30);

    private const int Hosts = 253;
    private const int Capacity = 4_096;

    private readonly ConcurrentDictionary<
        Guid,
        (byte Host, long Expires)
    > _runs = new();
    private int _next = RandomNumberGenerator.GetInt32(Hosts);

    public IPAddress AddressFor(Guid runId) =>
        new([198, 51, 100, HostFor(runId)]);

    // The partition string of GetClientIpPartition for that address.
    public string PartitionFor(Guid runId) => "ip:198.51.100." + HostFor(runId);

    public override string ToString() => "[drill network]";

    private byte HostFor(Guid runId)
    {
        long now = clock.GetUtcNow().UtcTicks;
        if (_runs.Count >= Capacity)
        {
            foreach (
                KeyValuePair<Guid, (byte Host, long Expires)> pair in _runs
            )
            {
                if (pair.Value.Expires <= now)
                {
                    _runs.TryRemove(pair);
                }
            }
        }
        (byte Host, long Expires) assigned = _runs.AddOrUpdate(
            runId,
            _ =>
                (
                    (byte)(1 + (uint)Interlocked.Increment(ref _next) % Hosts),
                    now + Retention.Ticks
                ),
            (_, current) =>
                current.Expires <= now
                    ? (
                        (byte)(
                            1 + (uint)Interlocked.Increment(ref _next) % Hosts
                        ),
                        now + Retention.Ticks
                    )
                    : current
        );
        return assigned.Host;
    }
}
