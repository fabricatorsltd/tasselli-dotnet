using System.Collections.Immutable;
using System.Net;
using Tasselli.Application.Security.Detection;

namespace Tasselli.Authentication.Access;

// One source partition of an hourly refusal row and its hits.
internal readonly record struct RefusedSource(string Partition, long Hits);

// What one node counted for one block or country in one span of an hour.
// Exactly one of BlockId and Country is set. Overflow counts the hits of
// partitions the bounds left out of Sources. AuditId is drawn once when the
// row is made, so a write tried again after a lost commit acknowledgement
// finds its row instead of writing a second one; Attempts counts the failed
// writes of the row.
internal sealed record RefusedHour(
    string? BlockId,
    string? Country,
    DateTimeOffset Start,
    DateTimeOffset End,
    long Hits,
    long Overflow,
    ImmutableArray<RefusedSource> Sources
)
{
    public Guid AuditId { get; init; } = Guid.NewGuid();

    public int Attempts { get; init; }
}

// The per-node detection state of refusals (RFC 0002, Audit and detection):
// the detection signals of blocks and countries, once per block or country
// and level per hour, and the in-memory hourly counts that the hosted work
// writes as refused-hour rows. Bounded: at most MaximumKeys keys and
// MaximumPartitionsPerNode partitions in the open hour, at most
// MaximumPartitionsPerKey per key, and MaximumPending closed rows kept for a
// retry. Hits beyond a bound still count in the metrics; the dropped ones
// are counted on tasselli.access.refusals.dropped.
//
// Time never goes back here: a clock that moves back is read as the latest
// instant seen, so the rows of one key never overlap or end before they
// start, and the signals of an hour are not raised twice.
//
// Call Refuse for a refusal that has no subject (a block or a host country
// denial on a route without a session, or at /refresh) and Observe for a
// decision that has a subject: it gets its own evaluated row, so only the
// signal is raised.
internal sealed class AccessRefusals
{
    internal const int MaximumKeys = 10_000;
    internal const int MaximumPartitionsPerKey = 1_000;
    internal const int MaximumPartitionsPerNode = 100_000;
    internal const int MaximumSources = 10;
    internal const int MaximumPending = 10_000;

    private readonly Lock _gate = new();
    private readonly TimeProvider _time;
    private readonly Func<ISecuritySignalWriter?> _signals;
    private readonly Dictionary<(bool Block, string Value), Bucket> _open = [];
    private readonly HashSet<string> _signaled = new(StringComparer.Ordinal);
    private readonly List<RefusedHour> _closed = [];
    private DateTimeOffset _hour;
    private DateTimeOffset _from;
    private DateTimeOffset _latest;
    private int _partitions;
    private bool _started;

    // True when the source partitions are kept: set from the store, which
    // knows whether the access context captures client addresses. Off, no
    // partition is ever held in memory.
    internal bool CaptureSources { get; set; }

    // True when the access context keeps truncated addresses: partitions are
    // cut to an IPv4 /24 or an IPv6 /48 before they are counted, so the ten
    // kept are the ten largest at the precision that is stored.
    internal bool TruncateSources { get; set; }

    internal AccessRefusals(
        TimeProvider time,
        Func<ISecuritySignalWriter?> signals
    )
    {
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(signals);
        _time = time;
        _signals = signals;
    }

    internal void Refuse(AccessDecision decision, string? sourcePartition)
    {
        ArgumentNullException.ThrowIfNull(decision);
        Observe(decision);
        if (
            decision.Unavailable
            || decision.Outcome != AccessOutcome.Deny
            || !TryKey(decision, out bool block, out string value)
        )
        {
            return;
        }
        long dropped = 0;
        lock (_gate)
        {
            Rotate(_time.GetUtcNow());
            if (!_open.TryGetValue((block, value), out Bucket? bucket))
            {
                if (_open.Count >= MaximumKeys)
                {
                    dropped = 1;
                }
                else
                {
                    bucket = new Bucket();
                    _open[(block, value)] = bucket;
                }
            }
            if (bucket is not null)
            {
                bucket.Hits++;
                if (CaptureSources && sourcePartition is not null)
                {
                    Track(
                        bucket,
                        TruncateSources
                            ? Truncate(sourcePartition)
                            : sourcePartition
                    );
                }
            }
        }
        if (dropped > 0)
        {
            AccessTelemetry.RefusalDropped("keys", dropped);
        }
    }

    // The signal of a block or a country denial, once per block or country
    // and level per hour on this node.
    internal void Observe(AccessDecision decision)
    {
        ArgumentNullException.ThrowIfNull(decision);
        if (
            decision.Unavailable
            || decision.Outcome != AccessOutcome.Deny
            || !TrySignal(decision, out string rule, out string placement)
        )
        {
            return;
        }
        string mark = rule + "|" + placement;
        lock (_gate)
        {
            Rotate(_time.GetUtcNow());
            if (_signaled.Count >= MaximumKeys || !_signaled.Add(mark))
            {
                return;
            }
        }
        if (!Write(rule, placement))
        {
            // A full queue or a broken writer: the next hit tries again.
            lock (_gate)
            {
                _signaled.Remove(mark);
            }
        }
    }

    // The rows of the hours that have closed since the last call, oldest
    // first, and any that a failed write handed back.
    internal IReadOnlyList<RefusedHour> TakeClosed(DateTimeOffset now)
    {
        lock (_gate)
        {
            Rotate(now);
            RefusedHour[] taken = [.. _closed];
            _closed.Clear();
            return taken;
        }
    }

    // Every row, the open hour included with the given instant as its end:
    // the flush of StopAsync. Counting goes on in a new span that starts at
    // that instant.
    internal IReadOnlyList<RefusedHour> TakeAll(DateTimeOffset now)
    {
        lock (_gate)
        {
            DateTimeOffset end = Rotate(now);
            Close(_from, end);
            _from = end;
            RefusedHour[] taken = [.. _closed];
            _closed.Clear();
            return taken;
        }
    }

    // Rows whose write failed come back, to be tried again with the next
    // flush; the oldest are dropped past MaximumPending.
    internal void Restore(IReadOnlyList<RefusedHour> failed)
    {
        ArgumentNullException.ThrowIfNull(failed);
        long dropped;
        lock (_gate)
        {
            _closed.InsertRange(0, failed);
            dropped = Trim();
        }
        if (dropped > 0)
        {
            AccessTelemetry.RefusalDropped("pending", dropped);
        }
    }

    // An IPv4 /24 or an IPv6 /48, as the access context truncates; the
    // partition of an IPv6 address is already its /64.
    internal static string Truncate(string partition)
    {
        if (!partition.StartsWith("ip:", StringComparison.Ordinal))
        {
            return partition;
        }
        string text = partition[3..];
        int slash = text.IndexOf('/', StringComparison.Ordinal);
        if (
            !IPAddress.TryParse(
                slash < 0 ? text : text[..slash],
                out IPAddress? address
            )
        )
        {
            return partition;
        }
        byte[] bytes = address.GetAddressBytes();
        bool v6 = bytes.Length == 16;
        int keep = v6 ? 6 : 3;
        Array.Clear(bytes, keep, bytes.Length - keep);
        return "ip:" + new IPAddress(bytes) + (v6 ? "/48" : "/24");
    }

    private void Track(Bucket bucket, string partition)
    {
        bucket.Partitions ??= new Dictionary<string, long>(
            StringComparer.Ordinal
        );
        if (bucket.Partitions.TryGetValue(partition, out long hits))
        {
            bucket.Partitions[partition] = hits + 1;
        }
        else if (
            bucket.Partitions.Count < MaximumPartitionsPerKey
            && _partitions < MaximumPartitionsPerNode
        )
        {
            bucket.Partitions[partition] = 1;
            _partitions++;
        }
        else
        {
            bucket.Overflow++;
        }
    }

    // Moves to the hour of now: the open counts close at the end of the hour
    // they were counted in. A clock that moved back counts as the latest
    // instant seen, which is returned.
    private DateTimeOffset Rotate(DateTimeOffset now)
    {
        if (_started && now < _latest)
        {
            now = _latest;
        }
        _latest = now;
        DateTimeOffset hour = new(
            now.UtcTicks - now.UtcTicks % TimeSpan.TicksPerHour,
            TimeSpan.Zero
        );
        if (!_started)
        {
            _started = true;
            _hour = hour;
            _from = hour;
            return now;
        }
        if (hour == _hour)
        {
            return now;
        }
        // A flush may have moved the span past the end of its hour.
        DateTimeOffset end = _hour.AddHours(1);
        Close(_from, end > _from ? end : _from);
        _hour = hour;
        _from = hour > _from ? hour : _from;
        _signaled.Clear();
        return now;
    }

    private void Close(DateTimeOffset start, DateTimeOffset end)
    {
        foreach (((bool block, string value), Bucket bucket) in _open)
        {
            _closed.Add(
                new RefusedHour(
                    block ? value : null,
                    block ? null : value,
                    start,
                    end,
                    bucket.Hits,
                    bucket.Overflow,
                    [
                        .. (bucket.Partitions ?? [])
                            .OrderByDescending(pair => pair.Value)
                            .ThenBy(pair => pair.Key, StringComparer.Ordinal)
                            .Take(MaximumSources)
                            .Select(pair => new RefusedSource(
                                pair.Key,
                                pair.Value
                            )),
                    ]
                )
            );
        }
        _open.Clear();
        _partitions = 0;
        long dropped = Trim();
        if (dropped > 0)
        {
            AccessTelemetry.RefusalDropped("pending", dropped);
        }
    }

    private long Trim()
    {
        int excess = _closed.Count - MaximumPending;
        if (excess <= 0)
        {
            return 0;
        }
        _closed.RemoveRange(0, excess);
        return excess;
    }

    // Host country denials and blocks only: a tenant's denial has a subject
    // and its own evaluated row.
    private static bool TryKey(
        AccessDecision decision,
        out bool block,
        out string value
    )
    {
        block = decision.Reason == AccessReason.Block;
        value = "";
        if (block)
        {
            value = BlockId(decision);
            return true;
        }
        if (
            decision.Reason == AccessReason.Country
            && decision.CountryTenantId is null
        )
        {
            value = decision.Country ?? "unknown";
            return true;
        }
        return false;
    }

    private static bool TrySignal(
        AccessDecision decision,
        out string rule,
        out string placement
    )
    {
        rule = "";
        placement = "";
        if (decision.Reason == AccessReason.Block)
        {
            rule = SecurityRules.AccessBlockHit;
            placement = "b:" + BlockId(decision);
            return true;
        }
        if (decision.Reason == AccessReason.Country)
        {
            rule = SecurityRules.AccessCountryDenied;
            placement =
                "country:"
                + (decision.Country ?? "unknown")
                + ":"
                + (decision.CountryTenantId ?? "host");
            return true;
        }
        return false;
    }

    private static string BlockId(AccessDecision decision) =>
        decision.ZoneId is { } reference
        && reference.StartsWith("b:", StringComparison.Ordinal)
            ? reference[2..]
            : "unknown";

    private bool Write(string rule, string placement)
    {
        try
        {
            return _signals()
                    ?.TryWrite(
                        new SecuritySignal(
                            Guid.NewGuid(),
                            rule,
                            SecuritySeverity.Low,
                            _time.GetUtcNow()
                        )
                        {
                            PlacementKey = placement,
                        }
                    ) == true;
        }
#pragma warning disable CA1031 // A broken writer never changes the answer; the writer counts what it refuses.
        catch (Exception)
#pragma warning restore CA1031
        {
            return false;
        }
    }

    private sealed class Bucket
    {
        public long Hits { get; set; }

        public long Overflow { get; set; }

        public Dictionary<string, long>? Partitions { get; set; }
    }
}
