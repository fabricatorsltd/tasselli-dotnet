using System.Collections.Immutable;
using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace Tasselli.Authentication.Access;

/// <summary>The standing blocks merged per address family into sorted, coalesced ranges, searched by binary search. A hit does not know which entry it came from, so it reports the block id "standing".</summary>
public sealed class StandingBlockSet
{
    /// <summary>The block id every standing hit reports.</summary>
    public const string BlockId = "standing";

    private readonly uint[] _starts4;
    private readonly uint[] _ends4;
    private readonly UInt128[] _starts6;
    private readonly UInt128[] _ends6;

    /// <summary>The set with no entry.</summary>
    public static StandingBlockSet Empty { get; } =
        Build(
            [],
            new AccessNetworkRules(new AccessValidationOptions()),
            AccessNetworkSet.Empty
        );

    /// <summary>The number of entries it was built from.</summary>
    public int Count { get; }

    /// <summary>The number of merged ranges.</summary>
    public int RangeCount => _starts4.Length + _starts6.Length;

    /// <summary>How long building took, for the startup report.</summary>
    public TimeSpan BuildTime { get; }

    /// <summary>The lowercase hex SHA-256 of the canonical list: the distinct networks of every entry as canonical CIDR text, IPv4 before IPv6, sorted by address then prefix length, one per line each ending in a line feed, UTF-8. Ids and reasons are not part of it, so a change of the active list changes the hash and a rewording does not.</summary>
    public string Hash { get; }

    private StandingBlockSet(
        uint[] starts4,
        uint[] ends4,
        UInt128[] starts6,
        UInt128[] ends6,
        int count,
        string hash,
        TimeSpan buildTime
    )
    {
        _starts4 = starts4;
        _ends4 = ends4;
        _starts6 = starts6;
        _ends6 = ends6;
        Count = count;
        Hash = hash;
        BuildTime = buildTime;
    }

    /// <summary>Validates every entry with the runtime block rules (width, IPv6 at least a /64, no overlap with the host zones, BffPeers and the infrastructure networks) and builds the set. One invalid entry throws Authentication.InvalidNetworkZone; the number of entries has no cap.</summary>
    public static StandingBlockSet Create(
        ImmutableArray<StandingBlock> blocks,
        ImmutableArray<NetworkZone> hostZones,
        AccessValidationOptions options
    )
    {
        AccessNetworkRules rules = new(options);
        if (blocks.IsDefault)
        {
            throw AccessPolicyValidator.ZoneError();
        }
        return Build(
            blocks,
            rules,
            AccessPolicyValidator.HostRanges(hostZones)
        );
    }

    /// <summary>True when the address is inside a standing block; a missing address and an IPv6 scope id are not.</summary>
    public bool Contains(IPAddress? address)
    {
        if (!AccessRange.TryValue(address, out bool v6, out UInt128 value))
        {
            return false;
        }
        return v6
            ? InRanges(_starts6, _ends6, value)
            : InRanges(_starts4, _ends4, (uint)value);
    }

    private static StandingBlockSet Build(
        ImmutableArray<StandingBlock> blocks,
        AccessNetworkRules rules,
        AccessNetworkSet hostZones
    )
    {
        long started = Stopwatch.GetTimestamp();
        HashSet<string> ids = new(StringComparer.Ordinal);
        List<(AccessRange Range, string Text)> all = new(blocks.Length);
        foreach (StandingBlock block in blocks)
        {
            if (
                block is null
                || !AccessPolicyValidator.IsId(block.Id)
                || !AccessPolicyValidator.IsText(block.Reason, 200, plain: true)
                || !ids.Add(block.Id)
                || block.Networks.IsDefault
                || block.Networks.Length
                    is 0
                        or > AccessPolicyValidator.MaximumNetworks
            )
            {
                throw AccessPolicyValidator.ZoneError();
            }
            foreach (string network in block.Networks)
            {
                if (
                    !rules.TryRange(
                        network,
                        block: true,
                        out AccessRange range,
                        out IPNetwork parsed
                    )
                    || hostZones.Overlaps(range)
                    || rules.Peers.Overlaps(range)
                    || rules.Infrastructure.Overlaps(range)
                )
                {
                    throw AccessPolicyValidator.ZoneError();
                }
                all.Add(
                    (range, parsed.BaseAddress + "/" + parsed.PrefixLength)
                );
            }
        }
        all.Sort(
            static (a, b) =>
            {
                int c = a.Range.V6.CompareTo(b.Range.V6);
                if (c == 0)
                {
                    c = a.Range.Start.CompareTo(b.Range.Start);
                }
                // A shared base address: the shorter prefix, the wider
                // range, comes first.
                return c == 0 ? b.Range.End.CompareTo(a.Range.End) : c;
            }
        );
        StringBuilder canonical = new();
        List<uint> starts4 = [];
        List<uint> ends4 = [];
        List<UInt128> starts6 = [];
        List<UInt128> ends6 = [];
        AccessRange? previous = null;
        foreach ((AccessRange range, string text) in all)
        {
            if (previous == range)
            {
                continue;
            }
            previous = range;
            canonical.Append(text).Append('\n');
            Merge(range, starts4, ends4, starts6, ends6);
        }
        string hash = Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(canonical.ToString()))
        );
        return new StandingBlockSet(
            [.. starts4],
            [.. ends4],
            [.. starts6],
            [.. ends6],
            blocks.Length,
            hash,
            Stopwatch.GetElapsedTime(started)
        );
    }

    // Ranges arrive sorted by family and start, the widest first for a shared
    // start. Overlapping and adjacent ranges coalesce; the adjacency test
    // avoids the overflow at the maximum value.
    private static void Merge(
        AccessRange range,
        List<uint> starts4,
        List<uint> ends4,
        List<UInt128> starts6,
        List<UInt128> ends6
    )
    {
        if (!range.V6)
        {
            uint start = (uint)range.Start;
            uint end = (uint)range.End;
            int last = starts4.Count - 1;
            if (last >= 0 && (start <= ends4[last] || start - 1 == ends4[last]))
            {
                ends4[last] = Math.Max(ends4[last], end);
            }
            else
            {
                starts4.Add(start);
                ends4.Add(end);
            }
            return;
        }
        int last6 = starts6.Count - 1;
        if (
            last6 >= 0
            && (
                range.Start <= ends6[last6]
                || range.Start - UInt128.One == ends6[last6]
            )
        )
        {
            ends6[last6] = UInt128.Max(ends6[last6], range.End);
        }
        else
        {
            starts6.Add(range.Start);
            ends6.Add(range.End);
        }
    }

    private static bool InRanges<T>(T[] starts, T[] ends, T value)
        where T : IComparable<T>
    {
        int index = Array.BinarySearch(starts, value);
        if (index >= 0)
        {
            return true;
        }
        index = ~index - 1;
        return index >= 0 && ends[index].CompareTo(value) >= 0;
    }
}
