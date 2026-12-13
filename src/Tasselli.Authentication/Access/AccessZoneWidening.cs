using System.Collections.Immutable;
using System.Net;

namespace Tasselli.Authentication.Access;

// The tasselli.access.zone.widened test: a zone change that adds more than
// one IPv4 /24 or one IPv6 /48 of address space, or brings in a network wider
// than the default minimum (IPv4 /16, IPv6 /48), which only AllowWideZones
// admits. Entries that do not parse are ignored; validation refused them at
// the write.
internal static class AccessZoneWidening
{
    private static readonly UInt128 V4Allowance = new(0, 256);
    private static readonly UInt128 V6Allowance = UInt128.One << 80;

    internal static bool Widens(
        ImmutableArray<string> before,
        ImmutableArray<string> after
    )
    {
        List<AccessRange> old = Merge(Ranges(before, out _));
        List<AccessRange> added = Ranges(
            after,
            out List<(AccessRange, int)> entries
        );
        foreach ((AccessRange range, int prefix) in entries)
        {
            int minimum = range.V6 ? 48 : 16;
            if (prefix < minimum && !Covered(range, old))
            {
                return true;
            }
        }
        UInt128 v4 = UInt128.Zero;
        UInt128 v6 = UInt128.Zero;
        foreach (AccessRange range in Merge(added))
        {
            UInt128 size = Missing(range, old);
            if (range.V6)
            {
                v6 = Saturating(v6, size);
            }
            else
            {
                v4 = Saturating(v4, size);
            }
        }
        return v4 > V4Allowance || v6 > V6Allowance;
    }

    // The wide network clause alone: a network wider than the default
    // minimum in after that no network of before covers. Used when there is
    // no previous snapshot to measure the added space against.
    internal static bool UsesWideNetwork(
        ImmutableArray<string> before,
        ImmutableArray<string> after
    )
    {
        List<AccessRange> old = Merge(Ranges(before, out _));
        Ranges(after, out List<(AccessRange, int)> entries);
        return entries.Any(entry =>
            entry.Item2 < (entry.Item1.V6 ? 48 : 16)
            && !Covered(entry.Item1, old)
        );
    }

    // The networks in canonical form, without repeats or networks another
    // one covers, ordered ordinally. When they take more than
    // maximumCharacters, the widest are kept: a subset only makes the next
    // comparison count more as added, never less.
    internal static ImmutableArray<string> Compact(
        IEnumerable<string> networks,
        int maximumCharacters
    )
    {
        List<(AccessRange Range, int HostBits, string Text)> parsed = [];
        foreach (string value in networks)
        {
            if (CredentialNetworks.TryParse(value, out IPNetwork network))
            {
                var range = AccessRange.From(network);
                parsed.Add(
                    (
                        range,
                        (range.V6 ? 128 : 32) - network.PrefixLength,
                        network.ToString()
                    )
                );
            }
        }
        List<(AccessRange Range, int HostBits, string Text)> kept =
        [
            .. parsed
                .DistinctBy(entry => entry.Range)
                .Where(entry =>
                    !parsed.Any(other =>
                        other.Range != entry.Range
                        && other.Range.V6 == entry.Range.V6
                        && other.Range.Start <= entry.Range.Start
                        && other.Range.End >= entry.Range.End
                    )
                ),
        ];
        List<string> chosen = [];
        int used = 0;
        foreach (
            (
                AccessRange Range,
                int HostBits,
                string Text
            ) entry in kept.OrderByDescending(entry => entry.HostBits)
                .ThenBy(entry => entry.Text, StringComparer.Ordinal)
        )
        {
            // The quotes and the comma of each JSON entry.
            int size = entry.Text.Length + 3;
            if (used + size > maximumCharacters)
            {
                continue;
            }
            used += size;
            chosen.Add(entry.Text);
        }
        return [.. chosen.Order(StringComparer.Ordinal)];
    }

    private static UInt128 Saturating(UInt128 total, UInt128 add) =>
        UInt128.MaxValue - total < add ? UInt128.MaxValue : total + add;

    // The addresses of range that no old range holds.
    private static UInt128 Missing(AccessRange range, List<AccessRange> old)
    {
        UInt128 size = range.End - range.Start + UInt128.One;
        foreach (AccessRange other in old)
        {
            if (!range.Overlaps(other))
            {
                continue;
            }
            var start = UInt128.Max(range.Start, other.Start);
            var end = UInt128.Min(range.End, other.End);
            size -= end - start + UInt128.One;
        }
        return size;
    }

    private static bool Covered(AccessRange range, List<AccessRange> old) =>
        old.Any(other =>
            other.V6 == range.V6
            && other.Start <= range.Start
            && other.End >= range.End
        );

    private static List<AccessRange> Ranges(
        ImmutableArray<string> networks,
        out List<(AccessRange Range, int Prefix)> entries
    )
    {
        entries = [];
        List<AccessRange> ranges = [];
        if (networks.IsDefault)
        {
            return ranges;
        }
        foreach (string value in networks)
        {
            if (CredentialNetworks.TryParse(value, out IPNetwork network))
            {
                var range = AccessRange.From(network);
                ranges.Add(range);
                entries.Add((range, network.PrefixLength));
            }
        }
        return ranges;
    }

    // Sorted, with overlapping ranges joined, so sizes add up without
    // counting an address twice.
    private static List<AccessRange> Merge(List<AccessRange> ranges)
    {
        List<AccessRange> sorted =
        [
            .. ranges.OrderBy(range => range.V6).ThenBy(range => range.Start),
        ];
        List<AccessRange> merged = [];
        foreach (AccessRange range in sorted)
        {
            if (
                merged.Count > 0
                && merged[^1].V6 == range.V6
                && range.Start <= merged[^1].End
            )
            {
                AccessRange last = merged[^1];
                merged[^1] = last with
                {
                    End = UInt128.Max(last.End, range.End),
                };
            }
            else
            {
                merged.Add(range);
            }
        }
        return merged;
    }
}
