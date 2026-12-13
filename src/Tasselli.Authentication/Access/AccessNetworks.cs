using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Tasselli.Authentication.Access;

// An inclusive address range of one family. IPv4 values use the low 32 bits.
internal readonly record struct AccessRange(bool V6, UInt128 Start, UInt128 End)
{
    public static AccessRange From(IPNetwork network)
    {
        bool v6 =
            network.BaseAddress.AddressFamily == AddressFamily.InterNetworkV6;
        int bits = v6 ? 128 : 32;
        UInt128 start = Value(network.BaseAddress);
        int host = bits - network.PrefixLength;
        UInt128 mask =
            host >= 128
                ? UInt128.MaxValue
                : (UInt128.One << host) - UInt128.One;
        return new AccessRange(v6, start, start | mask);
    }

    // The address as a comparable value after the access normalization:
    // null for a missing address or an IPv6 scope id, IPv4-mapped IPv6 as IPv4.
    public static bool TryValue(
        IPAddress? address,
        out bool v6,
        out UInt128 value
    )
    {
        v6 = false;
        value = default;
        if (address is null)
        {
            return false;
        }
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.ScopeId != 0)
            {
                return false;
            }
            if (address.IsIPv4MappedToIPv6)
            {
                address = address.MapToIPv4();
            }
        }
        v6 = address.AddressFamily == AddressFamily.InterNetworkV6;
        value = Value(address);
        return true;
    }

    public bool Contains(bool v6, UInt128 value) =>
        V6 == v6 && value >= Start && value <= End;

    public bool Overlaps(AccessRange other) =>
        V6 == other.V6 && Start <= other.End && other.Start <= End;

    private static UInt128 Value(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[16];
        if (!address.TryWriteBytes(bytes, out int written))
        {
            throw new ArgumentException(
                "The address cannot be read.",
                nameof(address)
            );
        }
        return written == 4
            ? BinaryPrimitives.ReadUInt32BigEndian(bytes)
            : BinaryPrimitives.ReadUInt128BigEndian(bytes);
    }
}

/// <summary>A parsed list of networks with prefix membership; the entries follow the credential network syntax and nothing else is checked.</summary>
public sealed class AccessNetworkSet
{
    private readonly AccessRange[] _ranges;

    /// <summary>The set that matches nothing.</summary>
    public static AccessNetworkSet Empty { get; } = new([]);

    /// <summary>The number of networks.</summary>
    public int Count => _ranges.Length;

    private AccessNetworkSet(AccessRange[] ranges) => _ranges = ranges;

    /// <summary>Parses networks as CredentialNetworkPolicy does: a CIDR or one address, no scope id, a canonical base. Throws ArgumentException for an invalid entry.</summary>
    public static AccessNetworkSet Create(IEnumerable<string>? networks)
    {
        if (networks is null)
        {
            return Empty;
        }
        List<AccessRange> ranges = [];
        foreach (string value in networks)
        {
            if (!CredentialNetworks.TryParse(value, out IPNetwork network))
            {
                throw new ArgumentException(
                    "A network entry is not valid.",
                    nameof(networks)
                );
            }
            ranges.Add(AccessRange.From(network));
        }
        return ranges.Count == 0 ? Empty : new AccessNetworkSet([.. ranges]);
    }

    /// <summary>True when the address is inside any network. A missing address, an IPv6 scope id and a mismatched family are outside; IPv4-mapped IPv6 counts as IPv4.</summary>
    public bool Contains(IPAddress? address)
    {
        if (!AccessRange.TryValue(address, out bool v6, out UInt128 value))
        {
            return false;
        }
        foreach (AccessRange range in _ranges)
        {
            if (range.Contains(v6, value))
            {
                return true;
            }
        }
        return false;
    }

    // SHA-256 of the canonical list, as 64 lowercase hex characters: the
    // ranges sorted and deduplicated, so entry order, a bare address and its
    // /32 and a different spelling of the same network give one value, and
    // any change of the covered ranges gives another.
    internal string Fingerprint()
    {
        StringBuilder text = new();
        foreach (
            AccessRange range in _ranges
                .Distinct()
                .OrderBy(range => range.V6)
                .ThenBy(range => range.Start)
                .ThenBy(range => range.End)
        )
        {
            text.Append(range.V6 ? "6:" : "4:")
                .Append(range.Start.ToString("x", CultureInfo.InvariantCulture))
                .Append('-')
                .Append(range.End.ToString("x", CultureInfo.InvariantCulture))
                .Append('\n');
        }
        return Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(text.ToString()))
        );
    }

    internal bool Overlaps(AccessRange other)
    {
        foreach (AccessRange range in _ranges)
        {
            if (range.Overlaps(other))
            {
                return true;
            }
        }
        return false;
    }
}

/// <summary>The limits that zone, rule and block validation read from the host options.</summary>
public sealed record AccessValidationOptions
{
    /// <summary>Allows zones and blocks down to IPv4 /8 and IPv6 /32. Host option, never settable by a tenant.</summary>
    public bool AllowWideZones { get; init; }

    /// <summary>Allows RFC 1918, 100.64.0.0/10, loopback, link-local, fc00::/7, NAT64 and 6to4 networks.</summary>
    public bool AllowPrivateRanges { get; init; }

    /// <summary>Networks no zone may overlap and no block may overlap.</summary>
    public ImmutableArray<string> InfrastructureNetworks { get; init; } = [];

    /// <summary>The BFF peers; no block may overlap them.</summary>
    public ImmutableArray<string> BffPeers { get; init; } = [];

    /// <summary>The host step-up maximum age, the upper bound of a rule's StepUpMaximumAge.</summary>
    public TimeSpan MaximumStepUpAge { get; init; } = TimeSpan.FromMinutes(10);
}

// The options with their networks parsed once, and the per-network checks.
internal sealed class AccessNetworkRules
{
    private static readonly AccessRange[] PrivateRanges =
    [
        .. new[]
        {
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "::1/128",
            "fe80::/10",
            "fc00::/7",
            "64:ff9b::/96",
            "2002::/16",
        }.Select(text => AccessRange.From(IPNetwork.Parse(text))),
    ];

    public AccessValidationOptions Options { get; }

    public AccessNetworkSet Infrastructure { get; }

    public AccessNetworkSet Peers { get; }

    public AccessNetworkRules(AccessValidationOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (
            options.InfrastructureNetworks.IsDefault
            || options.BffPeers.IsDefault
        )
        {
            throw new ArgumentException(
                "The network lists cannot be default.",
                nameof(options)
            );
        }
        Options = options;
        Infrastructure = AccessNetworkSet.Create(
            options.InfrastructureNetworks
        );
        Peers = AccessNetworkSet.Create(options.BffPeers);
    }

    // One entry of a zone or a block. The range is set on success.
    public bool TryRange(string? value, bool block, out AccessRange range) =>
        TryRange(value, block, out range, out _);

    public bool TryRange(
        string? value,
        bool block,
        out AccessRange range,
        out IPNetwork network
    )
    {
        range = default;
        if (!CredentialNetworks.TryParse(value, out network))
        {
            return false;
        }
        bool v6 =
            network.BaseAddress.AddressFamily == AddressFamily.InterNetworkV6;
        int prefix = network.PrefixLength;
        int minimum = v6
            ? Options.AllowWideZones
                ? 32
                : 48
            : Options.AllowWideZones
                ? 8
                : 16;
        // The width minimum also refuses /0: the least minimum is /8 or /32.
        if (prefix < minimum)
        {
            return false;
        }
        // A client rotates freely inside its /64, so a narrower block is useless.
        if (block && v6 && prefix > 64)
        {
            return false;
        }
        range = AccessRange.From(network);
        if (!Options.AllowPrivateRanges)
        {
            foreach (AccessRange reserved in PrivateRanges)
            {
                if (reserved.Overlaps(range))
                {
                    return false;
                }
            }
        }
        return true;
    }
}
