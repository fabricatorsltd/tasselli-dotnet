using System.Globalization;
using System.Net;
using System.Net.Sockets;
using Tasselli.Application.Security.Detection;

namespace Tasselli.Authentication.Access;

// The two address rules of RFC 0002, over tumbling 10-minute windows kept in
// memory on each node:
//
// tasselli.access.address.unknown (High): more than 5% of the counted
// requests had no access address. Under BffAuthenticated only requests whose
// socket peer is a BFF peer are counted, so direct native clients do not keep
// it raised. A window with fewer than MinimumRequests counted requests says
// nothing.
//
// tasselli.access.address.dominant (High): one address outside every host
// zone and BffPeers carried more than half of the distinct subjects that
// logged in, with at least MinimumSubjects subjects in the window: a proxy
// that collapses every client into its own address. An office NAT inside a
// host zone and a BFF peer are expected and never count.
//
// Bounded: MaximumSubjects subjects, MaximumAddresses addresses,
// MaximumSubjects per address and MaximumEntries address entries in all in a
// window; a window that hits a bound only loses precision. Each rule signals
// at most once per window. A clock that moves back never reopens a window
// that has closed.
internal sealed class AccessAddressWatch
{
    internal static readonly TimeSpan Window = TimeSpan.FromMinutes(10);
    internal const int MinimumRequests = 20;
    internal const int MinimumSubjects = 20;
    internal const int MaximumSubjects = 10_000;
    internal const int MaximumAddresses = 1_000;
    internal const int MaximumEntries = 100_000;

    private readonly Lock _gate = new();
    private readonly TimeProvider _time;
    private readonly Func<ISecuritySignalWriter?> _signals;
    private readonly AccessNetworkSet _peers;
    private readonly HashSet<string> _subjects = new(StringComparer.Ordinal);
    private readonly Dictionary<string, HashSet<string>> _byAddress = new(
        StringComparer.Ordinal
    );
    private long _window = -1;
    private int _entries;
    private long _total;
    private long _unknown;

    // The address entries of the open window, for the bound.
    internal int Entries
    {
        get
        {
            lock (_gate)
            {
                return _entries;
            }
        }
    }

    internal AccessAddressWatch(
        TimeProvider time,
        Func<ISecuritySignalWriter?> signals,
        AccessNetworkSet? bffPeers = null
    )
    {
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(signals);
        _time = time;
        _signals = signals;
        _peers = bffPeers ?? AccessNetworkSet.Empty;
    }

    // One request through the gate. counted is false for a request the rule
    // leaves out (a peer that is not a BFF peer under BffAuthenticated, a
    // faulted gate).
    internal void Request(bool counted, bool unknownAddress)
    {
        if (!counted)
        {
            return;
        }
        // Every request passes here: the counts are interlocked and the lock
        // is taken only to close a window.
        DateTimeOffset now = _time.GetUtcNow();
        if (now.UtcTicks / Window.Ticks > Volatile.Read(ref _window))
        {
            lock (_gate)
            {
                Roll(now);
            }
        }
        Interlocked.Increment(ref _total);
        if (unknownAddress)
        {
            Interlocked.Increment(ref _unknown);
        }
    }

    // A subject that logged in from an address; hostZoneId is the host zone
    // the address is inside, or null.
    internal void ObserveSubject(
        IPAddress? address,
        string? hostZoneId,
        string subjectKey
    )
    {
        ArgumentNullException.ThrowIfNull(subjectKey);
        lock (_gate)
        {
            Roll(_time.GetUtcNow());
            if (_subjects.Count < MaximumSubjects)
            {
                _subjects.Add(subjectKey);
            }
            if (
                address is null
                || hostZoneId is not null
                || _peers.Contains(address)
            )
            {
                return;
            }
            string key = Partition(address);
            if (!_byAddress.TryGetValue(key, out HashSet<string>? set))
            {
                if (_byAddress.Count >= MaximumAddresses)
                {
                    return;
                }
                set = new HashSet<string>(StringComparer.Ordinal);
                _byAddress[key] = set;
            }
            if (
                set.Count < MaximumSubjects
                && _entries < MaximumEntries
                && set.Add(subjectKey)
            )
            {
                _entries++;
            }
        }
    }

    // Closes a window that has ended, so a quiet node still reports it.
    internal void Tick(DateTimeOffset now)
    {
        lock (_gate)
        {
            Roll(now);
        }
    }

    // IPv4 by address and IPv6 by /64, as ClientIpExtensions partitions.
    internal static string Partition(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }
        if (address.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return "ip:" + address;
        }
        byte[] bytes = address.GetAddressBytes();
        Array.Clear(bytes, 8, 8);
        return "ip:" + new IPAddress(bytes) + "/64";
    }

    private void Roll(DateTimeOffset now)
    {
        long window = now.UtcTicks / Window.Ticks;
        if (window <= Volatile.Read(ref _window))
        {
            return;
        }
        if (Volatile.Read(ref _window) >= 0)
        {
            Evaluate(now);
        }
        Volatile.Write(ref _window, window);
        Interlocked.Exchange(ref _total, 0);
        Interlocked.Exchange(ref _unknown, 0);
        _subjects.Clear();
        _byAddress.Clear();
        _entries = 0;
    }

    private void Evaluate(DateTimeOffset now)
    {
        long total = Interlocked.Read(ref _total);
        long unknown = Interlocked.Read(ref _unknown);
        if (total >= MinimumRequests && unknown * 20 > total)
        {
            Signal(
                SecurityRules.AccessAddressUnknown,
                now,
                unknown.ToString(CultureInfo.InvariantCulture)
                    + " of "
                    + total.ToString(CultureInfo.InvariantCulture)
                    + " requests had no access address.",
                null
            );
        }
        if (_subjects.Count >= MinimumSubjects)
        {
            KeyValuePair<string, HashSet<string>> top = _byAddress
                .OrderByDescending(pair => pair.Value.Count)
                .ThenBy(pair => pair.Key, StringComparer.Ordinal)
                .FirstOrDefault();
            if (top.Value is not null && top.Value.Count * 2 > _subjects.Count)
            {
                Signal(
                    SecurityRules.AccessAddressDominant,
                    now,
                    top.Value.Count.ToString(CultureInfo.InvariantCulture)
                        + " of "
                        + _subjects.Count.ToString(CultureInfo.InvariantCulture)
                        + " subjects came from one address outside every host zone.",
                    top.Key
                );
            }
        }
    }

    private void Signal(
        string rule,
        DateTimeOffset now,
        string detail,
        string? partition
    )
    {
        try
        {
            _signals()
                ?.TryWrite(
                    new SecuritySignal(
                        Guid.NewGuid(),
                        rule,
                        SecuritySeverity.High,
                        now
                    )
                    {
                        Detail = detail,
                        SourcePartition = partition,
                    }
                );
        }
#pragma warning disable CA1031 // A broken writer never changes the answer; the writer counts what it refuses.
        catch (Exception)
#pragma warning restore CA1031
        { }
    }
}
