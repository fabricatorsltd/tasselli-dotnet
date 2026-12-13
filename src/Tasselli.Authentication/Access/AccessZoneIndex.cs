using System.Net;

namespace Tasselli.Authentication.Access;

// A zone with its reference and parsed networks.
internal sealed record PreparedZone(
    NetworkZone Zone,
    string Reference,
    AccessNetworkSet Networks,
    bool Deny
);

// Zones in reference order, found by address or by reference.
internal sealed class ZoneIndex
{
    private readonly PreparedZone[] _zones;
    private readonly Dictionary<string, PreparedZone> _byReference;

    public IReadOnlyList<PreparedZone> All => _zones;

    public ZoneIndex(IEnumerable<PreparedZone> zones)
    {
        _zones =
        [
            .. zones.OrderBy(zone => zone.Reference, StringComparer.Ordinal),
        ];
        _byReference = _zones.ToDictionary(
            zone => zone.Reference,
            StringComparer.Ordinal
        );
    }

    public PreparedZone? Find(string reference) =>
        _byReference.GetValueOrDefault(reference);

    public PreparedZone? Inside(IPAddress? address) =>
        _zones.FirstOrDefault(zone => zone.Networks.Contains(address));
}
