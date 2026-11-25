using System.Net;
using System.Net.Sockets;
using Fabricators.Application.Security.StrongAuthentication;

namespace Fabricators.Authentication;

/// <summary>
/// The IHttpContextAccessor pattern: an AsyncLocal holder that the request
/// scope clears in finally, so work started during the request and still
/// running after it sees no client data.
/// </summary>
internal sealed class AccessContextAccessor : IAccessContextAccessor
{
    private const int UserAgentLimit = 512;

    // Largest distance from a point to its rounded point, in meters per
    // degree at the equator (where a degree of longitude is longest).
    private const double MetersPerDegree = 111_320;

    private static readonly AsyncLocal<Holder?> Ambient = new();

    public SessionLoginInformation? Current => Snapshot();

    public void AddClientReported(SessionLoginInformation information) =>
        AddClientReportedCore(information);

    /// <summary>Starts the request scope with the server-observed fields; dispose clears it.</summary>
    internal static IDisposable Begin(
        AccessContextOptions options,
        TimeProvider clock,
        string? ipAddress,
        string? userAgent
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(clock);
        var holder = new Holder(options, clock)
        {
            IpAddress = options.CaptureIpAddress
                ? IpAddress(ipAddress, options.IpPrecision)
                : null,
            UserAgent = options.CaptureUserAgent ? UserAgent(userAgent) : null,
        };
        Ambient.Value = holder;
        return holder;
    }

    internal static SessionLoginInformation? Snapshot()
    {
        if (Ambient.Value is not { } holder)
        {
            return null;
        }
        lock (holder.Gate)
        {
            if (holder.Options is null)
            {
                return null;
            }
            var value = new SessionLoginInformation(
                holder.UserAgent,
                holder.IpAddress,
                holder.DeviceName,
                holder.ClientVersion,
                holder.Location
            );
            return value == new SessionLoginInformation() ? null : value;
        }
    }

    internal static void AddClientReportedCore(
        SessionLoginInformation information
    )
    {
        ArgumentNullException.ThrowIfNull(information);
        if (Ambient.Value is not { } holder)
        {
            return;
        }
        lock (holder.Gate)
        {
            if (holder.Options is not { } options)
            {
                return;
            }
            SessionRules.ValidateLoginInformation(
                information with
                {
                    UserAgent = null,
                    IpAddress = null,
                },
                holder.Clock.GetUtcNow()
            );
            if (options.CaptureClientLabels)
            {
                holder.DeviceName = information.DeviceName ?? holder.DeviceName;
                holder.ClientVersion = information.ClientVersion
                    ?? holder.ClientVersion;
            }
            if (options.CaptureLocation && information.Location is { } place)
            {
                holder.Location =
                    options.LocationPrecision == AccessLocationPrecision.Exact
                        ? place with
                        {
                            Latitude = Positive(place.Latitude),
                            Longitude = Positive(place.Longitude),
                        }
                        : Round(place, options.LocationDecimalPlaces);
            }
        }
    }

    internal static ClientReportedLocation Round(
        ClientReportedLocation location,
        int places
    )
    {
        double error = Math.Ceiling(
            0.5 * Math.Pow(10, -places) * MetersPerDegree * Math.Sqrt(2)
        );
        return location with
        {
            Latitude = Positive(
                Math.Round(
                    location.Latitude,
                    places,
                    MidpointRounding.AwayFromZero
                )
            ),
            Longitude = Positive(
                Math.Round(
                    location.Longitude,
                    places,
                    MidpointRounding.AwayFromZero
                )
            ),
            AccuracyMeters = Math.Max(location.AccuracyMeters, error),
        };
    }

    /// <summary>A parsed address, truncated on request; null when unparsable.</summary>
    internal static string? IpAddress(
        string? value,
        AccessIpPrecision precision
    )
    {
        if (
            value is null
            || !System.Net.IPAddress.TryParse(value, out IPAddress? address)
        )
        {
            return null;
        }
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }
        if (precision == AccessIpPrecision.Full)
        {
            return address.ToString();
        }
        byte[] bytes = address.GetAddressBytes();
        int kept =
            address.AddressFamily == AddressFamily.InterNetworkV6 ? 6 : 3;
        Array.Clear(bytes, kept, bytes.Length - kept);
        return new IPAddress(bytes).ToString();
    }

    internal static string? UserAgent(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }
        string cut =
            value.Length > UserAgentLimit ? value[..UserAgentLimit] : value;
        // A cut that splits a surrogate pair would not encode as UTF-8.
        if (char.IsHighSurrogate(cut[^1]))
        {
            cut = cut[..^1];
        }
        return cut.Any(char.IsControl) || string.IsNullOrWhiteSpace(cut)
            ? null
            : cut;
    }

    // -0.0 and 0.0 are equal but encode differently in the commitment.
    private static double Positive(double value) => value == 0 ? 0d : value;

    private sealed class Holder(
        AccessContextOptions options,
        TimeProvider clock
    ) : IDisposable
    {
        public Lock Gate { get; } = new();

        public AccessContextOptions? Options { get; private set; } = options;

        public TimeProvider Clock { get; } = clock;

        public string? IpAddress { get; set; }

        public string? UserAgent { get; set; }

        public string? DeviceName { get; set; }

        public string? ClientVersion { get; set; }

        public ClientReportedLocation? Location { get; set; }

        public void Dispose()
        {
            lock (Gate)
            {
                Options = null;
                IpAddress = null;
                UserAgent = null;
                DeviceName = null;
                ClientVersion = null;
                Location = null;
            }
        }
    }
}
