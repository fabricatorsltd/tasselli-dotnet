using System.Collections.Immutable;
using System.Net;
using System.Security.Cryptography.X509Certificates;

namespace Tasselli.Kernel.Net;

/// <summary>Which destinations a guarded client may call.</summary>
public enum GuardedDestinations
{
    /// <summary>Every destination whose addresses the address rule admits.</summary>
    AnyPublic = 0,

    /// <summary>Only requests GuardedHttpOptions.AllowAsync admits; the address rule still applies.</summary>
    AllowList = 1,
}

/// <summary>Which resolved addresses a guarded client connects to.</summary>
public enum GuardedAddressFamilies
{
    /// <summary>IPv4 and IPv6 addresses, in the order the resolver returns them.</summary>
    Any = 0,

    /// <summary>Only IPv4 addresses.</summary>
    IPv4Only = 1,

    /// <summary>Only IPv6 addresses.</summary>
    IPv6Only = 2,
}

/// <summary>Whether private networks are reachable.</summary>
public enum GuardedPrivateNetwork
{
    /// <summary>The full address rule: every special-purpose block is refused.</summary>
    Refuse = 0,

    /// <summary>The private-use, shared and unique-local blocks (10/8, 100.64/10, 172.16/12, 192.168/16, fc00::/7) become reachable; unspecified, loopback, link-local and every other special-purpose block stay refused. Prefer AllowList with the exact endpoints.</summary>
    AllowPrivate = 1,
}

/// <summary>What happens to a response body longer than GuardedHttpOptions.MaximumResponseBytes.</summary>
public enum GuardedOverflow
{
    /// <summary>The first MaximumResponseBytes bytes are kept, the rest is dropped and the connection closed. The bytes are raw, with the original content headers, Content-Encoding included, so a truncated compressed or multi-byte body may not decode.</summary>
    Truncate = 0,

    /// <summary>The request throws GuardedDestinationException with the reason Overflow.</summary>
    Fail = 1,
}

/// <summary>Why a guarded client refused a request. For the caller's code and logs only; never show it to a tenant.</summary>
public enum GuardedRefusal
{
    /// <summary>The URL, its scheme, port or host, a Host header, the HTTP version or an IP literal host was refused before the network.</summary>
    Url = 0,

    /// <summary>In AllowList mode, AllowAsync answered false or threw.</summary>
    NotAllowed = 1,

    /// <summary>The name resolved to at least one address the address rule, DeniedNetworks or DenyAddress refuses.</summary>
    NonPublicAddress = 2,

    /// <summary>The name did not resolve, or no address of the chosen families was left.</summary>
    NoAddress = 3,

    /// <summary>No candidate address accepted a connection in time.</summary>
    Unreachable = 4,

    /// <summary>The response body was longer than the limit and the overflow mode is Fail.</summary>
    Overflow = 5,
}

/// <summary>
/// The options of GuardedHttpClientFactory.Create. The defaults refuse every address that is not public,
/// accept https on ports 443 and 8443 only, never use a proxy and never follow a redirect. Create copies and
/// checks them, so changing them afterwards does not change a client.
/// </summary>
public sealed class GuardedHttpOptions
{
    /// <summary>AnyPublic by default; AllowList needs AllowAsync.</summary>
    public GuardedDestinations Destinations { get; set; }

    /// <summary>In AllowList mode, answers whether the request may go out; an exception refuses it. Must be null in AnyPublic mode.</summary>
    public Func<
        HttpRequestMessage,
        CancellationToken,
        ValueTask<bool>
    >? AllowAsync { get; set; }

    /// <summary>True by default: only https URLs. When false, http is accepted too.</summary>
    public bool RequireHttps { get; set; } = true;

    /// <summary>The ports a URL may name, 443 and 8443 by default; empty accepts 1 to 65535.</summary>
    public ImmutableArray<int> AllowedPorts { get; set; } = [443, 8443];

    /// <summary>Which resolved addresses are tried; Any by default.</summary>
    public GuardedAddressFamilies AddressFamilies { get; set; }

    /// <summary>Refuse by default; AllowPrivate opens the private-use, shared and unique-local blocks.</summary>
    public GuardedPrivateNetwork PrivateNetwork { get; set; }

    /// <summary>False by default: a host name needs a dot. True accepts a single-label name such as a container service name, only with PrivateNetwork AllowPrivate. localhost, local and internal stay refused, and every resolved address still passes the address rule and the denials.</summary>
    public bool AllowSingleLabelNames { get; set; }

    /// <summary>Further networks refused on top of the address rule, empty by default. An address in one is refused as a non-public one. IPv4 networks match IPv4-mapped IPv6 addresses; an IPv4-mapped prefix is refused at create.</summary>
    public ImmutableArray<IPNetwork> DeniedNetworks { get; set; } = [];

    /// <summary>Answers true for an address to refuse on top of the address rule, null by default. It sees each IP literal host and each resolved address, IPv4-mapped ones as IPv4; true or an exception refuses it as a non-public address.</summary>
    public Func<IPAddress, bool>? DenyAddress { get; set; }

    /// <summary>The only root certificates this client trusts for TLS, empty by default for the system roots. When set, they replace the system roots, so a public certificate is refused. Each one is a self-issued CA certificate without its private key, and at least one is valid now. Host name, dates and key usage are still checked; intermediates come from the server and are never downloaded; revocation is not checked, as by default.</summary>
    public ImmutableArray<X509Certificate2> ExclusiveTrustedRoots { get; set; } =
    [];

    /// <summary>How many resolved addresses are tried, in order, 1 to 16; 4 by default.</summary>
    public int MaximumCandidates { get; set; } = 4;

    /// <summary>The connect timeout of each candidate address, 100 milliseconds to 30 seconds; 3 seconds by default.</summary>
    public TimeSpan ConnectTimeoutPerCandidate { get; set; } =
        TimeSpan.FromSeconds(3);

    /// <summary>The timeout of a whole request, 1 to 120 seconds; 15 seconds by default.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(15);

    /// <summary>The most body bytes read from a response, 0 to 16 MiB; 64 KiB by default.</summary>
    public int MaximumResponseBytes { get; set; } = 65_536;

    /// <summary>What happens to a longer body; Truncate by default.</summary>
    public GuardedOverflow ResponseOverflow { get; set; }

    /// <summary>The most response header bytes, in kilobytes, 1 to 256; 32 by default.</summary>
    public int MaximumResponseHeadersKilobytes { get; set; } = 32;

    /// <summary>How long a pooled connection is reused, zero to 1 hour; 2 minutes by default.</summary>
    public TimeSpan PooledConnectionLifetime { get; set; } =
        TimeSpan.FromMinutes(2);

    /// <summary>How long an idle pooled connection is kept, zero to 1 hour; 30 seconds by default.</summary>
    public TimeSpan PooledConnectionIdleTimeout { get; set; } =
        TimeSpan.FromSeconds(30);

    /// <summary>The most connections to one server, 1 to 256; 4 by default.</summary>
    public int MaxConnectionsPerServer { get; set; } = 4;

    /// <summary>True adds no trace context and no baggage header to the requests, for a receiver that is not part of the host's trace; false by default. A header the code sets on a request is still sent. With true .NET records no client span either, while the HTTP metrics stay: start an activity around the call for a span.</summary>
    public bool SuppressActivityHeaders { get; set; }
}
