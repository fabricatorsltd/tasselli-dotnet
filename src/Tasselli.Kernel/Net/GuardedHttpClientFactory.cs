using System.Collections.Immutable;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tasselli.Kernel.Net;

/// <summary>
/// Creates HTTP clients for destinations chosen by tenants or customers. A client refuses every address that
/// is not public, checks the addresses it actually connects to, never follows a redirect and never uses a
/// proxy. Every refusal throws GuardedDestinationException with one message.
/// </summary>
public static class GuardedHttpClientFactory
{
    private const int MaximumUriLength = 2048;
    private const int MaximumHostLength = 253;
    private const int MaximumBodyLimit = 16 * 1024 * 1024;

    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";

    // The IANA IPv4 Special-Purpose Address Registry as of its update of
    // 2026-12-08 and the IPv6 one as of its update of 2025-10-09, with the
    // multicast and reserved ranges. Every IPv6 address outside 2000::/3 is
    // refused as well. Private marks the blocks AllowPrivate opens. The guide
    // copies this table.
    private static readonly Block[] Blocks =
    [
        new("0.0.0.0/8"),
        new("10.0.0.0/8", isPrivate: true),
        new("100.64.0.0/10", isPrivate: true),
        new("127.0.0.0/8"),
        new("169.254.0.0/16"),
        new("172.16.0.0/12", isPrivate: true),
        new("192.0.0.0/24"),
        new("192.0.2.0/24"),
        new("192.31.196.0/24"),
        new("192.52.193.0/24"),
        new("192.88.99.0/24"),
        new("192.168.0.0/16", isPrivate: true),
        new("192.175.48.0/24"),
        new("198.18.0.0/15"),
        new("198.51.100.0/24"),
        new("203.0.113.0/24"),
        new("224.0.0.0/4"),
        new("240.0.0.0/4"),
        new("255.255.255.255/32"),
        new("::/128"),
        new("::1/128"),
        new("64:ff9b::/96"),
        new("64:ff9b:1::/48"),
        new("100::/64"),
        new("100:0:0:1::/64"),
        new("5f00::/16"),
        new("fc00::/7", isPrivate: true),
        new("fe80::/10"),
        new("ff00::/8"),
        new("2001::/23"),
        new("2001:db8::/32"),
        new("2002::/16"),
        new("2620:4f:8000::/48"),
        new("3fff::/20"),
    ];

    private static readonly Block GlobalUnicast = new("2000::/3");

    private static readonly string[] LocalSuffixes =
    [
        ".localhost",
        ".local",
        ".internal",
        ".home.arpa",
    ];

    /// <summary>
    /// A new client for the options, which are copied and checked: ArgumentException for a value out of range,
    /// for AllowList without AllowAsync or for AllowAsync in AnyPublic mode. The caller owns and disposes the
    /// client; keep one per options for the life of the host. Send asynchronously: a synchronous Send throws
    /// NotSupportedException.
    /// </summary>
    /// <param name="options">The destinations, limits and timeouts.</param>
    /// <returns>The client.</returns>
    public static HttpClient Create(GuardedHttpOptions options) =>
        Create(options, settings => settings);

    /// <summary>
    /// Whether the address rule admits an address: an IPv4-mapped IPv6 address is read as IPv4, and every
    /// block of the IANA special-purpose registries, multicast, the reserved range and every IPv6 address
    /// outside 2000::/3 is refused.
    /// </summary>
    /// <param name="address">The address to check.</param>
    /// <returns>True for a public address.</returns>
    public static bool IsPublicAddress(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return IsAllowed(address, GuardedPrivateNetwork.Refuse);
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "HttpClient owns and disposes the handler chain."
    )]
    internal static HttpClient Create(
        GuardedHttpOptions options,
        Func<GuardedConnectSettings, GuardedConnectSettings> adjust
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        var snapshot = Snapshot.From(options);
        GuardedConnectSettings settings = adjust(
            new GuardedConnectSettings
            {
                Admit = address => IsAllowed(address, snapshot.PrivateNetwork),
                AddressFamilies = snapshot.AddressFamilies,
                MaximumCandidates = snapshot.MaximumCandidates,
                ConnectTimeoutPerCandidate =
                    snapshot.ConnectTimeoutPerCandidate,
                RefuseDnsErrors = true,
                Refuse = reason => new GuardedDestinationException(reason),
            }
        );
        // The host's denials narrow whatever admit the caller settled on, so
        // no adjustment can drop them.
        Func<IPAddress, bool>? admitted = settings.Admit;
        Func<IPAddress, bool>? denied = Denial(
            snapshot.DeniedNetworks,
            snapshot.DenyAddress
        );
        if (denied is not null)
        {
            settings = settings with
            {
                Admit = address =>
                    (admitted is null || admitted(address)) && !denied(address),
            };
        }
        SocketsHttpHandler network = GuardedConnector.CreateHandler(settings);
        // An HTTP/1.1 connect the request gave up on is not left running. One
        // candidate timeout more than the candidates can take, so the last
        // candidate's own timeout ends first and the caller gets Unreachable.
        network.ConnectTimeout = TimeSpan.FromTicks(
            Math.Min(
                snapshot.ConnectTimeoutPerCandidate.Ticks
                    * (snapshot.MaximumCandidates + 1),
                snapshot.Timeout.Ticks
            )
        );
        network.PooledConnectionLifetime = snapshot.PooledConnectionLifetime;
        network.PooledConnectionIdleTimeout =
            snapshot.PooledConnectionIdleTimeout;
        network.MaxConnectionsPerServer = snapshot.MaxConnectionsPerServer;
        network.MaxResponseHeadersLength =
            snapshot.MaximumResponseHeadersKilobytes;
        // A body left unread closes the connection instead of being drained.
        network.MaxResponseDrainSize = 0;
        if (!snapshot.ExclusiveTrustedRoots.IsEmpty)
        {
            network.SslOptions.CertificateChainPolicy = TrustOnly(
                snapshot.ExclusiveTrustedRoots
            );
        }
        if (snapshot.SuppressActivityHeaders)
        {
            network.ActivityHeadersPropagator = null;
        }
        return new HttpClient(
            new GuardHandler(snapshot, settings.Admit, network)
        )
        {
            Timeout = snapshot.Timeout,
        };
    }

    // The pre-network rules of the guard handler on a URL: absolute, short,
    // no user info or fragment, the scheme and port allowed, a host name that
    // is not a local suffix nor, unless allowed, a single label, an IP literal
    // that passes admit. The webhook subscription check shares it.
    internal static bool UrlAcceptable(
        Uri? uri,
        bool requireHttps,
        ImmutableArray<int> allowedPorts,
        Func<IPAddress, bool>? admit,
        bool allowSingleLabelNames = false
    )
    {
        if (
            uri is not { IsAbsoluteUri: true }
            || uri.OriginalString.Length > MaximumUriLength
            || uri.UserInfo.Length > 0
            || uri.Fragment.Length > 0
            || !(
                uri.Scheme == Uri.UriSchemeHttps
                || !requireHttps && uri.Scheme == Uri.UriSchemeHttp
            )
            || !allowedPorts.IsEmpty && !allowedPorts.Contains(uri.Port)
        )
        {
            return false;
        }
        string host = uri.Host;
        return uri.HostNameType switch
        {
            UriHostNameType.IPv4 or UriHostNameType.IPv6 => IPAddress.TryParse(
                host.Trim('[', ']'),
                out IPAddress? literal
            ) && (admit is null || admit(literal)),
            UriHostNameType.Dns => NameAcceptable(
                uri.IdnHost,
                allowSingleLabelNames
            ),
            _ => false,
        };
    }

    // Whether the address rule, with the private-network setting, admits an
    // address; the webhook subscription check resolves a name with it.
    internal static bool IsAllowed(
        IPAddress address,
        GuardedPrivateNetwork privateNetwork
    )
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }
        byte[] bytes = address.GetAddressBytes();
        foreach (Block block in Blocks)
        {
            if (block.Contains(bytes))
            {
                return block.Private
                    && privateNetwork == GuardedPrivateNetwork.AllowPrivate;
            }
        }
        return bytes.Length == 4 || GlobalUnicast.Contains(bytes);
    }

    // The host's further denials of GuardedHttpOptions.DeniedNetworks and
    // DenyAddress as one test, or null when there are none. An IPv4-mapped
    // address is read as IPv4, as the address rule reads it, and a callback
    // that throws denies. The webhook subscription check shares it.
    internal static Func<IPAddress, bool>? Denial(
        ImmutableArray<IPNetwork> networks,
        Func<IPAddress, bool>? deny
    )
    {
        if (networks.IsDefaultOrEmpty && deny is null)
        {
            return null;
        }
        ImmutableArray<IPNetwork> copied = networks.IsDefault ? [] : networks;
        return address =>
        {
            if (address.IsIPv4MappedToIPv6)
            {
                address = address.MapToIPv4();
            }
            if (copied.Any(network => network.Contains(address)))
            {
                return true;
            }
            if (deny is null)
            {
                return false;
            }
            try
            {
                return deny(address);
            }
            catch (Exception)
            {
                return true;
            }
        };
    }

    // Whether a denied network list can be matched: set, with no default
    // entry, which is likely a value that failed to bind and which 0.0.0.0/0
    // equals, so that is refused too, and no IPv4-mapped prefix, which a
    // normalized address never hits.
    internal static bool DeniedNetworksValid(
        ImmutableArray<IPNetwork> networks
    ) =>
        !networks.IsDefault
        && networks.All(network =>
            !network.Equals(default)
            && network.BaseAddress is { IsIPv4MappedToIPv6: false }
        );

    // The chain policy of a client with its own roots. Revocation is not
    // checked, as the handler does without a policy. Nothing is downloaded:
    // the server's certificate names the issuer URL, and that fetch would not
    // pass the address rule. Each handshake works on a copy of the policy.
    private static X509ChainPolicy TrustOnly(
        ImmutableArray<X509Certificate2> roots
    )
    {
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck,
            DisableCertificateDownloads = true,
        };
        policy.ApplicationPolicy.Add(new Oid(ServerAuthentication));
        // Copies, so the caller may dispose its certificates. They are not
        // disposed with the client, since a handshake may still use them.
        foreach (X509Certificate2 root in roots)
        {
            policy.CustomTrustStore.Add(
                X509CertificateLoader.LoadCertificate(root.RawData)
            );
        }
        return policy;
    }

    // An intermediate is refused: in a custom trust store it anchors nothing.
    private static bool IsRoot(X509Certificate2 certificate) =>
        certificate is { HasPrivateKey: false }
        && certificate
            .SubjectName.RawData.AsSpan()
            .SequenceEqual(certificate.IssuerName.RawData)
        && certificate
            .Extensions.OfType<X509BasicConstraintsExtension>()
            .Any(constraints => constraints.CertificateAuthority)
        && certificate
            .Extensions.OfType<X509KeyUsageExtension>()
            .All(usage =>
                usage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign)
            );

    private static bool IsValidNow(X509Certificate2 certificate)
    {
        DateTime now = DateTime.UtcNow;
        return certificate.NotBefore.ToUniversalTime() <= now
            && now <= certificate.NotAfter.ToUniversalTime();
    }

    private static bool NameAcceptable(string host, bool allowSingleLabel)
    {
        string name = host.TrimEnd('.');
        return name.Length <= MaximumHostLength
            && (
                allowSingleLabel || name.Contains('.', StringComparison.Ordinal)
            )
            && !LocalSuffixes.Any(suffix =>
                name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)
                || name.Equals(suffix[1..], StringComparison.OrdinalIgnoreCase)
            );
    }

    private static GuardedDestinationException Refused(GuardedRefusal reason) =>
        new(reason);

    private sealed class Block
    {
        public byte[] Prefix { get; }

        public int Length { get; }

        public bool Private { get; }

        public Block(string block, bool isPrivate = false)
        {
            string[] parts = block.Split('/');
            Prefix = IPAddress.Parse(parts[0]).GetAddressBytes();
            Length = int.Parse(
                parts[1],
                System.Globalization.CultureInfo.InvariantCulture
            );
            Private = isPrivate;
        }

        public bool Contains(byte[] address)
        {
            if (address.Length != Prefix.Length)
            {
                return false;
            }
            int whole = Length / 8;
            for (int index = 0; index < whole; index++)
            {
                if (address[index] != Prefix[index])
                {
                    return false;
                }
            }
            int rest = Length % 8;
            if (rest == 0)
            {
                return true;
            }
            int mask = 0xff << (8 - rest) & 0xff;
            return (address[whole] & mask) == (Prefix[whole] & mask);
        }
    }

    // A checked copy of the options, so changing them later changes no client.
    private sealed record Snapshot(
        Func<
            HttpRequestMessage,
            CancellationToken,
            ValueTask<bool>
        >? AllowAsync,
        bool RequireHttps,
        ImmutableArray<int> AllowedPorts,
        GuardedAddressFamilies AddressFamilies,
        GuardedPrivateNetwork PrivateNetwork,
        bool AllowSingleLabelNames,
        int MaximumCandidates,
        TimeSpan ConnectTimeoutPerCandidate,
        TimeSpan Timeout,
        int MaximumResponseBytes,
        GuardedOverflow ResponseOverflow,
        int MaximumResponseHeadersKilobytes,
        TimeSpan PooledConnectionLifetime,
        TimeSpan PooledConnectionIdleTimeout,
        int MaxConnectionsPerServer,
        bool SuppressActivityHeaders,
        ImmutableArray<IPNetwork> DeniedNetworks,
        Func<IPAddress, bool>? DenyAddress,
        ImmutableArray<X509Certificate2> ExclusiveTrustedRoots
    )
    {
        public static Snapshot From(GuardedHttpOptions options)
        {
            GuardedDestinations destinations = options.Destinations;
            var snapshot = new Snapshot(
                options.AllowAsync,
                options.RequireHttps,
                options.AllowedPorts,
                options.AddressFamilies,
                options.PrivateNetwork,
                options.AllowSingleLabelNames,
                options.MaximumCandidates,
                options.ConnectTimeoutPerCandidate,
                options.Timeout,
                options.MaximumResponseBytes,
                options.ResponseOverflow,
                options.MaximumResponseHeadersKilobytes,
                options.PooledConnectionLifetime,
                options.PooledConnectionIdleTimeout,
                options.MaxConnectionsPerServer,
                options.SuppressActivityHeaders,
                options.DeniedNetworks,
                options.DenyAddress,
                options.ExclusiveTrustedRoots
            );
            Check(
                Enum.IsDefined(destinations),
                "Destinations is AnyPublic or AllowList."
            );
            Check(
                destinations == GuardedDestinations.AllowList
                    ? snapshot.AllowAsync is not null
                    : snapshot.AllowAsync is null,
                "AllowAsync is required in AllowList mode and refused in AnyPublic mode."
            );
            Check(
                !snapshot.AllowedPorts.IsDefault
                    && snapshot.AllowedPorts.All(port =>
                        port is >= 1 and <= 65535
                    ),
                "AllowedPorts holds ports from 1 to 65535, or nothing for every port."
            );
            Check(
                Enum.IsDefined(snapshot.AddressFamilies)
                    && Enum.IsDefined(snapshot.PrivateNetwork)
                    && Enum.IsDefined(snapshot.ResponseOverflow),
                "AddressFamilies, PrivateNetwork and ResponseOverflow take a defined value."
            );
            Check(
                !snapshot.AllowSingleLabelNames
                    || snapshot.PrivateNetwork
                        == GuardedPrivateNetwork.AllowPrivate,
                "AllowSingleLabelNames needs PrivateNetwork AllowPrivate."
            );
            Check(
                snapshot.MaximumCandidates is >= 1 and <= 16,
                "MaximumCandidates is 1 to 16."
            );
            Check(
                snapshot.ConnectTimeoutPerCandidate
                    >= TimeSpan.FromMilliseconds(100)
                    && snapshot.ConnectTimeoutPerCandidate
                        <= TimeSpan.FromSeconds(30),
                "ConnectTimeoutPerCandidate is 100 milliseconds to 30 seconds."
            );
            Check(
                snapshot.Timeout >= TimeSpan.FromSeconds(1)
                    && snapshot.Timeout <= TimeSpan.FromSeconds(120),
                "Timeout is 1 to 120 seconds."
            );
            Check(
                snapshot.MaximumResponseBytes is >= 0 and <= MaximumBodyLimit,
                "MaximumResponseBytes is 0 to 16 MiB."
            );
            Check(
                snapshot.MaximumResponseHeadersKilobytes is >= 1 and <= 256,
                "MaximumResponseHeadersKilobytes is 1 to 256."
            );
            Check(
                snapshot.PooledConnectionLifetime >= TimeSpan.Zero
                    && snapshot.PooledConnectionLifetime
                        <= TimeSpan.FromHours(1)
                    && snapshot.PooledConnectionIdleTimeout >= TimeSpan.Zero
                    && snapshot.PooledConnectionIdleTimeout
                        <= TimeSpan.FromHours(1),
                "PooledConnectionLifetime and PooledConnectionIdleTimeout are zero to 1 hour."
            );
            Check(
                snapshot.MaxConnectionsPerServer is >= 1 and <= 256,
                "MaxConnectionsPerServer is 1 to 256."
            );
            Check(
                DeniedNetworksValid(snapshot.DeniedNetworks),
                "DeniedNetworks holds networks, IPv4 ones in IPv4 form, and no default entry or 0.0.0.0/0; refuse IPv4 with AddressFamilies or DenyAddress."
            );
            Check(
                !snapshot.ExclusiveTrustedRoots.IsDefault
                    && snapshot.ExclusiveTrustedRoots.All(IsRoot),
                "ExclusiveTrustedRoots holds self-issued CA certificates without a private key."
            );
            // One is enough, so an old root that expires during a rotation
            // does not stop the host at its next start.
            Check(
                snapshot.ExclusiveTrustedRoots.IsEmpty
                    || snapshot.ExclusiveTrustedRoots.Any(IsValidNow),
                "ExclusiveTrustedRoots needs a certificate that is valid now."
            );
            return snapshot;
        }

        private static void Check(bool condition, string message)
        {
            if (!condition)
            {
                throw new ArgumentException(message);
            }
        }
    }

    private sealed class GuardHandler(
        Snapshot snapshot,
        Func<IPAddress, bool>? admit,
        HttpMessageHandler inner
    ) : DelegatingHandler(inner)
    {
        // A synchronous send would skip the checks below.
        protected override HttpResponseMessage Send(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException("Use SendAsync.");

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            if (!Acceptable(request))
            {
                throw Refused(GuardedRefusal.Url);
            }
            if (
                snapshot.AllowAsync is { } allow
                && !await AllowedAsync(allow, request, cancellationToken)
            )
            {
                throw Refused(GuardedRefusal.NotAllowed);
            }

            HttpResponseMessage response;
            try
            {
                response = await base.SendAsync(request, cancellationToken);
            }
            catch (HttpRequestException error)
                when (error.InnerException
                        is GuardedDestinationException refused
                )
            {
                // The handler wraps what the connect callback throws.
                throw Refused(refused.Reason);
            }
            try
            {
                await LimitAsync(response, cancellationToken);
                return response;
            }
            catch
            {
                response.Dispose();
                throw;
            }
        }

        private static async ValueTask<bool> AllowedAsync(
            Func<HttpRequestMessage, CancellationToken, ValueTask<bool>> allow,
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            try
            {
                return await allow(request, cancellationToken);
            }
            catch (OperationCanceledException)
                when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception)
            {
                return false;
            }
        }

        private bool Acceptable(HttpRequestMessage request) =>
            request.Headers.Host is null
            && request.Version.Major <= 2
            && request.VersionPolicy != HttpVersionPolicy.RequestVersionOrHigher
            && UrlAcceptable(
                request.RequestUri,
                snapshot.RequireHttps,
                snapshot.AllowedPorts,
                admit,
                snapshot.AllowSingleLabelNames
            );

        // At most MaximumResponseBytes of the body are read; the rest is
        // dropped with the connection, or fails the request.
        private async Task LimitAsync(
            HttpResponseMessage response,
            CancellationToken cancellationToken
        )
        {
            int limit = snapshot.MaximumResponseBytes;
            HttpContent original = response.Content;
            using var copy = new MemoryStream();
            await using (
                Stream stream = await original.ReadAsStreamAsync(
                    cancellationToken
                )
            )
            {
                byte[] chunk = new byte[8192];
                while (copy.Length <= limit)
                {
                    int wanted = (int)
                        Math.Min(chunk.Length, limit + 1 - copy.Length);
                    int read = await stream.ReadAsync(
                        chunk.AsMemory(0, wanted),
                        cancellationToken
                    );
                    if (read == 0)
                    {
                        break;
                    }
                    await copy.WriteAsync(
                        chunk.AsMemory(0, read),
                        cancellationToken
                    );
                }
            }
            if (
                copy.Length > limit
                && snapshot.ResponseOverflow == GuardedOverflow.Fail
            )
            {
                throw Refused(GuardedRefusal.Overflow);
            }
            var content = new ByteArrayContent(
                copy.GetBuffer(),
                0,
                (int)Math.Min(copy.Length, limit)
            );
            foreach (
                KeyValuePair<
                    string,
                    IEnumerable<string>
                > header in original.Headers
            )
            {
                if (
                    !header.Key.Equals(
                        "Content-Length",
                        StringComparison.OrdinalIgnoreCase
                    )
                )
                {
                    content.Headers.TryAddWithoutValidation(
                        header.Key,
                        header.Value
                    );
                }
            }
            response.Content = content;
            original.Dispose();
        }
    }
}
