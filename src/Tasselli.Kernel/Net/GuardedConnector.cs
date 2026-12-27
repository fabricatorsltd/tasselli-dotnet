using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tasselli.Kernel.Net;

// The connect rules of the guarded client, shared with the OpenID Connect
// client, which keeps its own exceptions and timings through these settings.
internal sealed record GuardedConnectSettings
{
    // Null admits every address.
    public Func<IPAddress, bool>? Admit { get; init; }

    public GuardedAddressFamilies AddressFamilies { get; init; }

    public int MaximumCandidates { get; init; } = int.MaxValue;

    // Null leaves the whole connect to the handler's ConnectTimeout.
    public TimeSpan? ConnectTimeoutPerCandidate { get; init; }

    // False lets the resolver's SocketException through unchanged.
    public bool RefuseDnsErrors { get; init; }

    public required Func<GuardedRefusal, Exception> Refuse { get; init; }

    public Func<
        string,
        CancellationToken,
        Task<IPAddress[]>
    > Resolve { get; init; } = Dns.GetHostAddressesAsync;

    // Throws SocketException for a family the system does not have.
    public Func<AddressFamily, Socket> CreateSocket { get; init; } =
        family => new Socket(family, SocketType.Stream, ProtocolType.Tcp);

    public Func<
        Socket,
        IPEndPoint,
        CancellationToken,
        ValueTask
    > Connect { get; init; } =
        (socket, endpoint, cancellationToken) =>
            socket.ConnectAsync(endpoint, cancellationToken);
}

internal static class GuardedConnector
{
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";

    // No proxy (the address check runs in the connect callback, which a proxy
    // would bypass), no redirects and no cookies.
    public static SocketsHttpHandler CreateHandler(
        GuardedConnectSettings settings
    )
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            ConnectCallback = (context, cancellationToken) =>
                ConnectAsync(settings, context.DnsEndPoint, cancellationToken),
        };
        handler.SslOptions.CertificateChainPolicy = ChainPolicy();
        return handler;
    }

    // Nothing is downloaded: the server's certificate names the issuer URL, and
    // that fetch would not pass the address rule. Revocation is not checked, as
    // the handler does without a policy. Each handshake works on a copy.
    public static X509ChainPolicy ChainPolicy()
    {
        var policy = new X509ChainPolicy
        {
            RevocationMode = X509RevocationMode.NoCheck,
            DisableCertificateDownloads = true,
        };
        policy.ApplicationPolicy.Add(new Oid(ServerAuthentication));
        return policy;
    }

    // The name is resolved once; the socket connects to an address that was
    // checked, so a second resolution cannot swap it.
    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "The returned stream owns the socket; every failure disposes it."
    )]
    public static async ValueTask<Stream> ConnectAsync(
        GuardedConnectSettings settings,
        DnsEndPoint endpoint,
        CancellationToken cancellationToken
    )
    {
        IPAddress[] addresses;
        try
        {
            addresses = await settings.Resolve(
                endpoint.Host,
                cancellationToken
            );
        }
        catch (Exception error)
            when (settings.RefuseDnsErrors
                && error is not OperationCanceledException
            )
        {
            throw settings.Refuse(GuardedRefusal.NoAddress);
        }
        if (addresses.Length == 0)
        {
            throw settings.Refuse(GuardedRefusal.NoAddress);
        }
        if (
            settings.Admit is { } admit
            && addresses.Any(address => !admit(address))
        )
        {
            throw settings.Refuse(GuardedRefusal.NonPublicAddress);
        }
        IPAddress[] candidates =
        [
            .. addresses
                .Where(address => Family(address, settings.AddressFamilies))
                .Take(settings.MaximumCandidates),
        ];
        if (candidates.Length == 0)
        {
            throw settings.Refuse(GuardedRefusal.NoAddress);
        }

        foreach (IPAddress candidate in candidates)
        {
            IPAddress address =
                settings.AddressFamilies == GuardedAddressFamilies.IPv4Only
                && candidate.IsIPv4MappedToIPv6
                    ? candidate.MapToIPv4()
                    : candidate;
            Socket? socket = null;
            try
            {
                socket = settings.CreateSocket(address.AddressFamily);
                await ConnectCandidateAsync(
                    settings,
                    socket,
                    new IPEndPoint(address, endpoint.Port),
                    cancellationToken
                );
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (SocketException)
            {
                socket?.Dispose();
            }
            catch (OperationCanceledException)
                when (settings.ConnectTimeoutPerCandidate is not null
                    && !cancellationToken.IsCancellationRequested
                )
            {
                socket?.Dispose();
            }
            catch
            {
                socket?.Dispose();
                throw;
            }
        }

        throw settings.Refuse(GuardedRefusal.Unreachable);
    }

    private static async ValueTask ConnectCandidateAsync(
        GuardedConnectSettings settings,
        Socket socket,
        IPEndPoint endpoint,
        CancellationToken cancellationToken
    )
    {
        if (settings.ConnectTimeoutPerCandidate is not { } timeout)
        {
            await settings.Connect(socket, endpoint, cancellationToken);
            return;
        }
        using var candidate = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        candidate.CancelAfter(timeout);
        await settings.Connect(socket, endpoint, candidate.Token);
    }

    private static bool Family(
        IPAddress address,
        GuardedAddressFamilies families
    ) =>
        families switch
        {
            GuardedAddressFamilies.IPv4Only => address.AddressFamily
                == AddressFamily.InterNetwork
                || address.IsIPv4MappedToIPv6,
            GuardedAddressFamilies.IPv6Only => address.AddressFamily
                == AddressFamily.InterNetworkV6
                && !address.IsIPv4MappedToIPv6,
            _ => true,
        };
}
