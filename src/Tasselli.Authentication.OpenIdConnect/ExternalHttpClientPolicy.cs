using System.Collections.Immutable;
using System.Net;
using System.Net.Sockets;

namespace Tasselli.Authentication.OpenIdConnect;

/// <summary>
/// A closed outbound HTTP policy for provider integrations. A caller must list
/// every trusted HTTPS origin; optionally, it can pin the only permitted URLs.
/// </summary>
public sealed record ExternalHttpClientPolicy
{
    public ImmutableArray<Uri> AllowedOrigins { get; init; } = [];

    /// <summary>
    /// When present, every request URI must exactly match an entry in this list.
    /// </summary>
    public ImmutableArray<Uri> PinnedEndpoints { get; init; } = [];

    /// <summary>
    /// Explicitly permits private DNS results for a trusted internal service.
    /// TLS certificate validation remains enabled.
    /// </summary>
    public bool AllowPrivateNetwork { get; init; }
}

/// <summary>
/// Creates caller-owned HTTP clients with explicit destination pinning and SSRF
/// safeguards. The policy has no allow-all default.
/// </summary>
public static class ExternalHttpClientFactory
{
    private const int MaximumResponseBytes = 1_048_576;

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "HttpClient owns and disposes the handler chain."
    )]
    public static HttpClient Create(ExternalHttpClientPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        Validate(policy);
        return Create(policy, CreateNetworkHandler(policy));
    }

    /// <summary>
    /// Indicates whether an address is eligible for an outbound public request.
    /// IPv4-mapped addresses are evaluated as IPv4; transition ranges are rejected.
    /// </summary>
    public static bool IsPublicAddress(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        byte[] bytes = address.GetAddressBytes();
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            return bytes[0] is not (0 or 10 or 127)
                && bytes[0] < 224
                && !(bytes[0] == 169 && bytes[1] == 254)
                && !(bytes[0] == 172 && bytes[1] is >= 16 and <= 31)
                && !(bytes[0] == 192 && bytes[1] == 168)
                && !(bytes[0] == 100 && bytes[1] is >= 64 and <= 127)
                && !(bytes[0] == 198 && bytes[1] is 18 or 19)
                && !(bytes[0] == 192 && bytes[1] == 0 && bytes[2] is 0 or 2)
                && !(bytes[0] == 198 && bytes[1] == 51 && bytes[2] == 100)
                && !(bytes[0] == 203 && bytes[1] == 0 && bytes[2] == 113);
        }

        return bytes[0] is >= 0x20 and <= 0x3f
            && !(bytes[0] == 0x20 && bytes[1] == 0x02)
            && !(
                bytes[0] == 0x20
                && bytes[1] == 0x01
                && bytes[2] == 0
                && bytes[3] == 0
            )
            && !(
                bytes[0] == 0x20
                && bytes[1] == 0x01
                && bytes[2] == 0x0d
                && bytes[3] == 0xb8
            )
            && !(bytes[0] == 0x3f && bytes[1] == 0xff && bytes[2] < 0x10);
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "HttpClient owns and disposes the handler chain."
    )]
    internal static HttpClient Create(
        ExternalHttpClientPolicy policy,
        HttpMessageHandler handler
    )
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(handler);
        Validate(policy);
        return new HttpClient(new PolicyHandler(policy, handler))
        {
            Timeout = TimeSpan.FromSeconds(15),
            MaxResponseContentBufferSize = MaximumResponseBytes,
        };
    }

    internal static HttpMessageHandler CreateNetworkHandler(
        ExternalHttpClientPolicy policy
    )
    {
        ArgumentNullException.ThrowIfNull(policy);
        Validate(policy);
        return CreateHandler(policy);
    }

    private static void Validate(ExternalHttpClientPolicy policy)
    {
        if (
            policy.AllowedOrigins.IsDefaultOrEmpty
            || policy.AllowedOrigins.Length > 32
            || policy.PinnedEndpoints.IsDefault
            || policy.PinnedEndpoints.Length > 64
            || policy.AllowedOrigins.Any(origin => !Origin(origin))
            || policy
                .AllowedOrigins.DistinctBy(value =>
                    value.GetLeftPart(UriPartial.Authority)
                )
                .Count() != policy.AllowedOrigins.Length
            || policy.PinnedEndpoints.Any(endpoint =>
                !Endpoint(endpoint) || !Allowed(endpoint, policy.AllowedOrigins)
            )
            || policy
                .PinnedEndpoints.DistinctBy(value => value.AbsoluteUri)
                .Count() != policy.PinnedEndpoints.Length
        )
        {
            throw new ArgumentException("Invalid external HTTP client policy.");
        }
    }

    private static bool Origin(Uri? uri) =>
        UriValid(uri) && uri!.AbsolutePath == "/" && uri.Query.Length == 0;

    private static bool Endpoint(Uri? uri) => UriValid(uri);

    private static bool UriValid(Uri? uri) =>
        uri is { IsAbsoluteUri: true }
        && uri.Scheme == Uri.UriSchemeHttps
        && uri.UserInfo.Length == 0
        && uri.Fragment.Length == 0
        && uri.OriginalString.Length <= 2048;

    private static bool Allowed(Uri uri, ImmutableArray<Uri> origins) =>
        origins.Any(origin =>
            origin.GetLeftPart(UriPartial.Authority)
            == uri.GetLeftPart(UriPartial.Authority)
        );

    private static bool Pinned(Uri uri, ImmutableArray<Uri> endpoints) =>
        endpoints.IsEmpty
        || endpoints.Any(endpoint => endpoint.AbsoluteUri == uri.AbsoluteUri);

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "HttpClient owns and disposes the handler chain."
    )]
    private static SocketsHttpHandler CreateHandler(
        ExternalHttpClientPolicy policy
    ) =>
        new()
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            MaxResponseHeadersLength = 32,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            ConnectCallback = async (context, cancellationToken) =>
            {
                IPAddress[] addresses = await Dns.GetHostAddressesAsync(
                    context.DnsEndPoint.Host,
                    cancellationToken
                );
                if (
                    addresses.Length == 0
                    || !policy.AllowPrivateNetwork
                        && addresses.Any(address => !IsPublicAddress(address))
                )
                {
                    throw Rejected();
                }

                foreach (IPAddress address in addresses)
                {
                    var socket = new Socket(
                        address.AddressFamily,
                        SocketType.Stream,
                        ProtocolType.Tcp
                    );
                    try
                    {
                        await socket.ConnectAsync(
                            new IPEndPoint(address, context.DnsEndPoint.Port),
                            cancellationToken
                        );
                        return new NetworkStream(socket, ownsSocket: true);
                    }
                    catch (SocketException)
                    {
                        socket.Dispose();
                    }
                    catch
                    {
                        socket.Dispose();
                        throw;
                    }
                }

                throw Rejected();
            },
        };

    private static InvalidOperationException Rejected() =>
        new("External HTTP request rejected.");

    private sealed class PolicyHandler(
        ExternalHttpClientPolicy policy,
        HttpMessageHandler inner
    ) : DelegatingHandler(inner)
    {
        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            if (
                request.RequestUri is not { } uri
                || !UriValid(uri)
                || !Allowed(uri, policy.AllowedOrigins)
                || !Pinned(uri, policy.PinnedEndpoints)
                || request.Headers.Host is not null
                || request.Version.Major > 2
                || request.VersionPolicy
                    == HttpVersionPolicy.RequestVersionOrHigher
            )
            {
                throw Rejected();
            }

            HttpResponseMessage response = await base.SendAsync(
                request,
                cancellationToken
            );
            try
            {
                if ((int)response.StatusCode is >= 300 and < 400)
                {
                    throw Rejected();
                }

                await response.Content.LoadIntoBufferAsync(
                    MaximumResponseBytes,
                    cancellationToken
                );
                return response;
            }
            catch
            {
                response.Dispose();
                throw;
            }
        }
    }
}
