using System.Collections.Immutable;
using System.Net;
using Tasselli.Kernel.Net;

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
    public static bool IsPublicAddress(IPAddress address) =>
        GuardedHttpClientFactory.IsPublicAddress(address);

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

    // The shared connect core with the settings this client always had: every
    // resolved address in turn, 10 seconds for the whole connect, the
    // resolver's SocketException unchanged and InvalidOperationException for
    // every refusal.
    private static SocketsHttpHandler CreateHandler(
        ExternalHttpClientPolicy policy
    )
    {
        SocketsHttpHandler handler = GuardedConnector.CreateHandler(
            new GuardedConnectSettings
            {
                Admit = policy.AllowPrivateNetwork
                    ? null
                    : GuardedHttpClientFactory.IsPublicAddress,
                Refuse = _ => Rejected(),
            }
        );
        handler.PooledConnectionLifetime = TimeSpan.FromMinutes(5);
        handler.MaxResponseHeadersLength = 32;
        handler.ConnectTimeout = TimeSpan.FromSeconds(10);
        return handler;
    }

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
