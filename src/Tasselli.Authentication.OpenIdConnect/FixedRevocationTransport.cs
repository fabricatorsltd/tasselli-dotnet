using System.Collections.Concurrent;
using System.Net.Http.Headers;

namespace Tasselli.Authentication.OpenIdConnect;

// One client per fixed endpoint of a profile (the revocation and token
// endpoints of Apple and Google, the token endpoints for a native code), each
// pinned to that URL by ExternalHttpClientFactory: no redirect, 15 seconds,
// 1 MiB. The endpoints are constants of the profile; discovery is never read.
// Microsoft has a token endpoint for each directory, and Graph an address for
// each mailbox: one client, pinned to the origin, serves them all.
internal sealed class FixedRevocationTransport : IDisposable
{
    internal static readonly Uri Apple = new(
        "https://appleid.apple.com/auth/revoke"
    );
    internal static readonly Uri AppleToken = new(
        "https://appleid.apple.com/auth/token"
    );
    internal static readonly Uri Google = new(
        "https://oauth2.googleapis.com/revoke"
    );
    internal static readonly Uri GoogleToken = new(
        "https://oauth2.googleapis.com/token"
    );
    private static readonly Uri MicrosoftOrigin = new(
        "https://login.microsoftonline.com/"
    );
    private static readonly Uri GraphOrigin = new(
        "https://graph.microsoft.com/"
    );

    private readonly Func<
        ExternalHttpClientPolicy,
        HttpMessageHandler
    > _handler;
    private readonly ConcurrentDictionary<Uri, Lazy<HttpClient>> _clients =
        new();

    public FixedRevocationTransport()
        : this(ExternalHttpClientFactory.CreateNetworkHandler) { }

    internal FixedRevocationTransport(
        Func<ExternalHttpClientPolicy, HttpMessageHandler> handler
    )
    {
        _handler = handler;
    }

    public void Dispose()
    {
        foreach (Lazy<HttpClient> client in _clients.Values)
        {
            if (client.IsValueCreated)
            {
                client.Value.Dispose();
            }
        }
    }

    // The caller has checked that the tenant is a directory id or
    // "organizations", so it cannot change the rest of the address.
    internal static Uri MicrosoftToken(string tenant) =>
        new(MicrosoftOrigin, tenant + "/oauth2/v2.0/token");

    internal HttpClient Microsoft() => Client(MicrosoftOrigin);

    internal HttpClient Graph() => Client(GraphOrigin);

    // Lazy: GetOrAdd may run its factory twice under a race, and the losing
    // client would never be disposed.
    internal HttpClient Client(Uri endpoint) =>
        _clients
            .GetOrAdd(endpoint, key => new Lazy<HttpClient>(() => Create(key)))
            .Value;

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "HttpClient owns and disposes the handler chain."
    )]
    private HttpClient Create(Uri endpoint)
    {
        var policy = new ExternalHttpClientPolicy
        {
            AllowedOrigins =
            [
                new Uri(endpoint.GetLeftPart(UriPartial.Authority)),
            ],
            PinnedEndpoints =
                endpoint == MicrosoftOrigin || endpoint == GraphOrigin
                    ? []
                    : [endpoint],
        };
        HttpClient client = ExternalHttpClientFactory.Create(
            policy,
            _handler(policy)
        );
        client.DefaultRequestHeaders.UserAgent.Add(
            new ProductInfoHeaderValue("Tasselli-ExternalLogin", "1.0")
        );
        client.DefaultRequestHeaders.Accept.Add(
            new MediaTypeWithQualityHeaderValue("application/json")
        );
        return client;
    }
}
