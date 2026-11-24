using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;

namespace Fabricators.Detection.AspNetCore.Drill;

// The client the drill route hands ISecurityDrill: it reaches this host's own
// pipeline. The address comes from the server's own bound addresses, never
// from the Host header of the request, so a caller cannot aim the host's
// requests elsewhere. Wildcard bindings become the loopback address. The
// factory is replaceable for hosts that have no socket (a test server).
internal sealed class DrillLoopback(
    Func<HttpContext, HttpClient>? factory = null
)
{
    // The caller owns and disposes the client.
#pragma warning disable CA2000
    public HttpClient Create(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return factory is null ? Own(context) : factory(context);
    }
#pragma warning restore CA2000

    public override string ToString() => "[drill loopback]";

#pragma warning disable CA2000
    private static HttpClient Own(HttpContext context)
    {
        IServerAddressesFeature? addresses = context.RequestServices.GetService(
            typeof(IServer)
        )
            is IServer server
            ? server.Features.Get<IServerAddressesFeature>()
            : null;
        Uri? target = null;
        foreach (string address in addresses?.Addresses ?? [])
        {
            string local = address
                .Replace("://*", "://localhost", StringComparison.Ordinal)
                .Replace("://+", "://localhost", StringComparison.Ordinal)
                .Replace("://0.0.0.0", "://localhost", StringComparison.Ordinal)
                .Replace("://[::]", "://localhost", StringComparison.Ordinal);
            if (
                Uri.TryCreate(local, UriKind.Absolute, out Uri? uri)
                && uri.Scheme is "http" or "https"
                && (target is null || uri.Scheme == "http")
            )
            {
                target = uri;
            }
        }
        if (target is null)
        {
            throw new InvalidOperationException(
                "The host has no bound address the drill can call."
            );
        }
        return new HttpClient(new SocketsHttpHandler(), disposeHandler: true)
        {
            BaseAddress = target,
            Timeout = TimeSpan.FromMinutes(5),
        };
    }
#pragma warning restore CA2000
}
